package bridge

import (
	"context"
	"crypto/rand"
	"sync"

	"github.com/xtls/xray-core/app/commander"
	"github.com/xtls/xray-core/app/router"
	command "github.com/xtls/xray-core/app/router/command"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/routing"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

type Runtime struct {
	UnimplementedControlServer
	router          *router.Router
	outbounds       outbound.Manager
	coreInstance    *core.Instance
	systemOutbounds map[string]*core.OutboundHandlerConfig
	instance        string
	authorize       func(context.Context) bool
	available       func() bool
	writes          sync.Mutex
	points          map[string]*rollbackPoint
	mu              sync.Mutex
	operations      map[string]*operation
	history         []string
	evicted         bool
	closed          bool
	geo             *RegisteredGeo
}

func registerRuntime(server grpc.ServiceRegistrar, instance *core.Instance, authorize func(context.Context) bool, available func() bool, geo *RegisteredGeo, systemOutbounds map[string]*core.OutboundHandlerConfig) (*Runtime, error) {
	if server == nil || instance == nil || authorize == nil {
		return nil, status.Error(codes.InvalidArgument, "registrar, core and authorization required")
	}
	r, ok := instance.GetFeature(routing.RouterType()).(*router.Router)
	o, okOut := instance.GetFeature(outbound.ManagerType()).(outbound.Manager)
	if !ok || !okOut {
		return nil, status.Error(codes.FailedPrecondition, "real Xray router and outbound manager required")
	}
	if instance.GetFeature((*commander.Commander)(nil)) != nil {
		return nil, status.Error(codes.FailedPrecondition, "disable the independent Xray commander before registering Control")
	}
	s := &Runtime{router: r, outbounds: o, coreInstance: instance, systemOutbounds: systemOutbounds,
		instance: rand.Text(), authorize: authorize, available: available, geo: geo,
		points: make(map[string]*rollbackPoint), operations: make(map[string]*operation)}
	checked := &checkedServiceRegistrar{delegate: server}
	RegisterControlServer(checked, s)
	rs := &runtimeRouting{Runtime: s, RoutingServiceServer: command.NewRoutingServer(r, nil)}
	command.RegisterRoutingServiceServer(checked, rs)
	compat := command.RoutingService_ServiceDesc
	compat.ServiceName = "v2ray.core.app.router.command.RoutingService"
	checked.RegisterService(&compat, rs)
	if checked.Failed() {
		return nil, status.Error(codes.Internal, "control service registration failed")
	}
	return s, nil
}

type runtimeRouting struct {
	*Runtime
	command.RoutingServiceServer
}

func (s *runtimeRouting) ListRule(ctx context.Context, req *command.ListRuleRequest) (*command.ListRuleResponse, error) {
	if err := s.check(ctx); err != nil {
		return nil, err
	}
	return s.RoutingServiceServer.ListRule(ctx, req)
}

func (s *runtimeRouting) GetBalancerInfo(ctx context.Context, req *command.GetBalancerInfoRequest) (*command.GetBalancerInfoResponse, error) {
	if err := s.check(ctx); err != nil {
		return nil, err
	}
	return s.RoutingServiceServer.GetBalancerInfo(ctx, req)
}

func (s *runtimeRouting) TestRoute(ctx context.Context, req *command.TestRouteRequest) (*command.RoutingContext, error) {
	if err := s.check(ctx); err != nil {
		return nil, err
	}
	return s.RoutingServiceServer.TestRoute(ctx, req)
}

func (s *runtimeRouting) SubscribeRoutingStats(req *command.SubscribeRoutingStatsRequest, stream grpc.ServerStreamingServer[command.RoutingContext]) error {
	if err := s.check(stream.Context()); err != nil {
		return err
	}
	return s.RoutingServiceServer.SubscribeRoutingStats(req, stream)
}

func (s *runtimeRouting) official(ctx context.Context, name string, req proto.Message, apply func(uint64) (bool, error), changesRules bool) error {
	if err := s.check(ctx); err != nil {
		return err
	}
	ids := metadata.ValueFromIncomingContext(ctx, "operation-id")
	instances := metadata.ValueFromIncomingContext(ctx, "instance-id")
	if len(ids) != 1 || len(instances) != 1 {
		return status.Error(codes.InvalidArgument, "operation-id and instance-id metadata required")
	}
	_, err := s.executeAt(ctx, &OpHeader{OperationId: ids[0], InstanceId: instances[0]}, name, req, true, func(epoch, revision uint64, geo string) (*CommitReceipt, error) {
		changed, err := apply(epoch)
		if err != nil {
			return nil, routeError(err)
		}
		effect := ApplyEffect_UNCHANGED
		if changed {
			effect = ApplyEffect_APPLIED
			epoch++
			if changesRules {
				revision = epoch
			}
		}
		return &CommitReceipt{InstanceId: s.instance, Epoch: epoch, Revision: revision, GeoVersion: geo, Effect: effect}, nil
	})
	return err
}

func (s *runtimeRouting) AddRule(ctx context.Context, req *command.AddRuleRequest) (*command.AddRuleResponse, error) {
	if err := s.official(ctx, "official-add", req, func(epoch uint64) (bool, error) {
		if _, err := decodeProfileRoutes(req.GetConfig()); err != nil {
			return false, err
		}
		return true, s.router.AddRuleAtEpoch(req.GetConfig(), req.GetShouldAppend(), epoch)
	}, true); err != nil {
		return nil, err
	}
	return &command.AddRuleResponse{}, nil
}

func (s *runtimeRouting) RemoveRule(ctx context.Context, req *command.RemoveRuleRequest) (*command.RemoveRuleResponse, error) {
	if err := s.official(ctx, "official-remove", req, func(epoch uint64) (bool, error) {
		return s.router.RemoveRuleAtEpoch(req.GetRuleTag(), epoch)
	}, true); err != nil {
		return nil, err
	}
	return &command.RemoveRuleResponse{}, nil
}

func (s *runtimeRouting) OverrideBalancerTarget(ctx context.Context, req *command.OverrideBalancerTargetRequest) (*command.OverrideBalancerTargetResponse, error) {
	if err := s.official(ctx, "official-override", req, func(epoch uint64) (bool, error) {
		return true, s.router.SetOverrideTargetAtEpoch(req.GetBalancerTag(), req.GetTarget(), epoch)
	}, false); err != nil {
		return nil, err
	}
	return &command.OverrideBalancerTargetResponse{}, nil
}

func (s *Runtime) check(ctx context.Context) error {
	s.mu.Lock()
	closed := s.closed
	available := s.available
	s.mu.Unlock()
	if closed || available != nil && !available() {
		return status.Error(codes.Unavailable, "control unavailable")
	}
	if !s.authorize(ctx) {
		return status.Error(codes.PermissionDenied, "management authorization required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return status.Error(codes.Unavailable, "control unavailable")
	}
	return nil
}

func (s *Runtime) Close() error {
	s.writes.Lock()
	defer s.writes.Unlock()
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.mu.Unlock()
	var errs []error
	for id, point := range s.points {
		errs = append(errs, callCleanup("rollback point", func() error {
			point.routes.Close()
			return nil
		}))
		delete(s.points, id)
	}
	if s.geo != nil {
		errs = append(errs, callCleanup("Geo registry", s.geo.Close))
	}
	s.geo = nil
	return joinCleanupError(errs...)
}
