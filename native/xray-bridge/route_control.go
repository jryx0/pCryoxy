package bridge

import (
	"context"
	"errors"

	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func decodeProfileRoutes(msg *serial.TypedMessage) (*router.Config, error) {
	config := new(router.Config)
	if msg == nil || msg.GetType() != string(config.ProtoReflect().Descriptor().FullName()) ||
		len(msg.ProtoReflect().GetUnknown()) != 0 || proto.Unmarshal(msg.GetValue(), config) != nil {
		return nil, status.Error(codes.InvalidArgument, "valid typed router config required")
	}
	if err := validateProfileRoutes(config, false); err != nil {
		return nil, err
	}
	return config, nil
}

func validateProfileRoutes(c *router.Config, bootstrap bool) error {
	if !knownGeoFields(c.ProtoReflect()) || c.GetScript() != "" {
		return status.Error(codes.InvalidArgument, "profile disallows routing scripts and unknown fields")
	}
	for _, rule := range c.GetRule() {
		if rule == nil || rule.GetWebhook() != nil {
			return status.Error(codes.InvalidArgument, "profile disallows route webhooks and missing rules")
		}
		if bootstrap {
			for _, domain := range rule.GetDomain() {
				if domain.GetGeosite() != nil {
					return status.Error(codes.InvalidArgument, "use a post-bootstrap transaction for GeoSite rules")
				}
			}
			for _, rules := range [][]*geodata.IPRule{rule.GetIp(), rule.GetSourceIp(), rule.GetLocalIp()} {
				for _, ip := range rules {
					if ip.GetGeoip() != nil {
						return status.Error(codes.InvalidArgument, "use a post-bootstrap transaction for GeoIP rules")
					}
				}
			}
		}
	}
	for _, b := range c.GetBalancingRule() {
		if b == nil || b.GetFallbackTag() != "" || b.GetStrategySettings() != nil ||
			(b.GetStrategy() != "" && b.GetStrategy() != "random" && b.GetStrategy() != "roundrobin") {
			return status.Error(codes.InvalidArgument, "profile allows only simple random/roundrobin balancing")
		}
	}
	return nil
}

func (s *Runtime) ReplaceRoutingAndOutbounds(ctx context.Context, req *ReplaceRoutingAndOutboundsRequest) (*CommitReceipt, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "request required")
	}
	h := req.GetHeader()
	return s.execute(ctx, h, "replace-routing-outbounds", req, func() (*CommitReceipt, error) {
		if !knownGeoFields(req.ProtoReflect()) {
			return nil, status.Error(codes.InvalidArgument, "unknown field in outbound transaction")
		}
		if len(s.points) >= rollbackLimit {
			return nil, status.Error(codes.ResourceExhausted, "release a rollback point first")
		}
		config, err := decodeProfileRoutes(req.GetRouterConfig())
		if err != nil {
			return nil, err
		}
		prepared, err := prepareProfileOutbounds(req.GetOutbounds())
		if err != nil {
			return nil, err
		}
		if err := validateSystemOutbounds(prepared, s.systemOutbounds); err != nil {
			return nil, err
		}
		// 必须先校验保留出站未被替换，再创建 handler；createOutboundHandlers 跳过 sys/* 不等于允许替换
		overrides := make(map[string]string)
		for _, override := range req.GetDesiredOverrides() {
			tag := override.GetBalancerTag()
			if tag == "" || override.GetTarget() == "" {
				return nil, status.Error(codes.InvalidArgument, "override tag and target required")
			}
			if _, duplicate := overrides[tag]; duplicate {
				return nil, status.Error(codes.InvalidArgument, "duplicate override")
			}
			overrides[tag] = override.GetTarget()
		}
		handlers, err := s.createOutboundHandlers(prepared)
		if err != nil {
			return nil, err
		}
		point, err := s.router.ReplaceRoutesAndOutboundHandlers(h.GetExpectedEpoch(), config, overrides, handlers)
		if err != nil {
			return nil, routeError(err)
		}
		return s.receipt(h.GetExpectedEpoch()+1, h.GetExpectedEpoch()+1, point.GeoVersion(), point, ApplyEffect_APPLIED), nil
	})
}

func (s *Runtime) createOutboundHandlers(configs []*core.OutboundHandlerConfig) ([]outbound.Handler, error) {
	handlers := make([]outbound.Handler, 0, len(configs))
	for _, config := range configs {
		if config.GetTag() == "sys/reject" || config.GetTag() == "sys/direct" {
			continue
		}
		object, err := core.CreateObject(s.coreInstance, config)
		if err != nil {
			if cleanupErr := closeOutboundHandlers(handlers); cleanupErr != nil {
				return nil, status.Error(codes.Internal, "outbound candidate creation and cleanup failed")
			}
			return nil, status.Error(codes.InvalidArgument, "outbound handler configuration rejected")
		}
		handler, ok := object.(outbound.Handler)
		if !ok {
			if closer, ok := object.(interface{ Close() error }); ok {
				if err := closer.Close(); err != nil {
					if cleanupErr := closeOutboundHandlers(handlers); cleanupErr != nil {
						return nil, status.Error(codes.Internal, "outbound candidate cleanup failed")
					}
					return nil, status.Error(codes.Internal, "unexpected outbound object failed to close")
				}
			}
			if cleanupErr := closeOutboundHandlers(handlers); cleanupErr != nil {
				return nil, status.Error(codes.Internal, "outbound candidate cleanup failed")
			}
			return nil, status.Error(codes.Internal, "outbound factory returned an invalid object")
		}
		handlers = append(handlers, handler)
	}
	return handlers, nil
}

func closeOutboundHandlers(handlers []outbound.Handler) error {
	var errs []error
	for _, handler := range handlers {
		errs = append(errs, callCleanup("outbound candidate", handler.Close))
	}
	return joinCleanupError(errs...)
}

func (s *Runtime) ReplaceRoutes(ctx context.Context, req *ReplaceRoutesRequest) (*CommitReceipt, error) {
	h := req.GetHeader()
	return s.execute(ctx, h, "replace", req, func() (*CommitReceipt, error) {
		if len(s.points) >= rollbackLimit {
			return nil, status.Error(codes.ResourceExhausted, "release a rollback point first")
		}
		config, err := decodeProfileRoutes(req.GetRouterConfig())
		if err != nil {
			return nil, err
		}
		overrides := make(map[string]string)
		for _, o := range req.GetDesiredOverrides() {
			tag := o.GetBalancerTag()
			if _, duplicate := overrides[tag]; duplicate || tag == "" {
				return nil, status.Error(codes.InvalidArgument, "invalid or duplicate override")
			}
			overrides[tag] = o.GetTarget()
		}
		prev, err := s.router.ReplaceRoutesRetaining(h.GetExpectedEpoch(), config, overrides)
		if err != nil {
			return nil, routeError(err)
		}
		return s.receipt(h.GetExpectedEpoch()+1, h.GetExpectedEpoch()+1, prev.GeoVersion(), prev, ApplyEffect_APPLIED), nil
	})
}

func (s *Runtime) Rollback(ctx context.Context, req *RollbackRequest) (*CommitReceipt, error) {
	h := req.GetHeader()
	return s.execute(ctx, h, "rollback", req, func() (*CommitReceipt, error) {
		if !validID(req.GetRetainedVersionId()) {
			return nil, status.Error(codes.InvalidArgument, "invalid rollback handle")
		}
		point := s.points[req.GetRetainedVersionId()]
		if point == nil {
			return nil, status.Error(codes.NotFound, "rollback point not retained")
		}
		if len(s.points) >= rollbackLimit {
			return nil, status.Error(codes.ResourceExhausted, "release a rollback point first")
		}
		prev, err := s.router.RollbackRoutes(h.GetExpectedEpoch(), point.routes)
		if errors.Is(err, router.ErrRouteConflict) {
			return nil, routeError(err)
		}
		if err != nil {
			return nil, status.Error(codes.FailedPrecondition, "rollback point unavailable")
		}
		return s.receipt(h.GetExpectedEpoch()+1, point.routes.RouteRevision(), point.routes.GeoVersion(), prev, ApplyEffect_ROLLED_BACK), nil
	})
}

func (s *Runtime) ReleaseRollbackPoint(ctx context.Context, req *ReleaseRollbackPointRequest) (*ReleaseRollbackPointResponse, error) {
	if err := s.check(ctx); err != nil {
		return nil, err
	}
	id := req.GetRetainedVersionId()
	if !validID(id) {
		return nil, status.Error(codes.InvalidArgument, "invalid rollback handle")
	}
	s.writes.Lock()
	defer s.writes.Unlock()
	if err := s.check(ctx); err != nil {
		return nil, err
	}
	point := s.points[id]
	if point == nil {
		return nil, status.Error(codes.NotFound, "rollback point not retained")
	}
	delete(s.points, id)
	point.routes.Close()
	return &ReleaseRollbackPointResponse{}, nil
}
