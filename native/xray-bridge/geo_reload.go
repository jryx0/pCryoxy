package bridge

import (
	"context"
	"errors"
	"maps"
	"path/filepath"
	"sync"

	_ "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/routing"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

type GeoRoot struct {
	ID, Directory string
	SHA256        map[string][32]byte
}

// RegisterRuntime owns the validated core and mounts its management APIs on a
// caller-owned private transport. It never adopts an externally built core.
func RegisterRuntime(server grpc.ServiceRegistrar, config *core.Config, initial GeoRoot, authorize func(context.Context) bool) (*Runtime, func() error, error) {
	if server == nil || authorize == nil {
		return nil, nil, status.Error(codes.InvalidArgument, "registrar and authorization required")
	}
	if config != nil {
		config = proto.CloneOf(config)
	}
	if err := ValidateRestrictedProfile(config, initial); err != nil {
		return nil, nil, err
	}
	g := NewRegisteredGeo(nil)
	if err := g.Register(context.Background(), initial.ID, initial.Directory, initial.SHA256); err != nil {
		return nil, nil, err
	}
	x, err := core.New(config)
	if err != nil {
		g.Close()
		return nil, nil, status.Error(codes.FailedPrecondition, "isolated Geo profile failed to initialize")
	}
	fail := func(err error) (*Runtime, func() error, error) {
		g.Close()
		_ = x.Close()
		return nil, nil, err
	}
	if err := x.Start(); err != nil {
		return fail(status.Error(codes.FailedPrecondition, "isolated Geo profile failed to start"))
	}
	r := x.GetFeature(routing.RouterType()).(*router.Router)
	g.router = r
	epoch, revision, _ := r.RouteState()
	point, err := g.PublishScoped(initial.ID, epoch, revision)
	if err != nil {
		return fail(err)
	}
	point.Close()
	s, err := registerRuntime(server, x, authorize, g)
	if err != nil {
		return fail(err)
	}
	return s, func() error { s.Close(); return x.Close() }, nil
}

func (s *Runtime) RegisterGeoRoot(ctx context.Context, root GeoRoot) error {
	if s.geo == nil {
		return status.Error(codes.FailedPrecondition, "runtime has no attested Geo consumer profile")
	}
	return s.geo.Register(ctx, root.ID, root.Directory, root.SHA256)
}

// RegisteredGeo binds immutable asset handles to one scoped router. It is an
// in-process backend API, not a way for gRPC clients to supply filesystem paths.
// The backend supplies digests from its separately validated inventory.
type RegisteredGeo struct {
	router *router.Router
	mu     sync.Mutex
	assets map[string]*geodata.VersionMatchers
	used   map[string]bool
}

func NewRegisteredGeo(r *router.Router) *RegisteredGeo {
	return &RegisteredGeo{router: r, assets: make(map[string]*geodata.VersionMatchers), used: make(map[string]bool)}
}

func (g *RegisteredGeo) Register(ctx context.Context, id, root string, inventory map[string][32]byte) error {
	if !validID(id) || !filepath.IsAbs(root) {
		return status.Error(codes.InvalidArgument, "asset handle and absolute registered root required")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.assets == nil {
		return status.Error(codes.FailedPrecondition, "Geo registration closed")
	}
	if err := ctx.Err(); err != nil {
		return status.FromContextError(err).Err()
	}
	if g.used[id] || g.assets[id] != nil {
		return status.Error(codes.AlreadyExists, "asset handle already registered")
	}
	if len(g.assets) >= 2 {
		return status.Error(codes.ResourceExhausted, "at most two registered candidates")
	}
	if len(g.used) >= 4096 {
		return status.Error(codes.ResourceExhausted, "asset handle history full")
	}
	assets, err := geodata.FreezeVerifiedVersionMatchers(root, maps.Clone(inventory))
	if err != nil {
		return status.Error(codes.InvalidArgument, "registered asset root verification failed")
	}
	if err := ctx.Err(); err != nil {
		if closeErr := assets.Close(); closeErr != nil {
			return status.Error(codes.Internal, "failed to release cancelled Geo candidate")
		}
		return status.FromContextError(err).Err()
	}
	g.assets[id] = assets
	return nil
}

// Unregister removes an unused candidate; published handles are immutable and
// are removed from the candidate table during publication.
func (g *RegisteredGeo) Unregister(ctx context.Context, id string) error {
	if !validID(id) {
		return status.Error(codes.InvalidArgument, "invalid asset handle")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.assets == nil {
		return status.Error(codes.FailedPrecondition, "Geo registration closed")
	}
	if err := ctx.Err(); err != nil {
		return status.FromContextError(err).Err()
	}
	if g.assets[id] == nil {
		return status.Error(codes.NotFound, "unpublished asset handle not registered")
	}
	assets := g.assets[id]
	delete(g.assets, id)
	g.used[id] = true
	if err := assets.Close(); err != nil {
		return status.Error(codes.Internal, "failed to release unregistered Geo candidate")
	}
	return nil
}

// PublishScoped does not implement the whole-instance Control.ReloadGeo contract.
func (g *RegisteredGeo) PublishScoped(id string, expected, revision uint64) (*router.RetainedRoutes, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	assets := g.assets[id]
	if assets == nil || g.router == nil {
		return nil, status.Error(codes.NotFound, "asset handle not registered")
	}
	point, err := g.router.PublishScopedGeo(expected, revision, id, assets)
	if errors.Is(err, router.ErrRouteConflict) {
		return nil, status.Error(codes.Aborted, "epoch or snapshot revision changed")
	}
	if err != nil {
		return nil, status.Error(codes.FailedPrecondition, "scoped Geo preparation failed; not committed")
	}
	delete(g.assets, id)
	g.used[id] = true
	if err := assets.Close(); err != nil {
		panic(err)
	}
	return point, nil
}

// Close drops the registration table's references, not published views.
func (g *RegisteredGeo) Close() {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, assets := range g.assets {
		if err := assets.Close(); err != nil {
			panic(err)
		}
	}
	g.assets = nil
	g.used = nil
}

func (s *Runtime) ReloadGeo(ctx context.Context, req *ReloadGeoRequest) (*CommitReceipt, error) {
	return s.execute(ctx, req.GetHeader(), "reload-geo", req, func() (*CommitReceipt, error) {
		if !validID(req.GetAssetVersionId()) {
			return nil, status.Error(codes.InvalidArgument, "invalid asset version handle")
		}
		if s.geo == nil {
			return nil, status.Error(codes.FailedPrecondition, "runtime has no attested instance-wide Geo consumer profile; not committed")
		}
		if len(s.points) >= rollbackLimit {
			return nil, status.Error(codes.ResourceExhausted, "release a rollback point first")
		}
		epoch := req.GetHeader().GetExpectedEpoch()
		prev, err := s.geo.PublishScoped(req.GetAssetVersionId(), epoch, req.GetSnapshotRevision())
		if err != nil {
			return nil, err
		}
		return s.receipt(epoch+1, req.GetSnapshotRevision(), req.GetAssetVersionId(), prev, ApplyEffect_APPLIED), nil
	})
}
