package bridge

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"sort"

	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/features/outbound"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func (s *Runtime) QueryState(ctx context.Context, req *QueryStateRequest) (*QueryStateResponse, error) {
	if err := s.check(ctx); err != nil {
		return nil, err
	}
	if id := req.GetInstanceId(); id != "" && id != s.instance {
		return nil, status.Error(codes.Aborted, "instance conflict; resync without instance_id")
	}
	var epoch, revision uint64
	var geo string
	var tags []string
	if err := s.router.WithRouteSnapshot(func(viewEpoch, viewRevision uint64, viewGeo string, handlers []outbound.Handler) error {
		epoch, revision, geo = viewEpoch, viewRevision, viewGeo
		tags = make([]string, 0, len(handlers))
		for _, handler := range handlers {
			tags = append(tags, handler.Tag())
		}
		return nil
	}); err != nil {
		return nil, status.Error(codes.Unavailable, "router closed")
	}
	sort.Strings(tags)
	digest := sha256.New()
	for _, tag := range tags {
		_, _ = digest.Write(binary.AppendUvarint(nil, uint64(len(tag))))
		_, _ = digest.Write([]byte(tag))
	}

	caps := []string{"replace_routes", "replace_routing_and_outbounds", "route_rollback", "query_operation"}
	if s.geo != nil {
		caps = append(caps, "reload_geo")
	}
	return &QueryStateResponse{InstanceId: s.instance, Epoch: epoch, Revision: revision, GeoVersion: geo, BridgeVersion: "0.0.1",
		CoreVersion: "v26.11.9", Capabilities: caps,
		OutboundTagDigest: hex.EncodeToString(digest.Sum(nil))}, nil
}

func (s *Runtime) receipt(epoch, revision uint64, geo string, point *router.RetainedRoutes, effect ApplyEffect) *CommitReceipt {
	id := rand.Text()
	s.points[id] = &rollbackPoint{routes: point}
	return &CommitReceipt{InstanceId: s.instance, Epoch: epoch, Revision: revision, GeoVersion: geo, RetainedVersionId: id, Effect: effect}
}
