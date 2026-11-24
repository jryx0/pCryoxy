package bridge

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"sort"
	"testing"

	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	routing_session "github.com/xtls/xray-core/features/routing/session"
	"github.com/xtls/xray-core/proxy/freedom"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestReplaceRoutingAndOutboundsPublishesOneSnapshot(t *testing.T) {
	server := grpc.NewServer()
	defer server.Stop()
	runtime, stop, err := RegisterRuntime(server, profileTestConfig(), lifecycleGeoRoot(t, "outbound-snapshot", "snapshot.example", 1),
		func(context.Context) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := stop(); err != nil {
			t.Errorf("stop runtime: %v", err)
		}
	}()

	ctx := context.Background()
	initial, err := runtime.QueryState(ctx, &QueryStateRequest{})
	if err != nil {
		t.Fatal(err)
	}
	candidate := []*core.OutboundHandlerConfig{
		profileTestReject(),
		{Tag: "node/a", ProxySettings: serial.ToTypedMessage(&freedom.Config{})},
		{Tag: "node/b", ProxySettings: serial.ToTypedMessage(&freedom.Config{})},
	}
	published, err := runtime.ReplaceRoutingAndOutbounds(ctx, &ReplaceRoutingAndOutboundsRequest{
		Header:    &OpHeader{OperationId: "publish-a", InstanceId: initial.GetInstanceId(), ExpectedEpoch: initial.GetEpoch()},
		Outbounds: candidate,
		RouterConfig: serial.ToTypedMessage(&router.Config{
			BalancingRule: []*router.BalancingRule{{Tag: "pool", OutboundSelector: []string{"node/"}}},
			Rule: []*router.RoutingRule{{
				TargetTag: &router.RoutingRule_BalancingTag{BalancingTag: "pool"},
				Networks:  []net.Network{net.Network_TCP},
			}},
		}),
		DesiredOverrides: []*Override{{BalancerTag: "pool", Target: "node/b"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	active, err := runtime.QueryState(ctx, &QueryStateRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if active.GetEpoch() != published.GetEpoch() || active.GetEpoch() != initial.GetEpoch()+1 {
		t.Fatalf("published epoch=%d receipt=%d initial=%d", active.GetEpoch(), published.GetEpoch(), initial.GetEpoch())
	}
	if got, want := active.GetOutboundTagDigest(), outboundTagDigest("node/a", "node/b", "sys/reject"); got != want {
		t.Fatalf("published snapshot digest=%s, want %s", got, want)
	}
	routeCtx := session.ContextWithOutbounds(ctx, []*session.Outbound{{
		Target: net.TCPDestination(net.DomainAddress("example.invalid"), 443),
	}})
	route, err := runtime.router.PickRoute(routing_session.AsRoutingContext(routeCtx))
	if err != nil || route.GetOutboundTag() != "node/b" {
		t.Fatalf("published override selected %v, %v; want node/b", route, err)
	}
	for _, handler := range runtime.outbounds.ListHandlers(ctx) {
		if handler.Tag() == "node/a" || handler.Tag() == "node/b" {
			t.Fatal("dynamic outbound was registered in the live outbound manager")
		}
	}

	rolledBack, err := runtime.Rollback(ctx, &RollbackRequest{
		Header:            &OpHeader{OperationId: "rollback-a", InstanceId: initial.GetInstanceId(), ExpectedEpoch: active.GetEpoch()},
		RetainedVersionId: published.GetRetainedVersionId(),
	})
	if err != nil {
		t.Fatal(err)
	}
	restored, err := runtime.QueryState(ctx, &QueryStateRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if restored.GetEpoch() != rolledBack.GetEpoch() || restored.GetEpoch() != active.GetEpoch()+1 {
		t.Fatalf("rollback epoch=%d receipt=%d active=%d", restored.GetEpoch(), rolledBack.GetEpoch(), active.GetEpoch())
	}
	if got, want := restored.GetOutboundTagDigest(), initial.GetOutboundTagDigest(); got != want {
		t.Fatalf("rollback snapshot digest=%s, want initial %s", got, want)
	}

	missing := &ReplaceRoutingAndOutboundsRequest{
		Header:    &OpHeader{OperationId: "missing-tag", InstanceId: initial.GetInstanceId(), ExpectedEpoch: restored.GetEpoch()},
		Outbounds: candidate,
		RouterConfig: serial.ToTypedMessage(&router.Config{Rule: []*router.RoutingRule{{
			RuleTag: "missing-outbound", Networks: []net.Network{net.Network_TCP},
			TargetTag: &router.RoutingRule_Tag{Tag: "node/missing"},
		}}}),
	}
	if _, err := runtime.ReplaceRoutingAndOutbounds(ctx, missing); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("missing outbound reference was not rejected: %v", err)
	}
	unchanged, err := runtime.QueryState(ctx, &QueryStateRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if unchanged.GetEpoch() != restored.GetEpoch() || unchanged.GetOutboundTagDigest() != restored.GetOutboundTagDigest() {
		t.Fatalf("rejected transaction changed active state: before=%+v after=%+v", restored, unchanged)
	}
}

func TestRouteOnlyRollbackPointLimitKeepsActiveState(t *testing.T) {
	server := grpc.NewServer()
	defer server.Stop()
	runtime, stop, err := RegisterRuntime(server, profileTestConfig(), lifecycleGeoRoot(t, "route-limit", "limit.example", 2),
		func(context.Context) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := stop(); err != nil {
			t.Errorf("stop runtime: %v", err)
		}
	}()

	ctx := context.Background()
	state, err := runtime.QueryState(ctx, &QueryStateRequest{})
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= rollbackLimit; i++ {
		receipt, err := runtime.ReplaceRoutes(ctx, &ReplaceRoutesRequest{
			Header:       &OpHeader{OperationId: fmt.Sprintf("route-%d", i), InstanceId: state.GetInstanceId(), ExpectedEpoch: state.GetEpoch()},
			RouterConfig: serial.ToTypedMessage(&router.Config{}),
		})
		if err != nil {
			t.Fatalf("route update %d: %v", i, err)
		}
		state = &QueryStateResponse{InstanceId: state.GetInstanceId(), Epoch: receipt.GetEpoch()}
	}
	active, err := runtime.QueryState(ctx, &QueryStateRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if len(runtime.points) != rollbackLimit {
		t.Fatalf("retained route points = %d, want %d", len(runtime.points), rollbackLimit)
	}
	_, err = runtime.ReplaceRoutes(ctx, &ReplaceRoutesRequest{
		Header:       &OpHeader{OperationId: "route-65", InstanceId: active.GetInstanceId(), ExpectedEpoch: active.GetEpoch()},
		RouterConfig: serial.ToTypedMessage(&router.Config{}),
	})
	if status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("65th route rollback point was not rejected: %v", err)
	}
	unchanged, err := runtime.QueryState(ctx, &QueryStateRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if unchanged.GetEpoch() != active.GetEpoch() || unchanged.GetOutboundTagDigest() != active.GetOutboundTagDigest() {
		t.Fatalf("rejected 65th update changed active state: before=%+v after=%+v", active, unchanged)
	}
}

func outboundTagDigest(tags ...string) string {
	sort.Strings(tags)
	digest := sha256.New()
	for _, tag := range tags {
		_, _ = digest.Write(binary.AppendUvarint(nil, uint64(len(tag))))
		_, _ = digest.Write([]byte(tag))
	}
	return hex.EncodeToString(digest.Sum(nil))
}
