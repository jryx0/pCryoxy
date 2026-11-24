//go:build windows

package bridge

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy/freedom"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestRegisterRuntimeRejectsTUNInboundWithoutMutation(t *testing.T) {
	config := profileTestConfig()
	config.Inbound = []*core.InboundHandlerConfig{{
		Tag: "tun",
		ReceiverSettings: serial.ToTypedMessage(&proxyman.ReceiverConfig{
			SniffingSettings: &proxyman.SniffingConfig{Enabled: true, RouteOnly: true, DestinationOverride: []string{"http"}},
		}),
		ProxySettings: &serial.TypedMessage{Type: profileInboundTUN},
	}}
	config.Outbound = []*core.OutboundHandlerConfig{profileTestReject(), {Tag: "direct", ProxySettings: serial.ToTypedMessage(&freedom.Config{})}}

	server := grpc.NewServer()
	defer server.Stop()
	server.RegisterService(&grpc.ServiceDesc{
		ServiceName: "active.Sentinel",
		HandlerType: (*interface{})(nil),
	}, struct{}{})
	beforeServices := server.GetServiceInfo()

	initial := testGeoRoot(t)
	initial.Directory = filepath.Join(t.TempDir(), "geo")
	_, _, err := RegisterRuntime(server, config, initial, func(context.Context) bool { return true })
	if status.Code(err) != codes.FailedPrecondition || status.Convert(err).Message() != "unsupported inbound proxy type" {
		t.Fatalf("Windows TUN inbound was not explicitly rejected: %v", err)
	}
	afterServices := server.GetServiceInfo()
	if len(afterServices) != len(beforeServices) {
		t.Fatalf("rejected TUN prepare changed registered runtime state: before=%d after=%d", len(beforeServices), len(afterServices))
	}
	if _, ok := afterServices["active.Sentinel"]; !ok {
		t.Fatal("rejected TUN prepare removed the active sentinel service")
	}
}
