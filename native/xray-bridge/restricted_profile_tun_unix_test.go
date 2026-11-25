//go:build !windows

package bridge

import (
	"testing"

	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/common/geodata"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	proxydns "github.com/xtls/xray-core/proxy/dns"
	"github.com/xtls/xray-core/proxy/freedom"
	httpproxy "github.com/xtls/xray-core/proxy/http"
	"github.com/xtls/xray-core/proxy/socks"
	"github.com/xtls/xray-core/proxy/tun"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestValidateRestrictedProfileAllowsWhitelistedInboundsAndRouteOutbounds(t *testing.T) {
	config := profileTestConfig()
	sniffing := &proxyman.SniffingConfig{Enabled: true, RouteOnly: true, DestinationOverride: []string{"http", "tls"}}
	receiver := func(listen *xnet.IPOrDomain) *serial.TypedMessage {
		return serial.ToTypedMessage(&proxyman.ReceiverConfig{Listen: listen, SniffingSettings: sniffing})
	}
	config.Inbound = []*core.InboundHandlerConfig{
		{Tag: "socks", ReceiverSettings: receiver(loopbackAddress([]byte{127, 0, 0, 1})), ProxySettings: serial.ToTypedMessage(&socks.ServerConfig{})},
		{Tag: "http", ReceiverSettings: receiver(loopbackAddress([]byte{127, 0, 0, 1})), ProxySettings: serial.ToTypedMessage(&httpproxy.ServerConfig{})},
		{Tag: "tun", ReceiverSettings: receiver(nil), ProxySettings: serial.ToTypedMessage(&tun.Config{})},
	}
	config.Outbound = []*core.OutboundHandlerConfig{
		profileTestReject(),
		{Tag: "direct", ProxySettings: serial.ToTypedMessage(&freedom.Config{})},
		{
			Tag: "dns",
			ProxySettings: serial.ToTypedMessage(&proxydns.Config{Rule: []*proxydns.DNSRuleConfig{
				{Action: proxydns.RuleAction_Hijack, Domain: []*geodata.DomainRule{{
					Value: &geodata.DomainRule_Custom{Custom: &geodata.Domain{Type: geodata.Domain_Full, Value: "view.example"}},
				}}},
			}}),
		},
	}
	if err := ValidateRestrictedProfile(config, testGeoRoot(t)); err != nil {
		t.Fatalf("whitelisted profile rejected: %v", err)
	}
}

func TestValidateRestrictedProfileSniffingRequirements(t *testing.T) {
	tests := []struct {
		name        string
		proxyType   string
		sniffing    *proxyman.SniffingConfig
		wantFailure bool
	}{
		{name: "socks-disabled", proxyType: profileInboundSocks},
		{name: "http-disabled", proxyType: profileInboundHTTP, sniffing: &proxyman.SniffingConfig{}},
		{name: "tun-disabled", proxyType: profileInboundTUN, wantFailure: true},
		{name: "socks-route-only", proxyType: profileInboundSocks, sniffing: &proxyman.SniffingConfig{Enabled: true, RouteOnly: true, DestinationOverride: []string{"tls"}}},
		{name: "socks-route-only-false", proxyType: profileInboundSocks, sniffing: &proxyman.SniffingConfig{Enabled: true, DestinationOverride: []string{"tls"}}, wantFailure: true},
		{name: "tun-route-only-false", proxyType: profileInboundTUN, sniffing: &proxyman.SniffingConfig{Enabled: true, DestinationOverride: []string{"tls"}}, wantFailure: true},
		{name: "enabled-empty-override", proxyType: profileInboundHTTP, sniffing: &proxyman.SniffingConfig{Enabled: true, RouteOnly: true}, wantFailure: true},
		{name: "fakedns-override", proxyType: profileInboundSocks, sniffing: &proxyman.SniffingConfig{Enabled: true, RouteOnly: true, DestinationOverride: []string{"fakedns"}}, wantFailure: true},
		{name: "sniffing-exclusions", proxyType: profileInboundHTTP, sniffing: &proxyman.SniffingConfig{Enabled: true, RouteOnly: true, DestinationOverride: []string{"http"}, DomainsExcluded: []*geodata.DomainRule{{Value: &geodata.DomainRule_Custom{Custom: &geodata.Domain{Type: geodata.Domain_Full, Value: "excluded.example"}}}}}, wantFailure: true},
		{name: "sniffing-ip-exclusions", proxyType: profileInboundSocks, sniffing: &proxyman.SniffingConfig{Enabled: true, RouteOnly: true, DestinationOverride: []string{"tls"}, IpsExcluded: []*geodata.IPRule{{}}}, wantFailure: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			config := profileTestConfig()
			var proxySettings *serial.TypedMessage
			var listen *xnet.IPOrDomain
			switch test.proxyType {
			case profileInboundSocks:
				proxySettings = serial.ToTypedMessage(&socks.ServerConfig{})
				listen = loopbackAddress([]byte{127, 0, 0, 1})
			case profileInboundHTTP:
				proxySettings = serial.ToTypedMessage(&httpproxy.ServerConfig{})
				listen = loopbackAddress([]byte{127, 0, 0, 1})
			case profileInboundTUN:
				proxySettings = serial.ToTypedMessage(&tun.Config{})
			default:
				t.Fatalf("unknown test inbound %q", test.proxyType)
			}
			config.Inbound = []*core.InboundHandlerConfig{{
				Tag:              "in",
				ReceiverSettings: serial.ToTypedMessage(&proxyman.ReceiverConfig{Listen: listen, SniffingSettings: test.sniffing}),
				ProxySettings:    proxySettings,
			}}
			config.Outbound = append([]*core.OutboundHandlerConfig{profileTestReject()}, &core.OutboundHandlerConfig{
				Tag:           "direct",
				ProxySettings: serial.ToTypedMessage(&freedom.Config{}),
			})

			err := ValidateRestrictedProfile(config, testGeoRoot(t))
			if test.wantFailure {
				if status.Code(err) != codes.FailedPrecondition {
					t.Fatalf("unsupported sniffing settings were not rejected during prepare: %v", err)
				}
			} else if err != nil {
				t.Fatalf("allowed sniffing settings rejected during prepare: %v", err)
			}
		})
	}
}
