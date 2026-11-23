package bridge

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/xtls/xray-core/app/dispatcher"
	appdns "github.com/xtls/xray-core/app/dns"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/common/geodata"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/routing"
	proxydns "github.com/xtls/xray-core/proxy/dns"
	"github.com/xtls/xray-core/proxy/freedom"
	httpproxy "github.com/xtls/xray-core/proxy/http"
	"github.com/xtls/xray-core/proxy/socks"
	tunproxy "github.com/xtls/xray-core/proxy/tun"
	"github.com/xtls/xray-core/transport/internet"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestValidateRestrictedProfileIsPure(t *testing.T) {
	rootDir := filepath.Join(t.TempDir(), "not-created", "geo")
	initial := GeoRoot{
		ID:        "preflight",
		Directory: rootDir,
		SHA256: map[string][32]byte{
			geodata.DefaultGeoIPDat:   {},
			geodata.DefaultGeoSiteDat: {},
		},
	}
	server := grpc.NewServer()
	defer server.Stop()
	beforeServices := len(server.GetServiceInfo())
	config := &core.Config{App: []*serial.TypedMessage{
		serial.ToTypedMessage(&router.Config{}),
		serial.ToTypedMessage(&appdns.Config{}),
		serial.ToTypedMessage(&dispatcher.Config{}),
		serial.ToTypedMessage(&proxyman.OutboundConfig{}),
	}}

	if err := ValidateRestrictedProfile(config, initial); err != nil {
		t.Fatal(err)
	}
	if got := len(server.GetServiceInfo()); got != beforeServices {
		t.Fatalf("pure prepare registered services: before=%d after=%d", beforeServices, got)
	}
	if _, err := os.Stat(rootDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("pure prepare accessed or created the asset root: %v", err)
	}

	first := ValidateRestrictedProfile(&core.Config{}, initial)
	second := ValidateRestrictedProfile(&core.Config{}, initial)
	if status.Code(first) != codes.FailedPrecondition || status.Code(first) != status.Code(second) || first.Error() != second.Error() {
		t.Fatalf("profile rejection is not deterministic: first=%v second=%v", first, second)
	}
	incomplete := ValidateRestrictedProfile(&core.Config{App: config.App[:3]}, initial)
	if status.Code(incomplete) != codes.FailedPrecondition {
		t.Fatalf("incomplete profile accepted: %v", incomplete)
	}
	duplicate := &core.Config{App: append(append([]*serial.TypedMessage(nil), config.App...), config.App[0])}
	if err := ValidateRestrictedProfile(duplicate, initial); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("ambiguous duplicate feature accepted: %v", err)
	}
}

func TestRegisterRuntimeRepeatsPrepareBeforeAssetPreflight(t *testing.T) {
	rootDir := filepath.Join(t.TempDir(), "missing", "geo")
	initial := GeoRoot{
		ID:        "missing-assets",
		Directory: rootDir,
		SHA256: map[string][32]byte{
			geodata.DefaultGeoIPDat:   {},
			geodata.DefaultGeoSiteDat: {},
		},
	}
	config := &core.Config{App: []*serial.TypedMessage{
		serial.ToTypedMessage(&router.Config{}),
		serial.ToTypedMessage(&appdns.Config{}),
		serial.ToTypedMessage(&dispatcher.Config{}),
		serial.ToTypedMessage(&proxyman.OutboundConfig{}),
	}}
	server := grpc.NewServer()
	defer server.Stop()

	if err := ValidateRestrictedProfile(config, initial); err != nil {
		t.Fatalf("pure profile validation should not require files: %v", err)
	}
	_, _, err := RegisterRuntime(server, config, initial, func(context.Context) bool { return true })
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("missing asset preflight should fail before startup, got %v", err)
	}
	if len(server.GetServiceInfo()) != 0 {
		t.Fatal("failed asset preflight registered a service")
	}
	if _, statErr := os.Stat(rootDir); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("asset preflight created the missing root: %v", statErr)
	}
}

func TestValidateRestrictedProfileRejectsAmbiguousGeoMetadata(t *testing.T) {
	config := &core.Config{App: []*serial.TypedMessage{
		serial.ToTypedMessage(&router.Config{}),
		serial.ToTypedMessage(&appdns.Config{}),
		serial.ToTypedMessage(&dispatcher.Config{}),
		serial.ToTypedMessage(&proxyman.OutboundConfig{}),
	}}
	initial := GeoRoot{
		ID:        "geo",
		Directory: filepath.Join(string(filepath.Separator), "tmp", "geo"),
		SHA256: map[string][32]byte{
			geodata.DefaultGeoIPDat:   {},
			geodata.DefaultGeoSiteDat: {},
			"../outside.dat":          {},
		},
	}
	if err := ValidateRestrictedProfile(config, initial); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("ambiguous inventory path accepted: %v", err)
	}
}

func TestValidateRestrictedProfileAllowsWhitelistedInboundsAndRouteOutbounds(t *testing.T) {
	config := profileTestConfig()
	sniffing := &proxyman.SniffingConfig{Enabled: true, RouteOnly: true, DestinationOverride: []string{"http", "tls"}}
	receiver := func(listen *xnet.IPOrDomain) *serial.TypedMessage {
		return serial.ToTypedMessage(&proxyman.ReceiverConfig{Listen: listen, SniffingSettings: sniffing})
	}
	config.Inbound = []*core.InboundHandlerConfig{
		{Tag: "socks", ReceiverSettings: receiver(loopbackAddress([]byte{127, 0, 0, 1})), ProxySettings: serial.ToTypedMessage(&socks.ServerConfig{})},
		{Tag: "http", ReceiverSettings: receiver(loopbackAddress([]byte{127, 0, 0, 1})), ProxySettings: serial.ToTypedMessage(&httpproxy.ServerConfig{})},
		{Tag: "tun", ReceiverSettings: receiver(nil), ProxySettings: serial.ToTypedMessage(&tunproxy.Config{})},
	}
	config.Outbound = []*core.OutboundHandlerConfig{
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
				proxySettings = serial.ToTypedMessage(&tunproxy.Config{})
			default:
				t.Fatalf("unknown test inbound %q", test.proxyType)
			}
			config.Inbound = []*core.InboundHandlerConfig{{
				Tag:              "in",
				ReceiverSettings: serial.ToTypedMessage(&proxyman.ReceiverConfig{Listen: listen, SniffingSettings: test.sniffing}),
				ProxySettings:    proxySettings,
			}}
			config.Outbound = []*core.OutboundHandlerConfig{{
				Tag:           "direct",
				ProxySettings: serial.ToTypedMessage(&freedom.Config{}),
			}}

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

func TestValidateRestrictedProfileAllowsExplicitFinalMaskTypes(t *testing.T) {
	cases := []struct {
		name string
		tcp  bool
	}{
		{finalMaskTCPFragment, true},
		{finalMaskTCPSudoku, true},
		{finalMaskTCPXMC, true},
		{finalMaskUDPMKCPAES128GCM, false},
		{finalMaskUDPMKCPHeader, false},
		{finalMaskUDPMKCPOriginal, false},
		{finalMaskUDPNoise, false},
		{finalMaskUDPSalamander, false},
		{finalMaskUDPSalamanderG, false},
		{finalMaskUDPSudoku, false},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			mask := &serial.TypedMessage{Type: test.name}
			stream := &internet.StreamConfig{}
			if test.tcp {
				stream.Tcpmasks = []*serial.TypedMessage{mask}
			} else {
				stream.Udpmasks = []*serial.TypedMessage{mask}
			}
			config := profileTestConfig()
			config.Outbound = []*core.OutboundHandlerConfig{{
				Tag:           "direct",
				ProxySettings: serial.ToTypedMessage(&freedom.Config{}),
				SenderSettings: serial.ToTypedMessage(&proxyman.SenderConfig{
					StreamSettings: stream,
				}),
			}}
			if err := ValidateRestrictedProfile(config, testGeoRoot(t)); err != nil {
				t.Fatalf("explicit FinalMask type rejected during prepare: %v", err)
			}

			runtimeConfig := &core.Config{
				App:      config.App,
				Outbound: config.Outbound,
			}
			instance, err := core.New(runtimeConfig)
			if err != nil {
				t.Fatalf("fixed Xray core rejected prepared FinalMask type: %v", err)
			}
			defer instance.Close()
			profileRouter, ok := instance.GetFeature(routing.RouterType()).(*router.Router)
			if !ok {
				t.Fatal("fixed Xray core did not create its RouteView router")
			}
			outboundManager, ok := instance.GetFeature(outbound.ManagerType()).(outbound.Manager)
			if !ok {
				t.Fatal("fixed Xray core did not create its outbound manager")
			}
			handler := outboundManager.GetHandler("direct")
			if handler == nil {
				t.Fatal("fixed Xray core did not create the direct outbound")
			}
			senderInstance, err := handler.SenderSettings().GetInstance()
			if err != nil {
				t.Fatal(err)
			}
			sender, ok := senderInstance.(*proxyman.SenderConfig)
			if !ok {
				t.Fatalf("unexpected sender settings type %T", senderInstance)
			}
			actualMasks := sender.GetStreamSettings().GetTcpmasks()
			if !test.tcp {
				actualMasks = sender.GetStreamSettings().GetUdpmasks()
			}
			if len(actualMasks) != 1 || actualMasks[0].GetType() != test.name {
				t.Fatalf("runtime outbound lost FinalMask %q: %#v", test.name, actualMasks)
			}
			ctx, release, err := profileRouter.PinDispatchContext(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			scope, ok := routing.DispatchScopeFrom(ctx).(interface {
				Epoch() uint64
				OutboundHandler(string) outbound.Handler
			})
			if !ok || scope.OutboundHandler("direct") != handler {
				release()
				t.Fatal("initial RouteView did not bind the prepared FinalMask outbound")
			}
			epoch := scope.Epoch()
			release()
			if err := profileRouter.ReplaceRoutes(epoch, &router.Config{}, nil); err != nil {
				t.Fatal(err)
			}
			ctx, release, err = profileRouter.PinDispatchContext(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			defer release()
			scope, ok = routing.DispatchScopeFrom(ctx).(interface {
				Epoch() uint64
				OutboundHandler(string) outbound.Handler
			})
			if !ok || scope.Epoch() != epoch+1 || scope.OutboundHandler("direct") != handler {
				t.Fatal("hot route update changed the prepared FinalMask outbound binding")
			}
		})
	}
}

func TestValidateRestrictedProfileRejectsUnmanagedInboundAndDNSWithoutMutation(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*core.Config)
	}{
		{
			name: "dokodemo-door",
			mutate: func(config *core.Config) {
				config.Inbound = []*core.InboundHandlerConfig{{
					Tag: "unsupported",
					ReceiverSettings: serial.ToTypedMessage(&proxyman.ReceiverConfig{
						SniffingSettings: &proxyman.SniffingConfig{Enabled: true, DestinationOverride: []string{"http"}},
					}),
					ProxySettings: &serial.TypedMessage{Type: "xray.proxy.dokodemo.Config"},
				}}
			},
		},
		{
			name: "vless",
			mutate: func(config *core.Config) {
				config.Inbound = []*core.InboundHandlerConfig{{
					Tag: "unsupported",
					ReceiverSettings: serial.ToTypedMessage(&proxyman.ReceiverConfig{
						SniffingSettings: &proxyman.SniffingConfig{Enabled: true, DestinationOverride: []string{"tls"}},
					}),
					ProxySettings: &serial.TypedMessage{Type: "xray.proxy.vless.inbound.Config"},
				}}
			},
		},
		{
			name: "unknown-inbound",
			mutate: func(config *core.Config) {
				config.Inbound = []*core.InboundHandlerConfig{{
					Tag: "unsupported",
					ReceiverSettings: serial.ToTypedMessage(&proxyman.ReceiverConfig{
						SniffingSettings: &proxyman.SniffingConfig{Enabled: true, DestinationOverride: []string{"http"}},
					}),
					ProxySettings: &serial.TypedMessage{Type: "xray.proxy.unregistered.Config"},
				}}
			},
		},
		{
			name: "remote-proxy-dns",
			mutate: func(config *core.Config) {
				config.Outbound = []*core.OutboundHandlerConfig{{
					Tag: "dns",
					ProxySettings: serial.ToTypedMessage(&proxydns.Config{
						RewriteServer: &xnet.Endpoint{
							Address: &xnet.IPOrDomain{Address: &xnet.IPOrDomain_Domain{Domain: "dns.example"}},
						},
					}),
				}}
			},
		},
		{
			name: "remote-app-dns-udp",
			mutate: func(config *core.Config) {
				config.App[1] = serial.ToTypedMessage(&appdns.Config{NameServer: []*appdns.NameServer{{
					Address: &xnet.Endpoint{
						Network: xnet.Network_UDP,
						Address: &xnet.IPOrDomain{Address: &xnet.IPOrDomain_Ip{Ip: []byte{8, 8, 8, 8}}},
						Port:    53,
					},
				}}})
			},
		},
		{
			name: "remote-app-dns-doh",
			mutate: func(config *core.Config) {
				config.App[1] = serial.ToTypedMessage(&appdns.Config{NameServer: []*appdns.NameServer{{
					Address: &xnet.Endpoint{
						Network: xnet.Network_TCP,
						Address: &xnet.IPOrDomain{Address: &xnet.IPOrDomain_Domain{Domain: "dns.example"}},
						Port:    443,
					},
				}}})
			},
		},
		{
			name: "remote-app-dns-dot",
			mutate: func(config *core.Config) {
				config.App[1] = serial.ToTypedMessage(&appdns.Config{NameServer: []*appdns.NameServer{{
					Address: &xnet.Endpoint{
						Network: xnet.Network_TCP,
						Address: &xnet.IPOrDomain{Address: &xnet.IPOrDomain_Domain{Domain: "dns.example"}},
						Port:    853,
					},
				}}})
			},
		},
		{
			name: "fakedns-feature",
			mutate: func(config *core.Config) {
				config.App = append(config.App, &serial.TypedMessage{Type: "xray.app.dns.fakedns.FakeDnsPool"})
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			config := profileTestConfig()
			test.mutate(config)
			server := grpc.NewServer()
			defer server.Stop()
			beforeServices := len(server.GetServiceInfo())
			err := ValidateRestrictedProfile(config, testGeoRoot(t))
			if status.Code(err) != codes.FailedPrecondition {
				t.Fatalf("unsupported profile variant was not rejected: %v", err)
			}
			if got := len(server.GetServiceInfo()); got != beforeServices {
				t.Fatalf("rejected prepare changed registered runtime state: before=%d after=%d", beforeServices, got)
			}
		})
	}
}

func TestRegisterRuntimeRejectsUnmanagedFinalMasksWithoutMutation(t *testing.T) {
	tests := []struct {
		name string
		tcp  bool
	}{
		{name: "xray.transport.internet.finalmask.header.custom.TCPConfig", tcp: true},
		{name: "xray.transport.internet.finalmask.future.NewMask", tcp: true},
		{name: "xray.transport.internet.finalmask.filter.Config", tcp: true},
		{name: "xray.transport.internet.finalmask.xdns.Config"},
		{name: "xray.transport.internet.finalmask.realm.Config"},
		{name: "xray.transport.internet.finalmask.udphop.Config"},
		{name: "xray.transport.internet.finalmask.xicmp.Config"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			config := profileTestConfig()
			stream := &internet.StreamConfig{}
			mask := &serial.TypedMessage{Type: test.name}
			if test.tcp {
				stream.Tcpmasks = []*serial.TypedMessage{mask}
			} else {
				stream.Udpmasks = []*serial.TypedMessage{mask}
			}
			config.Outbound = []*core.OutboundHandlerConfig{{
				Tag:           "direct",
				ProxySettings: serial.ToTypedMessage(&freedom.Config{}),
				SenderSettings: serial.ToTypedMessage(&proxyman.SenderConfig{
					StreamSettings: stream,
				}),
			}}

			server := grpc.NewServer()
			defer server.Stop()
			server.RegisterService(&grpc.ServiceDesc{
				ServiceName: "active.Sentinel",
				HandlerType: (*interface{})(nil),
			}, struct{}{})
			beforeServices := server.GetServiceInfo()
			_, _, err := RegisterRuntime(server, config, testGeoRoot(t), func(context.Context) bool { return true })
			if status.Code(err) != codes.FailedPrecondition {
				t.Fatalf("unmanaged FinalMask type was not rejected during prepare: %v", err)
			}
			afterServices := server.GetServiceInfo()
			if len(afterServices) != len(beforeServices) {
				t.Fatalf("rejected prepare changed registered runtime state: before=%d after=%d", len(beforeServices), len(afterServices))
			}
			if _, ok := afterServices["active.Sentinel"]; !ok {
				t.Fatal("rejected prepare removed the active sentinel service")
			}
		})
	}
}

func profileTestConfig() *core.Config {
	return &core.Config{App: []*serial.TypedMessage{
		serial.ToTypedMessage(&router.Config{}),
		serial.ToTypedMessage(&appdns.Config{}),
		serial.ToTypedMessage(&dispatcher.Config{}),
		serial.ToTypedMessage(&proxyman.OutboundConfig{}),
	}}
}

func testGeoRoot(t *testing.T) GeoRoot {
	t.Helper()
	return GeoRoot{
		ID:        "profile-test",
		Directory: filepath.Join(string(filepath.Separator), "tmp", "profile-test"),
		SHA256: map[string][32]byte{
			geodata.DefaultGeoIPDat:   {},
			geodata.DefaultGeoSiteDat: {},
		},
	}
}

func loopbackAddress(ip []byte) *xnet.IPOrDomain {
	return &xnet.IPOrDomain{Address: &xnet.IPOrDomain_Ip{Ip: ip}}
}
