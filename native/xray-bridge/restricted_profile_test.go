package bridge

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/dispatcher"
	appdns "github.com/xtls/xray-core/app/dns"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/geodata"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/proxy/blackhole"
	proxydns "github.com/xtls/xray-core/proxy/dns"
	"github.com/xtls/xray-core/proxy/freedom"
	httpproxy "github.com/xtls/xray-core/proxy/http"
	"github.com/xtls/xray-core/proxy/socks"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/finalmask/fragment"
	"github.com/xtls/xray-core/transport/internet/finalmask/xmc"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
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
	}, Outbound: profileTestOutbounds()}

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
	}, Outbound: profileTestOutbounds()}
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

func TestValidateRestrictedProfileRejectsSocketSettings(t *testing.T) {
	tests := []struct {
		name   string
		socket *internet.SocketConfig
	}{
		{name: "nil-regression"},
		{name: "dialer-proxy", socket: &internet.SocketConfig{DialerProxy: "other"}},
		{name: "domain-strategy", socket: &internet.SocketConfig{DomainStrategy: internet.DomainStrategy_USE_IP}},
		{name: "address-port-strategy", socket: &internet.SocketConfig{AddressPortStrategy: internet.AddressPortStrategy_SrvAddressOnly}},
		{name: "custom-sockopt", socket: &internet.SocketConfig{CustomSockopt: []*internet.CustomSockopt{{System: "linux", Network: "tcp", Level: "SOL_SOCKET", Opt: "SO_MARK", Value: "1", Type: "int"}}}},
		{name: "interface-mark-tproxy-happy-eyeballs", socket: &internet.SocketConfig{
			Interface: "lo", Mark: 1, Tproxy: internet.SocketConfig_TProxy,
			Penetrate: true, HappyEyeballs: &internet.HappyEyeballsConfig{TryDelayMs: 1, MaxConcurrentTry: 2},
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			config := profileTestConfig()
			config.Outbound = append(config.Outbound, &core.OutboundHandlerConfig{
				Tag: "direct", ProxySettings: serial.ToTypedMessage(&freedom.Config{}),
				SenderSettings: serial.ToTypedMessage(&proxyman.SenderConfig{
					StreamSettings: &internet.StreamConfig{SocketSettings: test.socket},
				}),
			})
			before := proto.Clone(config)
			err := ValidateRestrictedProfile(config, testGeoRoot(t))
			if test.socket == nil {
				if err != nil {
					t.Fatalf("nil socket settings should remain supported: %v", err)
				}
			} else if status.Code(err) != codes.FailedPrecondition {
				t.Fatalf("socket settings were not rejected during prepare: %v", err)
			}
			if !proto.Equal(config, before) {
				t.Fatal("prepare mutated the caller's protobuf configuration")
			}
		})
	}
}

func TestPrepareProfileOutboundsDerivesXMCKeysWithoutMutatingInput(t *testing.T) {
	raw, err := proto.Marshal(&xmc.Config{
		Password: "test-password",
		Profiles: []*xmc.Profile{{Username: "test-user", Uuid: []byte{1}, TexturesValue: "value", TexturesSignature: "signature"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	configs := []*core.OutboundHandlerConfig{
		profileTestReject(),
		{
			Tag:           "node/xmc",
			ProxySettings: serial.ToTypedMessage(&freedom.Config{}),
			SenderSettings: serial.ToTypedMessage(&proxyman.SenderConfig{
				StreamSettings: &internet.StreamConfig{Tcpmasks: []*serial.TypedMessage{{Type: finalMaskTCPXMC, Value: raw}}},
			}),
		},
	}
	before := proto.CloneOf(&core.Config{Outbound: configs})
	prepared, err := prepareProfileOutbounds(configs)
	if err != nil {
		t.Fatal(err)
	}
	if !proto.Equal(&core.Config{Outbound: configs}, before) {
		t.Fatal("outbound preparation mutated the caller's protobuf")
	}
	senderMessage, err := prepared[1].GetSenderSettings().GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	sender := senderMessage.(*proxyman.SenderConfig)
	var got xmc.Config
	if err := proto.Unmarshal(sender.GetStreamSettings().GetTcpmasks()[0].GetValue(), &got); err != nil {
		t.Fatal(err)
	}
	key, err := xmc.DeriveRSAKey("test-password")
	if err != nil {
		t.Fatal(err)
	}
	wantPublic, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.GetRsaPrivateKey(), x509.MarshalPKCS1PrivateKey(key)) ||
		!bytes.Equal(got.GetRsaPublicKey(), wantPublic) {
		t.Fatal("bridge-derived XMC RSA keys do not match the password-derived key")
	}
}

func TestStartupAndTransactionOutboundPreparationAreEquivalent(t *testing.T) {
	raw, err := proto.Marshal(&xmc.Config{
		Password: "test-password",
		Profiles: []*xmc.Profile{{Username: "test-user", Uuid: []byte{1}, TexturesValue: "value", TexturesSignature: "signature"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	config := profileTestConfig()
	config.Outbound = []*core.OutboundHandlerConfig{
		profileTestReject(),
		{
			Tag:           "node/xmc",
			ProxySettings: serial.ToTypedMessage(&freedom.Config{}),
			SenderSettings: serial.ToTypedMessage(&proxyman.SenderConfig{
				StreamSettings: &internet.StreamConfig{Tcpmasks: []*serial.TypedMessage{{Type: finalMaskTCPXMC, Value: raw}}},
			}),
		},
	}
	before := proto.CloneOf(config)

	server := grpc.NewServer()
	defer server.Stop()
	runtime, stop, err := RegisterRuntime(server, config, lifecycleGeoRoot(t, "outbound-equivalence", "equivalence.example", 3),
		func(context.Context) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := stop(); err != nil {
			t.Errorf("stop runtime: %v", err)
		}
	}()
	if !proto.Equal(config, before) {
		t.Fatal("startup preparation mutated the caller's configuration")
	}

	startupPrivateKey, startupPublicKey := readXMCOutboundKeys(t, runtime.router)
	if len(startupPrivateKey) == 0 || len(startupPublicKey) == 0 {
		t.Fatal("startup XMC handler has empty derived RSA key bytes")
	}
	state, err := runtime.QueryState(context.Background(), &QueryStateRequest{})
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := runtime.ReplaceRoutingAndOutbounds(context.Background(), &ReplaceRoutingAndOutboundsRequest{
		Header:       &OpHeader{OperationId: "equivalent-xmc", InstanceId: state.GetInstanceId(), ExpectedEpoch: state.GetEpoch()},
		Outbounds:    config.GetOutbound(),
		RouterConfig: serial.ToTypedMessage(&router.Config{}),
	})
	if err != nil {
		t.Fatal(err)
	}
	if receipt.GetEpoch() != state.GetEpoch()+1 {
		t.Fatalf("outbound transaction epoch=%d, want %d", receipt.GetEpoch(), state.GetEpoch()+1)
	}
	transactionPrivateKey, transactionPublicKey := readXMCOutboundKeys(t, runtime.router)
	if len(transactionPrivateKey) == 0 || len(transactionPublicKey) == 0 {
		t.Fatal("transaction XMC handler has empty derived RSA key bytes")
	}
	if !bytes.Equal(startupPrivateKey, transactionPrivateKey) || !bytes.Equal(startupPublicKey, transactionPublicKey) {
		t.Fatal("startup and transaction XMC RSA key bytes differ")
	}
	if !proto.Equal(config, before) {
		t.Fatal("startup or transaction preparation mutated the caller's configuration")
	}
}

func readXMCOutboundKeys(t *testing.T, r *router.Router) ([]byte, []byte) {
	t.Helper()
	var privateKey, publicKey []byte
	err := r.WithRouteSnapshot(func(_, _ uint64, _ string, handlers []outbound.Handler) error {
		for _, handler := range handlers {
			if handler.Tag() != "node/xmc" {
				continue
			}
			senderSettings := handler.SenderSettings()
			if senderSettings == nil {
				return errors.New("node/xmc has no sender settings")
			}
			senderMessage, err := senderSettings.GetInstance()
			if err != nil {
				return fmt.Errorf("decode node/xmc sender settings: %w", err)
			}
			sender, ok := senderMessage.(*proxyman.SenderConfig)
			if !ok || sender.GetStreamSettings() == nil {
				return errors.New("node/xmc sender settings have no stream configuration")
			}
			for _, mask := range sender.GetStreamSettings().GetTcpmasks() {
				if mask == nil || mask.GetType() != finalMaskTCPXMC {
					continue
				}
				var config xmc.Config
				if err := proto.Unmarshal(mask.GetValue(), &config); err != nil {
					return fmt.Errorf("decode node/xmc FinalMask: %w", err)
				}
				privateKey = bytes.Clone(config.GetRsaPrivateKey())
				publicKey = bytes.Clone(config.GetRsaPublicKey())
				return nil
			}
			return errors.New("node/xmc has no XMC FinalMask")
		}
		return errors.New("node/xmc is absent from route view")
	})
	if err != nil {
		t.Fatal(err)
	}
	return privateKey, publicKey
}

func TestPrepareProfileOutboundsRejectsSuppliedXMCRSAFields(t *testing.T) {
	for _, field := range []protowire.Number{8, 9} {
		t.Run(fmt.Sprintf("field-%d", field), func(t *testing.T) {
			raw, err := proto.Marshal(&xmc.Config{
				Password: "test-password",
				Profiles: []*xmc.Profile{{Username: "test-user", Uuid: []byte{1}, TexturesValue: "value", TexturesSignature: "signature"}},
			})
			if err != nil {
				t.Fatal(err)
			}
			raw = protowire.AppendTag(raw, field, protowire.BytesType)
			raw = protowire.AppendBytes(raw, nil)
			configs := []*core.OutboundHandlerConfig{
				profileTestReject(),
				{
					Tag:           "node/xmc",
					ProxySettings: serial.ToTypedMessage(&freedom.Config{}),
					SenderSettings: serial.ToTypedMessage(&proxyman.SenderConfig{
						StreamSettings: &internet.StreamConfig{Tcpmasks: []*serial.TypedMessage{{Type: finalMaskTCPXMC, Value: raw}}},
					}),
				},
			}
			if _, err := prepareProfileOutbounds(configs); status.Code(err) != codes.InvalidArgument {
				t.Fatalf("caller-supplied XMC RSA field %d was accepted: %v", field, err)
			}
		})
	}
}

func TestPrepareProfileOutboundsRejectsEnabledMux(t *testing.T) {
	configs := []*core.OutboundHandlerConfig{
		profileTestReject(),
		{
			Tag:           "node/mux",
			ProxySettings: serial.ToTypedMessage(&freedom.Config{}),
			SenderSettings: serial.ToTypedMessage(&proxyman.SenderConfig{
				MultiplexSettings: &proxyman.MultiplexingConfig{Enabled: true},
			}),
		},
	}
	if _, err := prepareProfileOutbounds(configs); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("mux.enabled=true was accepted: %v", err)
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
		Directory: filepath.Join(t.TempDir(), "geo"),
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

func TestValidateRestrictedProfileAllowsLoopbackInboundsAndRouteOutbounds(t *testing.T) {
	config := profileTestConfig()
	sniffing := &proxyman.SniffingConfig{Enabled: true, RouteOnly: true, DestinationOverride: []string{"http", "tls"}}
	receiver := func(listen *xnet.IPOrDomain) *serial.TypedMessage {
		return serial.ToTypedMessage(&proxyman.ReceiverConfig{Listen: listen, SniffingSettings: sniffing})
	}
	config.Inbound = []*core.InboundHandlerConfig{
		{Tag: "socks", ReceiverSettings: receiver(loopbackAddress([]byte{127, 0, 0, 1})), ProxySettings: serial.ToTypedMessage(&socks.ServerConfig{})},
		{Tag: "http", ReceiverSettings: receiver(loopbackAddress([]byte{127, 0, 0, 1})), ProxySettings: serial.ToTypedMessage(&httpproxy.ServerConfig{})},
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

func TestValidateProfileInboundsRejectsSocketSettings(t *testing.T) {
	tests := []struct {
		name        string
		socket      *internet.SocketConfig
		wantFailure bool
	}{
		{name: "nil socket settings"},
		{name: "mark", socket: &internet.SocketConfig{Mark: 1}, wantFailure: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			config := profileTestConfig()
			config.Inbound = []*core.InboundHandlerConfig{{
				Tag: "socks",
				ReceiverSettings: serial.ToTypedMessage(&proxyman.ReceiverConfig{
					Listen: loopbackAddress([]byte{127, 0, 0, 1}),
					StreamSettings: &internet.StreamConfig{
						SocketSettings: test.socket,
					},
				}),
				ProxySettings: serial.ToTypedMessage(&socks.ServerConfig{}),
			}}
			err := ValidateRestrictedProfile(config, testGeoRoot(t))
			if test.wantFailure && status.Code(err) != codes.FailedPrecondition {
				t.Fatalf("socket settings were not rejected during prepare: %v", err)
			}
			if !test.wantFailure && err != nil {
				t.Fatalf("nil socket settings should remain supported: %v", err)
			}
		})
	}
}

func TestValidateProfileRoutesRejectsScriptsAndFallbackTags(t *testing.T) {
	tests := []struct {
		name   string
		config *router.Config
	}{
		{
			name:   "router script",
			config: &router.Config{Script: "function HandleRoute() return 'unsafe' end"},
		},
		{
			name: "fallback tag",
			config: &router.Config{BalancingRule: []*router.BalancingRule{{
				Tag: "pool", FallbackTag: "node/missing",
			}}},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := validateProfileRoutes(test.config, false); status.Code(err) != codes.InvalidArgument {
				t.Fatalf("configuration was not rejected as invalid: %v", err)
			}
		})
	}
}

func TestValidateRestrictedProfileDefaultReject(t *testing.T) {
	tests := []struct {
		name      string
		outbounds []*core.OutboundHandlerConfig
		allowed   bool
	}{
		{name: "missing"},
		{name: "freedom-first", outbounds: []*core.OutboundHandlerConfig{{Tag: "direct", ProxySettings: serial.ToTypedMessage(&freedom.Config{})}, profileTestReject()}},
		{name: "wrong-tag", outbounds: []*core.OutboundHandlerConfig{{Tag: "reject", ProxySettings: serial.ToTypedMessage(&blackhole.Config{})}}},
		{name: "wrong-type", outbounds: []*core.OutboundHandlerConfig{{Tag: "sys/reject", ProxySettings: serial.ToTypedMessage(&freedom.Config{})}}},
		{name: "implicit-none", outbounds: []*core.OutboundHandlerConfig{profileTestReject()}, allowed: true},
		{name: "explicit-none", outbounds: []*core.OutboundHandlerConfig{{Tag: "sys/reject", ProxySettings: serial.ToTypedMessage(&blackhole.Config{Response: &blackhole.Response{Type: "none"}})}}, allowed: true},
		{name: "http-response", outbounds: []*core.OutboundHandlerConfig{{Tag: "sys/reject", ProxySettings: serial.ToTypedMessage(&blackhole.Config{Response: &blackhole.Response{Type: "http"}})}}},
		{name: "custom-data", outbounds: []*core.OutboundHandlerConfig{{Tag: "sys/reject", ProxySettings: serial.ToTypedMessage(&blackhole.Config{Response: &blackhole.Response{Type: "none", CustomResponseData: []byte("data")}})}}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			config := profileTestConfig()
			config.Outbound = test.outbounds
			before := proto.Clone(config)
			err := ValidateRestrictedProfile(config, testGeoRoot(t))
			if (err == nil) != test.allowed {
				t.Fatalf("allowed=%v, error=%v", test.allowed, err)
			}
			if !proto.Equal(config, before) {
				t.Fatal("prepare mutated configuration")
			}
		})
	}
}

func TestDefaultRejectDoesNotDialUnmatchedDestination(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	config := profileTestConfig()
	config.Outbound = append(config.Outbound, &core.OutboundHandlerConfig{
		Tag: "sys/direct", ProxySettings: serial.ToTypedMessage(&freedom.Config{}),
	})
	if err := ValidateRestrictedProfile(config, testGeoRoot(t)); err != nil {
		t.Fatal(err)
	}
	instance, err := core.New(config)
	if err != nil {
		t.Fatal(err)
	}
	defer instance.Close()
	if err := instance.Start(); err != nil {
		t.Fatal(err)
	}
	dispatcher := instance.GetFeature(routing.DispatcherType()).(routing.Dispatcher)
	port := xnet.Port(listener.Addr().(*net.TCPAddr).Port)
	link, err := dispatcher.Dispatch(context.Background(), xnet.TCPDestination(xnet.ParseAddress("127.0.0.1"), port))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		data, err := link.Reader.ReadMultiBuffer()
		buf.ReleaseMulti(data)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("blackhole returned data instead of closing the stream")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("unmatched stream was not rejected")
	}
	tcpListener := listener.(*net.TCPListener)
	if err := tcpListener.SetDeadline(time.Now().Add(300 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	conn, err := tcpListener.Accept()
	if err == nil {
		conn.Close()
		t.Fatal("unmatched stream reached the direct destination")
	}
	if netErr, ok := err.(net.Error); !ok || !netErr.Timeout() {
		t.Fatalf("accept failed unexpectedly: %v", err)
	}
}

func TestValidateRestrictedProfileFragmentRanges(t *testing.T) {
	tests := []struct {
		name       string
		lengthMin  []int64
		lengthMax  []int64
		delayMin   []int64
		delayMax   []int64
		wantFields []string
	}{
		{name: "minimum-and-zero-delay", lengthMin: []int64{1}, lengthMax: []int64{1}, delayMin: []int64{0}, delayMax: []int64{0}},
		{name: "upper-bound", lengthMin: []int64{math.MaxInt32}, lengthMax: []int64{math.MaxInt32}, delayMin: []int64{math.MaxInt32}, delayMax: []int64{math.MaxInt32}},
		{name: "empty-lengths", delayMin: []int64{0}, delayMax: []int64{0}, wantFields: []string{"lengths_min/lengths_max", "index 0", "min=[]", "max=[]"}},
		{name: "mismatched-lengths", lengthMin: []int64{1, 2, 3}, lengthMax: []int64{1, 2}, delayMin: []int64{0}, delayMax: []int64{0}, wantFields: []string{"lengths_min/lengths_max", "index 2", "min=[1 2 3]", "max=[1 2]"}},
		{name: "zero-length", lengthMin: []int64{0}, lengthMax: []int64{0}, delayMin: []int64{0}, delayMax: []int64{0}, wantFields: []string{"lengths_min/lengths_max", "index 0", "min=0", "max=0"}},
		{name: "negative-length", lengthMin: []int64{-1}, lengthMax: []int64{-1}, delayMin: []int64{0}, delayMax: []int64{0}, wantFields: []string{"index 0", "min=-1", "max=-1"}},
		{name: "cross-zero-length", lengthMin: []int64{-1}, lengthMax: []int64{5}, delayMin: []int64{0}, delayMax: []int64{0}, wantFields: []string{"index 0", "min=-1", "max=5"}},
		{name: "reversed-length", lengthMin: []int64{1, 5}, lengthMax: []int64{1, 3}, delayMin: []int64{0}, delayMax: []int64{0}, wantFields: []string{"lengths_min/lengths_max", "index 1", "min=5", "max=3"}},
		{name: "length-overflow", lengthMin: []int64{1}, lengthMax: []int64{math.MaxInt32 + 1}, delayMin: []int64{0}, delayMax: []int64{0}, wantFields: []string{"lengths_min/lengths_max", "index 0", "max=2147483648"}},
		{name: "empty-delays", lengthMin: []int64{1}, lengthMax: []int64{1}, wantFields: []string{"delays_min/delays_max", "index 0", "min=[]", "max=[]"}},
		{name: "mismatched-delays", lengthMin: []int64{1}, lengthMax: []int64{1}, delayMin: []int64{0, 1, 2}, delayMax: []int64{0, 1}, wantFields: []string{"delays_min/delays_max", "index 2", "min=[0 1 2]", "max=[0 1]"}},
		{name: "negative-delay", lengthMin: []int64{1}, lengthMax: []int64{1}, delayMin: []int64{-1}, delayMax: []int64{0}, wantFields: []string{"delays_min/delays_max", "index 0", "min=-1", "max=0"}},
		{name: "reversed-delay", lengthMin: []int64{1}, lengthMax: []int64{1}, delayMin: []int64{5}, delayMax: []int64{3}, wantFields: []string{"delays_min/delays_max", "index 0", "min=5", "max=3"}},
		{name: "delay-overflow", lengthMin: []int64{1}, lengthMax: []int64{1}, delayMin: []int64{0}, delayMax: []int64{math.MaxInt32 + 1}, wantFields: []string{"delays_min/delays_max", "index 0", "max=2147483648"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			mask := &fragment.Config{LengthsMin: test.lengthMin, LengthsMax: test.lengthMax, DelaysMin: test.delayMin, DelaysMax: test.delayMax}
			config := profileTestConfig()
			config.Outbound = append(config.Outbound, &core.OutboundHandlerConfig{
				Tag: "direct", ProxySettings: serial.ToTypedMessage(&freedom.Config{}),
				SenderSettings: serial.ToTypedMessage(&proxyman.SenderConfig{StreamSettings: &internet.StreamConfig{
					Tcpmasks: []*serial.TypedMessage{serial.ToTypedMessage(mask)},
				}}),
			})
			before := proto.Clone(config)
			err := ValidateRestrictedProfile(config, testGeoRoot(t))
			if len(test.wantFields) == 0 {
				if err != nil {
					t.Fatalf("valid fragment rejected: %v", err)
				}
			} else {
				if status.Code(err) != codes.InvalidArgument {
					t.Fatalf("invalid fragment accepted or wrong error: %v", err)
				}
				for _, field := range test.wantFields {
					if !strings.Contains(err.Error(), field) {
						t.Errorf("error %q lacks %q", err, field)
					}
				}
			}
			if !proto.Equal(config, before) {
				t.Fatal("prepare mutated configuration")
			}
		})
	}
}

func TestValidateRestrictedProfileLoopbackSniffingRequirements(t *testing.T) {
	tests := []struct {
		name        string
		proxyType   string
		sniffing    *proxyman.SniffingConfig
		wantFailure bool
	}{
		{name: "socks-disabled", proxyType: profileInboundSocks},
		{name: "http-disabled", proxyType: profileInboundHTTP, sniffing: &proxyman.SniffingConfig{}},
		{name: "socks-route-only", proxyType: profileInboundSocks, sniffing: &proxyman.SniffingConfig{Enabled: true, RouteOnly: true, DestinationOverride: []string{"tls"}}},
		{name: "socks-route-only-false", proxyType: profileInboundSocks, sniffing: &proxyman.SniffingConfig{Enabled: true, DestinationOverride: []string{"tls"}}, wantFailure: true},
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
			if test.name == finalMaskTCPFragment {
				mask = serial.ToTypedMessage(&fragment.Config{LengthsMin: []int64{1}, LengthsMax: []int64{1}, DelaysMin: []int64{0}, DelaysMax: []int64{0}})
			} else if test.name == finalMaskTCPXMC {
				mask = serial.ToTypedMessage(&xmc.Config{
					Password: "test-password",
					Profiles: []*xmc.Profile{{Username: "test-user", Uuid: []byte{1}, TexturesValue: "value", TexturesSignature: "signature"}},
				})
			}
			stream := &internet.StreamConfig{}
			if test.tcp {
				stream.Tcpmasks = []*serial.TypedMessage{mask}
			} else {
				stream.Udpmasks = []*serial.TypedMessage{mask}
			}
			config := profileTestConfig()
			config.Outbound = append([]*core.OutboundHandlerConfig{profileTestReject()}, &core.OutboundHandlerConfig{
				Tag:           "direct",
				ProxySettings: serial.ToTypedMessage(&freedom.Config{}),
				SenderSettings: serial.ToTypedMessage(&proxyman.SenderConfig{
					StreamSettings: stream,
				}),
			})
			if err := ValidateRestrictedProfile(config, testGeoRoot(t)); err != nil {
				t.Fatalf("explicit FinalMask type rejected during prepare: %v", err)
			}

			prepared, err := prepareProfileOutbounds(config.Outbound)
			if err != nil {
				t.Fatal(err)
			}
			runtimeConfig := &core.Config{
				App:      config.App,
				Outbound: prepared,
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
				config.Outbound = append([]*core.OutboundHandlerConfig{profileTestReject()}, &core.OutboundHandlerConfig{
					Tag: "dns",
					ProxySettings: serial.ToTypedMessage(&proxydns.Config{
						RewriteServer: &xnet.Endpoint{
							Address: &xnet.IPOrDomain{Address: &xnet.IPOrDomain_Domain{Domain: "dns.example"}},
						},
					}),
				})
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
		{
			name: "policy-app",
			mutate: func(config *core.Config) {
				config.App = append(config.App, &serial.TypedMessage{Type: "xray.app.policy.Config"})
			},
		},
		{
			name: "stats-app",
			mutate: func(config *core.Config) {
				config.App = append(config.App, &serial.TypedMessage{Type: "xray.app.stats.Config"})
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
			config.Outbound = append([]*core.OutboundHandlerConfig{profileTestReject()}, &core.OutboundHandlerConfig{
				Tag:           "direct",
				ProxySettings: serial.ToTypedMessage(&freedom.Config{}),
				SenderSettings: serial.ToTypedMessage(&proxyman.SenderConfig{
					StreamSettings: stream,
				}),
			})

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
	}, Outbound: profileTestOutbounds()}
}

func profileTestReject() *core.OutboundHandlerConfig {
	return &core.OutboundHandlerConfig{Tag: "sys/reject", ProxySettings: serial.ToTypedMessage(&blackhole.Config{})}
}

func profileTestOutbounds() []*core.OutboundHandlerConfig {
	return []*core.OutboundHandlerConfig{profileTestReject()}
}

func testGeoRoot(t *testing.T) GeoRoot {
	t.Helper()
	return GeoRoot{
		ID:        "profile-test",
		Directory: filepath.Join(t.TempDir(), "profile-test"),
		SHA256: map[string][32]byte{
			geodata.DefaultGeoIPDat:   {},
			geodata.DefaultGeoSiteDat: {},
		},
	}
}

func loopbackAddress(ip []byte) *xnet.IPOrDomain {
	return &xnet.IPOrDomain{Address: &xnet.IPOrDomain_Ip{Ip: ip}}
}
