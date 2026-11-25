package bridge

import (
	"crypto/x509"
	"fmt"
	"io/fs"
	"math"
	stdnet "net"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/xtls/xray-core/app/dispatcher"
	appdns "github.com/xtls/xray-core/app/dns"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy/blackhole"
	proxydns "github.com/xtls/xray-core/proxy/dns"
	"github.com/xtls/xray-core/proxy/freedom"
	httpproxy "github.com/xtls/xray-core/proxy/http"
	"github.com/xtls/xray-core/proxy/socks"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/finalmask"
	"github.com/xtls/xray-core/transport/internet/finalmask/fragment"
	mkcpaes "github.com/xtls/xray-core/transport/internet/finalmask/mkcp/aes128gcm"
	mkcpheader "github.com/xtls/xray-core/transport/internet/finalmask/mkcp/header"
	mkcporiginal "github.com/xtls/xray-core/transport/internet/finalmask/mkcp/original"
	"github.com/xtls/xray-core/transport/internet/finalmask/noise"
	"github.com/xtls/xray-core/transport/internet/finalmask/salamander"
	"github.com/xtls/xray-core/transport/internet/finalmask/sudoku"
	"github.com/xtls/xray-core/transport/internet/finalmask/xmc"
	_ "github.com/xtls/xray-core/transport/internet/tcp"
	_ "github.com/xtls/xray-core/transport/internet/udp"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

const (
	profileInboundSocks   = "xray.proxy.socks.ServerConfig"
	profileInboundHTTP    = "xray.proxy.http.ServerConfig"
	profileInboundTUN     = "xray.proxy.tun.Config"
	profileOutboundFree   = "xray.proxy.freedom.Config"
	profileOutboundDNS    = "xray.proxy.dns.Config"
	profileOutboundReject = "xray.proxy.blackhole.Config"

	finalMaskTCPFragment = "xray.transport.internet.finalmask.fragment.Config"
	finalMaskTCPSudoku   = "xray.transport.internet.finalmask.sudoku.Config"
	finalMaskTCPXMC      = "xray.transport.internet.finalmask.xmc.Config"

	finalMaskUDPMKCPAES128GCM = "xray.transport.internet.finalmask.mkcp.aes128gcm.Config"
	finalMaskUDPMKCPHeader    = "xray.transport.internet.finalmask.mkcp.header.Config"
	finalMaskUDPMKCPOriginal  = "xray.transport.internet.finalmask.mkcp.original.Config"
	finalMaskUDPNoise         = "xray.transport.internet.finalmask.noise.Config"
	finalMaskUDPSalamander    = "xray.transport.internet.finalmask.salamander.Config"
	finalMaskUDPSalamanderG   = "xray.transport.internet.finalmask.salamander.GeckoConfig"
	finalMaskUDPSudoku        = "xray.transport.internet.finalmask.sudoku.Config"
)

var profileTCPFinalMasks = map[string]func() proto.Message{
	finalMaskTCPFragment: func() proto.Message { return new(fragment.Config) },
	finalMaskTCPSudoku:   func() proto.Message { return new(sudoku.Config) },
	finalMaskTCPXMC:      func() proto.Message { return new(xmc.Config) },
}

var profileUDPFinalMasks = map[string]func() proto.Message{
	finalMaskUDPMKCPAES128GCM: func() proto.Message { return new(mkcpaes.Config) },
	finalMaskUDPMKCPHeader:    func() proto.Message { return new(mkcpheader.Config) },
	finalMaskUDPMKCPOriginal:  func() proto.Message { return new(mkcporiginal.Config) },
	finalMaskUDPNoise:         func() proto.Message { return new(noise.Config) },
	finalMaskUDPSalamander:    func() proto.Message { return new(salamander.Config) },
	finalMaskUDPSalamanderG:   func() proto.Message { return new(salamander.GeckoConfig) },
	finalMaskUDPSudoku:        func() proto.Message { return new(sudoku.Config) },
}

// ValidateRestrictedProfile checks the bridge's supported profile without
// reading assets, creating a core, or retaining any resources. Callers must
// keep config and initial immutable for the duration of this call.
func ValidateRestrictedProfile(config *core.Config, initial GeoRoot) error {
	if config == nil {
		return status.Error(codes.InvalidArgument, "core config required")
	}
	if len(config.Extension) != 0 || len(config.ProtoReflect().GetUnknown()) != 0 {
		return status.Error(codes.FailedPrecondition, "isolated Geo profile cannot attest configured extensions")
	}
	types := make(map[string]bool, 4)
	for _, raw := range config.App {
		if raw == nil {
			return status.Error(codes.InvalidArgument, "missing Geo profile feature")
		}
		switch raw.GetType() {
		case "xray.app.router.Config", "xray.app.dns.Config", "xray.app.dispatcher.Config", "xray.app.proxyman.OutboundConfig":
		default:
			return status.Error(codes.FailedPrecondition, "isolated Geo profile cannot attest configured feature")
		}
		app, err := raw.GetInstance()
		if err != nil {
			return status.Error(codes.InvalidArgument, "invalid Geo profile feature")
		}
		if !knownGeoFields(app.ProtoReflect()) || len(raw.ProtoReflect().GetUnknown()) != 0 {
			return status.Error(codes.FailedPrecondition, "unknown field in isolated Geo profile")
		}
		switch app := app.(type) {
		case *appdns.Config:
			if err := validateIsolatedDNS(app); err != nil {
				return err
			}
		case *router.Config:
			if err := validateProfileRoutes(app, true); err != nil {
				return err
			}
		case *dispatcher.Config, *proxyman.OutboundConfig:
		default:
			return status.Error(codes.FailedPrecondition, "isolated Geo profile cannot attest configured feature")
		}
		if types[raw.GetType()] {
			return status.Error(codes.FailedPrecondition, "duplicate Geo profile feature")
		}
		types[raw.GetType()] = true
	}
	if len(types) != 4 {
		return status.Error(codes.FailedPrecondition, "isolated Geo profile requires router, DNS, dispatcher and outbound manager")
	}
	if err := validateGeoMetadata(initial); err != nil {
		return err
	}
	if err := validateProfileInbounds(config.Inbound); err != nil {
		return err
	}
	if err := validateProfileOutbounds(config.Outbound); err != nil {
		return err
	}
	return nil
}

func validateGeoMetadata(initial GeoRoot) error {
	if !validID(initial.ID) || !utf8.ValidString(initial.ID) || strings.IndexByte(initial.ID, 0) >= 0 ||
		!filepath.IsAbs(initial.Directory) || filepath.Clean(initial.Directory) != initial.Directory ||
		strings.IndexByte(initial.Directory, 0) >= 0 {
		return status.Error(codes.InvalidArgument, "valid Geo ID and clean absolute directory required")
	}
	if len(initial.SHA256) < 2 || len(initial.SHA256) > 4096 {
		return status.Error(codes.InvalidArgument, "complete Geo asset inventory required")
	}
	hasGeoIP, hasGeoSite := false, false
	for name := range initial.SHA256 {
		if !utf8.ValidString(name) || name == "." || !fs.ValidPath(name) ||
			strings.ContainsRune(name, '\\') || strings.IndexByte(name, 0) >= 0 {
			return status.Error(codes.InvalidArgument, "invalid relative Geo asset path")
		}
		hasGeoIP = hasGeoIP || name == geodata.DefaultGeoIPDat
		hasGeoSite = hasGeoSite || name == geodata.DefaultGeoSiteDat
	}
	if !hasGeoIP || !hasGeoSite {
		return status.Error(codes.InvalidArgument, "Geo inventory must include geoip.dat and geosite.dat")
	}
	return nil
}

func knownGeoFields(msg protoreflect.Message) bool {
	if len(msg.GetUnknown()) != 0 {
		return false
	}
	returnFields := true
	msg.Range(func(field protoreflect.FieldDescriptor, val protoreflect.Value) bool {
		switch {
		case field.IsMap():
			if field.MapValue().Message() != nil {
				val.Map().Range(func(_ protoreflect.MapKey, value protoreflect.Value) bool {
					returnFields = knownGeoFields(value.Message())
					return returnFields
				})
			}
		case field.Message() != nil && field.IsList():
			for i := 0; i < val.List().Len() && returnFields; i++ {
				returnFields = knownGeoFields(val.List().Get(i).Message())
			}
		case field.Message() != nil:
			returnFields = knownGeoFields(val.Message())
		}
		return returnFields
	})
	return returnFields
}

func validateIsolatedDNS(cfg *appdns.Config) error {
	if len(cfg.GetStaticHosts()) != 0 || cfg.GetScript() != "" {
		return status.Error(codes.FailedPrecondition, "isolated Geo bootstrap cannot use static host matchers or DNS script")
	}
	for _, ns := range cfg.GetNameServer() {
		if len(ns.GetDomain()) != 0 || len(ns.GetExpectedIp()) != 0 || len(ns.GetUnexpectedIp()) != 0 {
			return status.Error(codes.FailedPrecondition, "isolated Geo bootstrap cannot use DNS matchers")
		}
		ep := ns.GetAddress()
		if ep == nil || ep.GetAddress() == nil || ep.GetPort() > 65535 {
			return status.Error(codes.InvalidArgument, "invalid Geo DNS endpoint")
		}
		if !strings.EqualFold(ep.GetAddress().GetDomain(), "localhost") || ep.GetPort() != 0 || ep.GetNetwork() != 0 {
			return status.Error(codes.FailedPrecondition, "profile supports only the built-in localhost DNS backend")
		}
	}
	return nil
}

func validateProfileInbounds(configs []*core.InboundHandlerConfig) error {
	tags := make(map[string]bool, len(configs))
	for _, cfg := range configs {
		if cfg == nil || cfg.GetTag() == "" || tags[cfg.GetTag()] {
			return status.Error(codes.InvalidArgument, "inbound requires a unique non-empty tag")
		}
		tags[cfg.GetTag()] = true
		if len(cfg.ProtoReflect().GetUnknown()) != 0 || cfg.GetReceiverSettings() == nil || cfg.GetProxySettings() == nil {
			return status.Error(codes.InvalidArgument, "valid inbound receiver and proxy settings required")
		}
		if len(cfg.GetProxySettings().ProtoReflect().GetUnknown()) != 0 {
			return status.Error(codes.FailedPrecondition, "unknown inbound proxy settings")
		}
		proxyType := cfg.GetProxySettings().GetType()
		switch proxyType {
		case profileInboundSocks, profileInboundHTTP, profileInboundTUN:
		default:
			return status.Error(codes.FailedPrecondition, "unsupported inbound proxy type")
		}
		if err := validatePlatformInboundType(proxyType); err != nil {
			return err
		}
		proxySettings, err := cfg.GetProxySettings().GetInstance()
		if err != nil {
			return status.Error(codes.InvalidArgument, "invalid inbound proxy settings")
		}
		if !knownGeoFields(proxySettings.ProtoReflect()) {
			return status.Error(codes.FailedPrecondition, "unknown inbound proxy field")
		}
		if err := validatePlatformInboundProxySettings(proxyType, proxySettings); err != nil {
			return err
		}
		switch proxyType {
		case profileInboundSocks:
			if _, ok := proxySettings.(*socks.ServerConfig); !ok {
				return status.Error(codes.InvalidArgument, "invalid SOCKS inbound settings")
			}
		case profileInboundHTTP:
			if _, ok := proxySettings.(*httpproxy.ServerConfig); !ok {
				return status.Error(codes.InvalidArgument, "invalid HTTP inbound settings")
			}
		}

		receiverSettings, err := cfg.GetReceiverSettings().GetInstance()
		if err != nil {
			return status.Error(codes.InvalidArgument, "invalid inbound receiver settings")
		}
		receiver, ok := receiverSettings.(*proxyman.ReceiverConfig)
		if !ok || !knownGeoFields(receiver.ProtoReflect()) {
			return status.Error(codes.InvalidArgument, "invalid inbound receiver settings")
		}
		sniffing := receiver.GetSniffingSettings()
		if sniffing != nil {
			for _, protocol := range sniffing.GetDestinationOverride() {
				if protocol != "http" && protocol != "tls" {
					return status.Error(codes.FailedPrecondition, "profile supports only HTTP and TLS sniffing")
				}
			}
			if len(sniffing.GetDomainsExcluded()) != 0 || len(sniffing.GetIpsExcluded()) != 0 {
				return status.Error(codes.FailedPrecondition, "sniffing exclusions are not supported in this profile")
			}
			if sniffing.GetEnabled() {
				if !sniffing.GetRouteOnly() {
					return status.Error(codes.FailedPrecondition, "enabled sniffing must be route-only")
				}
				if len(sniffing.GetDestinationOverride()) == 0 {
					return status.Error(codes.FailedPrecondition, "enabled sniffing requires HTTP or TLS destination override")
				}
				if _, err := proxyman.BuildSniffingRequest(sniffing); err != nil {
					return status.Error(codes.InvalidArgument, "invalid sniffing settings")
				}
			}
		}
		if err := validatePlatformInboundSniffing(proxyType, sniffing); err != nil {
			return err
		}
		if stream := receiver.GetStreamSettings(); stream != nil {
			if stream.GetSocketSettings() != nil {
				return status.Error(codes.FailedPrecondition, "inbound socket settings are unsupported in P0")
			}
			if len(stream.GetTcpmasks()) != 0 || len(stream.GetUdpmasks()) != 0 {
				return status.Error(codes.FailedPrecondition, "FinalMask is supported only on outbound stream settings")
			}
		}

		switch proxyType {
		case profileInboundSocks, profileInboundHTTP:
			if !isLoopbackListenAddress(receiver.GetListen()) {
				return status.Error(codes.FailedPrecondition, "SOCKS and HTTP inbounds must listen on 127.0.0.1 or ::1")
			}
		}
		if err := validatePlatformInboundReceiver(proxyType, receiver); err != nil {
			return err
		}
	}
	return nil
}

func isLoopbackListenAddress(address interface {
	GetIp() []byte
	GetDomain() string
}) bool {
	if address == nil || address.GetDomain() != "" {
		return false
	}
	ip := stdnet.IP(address.GetIp())
	return ip.Equal(stdnet.IPv4(127, 0, 0, 1)) || ip.Equal(stdnet.ParseIP("::1"))
}

func validateProfileOutbounds(configs []*core.OutboundHandlerConfig) error {
	_, err := prepareProfileOutbounds(configs)
	return err
}

func prepareProfileOutbounds(configs []*core.OutboundHandlerConfig) ([]*core.OutboundHandlerConfig, error) {
	prepared := make([]*core.OutboundHandlerConfig, len(configs))
	for i, config := range configs {
		if config != nil {
			prepared[i] = proto.CloneOf(config)
		}
	}
	if err := validateProfileOutboundsInPlace(prepared); err != nil {
		return nil, err
	}
	if err := deriveProfileXMCKeys(prepared); err != nil {
		return nil, err
	}
	return prepared, nil
}

func validateProfileOutboundsInPlace(configs []*core.OutboundHandlerConfig) error {
	if len(configs) == 0 || configs[0] == nil || configs[0].GetTag() != "sys/reject" ||
		configs[0].GetProxySettings() == nil || configs[0].GetProxySettings().GetType() != profileOutboundReject {
		return status.Error(codes.FailedPrecondition, "first outbound must be sys/reject blackhole")
	}
	tags := make(map[string]bool, len(configs))
	for _, cfg := range configs {
		if cfg == nil || cfg.GetTag() == "" || tags[cfg.GetTag()] {
			return status.Error(codes.InvalidArgument, "outbound requires a unique non-empty tag")
		}
		tags[cfg.GetTag()] = true
		if len(cfg.ProtoReflect().GetUnknown()) != 0 || cfg.GetProxySettings() == nil {
			return status.Error(codes.InvalidArgument, "valid outbound proxy settings required")
		}
		if cfg.GetExpire() != 0 || len(cfg.GetProxySettings().ProtoReflect().GetUnknown()) != 0 {
			return status.Error(codes.FailedPrecondition, "unsupported outbound handler settings")
		}
		proxyType := cfg.GetProxySettings().GetType()
		switch proxyType {
		case profileOutboundFree, profileOutboundDNS, profileOutboundReject:
		default:
			return status.Error(codes.FailedPrecondition, "unsupported outbound proxy type")
		}
		proxySettings, err := cfg.GetProxySettings().GetInstance()
		if err != nil {
			return status.Error(codes.InvalidArgument, "invalid outbound proxy settings")
		}
		if !knownGeoFields(proxySettings.ProtoReflect()) {
			return status.Error(codes.FailedPrecondition, "unknown outbound proxy field")
		}
		switch settings := proxySettings.(type) {
		case *blackhole.Config:
			if proxyType != profileOutboundReject ||
				(settings.GetResponse() != nil && (settings.GetResponse().GetType() != "" && settings.GetResponse().GetType() != "none" ||
					len(settings.GetResponse().GetCustomResponseData()) != 0)) {
				return status.Error(codes.FailedPrecondition, "blackhole supports only none response")
			}
		case *freedom.Config:
			if proxyType != profileOutboundFree || settings.DomainStrategy != internet.DomainStrategy_AS_IS ||
				settings.DestinationOverride != nil || settings.Fragment != nil || settings.ProxyProtocol != 0 ||
				len(settings.Noises) != 0 || len(settings.FinalRules) != 0 {
				return status.Error(codes.FailedPrecondition, "freedom outbound supports direct routing only")
			}
			if cfg.GetTag() == "sys/reject" {
				return status.Error(codes.FailedPrecondition, "sys/reject cannot be replaced")
			}
		case *proxydns.Config:
			if proxyType != profileOutboundDNS {
				return status.Error(codes.InvalidArgument, "outbound proxy type mismatch")
			}
			if err := validateProxyDNS(settings); err != nil {
				return err
			}
		default:
			return status.Error(codes.InvalidArgument, "invalid outbound proxy settings")
		}
		if cfg.GetTag() == "sys/direct" && proxyType != profileOutboundFree {
			return status.Error(codes.FailedPrecondition, "sys/direct cannot be replaced")
		}
		if err := validateSenderSettings(cfg.GetSenderSettings()); err != nil {
			return err
		}
	}
	return nil
}

func systemOutboundBaseline(configs []*core.OutboundHandlerConfig) map[string]*core.OutboundHandlerConfig {
	baseline := make(map[string]*core.OutboundHandlerConfig, 2)
	for _, cfg := range configs {
		if cfg != nil && (cfg.GetTag() == "sys/reject" || cfg.GetTag() == "sys/direct") {
			baseline[cfg.GetTag()] = proto.CloneOf(cfg)
		}
	}
	return baseline
}

func validateSystemOutbounds(configs []*core.OutboundHandlerConfig, baseline map[string]*core.OutboundHandlerConfig) error {
	current := systemOutboundBaseline(configs)
	for _, tag := range []string{"sys/reject", "sys/direct"} {
		expected, existed := baseline[tag]
		actual, present := current[tag]
		if existed != present || existed && !proto.Equal(expected, actual) {
			return status.Errorf(codes.FailedPrecondition, "%s cannot be deleted, added, or replaced", tag)
		}
	}
	return nil
}

func deriveProfileXMCKeys(configs []*core.OutboundHandlerConfig) error {
	marshal := proto.MarshalOptions{Deterministic: true}
	for _, cfg := range configs {
		raw := cfg.GetSenderSettings()
		if raw == nil {
			continue
		}
		instance, err := raw.GetInstance()
		if err != nil {
			return status.Error(codes.InvalidArgument, "invalid outbound sender settings")
		}
		sender, ok := instance.(*proxyman.SenderConfig)
		if !ok || sender.GetStreamSettings() == nil {
			continue
		}
		changed := false
		for _, mask := range sender.GetStreamSettings().GetTcpmasks() {
			if mask.GetType() != finalMaskTCPXMC {
				continue
			}
			config := new(xmc.Config)
			if err := proto.Unmarshal(mask.GetValue(), config); err != nil {
				return status.Error(codes.InvalidArgument, "invalid XMC FinalMask payload")
			}
			if config.GetPassword() == "" || len(config.GetProfiles()) == 0 {
				return status.Error(codes.InvalidArgument, "XMC requires a password and at least one profile")
			}
			privateKey, err := xmc.DeriveRSAKey(config.GetPassword())
			if err != nil {
				return status.Error(codes.InvalidArgument, "XMC RSA key derivation failed")
			}
			publicDER, err := x509.MarshalPKIXPublicKey(&privateKey.PublicKey)
			if err != nil {
				return status.Error(codes.Internal, "XMC RSA public key encoding failed")
			}
			config.RsaPrivateKey = x509.MarshalPKCS1PrivateKey(privateKey)
			config.RsaPublicKey = publicDER
			payload, err := marshal.Marshal(config)
			if err != nil {
				return status.Error(codes.Internal, "XMC FinalMask encoding failed")
			}
			mask.Value = payload
			changed = true
		}
		if changed {
			payload, err := marshal.Marshal(sender)
			if err != nil {
				return status.Error(codes.Internal, "outbound sender settings encoding failed")
			}
			raw.Value = payload
		}
	}
	return nil
}

func validateProxyDNS(config *proxydns.Config) error {
	if endpoint := config.GetRewriteServer(); endpoint != nil {
		address := endpoint.GetAddress()
		if address == nil || !strings.EqualFold(address.GetDomain(), "localhost") ||
			endpoint.GetPort() != 0 || endpoint.GetNetwork() != 0 {
			return status.Error(codes.FailedPrecondition, "remote DNS backends are unsupported in P0")
		}
	}
	for _, rule := range config.GetRule() {
		if rule == nil || rule.GetAction() == proxydns.RuleAction_Direct ||
			rule.GetAction() < proxydns.RuleAction_Direct || rule.GetAction() > proxydns.RuleAction_Hijack {
			return status.Error(codes.FailedPrecondition, "proxy/dns direct forwarding is unsupported in P0")
		}
	}
	return nil
}

func validateSenderSettings(raw *serial.TypedMessage) error {
	if raw == nil {
		return nil
	}
	if raw.GetType() != "xray.app.proxyman.SenderConfig" || len(raw.ProtoReflect().GetUnknown()) != 0 {
		return status.Error(codes.FailedPrecondition, "unsupported outbound sender settings")
	}
	instance, err := raw.GetInstance()
	if err != nil {
		return status.Error(codes.InvalidArgument, "invalid outbound sender settings")
	}
	sender, ok := instance.(*proxyman.SenderConfig)
	if !ok || !knownGeoFields(sender.ProtoReflect()) {
		return status.Error(codes.FailedPrecondition, "unknown outbound sender field")
	}
	if sender.GetMultiplexSettings().GetEnabled() {
		return status.Error(codes.FailedPrecondition, "mux.enabled=true is unsupported in P0")
	}
	stream := sender.GetStreamSettings()
	if stream == nil {
		return nil
	}
	if stream.GetSocketSettings() != nil {
		return status.Error(codes.FailedPrecondition, "outbound socket settings are unsupported in P0")
	}
	for _, mask := range stream.GetTcpmasks() {
		if err := validateFinalMask(mask, true); err != nil {
			return err
		}
	}
	for _, mask := range stream.GetUdpmasks() {
		if err := validateFinalMask(mask, false); err != nil {
			return err
		}
	}
	return nil
}

func validateFinalMask(raw *serial.TypedMessage, tcp bool) error {
	if raw == nil || len(raw.ProtoReflect().GetUnknown()) != 0 {
		return status.Error(codes.InvalidArgument, "valid FinalMask typed message required")
	}
	allowed := profileUDPFinalMasks
	if tcp {
		allowed = profileTCPFinalMasks
	}
	newConfig, ok := allowed[raw.GetType()]
	if !ok {
		return status.Error(codes.FailedPrecondition, "unsupported FinalMask type")
	}
	config := newConfig()
	if err := proto.Unmarshal(raw.GetValue(), config); err != nil {
		return status.Error(codes.InvalidArgument, "invalid FinalMask payload")
	}
	if raw.GetType() == finalMaskTCPXMC && (hasProtoField(raw.GetValue(), 8) || hasProtoField(raw.GetValue(), 9)) {
		return status.Error(codes.InvalidArgument, "XMC RSA fields must be derived by the bridge")
	}
	if !knownGeoFields(config.ProtoReflect()) {
		return status.Error(codes.FailedPrecondition, "unknown FinalMask field")
	}
	if fragmentConfig, ok := config.(*fragment.Config); ok {
		if err := validateFragmentRanges("lengths", fragmentConfig.GetLengthsMin(), fragmentConfig.GetLengthsMax(), 1); err != nil {
			return err
		}
		if err := validateFragmentRanges("delays", fragmentConfig.GetDelaysMin(), fragmentConfig.GetDelaysMax(), 0); err != nil {
			return err
		}
	}
	if tcp {
		if _, ok := config.(finalmask.TCPMask); !ok {
			return status.Error(codes.FailedPrecondition, "FinalMask type does not implement TCP masking")
		}
	} else if _, ok := config.(finalmask.UDPMask); !ok {
		return status.Error(codes.FailedPrecondition, "FinalMask type does not implement UDP masking")
	}
	return nil
}

func hasProtoField(data []byte, target protowire.Number) bool {
	for len(data) > 0 {
		number, wireType, n := protowire.ConsumeTag(data)
		if n < 0 {
			return false
		}
		data = data[n:]
		if number == target {
			return true
		}
		n = protowire.ConsumeFieldValue(number, wireType, data)
		if n < 0 {
			return false
		}
		data = data[n:]
	}
	return false
}

func validateFragmentRanges(field string, mins, maxs []int64, lower int64) error {
	if len(mins) == 0 || len(maxs) == 0 || len(mins) != len(maxs) {
		index := len(mins)
		if len(maxs) < index {
			index = len(maxs)
		}
		return status.Errorf(codes.InvalidArgument, "fragment %s_min/%s_max at index %d: min=%v max=%v (non-empty equal-length arrays required)", field, field, index, mins, maxs)
	}
	for i, min := range mins {
		max := maxs[i]
		if min < lower || min > max || max > math.MaxInt32 {
			return status.Error(codes.InvalidArgument, fmt.Sprintf("fragment %s_min/%s_max at index %d: min=%d max=%d", field, field, i, min, max))
		}
	}
	return nil
}
