package bridge

import (
	"io/fs"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/xtls/xray-core/app/dispatcher"
	appdns "github.com/xtls/xray-core/app/dns"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/core"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// ValidateRestrictedProfile checks the bridge's supported profile without
// reading assets, creating a core, or retaining any resources. Callers must
// keep config and initial immutable for the duration of this call.
func ValidateRestrictedProfile(config *core.Config, initial GeoRoot) error {
	if config == nil {
		return status.Error(codes.InvalidArgument, "core config required")
	}
	if len(config.Inbound) != 0 || len(config.Outbound) != 0 || len(config.Extension) != 0 || len(config.ProtoReflect().GetUnknown()) != 0 {
		return status.Error(codes.FailedPrecondition, "isolated Geo profile cannot attest configured inbounds, outbounds or extensions")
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
