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
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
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
