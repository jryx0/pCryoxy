package bridge

import (
	"context"
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/common/geodata"
	"google.golang.org/protobuf/proto"
)

func lifecycleGeoRoot(t *testing.T, id, domain string, ip byte) GeoRoot {
	t.Helper()
	root := GeoRoot{ID: id, Directory: t.TempDir(), SHA256: make(map[string][32]byte)}
	for name, message := range map[string]proto.Message{
		geodata.DefaultGeoSiteDat: &geodata.GeoSiteList{Entry: []*geodata.GeoSite{{Code: "TEST", Domain: []*geodata.Domain{{Type: geodata.Domain_Full, Value: domain}}}}},
		geodata.DefaultGeoIPDat:   &geodata.GeoIPList{Entry: []*geodata.GeoIP{{Code: "TEST", Cidr: []*geodata.CIDR{{Ip: []byte{192, 0, 2, ip}, Prefix: 32}}}}},
	} {
		data, err := proto.Marshal(message)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root.Directory, name), data, 0600); err != nil {
			t.Fatal(err)
		}
		root.SHA256[name] = sha256.Sum256(data)
	}
	return root
}

func assertGeoReleased(t *testing.T, geo *geodata.VersionMatchers) {
	t.Helper()
	select {
	case <-geo.SnapshotReleased():
	case <-time.After(5 * time.Second):
		t.Fatal("Geo snapshot assets were not released")
	}
	if refs, readers, released := geo.SnapshotState(); refs != 0 || readers != 0 || !released {
		t.Fatalf("Geo snapshot state = refs:%d readers:%d released:%t", refs, readers, released)
	}
}

func TestPC04UnregisterAndCloseReleaseGeoCandidates(t *testing.T) {
	for _, action := range []string{"unregister", "close"} {
		t.Run(action, func(t *testing.T) {
			root := lifecycleGeoRoot(t, "candidate-"+action, action+".invalid", 1)
			registry := NewRegisteredGeo(nil)
			if err := registry.Register(context.Background(), root.ID, root.Directory, root.SHA256); err != nil {
				t.Fatal(err)
			}
			geo := registry.assets[root.ID]
			if refs, readers, released := geo.SnapshotState(); refs != 1 || readers != 0 || released {
				t.Fatalf("registered candidate state = refs:%d readers:%d released:%t", refs, readers, released)
			}
			if action == "unregister" {
				if err := registry.Unregister(context.Background(), root.ID); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := registry.Close(); err != nil {
					t.Fatal(err)
				}
			}
			assertGeoReleased(t, geo)
			if err := registry.Close(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestPC04PublishedGeoLeaseTransfersToRouteView(t *testing.T) {
	ctx := context.Background()
	r := new(router.Router)
	if err := r.Init(ctx, &router.Config{}, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	registry := NewRegisteredGeo(r)
	t.Cleanup(func() {
		if err := registry.Close(); err != nil {
			t.Errorf("close Geo registry: %v", err)
		}
	})

	first := lifecycleGeoRoot(t, "first", "first.invalid", 1)
	second := lifecycleGeoRoot(t, "second", "second.invalid", 2)
	if err := registry.Register(ctx, first.ID, first.Directory, first.SHA256); err != nil {
		t.Fatal(err)
	}
	firstGeo := registry.assets[first.ID]
	epoch, revision, _, _ := r.RouteGeoState()
	point, err := registry.PublishScoped(first.ID, epoch, revision)
	if err != nil {
		t.Fatal(err)
	}
	point.Close()
	if refs, readers, released := firstGeo.SnapshotState(); refs != 1 || readers != 0 || released {
		t.Fatalf("published Geo was not retained by active RouteView: refs:%d readers:%d released:%t", refs, readers, released)
	}

	if err := registry.Register(ctx, second.ID, second.Directory, second.SHA256); err != nil {
		t.Fatal(err)
	}
	epoch, revision, _, _ = r.RouteGeoState()
	retired, err := registry.PublishScoped(second.ID, epoch, revision)
	if err != nil {
		t.Fatal(err)
	}
	retired.Close()
	assertGeoReleased(t, firstGeo)
}
