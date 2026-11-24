package router

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/features/routing"
	routing_session "github.com/xtls/xray-core/features/routing/session"
	"google.golang.org/protobuf/proto"
)

func pc04GeoRoot(t *testing.T, domain string, ip byte) string {
	t.Helper()
	dir := t.TempDir()
	fixtures := map[string]proto.Message{
		"geosite.dat": &geodata.GeoSiteList{Entry: []*geodata.GeoSite{{Code: "TEST", Domain: []*geodata.Domain{{Type: geodata.Domain_Full, Value: domain}}}}},
		"geoip.dat":   &geodata.GeoIPList{Entry: []*geodata.GeoIP{{Code: "TEST", Cidr: []*geodata.CIDR{{Ip: []byte{192, 0, 2, ip}, Prefix: 32}}}}},
	}
	for name, message := range fixtures {
		data, err := proto.Marshal(message)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

type pc04Context struct {
	routing.Context
	domain string
	ip     net.IP
	block  func()
}

func (c pc04Context) GetTargetDomain() string {
	if c.block != nil {
		c.block()
	}
	return c.domain
}
func (c pc04Context) GetTargetIPs() []net.IP { return []net.IP{c.ip} }
func pc04Flow(domain string, ip byte, block func()) pc04Context {
	return pc04Context{Context: &routing_session.Context{}, domain: domain, ip: net.IP{192, 0, 2, ip}, block: block}
}

func TestPC04GeoOverrideAndRetiredView(t *testing.T) {
	oldRoot, newRoot := pc04GeoRoot(t, "before.invalid", 1), pc04GeoRoot(t, "after.invalid", 2)
	config := &Config{BalancingRule: []*BalancingRule{{Tag: "pool", Strategy: "roundrobin", OutboundSelector: []string{"rr"}}}, Rule: []*RoutingRule{{RuleTag: "geo", TargetTag: &RoutingRule_BalancingTag{BalancingTag: "pool"}, Domain: []*geodata.DomainRule{{Value: &geodata.DomainRule_Geosite{Geosite: &geodata.GeoSiteRule{File: "geosite.dat", Code: "TEST"}}}}, Ip: []*geodata.IPRule{{Value: &geodata.IPRule_Geoip{Geoip: &geodata.GeoIPRule{File: "geoip.dat", Code: "TEST"}}}}}}}
	r := new(Router)
	if err := r.initWithGeoRoot(context.Background(), config, nil, newLuaRouteOutboundManager(config), nil, oldRoot); err != nil {
		t.Fatal(err)
	}
	if err := r.BindOutboundHandlers(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	if err := r.SetOverrideTarget("pool", "old"); err != nil {
		t.Fatal(err)
	}
	old := r.acquire()
	defer old.release()
	entered, unblock, answer := make(chan struct{}), make(chan struct{}), make(chan string, 1)
	defer func() {
		select {
		case <-unblock:
		default:
			close(unblock)
		}
	}()
	go func() {
		result, err := r.PickRoute(pc04Flow("before.invalid", 1, func() { close(entered); <-unblock }))
		if err != nil {
			answer <- err.Error()
			return
		}
		answer <- result.GetOutboundTag()
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("old reader did not enter route")
	}
	incomplete := pc04GeoRoot(t, "unused.invalid", 9)
	if err := os.Remove(filepath.Join(incomplete, "geoip.dat")); err != nil {
		t.Fatal(err)
	}
	if err := r.reloadGeoRoot(incomplete); err == nil {
		t.Fatal("partial Geo root published")
	}
	active := r.acquire()
	if active != old {
		active.release()
		t.Fatal("failure changed the active view")
	}
	active.release()
	if err := r.reloadGeoRoot(newRoot); err != nil {
		t.Fatal(err)
	}
	if tag, err := r.GetOverrideTarget("pool"); err != nil || tag != "old" {
		t.Fatalf("override not replayed: %q %v", tag, err)
	}
	if err := r.SetOverrideTarget("pool", ""); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(oldRoot); err != nil {
		t.Fatal(err)
	}
	latest := r.acquire()
	if latest.epoch != old.epoch+2 {
		t.Errorf("epoch = %d, want %d", latest.epoch, old.epoch+2)
	}
	latest.release()
	route, err := r.PickRoute(pc04Flow("after.invalid", 2, nil))
	if err != nil || route.GetOutboundTag() != "rr" {
		t.Fatalf("new route: %v %v", route, err)
	}
	if _, err := r.PickRoute(pc04Flow("after.invalid", 1, nil)); err == nil {
		t.Fatal("mixed GeoIP/GeoSite versions matched")
	}
	close(unblock)
	select {
	case got := <-answer:
		if got != "old" {
			t.Errorf("old reader selected %q", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("old reader did not finish")
	}
	current := r.acquire()
	defer current.release()
	if err := r.restoreRouteView(current, old); err != nil {
		t.Fatal(err)
	}
	restored := r.acquire()
	if restored.epoch != current.epoch+1 {
		t.Errorf("rollback epoch=%d, want %d", restored.epoch, current.epoch+1)
	}
	restored.release()
	route, err = r.PickRoute(pc04Flow("before.invalid", 1, nil))
	if err != nil || route.GetOutboundTag() != "old" {
		t.Fatalf("rollback after removing old asset root: %v %v", route, err)
	}
}

func TestPC04RetirementAndPublishConflict(t *testing.T) {
	rule := &RoutingRule{RuleTag: "hook", TargetTag: &RoutingRule_Tag{Tag: "direct"}, Networks: []net.Network{net.Network_TCP}, Webhook: &WebhookConfig{Url: "http://127.0.0.1:1"}}
	r := new(Router)
	if err := r.Init(context.Background(), &Config{Rule: []*RoutingRule{rule}}, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	base := r.acquire()
	hook := base.rules[0].Webhook
	stale := newRouteView(base, base.rules, base.balancers)
	if err := r.RemoveRule("hook"); err != nil {
		t.Fatal(err)
	}
	if err := r.publish(base, stale); err == nil {
		t.Fatal("stale candidate published")
	}
	select {
	case <-hook.done:
		t.Fatal("old reader lost webhook")
	default:
	}
	base.release()
	select {
	case <-hook.done:
	default:
		t.Fatal("webhook not closed after final reference")
	}
	if got := r.ListRule(); len(got) != 0 {
		t.Fatal("conflict restored a removed rule")
	}
}

func TestPC04RetiredGeoSnapshotReleasedAfterLastReader(t *testing.T) {
	oldRoot, newRoot := pc04GeoRoot(t, "before.invalid", 1), pc04GeoRoot(t, "after.invalid", 2)
	config := &Config{
		BalancingRule: []*BalancingRule{{Tag: "pool", Strategy: "roundrobin", OutboundSelector: []string{"rr"}}},
		Rule: []*RoutingRule{{
			RuleTag:   "geo",
			TargetTag: &RoutingRule_BalancingTag{BalancingTag: "pool"},
			Domain:    []*geodata.DomainRule{{Value: &geodata.DomainRule_Geosite{Geosite: &geodata.GeoSiteRule{File: "geosite.dat", Code: "TEST"}}}},
			Ip:        []*geodata.IPRule{{Value: &geodata.IPRule_Geoip{Geoip: &geodata.GeoIPRule{File: "geoip.dat", Code: "TEST"}}}},
		}},
	}
	r := new(Router)
	if err := r.initWithGeoRoot(context.Background(), config, nil, newLuaRouteOutboundManager(config), nil, oldRoot); err != nil {
		t.Fatal(err)
	}
	if err := r.BindOutboundHandlers(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	retired := r.acquire()
	snapshot := retired.geo
	entered, unblock, answer := make(chan struct{}), make(chan struct{}), make(chan string, 1)
	go func() {
		route, err := r.PickRoute(pc04Flow("before.invalid", 1, func() {
			close(entered)
			<-unblock
		}))
		if err != nil {
			answer <- "error: " + err.Error()
			return
		}
		answer <- route.GetOutboundTag()
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("reader did not retain the old route view")
	}
	if err := r.reloadGeoRoot(newRoot); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(oldRoot); err != nil {
		t.Fatal(err)
	}
	retired.release()
	if refs, readers, released := snapshot.SnapshotState(); refs != 1 || released {
		t.Fatalf("snapshot state while reader is active = refs:%d readers:%d released:%t", refs, readers, released)
	}
	close(unblock)
	select {
	case got := <-answer:
		if got != "rr" {
			t.Fatalf("old reader selected %q after asset root removal", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("old reader did not finish")
	}
	select {
	case <-snapshot.SnapshotReleased():
	case <-time.After(5 * time.Second):
		t.Fatal("snapshot assets were not released after the final route reader exited")
	}
	if refs, readers, released := snapshot.SnapshotState(); refs != 0 || readers != 0 || !released {
		t.Fatalf("final snapshot state = refs:%d readers:%d released:%t", refs, readers, released)
	}
}

func TestPC04RollbackPointOwnsGeoSnapshotLease(t *testing.T) {
	oldRoot, newRoot := pc04GeoRoot(t, "before.invalid", 1), pc04GeoRoot(t, "after.invalid", 2)
	r := new(Router)
	if err := r.initWithGeoRoot(context.Background(), &Config{}, nil, &luaRouteOutboundManager{}, nil, oldRoot); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	retained := &RetainedRoutes{owner: r, view: r.acquire()}
	snapshot := retained.view.geo
	if err := r.reloadGeoRoot(newRoot); err != nil {
		retained.Close()
		t.Fatal(err)
	}
	if refs, readers, released := snapshot.SnapshotState(); refs != 1 || released {
		retained.Close()
		t.Fatalf("rollback point did not retain retired snapshot: refs:%d readers:%d released:%t", refs, readers, released)
	}
	retained.Close()
	select {
	case <-snapshot.SnapshotReleased():
	case <-time.After(5 * time.Second):
		t.Fatal("snapshot assets were not released after rollback point close")
	}
	if refs, readers, released := snapshot.SnapshotState(); refs != 0 || readers != 0 || !released {
		t.Fatalf("final snapshot state = refs:%d readers:%d released:%t", refs, readers, released)
	}
}
