package router

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"
)

func TestPC04LuaGeoTracksRouteView(t *testing.T) {
	script := `local geo = require("xray.geodata")
local site = geo.BuildDomainMatcher("geosite:TEST")
local ip = geo.BuildIPMatcher("geoip:TEST")
function HandleRoute(ctx, inbound, sport, dport, lport, domain)
  local runtimeSite = geo.BuildDomainMatcher("geosite:TEST")
  if site:MatchAny(domain) and runtimeSite:MatchAny(domain) and ip:Match(ctx:GetTargetIPs()[1]) then
    return "match", "", nil
  end
  return "miss", "", nil
end`
	oldRoot, newRoot := pc04GeoRoot(t, "before.invalid", 1), pc04GeoRoot(t, "after.invalid", 2)
	r := new(Router)
	if err := r.initWithGeoRoot(context.Background(), &Config{Script: writeRouteScript(t, script)}, nil, nil, nil, oldRoot); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	if err := r.Start(); err != nil {
		t.Fatal(err)
	}
	old := r.acquire()
	defer old.release()
	assert := func(view *routeView, domain string, ip byte, tag string) {
		t.Helper()
		result, err := view.engine.pickRoute(pc04Flow(domain, ip, nil), view)
		if err != nil {
			t.Fatal(err)
		}
		if result.GetOutboundTag() != tag {
			t.Fatalf("got %s, want %s", result.GetOutboundTag(), tag)
		}
	}
	assert(old, "before.invalid", 1, "match")
	if err := r.reloadGeoRoot(t.TempDir()); err == nil {
		t.Fatal("Lua bootstrap without referenced Geo assets was accepted")
	}
	if epoch, _ := r.RouteEpoch(); epoch != old.epoch {
		t.Fatal("failed preparation published")
	}
	entered, resume := make(chan struct{}), make(chan struct{})
	defer func() {
		select {
		case <-resume:
		default:
			close(resume)
		}
	}()
	done := make(chan error, 1)
	go func() {
		result, err := r.PickRoute(pc04Flow("before.invalid", 1, func() {
			close(entered)
			<-resume
		}))
		if err == nil && result.GetOutboundTag() != "match" {
			err = fmt.Errorf("in-flight Lua route used new Geo: %s", result.GetOutboundTag())
		}
		done <- err
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("Lua route did not enter the old view")
	}
	if err := r.reloadGeoRoot(newRoot); err != nil {
		t.Fatal(err)
	}
	close(resume)
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Lua route did not finish")
	}
	current := r.acquire()
	defer current.release()
	assert(current, "after.invalid", 2, "match")
	assert(current, "before.invalid", 1, "miss")
	if err := os.RemoveAll(oldRoot); err != nil {
		t.Fatal(err)
	}
	// Force initialization of a new state after the original asset root is gone.
	borrowed, err := old.engine.pool.Acquire(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer old.engine.pool.Release(borrowed, true)
	assert(old, "before.invalid", 1, "match")
	if err := r.restoreRouteView(current, old); err != nil {
		t.Fatal(err)
	}
	result, err := r.PickRoute(pc04Flow("before.invalid", 1, nil))
	if err != nil || result.GetOutboundTag() != "match" {
		t.Fatalf("restored Lua route = %v, %v", result, err)
	}
}
