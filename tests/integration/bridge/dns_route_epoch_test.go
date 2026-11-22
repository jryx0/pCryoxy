package router

import (
	stdnet "net"
	"os"
	"testing"
	"time"

	wireDNS "github.com/miekg/dns"
	"github.com/xtls/xray-core/app/dispatcher"
	appdns "github.com/xtls/xray-core/app/dns"
	"github.com/xtls/xray-core/app/proxyman"
	_ "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	featureDNS "github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/proxy/blackhole"
	"github.com/xtls/xray-core/proxy/freedom"
)

func TestPC04LocalDNSRouteEpoch(t *testing.T) {
	oldRoot, newRoot := pc04GeoRoot(t, "before.invalid", 1), pc04GeoRoot(t, "after.invalid", 2)
	script := writeRouteScript(t, `
	local dns = require("xray.dns")
	local geo = require("xray.geodata")
	function HandleRoute()
	    local ips, ttl, err = dns.Query("127.0.0.1", true, false, false)
	    assert(not err and #ips == 1)
	    if geo.BuildDomainMatcher("geosite:TEST"):MatchAny("after.invalid") then
	        return "direct", "local-new"
	    end
	    return "direct", "local-old"
	end`)
	x, err := core.New(&core.Config{App: []*serial.TypedMessage{
		serial.ToTypedMessage(&appdns.Config{NameServer: []*appdns.NameServer{{
			Address: &net.Endpoint{Address: &net.IPOrDomain{Address: &net.IPOrDomain_Domain{Domain: "localhost"}}},
		}}}),
		serial.ToTypedMessage(&Config{Script: script}),
		serial.ToTypedMessage(&dispatcher.Config{}),
		serial.ToTypedMessage(&proxyman.OutboundConfig{}),
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer x.Close()
	if err := x.Start(); err != nil {
		t.Fatal(err)
	}
	r := x.GetFeature(routing.RouterType()).(*Router)
	require := func(want string) {
		t.Helper()
		route, err := r.PickRoute(pc04Flow("query.invalid", 1, nil))
		if err != nil || route.GetRuleTag() != want {
			t.Fatalf("local DNS route = %v, %v; want %s", route, err, want)
		}
	}
	if err := r.reloadGeoRoot(oldRoot); err != nil {
		t.Fatal(err)
	}
	old := r.acquire()
	defer old.release()
	require("local-old")
	if err := r.reloadGeoRoot(newRoot); err != nil {
		t.Fatal(err)
	}
	current := r.acquire()
	defer current.release()
	require("local-new")
	if err := r.restoreRouteView(current, old); err != nil {
		t.Fatal(err)
	}
	require("local-old")
}

func TestPC04DNSRouteEpoch(t *testing.T) {
	conn, err := stdnet.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	oldRoot, newRoot := pc04GeoRoot(t, "before.invalid", 1), pc04GeoRoot(t, "after.invalid", 2)
	entered, resume := make(chan struct{}), make(chan struct{})
	server := &wireDNS.Server{PacketConn: conn, Handler: wireDNS.HandlerFunc(func(w wireDNS.ResponseWriter, m *wireDNS.Msg) {
		q := m.Question[0]
		if q.Name == "hold.invalid." {
			close(entered)
			<-resume
		}
		response := new(wireDNS.Msg).SetReply(m)
		ip := stdnet.IP{192, 0, 2, 1}
		if q.Name == "after.invalid." {
			ip[3] = 2
		}
		response.Answer = append(response.Answer, &wireDNS.A{Hdr: wireDNS.RR_Header{Name: q.Name, Rrtype: wireDNS.TypeA, Class: wireDNS.ClassINET, Ttl: 60}, A: ip})
		_ = w.WriteMsg(response)
	})}
	go server.ActivateAndServe()
	defer server.Shutdown()
	defer func() {
		select {
		case <-resume:
		default:
			close(resume)
		}
	}()
	dnsScript := writeRouteScript(t, `
local server = require("xray.dns").Servers[1]
function HandleDNSQuery(domain, v4, v6, fake)
    return server:Query(domain, v4, v6, fake)
end`)
	routerScript := writeRouteScript(t, `
local dns = require("xray.dns")
local geo = require("xray.geodata")
function HandleRoute(ctx, inbound, sport, dport, lport, domain)
    local site = geo.BuildDomainMatcher("geosite:TEST")
    if inbound == "dns" then
        if site:MatchAny("after.invalid") then return "direct-new", "dns-new" end
        return "direct", "dns-old"
    end
    local ip = geo.BuildIPMatcher("geoip:TEST")
    local name = site:MatchAny("after.invalid") and "after.invalid" or "before.invalid"
    local query = domain == "hold.invalid" and domain or name
    local ips, ttl, err = dns.Query(query, true, false, false)
    assert(not err and ip:AnyMatch(ips))
    return "direct", name
end`)
	x, err := core.New(&core.Config{
		App: []*serial.TypedMessage{
			serial.ToTypedMessage(&appdns.Config{Tag: "dns", Script: dnsScript, DisableCache: true, NameServer: []*appdns.NameServer{{
				Id: "upstream", TimeoutMs: 2000, Address: &net.Endpoint{
					Network: net.Network_UDP,
					Address: &net.IPOrDomain{Address: &net.IPOrDomain_Ip{Ip: []byte{127, 0, 0, 1}}},
					Port:    uint32(conn.LocalAddr().(*stdnet.UDPAddr).Port),
				},
			}}}),
			serial.ToTypedMessage(&Config{Script: routerScript}),
			serial.ToTypedMessage(&dispatcher.Config{}),
			serial.ToTypedMessage(&proxyman.OutboundConfig{}),
		},
		Outbound: []*core.OutboundHandlerConfig{
			{Tag: "default", ProxySettings: serial.ToTypedMessage(&blackhole.Config{})},
			{Tag: "direct", ProxySettings: serial.ToTypedMessage(&freedom.Config{FinalRules: []*freedom.FinalRuleConfig{{Action: freedom.RuleAction_Allow}}})},
			{Tag: "direct-new", ProxySettings: serial.ToTypedMessage(&freedom.Config{FinalRules: []*freedom.FinalRuleConfig{{Action: freedom.RuleAction_Allow}}})},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer x.Close()
	if err := x.Start(); err != nil {
		t.Fatal(err)
	}
	r := x.GetFeature(routing.RouterType()).(*Router)
	if err := r.reloadGeoRoot(oldRoot); err != nil {
		t.Fatal(err)
	}
	old := r.acquire()
	defer old.release()
	finished := make(chan string, 1)
	go func() {
		route, err := r.PickRoute(pc04Flow("hold.invalid", 1, nil))
		if err != nil {
			finished <- err.Error()
			return
		}
		finished <- route.GetRuleTag()
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		select {
		case msg := <-finished:
			t.Fatal(msg)
		default:
			t.Fatal("old DNS query did not reach UDP server")
		}
	}
	if err := r.reloadGeoRoot(newRoot); err != nil {
		t.Fatal(err)
	}
	current := r.acquire()
	defer current.release()
	standalone := x.GetFeature(featureDNS.ClientType()).(featureDNS.Client)
	checkDNS := func(domain, want string) {
		t.Helper()
		ips, _, err := standalone.LookupIP(domain, featureDNS.IPOption{IPv4Enable: true})
		if err != nil || len(ips) != 1 || ips[0].String() != want {
			t.Fatalf("standalone lookup in active DNS view: %v, %v; want %s", ips, err, want)
		}
	}
	close(resume)
	if got := <-finished; got != "before.invalid" {
		t.Fatalf("old query during publication: %s", got)
	}
	require := func(want string) {
		t.Helper()
		route, err := r.PickRoute(pc04Flow("query.invalid", 1, nil))
		if err != nil || route.GetRuleTag() != want {
			t.Fatalf("route = %v, %v; want %s", route, err, want)
		}
	}
	require("after.invalid")
	checkDNS("after.invalid", "192.0.2.2")
	if err := r.reloadGeoRoot(newRoot + "-missing"); err == nil {
		t.Fatal("missing Geo published")
	}
	if got, _ := r.RouteEpoch(); got != current.epoch {
		t.Fatal("candidate failure changed epoch")
	}
	if err := os.RemoveAll(oldRoot); err != nil {
		t.Fatal(err)
	}
	if err := r.restoreRouteView(current, old); err != nil {
		t.Fatal(err)
	}
	require("before.invalid")
	checkDNS("before.invalid", "192.0.2.1")
}
