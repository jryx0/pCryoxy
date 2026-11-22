package dns

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xtls/xray-core/common/geodata"
	featureDNS "github.com/xtls/xray-core/features/dns"
	"google.golang.org/protobuf/proto"
)

func TestPC04DNSGeoCandidate(t *testing.T) {
	write := func(path string, data []byte) {
		t.Helper()
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	script := filepath.Join(t.TempDir(), "dns.lua")
	write(script, []byte(`local geo = require("xray.geodata")
local ip = geo.BuildIPMatcher("geoip:TEST")
function HandleDNSQuery(domain)
  local site = geo.BuildDomainMatcher("geosite:TEST")
  if site:MatchAny(domain) then error("candidate matched") end
  error("candidate missed")
end`))
	rule := func(code string) *geodata.DomainRule {
		return &geodata.DomainRule{Value: &geodata.DomainRule_Geosite{Geosite: &geodata.GeoSiteRule{File: "geosite.dat", Code: code}}}
	}
	cfg := &Config{Script: script, StaticHosts: []*Config_HostMapping{{Domain: rule("HOST"), Ip: [][]byte{{192, 0, 2, 1}}}}}
	prepare := func(domain string) *DNS {
		t.Helper()
		root := t.TempDir()
		for file, fixture := range map[string]proto.Message{
			"geosite.dat": &geodata.GeoSiteList{Entry: []*geodata.GeoSite{
				{Code: "HOST", Domain: []*geodata.Domain{{Type: geodata.Domain_Full, Value: "host." + domain}}},
				{Code: "TEST", Domain: []*geodata.Domain{{Type: geodata.Domain_Full, Value: domain}}},
			}},
			"geoip.dat": &geodata.GeoIPList{Entry: []*geodata.GeoIP{{Code: "TEST", Cidr: []*geodata.CIDR{{Ip: []byte{192, 0, 2, 1}, Prefix: 32}}}}},
		} {
			raw, err := proto.Marshal(fixture)
			if err != nil {
				t.Fatal(err)
			}
			write(filepath.Join(root, file), raw)
		}
		geo, err := geodata.FreezeVersionMatchers(root)
		if err != nil {
			t.Fatal(err)
		}
		d, err := newDNS(context.Background(), cfg, geo)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.RemoveAll(root); err != nil {
			t.Fatal(err)
		}
		if err := d.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = d.Close() })
		return d
	}
	old, next := prepare("old.invalid"), prepare("new.invalid")
	option := featureDNS.IPOption{IPv4Enable: true}
	for _, v := range []struct {
		d      *DNS
		domain string
	}{{old, "old.invalid"}, {next, "new.invalid"}, {old, "old.invalid"}} {
		ips, _, err := v.d.LookupIP("host."+v.domain, option)
		if err != nil || len(ips) != 1 || ips[0].String() != "192.0.2.1" {
			t.Fatalf("hosts(%s): %v, %v", v.domain, ips, err)
		}
		_, _, err = v.d.LookupIP(v.domain, option)
		if err == nil || !strings.Contains(err.Error(), "candidate matched") {
			t.Fatalf("Lua(%s): %v", v.domain, err)
		}
	}
}
