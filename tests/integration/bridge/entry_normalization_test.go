package router

import (
	"errors"
	"testing"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
)

func TestPC04EntryNormalization(t *testing.T) {
	rule := func(tag string) *RoutingRule {
		return &RoutingRule{RuleTag: tag, Networks: []net.Network{net.Network_TCP}, TargetTag: &RoutingRule_Tag{Tag: tag}}
	}
	r := startLuaRouter(t, `function HandleRoute() return "script", nil, nil end`, nil, &Config{DomainStrategy: Config_IpOnDemand, Rule: []*RoutingRule{rule("initial")}})
	assertRules := func(want ...string) {
		t.Helper()
		list := r.ListRule()
		if len(list) != len(want) {
			t.Fatalf("rules=%d want %d", len(list), len(want))
		}
		for i, tag := range want {
			if list[i].GetRuleTag() != tag {
				t.Fatalf("rule %d=%q want %q", i, list[i].GetRuleTag(), tag)
			}
		}
	}
	if err := r.AddRule(serial.ToTypedMessage(&Config{Rule: []*RoutingRule{rule("appended")}}), true); err != nil {
		t.Fatal(err)
	}
	assertRules("initial", "appended")
	if err := r.AddRule(serial.ToTypedMessage(&Config{Rule: []*RoutingRule{rule("replacement")}}), false); err != nil {
		t.Fatal(err)
	}
	assertRules("replacement")
	base := r.acquire()
	defer base.release()
	for name, cfg := range map[string]*Config{
		"absent":                nil,
		"explicit AsIs":         {Script: r.scriptSource, Rule: []*RoutingRule{rule("blocked")}},
		"explicit empty script": {DomainStrategy: Config_IpOnDemand, Rule: []*RoutingRule{rule("blocked")}},
		"incomplete rule":       {DomainStrategy: Config_IpOnDemand, Script: r.scriptSource, Rule: []*RoutingRule{{RuleTag: "invalid"}}},
	} {
		t.Run(name, func(t *testing.T) {
			if err := r.ReplaceRoutes(base.epoch, cfg, nil); err == nil {
				t.Fatal("partial or incompatible replacement accepted")
			}
			current := r.acquire()
			defer current.release()
			if current != base {
				t.Fatal("failure published candidate")
			}
			assertRules("replacement")
		})
	}
	valid := &Config{DomainStrategy: Config_IpOnDemand, Script: r.scriptSource, Rule: []*RoutingRule{rule("complete")}}
	if err := r.ReplaceRoutes(base.epoch, valid, map[string]string{"missing": "invalid"}); err == nil {
		t.Fatal("invalid override published")
	}
	assertRules("replacement")
	if err := r.ReplaceRoutes(base.epoch-1, valid, nil); !errors.Is(err, ErrRouteConflict) {
		t.Fatalf("expected conflict, got %v", err)
	}
	if err := r.ReplaceRoutes(base.epoch, valid, nil); err != nil {
		t.Fatal(err)
	}
	assertRules("complete")
	if epoch, ok := r.RouteEpoch(); !ok || epoch != base.epoch+1 {
		t.Fatalf("epoch=%d, want %d", epoch, base.epoch+1)
	}
	if _, err := r.PickRoute(pc04Flow("fixture.invalid", 1, nil)); err != nil {
		t.Fatal(err)
	}
}
