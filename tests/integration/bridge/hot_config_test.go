// This test is also runnable with go test -overlay in the fixed Xray router package.
package router_test

import (
	"context"
	"strings"
	"testing"

	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	routing_session "github.com/xtls/xray-core/features/routing/session"
)

func TestPC04RejectsHotConfigWithoutPublishing(t *testing.T) {
	config := func(strategy router.Config_DomainStrategy, script, tag string) *router.Config {
		return &router.Config{
			DomainStrategy: strategy,
			Script:         script,
			Rule: []*router.RoutingRule{{
				Networks:  []net.Network{net.Network_TCP},
				TargetTag: &router.RoutingRule_Tag{Tag: tag},
			}},
		}
	}
	for _, tt := range []struct {
		name        string
		strategy    router.Config_DomainStrategy
		script      string
		appendRules bool
		wantError   string
	}{
		{"strategy replacement", router.Config_IpOnDemand, "", false, "domainStrategy"},
		{"strategy append", router.Config_IpIfNonMatch, "", true, "domainStrategy"},
		{"script replacement", router.Config_AsIs, "would-not-be-installed.lua", false, "script"},
		{"script append", router.Config_AsIs, "would-not-be-installed.lua", true, "script"},
		{"same config", router.Config_AsIs, "", false, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := new(router.Router)
			if err := r.Init(context.Background(), config(router.Config_AsIs, "", "old"), nil, nil, nil); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = r.Close() })
			err := r.AddRule(serial.ToTypedMessage(config(tt.strategy, tt.script, "new")), tt.appendRules)
			want := "new"
			if tt.wantError != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantError) {
					t.Fatalf("AddRule error = %v, want explicit %s rejection", err, tt.wantError)
				}
				if rules := r.ListRule(); len(rules) != 1 {
					t.Fatalf("rejected update left %d rules, want 1", len(rules))
				}
				want = "old"
			} else if err != nil {
				t.Fatal(err)
			}
			ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{
				Target: net.TCPDestination(net.DomainAddress("fixture.invalid"), 80),
			}})
			got, err := r.PickRoute(routing_session.AsRoutingContext(ctx))
			if err != nil {
				t.Fatal(err)
			}
			if tag := got.GetOutboundTag(); tag != want {
				t.Fatalf("active route after AddRule = %q, want %q", tag, want)
			}
		})
	}
}
