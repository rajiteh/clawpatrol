package config_test

import (
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"github.com/denoland/clawpatrol/internal/config"
	"github.com/denoland/clawpatrol/internal/config/match"
	netfacet "github.com/denoland/clawpatrol/internal/config/plugins/facets/net"
)

// netDesignConfig is the example from doc/net-flow-firewall-design.md.
const netDesignConfig = `
endpoint "net" "base"  {}
endpoint "net" "ci"    {}
endpoint "net" "guard" {}
endpoint "https" "github" { hosts = ["api.github.com"] }

rule "base-allow" {
  endpoint     = net.base
  verdict      = "allow"
  destinations = ["api.github.com:443", "*.pypi.org:443", "udp://pool.ntp.org:123"]
}

rule "ci-allow" {
  endpoint     = net.ci
  verdict      = "allow"
  destinations = ["registry.internal.example:8443", "10.20.0.0/16:5432"]
}

rule "no-payments" {
  endpoint     = net.ci
  verdict      = "deny"
  destinations = ["10.20.5.0/24"]
  reason       = "payments subnet"
}

rule "no-badsite" {
  endpoint     = net.guard
  verdict      = "deny"
  destinations = ["*.badsite.example:9090"]
  reason       = "badsite on 9090"
}

credential "bearer_token" "github" { endpoint = https.github }
credential "passthrough" "net-ci"   { endpoints = [net.base, net.ci, net.guard] }
credential "passthrough" "net-base" { endpoints = [net.base] }

profile "ci"    { credentials = [bearer_token.github, passthrough.net-ci] }
profile "basic" { credentials = [passthrough.net-base] }
profile "plain" { credentials = [bearer_token.github] }
`

func ruleNames(rules []*config.CompiledRule) []string {
	out := make([]string, len(rules))
	for i, r := range rules {
		out[i] = r.Name
	}
	return out
}

// TestCompileNetPassthroughBindsAndMerges covers the profile scoping:
// passthrough binds net endpoints, each profile gets the union of its
// net endpoints' rules, and the merged list is in evaluation order.
func TestCompileNetPassthroughBindsAndMerges(t *testing.T) {
	cp, err := loadCompile(t, netDesignConfig)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	if !cp.NetEnabled {
		t.Fatal("NetEnabled = false with net endpoints declared")
	}
	if got, want := ruleNames(cp.NetRulesFor("ci")), []string{"no-payments", "no-badsite", "base-allow", "ci-allow"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("ci rules = %v, want %v", got, want)
	}
	if got, want := ruleNames(cp.NetRulesFor("basic")), []string{"base-allow"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("basic rules = %v, want %v", got, want)
	}
	if got := cp.NetRulesFor("plain"); len(got) != 0 {
		t.Fatalf("plain rules = %v, want none", ruleNames(got))
	}
	if got := cp.NetRulesFor("undeclared"); got != nil {
		t.Fatalf("undeclared profile rules = %v, want none", ruleNames(got))
	}
	if got, want := cp.ProfilesWithoutNet(), []string{"plain"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("ProfilesWithoutNet = %v, want %v", got, want)
	}
	for profile, want := range map[string]bool{"ci": true, "basic": true, "plain": false, "undeclared": true, config.UnknownPeerEmptyProfile: true} {
		if got := cp.NetEnforcedFor(profile); got != want {
			t.Fatalf("NetEnforcedFor(%q) = %v, want %v", profile, got, want)
		}
	}
	r := cp.NetRulesFor("ci")[0]
	if len(r.Destinations) != 1 || r.Destinations[0].Prefix != netip.MustParsePrefix("10.20.5.0/24") {
		t.Fatalf("no-payments destinations = %+v", r.Destinations)
	}
	if r.Outcome.Reason != "payments subnet" {
		t.Fatalf("reason = %q", r.Outcome.Reason)
	}
}

// TestCompileNetSingleTenant: a config with no profiles gives every
// peer every net rule.
func TestCompileNetSingleTenant(t *testing.T) {
	cp, err := loadCompile(t, `
endpoint "net" "a" {}
endpoint "net" "b" {}
rule "a-allow" {
  endpoint = net.a
  verdict  = "allow"
}
rule "b-deny" {
  endpoints    = [net.a, net.b]
  verdict      = "deny"
  destinations = ["udp://10.0.0.0/8"]
}
`)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	if got, want := ruleNames(cp.NetRulesFor("anyone")), []string{"b-deny", "a-allow"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("rules = %v, want %v (deny first, shared rule once)", got, want)
	}
	if got := cp.ProfilesWithoutNet(); got != nil {
		t.Fatalf("ProfilesWithoutNet = %v, want none", got)
	}
	if !cp.NetEnforcedFor("anyone") {
		t.Fatal("single-tenant policy: NetEnforcedFor = false, want true")
	}
}

// TestCompileNetOrder pins priority first, then deny over allow, then
// declaration order.
func TestCompileNetOrder(t *testing.T) {
	cp, err := loadCompile(t, `
endpoint "net" "n" {}
rule "z-allow-low" {
  endpoint = net.n
  verdict  = "allow"
}
rule "y-allow-high" {
  endpoint = net.n
  verdict  = "allow"
  priority = 10
}
rule "b-deny-low" {
  endpoint = net.n
  verdict  = "deny"
}
rule "a-allow-low" {
  endpoint = net.n
  verdict  = "allow"
}
rule "off" {
  endpoint = net.n
  verdict  = "deny"
  disabled = true
}
`)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	want := []string{"y-allow-high", "b-deny-low", "z-allow-low", "a-allow-low"}
	if got := ruleNames(cp.NetRules); !reflect.DeepEqual(got, want) {
		t.Fatalf("rules = %v, want %v", got, want)
	}
}

func TestCompileNetOffWithoutNetEndpoints(t *testing.T) {
	cp, err := loadCompile(t, `
endpoint "https" "api" { hosts = ["api.example.com"] }
profile "default" { credentials = [] }
`)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	if cp.NetEnabled || cp.ProfilesWithoutNet() != nil {
		t.Fatalf("NetEnabled = %v, ProfilesWithoutNet = %v; want off", cp.NetEnabled, cp.ProfilesWithoutNet())
	}
}

// TestNetConditionMatcher compiles a condition over the net variables
// and runs it on a flow.
func TestNetConditionMatcher(t *testing.T) {
	cp, err := loadCompile(t, `
endpoint "net" "n" {}
rule "r" {
  endpoint  = net.n
  verdict   = "allow"
  condition = "net.proto == 'tcp' && net.dst_port == 22 && 'git.example' in net.dst_hosts && net.dst_host.endsWith('.example') && net.dst_ip.startsWith('192.0.2.')"
}
`)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	m := cp.NetRules[0].Matcher
	req := &match.Request{Family: "net", Meta: &netfacet.Meta{
		Proto: "tcp", DstIP: "192.0.2.1", DstPort: 22,
		DstHost: "git.example", DstHosts: []string{"git.example"},
	}}
	if got := m.Match(req).Result; got != match.Matched {
		t.Fatalf("Match = %v, want Matched", got)
	}
	req.Meta.(*netfacet.Meta).DstPort = 23
	if got := m.Match(req).Result; got != match.NoMatch {
		t.Fatalf("Match on port 23 = %v, want NoMatch", got)
	}
	empty := &match.Request{Family: "net", Meta: &netfacet.Meta{Proto: "udp", DstIP: "192.0.2.1", DstPort: 22}}
	if got := m.Match(empty).Result; got != match.NoMatch {
		t.Fatalf("Match with no names = %v, want NoMatch", got)
	}
}

func TestCompileNetRejections(t *testing.T) {
	cases := []struct {
		name, hcl, want string
	}{
		{"approve", `
endpoint "net" "n" {}
approver "human_approver" "ops" {
  channel = "#ops"
  timeout = 600
}
rule "r" {
  endpoint = net.n
  approve  = [human_approver.ops]
}`, `approve on net rule "r"`},
		{"credential pin", `
endpoint "net" "n" {}
credential "passthrough" "p" { endpoint = net.n }
rule "r" {
  endpoint   = net.n
  verdict    = "allow"
  credential = passthrough.p
}`, `credential pin on net rule "r"`},
		{"non-passthrough credential", `
endpoint "net" "n" {}
credential "bearer_token" "tok" { endpoint = net.n }
`, `only passthrough credentials can bind a net endpoint`},
		{"icmp", `
endpoint "net" "n" {}
rule "r" {
  endpoint     = net.n
  verdict      = "allow"
  destinations = ["icmp://8.8.8.8"]
}`, `"icmp://8.8.8.8": icmp is not relayed`},
		{"bad entry", `
endpoint "net" "n" {}
rule "r" {
  endpoint     = net.n
  verdict      = "allow"
  destinations = ["ok.example:443", "10.0.0.1/8"]
}`, `Rule "r" destinations entry "10.0.0.1/8"`},
		{"destinations on https", `
endpoint "https" "api" { hosts = ["api.example.com"] }
rule "r" {
  endpoint     = https.api
  verdict      = "allow"
  destinations = ["api.example.com"]
}`, `destinations is valid only on rules for`},
		{"reserved name", `
endpoint "net" "unknown" {}
`, `reserved for endpoint "https" "unknown"`},
		{"mixed families", `
endpoint "net" "n" {}
endpoint "https" "api" { hosts = ["api.example.com"] }
rule "r" {
  endpoints = [net.n, https.api]
  verdict   = "allow"
}`, `mixed families`},
		{"bad condition", `
endpoint "net" "n" {}
rule "r" {
  endpoint  = net.n
  verdict   = "allow"
  condition = "http.path == '/'"
}`, `Invalid CEL condition on rule "r"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gw, diags := config.LoadBytes([]byte(testGatewayPrefix+tc.hcl), "in.hcl")
			var msg string
			if diags.HasErrors() {
				msg = diags.Error()
			} else if _, err := config.Compile(gw); err != nil {
				msg = err.Error()
			}
			if msg == "" {
				t.Fatalf("config accepted, want an error containing %q", tc.want)
			}
			if !strings.Contains(strings.ReplaceAll(msg, "`", ""), tc.want) {
				t.Fatalf("error = %s\nwant it to contain %q", msg, tc.want)
			}
		})
	}
}

// TestNetRuleEmitRoundTrip pins that destinations survive emit.
func TestNetRuleEmitRoundTrip(t *testing.T) {
	gw, diags := config.LoadBytes([]byte(testGatewayPrefix+`
endpoint "net" "n" {}
rule "r" {
  endpoint     = net.n
  verdict      = "allow"
  destinations = ["udp://pool.ntp.org:123", "[2001:db8::/32]:443"]
}
`), "in.hcl")
	if diags.HasErrors() {
		t.Fatalf("load: %v", diags)
	}
	raw, err := config.Emit(gw)
	if err != nil {
		t.Fatalf("emit: %v", err)
	}
	out := string(raw)
	for _, want := range []string{`endpoint "net" "n"`, `"udp://pool.ntp.org:123"`, `"[2001:db8::/32]:443"`} {
		if !strings.Contains(out, want) {
			t.Fatalf("emit output lacks %s:\n%s", want, out)
		}
	}
	gw2, diags := config.LoadBytes([]byte(out), "emitted.hcl")
	if diags.HasErrors() {
		t.Fatalf("reload emitted config: %v\n%s", diags, out)
	}
	cp, err := config.Compile(gw2)
	if err != nil {
		t.Fatalf("compile emitted config: %v", err)
	}
	if n := len(cp.NetRules[0].Destinations); n != 2 {
		t.Fatalf("destinations after round trip = %d, want 2", n)
	}
}
