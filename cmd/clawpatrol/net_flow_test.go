package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/denoland/clawpatrol/cmd/clawpatrol/dnsvip"
	"github.com/denoland/clawpatrol/internal/config"
)

// netFlowTestHCL is the example from doc/net-flow-firewall-design.md.
const netFlowTestHCL = `gateway {
  state_dir  = "/opt/clawpatrol"
  public_url = "https://gw.example.test"
  wireguard { subnet_cidr = "10.55.0.0/24" }
}

endpoint "net" "base"  {}
endpoint "net" "ci"    {}
endpoint "net" "guard" {}
endpoint "https" "github" { hosts = ["api.github.com"] }

rule "base-allow" {
  endpoint     = net.base
  verdict      = "allow"
  destinations = ["api.github.com:443", "*.pypi.org:443", "udp://pool.ntp.org:123", "udp://192.0.2.53:53"]
}

rule "ci-allow" {
  endpoint     = net.ci
  verdict      = "allow"
  destinations = ["registry.internal.example:8443", "10.20.0.0/16:5432", "127.0.0.0/8"]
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
credential "passthrough" "net-guard" { endpoints = [net.guard] }

profile "basic" { credentials = [passthrough.net-base] }
profile "ci"    { credentials = [bearer_token.github, passthrough.net-ci] }
profile "plain" { credentials = [bearer_token.github] }
profile "locked" { credentials = [passthrough.net-guard] }
`

const (
	netPeerCI     = "10.55.0.2"
	netPeerBasic  = "10.55.0.3"
	netPeerPlain  = "10.55.0.4"
	netPeerLocked = "10.55.0.5"
)

// netFlowTestGateway is a gateway running netFlowTestHCL, with one
// known device per profile. The relay floor admits loopback so the
// relay tests can reach a local listener.
func netFlowTestGateway(t *testing.T, res relayResolver) (*Gateway, *recordingDialer, *Sink) {
	t.Helper()
	g, d := relayDialTestGateway(t, res, false)
	gw, diags := config.LoadBytes([]byte(netFlowTestHCL), "net-flow-test.hcl")
	if diags.HasErrors() {
		t.Fatalf("load: %v", diags)
	}
	policy, err := config.Compile(gw)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	policy.RelayAllowCIDRs = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
	g.cfg.Store(gw)
	g.policy.Store(policy)
	g.onboard = newOnboardRegistry()
	for ip, profile := range map[string]string{netPeerCI: "ci", netPeerBasic: "basic", netPeerPlain: "plain", netPeerLocked: "locked"} {
		g.onboard.profileByIP[ip] = profile
		g.onboard.knownDeviceIPs[ip] = true
	}
	sink, err := NewSink(nil, 16)
	if err != nil {
		t.Fatalf("NewSink: %v", err)
	}
	g.sink = sink
	return g, d, sink
}

// TestNetFlowDecision covers the decision itself: per-profile rule
// lists, deny beating allow, the default deny, and the DNS name label.
func TestNetFlowDecision(t *testing.T) {
	g, _, _ := netFlowTestGateway(t, &tableResolver{})
	ip := netip.MustParseAddr
	dnsvip.Record("api.github.com", []netip.Addr{ip("140.82.112.6")}, 30)
	dnsvip.Record("x.badsite.example", []netip.Addr{ip("10.20.1.9")}, 30)

	cases := []struct {
		name, peer, proto, dst string
		port                   uint16
		allow                  bool
		rule, host             string
	}{
		{"ci subnet allow", netPeerCI, "tcp", "10.20.1.1", 5432, true, "ci-allow", ""},
		{"ci payments deny", netPeerCI, "tcp", "10.20.5.7", 5432, false, "no-payments", ""},
		{"ci default deny", netPeerCI, "tcp", "10.20.1.1", 22, false, "", ""},
		{"ci name label", netPeerCI, "tcp", "140.82.112.6", 443, true, "base-allow", "api.github.com"},
		{"ci guard deny beats subnet allow", netPeerCI, "tcp", "10.20.1.9", 9090, false, "no-badsite", "x.badsite.example"},
		{"basic name label", netPeerBasic, "tcp", "140.82.112.6", 443, true, "base-allow", "api.github.com"},
		{"basic no ci rules", netPeerBasic, "tcp", "10.20.1.1", 5432, false, "", ""},
		{"basic wrong port", netPeerBasic, "tcp", "140.82.112.6", 22, false, "", "api.github.com"},
		{"basic udp wrong proto", netPeerBasic, "udp", "140.82.112.6", 443, false, "", "api.github.com"},
		{"locked deny-only endpoint", netPeerLocked, "tcp", "140.82.112.6", 443, false, "", "api.github.com"},
		{"locked deny rule", netPeerLocked, "tcp", "10.20.1.9", 9090, false, "no-badsite", "x.badsite.example"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v := g.netFlowDecision(tc.peer, tc.proto, ip(tc.dst), tc.port, "")
			if !v.enforced {
				t.Fatal("enforced = false with net endpoints declared")
			}
			if v.allow != tc.allow || v.rule != tc.rule || v.host != tc.host {
				t.Fatalf("got allow=%v rule=%q host=%q, want allow=%v rule=%q host=%q", v.allow, v.rule, v.host, tc.allow, tc.rule, tc.host)
			}
			if tc.rule == "" && v.reason != "no matching allow rule" {
				t.Fatalf("reason = %q, want the default deny", v.reason)
			}
			if tc.rule != "" && !strings.Contains(v.reason, strconv.Quote(tc.rule)) {
				t.Fatalf("reason = %q, want it to name rule %q", v.reason, tc.rule)
			}
		})
	}

	v := g.netFlowDecision(netPeerCI, "tcp", ip("10.20.5.7"), 5432, "")
	if v.endpoint != "ci" || v.reason != `net rule "no-payments": payments subnet` {
		t.Fatalf("endpoint = %q reason = %q", v.endpoint, v.reason)
	}
	if v.facets["dst_ip"] != "10.20.5.7" || v.facets["profile"] != "ci" {
		t.Fatalf("facets = %v", v.facets)
	}
}

// A profile that reaches no net endpoint is not enforced, even when
// other profiles are. A device whose profile is no longer declared is
// served nothing, so it stays enforced with no rules.
func TestNetFlowDecisionProfileWithoutNet(t *testing.T) {
	g, _, _ := netFlowTestGateway(t, &tableResolver{})
	dst := netip.MustParseAddr("10.20.5.7")
	if v := g.netFlowDecision(netPeerPlain, "tcp", dst, 22, ""); !v.allow || v.enforced {
		t.Fatalf("plain: got allow=%v enforced=%v, want allow and not enforced", v.allow, v.enforced)
	}
	g.onboard.profileByIP[netPeerPlain] = "removed"
	if v := g.netFlowDecision(netPeerPlain, "tcp", dst, 22, ""); v.allow || !v.enforced {
		t.Fatalf("removed profile: got allow=%v enforced=%v, want an enforced deny", v.allow, v.enforced)
	}
}

// With no net endpoint declared, nothing is enforced.
func TestNetFlowDecisionOffWithoutNetEndpoints(t *testing.T) {
	g, _ := relayDialTestGateway(t, &tableResolver{}, false)
	v := g.netFlowDecision(netPeerCI, "tcp", netip.MustParseAddr("10.20.5.7"), 22, "")
	if !v.allow || v.enforced {
		t.Fatalf("got allow=%v enforced=%v, want allow and not enforced", v.allow, v.enforced)
	}
	ev := Event{Action: "allow"}
	v.apply(&ev)
	if ev.Family != "" || ev.Reason != "" {
		t.Fatalf("apply changed an unenforced event: %+v", ev)
	}
}

// The gateway's own tunnel address is not subject to net rules.
func TestNetFlowDecisionSkipsGatewayAddress(t *testing.T) {
	g, _, _ := netFlowTestGateway(t, &tableResolver{})
	g.tailscaleIP = "100.100.1.1"
	if v := g.netFlowDecision(netPeerPlain, "tcp", netip.MustParseAddr("100.100.1.1"), 22, ""); !v.allow {
		t.Fatalf("gateway address denied: %s", v.reason)
	}
}

// The gateway's WireGuard address, in either family, is not subject to
// net rules.
func TestNetFlowDecisionSkipsWGAddress(t *testing.T) {
	g, _, _ := netFlowTestGateway(t, &tableResolver{})
	prev := globalWG
	globalWG = &WGServer{serverIP: netip.MustParseAddr("10.55.0.1")}
	t.Cleanup(func() { globalWG = prev })
	for addr, want := range map[string]bool{"10.55.0.1": true, "fd77::1": true, "fd77::2": false, "10.55.0.2": false} {
		if got := g.isGatewayAddr(netip.MustParseAddr(addr)); got != want {
			t.Errorf("isGatewayAddr(%s) = %v, want %v", addr, got, want)
		}
	}
}

// The floor runs first: a destination it refuses is refused even when
// a net rule allows it, and the event names the floor's reason.
func TestWgRelayNetFloorFirst(t *testing.T) {
	g, _, sink := netFlowTestGateway(t, &tableResolver{})
	g.policy.Load().RelayAllowCIDRs = nil
	agent, gw := net.Pipe()
	defer func() { _ = agent.Close() }()
	g.onboard.knownDeviceIPs[peerIP(gw)] = true
	g.onboard.profileByIP[peerIP(gw)] = "ci"

	g.wgRelay(gw, "127.0.0.1", 9)
	ev := awaitRelayEvent(t, sink)
	if ev.Action != "deny" || !strings.Contains(ev.Reason, "loopback") || ev.Family != "" {
		t.Fatalf("event = %+v, want the floor's loopback refusal", ev)
	}
}

// A destination the net rules refuse is refused before the dial, and
// the event carries the rule, the reason and the name label.
func TestWgRelayNetDeny(t *testing.T) {
	g, _, sink := netFlowTestGateway(t, &tableResolver{})
	dnsvip.Record("pay.internal.example", []netip.Addr{netip.MustParseAddr("10.20.5.8")}, 30)
	g.policy.Load().RelayAllowCIDRs = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	agent, gw := net.Pipe()
	defer func() { _ = agent.Close() }()
	g.onboard.knownDeviceIPs[peerIP(gw)] = true
	g.onboard.profileByIP[peerIP(gw)] = "ci"

	start := time.Now()
	g.wgRelay(gw, "10.20.5.8", 5432)
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("wgRelay took %s; the net deny has to land before the dial", elapsed)
	}
	ev := awaitRelayEvent(t, sink)
	if ev.Action != "deny" || ev.Rule != "no-payments" || ev.Family != "net" || ev.Endpoint != "ci" {
		t.Fatalf("event = %+v", ev)
	}
	if ev.Reason != `net rule "no-payments": payments subnet` || ev.DstHost != "pay.internal.example" {
		t.Fatalf("reason = %q dst_host = %q", ev.Reason, ev.DstHost)
	}
	if ev.Facets["dst_host"] != "pay.internal.example" {
		t.Fatalf("facets = %v, want dst_host persisted", ev.Facets)
	}
}

// An allowed destination is relayed and the allow event names the rule.
func TestWgRelayNetAllow(t *testing.T) {
	g, _, sink := netFlowTestGateway(t, &tableResolver{})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			_ = c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	agent, gw := net.Pipe()
	_ = agent.Close()
	g.onboard.knownDeviceIPs[peerIP(gw)] = true
	g.onboard.profileByIP[peerIP(gw)] = "ci"

	g.wgRelay(gw, "127.0.0.1", port)
	ev := awaitRelayEvent(t, sink)
	if ev.Action != "allow" || ev.Rule != "ci-allow" || ev.Family != "net" {
		t.Fatalf("event = %+v, want an allow by ci-allow", ev)
	}
}

// An allowed flow whose dial fails is an error, not a deny, and keeps
// the rule that allowed it.
func TestWgRelayNetDialError(t *testing.T) {
	g, _, sink := netFlowTestGateway(t, &tableResolver{})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	agent, gw := net.Pipe()
	_ = agent.Close()
	g.onboard.knownDeviceIPs[peerIP(gw)] = true
	g.onboard.profileByIP[peerIP(gw)] = "ci"

	g.wgRelay(gw, "127.0.0.1", port)
	ev := awaitRelayEvent(t, sink)
	if ev.Action != "error" || ev.Rule != "ci-allow" || ev.Family != "net" {
		t.Fatalf("event = %+v, want an error labeled ci-allow", ev)
	}
}

// unknown_host = "passthrough" runs the net rules at the splice, with
// the SNI as the only name. A name another flow resolved to the same
// address does not count.
func TestSpliceNetRules(t *testing.T) {
	ip := netip.MustParseAddr
	dnsvip.Record("api.github.com", []netip.Addr{ip("140.82.112.7")}, 30)

	t.Run("allowed sni", func(t *testing.T) {
		res := &tableResolver{answers: [][]netip.Addr{{ip("151.101.0.223")}}}
		g, d, sink := netFlowTestGateway(t, res)
		agent, gw := net.Pipe()
		defer func() { _ = agent.Close() }()
		g.onboard.profileByIP[peerIP(gw)] = "basic"
		g.splice(gw, "files.pypi.org", true)
		if len(d.asked) != 1 || d.asked[0] != "151.101.0.223:443" {
			t.Fatalf("dialer asked = %v, want the resolved address", d.asked)
		}
		ev := awaitRelayEvent(t, sink)
		if ev.Rule != "base-allow" || ev.DstHost != "files.pypi.org" {
			t.Fatalf("event = %+v", ev)
		}
	})

	t.Run("sni cannot borrow a name", func(t *testing.T) {
		res := &tableResolver{answers: [][]netip.Addr{{ip("140.82.112.7")}}}
		g, d, sink := netFlowTestGateway(t, res)
		agent, gw := net.Pipe()
		defer func() { _ = agent.Close() }()
		g.onboard.profileByIP[peerIP(gw)] = "basic"
		g.splice(gw, "evil.example", true)
		if len(d.asked) != 0 {
			t.Fatalf("dialer asked = %v, want no dial", d.asked)
		}
		ev := awaitRelayEvent(t, sink)
		if ev.Action != "deny" || ev.Family != "net" || ev.DstHost != "evil.example" || !strings.Contains(ev.Reason, "no matching allow rule") {
			t.Fatalf("event = %+v", ev)
		}
	})

	t.Run("no net check when not asked", func(t *testing.T) {
		res := &tableResolver{answers: [][]netip.Addr{{ip("140.82.112.7")}}}
		g, d, _ := netFlowTestGateway(t, res)
		agent, gw := net.Pipe()
		defer func() { _ = agent.Close() }()
		g.splice(gw, "evil.example", false)
		if len(d.asked) != 1 {
			t.Fatalf("dialer asked = %v, want one dial", d.asked)
		}
	})
}

// dialRelayHostFor refuses on the check, and reports it as a net
// refusal, not a floor refusal.
func TestDialRelayHostForCheck(t *testing.T) {
	res := &tableResolver{answers: [][]netip.Addr{{netip.MustParseAddr("93.184.216.34")}}}
	g, d := relayDialTestGateway(t, res, false)
	_, err := g.dialRelayHostFor(context.Background(), "x.example", 443, func(netip.Addr) error {
		return &netFlowRefusal{reason: "no"}
	})
	var nr *netFlowRefusal
	var fr *relayDestRefusal
	if !errors.As(err, &nr) || errors.As(err, &fr) {
		t.Fatalf("err = %v, want a net refusal only", err)
	}
	if len(d.asked) != 0 {
		t.Fatalf("dialer asked = %v, want no dial", d.asked)
	}
}

// The tsnet UDP catch-all drops a flow the net rules refuse, records
// one event per flow tuple, and still relays an allowed one.
func TestTsnetUDPNetRules(t *testing.T) {
	g, _, sink := netFlowTestGateway(t, &tableResolver{})
	ip := netip.MustParseAddr
	dnsvip.Record("pool.ntp.org", []netip.Addr{ip("162.159.200.1")}, 30)
	src := ip(netPeerBasic)

	if got := g.tsnetUDPDisposition(netip.AddrPortFrom(ip("162.159.200.1"), 123), src); got == udpDrop {
		t.Fatal("allowed ntp flow dropped")
	}
	denied := netip.AddrPortFrom(ip("198.51.100.20"), 123)
	for range 3 {
		if got := g.tsnetUDPDisposition(denied, src); got != udpDrop {
			t.Fatalf("disposition = %v, want udpDrop", got)
		}
	}
	ev := awaitRelayEvent(t, sink)
	if ev.Action != "deny" || ev.Family != "net" || ev.Host != "198.51.100.20:123" {
		t.Fatalf("event = %+v", ev)
	}
	recent, _, cancel := sink.RecentAndSubscribe()
	cancel()
	if len(recent) != 1 {
		t.Fatalf("events = %d, want one per flow tuple", len(recent))
	}
}

// A DNS query the gateway relays to the agent's resolver is a UDP flow
// to that resolver on port 53: the floor runs first, then the net rules.
func TestDNSRelayCheck(t *testing.T) {
	g, _, sink := netFlowTestGateway(t, &tableResolver{})
	g.policy.Load().RelayAllowCIDRs = []netip.Prefix{
		netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("192.0.2.0/24"),
	}

	if err := g.dnsRelayCheck(netPeerBasic, "192.0.2.53"); err != nil {
		t.Fatalf("allowed resolver refused: %v", err)
	}
	// ci allows 127.0.0.0/8 on TCP only, so UDP/53 is the default deny.
	var refusal *netFlowRefusal
	if err := g.dnsRelayCheck(netPeerCI, "127.0.0.1"); !errors.As(err, &refusal) {
		t.Fatalf("err = %v, want a net refusal", err)
	}
	ev := awaitRelayEvent(t, sink)
	if ev.Action != "deny" || ev.Family != "net" || ev.Host != "127.0.0.1:53" {
		t.Fatalf("event = %+v", ev)
	}

	// A query from the peer's WireGuard IPv6 address is held to the
	// peer's own profile: locked has no allow for the resolver.
	if err := g.dnsRelayCheck("fd77::5", "192.0.2.53"); !errors.As(err, &refusal) {
		t.Fatalf("fd77::5: err = %v, want the locked profile's refusal", err)
	}

	// The floor refuses before the net rules see the flow.
	g.policy.Load().RelayAllowCIDRs = nil
	if err := g.dnsRelayCheck(netPeerBasic, "127.0.0.1"); err == nil || errors.As(err, &refusal) {
		t.Fatalf("err = %v, want the floor's refusal", err)
	}

	// With no net endpoint only the floor applies.
	g.policy.Load().NetEnabled = false
	if err := g.dnsRelayCheck(netPeerCI, "192.0.2.53"); err != nil {
		t.Fatalf("net off: %v", err)
	}
}

// The tsnet UDP hook resolves the profile from the registry alone,
// aliases included.
func TestTsnetUDPProfile(t *testing.T) {
	g, _, _ := netFlowTestGateway(t, &tableResolver{})
	alias := "fd7a:115c:a1e0::2"
	g.onboard.canonicalByAlias[alias] = netPeerCI
	if got := g.tsnetUDPProfile(netip.MustParseAddr(alias)); got != "ci" {
		t.Fatalf("alias profile = %q, want ci", got)
	}
	if got, want := g.tsnetUDPProfile(netip.MustParseAddr("100.64.9.9")), g.unknownPeerProfile("100.64.9.9"); got != want {
		t.Fatalf("unknown peer profile = %q, want %q", got, want)
	}
}

func TestNetDenyLimiter(t *testing.T) {
	l := &netDenyLimiter{last: map[string]time.Time{}}
	now := time.Unix(1000, 0)
	if !l.allow("a", now) || l.allow("a", now.Add(time.Second)) {
		t.Fatal("repeat inside the gap was not suppressed")
	}
	if !l.allow("a", now.Add(netDenyEventGap)) {
		t.Fatal("repeat after the gap was suppressed")
	}
	for i := range netDenyEventKeys + 5 {
		l.allow(strconv.Itoa(i), now)
	}
	if len(l.last) > netDenyEventKeys {
		t.Fatalf("limiter holds %d keys, bound %d", len(l.last), netDenyEventKeys)
	}
}
