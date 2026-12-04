package main

// The `net` firewall: the decision for flows no endpoint claims.
//
// Every relay path runs relayDestAllowed first (the floor) and then
// netFlowDecision. For a peer whose profile reaches no `net` endpoint
// the decision is always allow, so the relay behaves as it did before
// the firewall.

import (
	"fmt"
	"log"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/denoland/clawpatrol/cmd/clawpatrol/dnsvip"
	"github.com/denoland/clawpatrol/internal/config"
	"github.com/denoland/clawpatrol/internal/config/facet"
	"github.com/denoland/clawpatrol/internal/config/runtime"
)

// applyNetPolicy pushes the process-wide parts of a loaded policy that
// the `net` firewall reads, and logs what it enforces.
func applyNetPolicy(policy *config.CompiledPolicy) {
	if policy == nil {
		return
	}
	dnsvip.SetFlowNameTTL(policy.FlowNameTTL)
	if !policy.NetEnabled {
		return
	}
	log.Printf("net firewall: on; a relayed flow from a profile with a net endpoint needs a net allow rule")
	if names := policy.ProfilesWithoutNet(); len(names) > 0 {
		log.Printf("net firewall: profile(s) with no net endpoint, not enforced: %s", strings.Join(names, ", "))
	}
}

// netVerdict is the outcome of netFlowDecision.
type netVerdict struct {
	// enforced is false when the peer's profile reaches no `net`
	// endpoint and for flows to the gateway's own address.
	enforced bool
	allow    bool
	rule     string
	endpoint string
	// reason is the text for Event.Reason: the rule name and its
	// reason, or the default-deny reason.
	reason string
	// host is the label used for the flow (Event.DstHost).
	host string
	// profile is the peer's profile the decision used.
	profile string
	facets  map[string]any
}

// netFlowDecision decides whether the relay may carry a flow no
// endpoint claimed. peer is the source address of the flow; sni, when
// set, is the TLS server name and the authoritative label. The caller
// has already applied the relay_destinations floor.
func (g *Gateway) netFlowDecision(peer, proto string, dstIP netip.Addr, dstPort uint16, sni string) netVerdict {
	return g.netFlowDecisionWith(func() string { return g.profileFor(peer) }, proto, dstIP, dstPort, sni)
}

// netFlowDecisionWith is netFlowDecision with the peer's profile read
// from profileOf. It calls profileOf only when the policy declares a
// `net` endpoint and dstIP is not the gateway's own.
func (g *Gateway) netFlowDecisionWith(profileOf func() string, proto string, dstIP netip.Addr, dstPort uint16, sni string) netVerdict {
	policy := g.Policy()
	if policy == nil || !policy.NetEnabled || g.isGatewayAddr(dstIP) {
		return netVerdict{allow: true}
	}
	profile := profileOf()
	if !policy.NetEnforcedFor(profile) {
		return netVerdict{allow: true}
	}
	flow := config.NetFlow{Proto: proto, IP: dstIP.Unmap(), Port: dstPort}
	if sni != "" {
		flow.Host = strings.ToLower(strings.TrimSuffix(sni, "."))
		flow.Hosts = []string{flow.Host}
	} else if names := dnsvip.Names(dstIP); len(names) > 0 {
		flow.Host = names[0]
		flow.Hosts = names
	}
	d := runtime.MatchNetFlow(policy.NetRulesFor(profile), flow)
	v := netVerdict{enforced: true, allow: d.Allow, host: flow.Host, profile: profile}
	if d.Rule != nil {
		v.rule = d.Rule.Name
		v.endpoint = netRuleEndpoint(policy, profile, d.Rule.Name)
		v.reason = fmt.Sprintf("net rule %q", d.Rule.Name)
		if d.Reason != "" {
			v.reason += ": " + d.Reason
		}
	} else {
		v.reason = d.Reason
	}
	req := runtime.NetFlowRequest(flow)
	if fr := facet.Lookup(config.NetFamily); fr != nil {
		v.facets = fr.Report(req)
		if profile != config.UnknownPeerEmptyProfile {
			v.facets["profile"] = profile
		}
	}
	return v
}

// dnsRelayCheck decides a DNS query the gateway relays to the
// resolver the agent addressed. The relay is a UDP flow to dstIP:53:
// the floor runs first, then the `net` rules. The query itself is
// never inspected.
func (g *Gateway) dnsRelayCheck(peer, dstIP string) error {
	peer = canonicalPeerIP(peer)
	if err := g.relayDestOK(dstIP); err != nil {
		return err
	}
	ip, _ := netip.ParseAddr(dstIP) // relayDestOK parsed it
	v := g.netFlowDecision(peer, config.NetProtoUDP, ip, 53, "")
	if v.allow {
		return nil
	}
	g.emitUDPNetDeny(peer, netip.AddrPortFrom(ip.Unmap(), 53), v)
	return &netFlowRefusal{reason: v.reason}
}

// netFlowRefusal is the error a dial returns when the `net` rules
// refuse the destination.
type netFlowRefusal struct{ reason string }

func (e *netFlowRefusal) Error() string { return e.reason }

// label stamps the rule and flow fields onto a relay event and leaves
// its Action and Reason alone (a dial that failed after an allow).
func (v netVerdict) label(ev *Event) {
	if !v.enforced {
		return
	}
	ev.Family = config.NetFamily
	ev.Rule = v.rule
	ev.Endpoint = v.endpoint
	ev.DstHost = v.host
	ev.Facets = v.facets
}

// apply stamps the verdict onto a relay event.
func (v netVerdict) apply(ev *Event) {
	if !v.enforced {
		return
	}
	v.label(ev)
	if v.allow {
		ev.Action = "allow"
	} else {
		ev.Action = "deny"
	}
	ev.Reason = v.reason
}

// netRuleEndpoint names the `net` endpoint a rule is reached through
// for profile: the first, by name, that carries the rule.
func netRuleEndpoint(policy *config.CompiledPolicy, profile, rule string) string {
	eps := policy.Endpoints
	if prof, ok := policy.Profiles[profile]; ok {
		eps = prof.Endpoints
	}
	names := make([]string, 0, len(eps))
	for name, ce := range eps {
		if ce.Family == config.NetFamily {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	for _, name := range names {
		for _, r := range eps[name].Rules {
			if r.Name == rule {
				return name
			}
		}
	}
	return ""
}

// isGatewayAddr reports whether ip is one of the gateway's own tunnel
// addresses. Flows to it are never subject to `net` rules.
func (g *Gateway) isGatewayAddr(ip netip.Addr) bool {
	ip = ip.Unmap()
	if wg := globalWG; wg != nil && wg.serverIP.IsValid() {
		// canonicalPeerIP maps the gateway's fd77:: address to its IPv4.
		if c, err := netip.ParseAddr(canonicalPeerIP(ip.String())); err == nil && c == wg.serverIP {
			return true
		}
	}
	if g.tailscaleIP != "" {
		if ts, err := netip.ParseAddr(g.tailscaleIP); err == nil && ts == ip {
			return true
		}
	}
	return false
}

// netDenyLimiter drops repeat deny events for one flow tuple. A
// refused UDP flow has no endpoint, so every retried datagram is a new
// flow to the forwarder.
type netDenyLimiter struct {
	mu   sync.Mutex
	last map[string]time.Time
}

const (
	netDenyEventGap  = 10 * time.Second
	netDenyEventKeys = 4096
)

var netDenyEvents = &netDenyLimiter{last: map[string]time.Time{}}

// allow reports whether a deny event for key should be emitted now.
func (l *netDenyLimiter) allow(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if t, ok := l.last[key]; ok && now.Sub(t) < netDenyEventGap {
		return false
	}
	if len(l.last) >= netDenyEventKeys {
		for k, t := range l.last {
			if now.Sub(t) >= netDenyEventGap {
				delete(l.last, k)
			}
		}
		if len(l.last) >= netDenyEventKeys {
			l.last = map[string]time.Time{}
		}
	}
	l.last[key] = now
	return true
}

// emitUDPNetDeny logs and records a UDP flow the `net` rules refused.
// peer is the source address of the flow.
func (g *Gateway) emitUDPNetDeny(peer string, dst netip.AddrPort, v netVerdict) {
	if !netDenyEvents.allow(peer+">udp:"+dst.String(), time.Now()) {
		return
	}
	log.Printf("relay udp %s: %s", dst, v.reason)
	if g.sink == nil || !g.knownRelayPeer(peer) {
		return
	}
	agentIP := peer
	if g.onboard != nil {
		agentIP = g.onboard.AgentIPFor(peer)
	}
	ev := Event{Mode: "relay", AgentIP: agentIP, Agent: v.profile, Host: dst.String()}
	v.apply(&ev)
	g.sink.Emit(ev)
}

// knownRelayPeer gates relay events on the peer being a known device,
// as wgRelay does.
func (g *Gateway) knownRelayPeer(peer string) bool {
	return g.onboard == nil || g.hasDeviceRow(peer)
}
