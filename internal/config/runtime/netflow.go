package runtime

import (
	"github.com/denoland/clawpatrol/internal/config"
	"github.com/denoland/clawpatrol/internal/config/match"
	netfacet "github.com/denoland/clawpatrol/internal/config/plugins/facets/net"
)

// NetDefaultDenyReason is the reason of a flow no `net` rule matched.
const NetDefaultDenyReason = "no matching allow rule"

// NetDecision is the outcome of the `net` rules for one flow.
type NetDecision struct {
	Allow bool
	// Rule is the rule that decided, nil for the default deny.
	Rule   *config.CompiledRule
	Reason string
}

// NetFlowRequest builds the match.Request the `net` facet reads.
func NetFlowRequest(f config.NetFlow) *match.Request {
	ip := ""
	if f.IP.IsValid() {
		ip = f.IP.Unmap().String()
	}
	return &match.Request{
		Family: config.NetFamily,
		Meta: &netfacet.Meta{
			Proto:    f.Proto,
			DstIP:    ip,
			DstPort:  f.Port,
			DstHost:  f.Host,
			DstHosts: f.Hosts,
		},
	}
}

// MatchNetFlow runs rules, already in evaluation order, against one
// flow. The first rule whose destinations (when set) and condition
// (when set) match decides. A condition that cannot be evaluated
// denies. No match denies.
func MatchNetFlow(rules []*config.CompiledRule, f config.NetFlow) NetDecision {
	req := NetFlowRequest(f)
	for _, r := range rules {
		if r.Disabled {
			continue
		}
		if len(r.Destinations) > 0 && !anyDestination(r.Destinations, f) {
			continue
		}
		if r.Matcher != nil {
			switch d := r.Matcher.Match(req); d.Result {
			case match.NoMatch:
				continue
			case match.Unevaluable:
				synth := synthesizeUnevaluableDeny(r, req, d.Detail)
				return NetDecision{Rule: synth, Reason: synth.Outcome.Reason}
			}
		}
		return NetDecision{Allow: r.Outcome.Verdict == "allow", Rule: r, Reason: r.Outcome.Reason}
	}
	return NetDecision{Reason: NetDefaultDenyReason}
}

func anyDestination(dests []config.NetDestination, f config.NetFlow) bool {
	for _, d := range dests {
		if d.Matches(f) {
			return true
		}
	}
	return false
}
