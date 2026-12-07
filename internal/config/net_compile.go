package config

import (
	"fmt"
	"sort"
)

// declarationOrder maps each name of kind to its first position in
// p.Order.
func declarationOrder(p *Policy, kind Kind) map[string]int {
	out := map[string]int{}
	for i, name := range p.Order {
		if _, seen := out[name]; seen {
			continue
		}
		switch kind {
		case KindRule:
			if _, ok := p.Rules[name]; !ok {
				continue
			}
		default:
			continue
		}
		out[name] = i
	}
	return out
}

// mergeNetRules collects the enabled rules of every `net` endpoint in
// endpoints, once each, in evaluation order.
func mergeNetRules(endpoints map[string]*CompiledEndpoint, order map[string]int) []*CompiledRule {
	seen := map[*CompiledRule]bool{}
	var out []*CompiledRule
	for _, ce := range endpoints {
		if ce.Family != NetFamily {
			continue
		}
		for _, r := range ce.Rules {
			if r.Disabled || seen[r] {
				continue
			}
			seen[r] = true
			out = append(out, r)
		}
	}
	sortNetRules(out, order)
	return out
}

// sortNetRules orders `net` rules for first-match evaluation: higher
// priority first; at equal priority a deny before an allow; then
// declaration order.
func sortNetRules(rules []*CompiledRule, order map[string]int) {
	sort.SliceStable(rules, func(i, j int) bool {
		a, b := rules[i], rules[j]
		if a.Priority != b.Priority {
			return a.Priority > b.Priority
		}
		ad, bd := a.Outcome.Verdict == "deny", b.Outcome.Verdict == "deny"
		if ad != bd {
			return ad
		}
		oa, oka := order[a.Name]
		ob, okb := order[b.Name]
		if oka && okb && oa != ob {
			return oa < ob
		}
		return a.Name < b.Name
	})
}

// validateNetEndpoints checks the parts of a `net` endpoint that span
// blocks: its name and the credentials bound to it. It also sets
// cp.NetEnabled.
func validateNetEndpoints(cp *CompiledPolicy) error {
	names := make([]string, 0, len(cp.Endpoints))
	for name := range cp.Endpoints {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		ce := cp.Endpoints[name]
		if ce.Family != NetFamily {
			continue
		}
		cp.NetEnabled = true
		if ce.Tunnel != nil {
			return fmt.Errorf("endpoint \"net\" %q: a net endpoint cannot set tunnel", name)
		}
		if name == UnknownInspectEndpoint {
			return fmt.Errorf("endpoint \"net\" %q: the name %q is reserved for endpoint \"https\" \"unknown\"", name, name)
		}
		for _, cred := range ce.Credentials {
			if cred.Plugin == nil || cred.Plugin.Type != "passthrough" {
				typ := "?"
				if cred.Plugin != nil {
					typ = cred.Plugin.Type
				}
				return fmt.Errorf("endpoint \"net\" %q: credential %q is %s; only passthrough credentials can bind a net endpoint", name, credName(cred), typ)
			}
		}
	}
	return nil
}

func credName(e *Entity) string {
	if e == nil || e.Symbol == nil {
		return "?"
	}
	return e.Symbol.Name
}

// NetEnforcedFor reports whether the `net` rules decide the unclaimed
// flows of a peer served under profile, once the policy declares a
// `net` endpoint. A declared profile is enforced when it reaches a
// `net` endpoint. The reserved empty profile and an undeclared name
// serve nothing, so they are enforced with no rules. A policy with no
// profiles enforces every peer.
func (cp *CompiledPolicy) NetEnforcedFor(profile string) bool {
	if cp == nil || !cp.NetEnabled {
		return false
	}
	if prof, ok := cp.Profiles[profile]; ok && !IsReservedProfile(profile) {
		return profileReachesNet(prof)
	}
	return true
}

func profileReachesNet(prof *CompiledProfile) bool {
	for _, ce := range prof.Endpoints {
		if ce.Family == NetFamily {
			return true
		}
	}
	return false
}

// NetRulesFor returns the `net` rules a peer served under profile is
// held to. It follows the scoping of endpoint dispatch: a declared
// profile gets the rules of the `net` endpoints it reaches; a policy
// that declares no profile gives every peer every `net` rule; an
// undeclared name under a policy with profiles gets none.
func (cp *CompiledPolicy) NetRulesFor(profile string) []*CompiledRule {
	if cp == nil {
		return nil
	}
	if prof, ok := cp.Profiles[profile]; ok {
		return prof.NetRules
	}
	if !cp.DeclaresProfiles() {
		return cp.NetRules
	}
	return nil
}

// ProfilesWithoutNet lists, sorted, the declared profiles that reach
// no `net` endpoint. The `net` rules do not apply to them.
func (cp *CompiledPolicy) ProfilesWithoutNet() []string {
	if cp == nil || !cp.NetEnabled {
		return nil
	}
	var out []string
	for name, prof := range cp.Profiles {
		if IsReservedProfile(name) {
			continue
		}
		if !profileReachesNet(prof) {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}
