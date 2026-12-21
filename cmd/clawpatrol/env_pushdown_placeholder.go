package main

import "github.com/denoland/clawpatrol/internal/config"

// withProfilePlaceholder returns vars with the placeholder that prof
// gives ent, so the agent sends the value the dispatch gate expects.
// The placeholder comes from the profile's dispatch table (block side
// or profile inline). Vars stay unchanged when ent has no placeholder,
// or when the plugin pushes more than one distinct value (for example
// a key ID and a secret), because one placeholder cannot replace both.
func withProfilePlaceholder(prof *config.CompiledProfile, ent *config.Entity, vars []config.EnvVar) []config.EnvVar {
	ph := profileCredentialPlaceholder(prof, ent)
	if ph == "" || len(vars) == 0 {
		return vars
	}
	for _, ev := range vars[1:] {
		if ev.Value != vars[0].Value {
			return vars
		}
	}
	out := make([]config.EnvVar, len(vars))
	for i, ev := range vars {
		ev.Value = ph
		out[i] = ev
	}
	return out
}

// profileCredentialPlaceholder returns the placeholder of ent in prof's
// dispatch table, or "". The value is the same on every endpoint the
// credential binds, because block-side and profile-inline values are
// per (profile, credential).
func profileCredentialPlaceholder(prof *config.CompiledProfile, ent *config.Entity) string {
	if prof == nil || ent == nil {
		return ""
	}
	for _, ccs := range prof.EndpointCredentials {
		for _, cc := range ccs {
			if cc != nil && cc.Credential == ent {
				if ph := cc.Disambiguators["placeholder"]; ph != "" {
					return ph
				}
			}
		}
	}
	return ""
}

// profileEndpointEntities returns the credentials that prof binds at
// the endpoint, in profile order. ep.Credentials is not used because it
// also lists credentials that only other profiles bind.
func profileEndpointEntities(prof *config.CompiledProfile, epName string) []*config.Entity {
	ccs := prof.EndpointCredentials[epName]
	out := make([]*config.Entity, 0, len(ccs))
	for _, cc := range ccs {
		if cc != nil {
			out = append(out, cc.Credential)
		}
	}
	return out
}
