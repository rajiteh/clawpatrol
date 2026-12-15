package runtime_test

import (
	"encoding/base64"
	"net/http"
	"testing"

	"github.com/denoland/clawpatrol/internal/config"
	"github.com/denoland/clawpatrol/internal/config/match"
	"github.com/denoland/clawpatrol/internal/config/runtime"
)

const gatePlaceholder = "ghp_clawpatrol_placeholder_do_not_use"

func gateReq(header, value string) *match.Request {
	h := http.Header{}
	if value != "" {
		h.Set(header, value)
	}
	return &match.Request{Family: "http", Headers: h}
}

func gateBasic(user, pass string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}

func resolvedName(c *config.CompiledCredential) string {
	if c == nil {
		return ""
	}
	return c.Credential.Symbol.Name
}

// A placeholder gates the only credential at an endpoint: a request
// with the placeholder resolves to it, any other request resolves to
// nil and passes through. Block-side and profile-inline placeholders
// behave the same.
func TestResolveCredentialSingleGatedByPlaceholder(t *testing.T) {
	cp := compileFixture(t, `
endpoint "https" "gh-api" { hosts = ["api.github.com"] }
endpoint "https" "gh-git" { hosts = ["github.com"] }
credential "github_oauth" "api" {
  endpoint    = https.gh-api
  placeholder = "`+gatePlaceholder+`"
}
credential "github_oauth" "git" { endpoint = https.gh-git }
profile "default" {
  credentials = [
    github_oauth.api,
    { credential = github_oauth.git, placeholder = "`+gatePlaceholder+`" },
  ]
}
`)
	cases := []struct {
		ep, authz, want string
	}{
		{"gh-api", "Bearer " + gatePlaceholder, "api"},
		{"gh-api", "token " + gatePlaceholder, "api"},
		{"gh-api", "Bearer ghp_realtoken0123456789", ""},
		{"gh-api", "", ""},
		{"gh-git", gateBasic("x-access-token", gatePlaceholder), "git"},
		{"gh-git", gateBasic("x-access-token", "ghs_realtoken0123456789"), ""},
		{"gh-git", "", ""},
	}
	for _, tc := range cases {
		got := runtime.ResolveCredential(cp, "default", cp.Endpoints[tc.ep], gateReq("Authorization", tc.authz))
		if name := resolvedName(got); name != tc.want {
			t.Errorf("ep=%s authz=%q: got %q, want %q", tc.ep, tc.authz, name, tc.want)
		}
	}
}

// header_token matches its placeholder in its own header.
func TestResolveCredentialSingleHeaderTokenGated(t *testing.T) {
	cp := compileFixture(t, `
endpoint "https" "ep" { hosts = ["api.example.com"] }
credential "header_token" "key" {
  endpoint    = https.ep
  header      = "X-Api-Key"
  placeholder = "PH_key"
}
profile "default" { credentials = [header_token.key] }
`)
	ep := cp.Endpoints["ep"]
	if got := resolvedName(runtime.ResolveCredential(cp, "default", ep, gateReq("X-Api-Key", "PH_key"))); got != "key" {
		t.Errorf("placeholder in X-Api-Key: got %q, want key", got)
	}
	if got := resolvedName(runtime.ResolveCredential(cp, "default", ep, gateReq("X-Api-Key", "real-key"))); got != "" {
		t.Errorf("real key: got %q, want pass-through", got)
	}
}

// A credential without a placeholder keeps the short-circuit.
func TestResolveCredentialSingleWithoutPlaceholderUnchanged(t *testing.T) {
	cp := compileFixture(t, `
endpoint "https" "ep" { hosts = ["x.example.com"] }
credential "bearer_token" "tok" { endpoint = https.ep }
profile "default" { credentials = [bearer_token.tok] }
`)
	for _, authz := range []string{"", "Bearer anything"} {
		if got := resolvedName(runtime.ResolveCredential(cp, "default", cp.Endpoints["ep"], gateReq("Authorization", authz))); got != "tok" {
			t.Errorf("authz=%q: got %q, want tok", authz, got)
		}
	}
}

// The gate is per profile: an inline placeholder in one profile does
// not gate the same credential in another.
func TestResolveCredentialGateIsPerProfile(t *testing.T) {
	cp := compileFixture(t, `
endpoint "https" "ep" { hosts = ["x.example.com"] }
credential "bearer_token" "tok" { endpoint = https.ep }
profile "gated" { credentials = [{ credential = bearer_token.tok, placeholder = "PH_x" }] }
profile "open"  { credentials = [bearer_token.tok] }
`)
	ep := cp.Endpoints["ep"]
	if got := runtime.ResolveCredential(cp, "gated", ep, gateReq("Authorization", "Bearer real")); got != nil {
		t.Errorf("gated profile without placeholder: got %q, want nil", resolvedName(got))
	}
	if got := runtime.ResolveCredential(cp, "open", ep, gateReq("Authorization", "Bearer real")); got == nil {
		t.Error("open profile: got nil, want tok")
	}
}

// A config with no profiles gates on the block-side placeholder too.
func TestResolveCredentialNoProfilesGated(t *testing.T) {
	cp := compileFixture(t, `
endpoint "https" "ep" { hosts = ["x.example.com"] }
credential "bearer_token" "tok" {
  endpoint    = https.ep
  placeholder = "PH_tok"
}
`)
	ep := cp.Endpoints["ep"]
	if got := resolvedName(runtime.ResolveCredential(cp, "any", ep, gateReq("Authorization", "Bearer PH_tok"))); got != "tok" {
		t.Errorf("placeholder: got %q, want tok", got)
	}
	if got := runtime.ResolveCredential(cp, "any", ep, gateReq("Authorization", "Bearer real")); got != nil {
		t.Errorf("real token: got %q, want nil", resolvedName(got))
	}
}

// Two credentials at one endpoint, each with its own placeholder and no
// bare fallback: each placeholder selects its credential, and any other
// request passes through.
func TestResolveCredentialTwoPlaceholdersNoFallback(t *testing.T) {
	cp := compileFixture(t, `
endpoint "https" "ep" { hosts = ["api.github.com"] }
credential "github_oauth" "a" {
  endpoint    = https.ep
  placeholder = "ghp_placeholder_a"
}
credential "github_oauth" "b" {
  endpoint    = https.ep
  placeholder = "ghp_placeholder_b"
}
profile "default" { credentials = [github_oauth.a, github_oauth.b] }
`)
	ep := cp.Endpoints["ep"]
	for authz, want := range map[string]string{
		"Bearer ghp_placeholder_a": "a",
		"Bearer ghp_placeholder_b": "b",
		"Bearer ghp_real":          "",
		"":                         "",
	} {
		if got := resolvedName(runtime.ResolveCredential(cp, "default", ep, gateReq("Authorization", authz))); got != want {
			t.Errorf("authz=%q: got %q, want %q", authz, got, want)
		}
	}
}
