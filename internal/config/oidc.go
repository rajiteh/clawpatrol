package config

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclwrite"
	"github.com/zclconf/go-cty/cty"
)

// OIDCBlock is the body of the `oidc { ... }` sub-block inside
// `gateway { ... }`. Presence of the block turns off the dashboard
// root password: `/__login` offers only the IdP login, and password
// sessions are refused. Peer API tokens and the tailnet operators
// allowlist are not affected.
type OIDCBlock struct {
	// Issuer is the IdP issuer URL. The gateway fetches
	// `<issuer>/.well-known/openid-configuration` on first login.
	Issuer string `hcl:"issuer"`

	// ClientID is the client registered at the IdP. The redirect URI
	// to register is `<public_url>/__oidc/callback`.
	ClientID string `hcl:"client_id"`

	// ClientSecret is optional. Empty (and `$CLAWPATROL_OIDC_CLIENT_SECRET`
	// unset) makes the gateway a public client that relies on PKCE
	// alone. PKCE (S256) is sent in both modes.
	ClientSecret string `hcl:"client_secret,optional"`

	// Scopes requested at the IdP. Default `["openid", "email",
	// "profile"]`. `openid` is added if missing. Add the scope your IdP
	// needs to include the groups claim (often `groups`).
	Scopes []string `hcl:"scopes,optional"`

	// GroupsClaim names the ID token claim that holds the user's
	// groups. Default `groups`. The claim may be a string array or a
	// single string.
	GroupsClaim string `hcl:"groups_claim,optional"`

	// AllowedGroups lists the groups permitted to use the dashboard.
	// A login passes when the groups claim contains any entry.
	// Required: an empty list would let any IdP user in.
	AllowedGroups []string `hcl:"allowed_groups"`
}

// OIDC returns the `oidc {}` block, or nil when the dashboard uses
// the root password.
func (g *Gateway) OIDC() *OIDCBlock { return g.settings().OIDC }

// OIDCClientSecretEnv is the fallback env var for oidc.client_secret.
const OIDCClientSecretEnv = "CLAWPATROL_OIDC_CLIENT_SECRET"

// DefaultOIDCGroupsClaim is the groups claim name used when
// oidc.groups_claim is unset.
const DefaultOIDCGroupsClaim = "groups"

// ResolvedClientSecret returns client_secret, or the env fallback.
func (o *OIDCBlock) ResolvedClientSecret() string {
	if o.ClientSecret != "" {
		return o.ClientSecret
	}
	return os.Getenv(OIDCClientSecretEnv)
}

// ResolvedScopes returns the configured scopes with "openid" first,
// or the default set when unset.
func (o *OIDCBlock) ResolvedScopes() []string {
	if len(o.Scopes) == 0 {
		return []string{"openid", "email", "profile"}
	}
	out := []string{"openid"}
	for _, s := range o.Scopes {
		if s != "openid" {
			out = append(out, s)
		}
	}
	return out
}

// ResolvedGroupsClaim returns groups_claim or the default.
func (o *OIDCBlock) ResolvedGroupsClaim() string {
	if o.GroupsClaim != "" {
		return o.GroupsClaim
	}
	return DefaultOIDCGroupsClaim
}

// validateOIDC checks the `oidc {}` block. Every problem is an error:
// a half-configured block would either lock operators out or let the
// wrong users in.
func validateOIDC(gw *Gateway) hcl.Diagnostics {
	o := gw.OIDC()
	if o == nil {
		return nil
	}
	var diags hcl.Diagnostics
	bad := func(summary, detail string) {
		diags = append(diags, &hcl.Diagnostic{Severity: hcl.DiagError, Summary: summary, Detail: detail})
	}
	if err := validateOIDCIssuer(o.Issuer); err != nil {
		bad("Invalid oidc.issuer", fmt.Sprintf("oidc.issuer = %q: %v.", o.Issuer, err))
	}
	if strings.TrimSpace(o.ClientID) == "" {
		bad("Missing oidc.client_id", "Set `client_id` to the client registered at the IdP.")
	}
	if len(o.AllowedGroups) == 0 {
		bad("Missing oidc.allowed_groups", "Set `allowed_groups` to the IdP groups permitted to use the dashboard. An empty list would admit every IdP user.")
	}
	for i, g := range o.AllowedGroups {
		if strings.TrimSpace(g) == "" {
			bad("Invalid oidc.allowed_groups entry", fmt.Sprintf("allowed_groups[%d] is empty.", i))
		}
	}
	// public_url has no Funnel exemption: the Funnel-derived value lives
	// on the loaded config only, so a config reload would drop it and
	// break every login until restart.
	if pu := strings.TrimSpace(gw.PublicURL()); pu == "" {
		bad("oidc requires public_url", "Set `public_url` on the gateway block. The IdP redirects to <public_url>/__oidc/callback, so the URL must be the one browsers use to reach the dashboard.")
	} else if err := validateOIDCPublicURL(pu); err != nil {
		bad("Invalid public_url for oidc", fmt.Sprintf("public_url = %q: %v.", pu, err))
	}
	return diags
}

// validateOIDCPublicURL requires an absolute http(s) URL: the gateway
// builds the redirect URI and the cookie flags from it.
func validateOIDCPublicURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return fmt.Errorf("must start with https:// (or http://)")
	}
	if u.Host == "" {
		return fmt.Errorf("must include a host")
	}
	return nil
}

// validateOIDCIssuer requires an absolute https URL. Plain http is
// accepted for loopback hosts only, for local IdPs in development.
func validateOIDCIssuer(raw string) error {
	if strings.TrimSpace(raw) == "" {
		return fmt.Errorf("must not be empty")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if u.Host == "" {
		return fmt.Errorf("must be an absolute URL")
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		host := u.Hostname()
		if host == "localhost" {
			return nil
		}
		if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
			return nil
		}
		return fmt.Errorf("must use https (http is allowed for loopback hosts only)")
	default:
		return fmt.Errorf("must use https")
	}
}

func emitOIDCBlock(parent *hclwrite.Body, o *OIDCBlock) {
	b := parent.AppendNewBlock("oidc", nil).Body()
	b.SetAttributeValue("issuer", cty.StringVal(o.Issuer))
	b.SetAttributeValue("client_id", cty.StringVal(o.ClientID))
	if o.ClientSecret != "" {
		b.SetAttributeValue("client_secret", cty.StringVal(o.ClientSecret))
	}
	if len(o.Scopes) > 0 {
		b.SetAttributeValue("scopes", StringListVal(o.Scopes))
	}
	if o.GroupsClaim != "" {
		b.SetAttributeValue("groups_claim", cty.StringVal(o.GroupsClaim))
	}
	b.SetAttributeValue("allowed_groups", StringListVal(o.AllowedGroups))
}

func dumpOIDC(o *OIDCBlock) map[string]any {
	out := map[string]any{
		"issuer":         o.Issuer,
		"client_id":      o.ClientID,
		"allowed_groups": o.AllowedGroups,
	}
	if o.ClientSecret != "" {
		out["client_secret"] = o.ClientSecret
	}
	if len(o.Scopes) > 0 {
		out["scopes"] = o.Scopes
	}
	if o.GroupsClaim != "" {
		out["groups_claim"] = o.GroupsClaim
	}
	return out
}
