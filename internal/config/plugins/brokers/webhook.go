// Package brokers registers the built-in `broker` block types.
package brokers

// webhook_broker: an HTTPS service that returns the secret values of a
// credential for the calling workload, or refuses. The HTTP client is in
// internal/broker. This file holds only the config schema.

import (
	"errors"
	"fmt"
	"net/url"
	"time"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclwrite"
	"github.com/zclconf/go-cty/cty"

	"github.com/denoland/clawpatrol/internal/config"
)

// Defaults for a webhook_broker block.
const (
	DefaultTokenFile       = "/var/run/secrets/clawpatrol/broker/token"
	DefaultTimeout         = "5s"
	DefaultMaxCacheTTL     = "60s"
	DefaultRefusalCacheTTL = "5s"
	DefaultRefreshAfter    = 0.75
)

// WebhookBroker gets credential values from an HTTPS broker service.
type WebhookBroker struct {
	// URL is the absolute HTTPS URL of the broker endpoint. The gateway
	// sends POST to it as is. No user info, query or fragment.
	URL string `hcl:"url"`
	// TokenFile holds the bearer token for the broker, usually a
	// projected ServiceAccount token. The gateway reads it again for each
	// call. Default: /var/run/secrets/clawpatrol/broker/token.
	TokenFile string `hcl:"token_file,optional"`
	// CAFile is a PEM file of CA certificates added to the system roots
	// to verify the broker.
	CAFile string `hcl:"ca_file,optional"`
	// AllowInsecure allows an http URL. For tests only.
	AllowInsecure bool `hcl:"allow_insecure,optional"`
	// Timeout is the limit for one broker call, TLS included. 1s to 30s.
	// Default: 5s.
	Timeout string `hcl:"timeout,optional"`
	// MaxCacheTTL is the longest time the gateway keeps a grant. The
	// lower of this and the broker's ttl_seconds applies. 1s to 3600s.
	// Default: 60s.
	MaxCacheTTL string `hcl:"max_cache_ttl,optional"`
	// RefusalCacheTTL is how long the gateway keeps a refusal. 0s to
	// 60s. Default: 5s.
	RefusalCacheTTL string `hcl:"refusal_cache_ttl,optional"`
	// RefreshAfter is the fraction of the held TTL after which a cache
	// hit starts a background refresh. 0.5 to 0.95. Default: 0.75.
	RefreshAfter float64 `hcl:"refresh_after,optional"`
}

// TimeoutDuration returns the parsed timeout.
func (w *WebhookBroker) TimeoutDuration() time.Duration {
	return mustDuration(w.Timeout, DefaultTimeout)
}

// MaxCacheTTLDuration returns the parsed max_cache_ttl.
func (w *WebhookBroker) MaxCacheTTLDuration() time.Duration {
	return mustDuration(w.MaxCacheTTL, DefaultMaxCacheTTL)
}

// RefusalCacheTTLDuration returns the parsed refusal_cache_ttl.
func (w *WebhookBroker) RefusalCacheTTLDuration() time.Duration {
	return mustDuration(w.RefusalCacheTTL, DefaultRefusalCacheTTL)
}

// RefreshFraction returns refresh_after.
func (w *WebhookBroker) RefreshFraction() float64 {
	if w.RefreshAfter == 0 {
		return DefaultRefreshAfter
	}
	return w.RefreshAfter
}

// TokenPath returns token_file.
func (w *WebhookBroker) TokenPath() string {
	if w.TokenFile == "" {
		return DefaultTokenFile
	}
	return w.TokenFile
}

func mustDuration(s, def string) time.Duration {
	if s == "" {
		s = def
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		d, _ = time.ParseDuration(def)
	}
	return d
}

// validateURL is a copy of the webhook approver's URL check (PR #24),
// with http allowed when allowInsecure is set.
func validateURL(raw string, allowInsecure bool) error {
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	schemeOK := u.Scheme == "https" || (allowInsecure && u.Scheme == "http")
	if u.Host == "" || u.Opaque != "" || !schemeOK {
		if allowInsecure {
			return errors.New("URL must be an absolute HTTPS or HTTP URL")
		}
		return errors.New("URL must be an absolute HTTPS URL. Set allow_insecure = true to use http in tests")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("URL must not contain user info, a query, or a fragment")
	}
	return nil
}

func validate(decoded any, name string, ctx *config.BuildCtx) hcl.Diagnostics {
	w := decoded.(*WebhookBroker)
	var diags hcl.Diagnostics
	var subject *hcl.Range
	if ctx != nil && ctx.Block != nil {
		subject = &ctx.Block.DefRange
	}
	bad := func(attr, detail string) {
		diags = append(diags, &hcl.Diagnostic{
			Severity: hcl.DiagError,
			Summary:  fmt.Sprintf("Invalid %s on broker %q", attr, name),
			Detail:   detail,
			Subject:  subject,
		})
	}
	if err := validateURL(w.URL, w.AllowInsecure); err != nil {
		bad("url", err.Error())
	}
	durations := []struct {
		attr, val string
		lo, hi    time.Duration
	}{
		{"timeout", w.Timeout, time.Second, 30 * time.Second},
		{"max_cache_ttl", w.MaxCacheTTL, time.Second, 3600 * time.Second},
		{"refusal_cache_ttl", w.RefusalCacheTTL, 0, 60 * time.Second},
	}
	for _, d := range durations {
		if d.val == "" {
			continue
		}
		v, err := time.ParseDuration(d.val)
		if err != nil {
			bad(d.attr, fmt.Sprintf("%s = %q is not a duration.", d.attr, d.val))
			continue
		}
		if v < d.lo || v > d.hi {
			bad(d.attr, fmt.Sprintf("%s = %q must be from %s to %s.", d.attr, d.val, d.lo, d.hi))
		}
	}
	if w.RefreshAfter != 0 && (w.RefreshAfter < 0.5 || w.RefreshAfter > 0.95) {
		bad("refresh_after", fmt.Sprintf("refresh_after = %g must be from 0.5 to 0.95.", w.RefreshAfter))
	}
	return diags
}

// build fills the defaults so the loaded record shows the values in use.
func build(decoded any, _ string, _ *config.BuildCtx) (any, hcl.Diagnostics) {
	w := *decoded.(*WebhookBroker)
	if w.TokenFile == "" {
		w.TokenFile = DefaultTokenFile
	}
	if w.Timeout == "" {
		w.Timeout = DefaultTimeout
	}
	if w.MaxCacheTTL == "" {
		w.MaxCacheTTL = DefaultMaxCacheTTL
	}
	if w.RefusalCacheTTL == "" {
		w.RefusalCacheTTL = DefaultRefusalCacheTTL
	}
	if w.RefreshAfter == 0 {
		w.RefreshAfter = DefaultRefreshAfter
	}
	return &w, nil
}

func emit(body any, _ string, b *hclwrite.Body) {
	w := body.(*WebhookBroker)
	b.SetAttributeValue("url", cty.StringVal(w.URL))
	if w.TokenFile != "" {
		b.SetAttributeValue("token_file", cty.StringVal(w.TokenFile))
	}
	if w.CAFile != "" {
		b.SetAttributeValue("ca_file", cty.StringVal(w.CAFile))
	}
	if w.AllowInsecure {
		b.SetAttributeValue("allow_insecure", cty.True)
	}
	if w.Timeout != "" {
		b.SetAttributeValue("timeout", cty.StringVal(w.Timeout))
	}
	if w.MaxCacheTTL != "" {
		b.SetAttributeValue("max_cache_ttl", cty.StringVal(w.MaxCacheTTL))
	}
	if w.RefusalCacheTTL != "" {
		b.SetAttributeValue("refusal_cache_ttl", cty.StringVal(w.RefusalCacheTTL))
	}
	if w.RefreshAfter != 0 {
		b.SetAttributeValue("refresh_after", cty.NumberFloatVal(w.RefreshAfter))
	}
}

func init() {
	config.Register(&config.Plugin{
		Kind:     config.KindBroker,
		Type:     "webhook_broker",
		New:      func() any { return &WebhookBroker{} },
		Runtime:  (*WebhookBroker)(nil),
		Validate: validate,
		Build:    build,
		Emit:     emit,
	})
}
