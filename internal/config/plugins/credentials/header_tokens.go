package credentials

// header_tokens: stamp several secret values onto several headers of
// the same request, from one credential (e.g. Datadog's DD-API-KEY +
// DD-APPLICATION-KEY).

import (
	"context"
	"fmt"
	"net/http"
	"net/textproto"
	"regexp"
	"sort"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclwrite"
	"github.com/zclconf/go-cty/cty"

	"github.com/denoland/clawpatrol/internal/config"
	"github.com/denoland/clawpatrol/internal/config/runtime"
)

// HeaderTokens stamps one secret slot onto each configured HTTP header.
//
// Use it when an upstream wants more than one secret on the same
// request, which one header_token cannot do: the gateway injects one
// credential per request, so two header_token credentials on one
// endpoint leave one header holding its placeholder. Each header maps
// to a named secret slot, filled like any multi-slot credential (the
// dashboard's connect form, or a secret source that reads named keys).
// The CLAWPATROL_SECRET_* environment store only carries its fixed slot
// names, so it cannot fill these.
//
// When a header_tokens credential uses a placeholder disambiguator, the
// request selects it when any configured header carries exactly the
// placeholder.
type HeaderTokens struct {
	// Headers maps each HTTP header to overwrite to the secret slot
	// whose value it gets, e.g. { "DD-API-KEY" = "api_key" }.
	Headers map[string]string `hcl:"headers"`
}

var headerTokensSlotName = regexp.MustCompile(`^[a-z0-9_]+$`)

// headerName reports whether s is a valid HTTP header field name (RFC 9110 token).
func headerName(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r > 0x7e || r <= 0x20 || strings.ContainsRune("\"(),/:;<=>?@[\\]{}", r) {
			return false
		}
	}
	return true
}

// sortedHeaders returns the configured headers in a stable order.
func (h *HeaderTokens) sortedHeaders() []string {
	if h == nil {
		return nil
	}
	out := make([]string, 0, len(h.Headers))
	for name := range h.Headers {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// InjectHTTP is part of the clawpatrol plugin API.
//
// Injection is atomic: if any configured slot is empty, InjectHTTP
// returns an error without modifying req.Header so the gateway never
// sends a half-injected request with a real secret alongside a
// placeholder or agent-supplied value.
func (h *HeaderTokens) InjectHTTP(_ context.Context, req *http.Request, sec runtime.Secret) error {
	headers := h.sortedHeaders()
	var missing []string
	for _, name := range headers {
		slot := h.Headers[name]
		if sec.Extras[slot] == "" {
			missing = append(missing, fmt.Sprintf("%q (%s)", slot, name))
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("header_tokens: missing secret slot(s) %s", strings.Join(missing, ", "))
	}
	for _, name := range headers {
		req.Header.Set(name, sec.Extras[h.Headers[name]])
	}
	return nil
}

// MatchPlaceholder is part of the clawpatrol plugin API.
func (h *HeaderTokens) MatchPlaceholder(req *runtime.Request, placeholder string) bool {
	if h == nil || placeholder == "" || req == nil || req.Headers == nil {
		return false
	}
	for name := range h.Headers {
		for _, got := range req.Headers.Values(name) {
			if got == placeholder {
				return true
			}
		}
	}
	return false
}

// SecretSlots is part of the clawpatrol plugin API: one slot per
// distinct slot name, labelled with the header(s) it fills.
func (h *HeaderTokens) SecretSlots() []config.SecretSlot {
	bySlot := map[string][]string{}
	for _, name := range h.sortedHeaders() {
		bySlot[h.Headers[name]] = append(bySlot[h.Headers[name]], name)
	}
	slots := make([]string, 0, len(bySlot))
	for slot := range bySlot {
		slots = append(slots, slot)
	}
	sort.Strings(slots)
	out := make([]config.SecretSlot, 0, len(slots))
	for _, slot := range slots {
		out = append(out, config.SecretSlot{
			Name:        slot,
			Label:       strings.Join(bySlot[slot], ", "),
			Description: fmt.Sprintf("Stamped as the %s header.", strings.Join(bySlot[slot], " and ")),
		})
	}
	return out
}

func validateHeaderTokens(decoded any, name string, ctx *config.BuildCtx) hcl.Diagnostics {
	h := decoded.(*HeaderTokens)
	var subject *hcl.Range
	if ctx != nil && ctx.Block != nil {
		r := ctx.Block.DefRange
		subject = &r
	}
	var diags hcl.Diagnostics
	bad := func(detail string) {
		diags = append(diags, &hcl.Diagnostic{
			Severity: hcl.DiagError,
			Summary:  fmt.Sprintf("Invalid header_tokens credential %q", name),
			Detail:   detail,
			Subject:  subject,
		})
	}
	if len(h.Headers) == 0 {
		bad("headers must name at least one header")
	}
	seen := map[string]string{}
	for _, hdr := range h.sortedHeaders() {
		slot := h.Headers[hdr]
		if !headerName(hdr) {
			bad(fmt.Sprintf("%q is not a valid HTTP header name", hdr))
		}
		if !headerTokensSlotName.MatchString(slot) {
			bad(fmt.Sprintf("header %q: slot %q must be lowercase letters, digits and underscores", hdr, slot))
		}
		canon := textproto.CanonicalMIMEHeaderKey(hdr)
		if prev, ok := seen[canon]; ok {
			bad(fmt.Sprintf("headers %q and %q are the same header", prev, hdr))
		}
		seen[canon] = hdr
	}
	return diags
}

func init() {
	var _ runtime.HTTPCredentialRuntime = (*HeaderTokens)(nil)
	var _ runtime.CredentialPlaceholderMatcher = (*HeaderTokens)(nil)
	var _ config.SecretSlotsProvider = (*HeaderTokens)(nil)
	config.Register(&config.Plugin{
		Kind:           config.KindCredential,
		Type:           "header_tokens",
		Disambiguators: []string{"placeholder"},
		New:            newer[HeaderTokens](),
		Runtime:        (*HeaderTokens)(nil),
		Validate:       validateHeaderTokens,
		Build:          passthrough,
		Emit: func(body any, _ string, b *hclwrite.Body) {
			v := body.(*HeaderTokens)
			m := make(map[string]cty.Value, len(v.Headers))
			for name, slot := range v.Headers {
				m[name] = cty.StringVal(slot)
			}
			if len(m) > 0 {
				b.SetAttributeValue("headers", cty.MapVal(m))
			}
		},
	})
}
