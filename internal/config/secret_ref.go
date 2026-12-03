package config

import (
	"fmt"
	"regexp"
	"sort"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/gohcl"
	"github.com/hashicorp/hcl/v2/hclwrite"
	"github.com/zclconf/go-cty/cty"
)

// SecretSourceKubernetes is the only `secret "<source>"` label the
// loader accepts.
const SecretSourceKubernetes = "kubernetes"

// SecretRefDefaultKey is the Secret key that fills the unnamed slot when
// the block does not set `key`.
const SecretRefDefaultKey = "value"

// CredentialSecretRef is the decoded `secret "<source>" { ... }` block on
// a credential. It names the external object that holds the credential's
// slot values.
type CredentialSecretRef struct {
	Source string `json:"source"`
	// Name is the Secret name.
	Name string `json:"name"`
	// Namespace is the Secret namespace. Empty means the gateway
	// namespace.
	Namespace string `json:"namespace,omitempty"`
	// Key is the Secret key for the unnamed slot. Empty means
	// SecretRefDefaultKey.
	Key string `json:"key,omitempty"`
	// Keys maps a named slot to a Secret key. A slot that is not in the
	// map reads the key with the same name.
	Keys map[string]string `json:"keys,omitempty"`
}

// UnnamedKey returns the Secret key that fills the unnamed slot.
func (r *CredentialSecretRef) UnnamedKey() string {
	if r.Key != "" {
		return r.Key
	}
	return SecretRefDefaultKey
}

// SlotKey returns the Secret key that fills the named slot.
func (r *CredentialSecretRef) SlotKey(slot string) string {
	if slot == "" {
		return r.UnnamedKey()
	}
	if k, ok := r.Keys[slot]; ok {
		return k
	}
	return slot
}

type secretRefBody struct {
	Name      string            `hcl:"name"`
	Namespace string            `hcl:"namespace,optional"`
	Key       string            `hcl:"key,optional"`
	Keys      map[string]string `hcl:"keys,optional"`
}

// secretBlockSchema is the framework block schema for credentials.
var secretBlockSchema = hcl.BlockHeaderSchema{Type: "secret", LabelNames: []string{"source"}}

var (
	// k8sObjectNameRe is a DNS-1123 subdomain (Secret names).
	k8sObjectNameRe = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`)
	// k8sNamespaceRe is a DNS-1123 label (namespace names).
	k8sNamespaceRe = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)
	// k8sSecretKeyRe is the allowed Secret data key charset.
	k8sSecretKeyRe = regexp.MustCompile(`^[-._a-zA-Z0-9]+$`)
)

// decodeSecretBlocks decodes the `secret` blocks peeled off a credential
// body. At most one block is allowed.
func decodeSecretBlocks(blocks hcl.Blocks, evalCtx *hcl.EvalContext) (*CredentialSecretRef, hcl.Diagnostics) {
	var diags hcl.Diagnostics
	if len(blocks) == 0 {
		return nil, nil
	}
	if len(blocks) > 1 {
		return nil, hcl.Diagnostics{{
			Severity: hcl.DiagError,
			Summary:  "Duplicate secret block",
			Detail:   "A credential can contain at most one `secret` block.",
			Subject:  &blocks[1].DefRange,
		}}
	}
	blk := blocks[0]
	source := blk.Labels[0]
	if source != SecretSourceKubernetes {
		return nil, hcl.Diagnostics{{
			Severity: hcl.DiagError,
			Summary:  "Unknown secret source",
			Detail:   fmt.Sprintf("secret %q is not a known source. Use secret %q.", source, SecretSourceKubernetes),
			Subject:  blk.LabelRanges[0].Ptr(),
		}}
	}
	var body secretRefBody
	if d := gohcl.DecodeBody(blk.Body, evalCtx, &body); d.HasErrors() {
		return nil, d
	}
	rng := blk.DefRange
	bad := func(summary, detail string) {
		diags = append(diags, &hcl.Diagnostic{Severity: hcl.DiagError, Summary: summary, Detail: detail, Subject: &rng})
	}
	if len(body.Name) > 253 || !k8sObjectNameRe.MatchString(body.Name) {
		bad("Invalid secret name", fmt.Sprintf("name = %q is not a valid Kubernetes Secret name.", body.Name))
	}
	if body.Namespace != "" && (len(body.Namespace) > 63 || !k8sNamespaceRe.MatchString(body.Namespace)) {
		bad("Invalid secret namespace", fmt.Sprintf("namespace = %q is not a valid Kubernetes namespace.", body.Namespace))
	}
	if body.Key != "" && !validSecretKey(body.Key) {
		bad("Invalid secret key", fmt.Sprintf("key = %q is not a valid Kubernetes Secret key.", body.Key))
	}
	for slot, k := range body.Keys {
		if slot == "" {
			bad("Invalid secret keys entry", "keys cannot map the unnamed slot. Use `key` for it.")
			continue
		}
		if !validSecretKey(k) {
			bad("Invalid secret keys entry", fmt.Sprintf("keys[%q] = %q is not a valid Kubernetes Secret key.", slot, k))
		}
	}
	if diags.HasErrors() {
		return nil, diags
	}
	ref := &CredentialSecretRef{
		Source:    source,
		Name:      body.Name,
		Namespace: body.Namespace,
		Key:       body.Key,
	}
	if len(body.Keys) > 0 {
		ref.Keys = body.Keys
	}
	return ref, diags
}

func validSecretKey(k string) bool {
	return len(k) <= 253 && k8sSecretKeyRe.MatchString(k)
}

// validateCredentialSecretRefs checks each `secret` block against the
// credential type's declared slots. It runs after Build, when the
// credential body is known.
func validateCredentialSecretRefs(p *Policy) hcl.Diagnostics {
	var diags hcl.Diagnostics
	for _, ent := range p.Credentials {
		ref := ent.Framework.Secret
		if ref == nil {
			continue
		}
		rng := ent.Symbol.Block.DefRange
		bad := func(detail string) {
			diags = append(diags, &hcl.Diagnostic{
				Severity: hcl.DiagError,
				Summary:  fmt.Sprintf("Invalid secret block on credential %q", ent.Symbol.Name),
				Detail:   detail,
				Subject:  &rng,
			})
		}
		sp, ok := ent.Body.(SecretSlotsProvider)
		if !ok {
			bad(fmt.Sprintf("Credential type %q has no secret slots that an operator fills. A `secret` block is valid only on such types.", ent.Plugin.Type))
			continue
		}
		if _, ok := ent.Body.(OAuthFlowProvider); ok {
			bad(fmt.Sprintf("Credential type %q gets its token from an OAuth flow and cannot read a `secret` block.", ent.Plugin.Type))
			continue
		}
		named := map[string]bool{}
		unnamed := false
		for _, s := range sp.SecretSlots() {
			if s.Name == "" {
				unnamed = true
			} else {
				named[s.Name] = true
			}
		}
		if ref.Key != "" && !unnamed {
			bad(fmt.Sprintf("Credential type %q has no unnamed slot, so `key` does not apply. Use `keys` with the slot names.", ent.Plugin.Type))
		}
		for slot := range ref.Keys {
			if !named[slot] {
				bad(fmt.Sprintf("keys[%q]: credential type %q has no slot %q. Its slots are %s.", slot, ent.Plugin.Type, slot, slotList(named)))
			}
		}
	}
	return diags
}

func slotList(named map[string]bool) string {
	if len(named) == 0 {
		return "(none)"
	}
	names := make([]string, 0, len(named))
	for n := range named {
		names = append(names, fmt.Sprintf("%q", n))
	}
	sort.Strings(names)
	out := names[0]
	for _, n := range names[1:] {
		out += ", " + n
	}
	return out
}

// emitSecretRef writes the `secret` block back onto a credential body.
func emitSecretRef(b *hclwrite.Body, ref *CredentialSecretRef) {
	blk := b.AppendNewBlock("secret", []string{ref.Source}).Body()
	blk.SetAttributeValue("name", cty.StringVal(ref.Name))
	if ref.Namespace != "" {
		blk.SetAttributeValue("namespace", cty.StringVal(ref.Namespace))
	}
	if ref.Key != "" {
		blk.SetAttributeValue("key", cty.StringVal(ref.Key))
	}
	if len(ref.Keys) > 0 {
		m := make(map[string]cty.Value, len(ref.Keys))
		for k, v := range ref.Keys {
			m[k] = cty.StringVal(v)
		}
		blk.SetAttributeValue("keys", cty.MapVal(m))
	}
}
