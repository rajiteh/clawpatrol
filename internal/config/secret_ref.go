package config

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/gohcl"
	"github.com/hashicorp/hcl/v2/hclwrite"
	"github.com/zclconf/go-cty/cty"
)

// SecretSourceKubernetes reads slot values from a Kubernetes Secret.
const SecretSourceKubernetes = "kubernetes"

// SecretSourceBroker gets slot values from a `broker` block for each
// request.
const SecretSourceBroker = "broker"

// SecretRefDefaultKey is the Secret key that fills the unnamed slot when
// the block does not set `key`.
const SecretRefDefaultKey = "value"

// CredentialSecretRef is the decoded `secret "<source>" { ... }` block on
// a credential. It names the external object that holds the credential's
// slot values.
type CredentialSecretRef struct {
	Source string `json:"source"`
	// Name is the Secret name. For a broker source it is the name that
	// the broker resolves.
	Name string `json:"name"`
	// Via is the name of the `broker` block for a broker source.
	Via string `json:"via,omitempty"`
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

// IsBroker reports whether the values come from a broker.
func (r *CredentialSecretRef) IsBroker() bool {
	return r != nil && r.Source == SecretSourceBroker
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

type brokerRefBody struct {
	Name string `hcl:"name"`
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
	// brokerSecretNameRe is the allowed broker secret name.
	brokerSecretNameRe = regexp.MustCompile(`^[a-z0-9-]{1,63}$`)
	// brokerSlotRe is the allowed named slot of a brokered credential.
	// It is the pattern of an `extras` key in the broker response.
	brokerSlotRe = regexp.MustCompile(`^[a-z0-9_]{1,63}$`)
)

// BrokerMaxSlots is the most slots a brokered credential can declare.
const BrokerMaxSlots = 16

// BrokeredCredentialTypes are the credential types that can use a
// broker source. Each injects through InjectHTTP and reads only
// Secret.Bytes and the Secret.Extras keys that its slots name.
// basic_auth reads the grant value as the password. header_tokens reads
// one extras key for each slot.
var BrokeredCredentialTypes = map[string]bool{
	"github_oauth":  true,
	"bearer_token":  true,
	"header_token":  true,
	"basic_auth":    true,
	"header_tokens": true,
}

// decodeSecretBlocks decodes the `secret` blocks peeled off a credential
// body. At most one block is allowed.
func decodeSecretBlocks(blocks hcl.Blocks, evalCtx *hcl.EvalContext, table *SymbolTable) (*CredentialSecretRef, hcl.Diagnostics) {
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
	if source == SecretSourceBroker {
		return decodeBrokerSecretBlock(blk, evalCtx, table)
	}
	if source != SecretSourceKubernetes {
		return nil, hcl.Diagnostics{{
			Severity: hcl.DiagError,
			Summary:  "Unknown secret source",
			Detail:   fmt.Sprintf("secret %q is not a known source. Use secret %q or secret %q.", source, SecretSourceKubernetes, SecretSourceBroker),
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

// decodeBrokerSecretBlock decodes `secret "broker" { via, name }`.
func decodeBrokerSecretBlock(blk *hcl.Block, evalCtx *hcl.EvalContext, table *SymbolTable) (*CredentialSecretRef, hcl.Diagnostics) {
	var diags hcl.Diagnostics
	rng := blk.DefRange
	content, body, d := blk.Body.PartialContent(&hcl.BodySchema{Attributes: []hcl.AttributeSchema{
		{Name: "via", Required: true}, {Name: "namespace"}, {Name: "key"}, {Name: "keys"},
	}})
	diags = append(diags, d...)
	for _, name := range []string{"namespace", "key", "keys"} {
		if attr, ok := content.Attributes[name]; ok {
			diags = append(diags, &hcl.Diagnostic{
				Severity: hcl.DiagError,
				Summary:  "Invalid secret block",
				Detail:   fmt.Sprintf("`%s` does not apply to secret %q. A broker source takes only `via` and `name`.", name, SecretSourceBroker),
				Subject:  attr.NameRange.Ptr(),
			})
		}
	}
	var rb brokerRefBody
	if d := gohcl.DecodeBody(body, evalCtx, &rb); d.HasErrors() {
		return nil, append(diags, d...)
	}
	viaAttr, ok := content.Attributes["via"]
	if !ok {
		return nil, diags
	}
	via, d := resolveBrokerVia(viaAttr.Expr, table)
	diags = append(diags, d...)
	if !brokerSecretNameRe.MatchString(rb.Name) {
		diags = append(diags, &hcl.Diagnostic{
			Severity: hcl.DiagError,
			Summary:  "Invalid secret name",
			Detail:   fmt.Sprintf("name = %q must match %s.", rb.Name, brokerSecretNameRe),
			Subject:  &rng,
		})
	}
	if diags.HasErrors() {
		return nil, diags
	}
	return &CredentialSecretRef{Source: SecretSourceBroker, Name: rb.Name, Via: via}, diags
}

// resolveBrokerVia resolves `via = <type>.<name>` to a declared broker
// block name.
func resolveBrokerVia(expr hcl.Expression, table *SymbolTable) (string, hcl.Diagnostics) {
	rng := expr.Range()
	bad := func(summary, detail string) (string, hcl.Diagnostics) {
		return "", hcl.Diagnostics{{Severity: hcl.DiagError, Summary: summary, Detail: detail, Subject: &rng}}
	}
	trav, d := hcl.AbsTraversalForExpr(expr)
	if d.HasErrors() || len(trav) != 2 {
		return bad("Invalid via", "via must be a reference to a broker block, for example `via = webhook_broker.delegated`.")
	}
	attr, ok := trav[1].(hcl.TraverseAttr)
	if !ok {
		return bad("Invalid via", "via must be a reference to a broker block, for example `via = webhook_broker.delegated`.")
	}
	typ, name := trav.RootName(), attr.Name
	sym := table.Get(KindBroker, name)
	if sym == nil || sym.Type != typ {
		return bad("Unknown broker", fmt.Sprintf("via = %s.%s references a broker block that is not declared.", typ, name))
	}
	return name, nil
}

// BrokerSlots returns the slots that a brokered credential reads. A type
// without declared slots reads only the unnamed slot.
func BrokerSlots(body any) []string {
	sp, ok := body.(SecretSlotsProvider)
	if !ok {
		return []string{""}
	}
	slots := sp.SecretSlots()
	out := make([]string, 0, len(slots))
	for _, s := range slots {
		out = append(out, s.Name)
	}
	return out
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
		if ref.IsBroker() {
			validateBrokeredCredential(p, ent, bad)
			continue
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

// validateBrokeredCredential applies the rules for a credential with a
// broker source.
func validateBrokeredCredential(p *Policy, ent *Entity, bad func(string)) {
	typ := ent.Plugin.Type
	if !BrokeredCredentialTypes[typ] {
		bad(fmt.Sprintf("Credential type %q cannot use secret %q. Allowed types: %s.", typ, SecretSourceBroker, brokeredTypeList()))
		return
	}
	slots := BrokerSlots(ent.Body)
	if len(slots) > BrokerMaxSlots {
		bad(fmt.Sprintf("Credential type %q declares %d slots. A brokered credential can have at most %d.", typ, len(slots), BrokerMaxSlots))
	}
	for _, s := range slots {
		if s != "" && !brokerSlotRe.MatchString(s) {
			bad(fmt.Sprintf("Slot %q cannot be a broker extras key. Slot names must match %s.", s, brokerSlotRe))
		}
	}
	eps := ent.Framework.RefList("endpoints")
	if one := ent.Framework.Ref("endpoint"); one != "" {
		eps = append([]string{one}, eps...)
	}
	for _, name := range eps {
		ep := p.Endpoints[name]
		if ep == nil || ep.Plugin == nil {
			continue
		}
		if ep.Plugin.Type != "https" {
			bad(fmt.Sprintf("Endpoint %q has type %q. A brokered credential binds only endpoints of type \"https\".", name, ep.Plugin.Type))
		}
	}
}

func brokeredTypeList() string {
	names := make(map[string]bool, len(BrokeredCredentialTypes))
	for t := range BrokeredCredentialTypes {
		names[t] = true
	}
	return slotList(names)
}

// validateProfileBrokeredCredentials checks the brokered credentials
// that a profile binds to one endpoint. When there is more than one,
// each must have its own placeholder (on the credential block or the
// profile entry), so that a request selects one only when it sends that
// placeholder. A brokered credential without a placeholder would be the
// fallback and get a grant for requests that did not ask for it.
func validateProfileBrokeredCredentials(p *Policy) hcl.Diagnostics {
	var diags hcl.Diagnostics
	names := make([]string, 0, len(p.Profiles))
	for n := range p.Profiles {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, pn := range names {
		pr := p.Profiles[pn]
		byEndpoint := map[string][]string{}
		var endpoints []string
		for _, cn := range pr.Credentials {
			ent := p.Credentials[cn]
			if ent == nil || !ent.Framework.Secret.IsBroker() {
				continue
			}
			eps := ent.Framework.RefList("endpoints")
			if one := ent.Framework.Ref("endpoint"); one != "" {
				eps = append([]string{one}, eps...)
			}
			for _, ep := range eps {
				if slices.Contains(byEndpoint[ep], cn) {
					continue
				}
				if byEndpoint[ep] == nil {
					endpoints = append(endpoints, ep)
				}
				byEndpoint[ep] = append(byEndpoint[ep], cn)
			}
		}
		for _, ep := range endpoints {
			creds := byEndpoint[ep]
			if len(creds) < 2 {
				continue
			}
			byPlaceholder := map[string]string{}
			for _, cn := range creds {
				ent := p.Credentials[cn]
				rng := ent.Symbol.Block.DefRange
				ph := mergeDisambig(blockDisambiguators(ent), pr.Disambiguators[cn])["placeholder"]
				switch prev, dup := byPlaceholder[ph]; {
				case ph == "":
					diags = append(diags, &hcl.Diagnostic{
						Severity: hcl.DiagError,
						Summary:  fmt.Sprintf("Profile %q binds brokered credential %q to endpoint %q without a placeholder", pn, cn, ep),
						Detail:   fmt.Sprintf("Profile %q binds brokered credentials %s to endpoint %q. When a profile binds more than one brokered credential to an endpoint, each needs its own placeholder.", pn, quoteNames(creds), ep),
						Subject:  &rng,
					})
				case dup:
					diags = append(diags, &hcl.Diagnostic{
						Severity: hcl.DiagError,
						Summary:  fmt.Sprintf("Profile %q binds brokered credentials %q and %q to endpoint %q with the same placeholder", pn, prev, cn, ep),
						Detail:   fmt.Sprintf("When a profile binds more than one brokered credential to an endpoint, each needs its own placeholder. %q and %q both use %q.", prev, cn, ph),
						Subject:  &rng,
					})
				default:
					byPlaceholder[ph] = cn
				}
			}
		}
	}
	return diags
}

func quoteNames(names []string) string {
	q := make([]string, len(names))
	for i, n := range names {
		q[i] = fmt.Sprintf("%q", n)
	}
	return strings.Join(q, ", ")
}

// validateBrokeredSecretSlots requires the credentials that read one
// secret of one broker to declare the same slots. The gateway caches one
// grant for each (broker, secret name, subject, profile) and checks it
// against the slots of the credential that reads it; credentials with
// different slots would make one of them fail on a grant shaped for the
// other.
func validateBrokeredSecretSlots(p *Policy) hcl.Diagnostics {
	type secretKey struct{ via, name string }
	type first struct {
		cred  string
		slots []string
	}
	seen := map[secretKey]first{}
	names := make([]string, 0, len(p.Credentials))
	for n := range p.Credentials {
		names = append(names, n)
	}
	sort.Strings(names)
	var diags hcl.Diagnostics
	for _, cn := range names {
		ent := p.Credentials[cn]
		if ent == nil || !ent.Framework.Secret.IsBroker() {
			continue
		}
		ref := ent.Framework.Secret
		k := secretKey{ref.Via, ref.Name}
		slots := slices.Clone(BrokerSlots(ent.Body))
		sort.Strings(slots)
		prev, ok := seen[k]
		if !ok {
			seen[k] = first{cn, slots}
			continue
		}
		if !slices.Equal(prev.slots, slots) {
			rng := ent.Symbol.Block.DefRange
			diags = append(diags, &hcl.Diagnostic{
				Severity: hcl.DiagError,
				Summary:  fmt.Sprintf("Brokered credentials %q and %q read secret %q with different slots", prev.cred, cn, ref.Name),
				Detail: fmt.Sprintf("Both credentials read secret %q through broker %q, but %q declares slots %s and %q declares slots %s. Credentials that read one secret must declare the same slots. Use another secret name for one of them.",
					ref.Name, ref.Via, prev.cred, quoteSlots(prev.slots), cn, quoteSlots(slots)),
				Subject: &rng,
			})
		}
	}
	return diags
}

func quoteSlots(slots []string) string {
	q := make([]string, len(slots))
	for i, s := range slots {
		if s == "" {
			s = "(unnamed)"
		}
		q[i] = s
	}
	return "[" + strings.Join(q, ", ") + "]"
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
	if ref.IsBroker() {
		SetIdent(blk, "via", EmitRefIndex().Ref(KindBroker, ref.Via))
		blk.SetAttributeValue("name", cty.StringVal(ref.Name))
		return
	}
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
