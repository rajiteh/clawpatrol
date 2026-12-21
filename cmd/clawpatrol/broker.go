package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net/http"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/denoland/clawpatrol/internal/broker"
	"github.com/denoland/clawpatrol/internal/config"
	"github.com/denoland/clawpatrol/internal/config/plugins/brokers"
	"github.com/denoland/clawpatrol/internal/config/runtime"
)

// Result classes of a brokered credential lookup.
const (
	brokerClassOK          = "ok"
	brokerClassDenied      = broker.CodeDenied
	brokerClassNotConn     = broker.CodeNotConnected
	brokerClassPeerGone    = broker.CodePeerGone
	brokerClassUnavailable = "unavailable"
)

const (
	brokerSweepInterval = 30 * time.Second
	// brokerNotEnrolledMessage is the refusal for a peer that has no
	// enrollment identity.
	brokerNotEnrolledMessage = "brokered credentials need an enrolled workload"
)

// errBrokerMissingSlot marks a grant that lacks a slot the credential
// type reads.
var errBrokerMissingSlot = errors.New("missing slot")

// brokerGranter is the grant client. Tests replace it.
type brokerGranter interface {
	Grant(ctx context.Context, r broker.Request, requestID string) (broker.Grant, error)
}

// brokerIdentity is the part of a broker block that names the remote
// service. A change drops the broker's cache entries.
type brokerIdentity struct {
	URL, TokenFile, CAFile string
	AllowInsecure          bool
}

type brokerState struct {
	name      string
	typ       string
	ident     brokerIdentity
	timeout   time.Duration
	settings  broker.Settings
	client    brokerGranter
	clientErr string // why the client could not be built, empty when ok
	epoch     uint64 // cache key epoch; see broker.Key
}

// brokeredCredential is the broker binding of one credential.
type brokeredCredential struct {
	Via, Name, Type string
	Slots           []string
}

// brokerStats is the dashboard view of one broker.
type brokerStats struct {
	LastResult      map[string]time.Time
	LastErrorAt     time.Time
	LastError       string
	LastMissingSlot string
}

// brokerResult is the outcome of one brokered credential lookup.
type brokerResult struct {
	Class   string
	Message string
	Subject string
	AuditID string
	Cached  bool
}

func (r brokerResult) refused() bool { return r.Class != brokerClassOK }

// brokerSource joins the peer identity lookup, the grant cache, the slot
// check and the request path.
//
// A nil *brokerSource is valid and acts as a source with no brokered
// credentials. Only runGateway creates one; the Gateway values that
// tests and other commands build leave g.brokers nil, and shared code
// (enrollment cleanup, the dashboard, the secret store) calls it
// without a check. This follows k8sSecretSource.
type brokerSource struct {
	// identity returns the enrollment identity of a peer IP. The gateway
	// passes onboardRegistry.PeerIdentityForIP.
	identity func(ip string) (peerIdentity, bool)
	cache    *broker.Cache
	// newClient builds a grant client. Tests replace it.
	newClient func(cfg broker.ClientConfig) (brokerGranter, error)

	mu      sync.RWMutex // leaf lock
	brokers map[string]*brokerState
	creds   map[string]brokeredCredential
	stats   map[string]*brokerStats
	epochs  atomic.Uint64
}

func newBrokerSource(identity func(ip string) (peerIdentity, bool)) *brokerSource {
	return &brokerSource{
		identity: identity,
		cache:    broker.NewCache(nil),
		newClient: func(cfg broker.ClientConfig) (brokerGranter, error) {
			return broker.NewClient(cfg)
		},
		brokers: map[string]*brokerState{},
		creds:   map[string]brokeredCredential{},
		stats:   map[string]*brokerStats{},
	}
}

// Run sweeps expired cache entries until ctx is done.
func (s *brokerSource) Run(ctx context.Context) {
	if s == nil {
		return
	}
	s.cache.Run(ctx, brokerSweepInterval)
}

// SetPolicy applies the broker blocks and brokered credentials of a
// policy. A broker whose identity changed gets a new client and loses
// its entries. A credential whose type or slots changed loses the
// entries of its (via, name).
func (s *brokerSource) SetPolicy(policy *config.CompiledPolicy) {
	if s == nil {
		return
	}
	// Build the next state outside the lock. A nil policy removes all
	// brokers and brokered credentials.
	nextBrokers := map[string]*brokerState{}
	nextCreds := map[string]brokeredCredential{}
	if policy != nil {
		for _, cb := range policy.Brokers {
			w, ok := cb.Body.(*brokers.WebhookBroker)
			if !ok {
				continue
			}
			nextBrokers[cb.Name] = &brokerState{
				name: cb.Name,
				typ:  cb.Type,
				ident: brokerIdentity{
					URL: w.URL, TokenFile: w.TokenPath(), CAFile: w.CAFile, AllowInsecure: w.AllowInsecure,
				},
				timeout: w.TimeoutDuration(),
				settings: broker.Settings{
					MaxTTL:       w.MaxCacheTTLDuration(),
					RefusalTTL:   w.RefusalCacheTTLDuration(),
					RefreshAfter: w.RefreshFraction(),
				},
			}
		}
		for name, ent := range policy.Credentials {
			if bc, ok := brokeredCredentialOf(ent); ok {
				nextCreds[name] = bc
			}
		}
	}

	// Snapshot the current brokers, then build new clients without the
	// lock: a client reads its CA file, and the request path must not
	// wait for that. Reloads are serialized by the caller, so the
	// snapshot cannot go stale before the swap below.
	s.mu.RLock()
	prevBrokers := maps.Clone(s.brokers)
	s.mu.RUnlock()

	var dropBrokers []string
	type nameKey struct{ via, name string }
	var dropNames []nameKey
	var retired []brokerGranter
	for name, next := range nextBrokers {
		prev := prevBrokers[name]
		// The epoch is part of every cache key of this broker. It changes
		// when the identity changes, so a grant call that started from the
		// old state stores under a key that new requests do not read.
		if prev != nil && prev.ident == next.ident {
			next.epoch = prev.epoch
		} else {
			next.epoch = s.epochs.Add(1)
		}
		// Same identity and timeout: keep the client and its entries.
		if prev != nil && prev.ident == next.ident && prev.timeout == next.timeout && prev.client != nil {
			next.client = prev.client
			continue
		}
		// A changed URL, token file, CA or allow_insecure can point at
		// another broker, so grants from the old one must go. A timeout
		// change only needs a new client.
		if prev != nil && prev.ident != next.ident {
			dropBrokers = append(dropBrokers, name)
		}
		if prev != nil && prev.client != nil {
			retired = append(retired, prev.client)
		}
		// A client error is not fatal: requests for this broker fail
		// closed as unavailable, and the dashboard shows the error.
		c, err := s.newClient(broker.ClientConfig{
			URL: next.ident.URL, TokenFile: next.ident.TokenFile, CAFile: next.ident.CAFile,
			AllowInsecure: next.ident.AllowInsecure, Timeout: next.timeout,
		})
		if err != nil {
			next.clientErr = err.Error()
			log.Printf("broker %s: ERROR: build client: %v", name, err)
		} else {
			next.client = c
		}
	}

	s.mu.Lock()
	// A removed broker loses its entries and its dashboard stats.
	for name, prev := range s.brokers {
		if _, ok := nextBrokers[name]; !ok {
			dropBrokers = append(dropBrokers, name)
			delete(s.stats, name)
			if prev.client != nil {
				retired = append(retired, prev.client)
			}
		}
	}
	// A removed or changed credential loses the entries of its old
	// (via, name), because the held grants were checked against the old
	// slots.
	for name, prev := range s.creds {
		next, ok := nextCreds[name]
		if !ok || next.Via != prev.Via || next.Name != prev.Name || next.Type != prev.Type || !slices.Equal(next.Slots, prev.Slots) {
			dropNames = append(dropNames, nameKey{prev.Via, prev.Name})
		}
	}
	s.brokers = nextBrokers
	s.creds = nextCreds
	s.mu.Unlock()

	// Drop after the unlock: the cache has its own lock, and s.mu is a
	// leaf lock.
	for _, name := range dropBrokers {
		s.cache.DropBroker(name)
	}
	for _, k := range dropNames {
		s.cache.DropName(k.via, k.name)
	}
	// Calls in flight on a retired client finish; only its idle
	// connections close now.
	for _, c := range retired {
		if ic, ok := c.(interface{ CloseIdleConnections() }); ok {
			ic.CloseIdleConnections()
		}
	}
}

// brokeredCredentialOf returns the brokered view of a credential entity,
// and false when the entity has no secret "broker" block.
func brokeredCredentialOf(ent *config.Entity) (brokeredCredential, bool) {
	if ent == nil || ent.Plugin == nil || !ent.Framework.Secret.IsBroker() {
		return brokeredCredential{}, false
	}
	ref := ent.Framework.Secret
	return brokeredCredential{Via: ref.Via, Name: ref.Name, Type: ent.Plugin.Type, Slots: config.BrokerSlots(ent.Body)}, true
}

// credentialIsBrokered reports whether the current policy gives the
// credential a secret "broker" block. The secret store uses it, so it
// reads the same policy as the request path.
func (g *Gateway) credentialIsBrokered(name string) bool {
	policy := g.policy.Load()
	if policy == nil {
		return false
	}
	_, ok := brokeredCredentialOf(policy.Credentials[name])
	return ok
}

// PurgeSubject removes every cache entry for an enrolled subject.
func (s *brokerSource) PurgeSubject(subject string) {
	if s == nil || subject == "" {
		return
	}
	s.cache.PurgeSubject(subject)
}

// Secret returns the values of a brokered credential for the peer that
// sent the request. profile is the profile that the request path
// resolved for the peer, so the broker sees the same profile as the
// rules. A result other than ok means the request must not reach the
// upstream.
func (s *brokerSource) Secret(ctx context.Context, pip, profile string, cred *config.Entity, requestID string) (runtime.Secret, brokerResult) {
	unavailable := brokerResult{Class: brokerClassUnavailable}
	if s == nil || cred == nil || cred.Symbol == nil {
		return runtime.Secret{}, unavailable
	}
	credName := cred.Symbol.Name
	// The credential's via, name and slots come from the entity, which is
	// from the same policy snapshot as the rest of the request. During a
	// reload the broker state can still be the old one; a broker that it
	// does not have yet fails closed below.
	bc, ok := brokeredCredentialOf(cred)
	if !ok {
		log.Printf("broker: credential %s is not a brokered credential", credName)
		return runtime.Secret{}, unavailable
	}
	s.mu.RLock()
	st := s.brokers[bc.Via]
	s.mu.RUnlock()
	// The broker acts for an enrolled subject, so a peer that did not
	// enroll gets no grant. The broker is not called.
	var id peerIdentity
	ok = false
	if s.identity != nil {
		id, ok = s.identity(pip)
	}
	if !ok {
		return runtime.Secret{}, brokerResult{Class: brokerClassDenied, Message: brokerNotEnrolledMessage}
	}
	// The contract requires these fields to be non-empty. An identity
	// without them (for example a wg_peers row with no authorizer) gets
	// no broker call.
	if id.AuthorizerType == "" || id.AuthorizerName == "" || id.SubjectKey == "" {
		log.Printf("broker %s: ERROR: credential %s peer %s: enrollment identity has no authorizer or subject key", bc.Via, credName, pip)
		return runtime.Secret{}, unavailable
	}
	// SetPolicy could not build a client (for example a bad ca_file).
	if st == nil || st.client == nil {
		log.Printf("broker %s: ERROR: no client for credential %s", bc.Via, credName)
		return runtime.Secret{}, unavailable
	}
	req := broker.Request{
		Broker: st.name, Name: bc.Name, Credential: credName,
		Peer: broker.PeerIdentity{
			Authorizer: broker.Authorizer{Type: id.AuthorizerType, Name: id.AuthorizerName},
			SubjectKey: id.SubjectKey,
			Profile:    profile,
			Metadata:   id.Metadata,
		},
	}
	fetch := func(ctx context.Context, refresh bool) (broker.Grant, error) {
		return s.fetch(ctx, st, bc, credName, req, pip, requestID, refresh)
	}
	// The key has the subject key, not the peer IP: an IP that a new
	// subject reuses never reads the grant of the old one. It also has
	// the profile, which an operator can change from the dashboard.
	key := broker.Key{Broker: st.name, Name: bc.Name, SubjectKey: id.SubjectKey, Profile: profile, Epoch: st.epoch}
	grant, res, err := s.cache.Get(ctx, key, st.settings, fetch)
	if err != nil {
		// A refusal keeps its class and message for the refusal body. Any
		// other error (timeout, bad response, missing slot) is
		// unavailable.
		var ref *broker.Refusal
		if errors.As(err, &ref) {
			return runtime.Secret{}, brokerResult{Class: ref.Code, Message: ref.Message, Cached: res.Cached}
		}
		return runtime.Secret{}, brokerResult{Class: brokerClassUnavailable, Cached: res.Cached}
	}
	// The cached grant is as the broker sent it, so trim it to the slots
	// of this credential on every read.
	grant, missing, _ := checkBrokerSlots(grant, bc.Slots)
	if missing != nil {
		s.noteMissingSlot(st.name, credName, bc.Name, *missing)
		return runtime.Secret{}, brokerResult{Class: brokerClassUnavailable, Cached: res.Cached}
	}
	// Copy the value: the cached grant is shared by every request of the
	// subject, and a plugin may change the bytes it gets.
	sec := runtime.Secret{Kind: config.SecretSourceBroker, Bytes: bytes.Clone(grant.Value), Extras: grant.Extras}
	return sec, brokerResult{Class: brokerClassOK, Subject: grant.Subject, AuditID: grant.AuditID, Cached: res.Cached}
}

// fetch performs one grant call and the slot check, and logs the call.
func (s *brokerSource) fetch(ctx context.Context, st *brokerState, bc brokeredCredential, credName string, req broker.Request, pip, requestID string, refresh bool) (broker.Grant, error) {
	start := time.Now()
	grant, err := st.client.Grant(ctx, req, requestID)
	// The grant is cached as the broker sent it. Each read trims it to
	// the slots of the credential that reads it (see Secret), so the
	// cached value does not depend on which credential made the call or
	// on the policy that the call started under. The check here only
	// classifies and logs the call.
	subject, auditID := grant.Subject, grant.AuditID
	var received []string
	if err == nil {
		received = grantSlotNames(grant)
		_, missing, dropped := checkBrokerSlots(grant, bc.Slots)
		if len(dropped) > 0 {
			log.Printf("broker %s: credential %s connector %s: grant has undeclared slots %s; they are not injected", st.name, credName, bc.Name, strings.Join(dropped, ","))
		}
		if missing != nil {
			s.noteMissingSlot(st.name, credName, bc.Name, *missing)
			err = fmt.Errorf("%w: %w %q", broker.ErrUnavailable, errBrokerMissingSlot, *missing)
		}
	}
	class := brokerClassOK
	var ref *broker.Refusal
	switch {
	case err == nil:
	case errors.As(err, &ref):
		class = ref.Code
	default:
		class = brokerClassUnavailable
	}
	s.noteResult(st.name, class, err)
	level := ""
	if status := broker.HTTPStatus(err); status == http.StatusBadRequest || status == http.StatusUnauthorized || errors.Is(err, errBrokerMissingSlot) {
		level = "ERROR: "
	}
	errText := ""
	if err != nil && class == brokerClassUnavailable {
		errText = " error=" + quoteLog(err.Error())
	}
	log.Printf("broker %s: %sgrant connector=%s credential=%s subject_key=%s authorizer=%s/%s peer=%s result=%s slots=%s subject=%s audit_id=%s duration=%s cached=false refresh=%t%s",
		st.name, level, bc.Name, credName, req.Peer.SubjectKey, req.Peer.Authorizer.Type, req.Peer.Authorizer.Name, pip, class,
		strings.Join(received, ","), quoteLog(subject), quoteLog(auditID),
		time.Since(start).Round(time.Millisecond), refresh, errText)
	if err != nil {
		return broker.Grant{}, err
	}
	return grant, nil
}

func quoteLog(s string) string {
	if s == "" {
		return `""`
	}
	return fmt.Sprintf("%q", s)
}

// grantSlotNames lists the slots a grant has: "value" for the unnamed
// slot and each extras key, sorted.
func grantSlotNames(g broker.Grant) []string {
	var out []string
	if g.Value != nil {
		out = append(out, "value")
	}
	keys := make([]string, 0, len(g.Extras))
	for k := range g.Extras {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return append(out, keys...)
}

// checkBrokerSlots maps a grant onto the declared slots. It returns the
// grant with only the declared slots, the first missing or empty slot
// (nil when none) and the names of dropped undeclared values.
func checkBrokerSlots(g broker.Grant, slots []string) (broker.Grant, *string, []string) {
	declared := map[string]bool{}
	for _, slot := range slots {
		declared[slot] = true
	}
	for _, slot := range slots {
		if slot == "" {
			if len(g.Value) == 0 {
				return broker.Grant{}, &slot, nil
			}
			continue
		}
		if g.Extras[slot] == "" {
			return broker.Grant{}, &slot, nil
		}
	}
	out := g
	out.Value, out.Extras = nil, nil
	var dropped []string
	if g.Value != nil {
		if declared[""] {
			out.Value = g.Value
		} else {
			dropped = append(dropped, "value")
		}
	}
	for k, v := range g.Extras {
		if !declared[k] || k == "" {
			dropped = append(dropped, k)
			continue
		}
		if out.Extras == nil {
			out.Extras = map[string]string{}
		}
		out.Extras[k] = v
	}
	sort.Strings(dropped)
	return out, nil, dropped
}

// statsLocked returns the stats of a broker and creates them on first
// use. It returns nil for a broker that the current state does not
// have, so a call that finishes after a reload removed its broker does
// not create stats that nothing removes. The Locked suffix means that
// the caller must hold s.mu for writing.
func (s *brokerSource) statsLocked(name string) *brokerStats {
	if _, ok := s.brokers[name]; !ok {
		return nil
	}
	st := s.stats[name]
	if st == nil {
		st = &brokerStats{LastResult: map[string]time.Time{}}
		s.stats[name] = st
	}
	return st
}

// noteResult records the result class of a grant call for the
// dashboard.
func (s *brokerSource) noteResult(name, class string, err error) {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.statsLocked(name)
	if st == nil {
		return
	}
	st.LastResult[class] = now
	if class == brokerClassUnavailable && err != nil {
		st.LastErrorAt = now
		st.LastError = err.Error()
	}
}

// noteMissingSlot logs a grant with no value for a declared slot and
// records the slot name for the dashboard. It logs the slot name only.
func (s *brokerSource) noteMissingSlot(name, credName, connector, slot string) {
	label := slot
	if label == "" {
		label = "value"
	}
	log.Printf("broker %s: ERROR: credential %s connector %s: grant has no slot %s", name, credName, connector, label)
	s.mu.Lock()
	if st := s.statsLocked(name); st != nil {
		st.LastMissingSlot = label
	}
	s.mu.Unlock()
}

// brokerResponse returns the status line and text body for a refused
// brokered credential.
func brokerResponse(credential string, r brokerResult) (int, string) {
	switch r.Class {
	case brokerClassDenied, brokerClassNotConn:
		return http.StatusForbidden, fmt.Sprintf("clawpatrol: credential %s refused (%s): %s", credential, r.Class, r.Message)
	case brokerClassPeerGone:
		return http.StatusForbidden, fmt.Sprintf("clawpatrol: credential %s refused (peer_gone)", credential)
	default:
		return http.StatusBadGateway, fmt.Sprintf("clawpatrol: credential %s unavailable, retry later", credential)
	}
}

// writeBrokerRefusal writes the response for a refused brokered
// credential and fills the event fields. It returns the status code.
func writeBrokerRefusal(w io.Writer, credential string, r brokerResult, ev *Event) int {
	code, body := brokerResponse(credential, r)
	_, _ = fmt.Fprintf(w, "HTTP/1.1 %d %s\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		code, http.StatusText(code), len(body), body)
	ev.Status = fmt.Sprint(code)
	ev.Action = "denied"
	if code != http.StatusForbidden {
		ev.Action = "error"
	}
	ev.Reason = "broker:" + r.Class
	return code
}

// failHITLOperations marks the HITL operations of a request that ends
// before the upstream as upstream_failed: a consumed retry grant, and an
// async operation that an approval moved to executing_upstream. Without
// this they stay open after the request is gone.
func (g *Gateway) failHITLOperations(ctx context.Context, retry *HITLOperation, async HITLOperation, reason string) {
	if retry != nil {
		if err := g.transitionConsumedHITLRetryGrant(context.Background(), *retry, HITLOperationStateUpstreamFailed, reason); err != nil {
			log.Printf("hitl retry transition %s to %s: %v", retry.ID, HITLOperationStateUpstreamFailed, err)
		}
	}
	if async.ID != "" {
		if _, err := g.transitionAsyncHITLOperation(ctx, async, HITLOperationStateUpstreamFailed, reason); err != nil {
			log.Printf("hitl async operation upstream failed %s: %v", async.ID, err)
		}
	}
}

// refuseBrokered ends a request whose brokered credential has no grant.
// It does what the policy deny path does: it ends the request's HITL
// operations, writes the refusal response, keeps the request capture and
// emits the event. No bytes of the response were written before, and
// the caller closes the connection after it returns. The request holds
// only the placeholder, so the capture has no credential value.
func (g *Gateway) refuseBrokered(w io.Writer, req *http.Request, credential string, r brokerResult, ev *Event, start time.Time, hitlRetry *HITLOperation, hitlAsync HITLOperation, buffered bufferedHTTPBodyResult) {
	g.failHITLOperations(req.Context(), hitlRetry, hitlAsync, "broker:"+r.Class)
	writeBrokerRefusal(w, credential, r, ev)
	ev.Ms = time.Since(start).Milliseconds()
	if cfg := g.cfg.Load(); cfg != nil {
		applyTerminalRequestCapture(ev, req, buffered, cfg.BodyStorageLimit())
	}
	g.emitEnd(*ev)
}

// setBrokerEventFields copies the audit fields of a broker lookup.
func setBrokerEventFields(ev *Event, r brokerResult) {
	ev.CredentialSource = config.SecretSourceBroker
	ev.BrokerUser = r.Subject
	ev.BrokerRunID = r.AuditID
	ev.BrokerCached = r.Cached
}

// injectionSecret returns the values to inject: brokerSec for a
// brokered credential, the secret store value for every other one.
func (g *Gateway) injectionSecret(cred *config.Entity, brokerSec *runtime.Secret) (runtime.Secret, error) {
	if cred.Framework.Secret.IsBroker() {
		if brokerSec == nil {
			return runtime.Secret{}, fmt.Errorf("brokered credential has no grant")
		}
		return *brokerSec, nil
	}
	return g.secrets.Get(cred.Symbol.Name)
}

// brokerStatusView is the dashboard view of one broker. Times are Unix
// milliseconds. It never carries a credential value.
type brokerStatusView struct {
	Name string `json:"name"`
	Type string `json:"type"`
	Ref  string `json:"ref"`
	// Entries is the number of grants (not refusals) that the cache held
	// for this broker at the last sweep. The sweep runs every
	// brokerSweepInterval (30 s) and once at start; it removes expired
	// entries and then counts the rest, so the number is never live and
	// can be up to one interval old. EntriesAt is the Unix ms time of
	// that sweep, and is absent before the first one.
	Entries         int              `json:"entries"`
	EntriesAt       int64            `json:"entries_at,omitempty"`
	LastResult      map[string]int64 `json:"last_result,omitempty"`
	LastErrorAt     int64            `json:"last_error_at,omitempty"`
	LastError       string           `json:"last_error,omitempty"`
	LastMissingSlot string           `json:"last_missing_slot,omitempty"`
	ClientError     string           `json:"client_error,omitempty"`
}

// Status returns the dashboard view of the broker that a credential in
// policy uses, and false when the credential is not brokered there. It
// decides from the caller's policy snapshot, so it agrees with the
// entity that the caller reads.
func (s *brokerSource) Status(policy *config.CompiledPolicy, credential string) (brokerStatusView, bool) {
	if s == nil || policy == nil {
		return brokerStatusView{}, false
	}
	bc, ok := brokeredCredentialOf(policy.Credentials[credential])
	if !ok {
		return brokerStatusView{}, false
	}
	v := brokerStatusView{Name: bc.Via, Type: "webhook_broker"}
	if cb := policy.BrokersByName[bc.Via]; cb != nil {
		v.Type = cb.Type
	}
	v.Ref = v.Type + "." + bc.Via
	s.mu.RLock()
	if st := s.brokers[bc.Via]; st != nil {
		v.ClientError = st.clientErr
	}
	if st := s.stats[bc.Via]; st != nil {
		if len(st.LastResult) > 0 {
			v.LastResult = map[string]int64{}
			for class, t := range st.LastResult {
				v.LastResult[class] = t.UnixMilli()
			}
		}
		if !st.LastErrorAt.IsZero() {
			v.LastErrorAt = st.LastErrorAt.UnixMilli()
			v.LastError = st.LastError
		}
		v.LastMissingSlot = st.LastMissingSlot
	}
	s.mu.RUnlock()
	var at time.Time
	v.Entries, at = s.cache.Held(bc.Via)
	if !at.IsZero() {
		v.EntriesAt = at.UnixMilli()
	}
	return v, true
}

// brokeredRow returns the dashboard row of a brokered credential. The
// row has no slots, no OAuth flow and no stored state: the broker
// supplies the value for each pod, so the dashboard shows it as
// read-only.
func brokeredRow(row IntegrationRow, secret string, st brokerStatusView) IntegrationRow {
	return IntegrationRow{
		ID:          row.ID,
		Name:        row.Name,
		Type:        row.Type,
		Passthrough: row.Passthrough,
		Profiles:    row.Profiles,
		Endpoints:   row.Endpoints,
		Config:      row.Config,
		Connected:   st.ClientError == "",
		Source: &CredentialSourceUI{
			Kind:   config.SecretSourceBroker,
			Secret: secret,
			Broker: &st,
		},
	}
}

// brokeredStoreError is the dashboard error for an attempt to set, clear
// or connect a brokered credential.
func brokeredStoreError(ref string) string {
	return "credential is brokered by " + ref + "; the broker supplies the value"
}
