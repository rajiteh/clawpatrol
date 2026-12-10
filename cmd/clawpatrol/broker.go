package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"slices"
	"sort"
	"strings"
	"sync"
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
	brokerClassPodGone     = broker.CodePodGone
	brokerClassUnavailable = "unavailable"
)

const (
	brokerSweepInterval = 30 * time.Second
	// brokerNotEnrolledMessage is the refusal for a peer that the pod
	// identity index does not know.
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

// brokerSource joins the pod identity index, the grant cache, the slot
// check and the request path.
type brokerSource struct {
	index *podIdentityIndex
	cache *broker.Cache
	// newClient builds a grant client. Tests replace it.
	newClient func(cfg broker.ClientConfig) (brokerGranter, error)

	mu      sync.RWMutex // leaf lock
	brokers map[string]*brokerState
	creds   map[string]brokeredCredential
	stats   map[string]*brokerStats
}

func newBrokerSource(index *podIdentityIndex) *brokerSource {
	return &brokerSource{
		index: index,
		cache: broker.NewCache(nil),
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
			ref := ent.Framework.Secret
			if !ref.IsBroker() || ent.Plugin == nil {
				continue
			}
			nextCreds[name] = brokeredCredential{
				Via: ref.Via, Name: ref.Name, Type: ent.Plugin.Type, Slots: config.BrokerSlots(ent.Body),
			}
		}
	}

	s.mu.Lock()
	var dropBrokers []string
	type nameKey struct{ via, name string }
	var dropNames []nameKey
	for name, next := range nextBrokers {
		prev := s.brokers[name]
		if prev != nil && prev.ident == next.ident && prev.timeout == next.timeout && prev.client != nil {
			next.client = prev.client
			continue
		}
		if prev != nil && prev.ident != next.ident {
			dropBrokers = append(dropBrokers, name)
		}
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
	for name := range s.brokers {
		if _, ok := nextBrokers[name]; !ok {
			dropBrokers = append(dropBrokers, name)
			delete(s.stats, name)
		}
	}
	for name, prev := range s.creds {
		next, ok := nextCreds[name]
		if !ok || next.Via != prev.Via || next.Name != prev.Name || next.Type != prev.Type || !slices.Equal(next.Slots, prev.Slots) {
			dropNames = append(dropNames, nameKey{prev.Via, prev.Name})
		}
	}
	s.brokers = nextBrokers
	s.creds = nextCreds
	s.mu.Unlock()

	for _, name := range dropBrokers {
		s.cache.DropBroker(name)
	}
	for _, k := range dropNames {
		s.cache.DropName(k.via, k.name)
	}
}

// Has reports whether the credential gets its values from a broker.
func (s *brokerSource) Has(credential string) bool {
	if s == nil {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := s.creds[credential]
	return ok
}

// PurgePod removes every cache entry for a pod.
func (s *brokerSource) PurgePod(uid string) {
	if s == nil || uid == "" {
		return
	}
	s.cache.PurgePod(uid)
}

// Secret returns the values of a brokered credential for the peer that
// sent the request. A result other than ok means the request must not
// reach the upstream.
func (s *brokerSource) Secret(ctx context.Context, pip string, cred *config.Entity, requestID string) (runtime.Secret, brokerResult) {
	unavailable := brokerResult{Class: brokerClassUnavailable}
	if s == nil || cred == nil || cred.Symbol == nil {
		return runtime.Secret{}, unavailable
	}
	credName := cred.Symbol.Name
	s.mu.RLock()
	bc, ok := s.creds[credName]
	st := s.brokers[bc.Via]
	s.mu.RUnlock()
	if !ok {
		log.Printf("broker: credential %s is not a brokered credential", credName)
		return runtime.Secret{}, unavailable
	}
	id, ok := s.index.Get(pip)
	if !ok {
		return runtime.Secret{}, brokerResult{Class: brokerClassDenied, Message: brokerNotEnrolledMessage}
	}
	if st == nil || st.client == nil {
		log.Printf("broker %s: ERROR: no client for credential %s", bc.Via, credName)
		return runtime.Secret{}, unavailable
	}
	req := broker.Request{
		Broker: st.name, Name: bc.Name,
		PodUID: id.UID, PodNamespace: id.Namespace, PodName: id.Name,
		Profile: id.Profile, Credential: credName,
	}
	fetch := func(ctx context.Context, refresh bool) (broker.Grant, error) {
		return s.fetch(ctx, st, bc, credName, req, pip, requestID, refresh)
	}
	key := broker.Key{Broker: st.name, Name: bc.Name, PodUID: id.UID}
	grant, res, err := s.cache.Get(ctx, key, st.settings, fetch)
	if err != nil {
		var ref *broker.Refusal
		if errors.As(err, &ref) {
			return runtime.Secret{}, brokerResult{Class: ref.Code, Message: ref.Message, Cached: res.Cached}
		}
		return runtime.Secret{}, brokerResult{Class: brokerClassUnavailable, Cached: res.Cached}
	}
	// The entry can come from a call made for another credential with the
	// same key, so check the slots of this credential again.
	grant, missing, _ := checkBrokerSlots(grant, bc.Slots)
	if missing != nil {
		s.noteMissingSlot(st.name, credName, bc.Name, *missing)
		return runtime.Secret{}, brokerResult{Class: brokerClassUnavailable, Cached: res.Cached}
	}
	sec := runtime.Secret{Kind: config.SecretSourceBroker, Bytes: grant.Value, Extras: grant.Extras}
	return sec, brokerResult{Class: brokerClassOK, Subject: grant.Subject, AuditID: grant.AuditID, Cached: res.Cached}
}

// fetch performs one grant call and the slot check, and logs the call.
func (s *brokerSource) fetch(ctx context.Context, st *brokerState, bc brokeredCredential, credName string, req broker.Request, pip, requestID string, refresh bool) (broker.Grant, error) {
	start := time.Now()
	grant, err := st.client.Grant(ctx, req, requestID)
	var received []string
	if err == nil {
		received = grantSlotNames(grant)
		var missing *string
		var dropped []string
		grant, missing, dropped = checkBrokerSlots(grant, bc.Slots)
		if len(dropped) > 0 {
			log.Printf("broker %s: credential %s connector %s: dropped undeclared slots %s", st.name, credName, bc.Name, strings.Join(dropped, ","))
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
	log.Printf("broker %s: %sgrant connector=%s credential=%s pod_uid=%s pod=%s/%s peer=%s result=%s slots=%s subject=%s audit_id=%s duration=%s cached=false refresh=%t%s",
		st.name, level, bc.Name, credName, req.PodUID, req.PodNamespace, req.PodName, pip, class,
		strings.Join(received, ","), quoteLog(grant.Subject), quoteLog(grant.AuditID),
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
// grant with only the declared slots, the first missing slot (nil when
// none) and the names of dropped undeclared values.
func checkBrokerSlots(g broker.Grant, slots []string) (broker.Grant, *string, []string) {
	declared := map[string]bool{}
	for _, slot := range slots {
		declared[slot] = true
	}
	for _, slot := range slots {
		if slot == "" {
			if g.Value == nil {
				return broker.Grant{}, &slot, nil
			}
			continue
		}
		if _, ok := g.Extras[slot]; !ok {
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

func (s *brokerSource) statsLocked(name string) *brokerStats {
	st := s.stats[name]
	if st == nil {
		st = &brokerStats{LastResult: map[string]time.Time{}}
		s.stats[name] = st
	}
	return st
}

func (s *brokerSource) noteResult(name, class string, err error) {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.statsLocked(name)
	st.LastResult[class] = now
	if class == brokerClassUnavailable && err != nil {
		st.LastErrorAt = now
		st.LastError = err.Error()
	}
}

func (s *brokerSource) noteMissingSlot(name, credName, connector, slot string) {
	label := slot
	if label == "" {
		label = "value"
	}
	log.Printf("broker %s: ERROR: credential %s connector %s: grant has no slot %s", name, credName, connector, label)
	s.mu.Lock()
	s.statsLocked(name).LastMissingSlot = label
	s.mu.Unlock()
}

// brokerResponse returns the status line and text body for a refused
// brokered credential.
func brokerResponse(credential string, r brokerResult) (int, string) {
	switch r.Class {
	case brokerClassDenied, brokerClassNotConn:
		return http.StatusForbidden, fmt.Sprintf("clawpatrol: credential %s refused (%s): %s", credential, r.Class, r.Message)
	case brokerClassPodGone:
		return http.StatusForbidden, fmt.Sprintf("clawpatrol: credential %s refused (pod_gone)", credential)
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
	Name            string           `json:"name"`
	Type            string           `json:"type"`
	Ref             string           `json:"ref"`
	Entries         int              `json:"entries"`
	LastResult      map[string]int64 `json:"last_result,omitempty"`
	LastErrorAt     int64            `json:"last_error_at,omitempty"`
	LastError       string           `json:"last_error,omitempty"`
	LastMissingSlot string           `json:"last_missing_slot,omitempty"`
	ClientError     string           `json:"client_error,omitempty"`
}

// Status returns the dashboard view of the broker that a credential
// uses, and false when the credential is not brokered.
func (s *brokerSource) Status(credential string) (brokerStatusView, bool) {
	if s == nil {
		return brokerStatusView{}, false
	}
	s.mu.RLock()
	bc, ok := s.creds[credential]
	if !ok {
		s.mu.RUnlock()
		return brokerStatusView{}, false
	}
	v := brokerStatusView{Name: bc.Via, Type: "webhook_broker"}
	if st := s.brokers[bc.Via]; st != nil {
		v.Type = st.typ
		v.ClientError = st.clientErr
	}
	v.Ref = v.Type + "." + bc.Via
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
	v.Entries = s.cache.Len(bc.Via)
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
