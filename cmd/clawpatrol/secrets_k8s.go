package main

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/denoland/clawpatrol/internal/config"
	"github.com/denoland/clawpatrol/internal/config/runtime"
)

// errK8sSecretNotFound is the result of a GET for a Secret that does not
// exist. It is a definite result: the credential has no secret.
var errK8sSecretNotFound = errors.New("secret not found")

// k8sSecretObject is the part of a Secret that the gateway reads.
type k8sSecretObject struct {
	ResourceVersion string
	Data            map[string][]byte
	// BadKeys lists keys whose value was not valid base64.
	BadKeys []string
}

// k8sSecretGetter reads one Secret. inClusterK8sClient implements it.
type k8sSecretGetter interface {
	getSecret(ctx context.Context, namespace, name string) (k8sSecretObject, error)
}

func (c *inClusterK8sClient) getSecret(ctx context.Context, namespace, name string) (k8sSecretObject, error) {
	url := c.baseURL + "/api/v1/namespaces/" + pathEscape(namespace) + "/secrets/" + pathEscape(name)
	token, err := c.bearer()
	if err != nil {
		return k8sSecretObject{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return k8sSecretObject{}, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	resp, err := c.client.Do(req)
	if err != nil {
		return k8sSecretObject{}, fmt.Errorf("get secret: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return k8sSecretObject{}, errK8sSecretNotFound
	case resp.StatusCode == http.StatusForbidden:
		return k8sSecretObject{}, fmt.Errorf("get secret: forbidden (403): the gateway ServiceAccount needs the get verb on this Secret")
	case resp.StatusCode < 200 || resp.StatusCode >= 300:
		return k8sSecretObject{}, fmt.Errorf("get secret: status %d", resp.StatusCode)
	}
	var out struct {
		Metadata struct {
			ResourceVersion string `json:"resourceVersion"`
		} `json:"metadata"`
		Data map[string]string `json:"data"`
	}
	// A Secret holds at most 1 MiB of data, which base64 makes larger.
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&out); err != nil {
		return k8sSecretObject{}, fmt.Errorf("secret decode: %w", err)
	}
	obj := k8sSecretObject{ResourceVersion: out.Metadata.ResourceVersion, Data: make(map[string][]byte, len(out.Data))}
	for k, v := range out.Data {
		b, err := base64.StdEncoding.DecodeString(v)
		if err != nil {
			obj.BadKeys = append(obj.BadKeys, k)
			continue
		}
		obj.Data[k] = b
	}
	sort.Strings(obj.BadKeys)
	return obj, nil
}

// k8sSecretKey names one Secret.
type k8sSecretKey struct {
	Namespace string
	Name      string
}

func (k k8sSecretKey) String() string { return k.Namespace + "/" + k.Name }

// k8sSlotKey is one credential slot and the Secret key that fills it.
type k8sSlotKey struct {
	Slot string
	Key  string
}

// k8sCredBinding is a credential that reads a Kubernetes Secret.
type k8sCredBinding struct {
	Secret k8sSecretKey
	Slots  []k8sSlotKey
}

// k8sSecretEntry is the last known state of one referenced Secret.
type k8sSecretEntry struct {
	// fetched is true after the first definite result (200 or 404).
	fetched  bool
	notFound bool
	rv       string
	data     map[string][]byte
	// changedAt is when the value last changed. fetchedAt is the last
	// definite result.
	changedAt time.Time
	fetchedAt time.Time
	lastErr   string
}

// k8sCredStatus is the dashboard view of a credential that reads a
// Kubernetes Secret. It never carries secret bytes.
type k8sCredStatus struct {
	Secret    string
	Fetched   bool
	NotFound  bool
	Present   map[string]bool
	ChangedAt time.Time
	FetchedAt time.Time
	Error     string
}

// k8sSecretSource keeps the Secrets that credentials reference in
// memory. A background loop reads each one every interval. Get is a map
// lookup and never calls the API server.
type k8sSecretSource struct {
	client    func() (k8sSecretGetter, error)
	namespace func() (string, error)
	// onChange runs after a credential's value changes. It runs outside
	// the lock, in the refresh goroutine.
	onChange func(credential string)
	now      func() time.Time

	mu       sync.RWMutex
	interval time.Duration
	// policy is the policy that set bindings.
	policy   *config.CompiledPolicy
	bindings map[string]k8sCredBinding
	entries  map[k8sSecretKey]*k8sSecretEntry
	// rebound lists credentials whose binding changed to a fetched
	// Secret. The next scan runs onChange for them.
	rebound map[string]bool
	// ready is set once every referenced Secret has a definite result. It
	// does not go back to false.
	ready bool
	wake  chan struct{}
}

func newK8sSecretSource(client func() (k8sSecretGetter, error)) *k8sSecretSource {
	return &k8sSecretSource{
		client:    client,
		namespace: k8sGatewayNamespace,
		now:       time.Now,
		interval:  config.KubernetesSecretsDefaultRefresh,
		bindings:  map[string]k8sCredBinding{},
		entries:   map[k8sSecretKey]*k8sSecretEntry{},
		rebound:   map[string]bool{},
		wake:      make(chan struct{}, 1),
	}
}

// k8sGatewayNamespace reads the gateway namespace from the ServiceAccount
// mount.
func k8sGatewayNamespace() (string, error) {
	b, err := os.ReadFile(filepath.Join(k8sServiceAccountDir, "namespace"))
	if err != nil {
		return "", fmt.Errorf("read gateway namespace: %w", err)
	}
	ns := strings.TrimSpace(string(b))
	if ns == "" {
		return "", fmt.Errorf("read gateway namespace: file is empty")
	}
	return ns, nil
}

// k8sSecretBindings maps each credential with a `secret "kubernetes"`
// block to the Secret and keys it reads. defaultNS fills an empty
// namespace.
func k8sSecretBindings(policy *config.CompiledPolicy, defaultNS string) map[string]k8sCredBinding {
	out := map[string]k8sCredBinding{}
	if policy == nil {
		return out
	}
	for name, ent := range policy.Credentials {
		ref := ent.Framework.Secret
		if ref == nil || ref.Source != config.SecretSourceKubernetes {
			continue
		}
		sp, ok := ent.Body.(config.SecretSlotsProvider)
		if !ok {
			continue
		}
		ns := ref.Namespace
		if ns == "" {
			ns = defaultNS
		}
		b := k8sCredBinding{Secret: k8sSecretKey{Namespace: ns, Name: ref.Name}}
		for _, s := range sp.SecretSlots() {
			b.Slots = append(b.Slots, k8sSlotKey{Slot: s.Name, Key: ref.SlotKey(s.Name)})
		}
		out[name] = b
	}
	return out
}

// policyUsesK8sSecrets reports whether any credential has a
// `secret "kubernetes"` block, and whether one of them needs the
// gateway namespace.
func policyUsesK8sSecrets(policy *config.CompiledPolicy) (uses, needsNS bool) {
	if policy == nil {
		return false, false
	}
	for _, ent := range policy.Credentials {
		ref := ent.Framework.Secret
		if ref == nil || ref.Source != config.SecretSourceKubernetes {
			continue
		}
		uses = true
		if ref.Namespace == "" {
			needsNS = true
		}
	}
	return uses, needsNS
}

// checkK8sSecretsEnv returns an error when the policy references
// Kubernetes Secrets but the gateway does not run in a cluster.
func checkK8sSecretsEnv(policy *config.CompiledPolicy) error {
	uses, needsNS := policyUsesK8sSecrets(policy)
	if !uses {
		return nil
	}
	if os.Getenv("KUBERNETES_SERVICE_HOST") == "" || os.Getenv("KUBERNETES_SERVICE_PORT") == "" {
		return fmt.Errorf(`a credential has a secret "kubernetes" block, but the gateway is not running in a Kubernetes cluster`)
	}
	if needsNS {
		if _, err := k8sGatewayNamespace(); err != nil {
			return fmt.Errorf(`a credential has a secret "kubernetes" block without a namespace: %w`, err)
		}
	}
	return nil
}

// SetPolicy replaces the set of referenced Secrets. New Secrets are
// fetched at once. Secrets that no credential references are dropped.
// A credential that changes to a fetched Secret, or to other keys, is
// verified again in the next scan.
func (s *k8sSecretSource) SetPolicy(policy *config.CompiledPolicy, interval time.Duration) {
	defaultNS := ""
	if _, needsNS := policyUsesK8sSecrets(policy); needsNS {
		if ns, err := s.namespace(); err == nil {
			defaultNS = ns
		} else {
			log.Printf("k8s secrets: %v", err)
		}
	}
	bindings := k8sSecretBindings(policy, defaultNS)
	s.mu.Lock()
	if interval > 0 {
		s.interval = interval
	}
	for cred, b := range bindings {
		old, ok := s.bindings[cred]
		if ok && old.Secret == b.Secret && slices.Equal(old.Slots, b.Slots) {
			continue
		}
		if e := s.entries[b.Secret]; e != nil && e.fetched {
			s.rebound[cred] = true
		}
	}
	s.policy = policy
	s.bindings = bindings
	keep := map[k8sSecretKey]bool{}
	added := len(s.rebound) > 0
	for _, b := range bindings {
		keep[b.Secret] = true
		if _, ok := s.entries[b.Secret]; !ok {
			s.entries[b.Secret] = &k8sSecretEntry{}
			added = true
		}
	}
	for k := range s.entries {
		if !keep[k] {
			delete(s.entries, k)
		}
	}
	s.mu.Unlock()
	if added {
		s.poke()
	}
}

func (s *k8sSecretSource) poke() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// Has reports whether the credential reads a Kubernetes Secret.
func (s *k8sSecretSource) Has(credential string) bool {
	if s == nil {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := s.bindings[credential]
	return ok
}

// SecretName returns "<namespace>/<name>" of the Secret the credential
// reads, or "" when it reads none.
func (s *k8sSecretSource) SecretName(credential string) string {
	if s == nil {
		return ""
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	b, ok := s.bindings[credential]
	if !ok {
		return ""
	}
	return b.Secret.String()
}

// Get returns the credential's value from the snapshot. It returns an
// error before the first fetch of the Secret, and an empty Secret when
// the Secret does not exist.
func (s *k8sSecretSource) Get(credential string) (runtime.Secret, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	b, ok := s.bindings[credential]
	if !ok {
		return runtime.Secret{}, nil
	}
	e := s.entries[b.Secret]
	if e == nil || !e.fetched {
		return runtime.Secret{}, fmt.Errorf("kubernetes secret %s is not fetched yet", b.Secret)
	}
	return secretFromEntry(b, e), nil
}

func secretFromEntry(b k8sCredBinding, e *k8sSecretEntry) runtime.Secret {
	sec := runtime.Secret{Kind: "kubernetes"}
	if e.notFound {
		return sec
	}
	for _, sk := range b.Slots {
		v, ok := e.data[sk.Key]
		if !ok {
			continue
		}
		if sk.Slot == "" {
			sec.Bytes = append([]byte(nil), v...)
			continue
		}
		if sec.Extras == nil {
			sec.Extras = map[string]string{}
		}
		sec.Extras[sk.Slot] = string(v)
	}
	return sec
}

// Status returns the dashboard view of one credential.
func (s *k8sSecretSource) Status(credential string) (k8sCredStatus, bool) {
	if s == nil {
		return k8sCredStatus{}, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	b, ok := s.bindings[credential]
	if !ok {
		return k8sCredStatus{}, false
	}
	st := k8sCredStatus{Secret: b.Secret.String(), Present: map[string]bool{}}
	e := s.entries[b.Secret]
	if e == nil {
		return st, true
	}
	st.Fetched = e.fetched
	st.NotFound = e.notFound
	st.ChangedAt = e.changedAt
	st.FetchedAt = e.fetchedAt
	st.Error = e.lastErr
	if e.fetched && !e.notFound {
		for _, sk := range b.Slots {
			if _, ok := e.data[sk.Key]; ok {
				st.Present[sk.Slot] = true
			}
		}
	}
	return st, true
}

// Ready reports whether the first scan is complete. pending lists the
// Secrets without a definite result.
func (s *k8sSecretSource) Ready() (bool, []string) {
	if s == nil {
		return true, nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.ready {
		return true, nil
	}
	var pending []string
	for k, e := range s.entries {
		if !e.fetched {
			pending = append(pending, k.String())
		}
	}
	sort.Strings(pending)
	return len(pending) == 0, pending
}

// Run reads every referenced Secret now and then every interval, until
// ctx ends.
func (s *k8sSecretSource) Run(ctx context.Context) {
	for {
		s.scan(ctx)
		s.mu.RLock()
		interval := s.interval
		s.mu.RUnlock()
		t := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		case <-s.wake:
			t.Stop()
		}
	}
}

// scan fetches each referenced Secret once.
func (s *k8sSecretSource) scan(ctx context.Context) {
	s.mu.RLock()
	keys := make([]k8sSecretKey, 0, len(s.entries))
	for k := range s.entries {
		keys = append(keys, k)
	}
	s.mu.RUnlock()
	sort.Slice(keys, func(i, j int) bool { return keys[i].String() < keys[j].String() })

	var client k8sSecretGetter
	var clientErr error
	if len(keys) > 0 {
		client, clientErr = s.client()
	}
	var changed []k8sSecretKey
	for _, k := range keys {
		if ctx.Err() != nil {
			return
		}
		var obj k8sSecretObject
		err := clientErr
		if err == nil {
			obj, err = client.getSecret(ctx, k.Namespace, k.Name)
		}
		if s.record(k, obj, err) {
			changed = append(changed, k)
		}
	}
	s.mu.Lock()
	if !s.ready {
		done := true
		for _, e := range s.entries {
			if !e.fetched {
				done = false
				break
			}
		}
		if done {
			s.ready = true
			log.Printf("k8s secrets: first scan complete (%d secrets)", len(s.entries))
		}
	}
	var rebound []string
	for cred := range s.rebound {
		if _, ok := s.bindings[cred]; ok {
			rebound = append(rebound, cred)
		}
	}
	clear(s.rebound)
	s.mu.Unlock()
	if s.onChange == nil {
		return
	}
	creds := s.credentialsFor(changed)
	for _, cred := range rebound {
		if !slices.Contains(creds, cred) {
			creds = append(creds, cred)
		}
	}
	sort.Strings(creds)
	for _, cred := range creds {
		s.onChange(cred)
	}
}

// Policy returns the policy of the current bindings.
func (s *k8sSecretSource) Policy() *config.CompiledPolicy {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.policy
}

// record stores one fetch result and reports whether the value changed.
func (s *k8sSecretSource) record(k k8sSecretKey, obj k8sSecretObject, err error) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.entries[k]
	if e == nil {
		// Dropped by a reload while the fetch ran.
		return false
	}
	now := s.now()
	switch {
	case errors.Is(err, errK8sSecretNotFound):
		changed := !e.fetched || !e.notFound
		e.fetched, e.notFound, e.rv, e.data = true, true, "", nil
		e.fetchedAt, e.lastErr = now, ""
		if changed {
			e.changedAt = now
			log.Printf("k8s secret %s: not found; credentials %s have no secret", k, strings.Join(s.credentialsForLocked(k), ", "))
		}
		return changed
	case err != nil:
		msg := err.Error()
		if msg != e.lastErr {
			log.Printf("k8s secret %s: %s; keeping the last value", k, msg)
		}
		e.lastErr = msg
		return false
	}
	e.fetchedAt, e.lastErr = now, ""
	if e.fetched && !e.notFound && e.rv != "" && e.rv == obj.ResourceVersion {
		return false
	}
	e.fetched, e.notFound, e.rv, e.data = true, false, obj.ResourceVersion, obj.Data
	e.changedAt = now
	for _, bad := range obj.BadKeys {
		log.Printf("k8s secret %s: key %q is not valid base64; skipped", k, bad)
	}
	for _, cred := range s.credentialsForLocked(k) {
		b := s.bindings[cred]
		var slots []string
		for _, sk := range b.Slots {
			if _, ok := obj.Data[sk.Key]; ok {
				slots = append(slots, slotLabel(sk.Slot))
			}
		}
		log.Printf("k8s secret %s: resource version %s; credential %s slots [%s]", k, obj.ResourceVersion, cred, strings.Join(slots, ", "))
	}
	return true
}

func slotLabel(slot string) string {
	if slot == "" {
		return "(unnamed)"
	}
	return slot
}

func (s *k8sSecretSource) credentialsFor(keys []k8sSecretKey) []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []string
	for _, k := range keys {
		out = append(out, s.credentialsForLocked(k)...)
	}
	return out
}

func (s *k8sSecretSource) credentialsForLocked(k k8sSecretKey) []string {
	var out []string
	for cred, b := range s.bindings {
		if b.Secret == k {
			out = append(out, cred)
		}
	}
	sort.Strings(out)
	return out
}

// verifyK8sCredential runs the credential's verification probe after its
// Kubernetes Secret value changes, and stores the result as a dashboard
// save does.
func (g *Gateway) verifyK8sCredential(name string) {
	// A reload sets the bindings before it stores g.policy. Use the
	// policy that matches the value.
	policy := g.k8sSecrets.Policy()
	if policy == nil || g.db == nil {
		return
	}
	ent, ok := policy.Credentials[name]
	if !ok {
		return
	}
	verifier, ok := ent.Body.(runtime.CredentialVerifier)
	if !ok {
		return
	}
	// The stored verdict described the old value.
	if err := clearCredentialVerification(g.db, name); err != nil {
		log.Printf("k8s secrets: clear verification for %s: %v", name, err)
		return
	}
	sec, err := g.k8sSecrets.Get(name)
	if err != nil || (len(sec.Bytes) == 0 && len(sec.Extras) == 0) {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	verifyErr := verifier.VerifyCredential(ctx, sec)
	var rejected *runtime.CredentialRejectedError
	switch {
	case verifyErr == nil:
		err = setCredentialVerification(g.db, name, "ok", "")
	case errors.As(verifyErr, &rejected):
		err = setCredentialVerification(g.db, name, "failed", rejected.Reason)
	default:
		log.Printf("k8s secrets: could not verify %s: %v", name, verifyErr)
	}
	if err != nil {
		log.Printf("k8s secrets: store verification for %s: %v", name, err)
	}
}

// warnShadowedCredentialSecrets logs each credential that reads a
// Kubernetes Secret but also has a stored dashboard value. The gateway
// never uses that value.
func warnShadowedCredentialSecrets(db *sql.DB, src *k8sSecretSource, policy *config.CompiledPolicy) {
	if db == nil || src == nil || policy == nil {
		return
	}
	names := make([]string, 0, len(policy.Credentials))
	for name := range policy.Credentials {
		if src.Has(name) {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	for _, name := range names {
		present, err := credentialSlotPresence(db, name)
		if err != nil || len(present) == 0 {
			continue
		}
		log.Printf("secret %s: reads Kubernetes Secret %s; the stored dashboard value is not used", name, src.SecretName(name))
	}
}

// logSecretNotConfigured logs a credential that has no value at request
// time, and says where the value should come from.
func logSecretNotConfigured(src *k8sSecretSource, name string) {
	if secret := src.SecretName(name); secret != "" {
		log.Printf("secret %s: not configured (Kubernetes Secret %s has no value for it)", name, secret)
		return
	}
	log.Printf("secret %s: not configured (set CLAWPATROL_SECRET_%s)", name, secretEnvName(name))
}
