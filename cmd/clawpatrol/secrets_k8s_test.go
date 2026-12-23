package main

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/denoland/clawpatrol/internal/config"
	"github.com/denoland/clawpatrol/internal/config/runtime"
)

// fakeSecretGetter serves Secrets from a map. A key with an error in errs
// returns that error.
type fakeSecretGetter struct {
	mu      sync.Mutex
	secrets map[string]k8sSecretObject
	errs    map[string]error
	calls   map[string]int
}

func newFakeSecretGetter() *fakeSecretGetter {
	return &fakeSecretGetter{secrets: map[string]k8sSecretObject{}, errs: map[string]error{}, calls: map[string]int{}}
}

func (f *fakeSecretGetter) set(ns, name, rv string, data map[string]string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	obj := k8sSecretObject{ResourceVersion: rv, Data: map[string][]byte{}}
	for k, v := range data {
		obj.Data[k] = []byte(v)
	}
	f.secrets[ns+"/"+name] = obj
	delete(f.errs, ns+"/"+name)
}

func (f *fakeSecretGetter) fail(ns, name string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.errs[ns+"/"+name] = err
}

func (f *fakeSecretGetter) remove(ns, name string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.secrets, ns+"/"+name)
}

func (f *fakeSecretGetter) getSecret(_ context.Context, ns, name string) (k8sSecretObject, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	k := ns + "/" + name
	f.calls[k]++
	if err := f.errs[k]; err != nil {
		return k8sSecretObject{}, err
	}
	obj, ok := f.secrets[k]
	if !ok {
		return k8sSecretObject{}, errK8sSecretNotFound
	}
	return obj, nil
}

func k8sCred(slots []config.SecretSlot, ref *config.CredentialSecretRef) *config.Entity {
	return &config.Entity{
		Plugin:    &config.Plugin{Kind: config.KindCredential, Type: "test"},
		Body:      testSecretSlots(slots),
		Framework: config.FrameworkAttrs{Secret: ref},
	}
}

func k8sTestPolicy() *config.CompiledPolicy {
	return &config.CompiledPolicy{Credentials: map[string]*config.Entity{
		"github": k8sCred(
			[]config.SecretSlot{{Label: "Bearer token"}},
			&config.CredentialSecretRef{Source: "kubernetes", Name: "github", Key: "token"},
		),
		"corp-mtls": k8sCred(
			[]config.SecretSlot{{Name: "cert"}, {Name: "key"}, {Name: "ca"}},
			&config.CredentialSecretRef{Source: "kubernetes", Name: "corp-tls", Namespace: "other", Keys: map[string]string{"cert": "tls.crt", "key": "tls.key"}},
		),
		"github-copy": k8sCred(
			[]config.SecretSlot{{Label: "Bearer token"}},
			&config.CredentialSecretRef{Source: "kubernetes", Name: "github", Key: "token"},
		),
		"pasted": {Plugin: &config.Plugin{Kind: config.KindCredential, Type: "test"}, Body: testSecretSlots{{Label: "Token"}}},
	}}
}

func newTestK8sSource(f *fakeSecretGetter) *k8sSecretSource {
	s := newK8sSecretSource(func() (k8sSecretGetter, error) { return f, nil })
	s.namespace = func() (string, error) { return "gw", nil }
	return s
}

func TestK8sSecretSourceMapping(t *testing.T) {
	f := newFakeSecretGetter()
	f.set("gw", "github", "1", map[string]string{"token": "tok\n", "extra": "x"})
	f.set("other", "corp-tls", "7", map[string]string{"tls.crt": "CERT", "tls.key": "KEY", "ca": "CA"})
	s := newTestK8sSource(f)
	s.SetPolicy(k8sTestPolicy(), 0)
	s.scan(context.Background())

	sec, err := s.Get("github")
	if err != nil {
		t.Fatalf("get github: %v", err)
	}
	// Values keep their exact bytes, including a trailing newline.
	if string(sec.Bytes) != "tok\n" || len(sec.Extras) != 0 || sec.Kind != "kubernetes" {
		t.Fatalf("github secret = %+v", sec)
	}
	sec, err = s.Get("corp-mtls")
	if err != nil {
		t.Fatalf("get corp-mtls: %v", err)
	}
	want := map[string]string{"cert": "CERT", "key": "KEY", "ca": "CA"}
	for k, v := range want {
		if sec.Extras[k] != v {
			t.Errorf("corp-mtls %s = %q, want %q", k, sec.Extras[k], v)
		}
	}
	if len(sec.Bytes) != 0 {
		t.Errorf("corp-mtls Bytes = %q, want empty", sec.Bytes)
	}
	// One Secret shared by two credentials is read once per scan.
	if got := f.calls["gw/github"]; got != 1 {
		t.Errorf("gw/github fetched %d times, want 1", got)
	}
	if !s.Has("github-copy") || s.Has("pasted") {
		t.Errorf("Has: github-copy=%v pasted=%v", s.Has("github-copy"), s.Has("pasted"))
	}
	if got := s.SecretName("corp-mtls"); got != "other/corp-tls" {
		t.Errorf("SecretName = %q", got)
	}
}

func TestK8sSecretSourceChanges(t *testing.T) {
	f := newFakeSecretGetter()
	f.set("gw", "github", "1", map[string]string{"token": "one"})
	f.set("other", "corp-tls", "1", map[string]string{"tls.crt": "C"})
	s := newTestK8sSource(f)
	var changed []string
	s.onChange = func(c string) { changed = append(changed, c) }
	s.SetPolicy(k8sTestPolicy(), 0)

	s.scan(context.Background())
	if len(changed) != 3 {
		t.Fatalf("first scan changes = %v, want 3 credentials", changed)
	}

	// Same resource version: no change.
	changed = nil
	f.set("gw", "github", "1", map[string]string{"token": "ignored"})
	s.scan(context.Background())
	if len(changed) != 0 {
		t.Fatalf("unchanged rv: changes = %v", changed)
	}
	if sec, _ := s.Get("github"); string(sec.Bytes) != "one" {
		t.Fatalf("unchanged rv replaced value: %q", sec.Bytes)
	}

	// New resource version: change.
	f.set("gw", "github", "2", map[string]string{"token": "two"})
	s.scan(context.Background())
	if sec, _ := s.Get("github"); string(sec.Bytes) != "two" {
		t.Fatalf("rotation not applied: %q", sec.Bytes)
	}

	// A failed fetch keeps the last value and records the error.
	f.fail("gw", "github", errors.New("connection refused"))
	s.scan(context.Background())
	if sec, _ := s.Get("github"); string(sec.Bytes) != "two" {
		t.Fatalf("error dropped value: %q", sec.Bytes)
	}
	if st, _ := s.Status("github"); st.Error == "" || !st.Present[""] {
		t.Fatalf("status after error = %+v", st)
	}

	// Recovery clears the error.
	f.set("gw", "github", "2", map[string]string{"token": "two"})
	s.scan(context.Background())
	if st, _ := s.Status("github"); st.Error != "" {
		t.Fatalf("error not cleared: %+v", st)
	}

	// 404 removes the value.
	f.remove("gw", "github")
	s.scan(context.Background())
	sec, err := s.Get("github")
	if err != nil || len(sec.Bytes) != 0 || len(sec.Extras) != 0 {
		t.Fatalf("after 404: sec=%+v err=%v", sec, err)
	}
	if st, _ := s.Status("github"); !st.NotFound {
		t.Fatalf("status after 404 = %+v", st)
	}
}

func TestK8sSecretSourceReload(t *testing.T) {
	f := newFakeSecretGetter()
	f.set("gw", "github", "1", map[string]string{"token": "one"})
	f.set("gw", "new", "1", map[string]string{"value": "fresh"})
	s := newTestK8sSource(f)
	s.SetPolicy(k8sTestPolicy(), 0)
	s.scan(context.Background())

	next := &config.CompiledPolicy{Credentials: map[string]*config.Entity{
		"newcred": k8sCred([]config.SecretSlot{{Label: "Token"}}, &config.CredentialSecretRef{Source: "kubernetes", Name: "new"}),
	}}
	s.SetPolicy(next, 5*time.Second)
	select {
	case <-s.wake:
	default:
		t.Fatalf("reload with a new Secret did not wake the refresher")
	}
	if s.Has("github") {
		t.Fatalf("dropped credential still bound")
	}
	if _, err := s.Get("newcred"); err == nil {
		t.Fatalf("new Secret readable before its fetch")
	}
	s.scan(context.Background())
	if sec, _ := s.Get("newcred"); string(sec.Bytes) != "fresh" {
		t.Fatalf("newcred = %q", sec.Bytes)
	}
	s.mu.RLock()
	n, interval := len(s.entries), s.interval
	s.mu.RUnlock()
	if n != 1 || interval != 5*time.Second {
		t.Fatalf("entries=%d interval=%v, want 1 and 5s", n, interval)
	}
}

func TestK8sSecretSourceRebindRunsOnChange(t *testing.T) {
	f := newFakeSecretGetter()
	f.set("gw", "github", "1", map[string]string{"token": "one", "alt": "two"})
	f.set("other", "corp-tls", "1", map[string]string{"tls.crt": "C"})
	s := newTestK8sSource(f)
	var changed []string
	s.onChange = func(c string) { changed = append(changed, c) }
	s.SetPolicy(k8sTestPolicy(), 0)
	s.scan(context.Background())
	<-s.wake

	// Same Secrets, same resource versions. "github" reads another key
	// and "late" is a new credential on an already-fetched Secret.
	next := k8sTestPolicy()
	next.Credentials["github"] = k8sCred(
		[]config.SecretSlot{{Label: "Bearer token"}},
		&config.CredentialSecretRef{Source: "kubernetes", Name: "github", Key: "alt"},
	)
	next.Credentials["late"] = k8sCred(
		[]config.SecretSlot{{Label: "Bearer token"}},
		&config.CredentialSecretRef{Source: "kubernetes", Name: "github", Key: "token"},
	)
	changed = nil
	s.SetPolicy(next, 0)
	select {
	case <-s.wake:
	default:
		t.Fatalf("rebind did not wake the refresher")
	}
	if len(changed) != 0 {
		t.Fatalf("onChange ran in SetPolicy: %v", changed)
	}
	s.scan(context.Background())
	if strings.Join(changed, ",") != "github,late" {
		t.Fatalf("changes after rebind = %v, want [github late]", changed)
	}
	if sec, _ := s.Get("github"); string(sec.Bytes) != "two" {
		t.Fatalf("github = %q, want the alt key", sec.Bytes)
	}

	changed = nil
	s.SetPolicy(next, 0)
	s.scan(context.Background())
	if len(changed) != 0 {
		t.Fatalf("same policy again: changes = %v", changed)
	}
}

func TestK8sCredentialVerifiedOnRebind(t *testing.T) {
	db, err := OpenDB(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	oldCred := &testVerifyingCredential{slots: []config.SecretSlot{{Label: "Token"}}}
	newCred := &testVerifyingCredential{slots: []config.SecretSlot{{Label: "Token"}}, err: &runtime.CredentialRejectedError{Reason: "invalid_auth"}}
	policy := func(cred *testVerifyingCredential, key string) *config.CompiledPolicy {
		return &config.CompiledPolicy{Credentials: map[string]*config.Entity{
			"slack": {Body: cred, Framework: config.FrameworkAttrs{Secret: &config.CredentialSecretRef{Source: "kubernetes", Name: "slack", Key: key}}},
		}}
	}
	f := newFakeSecretGetter()
	f.set("gw", "slack", "1", map[string]string{"old": "xoxb-old", "new": "xoxb-new"})
	g := &Gateway{db: db}
	g.policy.Store(policy(oldCred, "old"))
	g.k8sSecrets = newTestK8sSource(f)
	g.k8sSecrets.onChange = g.verifyK8sCredential
	g.k8sSecrets.SetPolicy(policy(oldCred, "old"), 0)
	g.k8sSecrets.scan(context.Background())
	if v, ok := getCredentialVerification(db, "slack"); !ok || v.Status != "ok" {
		t.Fatalf("first verification = %+v ok=%v", v, ok)
	}

	// The reload sets the bindings before it stores the policy. A scan
	// in that window must verify with the new credential.
	g.k8sSecrets.SetPolicy(policy(newCred, "new"), 0)
	g.k8sSecrets.scan(context.Background())
	if string(newCred.seen.Bytes) != "xoxb-new" {
		t.Fatalf("new verifier saw %q", newCred.seen.Bytes)
	}
	v, ok := getCredentialVerification(db, "slack")
	if !ok || v.Status != "failed" || v.Error != "invalid_auth" {
		t.Fatalf("verification after rebind = %+v ok=%v", v, ok)
	}
}

func TestK8sSecretSourceReady(t *testing.T) {
	f := newFakeSecretGetter()
	s := newTestK8sSource(f)
	if ok, _ := s.Ready(); !ok {
		t.Fatalf("no references: want ready")
	}
	s.SetPolicy(k8sTestPolicy(), 0)
	if ok, pending := s.Ready(); ok || len(pending) != 2 {
		t.Fatalf("before scan: ok=%v pending=%v", ok, pending)
	}
	// 403 keeps the scan incomplete. 404 is a definite result.
	f.fail("gw", "github", errors.New("get secret: forbidden (403)"))
	s.scan(context.Background())
	ok, pending := s.Ready()
	if ok || len(pending) != 1 || pending[0] != "gw/github" {
		t.Fatalf("after 403: ok=%v pending=%v", ok, pending)
	}
	f.set("gw", "github", "1", map[string]string{"token": "t"})
	s.scan(context.Background())
	if ok, _ := s.Ready(); !ok {
		t.Fatalf("after 200 and 404: want ready")
	}
	// Later failures do not change readiness.
	f.fail("gw", "github", errors.New("timeout"))
	s.scan(context.Background())
	if ok, _ := s.Ready(); !ok {
		t.Fatalf("later failure cleared readiness")
	}

	g := &Gateway{k8sSecrets: newTestK8sSource(newFakeSecretGetter())}
	g.k8sSecrets.SetPolicy(k8sTestPolicy(), 0)
	w := &webMux{g: g}
	rr := httptest.NewRecorder()
	w.serveReadyz(rr, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rr.Code != http.StatusServiceUnavailable || strings.Contains(rr.Body.String(), "github") {
		t.Fatalf("readyz before scan: %d %q", rr.Code, rr.Body.String())
	}
	g.k8sSecrets.scan(context.Background())
	rr = httptest.NewRecorder()
	w.serveReadyz(rr, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("readyz after scan: %d %q", rr.Code, rr.Body.String())
	}
}

func TestGatewaySecretStoreK8sNoFallback(t *testing.T) {
	db, err := OpenDB(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := setCredentialSlot(db, "github", "", "pasted"); err != nil {
		t.Fatal(err)
	}
	if err := setCredentialSlot(db, "pasted", "", "pasted-value"); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CLAWPATROL_SECRET_GITHUB", "from-env")

	f := newFakeSecretGetter()
	src := newTestK8sSource(f)
	src.SetPolicy(k8sTestPolicy(), 0)
	store := newGatewaySecretStore(db, nil, src, nil)

	// Before the first fetch: an error, not the SQLite or env value.
	if sec, err := store.Get("github"); err == nil || len(sec.Bytes) != 0 {
		t.Fatalf("before fetch: sec=%q err=%v", sec.Bytes, err)
	}
	// Secret missing: no value, no fallback.
	src.scan(context.Background())
	if sec, err := store.Get("github"); err != nil || len(sec.Bytes) != 0 {
		t.Fatalf("missing Secret: sec=%q err=%v", sec.Bytes, err)
	}
	f.set("gw", "github", "1", map[string]string{"token": "from-k8s"})
	src.scan(context.Background())
	if sec, _ := store.Get("github"); string(sec.Bytes) != "from-k8s" {
		t.Fatalf("github = %q, want from-k8s", sec.Bytes)
	}
	// A credential without a secret block keeps the current chain.
	if sec, _ := store.Get("pasted"); string(sec.Bytes) != "pasted-value" {
		t.Fatalf("pasted = %q", sec.Bytes)
	}
}

func TestAPICredentialsSetRejectsK8sCredential(t *testing.T) {
	db, err := OpenDB(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	src := newTestK8sSource(newFakeSecretGetter())
	policy := k8sTestPolicy()
	src.SetPolicy(policy, 0)
	g := &Gateway{db: db, k8sSecrets: src}
	g.policy.Store(policy)
	w := &webMux{g: g}

	rr := httptest.NewRecorder()
	w.apiCredentialsSet(rr, httptest.NewRequest(http.MethodPost, "/api/credentials/set",
		strings.NewReader(`{"id":"github","slots":{"":"x"}}`)))
	if rr.Code != http.StatusConflict {
		t.Fatalf("status = %d, body = %s", rr.Code, rr.Body.String())
	}
	if present, _ := credentialSlotPresence(db, "github"); len(present) != 0 {
		t.Fatalf("value stored despite 409: %v", present)
	}
}

func TestStatusListReportsK8sSource(t *testing.T) {
	db, err := OpenDB(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	f := newFakeSecretGetter()
	f.set("gw", "github", "1", map[string]string{"token": "t"})
	src := newTestK8sSource(f)
	policy := k8sTestPolicy()
	src.SetPolicy(policy, 0)
	src.scan(context.Background())
	g := &Gateway{db: db, k8sSecrets: src}
	g.policy.Store(policy)
	w := &webMux{g: g}

	rows := map[string]IntegrationRow{}
	for _, r := range w.statusList(httptest.NewRequest(http.MethodGet, "/api/status", nil)) {
		rows[r.ID] = r
	}
	gh := rows["github"]
	if gh.Source == nil || gh.Source.Secret != "gw/github" || !gh.Connected || gh.Source.FetchedAt == 0 {
		t.Fatalf("github row = %+v source=%+v", gh, gh.Source)
	}
	mt := rows["corp-mtls"]
	if mt.Source == nil || !mt.Source.Missing || mt.Connected {
		t.Fatalf("corp-mtls row = %+v source=%+v", mt, mt.Source)
	}
	if rows["pasted"].Source != nil {
		t.Fatalf("pasted row has a source")
	}
}

func TestK8sCredentialVerifiedOnChange(t *testing.T) {
	db, err := OpenDB(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	cred := &testVerifyingCredential{slots: []config.SecretSlot{{Label: "Token"}}, err: &runtime.CredentialRejectedError{Reason: "invalid_auth"}}
	policy := &config.CompiledPolicy{Credentials: map[string]*config.Entity{
		"slack": {Body: cred, Framework: config.FrameworkAttrs{Secret: &config.CredentialSecretRef{Source: "kubernetes", Name: "slack"}}},
	}}
	f := newFakeSecretGetter()
	f.set("gw", "slack", "1", map[string]string{"value": "xoxb"})
	g := &Gateway{db: db}
	g.policy.Store(policy)
	g.k8sSecrets = newTestK8sSource(f)
	g.k8sSecrets.onChange = g.verifyK8sCredential
	g.k8sSecrets.SetPolicy(policy, 0)
	g.k8sSecrets.scan(context.Background())

	if string(cred.seen.Bytes) != "xoxb" {
		t.Fatalf("verifier saw %q", cred.seen.Bytes)
	}
	v, ok := getCredentialVerification(db, "slack")
	if !ok || v.Status != "failed" || v.Error != "invalid_auth" {
		t.Fatalf("verification = %+v ok=%v", v, ok)
	}
}

func TestInClusterGetSecret(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer gateway-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api/v1/namespaces/gw/secrets/github":
			ok := base64.StdEncoding.EncodeToString([]byte("tok\n"))
			_, _ = w.Write([]byte(`{"metadata":{"resourceVersion":"42"},"data":{"token":"` + ok + `","bad":"%%%"}}`))
		case "/api/v1/namespaces/gw/secrets/forbidden":
			http.Error(w, "forbidden", http.StatusForbidden)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	client := &inClusterK8sClient{baseURL: srv.URL, tokenPath: writeGatewayToken(t, t.TempDir(), "gateway-token"), client: srv.Client()}

	obj, err := client.getSecret(context.Background(), "gw", "github")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if obj.ResourceVersion != "42" || string(obj.Data["token"]) != "tok\n" {
		t.Fatalf("obj = %+v", obj)
	}
	if len(obj.BadKeys) != 1 || obj.BadKeys[0] != "bad" {
		t.Fatalf("bad keys = %v", obj.BadKeys)
	}
	if _, err := client.getSecret(context.Background(), "gw", "missing"); !errors.Is(err, errK8sSecretNotFound) {
		t.Fatalf("missing: err = %v", err)
	}
	if _, err := client.getSecret(context.Background(), "gw", "forbidden"); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("forbidden: err = %v", err)
	}
}

func TestCheckK8sSecretsEnv(t *testing.T) {
	dir := t.TempDir()
	prev := k8sServiceAccountDir
	k8sServiceAccountDir = dir
	t.Cleanup(func() { k8sServiceAccountDir = prev })

	if err := checkK8sSecretsEnv(&config.CompiledPolicy{}); err != nil {
		t.Fatalf("no references: %v", err)
	}
	policy := k8sTestPolicy()
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	t.Setenv("KUBERNETES_SERVICE_PORT", "")
	if err := checkK8sSecretsEnv(policy); err == nil || !strings.Contains(err.Error(), "not running in a Kubernetes cluster") {
		t.Fatalf("outside cluster: err = %v", err)
	}
	t.Setenv("KUBERNETES_SERVICE_HOST", "10.96.0.1")
	t.Setenv("KUBERNETES_SERVICE_PORT", "443")
	if err := checkK8sSecretsEnv(policy); err == nil || !strings.Contains(err.Error(), "namespace") {
		t.Fatalf("no namespace file: err = %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "namespace"), []byte("gw\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkK8sSecretsEnv(policy); err != nil {
		t.Fatalf("in cluster: %v", err)
	}
}
