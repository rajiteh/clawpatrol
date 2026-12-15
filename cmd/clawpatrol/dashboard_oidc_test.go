package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/denoland/clawpatrol/internal/config"
)

const oidcTestHost = "gw.example.test"

// fakeIDP is a minimal OpenID provider: discovery, JWKS, an authorize
// endpoint that approves at once, and a token endpoint that enforces
// PKCE and client authentication.
type fakeIDP struct {
	t            *testing.T
	srv          *httptest.Server
	key          *rsa.PrivateKey
	clientID     string
	clientSecret string

	// Knobs for negative cases.
	claims   map[string]any // extra ID token claims
	aud      string         // overrides aud when set
	nonce    string         // overrides nonce when set
	lifetime time.Duration  // ID token lifetime; negative = expired

	mu    sync.Mutex
	codes map[string]fakeIDPCode
}

type fakeIDPCode struct {
	challenge, method, nonce, redirect string
}

func newFakeIDP(t *testing.T, clientSecret string) *fakeIDP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p := &fakeIDP{
		t:            t,
		key:          key,
		clientID:     "clawpatrol-test",
		clientSecret: clientSecret,
		claims:       map[string]any{"email": "alice@example.test", "groups": []string{"staff", "clawpatrol-operators"}},
		lifetime:     time.Hour,
		codes:        map[string]fakeIDPCode{},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", p.discovery)
	mux.HandleFunc("/jwks", p.jwks)
	mux.HandleFunc("/authorize", p.authorize)
	mux.HandleFunc("/token", p.token)
	p.srv = httptest.NewServer(mux)
	t.Cleanup(p.srv.Close)
	return p
}

func (p *fakeIDP) discovery(rw http.ResponseWriter, _ *http.Request) {
	u := p.srv.URL
	rw.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(rw).Encode(map[string]any{
		"issuer":                                u,
		"authorization_endpoint":                u + "/authorize",
		"token_endpoint":                        u + "/token",
		"jwks_uri":                              u + "/jwks",
		"id_token_signing_alg_values_supported": []string{"RS256"},
		"code_challenge_methods_supported":      []string{"S256"},
	})
}

func (p *fakeIDP) jwks(rw http.ResponseWriter, _ *http.Request) {
	_ = json.NewEncoder(rw).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{
		Key: &p.key.PublicKey, KeyID: "k1", Algorithm: string(jose.RS256), Use: "sig",
	}}})
}

func (p *fakeIDP) authorize(rw http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if q.Get("client_id") != p.clientID || q.Get("response_type") != "code" {
		http.Error(rw, "bad authorize request", http.StatusBadRequest)
		return
	}
	code := fmt.Sprintf("code-%d", time.Now().UnixNano())
	p.mu.Lock()
	p.codes[code] = fakeIDPCode{
		challenge: q.Get("code_challenge"),
		method:    q.Get("code_challenge_method"),
		nonce:     q.Get("nonce"),
		redirect:  q.Get("redirect_uri"),
	}
	p.mu.Unlock()
	back := q.Get("redirect_uri") + "?" + url.Values{"code": {code}, "state": {q.Get("state")}}.Encode()
	http.Redirect(rw, r, back, http.StatusFound)
}

func (p *fakeIDP) token(rw http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil || r.PostForm.Get("grant_type") != "authorization_code" {
		http.Error(rw, `{"error":"invalid_request"}`, http.StatusBadRequest)
		return
	}
	user, pass, basic := r.BasicAuth()
	if p.clientSecret != "" {
		formOK := r.PostForm.Get("client_id") == p.clientID && r.PostForm.Get("client_secret") == p.clientSecret
		basicOK := basic && user == p.clientID && pass == p.clientSecret
		if !basicOK && !formOK {
			http.Error(rw, `{"error":"invalid_client"}`, http.StatusUnauthorized)
			return
		}
	} else if basic || r.PostForm.Get("client_id") != p.clientID {
		http.Error(rw, `{"error":"invalid_client"}`, http.StatusUnauthorized)
		return
	}
	p.mu.Lock()
	c, ok := p.codes[r.PostForm.Get("code")]
	delete(p.codes, r.PostForm.Get("code"))
	p.mu.Unlock()
	if !ok || c.redirect != r.PostForm.Get("redirect_uri") {
		http.Error(rw, `{"error":"invalid_grant"}`, http.StatusBadRequest)
		return
	}
	sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	if c.method != "S256" || base64.RawURLEncoding.EncodeToString(sum[:]) != c.challenge {
		http.Error(rw, `{"error":"invalid_grant","error_description":"PKCE"}`, http.StatusBadRequest)
		return
	}
	now := time.Now()
	claims := map[string]any{
		"iss":   p.srv.URL,
		"sub":   "user-123",
		"aud":   p.clientID,
		"iat":   now.Unix(),
		"exp":   now.Add(p.lifetime).Unix(),
		"nonce": c.nonce,
	}
	if p.aud != "" {
		claims["aud"] = p.aud
	}
	if p.nonce != "" {
		claims["nonce"] = p.nonce
	}
	for k, v := range p.claims {
		claims[k] = v
	}
	idTok := p.sign(claims)
	rw.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(rw).Encode(map[string]any{
		"access_token": "at",
		"token_type":   "Bearer",
		"expires_in":   3600,
		"id_token":     idTok,
	})
}

func (p *fakeIDP) sign(claims map[string]any) string {
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: p.key},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "k1"))
	if err != nil {
		p.t.Fatal(err)
	}
	body, _ := json.Marshal(claims)
	jws, err := signer.Sign(body)
	if err != nil {
		p.t.Fatal(err)
	}
	s, err := jws.CompactSerialize()
	if err != nil {
		p.t.Fatal(err)
	}
	return s
}

// newOIDCTestMux returns a webMux with `oidc {}` pointing at idp.
func newOIDCTestMux(t *testing.T, idp *fakeIDP, mutate func(*config.OIDCBlock)) *webMux {
	t.Helper()
	t.Setenv(config.OIDCClientSecretEnv, "")
	o := &config.OIDCBlock{
		Issuer:        idp.srv.URL,
		ClientID:      idp.clientID,
		ClientSecret:  idp.clientSecret,
		AllowedGroups: []string{"clawpatrol-operators"},
	}
	if mutate != nil {
		mutate(o)
	}
	cfg := &config.Gateway{
		Settings: &config.GatewaySettings{PublicURL: "https://" + oidcTestHost, OIDC: o},
		Policy:   &config.Policy{},
	}
	w := newDashboardTestMux(t, cfg, "")
	w.publicURL = "https://" + oidcTestHost
	w.routeAuth = routeAuthIndex(w.routes())
	return w
}

func serveOIDC(w *webMux, req *http.Request) *httptest.ResponseRecorder {
	if req.Host == "example.com" {
		req.Host = oidcTestHost
	}
	rr := httptest.NewRecorder()
	w.handler().ServeHTTP(rr, req)
	return rr
}

func responseCookie(rr *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, c := range rr.Result().Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

// oidcStart runs /__oidc/start and the fake IdP's authorize step. It
// returns the callback request (without cookies) and the state cookie.
func oidcStart(t *testing.T, w *webMux) (*http.Request, *http.Cookie) {
	t.Helper()
	rr := serveOIDC(w, httptest.NewRequest(http.MethodGet, oidcStartPath+"?next=/devices", nil))
	if rr.Code != http.StatusFound {
		t.Fatalf("start status = %d, body = %q", rr.Code, rr.Body.String())
	}
	authURL, err := url.Parse(rr.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if got := authURL.Query().Get("code_challenge_method"); got != "S256" {
		t.Fatalf("code_challenge_method = %q, want S256", got)
	}
	if got := authURL.Query().Get("redirect_uri"); got != "https://"+oidcTestHost+oidcCallbackPath {
		t.Fatalf("redirect_uri = %q", got)
	}
	stateCookie := responseCookie(rr, oidcStateCookieName)
	if stateCookie == nil || stateCookie.Value != authURL.Query().Get("state") {
		t.Fatalf("state cookie = %+v, want value matching state param", stateCookie)
	}
	if !stateCookie.Secure || !stateCookie.HttpOnly {
		t.Fatalf("state cookie flags = %+v, want Secure HttpOnly", stateCookie)
	}

	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Get(authURL.String())
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("authorize status = %d", resp.StatusCode)
	}
	cb, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	return httptest.NewRequest(http.MethodGet, cb.RequestURI(), nil), stateCookie
}

// oidcLogin runs the full flow and returns the callback response.
func oidcLogin(t *testing.T, w *webMux) *httptest.ResponseRecorder {
	t.Helper()
	cb, stateCookie := oidcStart(t, w)
	cb.AddCookie(stateCookie)
	return serveOIDC(w, cb)
}

// gatePrincipal sends req through dashboardAuthGate and returns the
// principal the next handler saw, or ok=false when the gate refused.
func gatePrincipal(w *webMux, req *http.Request) (principal, *httptest.ResponseRecorder, bool) {
	var got principal
	var reached bool
	h := w.dashboardAuthGate(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		reached = true
		got, _ = principalFromContext(r.Context())
	}))
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	return got, rr, reached
}

func TestOIDCLoginConfidentialClient(t *testing.T) {
	idp := newFakeIDP(t, "s3cret")
	w := newOIDCTestMux(t, idp, nil)

	rr := oidcLogin(t, w)
	if rr.Code != http.StatusFound || rr.Header().Get("Location") != "/devices" {
		t.Fatalf("callback = %d -> %q, body = %q", rr.Code, rr.Header().Get("Location"), rr.Body.String())
	}
	sess := responseCookie(rr, cpSessionCookieName)
	if sess == nil || sess.Value == "" {
		t.Fatal("no cp_session cookie after callback")
	}
	if !sess.Secure || !sess.HttpOnly {
		t.Fatalf("session cookie flags = %+v, want Secure HttpOnly", sess)
	}
	if c := responseCookie(rr, oidcStateCookieName); c == nil || c.MaxAge >= 0 {
		t.Fatalf("state cookie not cleared: %+v", c)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/state", nil)
	req.AddCookie(sess)
	p, rr2, ok := gatePrincipal(w, req)
	if !ok {
		t.Fatalf("gate refused OIDC session: %d %q", rr2.Code, rr2.Body.String())
	}
	if p.Kind != principalOIDC || p.Owner != "alice@example.test" {
		t.Fatalf("principal = %+v, want oidc alice@example.test", p)
	}
}

func TestOIDCLoginPublicClient(t *testing.T) {
	idp := newFakeIDP(t, "")
	w := newOIDCTestMux(t, idp, nil)
	rr := oidcLogin(t, w)
	if rr.Code != http.StatusFound || responseCookie(rr, cpSessionCookieName) == nil {
		t.Fatalf("callback = %d, body = %q", rr.Code, rr.Body.String())
	}
}

func TestOIDCLoginClientSecretTemplate(t *testing.T) {
	idp := newFakeIDP(t, "s3cret")
	w := newOIDCTestMux(t, idp, func(o *config.OIDCBlock) { o.ClientSecret = "{{secret:OIDC_TEST_SECRET}}" })
	t.Setenv("OIDC_TEST_SECRET", "s3cret")
	rr := oidcLogin(t, w)
	if rr.Code != http.StatusFound || responseCookie(rr, cpSessionCookieName) == nil {
		t.Fatalf("callback = %d, body = %q", rr.Code, rr.Body.String())
	}
}

func TestOIDCLoginWrongClientSecretFails(t *testing.T) {
	idp := newFakeIDP(t, "s3cret")
	w := newOIDCTestMux(t, idp, func(o *config.OIDCBlock) { o.ClientSecret = "wrong" })
	rr := oidcLogin(t, w)
	if rr.Code != http.StatusBadGateway || responseCookie(rr, cpSessionCookieName) != nil {
		t.Fatalf("callback = %d, body = %q; want 502 and no session", rr.Code, rr.Body.String())
	}
}

func TestOIDCCallbackRejectsMissingOrWrongStateCookie(t *testing.T) {
	idp := newFakeIDP(t, "s3cret")
	w := newOIDCTestMux(t, idp, nil)

	cb, _ := oidcStart(t, w)
	if rr := serveOIDC(w, cb); rr.Code != http.StatusBadRequest {
		t.Fatalf("no cookie: status = %d, want 400", rr.Code)
	}

	cb, _ = oidcStart(t, w)
	cb.AddCookie(&http.Cookie{Name: oidcStateCookieName, Value: "attacker-state"})
	if rr := serveOIDC(w, cb); rr.Code != http.StatusBadRequest {
		t.Fatalf("wrong cookie: status = %d, want 400", rr.Code)
	}
}

func TestOIDCCallbackRejectsReplay(t *testing.T) {
	idp := newFakeIDP(t, "s3cret")
	w := newOIDCTestMux(t, idp, nil)

	cb, stateCookie := oidcStart(t, w)
	replay := cb.Clone(cb.Context())
	cb.AddCookie(stateCookie)
	if rr := serveOIDC(w, cb); rr.Code != http.StatusFound {
		t.Fatalf("first callback = %d, body = %q", rr.Code, rr.Body.String())
	}
	replay.AddCookie(stateCookie)
	rr := serveOIDC(w, replay)
	if rr.Code != http.StatusBadRequest || responseCookie(rr, cpSessionCookieName) != nil {
		t.Fatalf("replay = %d, body = %q; want 400 and no session", rr.Code, rr.Body.String())
	}
}

func TestOIDCCallbackIdPError(t *testing.T) {
	idp := newFakeIDP(t, "s3cret")
	w := newOIDCTestMux(t, idp, nil)
	cb, stateCookie := oidcStart(t, w)
	q := url.Values{"state": {cb.URL.Query().Get("state")}, "error": {"access_denied"}}
	req := httptest.NewRequest(http.MethodGet, oidcCallbackPath+"?"+q.Encode(), nil)
	req.AddCookie(stateCookie)
	rr := serveOIDC(w, req)
	if rr.Code != http.StatusUnauthorized || !strings.Contains(rr.Body.String(), "access_denied") {
		t.Fatalf("status = %d, body = %q", rr.Code, rr.Body.String())
	}
}

func TestOIDCCallbackRejectsBadIDToken(t *testing.T) {
	cases := map[string]func(*fakeIDP){
		"wrong nonce":    func(p *fakeIDP) { p.nonce = "other" },
		"wrong audience": func(p *fakeIDP) { p.aud = "someone-else" },
		"expired":        func(p *fakeIDP) { p.lifetime = -time.Hour },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			idp := newFakeIDP(t, "s3cret")
			mutate(idp)
			w := newOIDCTestMux(t, idp, nil)
			rr := oidcLogin(t, w)
			if rr.Code != http.StatusUnauthorized || responseCookie(rr, cpSessionCookieName) != nil {
				t.Fatalf("status = %d, body = %q; want 401 and no session", rr.Code, rr.Body.String())
			}
		})
	}
}

func TestOIDCGroupsClaim(t *testing.T) {
	cases := []struct {
		name   string
		claims map[string]any
		claim  string
		want   bool
	}{
		{"second array entry matches", map[string]any{"groups": []string{"staff", "clawpatrol-operators"}}, "", true},
		{"single string matches", map[string]any{"groups": "clawpatrol-operators"}, "", true},
		{"custom claim name", map[string]any{"roles": []string{"clawpatrol-operators"}}, "roles", true},
		{"claim missing", map[string]any{}, "", false},
		{"wrong type", map[string]any{"groups": 7}, "", false},
		{"no allowed group", map[string]any{"groups": []string{"staff"}}, "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			idp := newFakeIDP(t, "s3cret")
			idp.claims = tc.claims
			w := newOIDCTestMux(t, idp, func(o *config.OIDCBlock) { o.GroupsClaim = tc.claim })
			rr := oidcLogin(t, w)
			got := responseCookie(rr, cpSessionCookieName) != nil
			if got != tc.want {
				t.Fatalf("session minted = %v, want %v (status %d, body %q)", got, tc.want, rr.Code, rr.Body.String())
			}
			if !tc.want && rr.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want 403", rr.Code)
			}
		})
	}
}

func TestOIDCIdentityFallback(t *testing.T) {
	if got := oidcIdentity(map[string]any{"preferred_username": "bob"}, "sub-1"); got != "bob" {
		t.Errorf("identity = %q, want bob", got)
	}
	unverified := map[string]any{"email": "eve@example.test", "email_verified": false, "preferred_username": "eve"}
	if got := oidcIdentity(unverified, "sub-1"); got != "eve" {
		t.Errorf("identity = %q, want eve (unverified email skipped)", got)
	}
	if got := oidcIdentity(map[string]any{}, "sub-1"); got != "sub-1" {
		t.Errorf("identity = %q, want sub-1", got)
	}
}

func TestOIDCStartMovesBrowserToPublicHost(t *testing.T) {
	idp := newFakeIDP(t, "s3cret")
	w := newOIDCTestMux(t, idp, nil)

	req := httptest.NewRequest(http.MethodGet, oidcStartPath+"?next=/x", nil)
	req.Host = "127.0.0.1:8080"
	rr := httptest.NewRecorder()
	w.handler().ServeHTTP(rr, req)
	loc := rr.Header().Get("Location")
	if rr.Code != http.StatusFound || !strings.HasPrefix(loc, "https://"+oidcTestHost+oidcStartPath+"?") {
		t.Fatalf("start on other host = %d -> %q", rr.Code, loc)
	}

	// A proxy that rewrites Host must not loop: the hop marker stops
	// the second redirect.
	u, _ := url.Parse(loc)
	req = httptest.NewRequest(http.MethodGet, u.RequestURI(), nil)
	req.Host = "backend:8080"
	rr = httptest.NewRecorder()
	w.handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusFound || !strings.HasPrefix(rr.Header().Get("Location"), idp.srv.URL+"/authorize") {
		t.Fatalf("hop start = %d -> %q, want IdP redirect", rr.Code, rr.Header().Get("Location"))
	}
}

func TestOIDCRoutesNotFoundWithoutOIDC(t *testing.T) {
	w := newDashboardTestMux(t, &config.Gateway{Policy: &config.Policy{}}, "correct-horse-battery-staple")
	w.routeAuth = routeAuthIndex(w.routes())
	for _, p := range []string{oidcStartPath, oidcCallbackPath} {
		rr := httptest.NewRecorder()
		w.handler().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, p, nil))
		if rr.Code != http.StatusNotFound {
			t.Errorf("%s status = %d, want 404", p, rr.Code)
		}
	}
}

func TestOIDCDisablesPasswordLogin(t *testing.T) {
	idp := newFakeIDP(t, "s3cret")
	w := newOIDCTestMux(t, idp, nil)
	// A root row left from password mode must not be usable.
	if err := setDashboardUser(w.g.db, dashboardRootUsername, "correct-horse-battery-staple"); err != nil {
		t.Fatal(err)
	}

	rr := serveOIDC(w, httptest.NewRequest(http.MethodGet, dashboardLoginPath, nil))
	body := rr.Body.String()
	if rr.Code != http.StatusOK || !strings.Contains(body, "Sign in with SSO") || strings.Contains(body, `type="password"`) {
		t.Fatalf("GET /__login = %d, body = %q; want SSO button only", rr.Code, body)
	}

	req := httptest.NewRequest(http.MethodPost, dashboardLoginPath, strings.NewReader("password=correct-horse-battery-staple"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://"+oidcTestHost)
	rr = serveOIDC(w, req)
	if rr.Code != http.StatusForbidden || responseCookie(rr, cpSessionCookieName) != nil {
		t.Fatalf("POST /__login = %d, body = %q; want 403 and no session", rr.Code, rr.Body.String())
	}
}

func TestOIDCGateRejectsPasswordSession(t *testing.T) {
	idp := newFakeIDP(t, "s3cret")
	w := newOIDCTestMux(t, idp, nil)
	req := httptest.NewRequest(http.MethodGet, "/api/state", nil)
	req.AddCookie(mintTestSessionCookie(t, w))
	if _, rr, ok := gatePrincipal(w, req); ok || rr.Code != http.StatusUnauthorized {
		t.Fatalf("root session with OIDC on: reached=%v status=%d, want refused 401", ok, rr.Code)
	}
}

func TestPasswordGateRejectsOIDCSession(t *testing.T) {
	w := newDashboardTestMux(t, nil, "correct-horse-battery-staple")
	w.routeAuth = routeAuthIndex(w.routes())
	token, err := createDashboardSession(w.g.db, oidcSessionPrefix+"alice@example.test", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/state", nil)
	req.AddCookie(&http.Cookie{Name: cpSessionCookieName, Value: token})
	if _, rr, ok := gatePrincipal(w, req); ok || rr.Code != http.StatusUnauthorized {
		t.Fatalf("oidc session with OIDC off: reached=%v status=%d, want refused 401", ok, rr.Code)
	}
}

func TestOIDCGateSkipsFirstRunAndKeepsPeerRoutes(t *testing.T) {
	idp := newFakeIDP(t, "s3cret")
	w := newOIDCTestMux(t, idp, nil)

	// No root row: browsers go to the SSO login page, not first-run.
	_, rr, ok := gatePrincipal(w, httptest.NewRequest(http.MethodGet, "/devices", nil))
	if ok || rr.Code != http.StatusFound || !strings.HasPrefix(rr.Header().Get("Location"), dashboardLoginPath) {
		t.Fatalf("protected page: reached=%v %d -> %q", ok, rr.Code, rr.Header().Get("Location"))
	}
	_, rr, _ = gatePrincipal(w, httptest.NewRequest(http.MethodGet, "/api/state", nil))
	if strings.Contains(rr.Body.String(), "not initialized") {
		t.Fatalf("API body = %q, want no first-run hint in OIDC mode", rr.Body.String())
	}

	// Peer-token and enrollment routes authenticate themselves and
	// still bypass the dashboard gate.
	for _, p := range []string{"/api/env-pushdown", "/api/peer/tsnet/register", "/api/onboard/start"} {
		if _, _, ok := gatePrincipal(w, httptest.NewRequest(http.MethodPost, p, nil)); !ok {
			t.Errorf("%s did not reach its handler with OIDC on", p)
		}
	}
}

func TestOIDCLoginStoreCapAndExpiry(t *testing.T) {
	var s oidcLoginStore
	now := time.Now()
	for i := 0; i < oidcMaxPendingLogins; i++ {
		s.put(fmt.Sprint(i), oidcPendingLogin{expires: now.Add(time.Minute + time.Duration(i)*time.Millisecond)}, now)
	}
	// At the cap, a new login evicts the oldest instead of failing.
	s.put("over", oidcPendingLogin{expires: now.Add(2 * time.Minute)}, now)
	if len(s.m) != oidcMaxPendingLogins {
		t.Fatalf("store size = %d, want %d", len(s.m), oidcMaxPendingLogins)
	}
	if _, ok := s.take("0", now); ok {
		t.Fatal("oldest login survived eviction")
	}
	if _, ok := s.take("over", now); !ok {
		t.Fatal("newest login was refused")
	}
	// Expired entries are swept before anything live is evicted.
	s.put("filler", oidcPendingLogin{expires: now.Add(time.Minute)}, now)
	if len(s.m) != oidcMaxPendingLogins {
		t.Fatalf("store size = %d, want %d", len(s.m), oidcMaxPendingLogins)
	}
	later := now.Add(3 * time.Minute)
	s.put("fresh", oidcPendingLogin{expires: later.Add(time.Minute)}, later)
	if len(s.m) != 1 {
		t.Fatalf("store size after expiry sweep = %d, want 1", len(s.m))
	}
	if _, ok := s.take("fresh", later); !ok {
		t.Fatal("take missed a live login")
	}
	if _, ok := s.take("fresh", later); ok {
		t.Fatal("take returned the same login twice")
	}
}

func TestOIDCForgedCallbackKeepsStateCookie(t *testing.T) {
	idp := newFakeIDP(t, "s3cret")
	w := newOIDCTestMux(t, idp, nil)
	rr := serveOIDC(w, httptest.NewRequest(http.MethodGet, oidcCallbackPath+"?state=junk&code=x", nil))
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rr.Code)
	}
	if c := responseCookie(rr, oidcStateCookieName); c != nil {
		t.Fatalf("forged callback touched the state cookie: %+v", c)
	}
}

func TestOIDCEmailVerifiedForms(t *testing.T) {
	cases := []struct {
		name     string
		verified any
		want     string
	}{
		{"absent", nil, "ceo@example.test"},
		{"bool true", true, "ceo@example.test"},
		{"string true", "true", "ceo@example.test"},
		{"bool false", false, "mallory"},
		{"string false", "false", "mallory"},
		{"other type", 1, "mallory"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			claims := map[string]any{"email": "ceo@example.test", "preferred_username": "mallory"}
			if tc.verified != nil {
				claims["email_verified"] = tc.verified
			}
			if got := oidcIdentity(claims, "sub-1"); got != tc.want {
				t.Fatalf("identity = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestOIDCStartRefusesEmptyResolvedSecret(t *testing.T) {
	idp := newFakeIDP(t, "s3cret")
	w := newOIDCTestMux(t, idp, func(o *config.OIDCBlock) { o.ClientSecret = "{{secret:OIDC_TEST_UNSET_SECRET}}" })
	rr := serveOIDC(w, httptest.NewRequest(http.MethodGet, oidcStartPath, nil))
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("start = %d, body = %q; want 503", rr.Code, rr.Body.String())
	}
}

func TestOIDCProviderCacheReplaysRecentFailure(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		hits++
		http.Error(rw, "down", http.StatusInternalServerError)
	}))
	defer srv.Close()
	var c oidcProviderCache
	for i := 0; i < 3; i++ {
		if _, err := c.get(context.Background(), srv.URL); err == nil {
			t.Fatal("discovery against a failing IdP succeeded")
		}
	}
	if hits != 1 {
		t.Fatalf("discovery hits = %d, want 1 (failure replayed)", hits)
	}
}
