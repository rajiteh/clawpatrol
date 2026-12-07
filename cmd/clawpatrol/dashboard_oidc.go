package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/denoland/clawpatrol/internal/config"
)

// Dashboard login through an OpenID Connect IdP. Active when the
// gateway config has an `oidc {}` block; the root password is then
// refused (see dashboardAuthGate and apiDashboardLogin).
//
// Flow: /__oidc/start stores (state, nonce, PKCE verifier) on the
// Gateway, binds the state to the browser with a cookie, and
// redirects to the IdP. /__oidc/callback checks the cookie, redeems
// the code with the verifier, verifies the ID token, checks the
// groups claim, and mints a normal cp_session.

const (
	oidcStartPath       = "/__oidc/start"
	oidcCallbackPath    = "/__oidc/callback"
	oidcStateCookieName = "cp_oidc_state"

	// oidcLoginTTL bounds the time between /start and /callback.
	oidcLoginTTL = 10 * time.Minute

	// oidcMaxPendingLogins caps the pending-login map. /start is
	// public, so without a cap an unauthenticated client could grow
	// it without limit. At the cap the oldest entry is dropped, so a
	// flood cannot lock operators out of logging in.
	oidcMaxPendingLogins = 1024

	// oidcDiscoveryRetry is how long a failed discovery is remembered,
	// so requests queued behind it fail fast instead of each waiting
	// out its own timeout against a down IdP.
	oidcDiscoveryRetry = 5 * time.Second

	// oidcSessionPrefix marks dashboard_sessions.username values minted
	// by an OIDC login. The gate accepts only these when `oidc {}` is
	// set, and refuses them when it is not.
	oidcSessionPrefix = "oidc:"

	// oidcHTTPTimeout bounds each discovery / token / JWKS round-trip.
	oidcHTTPTimeout = 15 * time.Second

	// oidcHopParam marks a /start request that was already redirected
	// to the public_url host, so a proxy that rewrites Host cannot
	// cause a redirect loop.
	oidcHopParam = "hop"
)

const principalOIDC principalKind = "oidc"

type oidcPendingLogin struct {
	verifier string
	nonce    string
	next     string
	expires  time.Time
}

// oidcLoginStore holds pending logins between /start and /callback.
// It lives on the Gateway because each listener has its own webMux
// and the callback can arrive on a different one. The zero value is
// ready to use.
type oidcLoginStore struct {
	mu sync.Mutex
	m  map[string]oidcPendingLogin
}

func (s *oidcLoginStore) put(state string, p oidcPendingLogin, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = map[string]oidcPendingLogin{}
	}
	if len(s.m) >= oidcMaxPendingLogins {
		oldest, oldestExp := "", time.Time{}
		for k, v := range s.m {
			if !now.Before(v.expires) {
				delete(s.m, k)
			} else if oldest == "" || v.expires.Before(oldestExp) {
				oldest, oldestExp = k, v.expires
			}
		}
		if len(s.m) >= oidcMaxPendingLogins {
			delete(s.m, oldest)
		}
	}
	s.m[state] = p
}

// take removes and returns the pending login for state. A state is
// usable once, so a replayed callback fails.
func (s *oidcLoginStore) take(state string, now time.Time) (oidcPendingLogin, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.m[state]
	if !ok {
		return oidcPendingLogin{}, false
	}
	delete(s.m, state)
	if !now.Before(p.expires) {
		return oidcPendingLogin{}, false
	}
	return p, true
}

// oidcProviderCache keeps the discovered provider for the configured
// issuer. Discovery runs on first use, not at startup, so the gateway
// boots when the IdP is down. A failure is replayed for
// oidcDiscoveryRetry, then retried. The zero value is ready to use.
type oidcProviderCache struct {
	mu       sync.Mutex
	issuer   string
	provider *oidc.Provider

	failIssuer string
	failErr    error
	failAt     time.Time
}

func (c *oidcProviderCache) get(ctx context.Context, issuer string) (*oidc.Provider, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.provider != nil && c.issuer == issuer {
		return c.provider, nil
	}
	// The lock is held across discovery, so a down IdP would make every
	// queued caller wait out its own timeout. Replay a recent failure.
	if c.failErr != nil && c.failIssuer == issuer && time.Since(c.failAt) < oidcDiscoveryRetry {
		return nil, c.failErr
	}
	p, err := oidc.NewProvider(ctx, issuer)
	if err != nil {
		c.failIssuer, c.failErr, c.failAt = issuer, err, time.Now()
		return nil, err
	}
	c.issuer, c.provider = issuer, p
	c.failErr = nil
	return p, nil
}

// oidcContext returns a request-scoped context with a timeout for the
// code exchange and token verification.
func oidcContext(r *http.Request) (context.Context, context.CancelFunc) {
	return context.WithTimeout(r.Context(), oidcHTTPTimeout)
}

func (w *webMux) oidcProvider(o *config.OIDCBlock) (*oidc.Provider, error) {
	// The provider keeps this context's HTTP client for JWKS
	// refreshes, so it carries a timeout but no request deadline.
	ctx := oidc.ClientContext(context.Background(), &http.Client{Timeout: oidcHTTPTimeout})
	return w.g.oidcProviders.get(ctx, o.Issuer)
}

// oidcPublicURL is the base URL the IdP redirects back to.
func (w *webMux) oidcPublicURL() string {
	if pu := w.g.cfg.Load().PublicURL(); pu != "" {
		return strings.TrimRight(pu, "/")
	}
	return strings.TrimRight(w.publicURL, "/")
}

func (w *webMux) oidcOAuthConfig(o *config.OIDCBlock, p *oidc.Provider, base string) *oauth2.Config {
	ep := p.Endpoint()
	secret := oidcClientSecret(o)
	if secret == "" {
		// A public client identifies itself with client_id in the form
		// body. Auto-detection would first send an empty-password Basic
		// header, which some IdPs reject as a failed client auth.
		ep.AuthStyle = oauth2.AuthStyleInParams
	}
	return &oauth2.Config{
		ClientID:     o.ClientID,
		ClientSecret: secret,
		Endpoint:     ep,
		RedirectURL:  base + oidcCallbackPath,
		Scopes:       o.ResolvedScopes(),
	}
}

func randomHex(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// serveOIDCStart begins a login. It first moves the browser to the
// public_url host, so the state cookie and the session cookie are set
// on the host the IdP redirects back to.
func (w *webMux) serveOIDCStart(rw http.ResponseWriter, r *http.Request) {
	o := w.g.cfg.Load().OIDC()
	if o == nil {
		http.NotFound(rw, r)
		return
	}
	next := safeDashboardLoginNext(r.URL.Query().Get("next"))
	base := w.oidcPublicURL()
	if base == "" {
		renderLoginOIDC(rw, next, "public_url is not set; the gateway cannot build the OIDC redirect URI", http.StatusServiceUnavailable)
		return
	}
	bu, err := url.Parse(base)
	if err != nil {
		renderLoginOIDC(rw, next, "public_url is not a valid URL", http.StatusServiceUnavailable)
		return
	}
	if !strings.EqualFold(r.Host, bu.Host) && r.URL.Query().Get(oidcHopParam) == "" {
		q := url.Values{"next": {next}, oidcHopParam: {"1"}}
		http.Redirect(rw, r, base+oidcStartPath+"?"+q.Encode(), http.StatusFound)
		return
	}

	if o.ResolvedClientSecret() != "" && oidcClientSecret(o) == "" {
		log.Printf("dashboard auth: oidc client_secret is set but resolves to an empty value; check the environment variable it names")
		renderLoginOIDC(rw, next, "oidc client_secret resolves to an empty value; check the gateway environment", http.StatusServiceUnavailable)
		return
	}
	provider, err := w.oidcProvider(o)
	if err != nil {
		log.Printf("dashboard auth: oidc discovery for %s failed: %v", o.Issuer, err)
		renderLoginOIDC(rw, next, "could not reach the identity provider", http.StatusBadGateway)
		return
	}
	state, err := randomHex(32)
	if err != nil {
		http.Error(rw, "could not start login", http.StatusInternalServerError)
		return
	}
	nonce, err := randomHex(32)
	if err != nil {
		http.Error(rw, "could not start login", http.StatusInternalServerError)
		return
	}
	verifier := oauth2.GenerateVerifier()
	now := time.Now()
	w.g.oidcLogins.put(state, oidcPendingLogin{
		verifier: verifier,
		nonce:    nonce,
		next:     next,
		expires:  now.Add(oidcLoginTTL),
	}, now)
	http.SetCookie(rw, &http.Cookie{
		Name:     oidcStateCookieName,
		Value:    state,
		Path:     "/__oidc/",
		HttpOnly: true,
		Secure:   bu.Scheme == "https",
		// Lax: the IdP's redirect back is a top-level GET, which
		// carries Lax cookies.
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(oidcLoginTTL.Seconds()),
	})
	authURL := w.oidcOAuthConfig(o, provider, base).AuthCodeURL(state,
		oidc.Nonce(nonce),
		oauth2.S256ChallengeOption(verifier),
	)
	http.Redirect(rw, r, authURL, http.StatusFound)
}

// serveOIDCCallback finishes a login started by serveOIDCStart.
func (w *webMux) serveOIDCCallback(rw http.ResponseWriter, r *http.Request) {
	o := w.g.cfg.Load().OIDC()
	if o == nil {
		http.NotFound(rw, r)
		return
	}
	q := r.URL.Query()
	state := q.Get("state")

	base := w.oidcPublicURL()
	secure := strings.HasPrefix(strings.ToLower(base), "https://")

	// A callback whose state does not match the cookie leaves the cookie
	// alone, so a forged callback cannot cancel a login in progress.
	c, err := r.Cookie(oidcStateCookieName)
	if state == "" || err != nil || subtle.ConstantTimeCompare([]byte(c.Value), []byte(state)) != 1 {
		renderLoginOIDC(rw, "/", "login state did not match; start the login again", http.StatusBadRequest)
		return
	}
	// The state cookie is single-use, so clear it on every later outcome.
	http.SetCookie(rw, &http.Cookie{
		Name:     oidcStateCookieName,
		Value:    "",
		Path:     "/__oidc/",
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
	pending, ok := w.g.oidcLogins.take(state, time.Now())
	if !ok {
		renderLoginOIDC(rw, "/", "login expired; start the login again", http.StatusBadRequest)
		return
	}
	if e := q.Get("error"); e != "" {
		msg := "identity provider returned " + e
		if d := q.Get("error_description"); d != "" {
			msg += ": " + d
		}
		renderLoginOIDC(rw, pending.next, msg, http.StatusUnauthorized)
		return
	}
	code := q.Get("code")
	if code == "" {
		renderLoginOIDC(rw, pending.next, "identity provider returned no code", http.StatusBadRequest)
		return
	}

	provider, err := w.oidcProvider(o)
	if err != nil {
		log.Printf("dashboard auth: oidc discovery for %s failed: %v", o.Issuer, err)
		renderLoginOIDC(rw, pending.next, "could not reach the identity provider", http.StatusBadGateway)
		return
	}
	ctx, cancel := oidcContext(r)
	defer cancel()
	ctx = oidc.ClientContext(ctx, &http.Client{Timeout: oidcHTTPTimeout})

	tok, err := w.oidcOAuthConfig(o, provider, base).Exchange(ctx, code, oauth2.VerifierOption(pending.verifier))
	if err != nil {
		log.Printf("dashboard auth: oidc code exchange failed: %v", err)
		renderLoginOIDC(rw, pending.next, "could not redeem the login code at the identity provider", http.StatusBadGateway)
		return
	}
	rawID, _ := tok.Extra("id_token").(string)
	if rawID == "" {
		renderLoginOIDC(rw, pending.next, "identity provider returned no ID token", http.StatusBadGateway)
		return
	}
	idt, err := provider.Verifier(&oidc.Config{ClientID: o.ClientID}).Verify(ctx, rawID)
	if err != nil {
		log.Printf("dashboard auth: oidc ID token rejected: %v", err)
		renderLoginOIDC(rw, pending.next, "ID token verification failed", http.StatusUnauthorized)
		return
	}
	if subtle.ConstantTimeCompare([]byte(idt.Nonce), []byte(pending.nonce)) != 1 {
		renderLoginOIDC(rw, pending.next, "ID token nonce did not match", http.StatusUnauthorized)
		return
	}
	var claims map[string]any
	if err := idt.Claims(&claims); err != nil {
		renderLoginOIDC(rw, pending.next, "could not read ID token claims", http.StatusBadGateway)
		return
	}
	identity := oidcIdentity(claims, idt.Subject)
	claimName := o.ResolvedGroupsClaim()
	if !oidcGroupsAllowed(claims[claimName], o.AllowedGroups) {
		log.Printf("dashboard auth: oidc login denied for %q (sub %q): claim %q has no allowed group; claims present: %q",
			identity, idt.Subject, claimName, strings.Join(sortedKeys(claims), ","))
		renderLoginOIDC(rw, pending.next, "your account is not in a group allowed to use this dashboard", http.StatusForbidden)
		return
	}
	if err := w.mintAndSetSessionCookie(rw, oidcSessionPrefix+identity, secure); err != nil {
		http.Error(rw, "could not mint session", http.StatusInternalServerError)
		return
	}
	log.Printf("dashboard auth: oidc login %q (sub %q)", identity, idt.Subject)
	http.Redirect(rw, r, pending.next, http.StatusFound)
}

// oidcIdentity picks the display identity recorded on the session:
// email (unless the IdP marks it unverified), then preferred_username,
// then sub. It is used for audit only; access is decided by the
// groups claim.
func oidcIdentity(claims map[string]any, sub string) string {
	if v, ok := claims["email"].(string); ok && v != "" && oidcEmailVerified(claims["email_verified"]) {
		return v
	}
	if v, ok := claims["preferred_username"].(string); ok && v != "" {
		return v
	}
	return sub
}

// oidcEmailVerified reports whether the email_verified claim lets the
// email be used. An absent claim passes, since some IdPs never send it.
// A present claim must be true: a boolean, or the string "true" that
// some IdPs send. Any other value, such as the string "false", fails.
func oidcEmailVerified(v any) bool {
	switch t := v.(type) {
	case nil:
		return true
	case bool:
		return t
	case string:
		return strings.EqualFold(t, "true")
	}
	return false
}

// oidcGroupsAllowed reports whether claim (a string or an array of
// strings) contains any entry of allowed. Other types deny.
func oidcGroupsAllowed(claim any, allowed []string) bool {
	var groups []string
	switch v := claim.(type) {
	case string:
		groups = []string{v}
	case []any:
		for _, g := range v {
			if s, ok := g.(string); ok {
				groups = append(groups, s)
			}
		}
	default:
		return false
	}
	for _, g := range groups {
		for _, a := range allowed {
			if g == a {
				return true
			}
		}
	}
	return false
}

// sessionPrincipal maps a session username to a principal. With
// `oidc {}` set only OIDC sessions count; without it only the root
// password session does. Switching modes therefore ends every session
// minted under the other mode.
func sessionPrincipal(username string, oidcOn bool) (principal, bool) {
	if oidcOn {
		id, ok := strings.CutPrefix(username, oidcSessionPrefix)
		if !ok || id == "" {
			return principal{}, false
		}
		return principal{Kind: principalOIDC, Owner: id, User: id}, true
	}
	if username != dashboardRootUsername {
		return principal{}, false
	}
	return principal{Kind: principalDashboardPassword, Owner: dashboardRootUsername}, true
}

func sortedKeys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func renderLoginOIDC(rw http.ResponseWriter, next, errMsg string, status int) {
	rw.Header().Set("Content-Type", "text/html; charset=utf-8")
	rw.WriteHeader(status)
	_ = loginTpl.Execute(rw, loginView{Next: next, Error: errMsg, OIDC: true})
}

// oidcClientSecret returns client_secret (or its env fallback) with
// `{{secret:NAME}}` placeholders expanded.
func oidcClientSecret(o *config.OIDCBlock) string {
	return resolveTemplate(o.ResolvedClientSecret())
}

func oidcModeLabel(o *config.OIDCBlock) string {
	if oidcClientSecret(o) == "" {
		if o.ResolvedClientSecret() != "" {
			return "client_secret resolves to empty, logins will fail"
		}
		return "public client, PKCE"
	}
	return "confidential client, PKCE"
}

func oidcAuthSummary(o *config.OIDCBlock) string {
	return fmt.Sprintf("oidc (issuer %s, %s, %d allowed group(s)); root password disabled", o.Issuer, oidcModeLabel(o), len(o.AllowedGroups))
}
