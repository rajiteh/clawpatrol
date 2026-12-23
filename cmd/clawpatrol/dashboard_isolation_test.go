package main

import (
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/denoland/clawpatrol/internal/config"
)

func TestServeTunnelDashboard(t *testing.T) {
	lookupErr := errors.New("db down")
	enrolledOnly := func(ip string) (bool, error) { return ip == "10.55.0.2", nil }
	failing := func(string) (bool, error) { return false, lookupErr }
	cases := []struct {
		name   string
		deny   bool
		peerIP string
		lookup func(string) (bool, error)
		want   bool
	}{
		{"off serves enrolled peer", false, "10.55.0.2", enrolledOnly, true},
		{"off serves durable device", false, "10.55.0.3", enrolledOnly, true},
		{"off ignores lookup errors", false, "10.55.0.2", failing, true},
		{"on denies enrolled peer", true, "10.55.0.2", enrolledOnly, false},
		{"on serves durable device", true, "10.55.0.3", enrolledOnly, true},
		{"on serves unknown peer", true, "192.0.2.7", enrolledOnly, true},
		{"on denies on lookup error", true, "10.55.0.3", failing, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := serveTunnelDashboard(tc.deny, tc.peerIP, tc.lookup); got != tc.want {
				t.Fatalf("serveTunnelDashboard = %v, want %v", got, tc.want)
			}
		})
	}
	// With the setting off, the store is not read at all.
	called := false
	serveTunnelDashboard(false, "10.55.0.2", func(string) (bool, error) { called = true; return true, nil })
	if called {
		t.Fatal("lookup ran with the setting off")
	}
}

type remoteAddrConn struct {
	net.Conn
	remote net.Addr
}

func (c remoteAddrConn) RemoteAddr() net.Addr { return c.remote }

func connFrom(t *testing.T, addr string) net.Conn {
	t.Helper()
	tcp, err := net.ResolveTCPAddr("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	return remoteAddrConn{remote: tcp}
}

func TestTunnelDashboardAllowed(t *testing.T) {
	if globalWG != nil {
		t.Skip("globalWG set by another test; peer IP mapping uses its prefix")
	}
	g := newEnrollmentTestGateway(t)
	seedEnrolledPeer(t, g, "10.55.0.2", keyA, "kubernetes:agents:uid-1", "kubernetes:agents:agent-1")
	if _, err := g.db.Exec(`INSERT INTO wg_peers (pubkey, ip, added_ns) VALUES (?, ?, ?)`,
		keyB, "10.55.0.3", time.Now().UnixNano()); err != nil {
		t.Fatal(err)
	}
	enrolled := connFrom(t, "10.55.0.2:40000")
	enrolledV6 := connFrom(t, "[fd77::2]:40000")
	durable := connFrom(t, "10.55.0.3:40000")
	durableV6 := connFrom(t, "[fd77::3]:40000")
	unknown := connFrom(t, "10.55.0.9:40000")

	g.cfg.Store(&config.Gateway{Settings: &config.GatewaySettings{}})
	for _, c := range []net.Conn{enrolled, enrolledV6, durable, durableV6, unknown} {
		if !g.tunnelDashboardAllowed(c) {
			t.Fatalf("setting off: %s denied", c.RemoteAddr())
		}
	}

	g.cfg.Store(&config.Gateway{Settings: &config.GatewaySettings{DashboardDenyEnrolledPeers: true}})
	for _, c := range []net.Conn{enrolled, enrolledV6} {
		if g.tunnelDashboardAllowed(c) {
			t.Fatalf("setting on: enrolled peer %s served", c.RemoteAddr())
		}
	}
	for _, c := range []net.Conn{durable, durableV6, unknown} {
		if !g.tunnelDashboardAllowed(c) {
			t.Fatalf("setting on: %s denied", c.RemoteAddr())
		}
	}

	// A peer that deregisters is seen on its next connection.
	if _, err := g.db.Exec(`DELETE FROM wg_peers WHERE ip = ?`, "10.55.0.2"); err != nil {
		t.Fatal(err)
	}
	if !g.tunnelDashboardAllowed(enrolled) {
		t.Fatal("deregistered peer still denied")
	}

	// A store that cannot be read fails closed.
	_ = g.db.Close()
	if g.tunnelDashboardAllowed(durable) {
		t.Fatal("lookup error: durable device served")
	}
}

func TestEnrollmentOnlyHandlerRoutes(t *testing.T) {
	var reached []string
	next := http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		reached = append(reached, r.Method+" "+r.URL.Path)
		rw.WriteHeader(http.StatusTeapot)
	})
	h := enrollmentOnlyHandler(next)
	allowed := []string{
		"POST " + enrollmentRegisterPath,
		"DELETE " + enrollmentRegisterPath,
		"GET /api/env-pushdown",
		"GET /readyz",
	}
	for _, mp := range allowed {
		method, path, _ := strings.Cut(mp, " ")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(method, path, nil))
		if rec.Code != http.StatusTeapot {
			t.Fatalf("%s -> %d, want pass-through", mp, rec.Code)
		}
	}
	refused := []string{
		"GET /", "GET /info", "GET /ca.crt", "GET /api/state", "GET /__login", "POST /__login",
		"GET " + enrollmentRegisterPath, "PUT " + enrollmentRegisterPath,
		"POST /readyz", "GET /readyz/",
		"POST /api/env-pushdown", "GET /api/env-pushdown/", "GET /api//env-pushdown",
		"GET /api/enrollment/peers", "POST /api/onboard/start", "GET /index.html",
	}
	for _, mp := range refused {
		method, path, _ := strings.Cut(mp, " ")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(method, path, nil))
		if rec.Code != http.StatusNotFound {
			t.Fatalf("%s -> %d, want 404", mp, rec.Code)
		}
	}
	if len(reached) != len(allowed) {
		t.Fatalf("next reached by %v, want only %v", reached, allowed)
	}
}

// The enrollment routes keep working through the full web handler chain
// (CSRF and auth gates) without a dashboard password, and nothing else
// leaks through.
func TestEnrollmentOnlyHandlerFullChain(t *testing.T) {
	g := newEnrollmentTestGateway(t)
	cfg := enabledEnrollmentCfg()
	g.cfg.Store(cfg)
	g.policy.Store(enabledEnrollmentPolicy(t))
	h := enrollmentOnlyHandler(newWebMux(g, cfg.Join(), cfg.PublicURL()))

	do := func(method, path, bearer string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(`{}`))
		req.Header.Set("Content-Type", "application/json")
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	// No root password exists, so a dashboard-gated route would redirect or
	// 401 with a login hint. The three routes reach their own handlers,
	// which reject the missing or bad Bearer token.
	for _, tc := range []struct{ method, path, bearer string }{
		{http.MethodPost, enrollmentRegisterPath, ""},
		{http.MethodDelete, enrollmentRegisterPath, "not-a-token"},
		{http.MethodGet, "/api/env-pushdown", "not-a-token"},
	} {
		rec := do(tc.method, tc.path, tc.bearer)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s %s -> %d %q, want 401 from the handler", tc.method, tc.path, rec.Code, rec.Body.String())
		}
		if loc := rec.Header().Get("Location"); loc != "" {
			t.Fatalf("%s %s redirected to %q", tc.method, tc.path, loc)
		}
	}
	for _, path := range []string{"/", "/info", "/ca.crt", "/api/state", "/__login"} {
		if rec := do(http.MethodGet, path, ""); rec.Code != http.StatusNotFound {
			t.Fatalf("GET %s -> %d, want 404", path, rec.Code)
		}
	}
}

// With enrollment_listen set, the dashboard handler refuses registration and
// keeps env-pushdown. Unset, it serves both as before.
func TestDashboardMuxRegisterRoute(t *testing.T) {
	do := func(h http.Handler, method, path string) int {
		req := httptest.NewRequest(method, path, strings.NewReader(`{}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer not-a-token")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	isolatedHCL := strings.Replace(enabledEnrollmentHCL,
		`  dashboard_listen = "0.0.0.0:8080"`,
		`  dashboard_listen = "127.0.0.1:8080"`+"\n"+`  enrollment_listen = "0.0.0.0:8081"`, 1)
	isolated, diags := config.LoadBytes([]byte(isolatedHCL), "isolated.hcl")
	if diags.HasErrors() {
		t.Fatalf("isolated config: %v", diags)
	}

	for _, tc := range []struct {
		name    string
		cfg     *config.Gateway
		refused bool // register returns 404 instead of reaching its handler
	}{
		{"enrollment_listen unset", enabledEnrollmentCfg(), false},
		{"enrollment_listen set", isolated, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := newEnrollmentTestGateway(t)
			g.cfg.Store(tc.cfg)
			g.policy.Store(enabledEnrollmentPolicy(t))
			h := newDashboardMux(g, tc.cfg)
			for _, method := range []string{http.MethodPost, http.MethodDelete, http.MethodGet} {
				if got := do(h, method, enrollmentRegisterPath); (got == http.StatusNotFound) != tc.refused {
					t.Fatalf("%s %s -> %d, refused = %v", method, enrollmentRegisterPath, got, tc.refused)
				}
			}
			if got := do(h, http.MethodGet, "/api/env-pushdown"); got != http.StatusUnauthorized {
				t.Fatalf("GET /api/env-pushdown -> %d, want 401 from the handler", got)
			}
			if got := do(h, http.MethodGet, "/info"); got != http.StatusOK {
				t.Fatalf("GET /info -> %d, want 200", got)
			}
			// The enrollment listener still registers.
			if got := do(enrollmentOnlyHandler(newWebMux(g, tc.cfg.Join(), tc.cfg.PublicURL())), http.MethodPost, enrollmentRegisterPath); got == http.StatusNotFound {
				t.Fatalf("enrollment listener POST register -> 404")
			}
		})
	}
}

// Bridge tags in routes() must stay consistent with auth: the bridge has
// only its Bearer token, so a route it calls must authenticate itself, and a
// self-authenticating enrollment route must say how the bridge uses it. The
// kubelet has no credential, so a probe route must be public.
func TestBridgeRouteTags(t *testing.T) {
	for _, r := range (&webMux{}).routes() {
		if (r.Bridge == bridgeOnly || r.Bridge == bridgeShared) && r.Auth != authSelfAuthenticating {
			t.Errorf("%s %s: the bridge calls it but Auth is not authSelfAuthenticating", r.Method, r.Path)
		}
		if r.Bridge == bridgeProbe && r.Auth != authPublic {
			t.Errorf("%s %s: probe route but Auth is not authPublic", r.Method, r.Path)
		}
		if r.Bridge == bridgeNone && r.Auth == authSelfAuthenticating && strings.HasPrefix(r.Path, "/api/enrollment/") {
			t.Errorf("%s %s: self-authenticating enrollment route without a Bridge tag", r.Method, r.Path)
		}
	}
	listen, only := bridgeRouteSets([]webRoute{
		{Method: http.MethodPost, Path: "/a", Bridge: bridgeOnly},
		{Method: http.MethodGet, Path: "/b", Bridge: bridgeShared},
		{Method: http.MethodGet, Path: "/c"},
		{Method: http.MethodGet, Path: "/d", Bridge: bridgeProbe},
	})
	if len(listen) != 3 || !listen[[2]string{http.MethodPost, "/a"}] ||
		!listen[[2]string{http.MethodGet, "/b"}] || !listen[[2]string{http.MethodGet, "/d"}] {
		t.Fatalf("listen = %v", listen)
	}
	if len(only) != 1 || !only["/a"] {
		t.Fatalf("only = %v", only)
	}
}
