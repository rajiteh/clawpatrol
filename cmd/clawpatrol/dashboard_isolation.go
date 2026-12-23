package main

import (
	"database/sql"
	"errors"
	"net"
	"net/http"

	"github.com/denoland/clawpatrol/internal/config"
)

// tunnelDashboardAllowed reports whether the WireGuard forwarder may serve
// the dashboard mux on connection c. With `dashboard_deny_enrolled_peers`
// on, an enrolled workload peer is refused. The setting is read per
// connection, so a config reload applies at once.
func (g *Gateway) tunnelDashboardAllowed(c net.Conn) bool {
	return serveTunnelDashboard(g.cfg.Load().DashboardDenyEnrolledPeers(), peerIP(c), g.isEnrolledPeerIP)
}

// serveTunnelDashboard is the decision behind tunnelDashboardAllowed.
// peerIP is the canonical (IPv4) peer address. A lookup error denies.
func serveTunnelDashboard(denyEnrolled bool, peerIP string, isEnrolled func(string) (bool, error)) bool {
	if !denyEnrolled {
		return true
	}
	enrolled, err := isEnrolled(peerIP)
	if err != nil {
		return false
	}
	return !enrolled
}

// isEnrolledPeerIP reports whether peerIP is an enrolled workload peer
// (wg_peers.enrolled = 1). It reads the store on each call, so a peer that
// registers or deregisters is seen on its next connection. Cost: one index
// read (wg_peers.ip is unique) per new TCP connection to the dashboard port,
// only while dashboard_deny_enrolled_peers is on. WAL mode keeps it from
// waiting on writers.
func (g *Gateway) isEnrolledPeerIP(peerIP string) (bool, error) {
	if g.db == nil {
		return false, errors.New("no state database")
	}
	var one int
	err := g.db.QueryRow(`SELECT 1 FROM wg_peers WHERE ip = ? AND enrolled = 1`, peerIP).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// bridgeUse says how `clawpatrol bridge` uses a web route. Set it on the
// route in routes(); enrollment_listen and the dashboard read it from there.
type bridgeUse int

const (
	// bridgeNone: the bridge does not call the route. enrollment_listen
	// returns 404 for it.
	bridgeNone bridgeUse = iota
	// bridgeOnly: only the bridge calls the route. enrollment_listen serves
	// it, and with enrollment_listen set the dashboard returns 404 for its
	// path, for every method.
	bridgeOnly
	// bridgeShared: the bridge and `clawpatrol join` devices call the route.
	// Both listeners serve it.
	bridgeShared
	// bridgeProbe: the kubelet readiness probe calls the route, not the
	// bridge. Both listeners serve it, because the probe cannot reach a
	// loopback-only dashboard.
	bridgeProbe
)

var (
	// enrollmentListenRoutes is the (method, path) set of tagged routes,
	// the only requests enrollment_listen serves.
	enrollmentListenRoutes map[[2]string]bool
	// bridgeOnlyPaths are the paths of bridgeOnly routes. The dashboard
	// refuses them for every method, so a GET gets 404 rather than a 405
	// that shows the route exists.
	bridgeOnlyPaths map[string]bool
)

func init() {
	enrollmentListenRoutes, bridgeOnlyPaths = bridgeRouteSets((&webMux{}).routes())
}

// bridgeRouteSets derives enrollmentListenRoutes and bridgeOnlyPaths from
// the web routes.
func bridgeRouteSets(routes []webRoute) (listen map[[2]string]bool, only map[string]bool) {
	listen, only = map[[2]string]bool{}, map[string]bool{}
	for _, r := range routes {
		switch r.Bridge {
		case bridgeOnly:
			listen[[2]string{r.Method, r.Path}] = true
			only[r.Path] = true
		case bridgeShared, bridgeProbe:
			listen[[2]string{r.Method, r.Path}] = true
		}
	}
	return listen, only
}

// enrollmentOnlyHandler passes the tagged routes' requests to next, the full
// web handler, and returns 404 for all other requests. next keeps its CSRF
// and auth wrapping; the bridge routes authenticate themselves with a Bearer
// token, and the probe route is public.
func enrollmentOnlyHandler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if !enrollmentListenRoutes[[2]string{r.Method, r.URL.Path}] {
			http.NotFound(rw, r)
			return
		}
		next.ServeHTTP(rw, r)
	})
}

// newDashboardMux returns the web handler for a dashboard listener. With
// `enrollment_listen` set, the bridge uses only that listener, so the
// dashboard returns 404 for bridgeOnlyPaths. enrollment_listen needs a
// restart, so it is read once here.
func newDashboardMux(g *Gateway, cfg *config.Gateway) http.Handler {
	h := newWebMux(g, cfg.Join(), cfg.PublicURL())
	if cfg.EnrollmentListen() != "" {
		return withoutBridgeOnlyPaths(h)
	}
	return h
}

// withoutBridgeOnlyPaths returns 404 for every request to bridgeOnlyPaths and
// passes all other requests to next.
func withoutBridgeOnlyPaths(next http.Handler) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if bridgeOnlyPaths[r.URL.Path] {
			http.NotFound(rw, r)
			return
		}
		next.ServeHTTP(rw, r)
	})
}
