// Command fakebroker is a grant service for the kind e2e. It answers the
// gateway grant calls of a `broker` block with the result that the e2e
// script selects, and records the last request so that the script can
// check what the gateway sent.
//
//	POST /v1/grant  grant call from the gateway
//	POST /mode      {"mode": "...", "value": "..."} selects the next results
//	GET  /last      the last grant request, with the token audience
//	GET  /healthz   readiness
//
// Modes: ok, ok_extras, extras_only (no value: a missing slot for a
// credential with one unnamed slot), denied, not_connected, peer_gone,
// unavailable (500), bad_schema (schema_version 2).
package main

import (
	"encoding/base64"
	"encoding/json"
	"flag"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"
)

type grantRequest struct {
	SchemaVersion int    `json:"schema_version"`
	Broker        string `json:"broker"`
	Name          string `json:"name"`
	PeerIdentity  struct {
		Authorizer struct {
			Type string `json:"type"`
			Name string `json:"name"`
		} `json:"authorizer"`
		SubjectKey string            `json:"subject_key"`
		Profile    string            `json:"profile,omitempty"`
		Metadata   map[string]string `json:"metadata"`
	} `json:"peer_identity"`
	Credential string `json:"credential,omitempty"`
}

type lastRequest struct {
	grantRequest
	// Audience is the aud claim of the bearer token. The token signature
	// is not checked.
	Audience []string `json:"audience"`
	Count    int      `json:"count"`
}

type server struct {
	mu    sync.Mutex
	mode  string
	value string
	last  lastRequest
	count int
}

func main() {
	addr := flag.String("listen", ":8080", "listen address")
	flag.Parse()
	s := &server{mode: "unavailable"}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/grant", s.grant)
	mux.HandleFunc("POST /mode", s.setMode)
	mux.HandleFunc("GET /last", s.lastReq)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok\n")) })
	srv := &http.Server{Addr: *addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	log.Printf("fakebroker: listening on %s", *addr)
	log.Fatal(srv.ListenAndServe())
}

func (s *server) setMode(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Mode  string `json:"mode"`
		Value string `json:"value"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Mode == "" {
		http.Error(w, "want {\"mode\": ..., \"value\": ...}", http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	s.mode, s.value = body.Mode, body.Value
	s.mu.Unlock()
	log.Printf("fakebroker: mode %s", body.Mode)
	_, _ = w.Write([]byte("ok\n"))
}

func (s *server) lastReq(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	last := s.last
	s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(last)
}

func (s *server) grant(w http.ResponseWriter, r *http.Request) {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || token == "" {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"schema_version": 1, "error": "unauthenticated", "message": "no bearer token"})
		return
	}
	var req grantRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil ||
		req.SchemaVersion != 1 || req.Broker == "" || req.Name == "" || req.PeerIdentity.SubjectKey == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"schema_version": 1, "error": "bad_request", "message": "invalid grant request"})
		return
	}
	s.mu.Lock()
	s.count++
	s.last = lastRequest{grantRequest: req, Audience: audience(token), Count: s.count}
	mode, value := s.mode, s.value
	s.mu.Unlock()
	log.Printf("fakebroker: grant name=%s subject_key=%s mode=%s", req.Name, req.PeerIdentity.SubjectKey, mode)

	grant := map[string]any{"schema_version": 1, "name": req.Name, "subject_key": req.PeerIdentity.SubjectKey, "ttl_seconds": 1}
	switch mode {
	case "ok":
		grant["value"] = value
		grant["subject"] = "e2e-user@example.test"
		grant["audit_id"] = "e2e-run"
		writeJSON(w, http.StatusOK, grant)
	case "ok_extras":
		grant["value"] = value
		grant["extras"] = map[string]string{"api_key": "e2e-extra"}
		grant["unknown_field"] = "ignored"
		writeJSON(w, http.StatusOK, grant)
	case "extras_only":
		grant["extras"] = map[string]string{"api_key": "e2e-extra", "app_key": "e2e-extra"}
		writeJSON(w, http.StatusOK, grant)
	case "denied", "not_connected", "peer_gone":
		writeJSON(w, http.StatusForbidden, map[string]any{"schema_version": 1, "error": mode, "message": "e2e " + mode})
	case "bad_schema":
		grant["schema_version"] = 2
		grant["value"] = value
		writeJSON(w, http.StatusOK, grant)
	default:
		http.Error(w, "unavailable", http.StatusInternalServerError)
	}
}

// audience returns the aud claim of a JWT without checking it.
func audience(token string) []string {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil
	}
	var claims struct {
		Aud json.RawMessage `json:"aud"`
	}
	if json.Unmarshal(raw, &claims) != nil {
		return nil
	}
	var list []string
	if json.Unmarshal(claims.Aud, &list) == nil {
		return list
	}
	var one string
	if json.Unmarshal(claims.Aud, &one) == nil {
		return []string{one}
	}
	return nil
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
