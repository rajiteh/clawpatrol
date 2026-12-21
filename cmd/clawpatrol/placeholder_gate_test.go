package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/denoland/clawpatrol/internal/config"
	_ "github.com/denoland/clawpatrol/internal/config/plugins/all"
)

const gateHCL = `
gateway {
  state_dir  = "/opt/clawpatrol"
  public_url = "https://gw.example.test"
  wireguard { subnet_cidr = "10.55.0.0/24" }
}
endpoint "https" "gh-api" { hosts = ["api.github.com"] }
endpoint "https" "gh-git" { hosts = ["github.com"] }
endpoint "https" "keyed"  { hosts = ["api.example.test"] }
credential "github_oauth" "api" {
  endpoint    = https.gh-api
  placeholder = "ghp_clawpatrol_placeholder_do_not_use"
}
credential "github_oauth" "git" {
  endpoint    = https.gh-git
  placeholder = "ghp_clawpatrol_placeholder_do_not_use"
}
credential "header_token" "key" {
  endpoint    = https.keyed
  header      = "X-Api-Key"
  placeholder = "PH_key"
}
profile "default" { credentials = [github_oauth.api, github_oauth.git, header_token.key] }
rule "api-pinned" {
  endpoint   = https.gh-api
  credential = github_oauth.api
  verdict    = "allow"
}
rule "api-any" {
  endpoint = https.gh-api
  verdict  = "allow"
}
rule "git-any" {
  endpoint = https.gh-git
  verdict  = "allow"
}
rule "keyed-any" {
  endpoint = https.keyed
  verdict  = "allow"
}
`

const (
	gatePH       = "ghp_clawpatrol_placeholder_do_not_use"
	gateRealGH   = "ghu_gateway_stored_value"
	gateRealKey  = "gateway-stored-key"
	gateOwnToken = "ghs_workload_own_token_0123"
)

type gateHarness struct {
	g        *Gateway
	policy   *config.CompiledPolicy
	upstream chan *http.Request
	events   <-chan eventPacket
}

func newGateHarness(t *testing.T) *gateHarness {
	t.Helper()
	gw, diags := config.LoadBytes([]byte(gateHCL), "gate.hcl")
	if diags.HasErrors() {
		t.Fatalf("load: %v", diags)
	}
	policy, err := config.Compile(gw)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	h := &gateHarness{policy: policy, upstream: make(chan *http.Request, 4)}
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.upstream <- r.Clone(context.Background())
		_, _ = io.WriteString(w, "ok")
	}))
	t.Cleanup(up.Close)
	upAddr := up.Listener.Addr().String()
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, upAddr)
		},
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}
	t.Cleanup(tr.CloseIdleConnections)
	sink, err := NewSink(nil, 16)
	if err != nil {
		t.Fatalf("NewSink: %v", err)
	}
	events, cancel := sink.Subscribe()
	t.Cleanup(cancel)
	h.events = events
	certs, _ := inMemoryCertCache(t)
	g := &Gateway{certs: certs, sink: sink, onboard: newOnboardRegistry(),
		secrets: externalHTTPTestSecretStore{"api": gateRealGH, "git": gateRealGH, "key": gateRealKey}}
	g.cfg.Store(gw)
	g.policy.Store(policy)
	for _, ep := range policy.Endpoints {
		g.transports.Store(ep, tr)
	}
	h.g = g
	return h
}

// do sends one GET through the MITM path and returns what the upstream
// received and the terminal event.
func (h *gateHarness) do(t *testing.T, epName, host, path string, hdr http.Header) (*http.Request, Event) {
	t.Helper()
	serverConn, clientConn := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.g.mitmHTTPS(serverConn, host, h.policy.Endpoints[epName])
	}()
	ctls := tls.Client(clientConn, &tls.Config{InsecureSkipVerify: true, ServerName: host})
	defer func() {
		_ = clientConn.Close()
		<-done
	}()
	if err := ctls.Handshake(); err != nil {
		t.Fatalf("handshake: %v", err)
	}
	req, _ := http.NewRequest(http.MethodGet, "https://"+host+path, nil)
	for k, vs := range hdr {
		req.Header[k] = vs
	}
	if err := req.Write(ctls); err != nil {
		t.Fatalf("write: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(ctls), req)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	var ev Event
	select {
	case ev = <-endEvent(h.events):
	case <-time.After(3 * time.Second):
		t.Fatal("no terminal event")
	}
	select {
	case r := <-h.upstream:
		return r, ev
	default:
		t.Fatal("upstream got no request")
	}
	return nil, ev
}

func gateBasicAuth(user, pass string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}

func TestPlaceholderGateMITM(t *testing.T) {
	const gitPath = "/org/repo.git/info/refs?service=git-upload-pack"
	cases := []struct {
		name, ep, host, path, header, sent string
		wantHeader, wantCred, wantRule     string
	}{
		{"api placeholder", "gh-api", "api.github.com", "/user", "Authorization", "Bearer " + gatePH,
			"Bearer " + gateRealGH, "api", "api-pinned"},
		{"api own token", "gh-api", "api.github.com", "/user", "Authorization", "Bearer " + gateOwnToken,
			"Bearer " + gateOwnToken, "", "api-any"},
		{"api no auth", "gh-api", "api.github.com", "/user", "Authorization", "",
			"", "", "api-any"},
		{"git placeholder", "gh-git", "github.com", gitPath, "Authorization", gateBasicAuth("x-access-token", gatePH),
			gateBasicAuth("x-access-token", gateRealGH), "git", "git-any"},
		{"git own token", "gh-git", "github.com", gitPath, "Authorization", gateBasicAuth("x-access-token", gateOwnToken),
			gateBasicAuth("x-access-token", gateOwnToken), "", "git-any"},
		{"header placeholder", "keyed", "api.example.test", "/v1", "X-Api-Key", "PH_key",
			gateRealKey, "key", "keyed-any"},
		{"header own key", "keyed", "api.example.test", "/v1", "X-Api-Key", "own-key",
			"own-key", "", "keyed-any"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newGateHarness(t)
			hdr := http.Header{}
			if tc.sent != "" {
				hdr.Set(tc.header, tc.sent)
			}
			up, ev := h.do(t, tc.ep, tc.host, tc.path, hdr)
			if got := up.Header.Get(tc.header); got != tc.wantHeader {
				t.Fatalf("upstream %s = %q, want %q", tc.header, got, tc.wantHeader)
			}
			if ev.Credential != tc.wantCred || ev.Rule != tc.wantRule {
				t.Fatalf("event credential=%q rule=%q, want %q %q", ev.Credential, ev.Rule, tc.wantCred, tc.wantRule)
			}
		})
	}
}

func TestEnvPushdownUsesProfilePlaceholder(t *testing.T) {
	const src = `
gateway {
  state_dir  = "/opt/clawpatrol"
  public_url = "https://gw.example.test"
  wireguard { subnet_cidr = "10.55.0.0/24" }
}
endpoint "https" "gh" { hosts = ["api.github.com"] }
credential "github_oauth" "custom" {
  endpoint    = https.gh
  placeholder = "ghp_custom_placeholder_value_00000000"
}
credential "github_oauth" "plain" { endpoint = https.gh }
profile "custom" { credentials = [github_oauth.custom] }
profile "inline" { credentials = [{ credential = github_oauth.plain, placeholder = "ghp_inline_placeholder_value_0000000" }] }
profile "plain"  { credentials = [github_oauth.plain] }
`
	gw, diags := config.LoadBytes([]byte(src), "env.hcl")
	if diags.HasErrors() {
		t.Fatalf("load: %v", diags)
	}
	policy, err := config.Compile(gw)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	for profile, want := range map[string]string{
		"custom": "ghp_custom_placeholder_value_00000000",
		"inline": "ghp_inline_placeholder_value_0000000",
		"plain":  gatePH,
	} {
		got := map[string]string{}
		for _, ev := range buildDiscoveryEnvVars(policy.Profiles[profile]) {
			got[ev.Name] = ev.Value
		}
		if got["GH_TOKEN"] != want || got["GITHUB_TOKEN"] != want {
			t.Errorf("profile %s: GH_TOKEN=%q GITHUB_TOKEN=%q, want %q", profile, got["GH_TOKEN"], got["GITHUB_TOKEN"], want)
		}
	}

	// A plugin that pushes distinct values keeps them.
	mixed := []config.EnvVar{{Name: "A", Value: "id"}, {Name: "B", Value: "secret"}}
	prof := policy.Profiles["custom"]
	ent := policy.Credentials["custom"]
	if got := withProfilePlaceholder(prof, ent, mixed); !reflect.DeepEqual(got, mixed) {
		t.Errorf("mixed values changed: %+v", got)
	}
}
