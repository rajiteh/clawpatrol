package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/denoland/clawpatrol/internal/broker"
	"github.com/denoland/clawpatrol/internal/config"
	_ "github.com/denoland/clawpatrol/internal/config/plugins/all"
)

const (
	brokerTestPeerIP  = "10.55.0.7"
	brokerTestPodUID  = "6f1c2a9e-1b7d-4c55-9d0e-2f7a8b3c4d5e"
	brokerTestSubject = "kubernetes:sandboxes:" + brokerTestPodUID
	brokerTestToken   = "ghu_brokered_real_value"
)

// fakeGranter answers grant calls with a fixed function.
type fakeGranter struct {
	calls atomic.Int32
	mu    sync.Mutex
	last  broker.Request
	fn    func(broker.Request) (broker.Grant, error)
}

func (f *fakeGranter) Grant(_ context.Context, r broker.Request, _ string) (broker.Grant, error) {
	f.calls.Add(1)
	f.mu.Lock()
	f.last = r
	f.mu.Unlock()
	return f.fn(r)
}

// addrConn gives a net.Pipe end a WireGuard peer address.
type addrConn struct {
	net.Conn
	remote net.Addr
}

func (c addrConn) RemoteAddr() net.Addr { return c.remote }

const brokerTestHCL = `
gateway {
  state_dir  = "/tmp/clawpatrol-test"
  public_url = "https://gw.example.test"
  wireguard { subnet_cidr = "10.55.0.0/24" }
}
endpoint "https" "api" {
  hosts = ["api.example.test"]
}
broker "webhook_broker" "fake" {
  url = "https://broker.example.test/v1/grant"
}
credential "bearer_token" "owner" {
  endpoint = https.api
  secret "broker" {
    via  = webhook_broker.fake
    name = "conn"
  }
}
profile "default" { credentials = [bearer_token.owner] }
rule "allow-api" {
  endpoint = https.api
  verdict  = "allow"
}
`

type brokerHarness struct {
	g        *Gateway
	ep       *config.CompiledEndpoint
	policy   *config.CompiledPolicy
	granter  *fakeGranter
	upstream chan *http.Request
	events   <-chan eventPacket
}

func newBrokerHarness(t *testing.T, fn func(broker.Request) (broker.Grant, error)) *brokerHarness {
	t.Helper()
	return newBrokerHarnessHCL(t, brokerTestHCL, fn)
}

// newBrokerHarnessHCL is newBrokerHarness with another policy. The
// policy must declare endpoint https.api and profile "default".
func newBrokerHarnessHCL(t *testing.T, hcl string, fn func(broker.Request) (broker.Grant, error)) *brokerHarness {
	t.Helper()
	gw, diags := config.LoadBytes([]byte(hcl), "broker-test.hcl")
	if diags.HasErrors() {
		t.Fatalf("load: %v", diags)
	}
	policy, err := config.Compile(gw)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	ep := policy.Endpoints["api"]

	h := &brokerHarness{ep: ep, policy: policy, granter: &fakeGranter{fn: fn}, upstream: make(chan *http.Request, 4)}
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.upstream <- r.Clone(context.Background())
		// Echo the injected header so the test can check response redaction.
		_, _ = io.WriteString(w, "auth="+r.Header.Get("Authorization"))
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
	g := &Gateway{certs: certs, sink: sink, secrets: externalHTTPTestSecretStore{}}
	g.cfg.Store(gw)
	g.policy.Store(policy)
	g.transports.Store(ep, tr)
	g.onboard = newOnboardRegistry()
	g.brokers = newBrokerSource(g.onboard.PeerIdentityForIP)
	g.brokers.newClient = func(broker.ClientConfig) (brokerGranter, error) { return h.granter, nil }
	g.brokers.SetPolicy(policy)
	h.g = g
	return h
}

func (h *brokerHarness) enroll() {
	h.g.onboard.AssignProfile(brokerTestPeerIP, "default")
	h.g.onboard.SetPeerIdentity(brokerTestPeerIP, brokerTestIdentity())
}

// epoch returns the cache key epoch of a broker.
func (h *brokerHarness) epoch(name string) uint64 {
	h.g.brokers.mu.RLock()
	defer h.g.brokers.mu.RUnlock()
	return h.g.brokers.brokers[name].epoch
}

func brokerTestIdentity() peerIdentity {
	return peerIdentity{
		AuthorizerType: "kubernetes_token_review", AuthorizerName: "agents",
		SubjectKey: brokerTestSubject,
		Metadata:   map[string]string{"pod_uid": brokerTestPodUID, "pod_namespace": "sandboxes", "pod_name": "sbx-7k2p9-0"},
	}
}

// do sends one request with the placeholder and returns the response
// status, body and the terminal event.
func (h *brokerHarness) do(t *testing.T) (int, string, Event) {
	t.Helper()
	return h.doWith(t, func(r *http.Request) {
		r.Header.Set("Authorization", "Bearer ghp_clawpatrol_placeholder_do_not_use")
	})
}

// doWith is do with the request headers that setHeaders sets.
func (h *brokerHarness) doWith(t *testing.T, setHeaders func(*http.Request)) (int, string, Event) {
	t.Helper()
	serverConn, clientConn := net.Pipe()
	conn := addrConn{Conn: serverConn, remote: &net.TCPAddr{IP: net.ParseIP(brokerTestPeerIP), Port: 40000}}
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.g.mitmHTTPS(conn, "api.example.test", h.ep)
	}()
	ctls := tls.Client(clientConn, &tls.Config{InsecureSkipVerify: true, ServerName: "api.example.test"})
	defer func() {
		// Close the raw pipe: a TLS close blocks on the unbuffered pipe
		// when the gateway already closed its side.
		_ = clientConn.Close()
		<-done
	}()
	if err := ctls.Handshake(); err != nil {
		t.Fatalf("handshake: %v", err)
	}
	req, _ := http.NewRequest(http.MethodPost, "https://api.example.test/v1/x", strings.NewReader(`{"q":1}`))
	setHeaders(req)
	req.Header.Set("Content-Type", "application/json")
	if err := req.Write(ctls); err != nil {
		t.Fatalf("write: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(ctls), req)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	select {
	case ev := <-endEvent(h.events):
		return resp.StatusCode, string(body), ev
	case <-time.After(3 * time.Second):
		t.Fatal("no terminal event")
	}
	return 0, "", Event{}
}

func TestBrokeredCredentialSwapsPlaceholder(t *testing.T) {
	h := newBrokerHarness(t, func(broker.Request) (broker.Grant, error) {
		return broker.Grant{Value: []byte(brokerTestToken), TTL: time.Minute, Subject: "user@example.com", AuditID: "run-1"}, nil
	})
	h.enroll()
	status, _, ev := h.do(t)
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200", status)
	}
	select {
	case r := <-h.upstream:
		if got := r.Header.Get("Authorization"); got != "Bearer "+brokerTestToken {
			t.Fatalf("upstream Authorization = %q", got)
		}
	default:
		t.Fatal("upstream got no request")
	}
	h.granter.mu.Lock()
	last := h.granter.last
	h.granter.mu.Unlock()
	id := brokerTestIdentity()
	want := broker.Request{Broker: "fake", Name: "conn", Credential: "owner", Peer: broker.PeerIdentity{
		Authorizer: broker.Authorizer{Type: id.AuthorizerType, Name: id.AuthorizerName},
		SubjectKey: id.SubjectKey, Profile: "default", Metadata: id.Metadata,
	}}
	if !reflect.DeepEqual(last, want) {
		t.Fatalf("grant request = %+v, want %+v", last, want)
	}
	if ev.CredentialSource != "broker" || ev.BrokerUser != "user@example.com" || ev.BrokerRunID != "run-1" || ev.BrokerCached {
		t.Fatalf("event broker fields = %q %q %q %t", ev.CredentialSource, ev.BrokerUser, ev.BrokerRunID, ev.BrokerCached)
	}
	raw, _ := json.Marshal(ev)
	if bytes.Contains(raw, []byte(brokerTestToken)) {
		t.Fatalf("request event contains the brokered value: %s", raw)
	}

	// The second request is served from the cache.
	_, _, ev = h.do(t)
	if !ev.BrokerCached || h.granter.calls.Load() != 1 {
		t.Fatalf("second request cached=%t calls=%d, want cached and one call", ev.BrokerCached, h.granter.calls.Load())
	}
	<-h.upstream
}

func TestBrokeredCredentialFailsClosed(t *testing.T) {
	cases := []struct {
		name       string
		enrolled   bool
		grant      broker.Grant
		err        error
		wantStatus int
		wantBody   string
		wantReason string
	}{
		{
			name: "denied", enrolled: true,
			err:        &broker.Refusal{Code: broker.CodeDenied, Message: "profile default may not use connector conn"},
			wantStatus: 403, wantBody: "clawpatrol: credential owner refused (denied): profile default may not use connector conn",
			wantReason: "broker:denied",
		},
		{
			name: "not_connected", enrolled: true,
			err:        &broker.Refusal{Code: broker.CodeNotConnected, Message: "user@example.com has not connected conn"},
			wantStatus: 403, wantBody: "clawpatrol: credential owner refused (not_connected): user@example.com has not connected conn",
			wantReason: "broker:not_connected",
		},
		{
			name: "peer_gone", enrolled: true,
			err:        &broker.Refusal{Code: broker.CodePeerGone, Message: "pod is gone"},
			wantStatus: 403, wantBody: "clawpatrol: credential owner refused (peer_gone)",
			wantReason: "broker:peer_gone",
		},
		{
			name: "unavailable", enrolled: true,
			err:        fmt.Errorf("%w: status 503", broker.ErrUnavailable),
			wantStatus: 502, wantBody: "clawpatrol: credential owner unavailable, retry later",
			wantReason: "broker:unavailable",
		},
		{
			name: "missing slot", enrolled: true,
			grant:      broker.Grant{Extras: map[string]string{"other": brokerTestToken}, TTL: time.Minute},
			wantStatus: 502, wantBody: "clawpatrol: credential owner unavailable, retry later",
			wantReason: "broker:unavailable",
		},
		{
			name: "not enrolled", enrolled: false,
			grant:      broker.Grant{Value: []byte(brokerTestToken), TTL: time.Minute},
			wantStatus: 403, wantBody: "clawpatrol: credential owner refused (denied): brokered credentials need an enrolled workload",
			wantReason: "broker:denied",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newBrokerHarness(t, func(broker.Request) (broker.Grant, error) { return tc.grant, tc.err })
			if tc.enrolled {
				h.enroll()
			}
			status, body, ev := h.do(t)
			if status != tc.wantStatus || body != tc.wantBody {
				t.Fatalf("response = %d %q, want %d %q", status, body, tc.wantStatus, tc.wantBody)
			}
			select {
			case <-h.upstream:
				t.Fatal("upstream received a request")
			default:
			}
			wantAction := "denied"
			if tc.wantStatus == 502 {
				wantAction = "error"
			}
			if ev.Reason != tc.wantReason || ev.Action != wantAction || ev.Status != fmt.Sprint(tc.wantStatus) {
				t.Fatalf("event = %s %s %s", ev.Status, ev.Action, ev.Reason)
			}
			// The refused request keeps its capture, with the placeholder only.
			if len(ev.ReqHeaders) == 0 {
				t.Fatal("refused request has no request capture")
			}
			if raw, _ := json.Marshal(ev); bytes.Contains(raw, []byte(brokerTestToken)) {
				t.Fatalf("refused request event contains the brokered value: %s", raw)
			}
			if !tc.enrolled && h.granter.calls.Load() != 0 {
				t.Fatal("a peer that is not enrolled caused a grant call")
			}
			if strings.Contains(body, brokerTestToken) {
				t.Fatal("response body contains a brokered value")
			}
		})
	}
}

func TestBrokeredCredentialHasNoStoreValue(t *testing.T) {
	h := newBrokerHarness(t, nil)
	store := &gatewaySecretStore{env: externalHTTPTestSecretStore{"owner": "env-value"}, brokered: h.g.credentialIsBrokered}
	sec, err := store.Get("owner")
	if err != nil || len(sec.Bytes) != 0 || len(sec.Extras) != 0 {
		t.Fatalf("store Get for a brokered credential = %+v, %v; want not configured", sec, err)
	}
}

func TestCheckBrokerSlots(t *testing.T) {
	slots := []string{"", "a", "b"}
	all := broker.Grant{Value: []byte("v"), Extras: map[string]string{"a": "1", "b": "2", "c": "3"}, TTL: time.Minute}
	got, missing, dropped := checkBrokerSlots(all, slots)
	if missing != nil {
		t.Fatalf("missing = %q, want none", *missing)
	}
	if string(got.Value) != "v" || len(got.Extras) != 2 || got.Extras["a"] != "1" || got.Extras["b"] != "2" {
		t.Fatalf("grant = %+v", got)
	}
	if len(dropped) != 1 || dropped[0] != "c" {
		t.Fatalf("dropped = %q, want [c]", dropped)
	}

	_, missing, _ = checkBrokerSlots(broker.Grant{Value: []byte("v"), Extras: map[string]string{"a": "1"}}, slots)
	if missing == nil || *missing != "b" {
		t.Fatalf("missing = %v, want b", missing)
	}
	_, missing, _ = checkBrokerSlots(broker.Grant{Extras: map[string]string{"a": "1", "b": "2"}}, slots)
	if missing == nil || *missing != "" {
		t.Fatalf("missing = %v, want the unnamed slot", missing)
	}
	_, missing, _ = checkBrokerSlots(broker.Grant{Value: []byte{}, Extras: map[string]string{"a": "1", "b": "2"}}, slots)
	if missing == nil || *missing != "" {
		t.Fatalf("missing = %v, want the empty unnamed slot", missing)
	}
	_, missing, _ = checkBrokerSlots(broker.Grant{Value: []byte("v"), Extras: map[string]string{"a": "1", "b": ""}}, slots)
	if missing == nil || *missing != "b" {
		t.Fatalf("missing = %v, want the empty slot b", missing)
	}
	got, _, dropped = checkBrokerSlots(broker.Grant{Value: []byte("v"), Extras: map[string]string{"a": "1"}}, []string{"a"})
	if got.Value != nil || len(dropped) != 1 || dropped[0] != "value" {
		t.Fatalf("value not dropped: %+v %q", got, dropped)
	}
}

func TestBrokerMissingSlotLogsSlotName(t *testing.T) {
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(prev) })

	h := newBrokerHarness(t, func(broker.Request) (broker.Grant, error) {
		return broker.Grant{Extras: map[string]string{"other": brokerTestToken}, TTL: time.Minute}, nil
	})
	h.enroll()
	_, res := h.g.brokers.Secret(context.Background(), brokerTestPeerIP, "default", h.policy.Credentials["owner"], "")
	if res.Class != brokerClassUnavailable {
		t.Fatalf("class = %q, want unavailable", res.Class)
	}
	out := buf.String()
	if !strings.Contains(out, "ERROR: credential owner connector conn: grant has no slot value") {
		t.Fatalf("log has no missing slot line:\n%s", out)
	}
	if strings.Contains(out, brokerTestToken) {
		t.Fatalf("log contains a brokered value:\n%s", out)
	}
	if h.g.brokers.cache.Len("fake") != 0 {
		t.Fatal("a grant with a missing slot was stored")
	}
	st, ok := h.g.brokers.Status(h.policy, "owner")
	if !ok || st.LastMissingSlot != "value" {
		t.Fatalf("status = %+v", st)
	}
}

func TestBrokerSetPolicyDropsEntries(t *testing.T) {
	h := newBrokerHarness(t, func(broker.Request) (broker.Grant, error) {
		return broker.Grant{Value: []byte(brokerTestToken), TTL: time.Minute}, nil
	})
	h.enroll()
	cred := h.policy.Credentials["owner"]
	if _, res := h.g.brokers.Secret(context.Background(), brokerTestPeerIP, "default", cred, ""); res.refused() {
		t.Fatalf("grant refused: %+v", res)
	}
	// Same policy: entries stay.
	h.g.brokers.SetPolicy(h.policy)
	if n := h.g.brokers.cache.Len("fake"); n != 1 {
		t.Fatalf("entries after same policy = %d, want 1", n)
	}
	// Broker URL changes: entries go.
	gw, diags := config.LoadBytes([]byte(strings.Replace(brokerTestHCL, "broker.example.test", "other.example.test", 1)), "b.hcl")
	if diags.HasErrors() {
		t.Fatalf("load: %v", diags)
	}
	next, err := config.Compile(gw)
	if err != nil {
		t.Fatal(err)
	}
	h.g.brokers.SetPolicy(next)
	if n := h.g.brokers.cache.Len("fake"); n != 0 {
		t.Fatalf("entries after URL change = %d, want 0", n)
	}
}

// A call that read the broker state before a URL change stores its grant
// under the old epoch, so requests after the change do not read it.
func TestBrokerEpochFollowsIdentity(t *testing.T) {
	h := newBrokerHarness(t, func(broker.Request) (broker.Grant, error) {
		return broker.Grant{Value: []byte(brokerTestToken), TTL: time.Minute}, nil
	})
	first := h.epoch("fake")
	h.g.brokers.SetPolicy(h.policy)
	if got := h.epoch("fake"); got != first {
		t.Fatalf("epoch after same policy = %d, want %d", got, first)
	}
	gw, diags := config.LoadBytes([]byte(strings.Replace(brokerTestHCL, "broker.example.test", "other.example.test", 1)), "b.hcl")
	if diags.HasErrors() {
		t.Fatalf("load: %v", diags)
	}
	next, err := config.Compile(gw)
	if err != nil {
		t.Fatal(err)
	}
	h.g.brokers.SetPolicy(next)
	if got := h.epoch("fake"); got == first {
		t.Fatal("epoch did not change with the broker URL")
	}

	// A late call from the old state stores under the old epoch.
	stale := broker.Key{Broker: "fake", Name: "conn", SubjectKey: brokerTestSubject, Profile: "default", Epoch: first}
	old := func(context.Context, bool) (broker.Grant, error) {
		return broker.Grant{Value: []byte("from-old-broker"), TTL: time.Minute}, nil
	}
	if _, _, err := h.g.brokers.cache.Get(context.Background(), stale, broker.Settings{MaxTTL: time.Minute, RefreshAfter: 1}, old); err != nil {
		t.Fatal(err)
	}
	h.enroll()
	sec, res := h.g.brokers.Secret(context.Background(), brokerTestPeerIP, "default", next.Credentials["owner"], "")
	if res.refused() || string(sec.Bytes) != brokerTestToken || res.Cached {
		t.Fatalf("secret = %q res=%+v, want a fresh call to the new broker", sec.Bytes, res)
	}
}

func TestBrokerPurgeSubjectOnCleanup(t *testing.T) {
	g := newEnrollmentTestGateway(t)
	g.brokers = newBrokerSource(g.onboard.PeerIdentityForIP)
	const ip = "10.55.0.23"
	seedEnrolledPeer(t, g, ip, keyA, "kubernetes:agents:uid-1", "kubernetes:agents:agent-1")
	meta := `{"pod_uid":"uid-1","pod_namespace":"agents","pod_name":"agent-1"}`
	if _, err := g.db.Exec(`UPDATE wg_peers SET metadata_json = ? WHERE ip = ?`, meta, ip); err != nil {
		t.Fatal(err)
	}

	// Reconcile fills the index.
	if _, err := g.reconcileEnrolledPeers(context.Background()); err != nil {
		t.Fatal(err)
	}
	id, ok := g.onboard.PeerIdentityForIP(ip)
	if !ok || id.SubjectKey != "kubernetes:agents:uid-1" || id.Metadata["pod_uid"] != "uid-1" ||
		id.Metadata["pod_name"] != "agent-1" ||
		id.AuthorizerType != enrollmentAuthorizerKubernetesTokenRev || id.AuthorizerName != "agents" {
		t.Fatalf("index after reconcile = %+v, %t", id, ok)
	}

	fetch := func(context.Context, bool) (broker.Grant, error) {
		return broker.Grant{Value: []byte("v"), TTL: time.Minute}, nil
	}
	settings := broker.Settings{MaxTTL: time.Minute, RefusalTTL: 5 * time.Second, RefreshAfter: 0.75}
	if _, _, err := g.brokers.cache.Get(context.Background(), broker.Key{Broker: "b", Name: "n", SubjectKey: "kubernetes:agents:uid-1"}, settings, fetch); err != nil {
		t.Fatal(err)
	}

	g.enrollmentMu.Lock()
	err := g.cleanupEnrolledPeerLocked(context.Background(), ip)
	g.enrollmentMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := g.onboard.PeerIdentityForIP(ip); ok {
		t.Fatal("cleanup left the peer in the index")
	}
	if n := g.brokers.cache.Len("b"); n != 0 {
		t.Fatalf("cleanup left %d cache entries for the subject", n)
	}
}

// The registration path and its three cleanup callers keep the index in
// step. Needs a live userspace WireGuard device.
func TestBrokerIndexFollowsRegistration(t *testing.T) {
	g := newEnrollmentTestGateway(t)
	g.cfg.Store(enabledEnrollmentCfg())
	g.policy.Store(enabledEnrollmentPolicy(t))
	g.brokers = newBrokerSource(g.onboard.PeerIdentityForIP)
	startEnrollmentTestWGServer(t, g)

	register := func(uid, name, pub string) enrollmentRegisterResponse {
		t.Helper()
		id := enrollmentIdentity{
			SubjectKey: "kubernetes:agents:" + uid, ReplacementKey: "kubernetes:agents:" + name,
			DisplayName: "agents/" + name, Owner: "system:serviceaccount:agents:agent-runner", Profile: "default",
			Metadata: map[string]string{"pod_uid": uid, "pod_namespace": "agents", "pod_name": name},
		}
		auth := fakeEnrollmentAuthorizer{typ: enrollmentAuthorizerKubernetesTokenRev, name: "agents"}
		resp, err := g.registerEnrolledPeer(context.Background(), enabledEnrollmentCfg(), auth, id, enrollmentRegisterRequest{
			Transport: enrollmentTransportWireGuard, WireGuardPublicKey: pub,
		})
		if err != nil {
			t.Fatalf("register: %v", err)
		}
		return resp
	}
	hold := func(uid string) {
		t.Helper()
		fetch := func(context.Context, bool) (broker.Grant, error) {
			return broker.Grant{Value: []byte("v"), TTL: time.Minute}, nil
		}
		s := broker.Settings{MaxTTL: time.Minute, RefreshAfter: 0.75}
		if _, _, err := g.brokers.cache.Get(context.Background(), broker.Key{Broker: "b", Name: "n", SubjectKey: "kubernetes:agents:" + uid}, s, fetch); err != nil {
			t.Fatal(err)
		}
	}

	// Register, then re-register the same subject with a new key.
	first := register("uid-1", "agent-1", keyA)
	if id, ok := g.onboard.PeerIdentityForIP(first.PeerIP); !ok || id.SubjectKey != "kubernetes:agents:uid-1" {
		t.Fatalf("index after register = %+v %t", id, ok)
	}
	again := register("uid-1", "agent-1", keyB)
	if id, ok := g.onboard.PeerIdentityForIP(again.PeerIP); !ok || id.SubjectKey != "kubernetes:agents:uid-1" {
		t.Fatalf("index after same-subject register = %+v %t", id, ok)
	}

	// Replacement takeover cleans up the old instance.
	hold("uid-1")
	fresh := register("uid-2", "agent-1", keyA)
	if _, ok := g.onboard.PeerIdentityForIP(again.PeerIP); ok && again.PeerIP != fresh.PeerIP {
		t.Fatal("takeover left the old pod in the index")
	}
	if g.brokers.cache.Len("b") != 0 {
		t.Fatal("takeover left cache entries for the old pod")
	}

	// DELETE /api/enrollment/register.
	hold("uid-2")
	w := &webMux{g: g}
	req := httptest.NewRequest(http.MethodDelete, enrollmentRegisterPath, nil)
	req.Header.Set("Authorization", "Bearer "+fresh.APIToken)
	rec := httptest.NewRecorder()
	w.apiEnrollmentRegister(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("delete = %d", rec.Code)
	}
	if _, ok := g.onboard.PeerIdentityForIP(fresh.PeerIP); ok || g.brokers.cache.Len("b") != 0 {
		t.Fatal("delete left the pod in the index or the cache")
	}

	// Dashboard device delete removes the WireGuard peer outside the
	// enrollment code. The IP can then go to a peer that did not enroll,
	// so the identity must go with it. The grants stay until they expire,
	// but no peer can reach them: the cache key needs the identity.
	deleted := register("uid-4", "agent-4", keyA)
	hold("uid-4")
	rec = httptest.NewRecorder()
	w.apiAgentDelete(rec, httptest.NewRequest(http.MethodPost, "/api/agents/delete?ip="+deleted.PeerIP, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("agent delete = %d", rec.Code)
	}
	if _, ok := g.onboard.PeerIdentityForIP(deleted.PeerIP); ok {
		t.Fatal("device delete left the peer identity")
	}
	g.brokers.PurgeSubject("kubernetes:agents:uid-4")

	// Liveness reaper.
	reaped := register("uid-3", "agent-3", keyB)
	hold("uid-3")
	backdateEnrolledPeer(g, keyB)
	g.reapStaleEnrolledPeers(context.Background())
	if _, ok := g.onboard.PeerIdentityForIP(reaped.PeerIP); ok || g.brokers.cache.Len("b") != 0 {
		t.Fatal("reaper left the pod in the index or the cache")
	}
}

// The broker gets the profile that the request path resolved, and a
// grant made for one profile is not reused for another.
func TestBrokerProfileIsPartOfTheGrant(t *testing.T) {
	h := newBrokerHarness(t, func(broker.Request) (broker.Grant, error) {
		return broker.Grant{Value: []byte(brokerTestToken), TTL: time.Minute}, nil
	})
	h.enroll()
	cred := h.policy.Credentials["owner"]
	for _, profile := range []string{"default", "default", "other"} {
		if _, res := h.g.brokers.Secret(context.Background(), brokerTestPeerIP, profile, cred, ""); res.refused() {
			t.Fatalf("profile %s: %+v", profile, res)
		}
	}
	h.granter.mu.Lock()
	last := h.granter.last
	h.granter.mu.Unlock()
	if n := h.granter.calls.Load(); n != 2 {
		t.Fatalf("grant calls = %d, want 2 (one per profile)", n)
	}
	if last.Peer.Profile != "other" {
		t.Fatalf("last grant request profile = %q, want other", last.Peer.Profile)
	}
}

// Every field that the contract marks as required is non-empty, or the
// gateway does not call the broker.
func TestBrokerRequiresCompleteIdentity(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*peerIdentity)
	}{
		{"no authorizer type", func(id *peerIdentity) { id.AuthorizerType = "" }},
		{"no authorizer name", func(id *peerIdentity) { id.AuthorizerName = "" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newBrokerHarness(t, func(broker.Request) (broker.Grant, error) {
				return broker.Grant{Value: []byte(brokerTestToken), TTL: time.Minute}, nil
			})
			id := brokerTestIdentity()
			tc.edit(&id)
			h.g.onboard.SetPeerIdentity(brokerTestPeerIP, id)
			_, res := h.g.brokers.Secret(context.Background(), brokerTestPeerIP, "default", h.policy.Credentials["owner"], "")
			if res.Class != brokerClassUnavailable || h.granter.calls.Load() != 0 {
				t.Fatalf("class = %q, grant calls = %d", res.Class, h.granter.calls.Load())
			}
		})
	}
	// A complete identity sends every required field.
	h := newBrokerHarness(t, func(broker.Request) (broker.Grant, error) {
		return broker.Grant{Value: []byte(brokerTestToken), TTL: time.Minute}, nil
	})
	h.enroll()
	if _, res := h.g.brokers.Secret(context.Background(), brokerTestPeerIP, "default", h.policy.Credentials["owner"], ""); res.refused() {
		t.Fatalf("complete identity: %+v", res)
	}
	h.granter.mu.Lock()
	r := h.granter.last
	h.granter.mu.Unlock()
	if r.Broker == "" || r.Name == "" || r.Peer.Authorizer.Type == "" || r.Peer.Authorizer.Name == "" || r.Peer.SubjectKey == "" || r.Peer.Metadata == nil {
		t.Fatalf("request has an empty required field: %+v", r)
	}
}

// A brokered request that ends before the upstream leaves no async HITL
// operation in executing_upstream.
func TestFailHITLOperationsEndsAsyncOperation(t *testing.T) {
	db := openHITLOperationTestDB(t)
	store := NewHITLOperationStore(db)
	now := time.Now().UTC()
	op := createTestHITLOperation(t, store, HITLOperationCreate{
		ID:                "hitl_op_broker",
		State:             HITLOperationStateExecutingUpstream,
		CreatedAt:         now,
		SyncWaitDeadline:  now.Add(time.Minute),
		ApprovalExpiresAt: now.Add(5 * time.Minute),
	})
	g := &Gateway{db: db}
	g.failHITLOperations(context.Background(), nil, op, "broker:not_connected")
	got, err := store.GetForPrincipal(context.Background(), op.ID, op.ProfileID, op.PrincipalID)
	if err != nil {
		t.Fatal(err)
	}
	if got.State != HITLOperationStateUpstreamFailed {
		t.Fatalf("state = %s, want %s", got.State, HITLOperationStateUpstreamFailed)
	}
}

// During a reload the policy can be newer than the broker state. The
// request path and the dashboard read the credential from the policy, so
// they agree with it, and a broker the state does not have fails closed.
func TestBrokerStateBehindPolicy(t *testing.T) {
	h := newBrokerHarness(t, nil)
	h.enroll()
	// Broker state from before the reload: no brokers, no credentials.
	h.g.brokers.SetPolicy(nil)

	if !h.g.credentialIsBrokered("owner") {
		t.Fatal("secret store does not see the brokered credential of the current policy")
	}
	st, ok := h.g.brokers.Status(h.policy, "owner")
	if !ok || st.Ref != "webhook_broker.fake" {
		t.Fatalf("status = %+v %t", st, ok)
	}
	w := &webMux{g: h.g}
	rows := w.statusList(httptest.NewRequest(http.MethodGet, "/api/status", nil))
	if len(rows) != 1 || rows[0].Source == nil || rows[0].Source.Kind != config.SecretSourceBroker {
		t.Fatalf("rows = %+v", rows)
	}
	_, res := h.g.brokers.Secret(context.Background(), brokerTestPeerIP, "default", h.policy.Credentials["owner"], "")
	if res.Class != brokerClassUnavailable || h.granter.calls.Load() != 0 {
		t.Fatalf("class = %q, grant calls = %d; want unavailable and no call", res.Class, h.granter.calls.Load())
	}
}

// The cache holds the grant as the broker sent it; a read returns only
// the slots of the reading credential.
func TestBrokerCachesFullGrantTrimsOnRead(t *testing.T) {
	h := newBrokerHarness(t, func(broker.Request) (broker.Grant, error) {
		return broker.Grant{Value: []byte(brokerTestToken), Extras: map[string]string{"other": "x"}, TTL: time.Minute}, nil
	})
	h.enroll()
	sec, res := h.g.brokers.Secret(context.Background(), brokerTestPeerIP, "default", h.policy.Credentials["owner"], "")
	if res.refused() || string(sec.Bytes) != brokerTestToken || len(sec.Extras) != 0 {
		t.Fatalf("secret = %q extras=%v res=%+v, want the value and no undeclared extras", sec.Bytes, sec.Extras, res)
	}
	key := broker.Key{Broker: "fake", Name: "conn", SubjectKey: brokerTestSubject, Profile: "default", Epoch: h.epoch("fake")}
	g, cached, err := h.g.brokers.cache.Get(context.Background(), key, broker.Settings{MaxTTL: time.Minute, RefreshAfter: 1}, nil)
	if err != nil || !cached.Cached || g.Extras["other"] != "x" {
		t.Fatalf("cached grant = %+v cached=%t err=%v, want the full grant", g, cached.Cached, err)
	}
}

// A call that finishes after its broker was removed creates no stats.
func TestBrokerStatsSkipRemovedBroker(t *testing.T) {
	h := newBrokerHarness(t, nil)
	h.g.brokers.SetPolicy(nil)
	h.g.brokers.noteResult("fake", brokerClassOK, nil)
	h.g.brokers.noteMissingSlot("fake", "owner", "conn", "")
	h.g.brokers.mu.RLock()
	n := len(h.g.brokers.stats)
	h.g.brokers.mu.RUnlock()
	if n != 0 {
		t.Fatalf("stats entries = %d, want 0 for a removed broker", n)
	}
}

// A failed same-subject re-register removes the old enrollment, so it must
// also forget the identity on that IP. Needs a live userspace WireGuard
// device.
func TestBrokerIndexClearedOnFailedReRegister(t *testing.T) {
	g := newEnrollmentTestGateway(t)
	g.cfg.Store(enabledEnrollmentCfg())
	g.policy.Store(enabledEnrollmentPolicy(t))
	g.brokers = newBrokerSource(g.onboard.PeerIdentityForIP)
	startEnrollmentTestWGServer(t, g)

	id := enrollmentIdentity{
		SubjectKey: "kubernetes:agents:uid-1", ReplacementKey: "kubernetes:agents:agent-1",
		DisplayName: "agents/agent-1", Owner: "system:serviceaccount:agents:agent-runner", Profile: "default",
	}
	auth := fakeEnrollmentAuthorizer{typ: enrollmentAuthorizerKubernetesTokenRev, name: "agents"}
	register := func(pub string) (enrollmentRegisterResponse, error) {
		return g.registerEnrolledPeer(context.Background(), enabledEnrollmentCfg(), auth, id, enrollmentRegisterRequest{
			Transport: enrollmentTransportWireGuard, WireGuardPublicKey: pub,
		})
	}
	first, err := register(keyA)
	if err != nil {
		t.Fatal(err)
	}
	fetch := func(context.Context, bool) (broker.Grant, error) {
		return broker.Grant{Value: []byte("v"), TTL: time.Minute}, nil
	}
	s := broker.Settings{MaxTTL: time.Minute, RefreshAfter: 0.75}
	if _, _, err := g.brokers.cache.Get(context.Background(), broker.Key{Broker: "b", Name: "n", SubjectKey: id.SubjectKey}, s, fetch); err != nil {
		t.Fatal(err)
	}

	// Token mint fails after the key swap, so the register rolls back.
	if _, err := g.db.Exec("DROP TABLE peer_api_tokens"); err != nil {
		t.Fatal(err)
	}
	if _, err := register(keyB); err == nil {
		t.Fatal("expected register to fail")
	}
	if n := wgPeerRowsForIP(t, g, first.PeerIP); n != 0 {
		t.Fatalf("wg_peers rows after rollback = %d, want 0", n)
	}
	if _, ok := g.onboard.PeerIdentityForIP(first.PeerIP); ok {
		t.Fatal("rollback left the identity on the IP")
	}
	if n := g.brokers.cache.Len("b"); n != 0 {
		t.Fatalf("rollback left %d cache entries for the subject", n)
	}
}
