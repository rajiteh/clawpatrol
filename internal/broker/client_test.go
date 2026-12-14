package broker

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const uid = "6f1c2a9e-1b7d-4c55-9d0e-2f7a8b3c4d5e"

const subjectKey = "kubernetes:omnigent-sandboxes:" + uid

var baseReq = Request{Broker: "agentcore", Name: "github-delegated", Credential: "cred",
	Peer: PeerIdentity{
		Authorizer: Authorizer{Type: "kubernetes_token_review", Name: "agents"},
		SubjectKey: subjectKey, Profile: "prof",
		Metadata: map[string]string{"pod_uid": uid, "pod_namespace": "ns", "pod_name": "pod-0"},
	}}

type rig struct {
	t     *testing.T
	srv   *httptest.Server
	c     *Client
	token string
	last  *http.Request
	body  []byte
}

// newRig starts a TLS server whose handler writes status and body.
func newRig(t *testing.T, status int, body string) *rig {
	return newRigFn(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	})
}

func newRigFn(t *testing.T, h http.HandlerFunc) *rig {
	t.Helper()
	r := &rig{t: t}
	r.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		r.last = q
		r.body, _ = io.ReadAll(q.Body)
		h(w, q)
	}))
	t.Cleanup(r.srv.Close)
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: r.srv.Certificate().Raw})
	if err := os.WriteFile(ca, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	r.token = filepath.Join(dir, "token")
	if err := os.WriteFile(r.token, []byte("tok-1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := NewClient(ClientConfig{URL: r.srv.URL + "/v1/grant/clawpatrol", TokenFile: r.token, CAFile: ca, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	r.c = c
	return r
}

func okBody(extra string) string {
	return `{"schema_version":1,"name":"github-delegated","subject_key":"` + subjectKey + `",` + extra + `}`
}

func TestGrantSuccess(t *testing.T) {
	r := newRig(t, 200, okBody(`"value":"v","ttl_seconds":60,"subject":"s","audit_id":"a"`))
	g, err := r.c.Grant(context.Background(), baseReq, "rid-1")
	if err != nil {
		t.Fatal(err)
	}
	if string(g.Value) != "v" || g.Extras != nil || g.TTL != 60*time.Second || g.Subject != "s" || g.AuditID != "a" {
		t.Fatalf("grant = %+v", g)
	}
	if got := r.last.Header.Get("Authorization"); got != "Bearer tok-1" {
		t.Fatalf("auth = %q", got)
	}
	if got := r.last.Header.Get("X-Request-Id"); got != "rid-1" {
		t.Fatalf("request id = %q", got)
	}
	if r.last.Header.Get("Content-Type") != "application/json" || r.last.Header.Get("Accept") != "application/json" {
		t.Fatal("bad content headers")
	}
	if r.last.Method != http.MethodPost || r.last.URL.Path != "/v1/grant/clawpatrol" {
		t.Fatalf("%s %s", r.last.Method, r.last.URL.Path)
	}
}

func TestGrantSuccessShapes(t *testing.T) {
	r := newRig(t, 200, okBody(`"extras":{"a_1":"x","b":"y"},"ttl_seconds":5`))
	g, err := r.c.Grant(context.Background(), baseReq, "")
	if err != nil || g.Value != nil || g.Extras["a_1"] != "x" || g.Extras["b"] != "y" {
		t.Fatalf("extras: %+v %v", g, err)
	}
	if r.last.Header.Get("X-Request-Id") != "" {
		t.Fatal("request id must be absent")
	}
	r = newRig(t, 200, okBody(`"value":"v","extras":{"k":"x"},"ttl_seconds":5`))
	g, err = r.c.Grant(context.Background(), baseReq, "")
	if err != nil || string(g.Value) != "v" || g.Extras["k"] != "x" || g.Subject != "" {
		t.Fatalf("both: %+v %v", g, err)
	}
}

func extras(n int) string {
	var parts []string
	for i := 0; i < n; i++ {
		parts = append(parts, `"k`+string(rune('a'+i))+`":"v"`)
	}
	return `"extras":{` + strings.Join(parts, ",") + `}`
}

func TestGrantInvalid(t *testing.T) {
	cases := map[string]string{
		"neither":         okBody(`"ttl_seconds":5`),
		"empty extras":    okBody(`"extras":{},"ttl_seconds":5`),
		"empty value":     okBody(`"value":"","ttl_seconds":5`),
		"null value":      okBody(`"value":null,"ttl_seconds":5`),
		"empty extra val": okBody(`"extras":{"k":""},"ttl_seconds":5`),
		"bad key upper":   okBody(`"extras":{"Key":"v"},"ttl_seconds":5`),
		"bad key dash":    okBody(`"extras":{"a-b":"v"},"ttl_seconds":5`),
		"bad key long":    okBody(`"extras":{"` + strings.Repeat("a", 64) + `":"v"},"ttl_seconds":5`),
		"17 keys":         okBody(extras(17) + `,"ttl_seconds":5`),
		"ttl 0":           okBody(`"value":"v","ttl_seconds":0`),
		"ttl 3601":        okBody(`"value":"v","ttl_seconds":3601`),
		"ttl missing":     okBody(`"value":"v"`),
		"ttl float":       okBody(`"value":"v","ttl_seconds":1.5`),
		"value number":    okBody(`"value":5,"ttl_seconds":5`),
		"not json":        `nope`,
		"echo name":       `{"schema_version":1,"name":"other","subject_key":"` + subjectKey + `","value":"v","ttl_seconds":5}`,
		"echo subject":    `{"schema_version":1,"name":"github-delegated","subject_key":"x","value":"v","ttl_seconds":5}`,
		"schema 2":        `{"schema_version":2,"name":"github-delegated","subject_key":"` + subjectKey + `","value":"v","ttl_seconds":5}`,
		"schema missing":  `{"name":"github-delegated","subject_key":"` + subjectKey + `","value":"v","ttl_seconds":5}`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, 200, body)
			_, err := r.c.Grant(context.Background(), baseReq, "")
			if !errors.Is(err, ErrUnavailable) {
				t.Fatalf("err = %v", err)
			}
		})
	}
}

func TestSeventeenAcceptsSixteen(t *testing.T) {
	r := newRig(t, 200, okBody(extras(16)+`,"ttl_seconds":5`))
	if _, err := r.c.Grant(context.Background(), baseReq, ""); err != nil {
		t.Fatal(err)
	}
}

func TestTTLBounds(t *testing.T) {
	for _, ttl := range []string{"1", "3600"} {
		r := newRig(t, 200, okBody(`"value":"v","ttl_seconds":`+ttl))
		if _, err := r.c.Grant(context.Background(), baseReq, ""); err != nil {
			t.Fatalf("ttl %s: %v", ttl, err)
		}
	}
}

func TestNoSubject(t *testing.T) {
	r := newRig(t, 200, okBody(`"value":"v","ttl_seconds":5`))
	g, err := r.c.Grant(context.Background(), baseReq, "")
	if err != nil || g.Subject != "" || g.AuditID != "" {
		t.Fatalf("%+v %v", g, err)
	}
}

func TestRefusals(t *testing.T) {
	for _, code := range []string{CodeDenied, CodeNotConnected, CodePeerGone} {
		r := newRig(t, 403, `{"schema_version":1,"error":"`+code+`","message":"m"}`)
		_, err := r.c.Grant(context.Background(), baseReq, "")
		var ref *Refusal
		if !errors.As(err, &ref) || ref.Code != code || ref.Message != "m" {
			t.Fatalf("%s: %v", code, err)
		}
		if errors.Is(err, ErrUnavailable) {
			t.Fatal("refusal must not be unavailable")
		}
		if ref.Error() != "broker refused ("+code+")" {
			t.Fatal(ref.Error())
		}
	}
}

func TestRefusalUnknownCodeAndMessage(t *testing.T) {
	r := newRig(t, 403, `{"schema_version":1,"error":"weird","message":"line1\nline2"}`)
	_, err := r.c.Grant(context.Background(), baseReq, "")
	var ref *Refusal
	if !errors.As(err, &ref) || ref.Code != CodeDenied || ref.Message != "line1" {
		t.Fatalf("%v %+v", err, ref)
	}
	long := strings.Repeat("a", 255) + "é" + "tail"
	b, _ := json.Marshal(map[string]any{"schema_version": 1, "error": "denied", "message": long})
	r = newRig(t, 403, string(b))
	_, err = r.c.Grant(context.Background(), baseReq, "")
	if !errors.As(err, &ref) || len(ref.Message) != 255 {
		t.Fatalf("len = %d", len(ref.Message))
	}
}

func TestRefusalSchema2(t *testing.T) {
	r := newRig(t, 403, `{"schema_version":2,"error":"denied","message":"m"}`)
	_, err := r.c.Grant(context.Background(), baseReq, "")
	if !errors.Is(err, ErrUnavailable) {
		t.Fatal(err)
	}
}

func TestStatuses(t *testing.T) {
	for _, st := range []int{400, 401, 404, 429, 500, 503} {
		r := newRig(t, st, `{}`)
		_, err := r.c.Grant(context.Background(), baseReq, "")
		if !errors.Is(err, ErrUnavailable) || HTTPStatus(err) != st {
			t.Fatalf("%d: %v status %d", st, err, HTTPStatus(err))
		}
	}
	if HTTPStatus(errors.New("x")) != 0 || HTTPStatus(nil) != 0 {
		t.Fatal("HTTPStatus must be 0")
	}
}

func TestRedirectNotFollowed(t *testing.T) {
	var hits atomic.Int32
	r := newRigFn(t, func(w http.ResponseWriter, q *http.Request) {
		if q.URL.Path == "/other" {
			hits.Add(1)
		}
		http.Redirect(w, q, "/other", http.StatusFound)
	})
	_, err := r.c.Grant(context.Background(), baseReq, "")
	if !errors.Is(err, ErrUnavailable) || HTTPStatus(err) != 302 || hits.Load() != 0 {
		t.Fatalf("%v hits=%d", err, hits.Load())
	}
}

func TestTimeout(t *testing.T) {
	r := newRigFn(t, func(_ http.ResponseWriter, q *http.Request) {
		select {
		case <-q.Context().Done():
		case <-time.After(3 * time.Second):
		}
	})
	r.c.hc.Timeout = 100 * time.Millisecond
	start := time.Now()
	_, err := r.c.Grant(context.Background(), baseReq, "")
	if !errors.Is(err, ErrUnavailable) || time.Since(start) > 2*time.Second {
		t.Fatalf("%v", err)
	}
}

func TestBodyOverLimit(t *testing.T) {
	pad := strings.Repeat("a", MaxBodyBytes)
	r := newRig(t, 200, okBody(`"value":"v","ttl_seconds":5,"pad":"`+pad+`"`))
	if _, err := r.c.Grant(context.Background(), baseReq, ""); !errors.Is(err, ErrUnavailable) {
		t.Fatal(err)
	}
	r = newRig(t, 403, `{"schema_version":1,"error":"denied","message":"`+pad+`"}`)
	if _, err := r.c.Grant(context.Background(), baseReq, ""); !errors.Is(err, ErrUnavailable) {
		t.Fatal(err)
	}
}

func TestUnknownFieldsIgnored(t *testing.T) {
	r := newRig(t, 200, okBody(`"value":"v","ttl_seconds":5,"future":{"a":1}`))
	if _, err := r.c.Grant(context.Background(), baseReq, ""); err != nil {
		t.Fatal(err)
	}
}

func TestTokenReread(t *testing.T) {
	r := newRig(t, 200, okBody(`"value":"v","ttl_seconds":5`))
	if _, err := r.c.Grant(context.Background(), baseReq, ""); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(r.token, []byte("  tok-2 \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := r.c.Grant(context.Background(), baseReq, ""); err != nil {
		t.Fatal(err)
	}
	if got := r.last.Header.Get("Authorization"); got != "Bearer tok-2" {
		t.Fatalf("auth = %q", got)
	}
}

func TestTokenProblems(t *testing.T) {
	r := newRig(t, 200, okBody(`"value":"v","ttl_seconds":5`))
	if err := os.WriteFile(r.token, []byte(" \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r.last = nil
	if _, err := r.c.Grant(context.Background(), baseReq, ""); !errors.Is(err, ErrUnavailable) || r.last != nil {
		t.Fatalf("empty token: %v", err)
	}
	if err := os.Remove(r.token); err != nil {
		t.Fatal(err)
	}
	if _, err := r.c.Grant(context.Background(), baseReq, ""); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("missing token: %v", err)
	}
}

func TestErrorsHideSecrets(t *testing.T) {
	r := newRig(t, 200, okBody(`"value":"","extras":{"k":"sekret-value"},"ttl_seconds":0`))
	_, err := r.c.Grant(context.Background(), baseReq, "")
	if err == nil || strings.Contains(err.Error(), "sekret-value") || strings.Contains(err.Error(), "tok-1") {
		t.Fatal(err)
	}
}

func TestRequestBody(t *testing.T) {
	r := newRig(t, 200, okBody(`"value":"v","ttl_seconds":5`))
	if _, err := r.c.Grant(context.Background(), baseReq, ""); err != nil {
		t.Fatal(err)
	}
	var m struct {
		SchemaVersion int          `json:"schema_version"`
		Broker        string       `json:"broker"`
		Credential    string       `json:"credential"`
		PeerIdentity  PeerIdentity `json:"peer_identity"`
	}
	if err := json.Unmarshal(r.body, &m); err != nil {
		t.Fatal(err)
	}
	p := m.PeerIdentity
	if m.SchemaVersion != 1 || m.Broker != "agentcore" || m.Credential != "cred" || p.Profile != "prof" ||
		p.SubjectKey != subjectKey || p.Authorizer.Type != "kubernetes_token_review" || p.Authorizer.Name != "agents" ||
		p.Metadata["pod_uid"] != uid || p.Metadata["pod_namespace"] != "ns" || p.Metadata["pod_name"] != "pod-0" {
		t.Fatalf("%s", r.body)
	}
	minReq := baseReq
	minReq.Peer.Profile, minReq.Credential, minReq.Peer.Metadata = "", "", nil
	if _, err := r.c.Grant(context.Background(), minReq, ""); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(r.body), "profile") || strings.Contains(string(r.body), "credential") ||
		!strings.Contains(string(r.body), `"metadata":{}`) {
		t.Fatalf("minimal body: %s", r.body)
	}
}

func TestNewClientValidation(t *testing.T) {
	if _, err := NewClient(ClientConfig{URL: "http://x/y", TokenFile: "t"}); err == nil {
		t.Fatal("http must fail")
	}
	if _, err := NewClient(ClientConfig{URL: "https://x/y"}); err == nil {
		t.Fatal("token file required")
	}
	if _, err := NewClient(ClientConfig{URL: "https://x/y", TokenFile: "t", CAFile: "/nonexistent"}); err == nil {
		t.Fatal("missing ca must fail")
	}
	if _, err := NewClient(ClientConfig{URL: "http://x/y", TokenFile: "t", AllowInsecure: true}); err != nil {
		t.Fatal(err)
	}
}

func TestValidateURL(t *testing.T) {
	bad := []string{"", "x", "ftp://h", "https://", "https://:8443/", "https://u:p@h/", "https://h/?q=1", "https://h/#f", "mailto:a@b", "http://h/"}
	for _, u := range bad {
		if ValidateURL(u, false) == nil {
			t.Errorf("%q must fail", u)
		}
	}
	if ValidateURL("https://h:8443/v1/grant/clawpatrol", false) != nil || ValidateURL("http://h/", true) != nil {
		t.Fatal("valid URL rejected")
	}
	if ValidateURL("ftp://h", true) == nil {
		t.Fatal("ftp must fail")
	}
}

func TestCleanMessage(t *testing.T) {
	cases := map[string]string{
		"a\x1b[31mb\x00c": "a[31mbc",
		"  \t\x07  ":      "",
		"ok\u0085x":       "okx",
	}
	for in, want := range cases {
		if got := cleanMessage(in); got != want {
			t.Errorf("cleanMessage(%q) = %q, want %q", in, got, want)
		}
	}
	r := newRig(t, 403, `{"schema_version":1,"error":"not_connected","message":"\u001b\t"}`)
	_, err := r.c.Grant(context.Background(), baseReq, "")
	var ref *Refusal
	if !errors.As(err, &ref) || ref.Message != CodeNotConnected {
		t.Fatalf("%v %+v", err, ref)
	}
}

func TestTokenErrorHidesPath(t *testing.T) {
	r := newRig(t, 200, `{}`)
	missing := filepath.Join(t.TempDir(), "secret-token-path")
	r.c.tokenFile = missing
	_, err := r.c.Grant(context.Background(), baseReq, "")
	if !errors.Is(err, ErrUnavailable) || strings.Contains(err.Error(), "secret-token-path") ||
		!strings.Contains(err.Error(), "does not exist") {
		t.Fatalf("err = %v", err)
	}
}
