package broker

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "contract", "v1", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestContractRequests(t *testing.T) {
	full := Request{Broker: "agentcore", Name: "github-delegated", Credential: "owner-github",
		Peer: PeerIdentity{
			Authorizer: Authorizer{Type: "kubernetes_token_review", Name: "sandboxes"},
			SubjectKey: subjectKey,
			Profile:    "omnigent-sandboxes",
			Metadata: map[string]string{
				"node_name":       "ip-10-0-1-23.ec2.internal",
				"pod_name":        "sbx-7k2p9-0",
				"pod_namespace":   "omnigent-sandboxes",
				"pod_uid":         uid,
				"service_account": "sandbox-runner",
			},
		}}
	minReq := full
	minReq.Peer.Profile, minReq.Credential = "", ""
	for file, r := range map[string]Request{"request.json": full, "request_minimal.json": minReq} {
		b, err := json.MarshalIndent(r, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if got := string(b) + "\n"; got != string(fixture(t, file)) {
			t.Errorf("%s mismatch:\n%s", file, got)
		}
	}
}

func serveFixture(t *testing.T, status int, file string) error {
	t.Helper()
	body := fixture(t, file)
	r := newRigFn(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write(body)
	})
	req := Request{Broker: "agentcore", Name: "github-delegated", Peer: PeerIdentity{SubjectKey: subjectKey}}
	if file == "grant_ok_extras.json" {
		req.Name = "datadog-api"
	}
	lastGrant, err := r.c.Grant(context.Background(), req, "")
	contractGrant = lastGrant
	return err
}

var contractGrant Grant

func TestContractGrants(t *testing.T) {
	for _, f := range []string{"grant_ok.json", "grant_ok_unknown_fields.json"} {
		if err := serveFixture(t, 200, f); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		g := contractGrant
		if string(g.Value) != "ghu_example" || g.TTL != time.Minute || g.Subject != "name@fox.com" || g.AuditID != uid {
			t.Errorf("%s: %+v", f, g)
		}
	}
	if err := serveFixture(t, 200, "grant_ok_extras.json"); err != nil {
		t.Fatal(err)
	}
	g := contractGrant
	if g.Value != nil || g.Extras["api_key"] != "dd_api_example" || g.Extras["app_key"] != "dd_app_example" ||
		g.Subject != "" || g.AuditID != uid {
		t.Errorf("extras: %+v", g)
	}
}

func TestContractRefusals(t *testing.T) {
	want := map[string]Refusal{
		"refusal_denied.json":        {CodeDenied, "profile omnigent-sandboxes may not use connector github-delegated"},
		"refusal_not_connected.json": {CodeNotConnected, "name@fox.com has not connected github-delegated"},
		"refusal_peer_gone.json":     {CodePeerGone, "pod omnigent-sandboxes/sbx-7k2p9-0 is gone"},
	}
	for f, w := range want {
		err := serveFixture(t, 403, f)
		var ref *Refusal
		if !errors.As(err, &ref) || *ref != w {
			t.Errorf("%s: %v %+v", f, err, ref)
		}
	}
}
