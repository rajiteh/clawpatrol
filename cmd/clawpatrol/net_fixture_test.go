package main

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestNetFixtureLoadRejects(t *testing.T) {
	cases := map[string]string{
		`{"action":{"net":{"proto":"icmp","dst_ip":"192.0.2.1","dst_port":1}},"match":{"verdict":"deny"}}`:                    "tcp or udp",
		`{"action":{"net":{"proto":"tcp","dst_ip":"x","dst_port":1}},"match":{"verdict":"deny"}}`:                             "net.dst_ip",
		`{"action":{"net":{"proto":"tcp","dst_ip":"192.0.2.1","dst_port":0}},"match":{"verdict":"deny"}}`:                     "dst_port",
		`{"action":{"host":"a.example","net":{"proto":"tcp","dst_ip":"192.0.2.1","dst_port":1}},"match":{"verdict":"deny"}}`:  "do not apply",
		`{"action":{"profile":"p","host":"a.example","http":{"path":"/"}},"match":{"verdict":"allow"}}`:                       "only to a net action",
		`{"action":{"net":{"proto":"tcp","dst_ip":"192.0.2.1","dst_port":1,"port":2}},"match":{"verdict":"deny"}}`:            "unknown field",
		`{"action":{"net":{"proto":"tcp","dst_ip":"192.0.2.1","dst_port":1},"http":{"path":"/"}},"match":{"verdict":"deny"}}`: "exactly one",
	}
	for body, want := range cases {
		var f Fixture
		err := json.Unmarshal([]byte(body), &f)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err = %v, want it to contain %q", body, err, want)
		}
	}
}

func TestNetActionFlowDefaults(t *testing.T) {
	f, err := (&NetAction{Proto: "TCP", DstIP: "::ffff:192.0.2.1", DstPort: 443, DstHosts: []string{"A.Example.", "b.example"}}).Flow()
	if err != nil {
		t.Fatal(err)
	}
	if f.Proto != "tcp" || f.IP.String() != "192.0.2.1" || f.Host != "a.example" || !reflect.DeepEqual(f.Hosts, []string{"a.example", "b.example"}) {
		t.Fatalf("flow = %+v", f)
	}
	f, _ = (&NetAction{Proto: "udp", DstIP: "192.0.2.1", DstPort: 123, DstHost: "pool.ntp.org"}).Flow()
	if !reflect.DeepEqual(f.Hosts, []string{"pool.ntp.org"}) {
		t.Fatalf("hosts = %v", f.Hosts)
	}
}

func writeFixture(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "f.json")
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestNetFixtureRunner(t *testing.T) {
	policy := loadExamplePolicy(t)
	errCases := map[string]string{
		`{"action":{"net":{"proto":"tcp","dst_ip":"192.0.2.1","dst_port":1}},"match":{"verdict":"deny"}}`:                        "action.profile is required",
		`{"action":{"profile":"nope","net":{"proto":"tcp","dst_ip":"192.0.2.1","dst_port":1}},"match":{"verdict":"deny"}}`:       "not in compiled policy",
		`{"action":{"profile":"default","net":{"proto":"tcp","dst_ip":"192.0.2.1","dst_port":1}},"match":{"verdict":"approve"}}`: "allow or deny",
	}
	for body, want := range errCases {
		_, _, err := runOneFixture(policy, writeFixture(t, body))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err = %v, want it to contain %q", body, err, want)
		}
	}

	// Drift: the deny fixture claimed as an allow is a mismatch.
	ok, msg, err := runOneFixture(policy, writeFixture(t,
		`{"action":{"profile":"default","net":{"proto":"tcp","dst_ip":"192.0.2.10","dst_port":5432}},"match":{"verdict":"allow","rule":"egress-allow"}}`))
	if err != nil || ok || !strings.Contains(msg, "egress-no-db-primary") {
		t.Fatalf("ok=%v err=%v msg=%s, want a mismatch naming the deny rule", ok, err, msg)
	}

	// A profile with no net endpoint has no net rules to replay.
	body := netFlowTestHCL[strings.Index(netFlowTestHCL, "endpoint "):] // gatewayWithPolicy adds the gateway block
	np := gatewayWithPolicy(t, body).Policy()
	if _, _, err := runOneFixture(np, writeFixture(t,
		`{"action":{"profile":"plain","net":{"proto":"tcp","dst_ip":"192.0.2.1","dst_port":1}},"match":{"verdict":"deny"}}`)); err == nil || !strings.Contains(err.Error(), "reaches no net endpoint") {
		t.Fatalf("err = %v", err)
	}

	// A policy with no net endpoint cannot replay a net fixture.
	g := gatewayWithPolicy(t, fixtureHCL)
	if _, _, err := runOneFixture(g.Policy(), "testdata/net-deny-default.json"); err == nil || !strings.Contains(err.Error(), "declares no net endpoint") {
		t.Fatalf("err = %v", err)
	}
}

// A net event read back from the actions table has JSON-decoded facets
// (float64 port, []any hosts); the exporter accepts that shape.
func TestExporterNetFromStoredEvent(t *testing.T) {
	g := &Gateway{}
	g.policy.Store(loadExamplePolicy(t))
	var facets map[string]any
	_ = json.Unmarshal([]byte(`{"proto":"tcp","dst_ip":"203.0.113.5","dst_port":443,"dst_host":"files.pypi.org","dst_hosts":["files.pypi.org"],"profile":"default"}`), &facets)
	ev := &Event{ID: "n1", Mode: "relay", Family: "net", Action: "allow", Rule: "egress-allow", Endpoint: "egress",
		Reason: `net rule "egress-allow"`, AgentIP: "10.55.0.2", Facets: facets}
	rw := httptest.NewRecorder()
	(&webMux{g: g}).writeActionFixture(rw, ev)
	if rw.Code != 200 {
		t.Fatalf("status=%d body=%s", rw.Code, rw.Body.String())
	}
	var fx Fixture
	if err := json.Unmarshal(rw.Body.Bytes(), &fx); err != nil {
		t.Fatalf("re-parse: %v\n%s", err, rw.Body.String())
	}
	if fx.Action.Net.DstPort != 443 || fx.Action.Profile != "default" || fx.Match.Endpoint != "net.egress" || fx.Match.Reason != "" {
		t.Fatalf("fixture = %+v / %+v", fx.Action, fx.Match)
	}

	// An unknown peer's profile is not in the policy: no fixture.
	facets["profile"] = ""
	rw = httptest.NewRecorder()
	(&webMux{g: g}).writeActionFixture(rw, ev)
	if rw.Code != 400 {
		t.Fatalf("status=%d, want 400 for a peer with no declared profile", rw.Code)
	}
}
