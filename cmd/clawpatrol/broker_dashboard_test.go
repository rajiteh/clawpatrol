package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/denoland/clawpatrol/internal/broker"
	"github.com/denoland/clawpatrol/internal/config"
)

func TestStatusListReportsBrokerSource(t *testing.T) {
	h := newBrokerHarness(t, func(broker.Request) (broker.Grant, error) {
		return broker.Grant{Value: []byte(brokerTestToken), TTL: time.Minute}, nil
	})
	db, err := OpenDB(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	h.g.db = db
	h.enroll()
	if status, _, _ := h.do(t); status != http.StatusOK {
		t.Fatalf("status = %d, want 200", status)
	}
	h.g.brokers.noteMissingSlot("fake", "owner", "conn", "")
	h.g.brokers.cache.Sweep()

	w := &webMux{g: h.g}
	rows := w.statusList(httptest.NewRequest(http.MethodGet, "/api/status", nil))
	if len(rows) != 1 {
		t.Fatalf("rows = %+v", rows)
	}
	row := rows[0]
	if len(row.Slots) != 0 || row.HasOAuth || row.UpdatedAt != 0 || !row.Connected {
		t.Fatalf("row = %+v", row)
	}
	src := row.Source
	if src == nil || src.Kind != config.SecretSourceBroker || src.Secret != "conn" || src.Broker == nil {
		t.Fatalf("source = %+v", src)
	}
	b := src.Broker
	if b.Ref != "webhook_broker.fake" || b.Entries != 1 || b.EntriesAt == 0 || b.LastResult["ok"] == 0 || b.LastMissingSlot != "value" {
		t.Fatalf("broker status = %+v", b)
	}
	raw, _ := json.Marshal(rows)
	if bytes.Contains(raw, []byte(brokerTestToken)) {
		t.Fatalf("status JSON contains the brokered value: %s", raw)
	}
}

func TestBrokeredCredentialRejectsStoreChanges(t *testing.T) {
	h := newBrokerHarness(t, nil)
	db, err := OpenDB(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	h.g.db = db
	w := &webMux{g: h.g}

	rr := httptest.NewRecorder()
	w.apiCredentialsSet(rr, httptest.NewRequest(http.MethodPost, "/api/credentials/set",
		strings.NewReader(`{"id":"owner","slots":{"":"x"}}`)))
	if rr.Code != http.StatusConflict || !strings.Contains(rr.Body.String(), "webhook_broker.fake") {
		t.Fatalf("set: status = %d, body = %s", rr.Code, rr.Body.String())
	}
	if present, _ := credentialSlotPresence(db, "owner"); len(present) != 0 {
		t.Fatalf("value stored despite 409: %v", present)
	}
	rr = httptest.NewRecorder()
	w.apiCredentialsClear(rr, httptest.NewRequest(http.MethodPost, "/api/credentials/clear",
		strings.NewReader(`{"id":"owner"}`)))
	if rr.Code != http.StatusConflict {
		t.Fatalf("clear: status = %d, body = %s", rr.Code, rr.Body.String())
	}
}

const brokerOAuthTestHCL = `
gateway {
  state_dir  = "/tmp/clawpatrol-test"
  public_url = "https://gw.example.test"
  wireguard { subnet_cidr = "10.55.0.0/24" }
}
endpoint "https" "github" {
  hosts = ["api.github.com"]
}
broker "webhook_broker" "fake" {
  url = "https://broker.example.test/v1/grant"
}
credential "github_oauth" "gh" {
  endpoint = https.github
  secret "broker" {
    via  = webhook_broker.fake
    name = "github-delegated"
  }
}
`

func TestBrokeredCredentialRejectsOAuthStart(t *testing.T) {
	gw, diags := config.LoadBytes([]byte(brokerOAuthTestHCL), "broker-oauth-test.hcl")
	if diags.HasErrors() {
		t.Fatalf("load: %v", diags)
	}
	policy, err := config.Compile(gw)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	g := &Gateway{}
	g.cfg.Store(gw)
	g.policy.Store(policy)
	g.brokers = newBrokerSource(nil)
	g.brokers.SetPolicy(policy)
	w := &webMux{g: g}

	rr := httptest.NewRecorder()
	w.apiOAuthStart(rr, httptest.NewRequest(http.MethodPost, "/api/oauth/start?id=gh", nil))
	if rr.Code != http.StatusConflict {
		t.Fatalf("oauth start: status = %d, body = %s", rr.Code, rr.Body.String())
	}

	// A flow started before the credential became brokered cannot finish.
	w.sessions = map[string]*oauthSession{"st": {id: "gh"}}
	rr = httptest.NewRecorder()
	w.apiOAuthExchange(rr, httptest.NewRequest(http.MethodPost, "/api/oauth/exchange",
		strings.NewReader(`{"state":"st","code":"c"}`)))
	if rr.Code != http.StatusConflict {
		t.Fatalf("oauth exchange: status = %d, body = %s", rr.Code, rr.Body.String())
	}
	w.sessions = map[string]*oauthSession{"st": {id: "gh"}}
	rr = httptest.NewRecorder()
	w.apiOAuthDevicePoll(rr, httptest.NewRequest(http.MethodPost, "/api/oauth/device-poll?state=st", nil))
	if rr.Code != http.StatusConflict {
		t.Fatalf("oauth device poll: status = %d, body = %s", rr.Code, rr.Body.String())
	}
}
