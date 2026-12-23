package main

import (
	"net/http"
	"testing"
	"time"

	"github.com/denoland/clawpatrol/internal/broker"
)

const brokerTwoCredsHCL = `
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
  endpoint    = https.api
  placeholder = "PH_owner"
  secret "broker" {
    via  = webhook_broker.fake
    name = "owner-conn"
  }
}
credential "bearer_token" "bot" {
  endpoint    = https.api
  placeholder = "PH_bot"
  secret "broker" {
    via  = webhook_broker.fake
    name = "bot-conn"
  }
}
profile "default" { credentials = [bearer_token.owner, bearer_token.bot] }
rule "allow-api" {
  endpoint = https.api
  verdict  = "allow"
}
`

// Two brokered credentials on one endpoint: the placeholder selects the
// credential and its grant. A request without either placeholder gets no
// grant and goes upstream unchanged.
func TestBrokeredCredentialsSelectedByPlaceholder(t *testing.T) {
	h := newBrokerHarnessHCL(t, brokerTwoCredsHCL, func(r broker.Request) (broker.Grant, error) {
		return broker.Grant{Value: []byte("real-" + r.Name), TTL: time.Minute}, nil
	})
	h.enroll()
	cases := []struct {
		sent, wantAuth, wantName string
	}{
		{"Bearer PH_owner", "Bearer real-owner-conn", "owner-conn"},
		{"Bearer PH_bot", "Bearer real-bot-conn", "bot-conn"},
		{"Bearer agent-own-token", "Bearer agent-own-token", ""},
	}
	for _, tc := range cases {
		before := h.granter.calls.Load()
		status, _, _ := h.doWith(t, func(r *http.Request) { r.Header.Set("Authorization", tc.sent) })
		if status != http.StatusOK {
			t.Fatalf("%s: status = %d, want 200", tc.sent, status)
		}
		r := <-h.upstream
		if got := r.Header.Get("Authorization"); got != tc.wantAuth {
			t.Fatalf("%s: upstream Authorization = %q, want %q", tc.sent, got, tc.wantAuth)
		}
		calls := h.granter.calls.Load() - before
		if tc.wantName == "" {
			if calls != 0 {
				t.Fatalf("%s: %d grant calls, want none", tc.sent, calls)
			}
			continue
		}
		h.granter.mu.Lock()
		name := h.granter.last.Name
		h.granter.mu.Unlock()
		if calls != 1 || name != tc.wantName {
			t.Fatalf("%s: grant calls = %d for %q, want one for %q", tc.sent, calls, name, tc.wantName)
		}
	}
}
