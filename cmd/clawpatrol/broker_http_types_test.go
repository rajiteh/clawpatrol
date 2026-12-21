package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/denoland/clawpatrol/internal/broker"
	"github.com/denoland/clawpatrol/internal/config"
)

const brokerTypesHead = `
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
rule "allow-api" {
  endpoint = https.api
  verdict  = "allow"
}
`

const (
	brokerBasicPlaceholder = "clawpatrol-basic-placeholder"
	brokerDDAPIPlaceholder = "clawpatrol-dd-api-placeholder"
	brokerDDAppPlaceholder = "clawpatrol-dd-app-placeholder"
	brokerDDAPIKey         = "dd_api_brokered_real_value"
	brokerDDAppKey         = "dd_app_brokered_real_value"
)

func brokerBasicAuthHCL(username string) string {
	return brokerTypesHead + fmt.Sprintf(`
credential "basic_auth" "git" {
  endpoint    = https.api
  username    = %q
  placeholder = %q
  secret "broker" {
    via  = webhook_broker.fake
    name = "github-token"
  }
}
profile "default" { credentials = [basic_auth.git] }
`, username, brokerBasicPlaceholder)
}

const brokerHeaderTokensHCL = brokerTypesHead + `
credential "header_tokens" "dd" {
  endpoint    = https.api
  placeholder = "` + brokerDDAPIPlaceholder + `"
  headers = {
    "DD-API-KEY"         = "api_key"
    "DD-APPLICATION-KEY" = "app_key"
  }
  secret "broker" {
    via  = webhook_broker.fake
    name = "datadog-api"
  }
}
profile "default" { credentials = [header_tokens.dd] }
`

func basicAuthHeader(user, pass string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}

// skipWithoutCredentialType skips a test when this build does not
// register the credential type. header_tokens comes from another
// feature, so these tests run only on a build that has both.
func skipWithoutCredentialType(t *testing.T, typ string) {
	t.Helper()
	if config.Lookup(config.KindCredential, typ) == nil {
		t.Skipf("credential type %q is not in this build", typ)
	}
}

func setDDPlaceholders(r *http.Request) {
	r.Header.Set("DD-API-KEY", brokerDDAPIPlaceholder)
	r.Header.Set("DD-APPLICATION-KEY", brokerDDAppPlaceholder)
}

// assertEventRedacted fails when the request event has a brokered
// value. The capture holds the upstream echo of the injected headers,
// so this also checks response body redaction.
func assertEventRedacted(t *testing.T, ev Event, secrets ...string) {
	t.Helper()
	raw, _ := json.Marshal(ev)
	for _, s := range secrets {
		if bytes.Contains(raw, []byte(s)) {
			t.Fatalf("request event contains a brokered value: %s", raw)
		}
	}
}

func assertNoUpstream(t *testing.T, h *brokerHarness) {
	t.Helper()
	select {
	case r := <-h.upstream:
		t.Fatalf("upstream received a request with headers %v", r.Header)
	default:
	}
}

func TestBrokeredBasicAuth(t *testing.T) {
	for _, username := range []string{"x-access-token", "123456"} {
		t.Run(username, func(t *testing.T) {
			h := newBrokerHarnessHCL(t, brokerBasicAuthHCL(username), func(r broker.Request) (broker.Grant, error) {
				if r.Name != "github-token" || r.Credential != "git" {
					return broker.Grant{}, fmt.Errorf("unexpected grant request %+v", r)
				}
				return broker.Grant{Value: []byte(brokerTestToken), TTL: time.Minute, Subject: "user@example.com", AuditID: "run-1"}, nil
			})
			h.enroll()
			agentHeader := basicAuthHeader(username, brokerBasicPlaceholder)
			status, body, ev := h.doWith(t, func(r *http.Request) { r.Header.Set("Authorization", agentHeader) })
			if status != http.StatusOK {
				t.Fatalf("status = %d, want 200", status)
			}
			want := basicAuthHeader(username, brokerTestToken)
			select {
			case r := <-h.upstream:
				if got := r.Header.Get("Authorization"); got != want {
					t.Fatalf("upstream Authorization = %q, want %q", got, want)
				}
			default:
				t.Fatal("upstream got no request")
			}
			if ev.CredentialSource != "broker" || ev.BrokerRunID != "run-1" {
				t.Fatalf("event broker fields = %q %q", ev.CredentialSource, ev.BrokerRunID)
			}
			if !strings.Contains(body, "auth=Basic ") {
				t.Fatalf("response body = %q, want the upstream echo", body)
			}
			assertEventRedacted(t, ev, brokerTestToken, strings.TrimPrefix(want, "Basic "))
		})
	}
}

func TestBrokeredHeaderTokens(t *testing.T) {
	skipWithoutCredentialType(t, "header_tokens")
	// An extras-only grant, with one key that the credential does not
	// declare.
	h := newBrokerHarnessHCL(t, brokerHeaderTokensHCL, func(r broker.Request) (broker.Grant, error) {
		if r.Name != "datadog-api" || r.Credential != "dd" {
			return broker.Grant{}, fmt.Errorf("unexpected grant request %+v", r)
		}
		return broker.Grant{Extras: map[string]string{"api_key": brokerDDAPIKey, "app_key": brokerDDAppKey, "other": "undeclared"}, TTL: time.Minute, AuditID: "run-dd"}, nil
	})
	h.enroll()
	for i := range 2 {
		status, _, ev := h.doWith(t, setDDPlaceholders)
		if status != http.StatusOK {
			t.Fatalf("request %d: status = %d, want 200", i, status)
		}
		select {
		case r := <-h.upstream:
			if got := r.Header.Get("DD-API-KEY"); got != brokerDDAPIKey {
				t.Fatalf("request %d: upstream DD-API-KEY = %q", i, got)
			}
			if got := r.Header.Get("DD-APPLICATION-KEY"); got != brokerDDAppKey {
				t.Fatalf("request %d: upstream DD-APPLICATION-KEY = %q", i, got)
			}
			for name, vals := range r.Header {
				for _, v := range vals {
					if v == "undeclared" {
						t.Fatalf("request %d: undeclared extras key reached upstream in %s", i, name)
					}
				}
			}
		default:
			t.Fatalf("request %d: upstream got no request", i)
		}
		if ev.CredentialSource != "broker" || ev.BrokerCached != (i == 1) {
			t.Fatalf("request %d: event source=%q cached=%t", i, ev.CredentialSource, ev.BrokerCached)
		}
		assertEventRedacted(t, ev, brokerDDAPIKey, brokerDDAppKey)
	}
	if n := h.granter.calls.Load(); n != 1 {
		t.Fatalf("grant calls = %d, want one lookup for both headers", n)
	}
}

// A brokered basic_auth or header_tokens credential never forwards a
// request that has only some of its values.
func TestBrokeredHTTPTypesFailClosed(t *testing.T) {
	refusal := &broker.Refusal{Code: broker.CodeNotConnected, Message: "user@example.com has not connected"}
	cases := []struct {
		name       string
		typ        string
		grant      broker.Grant
		err        error
		wantStatus int
	}{
		{name: "basic_auth no value", typ: "basic_auth", grant: broker.Grant{Extras: map[string]string{"password": brokerTestToken}}, wantStatus: 502},
		{name: "basic_auth empty value", typ: "basic_auth", grant: broker.Grant{Value: []byte{}}, wantStatus: 502},
		{name: "basic_auth refused", typ: "basic_auth", err: refusal, wantStatus: 403},
		{name: "header_tokens missing app_key", typ: "header_tokens", grant: broker.Grant{Extras: map[string]string{"api_key": brokerDDAPIKey}}, wantStatus: 502},
		{name: "header_tokens empty app_key", typ: "header_tokens", grant: broker.Grant{Extras: map[string]string{"api_key": brokerDDAPIKey, "app_key": ""}}, wantStatus: 502},
		{name: "header_tokens value only", typ: "header_tokens", grant: broker.Grant{Value: []byte(brokerDDAPIKey)}, wantStatus: 502},
		{name: "header_tokens refused", typ: "header_tokens", err: refusal, wantStatus: 403},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			skipWithoutCredentialType(t, tc.typ)
			grant := tc.grant
			grant.TTL = time.Minute
			hcl, set := brokerBasicAuthHCL("x-access-token"), func(r *http.Request) {
				r.Header.Set("Authorization", basicAuthHeader("x-access-token", brokerBasicPlaceholder))
			}
			if tc.typ == "header_tokens" {
				hcl, set = brokerHeaderTokensHCL, setDDPlaceholders
			}
			h := newBrokerHarnessHCL(t, hcl, func(broker.Request) (broker.Grant, error) { return grant, tc.err })
			h.enroll()
			status, body, ev := h.doWith(t, set)
			if status != tc.wantStatus {
				t.Fatalf("status = %d %q, want %d", status, body, tc.wantStatus)
			}
			assertNoUpstream(t, h)
			assertEventRedacted(t, ev, brokerTestToken, brokerDDAPIKey)
			if strings.Contains(body, brokerTestToken) || strings.Contains(body, brokerDDAPIKey) {
				t.Fatalf("refusal body contains a brokered value: %q", body)
			}
		})
	}
}
