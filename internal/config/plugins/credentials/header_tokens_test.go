package credentials

import (
	"context"
	"net/http"
	"reflect"
	"testing"

	"github.com/denoland/clawpatrol/internal/config"
	"github.com/denoland/clawpatrol/internal/config/runtime"
)

func datadog() *HeaderTokens {
	return &HeaderTokens{Headers: map[string]string{"DD-API-KEY": "api_key", "DD-APPLICATION-KEY": "app_key"}}
}

func TestHeaderTokensStampsEveryHeader(t *testing.T) {
	req, _ := http.NewRequest(http.MethodGet, "https://api.datadoghq.com/api/v1/validate", nil)
	req.Header.Set("DD-API-KEY", "PH_api")
	req.Header.Set("DD-APPLICATION-KEY", "PH_app")
	sec := runtime.Secret{Extras: map[string]string{"api_key": "real-api", "app_key": "real-app"}}
	if err := datadog().InjectHTTP(context.Background(), req, sec); err != nil {
		t.Fatal(err)
	}
	if got := req.Header.Get("DD-API-KEY"); got != "real-api" {
		t.Fatalf("DD-API-KEY = %q", got)
	}
	if got := req.Header.Get("DD-APPLICATION-KEY"); got != "real-app" {
		t.Fatalf("DD-APPLICATION-KEY = %q", got)
	}
}

func TestHeaderTokensLeavesHeadersWithoutAValue(t *testing.T) {
	req, _ := http.NewRequest(http.MethodGet, "https://api.datadoghq.com/", nil)
	sec := runtime.Secret{Extras: map[string]string{"api_key": "real-api"}}
	if err := datadog().InjectHTTP(context.Background(), req, sec); err != nil {
		t.Fatal(err)
	}
	if req.Header.Get("DD-API-KEY") != "real-api" || req.Header.Get("DD-APPLICATION-KEY") != "" {
		t.Fatalf("headers = %v", req.Header)
	}
}

func TestHeaderTokensMatchPlaceholder(t *testing.T) {
	h := datadog()
	if !h.MatchPlaceholder(&runtime.Request{Headers: http.Header{"Dd-Application-Key": {"PH_prod"}}}, "PH_prod") {
		t.Fatal("a configured header carrying the placeholder should match")
	}
	if h.MatchPlaceholder(&runtime.Request{Headers: http.Header{"Dd-Api-Key": {"x PH_prod"}}}, "PH_prod") {
		t.Fatal("an embedded placeholder should not match")
	}
	if h.MatchPlaceholder(&runtime.Request{Headers: http.Header{"X-Other": {"PH_prod"}}}, "PH_prod") {
		t.Fatal("a placeholder in an unrelated header should not match")
	}
}

func TestHeaderTokensSecretSlots(t *testing.T) {
	h := &HeaderTokens{Headers: map[string]string{"X-B": "shared", "X-A": "shared", "X-C": "other"}}
	got := h.SecretSlots()
	names := []string{got[0].Name, got[1].Name}
	if !reflect.DeepEqual(names, []string{"other", "shared"}) || got[1].Label != "X-A, X-B" {
		t.Fatalf("slots = %+v", got)
	}
}

func TestHeaderTokensBuildValidates(t *testing.T) {
	for name, h := range map[string]*HeaderTokens{
		"empty":       {},
		"bad header":  {Headers: map[string]string{"DD API KEY": "api_key"}},
		"bad slot":    {Headers: map[string]string{"DD-API-KEY": "Api-Key"}},
		"same header": {Headers: map[string]string{"dd-api-key": "a", "DD-API-KEY": "b"}},
	} {
		if _, diags := buildHeaderTokens(h, "x", &config.BuildCtx{}); !diags.HasErrors() {
			t.Errorf("%s: expected an error", name)
		}
	}
	if _, diags := buildHeaderTokens(datadog(), "x", &config.BuildCtx{}); diags.HasErrors() {
		t.Fatalf("valid config rejected: %v", diags)
	}
}
