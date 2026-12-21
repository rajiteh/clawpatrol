package credentials

import (
	"context"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/hashicorp/hcl/v2"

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

func TestHeaderTokensFailsAtomicallyWhenSlotMissing(t *testing.T) {
	req, _ := http.NewRequest(http.MethodGet, "https://api.datadoghq.com/", nil)
	req.Header.Set("DD-API-KEY", "PH_api")
	req.Header.Set("DD-APPLICATION-KEY", "PH_app")
	sec := runtime.Secret{Extras: map[string]string{"api_key": "real-api"}}
	err := datadog().InjectHTTP(context.Background(), req, sec)
	if err == nil {
		t.Fatal("expected error when a configured slot is missing")
	}
	if !strings.Contains(err.Error(), "app_key") {
		t.Fatalf("error = %q, want missing slot name", err)
	}
	if req.Header.Get("DD-API-KEY") != "PH_api" || req.Header.Get("DD-APPLICATION-KEY") != "PH_app" {
		t.Fatalf("headers mutated on error: %v", req.Header)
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
	if (*HeaderTokens)(nil).MatchPlaceholder(&runtime.Request{Headers: http.Header{"Dd-Api-Key": {"PH_prod"}}}, "PH_prod") {
		t.Fatal("nil receiver should not match")
	}
}

func TestHeaderTokensSecretSlots(t *testing.T) {
	h := &HeaderTokens{Headers: map[string]string{"X-B": "shared", "X-A": "shared", "X-C": "other"}}
	got := h.SecretSlots()
	names := []string{got[0].Name, got[1].Name}
	if !reflect.DeepEqual(names, []string{"other", "shared"}) || got[1].Label != "X-A, X-B" {
		t.Fatalf("slots = %+v", got)
	}
	if slots := (*HeaderTokens)(nil).SecretSlots(); len(slots) != 0 {
		t.Fatalf("nil receiver slots = %+v, want empty", slots)
	}
}

func TestHeaderTokensValidate(t *testing.T) {
	blk := &hcl.Block{DefRange: hcl.Range{Filename: "test.hcl", Start: hcl.Pos{Line: 1, Column: 1}}}
	ctx := &config.BuildCtx{Block: blk}
	for name, h := range map[string]*HeaderTokens{
		"empty":       {},
		"bad header":  {Headers: map[string]string{"DD API KEY": "api_key"}},
		"bad slot":    {Headers: map[string]string{"DD-API-KEY": "Api-Key"}},
		"same header": {Headers: map[string]string{"dd-api-key": "a", "DD-API-KEY": "b"}},
	} {
		diags := validateHeaderTokens(h, "x", ctx)
		if !diags.HasErrors() {
			t.Errorf("%s: expected an error", name)
			continue
		}
		if diags[0].Subject == nil || diags[0].Subject.Filename != "test.hcl" {
			t.Errorf("%s: expected diagnostic Subject from Block.DefRange, got %v", name, diags[0].Subject)
		}
	}
	if diags := validateHeaderTokens(datadog(), "x", ctx); diags.HasErrors() {
		t.Fatalf("valid config rejected: %v", diags)
	}
}
