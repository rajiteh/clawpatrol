package config_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/denoland/clawpatrol/internal/config"
)

const brokeredBasicAuth = `
credential "basic_auth" "git" {
  endpoint = https.github
  username = "x-access-token"
  secret "broker" {
    via  = webhook_broker.delegated
    name = "github-token"
  }
}
`

const brokeredHeaderTokens = `
credential "header_tokens" "dd" {
  endpoint = https.github
  headers = {
    "DD-API-KEY"         = "api_key"
    "DD-APPLICATION-KEY" = "app_key"
  }
  secret "broker" {
    via  = webhook_broker.delegated
    name = "datadog-api"
  }
}
`

// skipWithoutType skips a test when this build does not register the
// credential type. header_tokens comes from another feature.
func skipWithoutType(t *testing.T, typ string) {
	t.Helper()
	if config.Lookup(config.KindCredential, typ) == nil {
		t.Skipf("credential type %q is not in this build", typ)
	}
}

func TestBrokeredBasicAuthParses(t *testing.T) {
	gw, diags := loadStr(t, secretRefGateway+brokerTestBlock+brokeredBasicAuth)
	if diags.HasErrors() {
		t.Fatalf("unexpected errors: %s", errorText(diags))
	}
	ent := gw.Policy.Credentials["git"]
	if got := config.BrokerSlots(ent.Body); !slices.Equal(got, []string{""}) {
		t.Fatalf("basic_auth slots = %q, want the unnamed slot only", got)
	}
	ref := ent.Framework.Secret
	if !ref.IsBroker() || ref.Via != "delegated" || ref.Name != "github-token" {
		t.Fatalf("ref = %+v", ref)
	}
	out, err := config.Emit(gw)
	if err != nil {
		t.Fatalf("emit: %v", err)
	}
	for _, want := range []string{`username = "x-access-token"`, `secret "broker" {`, `name = "github-token"`} {
		if !strings.Contains(string(out), want) {
			t.Errorf("emitted HCL has no %q:\n%s", want, out)
		}
	}
}

func TestBrokeredHeaderTokensParses(t *testing.T) {
	skipWithoutType(t, "header_tokens")
	gw, diags := loadStr(t, secretRefGateway+brokerTestBlock+brokeredHeaderTokens)
	if diags.HasErrors() {
		t.Fatalf("unexpected errors: %s", errorText(diags))
	}
	ent := gw.Policy.Credentials["dd"]
	if got := config.BrokerSlots(ent.Body); !slices.Equal(got, []string{"api_key", "app_key"}) {
		t.Fatalf("header_tokens slots = %q, want [api_key app_key]", got)
	}
	if ref := ent.Framework.Secret; !ref.IsBroker() || ref.Name != "datadog-api" {
		t.Fatalf("ref = %+v", ref)
	}
}

// A GitHub token grant can serve both a bearer_token (API) and a
// basic_auth (Git over HTTPS) credential: both read the unnamed slot.
func TestBrokeredBasicAuthSharesGrantWithBearer(t *testing.T) {
	src := secretRefGateway + brokerTestBlock + brokeredCredNamed("bearer_token", "api") + `
credential "basic_auth" "git" {
  endpoint = https.github
  username = "x-access-token"
  secret "broker" {
    via  = webhook_broker.delegated
    name = "conn"
  }
}
`
	if _, diags := loadStr(t, src); diags.HasErrors() {
		t.Fatalf("unexpected errors: %s", errorText(diags))
	}
}

func TestBrokeredHeaderTokensSlotMismatch(t *testing.T) {
	skipWithoutType(t, "header_tokens")
	src := secretRefGateway + brokerTestBlock + brokeredCredNamed("bearer_token", "api") + `
credential "header_tokens" "dd" {
  endpoint = https.github
  headers  = { "DD-API-KEY" = "api_key" }
  secret "broker" {
    via  = webhook_broker.delegated
    name = "conn"
  }
}
`
	_, diags := loadStr(t, src)
	want := `Brokered credentials "api" and "dd" read secret "conn" with different slots`
	if got := errorText(diags); !strings.Contains(got, want) {
		t.Fatalf("errors = %q, want %q", got, want)
	}
}

// The Kubernetes source still works for both types.
func TestKubernetesSecretBasicAuthAndHeaderTokens(t *testing.T) {
	src := secretRefGateway + `
credential "basic_auth" "git" {
  endpoint = https.github
  username = "x-access-token"
  secret "kubernetes" {
    name = "gh-token"
  }
}
`
	if config.Lookup(config.KindCredential, "header_tokens") != nil {
		src += `
credential "header_tokens" "dd" {
  endpoint = https.github
  headers = {
    "DD-API-KEY"         = "api_key"
    "DD-APPLICATION-KEY" = "app_key"
  }
  secret "kubernetes" {
    name = "datadog"
    keys = { api_key = "api-key", app_key = "app-key" }
  }
}
`
	}
	gw, diags := loadStr(t, src)
	if diags.HasErrors() {
		t.Fatalf("unexpected errors: %s", errorText(diags))
	}
	for name, ent := range gw.Policy.Credentials {
		if ref := ent.Framework.Secret; ref == nil || ref.Source != config.SecretSourceKubernetes {
			t.Fatalf("credential %s ref = %+v, want a kubernetes source", name, ref)
		}
	}
}

func TestBrokerUnsupportedTypesStayRejected(t *testing.T) {
	for _, typ := range []string{"cookie_token", "slack_tokens", "aws_credential"} {
		if config.BrokeredCredentialTypes[typ] {
			t.Errorf("credential type %q is in BrokeredCredentialTypes", typ)
		}
	}
}
