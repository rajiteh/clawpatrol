package config_test

import (
	"strings"
	"testing"
	"time"

	"github.com/denoland/clawpatrol/internal/config"
)

const secretRefGateway = `
gateway {
  state_dir  = "/opt/clawpatrol"
  public_url = "https://gw.example.test"

  wireguard {
    subnet_cidr = "10.55.0.0/24"
  }
}

endpoint "https" "github" {
  hosts = ["api.github.com"]
}
`

func TestSecretRefDefaults(t *testing.T) {
	gw, diags := loadStr(t, secretRefGateway+`
credential "bearer_token" "github" {
  endpoint = https.github
  secret "kubernetes" {
    name = "github"
  }
}
credential "slack_tokens" "slack" {
  secret "kubernetes" {
    name = "slack"
    keys = { bot = "bot-token" }
  }
}
`)
	if diags.HasErrors() {
		t.Fatalf("unexpected errors: %s", errorText(diags))
	}
	gh := gw.Policy.Credentials["github"].Framework.Secret
	if gh == nil || gh.Name != "github" || gh.Namespace != "" {
		t.Fatalf("github ref = %+v", gh)
	}
	if got := gh.SlotKey(""); got != config.SecretRefDefaultKey {
		t.Errorf("unnamed slot key = %q, want %q", got, config.SecretRefDefaultKey)
	}
	sl := gw.Policy.Credentials["slack"].Framework.Secret
	if got := sl.SlotKey("bot"); got != "bot-token" {
		t.Errorf("bot key = %q, want bot-token", got)
	}
	if got := sl.SlotKey("app"); got != "app" {
		t.Errorf("app key = %q, want app", got)
	}
	if gw.KubernetesSecretsRefresh() != config.KubernetesSecretsDefaultRefresh {
		t.Errorf("refresh = %v, want default", gw.KubernetesSecretsRefresh())
	}
}

func TestSecretRefRefreshInterval(t *testing.T) {
	src := strings.Replace(secretRefGateway, "  wireguard {", "  secrets {\n    kubernetes {\n      refresh_interval = \"2m\"\n    }\n  }\n\n  wireguard {", 1)
	gw, diags := loadStr(t, src)
	if diags.HasErrors() {
		t.Fatalf("unexpected errors: %s", errorText(diags))
	}
	if got := gw.KubernetesSecretsRefresh(); got != 2*time.Minute {
		t.Errorf("refresh = %v, want 2m", got)
	}
	for _, bad := range []string{"500ms", "soon"} {
		src := strings.Replace(secretRefGateway, "  wireguard {", "  secrets {\n    kubernetes {\n      refresh_interval = \""+bad+"\"\n    }\n  }\n\n  wireguard {", 1)
		_, diags := loadStr(t, src)
		if !strings.Contains(errorText(diags), "refresh_interval") {
			t.Errorf("refresh_interval %q: want error, got %q", bad, errorText(diags))
		}
	}
}

func TestSecretRefErrors(t *testing.T) {
	cases := []struct {
		name string
		body string
		want string
	}{
		{
			name: "unknown source",
			body: `credential "bearer_token" "x" {
  secret "vault" { name = "x" }
}`,
			want: "Unknown secret source",
		},
		{
			name: "two blocks",
			body: `credential "bearer_token" "x" {
  secret "kubernetes" { name = "a" }
  secret "kubernetes" { name = "b" }
}`,
			want: "Duplicate secret block",
		},
		{
			name: "missing name",
			body: `credential "bearer_token" "x" {
  secret "kubernetes" { key = "token" }
}`,
			want: "name",
		},
		{
			name: "bad name",
			body: `credential "bearer_token" "x" {
  secret "kubernetes" { name = "Not_Valid" }
}`,
			want: "Invalid secret name",
		},
		{
			name: "bad namespace",
			body: `credential "bearer_token" "x" {
  secret "kubernetes" {
    name      = "x"
    namespace = "a.b"
  }
}`,
			want: "Invalid secret namespace",
		},
		{
			name: "bad key",
			body: `credential "bearer_token" "x" {
  secret "kubernetes" {
    name = "x"
    key  = "a/b"
  }
}`,
			want: "Invalid secret key",
		},
		{
			name: "key on type without unnamed slot",
			body: `credential "mtls_credential" "x" {
  secret "kubernetes" {
    name = "x"
    key  = "cert"
  }
}`,
			want: "has no unnamed slot",
		},
		{
			name: "unknown slot in keys",
			body: `credential "mtls_credential" "x" {
  secret "kubernetes" {
    name = "x"
    keys = { chain = "ca.crt" }
  }
}`,
			want: `has no slot "chain"`,
		},
		{
			name: "oauth credential",
			body: `credential "github_oauth" "x" {
  secret "kubernetes" { name = "x" }
}`,
			want: "Invalid secret block",
		},
		{
			name: "tailscale credential",
			body: `credential "tailscale_auth" "x" {
  secret "kubernetes" { name = "x" }
}`,
			want: "Invalid secret block",
		},
		{
			name: "attribute instead of block",
			body: `credential "bearer_token" "x" {
  secret = "k8s:x/value"
}`,
			want: "secret",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, diags := loadStr(t, secretRefGateway+tc.body)
			if !diags.HasErrors() {
				t.Fatalf("want error containing %q, got none", tc.want)
			}
			if got := errorText(diags); !strings.Contains(got, tc.want) {
				t.Fatalf("want error containing %q, got:\n%s", tc.want, got)
			}
		})
	}
}

func TestSecretRefEmit(t *testing.T) {
	gw, diags := config.Load("testdata/feature_secrets.hcl")
	if diags.HasErrors() {
		t.Fatalf("load: %s", errorText(diags))
	}
	out, err := config.Emit(gw)
	if err != nil {
		t.Fatalf("emit: %v", err)
	}
	gw2, diags := config.LoadBytes(out, "emitted.hcl")
	if diags.HasErrors() {
		t.Fatalf("reload emitted:\n%s\n%s", out, errorText(diags))
	}
	if got := gw2.KubernetesSecretsRefresh(); got != 45*time.Second {
		t.Errorf("refresh after emit = %v, want 45s\n%s", got, out)
	}
}
