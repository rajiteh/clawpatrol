package config_test

import (
	"strings"
	"testing"

	"github.com/denoland/clawpatrol/internal/config"
)

const gateTestPrefix = `gateway {
  state_dir  = "/opt/clawpatrol"
  public_url = "https://gw.example.test"
  wireguard { subnet_cidr = "10.55.0.0/24" }
}
`

func loadDiags(t *testing.T, src string) string {
	t.Helper()
	_, diags := config.LoadBytes([]byte(gateTestPrefix+src), "in.hcl")
	if !diags.HasErrors() {
		return ""
	}
	return diags.Error()
}

func TestProfileInlinePlaceholderOnUniqueBinding(t *testing.T) {
	cases := []struct {
		name, src, wantErr string
	}{
		{
			name: "placeholder on unique binding is accepted",
			src: `
endpoint "https" "ep" { hosts = ["api.github.com"] }
credential "github_oauth" "gh" { endpoint = https.ep }
profile "p" { credentials = [{ credential = github_oauth.gh, placeholder = "ghp_clawpatrol_placeholder_do_not_use" }] }
`,
		},
		{
			name: "other inline field on unique binding is still refused",
			src: `
endpoint "postgres" "db" { host = "db.example.com:5432" }
credential "postgres_credential" "pg" { endpoint = postgres.db }
profile "p" { credentials = [{ credential = postgres_credential.pg, user = "ro" }] }
`,
			wantErr: "unique endpoint binding",
		},
		{
			name: "equal placeholders at one endpoint are still refused",
			src: `
endpoint "https" "ep" { hosts = ["x.example.com"] }
credential "bearer_token" "a" { endpoint = https.ep }
credential "bearer_token" "b" { endpoint = https.ep }
profile "p" {
  credentials = [
    { credential = bearer_token.a, placeholder = "PH" },
    { credential = bearer_token.b, placeholder = "PH" },
  ]
}
`,
			wantErr: "duplicate dispatch constraint",
		},
		{
			name: "placeholder on a type without the placeholder disambiguator is refused",
			src: `
endpoint "postgres" "db" { host = "db.example.com:5432" }
credential "postgres_credential" "pg" { endpoint = postgres.db }
profile "p" { credentials = [{ credential = postgres_credential.pg, placeholder = "PH" }] }
`,
			wantErr: "is not a disambiguator",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := loadDiags(t, tc.src)
			if tc.wantErr == "" && got != "" {
				t.Fatalf("unexpected error: %s", got)
			}
			if tc.wantErr != "" && !strings.Contains(got, tc.wantErr) {
				t.Fatalf("error = %q, want it to contain %q", got, tc.wantErr)
			}
		})
	}
}
