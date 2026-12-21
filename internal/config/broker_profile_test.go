package config_test

import (
	"strings"
	"testing"
)

func brokeredBearer(name, placeholder string) string {
	ph := ""
	if placeholder != "" {
		ph = "\n  placeholder = \"" + placeholder + "\""
	}
	return `
credential "bearer_token" "` + name + `" {
  endpoint = https.github` + ph + `
  secret "broker" {
    via  = webhook_broker.delegated
    name = "` + name + `"
  }
}
`
}

// A profile can bind several brokered credentials to one endpoint when
// each has its own placeholder.
func TestProfileBrokeredCredentialsPlaceholders(t *testing.T) {
	cases := []struct {
		name  string
		creds string
		prof  string
		want  []string
	}{
		{
			name:  "block placeholders",
			creds: brokeredBearer("one", "PH_one") + brokeredBearer("two", "PH_two"),
			prof:  `credentials = [bearer_token.one, bearer_token.two]`,
		},
		{
			name:  "profile placeholders",
			creds: brokeredBearer("one", "") + brokeredBearer("two", ""),
			prof: `credentials = [
    { placeholder = "PH_one", credential = bearer_token.one },
    { placeholder = "PH_two", credential = bearer_token.two },
  ]`,
		},
		{
			name:  "one without placeholder",
			creds: brokeredBearer("one", "PH_one") + brokeredBearer("two", ""),
			prof:  `credentials = [bearer_token.one, bearer_token.two]`,
			want:  []string{`binds brokered credential "two" to endpoint "github" without a placeholder`},
		},
		{
			name:  "same placeholder",
			creds: brokeredBearer("one", "PH_same") + brokeredBearer("two", "PH_same"),
			prof:  `credentials = [bearer_token.one, bearer_token.two]`,
			want:  []string{`binds brokered credentials "one" and "two" to endpoint "github" with the same placeholder`},
		},
		{
			name:  "one brokered needs no placeholder",
			creds: brokeredBearer("one", ""),
			prof:  `credentials = [bearer_token.one]`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			src := secretRefGateway + brokerTestBlock + tc.creds + "profile \"p\" {\n  " + tc.prof + "\n}\n"
			_, diags := loadStr(t, src)
			got := errorText(diags)
			if len(tc.want) == 0 {
				if diags.HasErrors() {
					t.Fatalf("unexpected errors: %s", got)
				}
				return
			}
			for _, w := range tc.want {
				if !strings.Contains(got, w) {
					t.Fatalf("errors = %q, want %q", got, w)
				}
			}
		})
	}
}
