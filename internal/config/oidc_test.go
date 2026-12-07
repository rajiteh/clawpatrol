package config

import (
	"reflect"
	"strings"
	"testing"
)

func loadOIDC(t *testing.T, gatewayBody string) (*Gateway, string) {
	t.Helper()
	gw, diags := LoadBytes([]byte("gateway {\n"+gatewayBody+"\n}\n"), "oidc.hcl")
	if diags.HasErrors() {
		return nil, diags.Error()
	}
	return gw, ""
}

const oidcTestBase = `
  state_dir  = "/opt/clawpatrol"
  wireguard {
    subnet_cidr = "10.55.0.0/24"
    endpoint    = "gw.example.test:51820"
  }
`

func TestOIDCAbsent(t *testing.T) {
	gw, err := loadOIDC(t, oidcTestBase+`public_url = "https://gw.example.test"`)
	if err != "" {
		t.Fatalf("load: %s", err)
	}
	if gw.OIDC() != nil {
		t.Fatal("OIDC() != nil without a block")
	}
}

func TestOIDCValidBlockDefaults(t *testing.T) {
	t.Setenv(OIDCClientSecretEnv, "")
	gw, err := loadOIDC(t, oidcTestBase+`
  public_url = "https://gw.example.test"
  oidc {
    issuer         = "https://idp.example.test"
    client_id      = "clawpatrol"
    allowed_groups = ["ops"]
  }`)
	if err != "" {
		t.Fatalf("load: %s", err)
	}
	o := gw.OIDC()
	if o == nil {
		t.Fatal("OIDC() = nil")
	}
	if got := o.ResolvedScopes(); !reflect.DeepEqual(got, []string{"openid", "email", "profile"}) {
		t.Errorf("ResolvedScopes() = %v", got)
	}
	if got := o.ResolvedGroupsClaim(); got != "groups" {
		t.Errorf("ResolvedGroupsClaim() = %q", got)
	}
	if got := o.ResolvedClientSecret(); got != "" {
		t.Errorf("ResolvedClientSecret() = %q, want empty (public client)", got)
	}
}

func TestOIDCScopesAlwaysIncludeOpenID(t *testing.T) {
	o := &OIDCBlock{Scopes: []string{"email", "groups", "openid"}}
	if got := o.ResolvedScopes(); !reflect.DeepEqual(got, []string{"openid", "email", "groups"}) {
		t.Fatalf("ResolvedScopes() = %v", got)
	}
}

func TestOIDCClientSecretEnvFallback(t *testing.T) {
	t.Setenv(OIDCClientSecretEnv, "from-env")
	if got := (&OIDCBlock{}).ResolvedClientSecret(); got != "from-env" {
		t.Fatalf("ResolvedClientSecret() = %q, want env value", got)
	}
	if got := (&OIDCBlock{ClientSecret: "inline"}).ResolvedClientSecret(); got != "inline" {
		t.Fatalf("ResolvedClientSecret() = %q, want inline value", got)
	}
}

func TestOIDCValidationErrors(t *testing.T) {
	cases := []struct {
		name string
		body string
		want string
	}{
		{
			name: "missing allowed_groups entries",
			body: `public_url = "https://gw.example.test"
  oidc {
    issuer         = "https://idp.example.test"
    client_id      = "c"
    allowed_groups = []
  }`,
			want: "Missing oidc.allowed_groups",
		},
		{
			name: "empty group entry",
			body: `public_url = "https://gw.example.test"
  oidc {
    issuer         = "https://idp.example.test"
    client_id      = "c"
    allowed_groups = ["ops", " "]
  }`,
			want: "Invalid oidc.allowed_groups entry",
		},
		{
			name: "http issuer off loopback",
			body: `public_url = "https://gw.example.test"
  oidc {
    issuer         = "http://idp.example.test"
    client_id      = "c"
    allowed_groups = ["ops"]
  }`,
			want: "Invalid oidc.issuer",
		},
		{
			name: "empty client_id",
			body: `public_url = "https://gw.example.test"
  oidc {
    issuer         = "https://idp.example.test"
    client_id      = ""
    allowed_groups = ["ops"]
  }`,
			want: "Missing oidc.client_id",
		},
		{
			name: "no public_url",
			body: `oidc {
    issuer         = "https://idp.example.test"
    client_id      = "c"
    allowed_groups = ["ops"]
  }`,
			want: "oidc requires public_url",
		},
		{
			name: "funnel does not stand in for public_url",
			body: `tailscale {
    funnel = true
  }
  oidc {
    issuer         = "https://idp.example.test"
    client_id      = "c"
    allowed_groups = ["ops"]
  }`,
			want: "oidc requires public_url",
		},
		{
			name: "public_url without scheme",
			body: `public_url = "gw.example.test"
  oidc {
    issuer         = "https://idp.example.test"
    client_id      = "c"
    allowed_groups = ["ops"]
  }`,
			want: "Invalid public_url for oidc",
		},
		{
			name: "public_url with other scheme",
			body: `public_url = "ftp://gw.example.test"
  oidc {
    issuer         = "https://idp.example.test"
    client_id      = "c"
    allowed_groups = ["ops"]
  }`,
			want: "Invalid public_url for oidc",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := loadOIDC(t, oidcTestBase+tc.body)
			if !strings.Contains(err, tc.want) {
				t.Fatalf("error = %q, want it to contain %q", err, tc.want)
			}
		})
	}
}

func TestOIDCHTTPIssuerAllowedOnLoopback(t *testing.T) {
	for _, issuer := range []string{"http://localhost:8081/realms/x", "http://127.0.0.1:5556"} {
		if err := validateOIDCIssuer(issuer); err != nil {
			t.Errorf("validateOIDCIssuer(%q) = %v, want nil", issuer, err)
		}
	}
}

func TestOIDCEmitRoundTrip(t *testing.T) {
	gw, err := loadOIDC(t, oidcTestBase+`
  public_url = "https://gw.example.test"
  oidc {
    issuer         = "https://idp.example.test"
    client_id      = "clawpatrol"
    client_secret  = "{{secret:OIDC_SECRET}}"
    scopes         = ["openid", "groups"]
    groups_claim   = "roles"
    allowed_groups = ["ops", "admins"]
  }`)
	if err != "" {
		t.Fatalf("load: %s", err)
	}
	emitted, eerr := Emit(gw)
	if eerr != nil {
		t.Fatalf("emit: %v", eerr)
	}
	gw2, diags := LoadBytes(emitted, "emitted.hcl")
	if diags.HasErrors() {
		t.Fatalf("re-load emitted bytes:\n%s\n%v", emitted, diags)
	}
	if !reflect.DeepEqual(gw.OIDC(), gw2.OIDC()) {
		t.Fatalf("oidc block changed in round trip:\n got %+v\nwant %+v\n%s", gw2.OIDC(), gw.OIDC(), emitted)
	}
	want, _ := gw.Dump()
	got, _ := gw2.Dump()
	if string(want) != string(got) || !strings.Contains(string(got), `"allowed_groups"`) {
		t.Fatalf("dump mismatch:\n%s\nvs\n%s", want, got)
	}
}
