package config_test

import (
	"strings"
	"testing"
)

func caFilesConfig(attrs string) string {
	return `
gateway {
  state_dir  = "/opt/clawpatrol"
  public_url = "https://gw.example.test"
` + attrs + `
  wireguard {
    subnet_cidr = "10.55.0.0/24"
  }
}
`
}

func TestCAFilesBothSet(t *testing.T) {
	gw, diags := loadStr(t, caFilesConfig(`
  ca_cert_file = "/etc/clawpatrol/ca/tls.crt"
  ca_key_file  = "/etc/clawpatrol/ca/tls.key"
`))
	if diags.HasErrors() {
		t.Fatalf("unexpected errors: %s", errorText(diags))
	}
	c, k := gw.CAFiles()
	if c != "/etc/clawpatrol/ca/tls.crt" || k != "/etc/clawpatrol/ca/tls.key" {
		t.Fatalf("CAFiles() = %q, %q", c, k)
	}
}

func TestCAFilesRequireBoth(t *testing.T) {
	for _, attr := range []string{
		`ca_cert_file = "/etc/clawpatrol/ca/tls.crt"`,
		`ca_key_file = "/etc/clawpatrol/ca/tls.key"`,
	} {
		_, diags := loadStr(t, caFilesConfig(attr))
		if !strings.Contains(errorText(diags), "Incomplete external CA") {
			t.Errorf("%s: want Incomplete external CA error, got %q", attr, errorText(diags))
		}
	}
}
