package config_test

import (
	"strings"
	"testing"

	"github.com/denoland/clawpatrol/internal/config"
)

const isolationEnrollBlock = `
enrollment "kubernetes_token_review" "agents" {
  audience = "clawpatrol"
  match {
    namespace       = "agents"
    service_account = "agent-runner"
    profiles        = ["default"]
  }
}

profile "default" { credentials = [] }
`

// isolationConfig returns a WireGuard gateway with an enrollment block and
// the given extra lines in the gateway block.
func isolationConfig(gatewayLines string) string {
	return `gateway {
  state_dir = "/opt/clawpatrol"
` + gatewayLines + `
  wireguard {
    subnet_cidr = "10.55.0.0/24"
    endpoint    = "clawpatrol-wg.clawpatrol.svc:51820"
  }
}
` + isolationEnrollBlock
}

func TestDashboardIsolationDefaultsOff(t *testing.T) {
	gw, diags := config.LoadBytes([]byte(isolationConfig(`  dashboard_listen = "0.0.0.0:8080"`)), "k8s.hcl")
	if diags.HasErrors() {
		t.Fatalf("diagnostics: %v", diags)
	}
	if gw.DashboardDenyEnrolledPeers() {
		t.Fatal("dashboard_deny_enrolled_peers defaults to true, want false")
	}
	if got := gw.EnrollmentListen(); got != "" {
		t.Fatalf("enrollment_listen = %q, want empty", got)
	}
	dump, err := gw.Dump()
	if err != nil {
		t.Fatal(err)
	}
	emitted, err := config.Emit(gw)
	if err != nil {
		t.Fatal(err)
	}
	for _, out := range []string{string(dump), string(emitted)} {
		if strings.Contains(out, "dashboard_deny_enrolled_peers") || strings.Contains(out, "enrollment_listen") {
			t.Fatalf("unset settings appear in output:\n%s", out)
		}
	}
	var nilGW *config.Gateway
	if nilGW.DashboardDenyEnrolledPeers() || nilGW.EnrollmentListen() != "" {
		t.Fatal("nil gateway must report both settings off")
	}
}

func TestDashboardIsolationParseAndEmit(t *testing.T) {
	src := isolationConfig(`  dashboard_listen = "127.0.0.1:8080"
  enrollment_listen = "0.0.0.0:8081"
  dashboard_deny_enrolled_peers = true`)
	gw, diags := config.LoadBytes([]byte(src), "k8s.hcl")
	if diags.HasErrors() {
		t.Fatalf("diagnostics: %v", diags)
	}
	if !gw.DashboardDenyEnrolledPeers() {
		t.Fatal("dashboard_deny_enrolled_peers = false, want true")
	}
	if got := gw.EnrollmentListen(); got != "0.0.0.0:8081" {
		t.Fatalf("enrollment_listen = %q", got)
	}
	if _, err := config.Compile(gw); err != nil {
		t.Fatalf("compile: %v", err)
	}
	dump, err := gw.Dump()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"dashboard_deny_enrolled_peers": true`, `"enrollment_listen": "0.0.0.0:8081"`} {
		if !strings.Contains(string(dump), want) {
			t.Fatalf("dump missing %s:\n%s", want, dump)
		}
	}
	emitted, err := config.Emit(gw)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"dashboard_deny_enrolled_peers = true", `enrollment_listen             = "0.0.0.0:8081"`} {
		if !strings.Contains(string(emitted), want) {
			t.Fatalf("emit missing %s:\n%s", want, emitted)
		}
	}
}

func TestEnrollmentListenValidation(t *testing.T) {
	cases := []struct {
		name  string
		lines string
		want  string // "" means the config must load without errors
	}{
		{
			name:  "loopback dashboard with routable enrollment_listen",
			lines: `  dashboard_listen = "127.0.0.1:8080"` + "\n" + `  enrollment_listen = "0.0.0.0:8081"`,
		},
		{
			name:  "unset dashboard with routable enrollment_listen",
			lines: `  enrollment_listen = "0.0.0.0:8081"`,
		},
		{
			name:  "routable dashboard and enrollment_listen",
			lines: `  dashboard_listen = "0.0.0.0:8080"` + "\n" + `  enrollment_listen = "0.0.0.0:8081"`,
		},
		{
			name:  "loopback enrollment_listen",
			lines: `  dashboard_listen = "0.0.0.0:8080"` + "\n" + `  enrollment_listen = "127.0.0.1:8081"`,
			want:  "`enrollment_listen` \"127.0.0.1:8081\" is loopback-only",
		},
		{
			name:  "localhost enrollment_listen",
			lines: `  enrollment_listen = "localhost:8081"`,
			want:  "enrollment requires a routable enrollment_listen",
		},
		{
			name:  "out-of-range enrollment_listen port",
			lines: `  enrollment_listen = "0.0.0.0:99999"`,
			want:  "has no valid port",
		},
		{
			name:  "named enrollment_listen port",
			lines: `  enrollment_listen = "0.0.0.0:http"`,
			want:  "has no valid port",
		},
		{
			name:  "malformed enrollment_listen",
			lines: `  enrollment_listen = "8081"`,
			want:  "Invalid enrollment_listen",
		},
		{
			name:  "enrollment_listen equals dashboard_listen",
			lines: `  dashboard_listen = "0.0.0.0:8080"` + "\n" + `  enrollment_listen = "0.0.0.0:8080"`,
			want:  "overlaps dashboard_listen",
		},
		{
			name:  "enrollment_listen wildcard on the dashboard_listen port",
			lines: `  dashboard_listen = "127.0.0.1:8080"` + "\n" + `  enrollment_listen = "0.0.0.0:8080"`,
			want:  "overlaps dashboard_listen",
		},
		{
			name:  "unset enrollment_listen keeps the dashboard_listen rule",
			lines: `  dashboard_listen = "127.0.0.1:8080"`,
			want:  "enrollment requires a routable dashboard_listen",
		},
		{
			name:  "unset enrollment_listen and dashboard_listen",
			lines: "",
			want:  "`dashboard_listen` is not set",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, diags := config.LoadBytes([]byte(isolationConfig(tc.lines)), "k8s.hcl")
			if tc.want == "" {
				if diags.HasErrors() {
					t.Fatalf("diagnostics: %v", diags)
				}
				return
			}
			if !diags.HasErrors() {
				t.Fatalf("expected diagnostics containing %q", tc.want)
			}
			for _, d := range diags {
				if strings.Contains(d.Summary, tc.want) || strings.Contains(d.Detail, tc.want) {
					return
				}
			}
			t.Fatalf("diagnostics = %v, want %q", diags, tc.want)
		})
	}
}

// Without an enrollment block, a loopback enrollment_listen is only a
// format question: nothing registers there.
func TestEnrollmentListenWithoutEnrollment(t *testing.T) {
	src := `gateway {
  state_dir = "/opt/clawpatrol"
  dashboard_listen = "127.0.0.1:8080"
  enrollment_listen = "127.0.0.1:8081"
  wireguard {
    subnet_cidr = "10.55.0.0/24"
    endpoint    = "gw.example.com:51820"
  }
}
`
	if _, diags := config.LoadBytes([]byte(src), "gw.hcl"); diags.HasErrors() {
		t.Fatalf("diagnostics: %v", diags)
	}
}
