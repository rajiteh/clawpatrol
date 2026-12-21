package config

import (
	"strings"
	"testing"
)

func TestValidateAuditLog(t *testing.T) {
	valid := []*AuditLogBlock{
		nil,
		{},
		{Path: "/var/log/clawpatrol/audit.jsonl", IncludeBodies: true, QueueSize: 100},
	}
	for _, a := range valid {
		if d := validateAuditLog(a); d.HasErrors() {
			t.Errorf("validateAuditLog(%+v) = %v, want no errors", a, d)
		}
	}
	invalid := []*AuditLogBlock{
		{QueueSize: -1},
	}
	for _, a := range invalid {
		if d := validateAuditLog(a); !d.HasErrors() {
			t.Errorf("validateAuditLog(%+v) = no errors, want an error", a)
		}
	}
}

func TestAuditLogLoadAndEmit(t *testing.T) {
	src := `gateway {
  public_url = "https://gateway.example.com"
  wireguard {
    subnet_cidr = "10.55.0.0/24"
  }
  audit_log {
    path            = "/var/log/clawpatrol/audit.jsonl"
    include_headers = true
    queue_size      = 1024
  }
}
`
	gw, diags := LoadBytes([]byte(src), "gateway.hcl")
	if diags.HasErrors() {
		t.Fatalf("LoadBytes: %v", diags)
	}
	a := gw.AuditLog()
	if a == nil || a.Path != "/var/log/clawpatrol/audit.jsonl" || !a.IncludeHeaders || a.IncludeBodies || a.QueueSize != 1024 {
		t.Fatalf("AuditLog() = %+v", a)
	}
	out, err := Emit(gw)
	if err != nil {
		t.Fatalf("Emit: %v", err)
	}
	for _, want := range []string{"audit_log {", `path            = "/var/log/clawpatrol/audit.jsonl"`, "include_headers = true", "queue_size      = 1024"} {
		if !strings.Contains(string(out), want) {
			t.Errorf("emitted HCL missing %q:\n%s", want, out)
		}
	}

	// An empty block selects stdout.
	gw, diags = LoadBytes([]byte(strings.Replace(src, "path            = \"/var/log/clawpatrol/audit.jsonl\"\n", "", 1)), "gateway.hcl")
	if diags.HasErrors() || gw.AuditLog() == nil || gw.AuditLog().Path != "" {
		t.Fatalf("empty audit_log: %v %+v", diags, gw.AuditLog())
	}
}
