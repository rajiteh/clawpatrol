package config_test

import (
	"strings"
	"testing"
	"time"

	"github.com/denoland/clawpatrol/internal/config"
)

func TestCompileFlowNameTTL(t *testing.T) {
	cp, err := loadCompile(t, `profile "default" { credentials = [] }`)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	if cp.FlowNameTTL != config.DefaultFlowNameTTL {
		t.Fatalf("default FlowNameTTL = %s, want %s", cp.FlowNameTTL, config.DefaultFlowNameTTL)
	}
	cp, err = loadCompile(t, `
defaults { flow_name_ttl = "90s" }
profile "default" { credentials = [] }
`)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	if cp.FlowNameTTL != 90*time.Second {
		t.Fatalf("FlowNameTTL = %s, want 90s", cp.FlowNameTTL)
	}
	for _, bad := range []string{"ten minutes", "-1m"} {
		_, err := loadCompile(t, `
defaults { flow_name_ttl = "`+bad+`" }
profile "default" { credentials = [] }
`)
		if err == nil || !strings.Contains(err.Error(), "flow_name_ttl") {
			t.Fatalf("flow_name_ttl %q: err = %v, want a flow_name_ttl error", bad, err)
		}
	}
}
