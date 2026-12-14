package config_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/hashicorp/hcl/v2"

	"github.com/denoland/clawpatrol/internal/config"
	_ "github.com/denoland/clawpatrol/internal/config/plugins/brokers"
)

// slotTestCred declares the slots in its type label for slot rule tests.
type slotTestCred struct{ slots []string }

func (c *slotTestCred) SecretSlots() []config.SecretSlot {
	out := make([]config.SecretSlot, 0, len(c.slots))
	for _, s := range c.slots {
		out = append(out, config.SecretSlot{Name: s, Label: s})
	}
	return out
}

func registerSlotTestCred(typ string, slots []string) {
	config.Register(&config.Plugin{
		Kind: config.KindCredential,
		Type: typ,
		New:  func() any { return &slotTestCred{slots: slots} },
		Build: func(d any, _ string, _ *config.BuildCtx) (any, hcl.Diagnostics) {
			return d, nil
		},
	})
}

func init() {
	registerSlotTestCred("broker_test_abc", []string{"", "a", "b"})
	registerSlotTestCred("broker_test_badslot", []string{"", "Bad-Slot"})
	many := make([]string, 17)
	for i := range many {
		many[i] = fmt.Sprintf("s%d", i)
	}
	registerSlotTestCred("broker_test_many", many)
}

const brokerTestBlock = `
broker "webhook_broker" "agentcore" {
  url = "https://broker.example.test/v1/grant"
}
`

func allowBrokerTestTypes(t *testing.T, types ...string) {
	t.Helper()
	for _, typ := range types {
		config.BrokeredCredentialTypes[typ] = true
	}
	t.Cleanup(func() {
		for _, typ := range types {
			delete(config.BrokeredCredentialTypes, typ)
		}
	})
}

func brokeredCred(typ string) string {
	return fmt.Sprintf(`credential %q "x" {
  endpoint = https.github
  secret "broker" {
    via  = webhook_broker.agentcore
    name = "conn"
  }
}`, typ)
}

func TestBrokerSecretSlotRules(t *testing.T) {
	allowBrokerTestTypes(t, "broker_test_abc", "broker_test_badslot", "broker_test_many")
	cases := []struct {
		typ  string
		want string
	}{
		{"broker_test_abc", ""},
		{"broker_test_badslot", `Slot "Bad-Slot" cannot be a broker extras key`},
		{"broker_test_many", "declares 17 slots"},
	}
	for _, tc := range cases {
		t.Run(tc.typ, func(t *testing.T) {
			_, diags := loadStr(t, secretRefGateway+brokerTestBlock+brokeredCred(tc.typ))
			got := errorText(diags)
			if tc.want == "" {
				if diags.HasErrors() {
					t.Fatalf("unexpected errors: %s", got)
				}
				return
			}
			if !strings.Contains(got, tc.want) {
				t.Fatalf("errors = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestBrokerSlots(t *testing.T) {
	gw, diags := loadStr(t, secretRefGateway+brokerTestBlock+brokeredCred("github_oauth"))
	if diags.HasErrors() {
		t.Fatalf("unexpected errors: %s", errorText(diags))
	}
	ent := gw.Policy.Credentials["x"]
	if got := config.BrokerSlots(ent.Body); len(got) != 1 || got[0] != "" {
		t.Fatalf("github_oauth slots = %q, want the unnamed slot only", got)
	}
	ref := ent.Framework.Secret
	if !ref.IsBroker() || ref.Via != "agentcore" || ref.Name != "conn" {
		t.Fatalf("ref = %+v", ref)
	}
	cp, err := config.Compile(gw)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	if b := cp.BrokersByName["agentcore"]; b == nil || b.Type != "webhook_broker" || len(cp.Brokers) != 1 {
		t.Fatalf("compiled brokers = %+v", cp.Brokers)
	}
}

func TestBrokerSecretEmit(t *testing.T) {
	gw, diags := loadStr(t, secretRefGateway+brokerTestBlock+brokeredCred("bearer_token"))
	if diags.HasErrors() {
		t.Fatalf("unexpected errors: %s", errorText(diags))
	}
	out, err := config.Emit(gw)
	if err != nil {
		t.Fatalf("emit: %v", err)
	}
	for _, want := range []string{`secret "broker" {`, "via  = webhook_broker.agentcore", `name = "conn"`, `broker "webhook_broker" "agentcore" {`} {
		if !strings.Contains(string(out), want) {
			t.Errorf("emitted HCL has no %q:\n%s", want, out)
		}
	}
}

func brokeredCredNamed(typ, name string) string {
	return fmt.Sprintf(`credential %q %q {
  endpoint = https.github
  secret "broker" {
    via  = webhook_broker.agentcore
    name = "conn"
  }
}
`, typ, name)
}

// Credentials that read one secret of one broker declare the same slots.
func TestBrokerSecretSameSlots(t *testing.T) {
	allowBrokerTestTypes(t, "broker_test_abc")
	_, diags := loadStr(t, secretRefGateway+brokerTestBlock+
		brokeredCredNamed("bearer_token", "one")+brokeredCredNamed("bearer_token", "two"))
	if diags.HasErrors() {
		t.Fatalf("same slots: unexpected errors: %s", errorText(diags))
	}
	_, diags = loadStr(t, secretRefGateway+brokerTestBlock+
		brokeredCredNamed("bearer_token", "one")+brokeredCredNamed("broker_test_abc", "two"))
	want := `Brokered credentials "one" and "two" read secret "conn" with different slots`
	if got := errorText(diags); !strings.Contains(got, want) || !strings.Contains(got, "[(unnamed), a, b]") {
		t.Fatalf("errors = %q, want %q with the slot lists", got, want)
	}
}
