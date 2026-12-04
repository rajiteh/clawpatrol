// Package net is the `net` protocol-family facet: the firewall for
// relayed flows that no other endpoint claims. One match.Request is
// one flow. The gateway builds the request when it accepts the flow,
// so PrepareRequest is a no-op.
//
// CEL variables, as fields on `net`:
//
//   - proto: "tcp" or "udp".
//   - dst_ip: the destination address as a string.
//   - dst_port: the destination port.
//   - dst_host: the label of the flow. The SNI on a TLS splice, else
//     the most recent live DNS name of dst_ip. Empty if none.
//   - dst_hosts: every live DNS name of dst_ip.
package net

import (
	"reflect"

	"github.com/google/cel-go/cel"
	"github.com/google/cel-go/ext"

	"github.com/denoland/clawpatrol/internal/config/facet"
	"github.com/denoland/clawpatrol/internal/config/match"
)

// Fields is the CEL view of a flow, exposed as the `net` variable.
type Fields struct {
	Proto    string   `cel:"proto"`
	DstIP    string   `cel:"dst_ip"`
	DstPort  int      `cel:"dst_port"`
	DstHost  string   `cel:"dst_host"`
	DstHosts []string `cel:"dst_hosts"`
}

// Meta is the per-flow data the gateway puts on match.Request.Meta.
// Profile is reported, not exposed to CEL.
type Meta struct {
	Proto    string
	DstIP    string
	DstPort  uint16
	DstHost  string
	DstHosts []string
	Profile  string
}

// Facet is the `net` facet Runtime. Singleton.
type Facet struct{}

// Name reports the family identifier.
func (Facet) Name() string { return "net" }

// EndpointFamilies enumerates the endpoint families a `net` rule may
// attach to.
func (Facet) EndpointFamilies() []string { return []string{"net"} }

// Transport is empty: the gateway relays these flows itself.
func (Facet) Transport() string { return "" }

// HITLQueryLabel is unused: `net` rules cannot ask for approval.
func (Facet) HITLQueryLabel() string { return "Destination" }

// HostIsResource reports that the flow label names the destination.
func (Facet) HostIsResource() bool { return true }

// ReportFields declares the per-family columns of a flow event.
func (Facet) ReportFields() []facet.ReportFieldSpec {
	return []facet.ReportFieldSpec{
		{Name: "proto", Kind: facet.ReportString, Label: "Protocol"},
		{Name: "dst_ip", Kind: facet.ReportString, Label: "Destination IP"},
		{Name: "dst_port", Kind: facet.ReportInt, Label: "Destination port"},
		{Name: "dst_host", Kind: facet.ReportString, Label: "Destination host"},
		{Name: "dst_hosts", Kind: facet.ReportStringList, Label: "DNS names", DetailOnly: true},
		{Name: "profile", Kind: facet.ReportString, Label: "Profile", DetailOnly: true},
	}
}

// PrepareRequest is a no-op: the gateway sets req.Meta directly.
func (Facet) PrepareRequest(*match.Request) {}

// Report extracts the report fields from a request.
func (Facet) Report(req *match.Request) map[string]any {
	m, _ := req.Meta.(*Meta)
	if m == nil {
		return nil
	}
	return map[string]any{
		"proto":     m.Proto,
		"dst_ip":    m.DstIP,
		"dst_port":  int(m.DstPort),
		"dst_host":  m.DstHost,
		"dst_hosts": m.DstHosts,
		"profile":   m.Profile,
	}
}

func init() {
	facet.Register(Facet{})
}

// CELContrib declares the `net` variable. net.proto is lowercased;
// host names are lowercased by the gateway before they reach Meta.
func (Facet) CELContrib() facet.CELContrib {
	return facet.CELContrib{
		EnvOptions: []cel.EnvOption{
			ext.NativeTypes(
				reflect.TypeFor[Fields](),
				ext.ParseStructTags(true),
			),
			cel.Variable("net", cel.ObjectType("net.Fields")),
		},
		AddActivation:   addActivation,
		LowercasedPaths: []string{"net.proto"},
	}
}

// NewMatcher compiles a CEL condition into a Matcher.
func (f Facet) NewMatcher(condition string) (match.Matcher, error) {
	m, _, err := facet.Compose(f.Name(), condition)
	return m, err
}

func addActivation(req *match.Request, act map[string]any) bool {
	if req == nil {
		return false
	}
	meta, _ := req.Meta.(*Meta)
	if meta == nil {
		return false
	}
	hosts := meta.DstHosts
	if hosts == nil {
		hosts = []string{}
	}
	act["net"] = &Fields{
		Proto:    meta.Proto,
		DstIP:    meta.DstIP,
		DstPort:  int(meta.DstPort),
		DstHost:  meta.DstHost,
		DstHosts: hosts,
	}
	return true
}
