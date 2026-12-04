package endpoints

import (
	"github.com/hashicorp/hcl/v2/hclwrite"

	"github.com/denoland/clawpatrol/internal/config"
)

// NetEndpoint is the firewall for flows that no other endpoint claims:
// plain TCP and UDP the gateway relays to the address the agent dialed.
// It has no attributes. Rules attach to it with `endpoint = net.<name>`
// and list the flows they cover in `destinations`.
//
// A profile that reaches a `net` endpoint, through a `passthrough`
// credential, gets default deny: a relayed flow is dropped unless a
// `net` rule in the profile allows it. A profile with no `net` endpoint
// is not enforced. The
// relay_destinations floor still runs first, and DNS to the gateway is
// never filtered. Do not name a `net` endpoint `unknown`; that name
// belongs to endpoint "https" "unknown".
type NetEndpoint struct{}

func init() {
	config.Register(&config.Plugin{
		Kind:   config.KindEndpoint,
		Type:   "net",
		Family: config.NetFamily,
		New:    func() any { return &NetEndpoint{} },
		Build:  passthroughBuild,
		Emit:   func(any, string, *hclwrite.Body) {},
	})
}
