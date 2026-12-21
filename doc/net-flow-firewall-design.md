# Network flow firewall

Status: design, ready for implementation. Base: `upstream/main` (`0e6674c`).

## Problem

The gateway relays any TCP or UDP flow that no endpoint claims. It checks
only the `relay_destinations` floor (`relay_dest.go`). An operator cannot
say "this profile may reach `api.github.com:443` and nothing else".

## Summary

- A new endpoint type, `net`, holds firewall rules for flows that no other
  endpoint claims.
- A profile that reaches a `net` endpoint gets an allowlist model. A flow
  with no matching allow rule is denied. A profile with no `net` endpoint
  is not enforced.
- Rules are ordinary `rule` blocks. A new `destinations` attribute lists
  hosts, wildcards and CIDRs.
- Profiles claim `net` endpoints through `credential "passthrough"`, the
  existing path for credential-less endpoints (#621).
- Host names come from the gateway DNS answers. DNS queries are never
  filtered by name or type. A query the gateway relays to a resolver the
  agent chose is a UDP flow to that resolver on port 53, and the `net`
  rules decide it.

## Settled decisions

| Topic | Decision |
|---|---|
| Opt-in | Per profile: a profile that reaches a `net` endpoint. No new `defaults` switch. |
| Default | Deny, for a profile that reaches a `net` endpoint. A profile with none is not enforced. |
| Rule shape | `rule` block with `destinations`, plus the existing attributes. |
| Profile scoping | Through `passthrough` credentials. No `profile.endpoints` (rejected in #620). No `agent.profile` variable. |
| Name labels | One global cache keyed by IP. |
| DNS | Queries are never filtered by name or type. Answers are read to build labels. A relay to a resolver the agent chose is a flow to `udp://<resolver>:53`, and the `net` rules decide it. |
| ICMP | Out of v1. The prefix `icmp://` is reserved. |
| Base branch | `upstream/main`. |

## Configuration

```hcl
endpoint "net" "base"  {}
endpoint "net" "ci"    {}
endpoint "net" "guard" {}

rule "base-allow" {
  endpoint     = net.base
  verdict      = "allow"
  destinations = ["api.github.com:443", "*.pypi.org:443", "udp://pool.ntp.org:123"]
}

rule "ci-allow" {
  endpoint     = net.ci
  verdict      = "allow"
  destinations = ["registry.internal.example:8443", "10.20.0.0/16:5432"]
}

rule "no-payments" {
  endpoint     = net.ci
  verdict      = "deny"
  destinations = ["10.20.5.0/24"]
  reason       = "payments subnet"
}

rule "no-badsite" {
  endpoint     = net.guard
  verdict      = "deny"
  destinations = ["*.badsite.example:9090"]
  reason       = "badsite on 9090"
}

credential "passthrough" "net-ci" { endpoints = [net.base, net.ci, net.guard] }

profile "ci" { credentials = [bearer_token.github, passthrough.net-ci] }
```

A new optional `defaults.flow_name_ttl` (duration, default `10m`) sets how
long a DNS label outlives the answer TTL.

### `destinations` entry grammar

```
[proto://]<host | *.suffix | cidr>[:<ports>]
```

- `proto`: `tcp` (default) or `udp`. `icmp` is reserved and fails compile
  with "icmp is not relayed".
- `host`: an exact name. `*.suffix` follows `hostmatch` wildcard rules.
  Names are case-insensitive.
- `cidr`: an IPv4 or IPv6 prefix in masked form, as in `relay_allow_cidrs`.
  An IPv6 entry with a port is written `[2001:db8::/32]:443`.
- `ports`: one port, a range (`8000-9000`), or a comma list. Omitted means
  any port.

A flow matches a rule when it matches any entry. A host entry matches when
any live name of the destination IP matches (see Name labels). A CIDR entry
matches the destination IP. If the rule also has a `condition`, both must
hold.

### CEL variables for `condition`

`net.proto` (`tcp` or `udp`), `net.dst_ip` (string), `net.dst_port` (int),
`net.dst_host` (most recent live name, or the SNI on port 443; empty if
none), `net.dst_hosts` (list of all live names). No new CEL functions in v1.

## Semantics

1. **Claimed flows are unchanged.** Flows to a declared endpoint (https
   hosts, ssh, postgres, k8s, VIPs, direct-IP bindings) go to that endpoint.
   The `net` rules run only for the fall-through relay traffic.
2. **Floor first.** `relay_destinations` and `relay_allow_cidrs` run before
   the `net` rules. No rule can override them.
3. **Per-peer policy.** A peer's rules are the union of the rules of every
   `net` endpoint in its profile (`profileHasEndpoint`). A config that
   declares no profiles gives every peer all `net` endpoints. A profile with
   no `net` endpoint is not enforced. The reserved empty profile and a
   profile name the policy does not declare serve nothing, so they are
   enforced with no rules. Log at load which profiles have none.
4. **Evaluation order.** Higher `priority` first. At equal priority, a deny
   beats an allow. No match means deny. This tie-break applies only to
   `net`.
5. **A rule with no `destinations` and no `condition` matches every flow.**
   `rule "open" { endpoint = net.open, verdict = "allow" }` gives open
   egress on purpose.
6. **`unknown_host`.** With `passthrough`, the SNI splice runs the `net`
   rules first, with the SNI as `dst_host`. `inspect` and `deny` keep their
   meaning after that check.
7. **Always allowed:** DNS to the gateway, the dashboard port, the internal
   hostname, and flows to the gateway's own address.
8. **Verdicts.** `allow` and `deny` only. `approve` on a `net` rule fails
   compile in v1.

### Denial behavior in v1

- TCP: the gateway closes the accepted connection.
- UDP: the gateway closes the flow without a reply. The gVisor forwarder
  creates one connection per flow, so the decision is per flow and needs no
  per-datagram cache. The existing `udpRefuse` hook receives only the
  port, so an ICMP unreachable for a denied UDP flow needs a signature
  change. That is a follow-up.
- Every denial emits an event (see Events).

## Name labels from DNS

The gateway answers A and AAAA itself. `synthIPResponse` in
`cmd/clawpatrol/dnsvip/dnsvip.go` resolves the name with the gateway
resolver and builds the answer, so the name-to-IP pairs are exact and the
same for every peer.

- Add a global, goroutine-safe cache in the `dnsvip` package:
  `Record(name string, ips []netip.Addr, ttl uint32)` and
  `Names(ip netip.Addr) []string`.
- `synthIPResponse` calls `Record` for every A and AAAA answer. VIP answers
  are not recorded.
- Names are lowercased, without the trailing dot.
- An entry lives for `ttl + flow_name_ttl`. Bound the cache (for example
  65536 IPs, 8 names per IP). Evict the oldest first. Run a periodic sweep.
- `dnsvip` does not learn which peer asked. No signature change is needed.
- On port 443 the SNI is the authoritative name. For other ports the label
  is the cache entry. A flow with no entry has an empty `dst_host`. It can
  still match a CIDR entry.
- On port 443 the SNI names the dialed host, and the rules run on each
  address the SNI resolves to.

Limits:

- Two names on one IP share a label set. An allow for one name allows the
  other on non-TLS ports.
- DoH and DoT to a public resolver produce no labels. Those flows need a
  CIDR entry.
- A client that caches an address past `ttl + flow_name_ttl` fails closed.

## DNS relay fix (separate change)

For record types other than A, AAAA, HTTPS and SVCB, `relayUpstream`
(`dnsvip.go`) sends the query to the `dstIP:53` the agent chose. The
UDP/53 and TCP/53 dispatch cases return before any `relayDestOK` call.
Add a resolver check hook to the allocator, set by the gateway to
`relayDestOK`, and call it before `relayUpstream`. On refusal, answer
SERVFAIL. Ship this first, on its own. It also fixes a gap on `main` today.

## Enforcement points

One function, `g.netFlowDecision(peer, proto, dstIP, dstPort, sni)`, returns
the verdict, the rule name and the reason. Call it from every path that
relays a flow no endpoint claimed. Find them with:

```
grep -n 'relayDestOK(\|dialRelayHost(\|relayUDP(\|relayUDPDatagrams(' cmd/clawpatrol/*.go
```

Known sites on `upstream/main`:

- WireGuard TCP: `wgRelay` (`main.go:4477`), after `relayDestOK`.
- WireGuard UDP: the `udpRelay` case in `udpDispatch` (`main.go:4084`) and
  `relayUDP` (`wireguard.go:596`).
- SNI splice: `splice` (`main.go:2541`).
- tsnet: the TCP catch-all near `main.go:4302` and the UDP catch-all in
  `tailscale.go` (lines 297 to 404).
- Per-process `run` daemon: `daemon_session_linux.go` (lines 201 to 258).
  The child's own stack and the datagram relay need the same check. The
  implementer must read this path first, because the relay runs in the
  child.

If a site cannot call the gateway policy (for example the child side of the
daemon), state that in the PR and enforce on the gateway side of the
transport.

## Events and dashboard

- Keep `Mode: "relay"` (and `"splice"`). Set `Action` to `allow` or `deny`.
- Put the rule name and reason in `Reason`. For a default deny, use "no
  matching allow rule".
- Add an optional `dst_host` field to the event, with the label used.
- Show `net` rules in the existing rules listing. `collectRuleSummaries`
  already walks profile endpoints.

## Compile and validation

- New endpoint plugin `net` (`internal/config/plugins/endpoints/net.go`)
  with an empty body. No `hosts`.
- New facet `net` under `internal/config/plugins/facets/net`.
  `EndpointFamilies` is `["net"]`. `Transport` is empty. The matcher
  compiles `condition` over the variables above. An empty condition matches
  everything.
- `destinations` is a new optional attribute on the rule block. Compile
  rejects it on non-`net` endpoints. `validateUnknownInspect` is the
  precedent for a family-specific attribute check.
- Reject: `approve` on `net` rules, `credential` pins on `net` rules,
  credentials other than `passthrough` bound to a `net` endpoint, and
  entries that do not parse. Errors name the rule and the entry.
- Verify that a `passthrough` credential may bind a `net` endpoint. If
  compile checks credential and endpoint types, allow it.
- Build the per-profile merged rule list at compile time, sorted by the
  order in the Semantics section.
- Regenerate the config reference (`go run ./internal/tools/docgen`).
  `TestGeneratedDocIsFresh` fails if the doc is stale.

## Tests

- Unit: entry parsing (hosts, wildcards, CIDR, v6, ports, ranges, `udp://`,
  reserved `icmp://`), the matcher, tie-break, union across endpoints, a
  profile with no `net` endpoint, single-tenant config.
- Compile: every rejection above, with its message.
- `dnsvip`: cache record, expiry, bounds, eviction, VIP answers not
  recorded.
- Gateway: fake `net.Conn` tests for the TCP and UDP paths, in the style of
  `relay_dest_test.go`. Cover floor-first, allow, deny, default deny,
  name label, SNI on 443, and `unknown_host = passthrough`.
- `clawpatrol test`: add a `net` action fixture kind. Follow the corpus
  rules in `.claude/CLAUDE.md`: add `net` rules to `example.hcl` and one
  fixture per allow and deny arm. Record fixtures from a live gateway.
- Optional: a netns or kind test that a denied flow fails and an allowed
  flow works.

## Documentation

- `site/doc/rules.md` and `config-reference.md`: the `net` endpoint,
  `destinations`, the default deny.
- `site/doc/architecture.md`: the dispatch table and the DNS section. The
  current text says the gateway forwards A and AAAA queries upstream. The
  code builds the answers itself. Correct it.
- `site/doc/security-model.md`: state that ICMP to external hosts is not
  relayed and that the firewall covers only traffic through the gateway.
  Traffic that bypasses the tunnel (for example the VPC CNI `v4if0`
  interface) stays outside it.

## Implementation order

1. DNS relay fix (own PR).
2. Name cache and `flow_name_ttl`.
3. Config and compile: `net` endpoint, facet, `destinations`, per-profile
   merge, docgen.
4. Enforcement hooks and events.
5. `clawpatrol test` fixtures, docs.

Steps 2 and 3 are independent. Step 4 needs both.

## Not in v1

Inbound rules. ICMP. Connection limits. `approve` verdicts and approval on
connect. DNS query blocking. A `cidr()` CEL function. Per-peer name
caches. A VIP for every name. A TCP reset or ICMP unreachable for denied
flows.

A pure L4 splice: splice to the agent's original destination IP and take
the label from the name cache, not the SNI. This changes splice behavior
outside this feature.

## Implementation decisions

The doc did not cover these points. Each takes the smaller option.

- A bare IP in `destinations` is a single-address prefix (`/32` or `/128`).
  A CIDR with host bits set fails compile.
- `unknown_host`: only `passthrough` runs the `net` rules, at the splice.
  The splice resolves the SNI and runs the rules on each address, with the
  SNI as the only name. If one address is denied, the splice is refused,
  as the floor does. This is intended: a denied name is denied on all of
  its addresses. The other splice (an endpoint with no https-mitm
  transport) is a claimed flow and does not run the rules.
- The run daemon needs no change. The child dials through the WireGuard
  or tsnet transport, so the gateway paths enforce its flows.
- A denied UDP flow on tsnet returns `udpDrop`, which answers ICMP
  unreachable. On WireGuard the flow is closed. Deny events for one
  (peer, udp, destination) repeat at most every 10 s, because every
  retried datagram is a new flow.
- The `net` rules also apply to peers that are not onboarded, the same as
  the floor.
- Flows to the gateway's own address skip the rules and keep their event
  unchanged.
- `dst_host` is a top-level event field for live events. In the actions
  table it is stored in the facets (the `extra` column), so no migration
  is needed. The facets also hold the profile, for the fixture exporter.
- Merge order uses declaration order (`p.Order`) after priority and deny
  first. Other families sort ties by map order.
- A `net` fixture names the peer's `profile`. It is required when the
  config declares profiles. A `net` fixture against a config with no
  `net` endpoint is a load error.
- The `example.hcl` fixtures were made with the gateway's decision
  function and the dashboard exporter in a test, not with a live gateway
  and a network capture.
- The rules API returns `destinations`. The dashboard does not show the
  field yet.

## Verified facts

- A scratch probe against the gateway netstack (promiscuous mode, IPv4)
  showed that an ICMP echo to an external IP produces no packet. An echo to
  the gateway address gets a reply. The netstack registers ICMP, but only
  TCP and UDP have forwarders. IPv6 echo and the tsnet and `run` modes are
  untested.
- Endpoints are keyed by name alone in `cp.Endpoints`. The name `unknown`
  is used by `https.unknown`. Do not call a `net` endpoint `unknown`.
- A profile reaches an endpoint only through a credential bound to it
  (`compile.go`, profile loop).
