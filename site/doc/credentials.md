# Credentials

Agents call upstream APIs that want secrets — a GitHub PAT, an
Anthropic key, a Postgres password. One of the things Claw Patrol
does, alongside the [rule engine](/docs/rules/) and the
[approver flow](/docs/glossary/#approver), is hold those secrets
on the gateway side and inject them at the wire so the agent
process never touches them. This page covers that piece: how the
agent ends up sending a request that looks authentic without ever
holding the real token, and how to configure the case where one
identity wields more than one credential at the same endpoint.

For the definitional one-liners see
[Glossary](/docs/glossary/#credential). For the field-by-field HCL
schema see [Config Reference](/docs/config-reference/). For *why*
this design defeats a hostile agent see
[Security Model](/docs/security-model/).

## The mental model

A credential has two parts that live in different places:

- A **`credential` block** in `gateway.hcl` — type, name, which
  endpoint it binds to, optional fields like `user` for Postgres.
  Declarative; checked into git.
- The **secret bytes** themselves — the PAT, the OAuth refresh
  token, the password. Live in the gateway's
  [secret store](/docs/glossary/#secret-store) (default: env vars
  keyed `CLAWPATROL_SECRET_<UPPER_NAME>`, with `@/path/to/file`
  shorthand for PEM bundles). Pasted via the dashboard for most
  operators. Never in HCL.

The agent never sees the second part. What it sees is a
**placeholder**: a string that looks like a real token (so the
agent's SDK accepts it at startup) but carries no upstream
authority. When the agent makes a request, the gateway terminates
TLS, finds the placeholder in the auth slot, swaps it for the real
secret bytes from the store, and forwards.

```
        gateway.hcl              secret store
       credential "github"      CLAWPATROL_SECRET_GITHUB
              │                          │
              └──────────┐    ┌──────────┘
                         ▼    ▼
   agent ──── PH ────► gateway ──── real secret ────► upstream
         (env var)              (MITM substitution)
```

## How the placeholder reaches the agent: env pushdown

The daemon writes per-credential env vars into the process
environment before exec. Built-in plugins know which env vars their
SDKs read; the daemon ships the placeholder as the value. For
example, the GitHub plugin contributes:

```
GH_TOKEN=ghp_clawpatrol_placeholder_do_not_use
GITHUB_TOKEN=ghp_clawpatrol_placeholder_do_not_use
```

If the profile gives the credential a `placeholder` (see
[Gate a credential on its placeholder](#gate-a-credential-on-its-placeholder)),
the pushed value is that placeholder instead of the built-in one.

`gh auth status`, the `octokit` SDK, GitHub Actions tooling — they
all read those env var names and find what looks like a valid
classic PAT. Anthropic, OpenAI, and Gemini ship similarly
shape-validated placeholders. The agent never sees a different code
path; from its point of view, the env contains a real token.

You can see the full set with:

```bash
clawpatrol env
```

`clawpatrol run <cmd>` exports those env vars into `<cmd>`'s
environment automatically. For long-lived shells, source them once
via your shell rc:

```bash
eval "$(clawpatrol env)"
```

Set `CLAWPATROL_NO_ENV=1` to disable pushdown for a single
invocation.

Generic credential types (`bearer_token`, `header_token`, `header_tokens`, `mtls`)
have no built-in pushdown — their SDKs don't have a published env
var convention. For those, either dial directly through the
gateway's network path (the credential still injects at MITM time)
or set the env var yourself.

## On the wire: substitution at MITM time

The gateway terminates TLS, parses the request, and runs the
credential plugin's `InjectHTTP` (or `InjectSQL`, etc). For a
bearer token, injection is one line: rewrite the `Authorization`
header to `Bearer <real secret bytes>`. For Postgres it's the
StartupMessage `user` and the password handshake. For mTLS, the
upstream-side TLS client cert and key. The placeholder bytes never
leave the gateway.

This means the agent's request as it leaves the device looks
authentic enough to satisfy SDK validation but is harmless if
intercepted — the placeholder doesn't authenticate against the
upstream.

## Single credential (the common case)

One credential per (profile, endpoint). No placeholder string in
HCL — the built-in is enough:

```hcl
endpoint "https" "github" { hosts = ["api.github.com"] }

credential "github_oauth" "github" {
  endpoint = https.github
}

profile "default" {
  credentials = [github_oauth.github]
}
```

The agent under this profile gets
`GITHUB_TOKEN=ghp_clawpatrol_placeholder_do_not_use` pushed into its
env, calls `api.github.com` through the tunnel, and the gateway
swaps in the real PAT. Most credentials live here.

A credential without a `placeholder` injects on every request to its
endpoint, whatever token the agent sends.

### Gate a credential on its placeholder

Set `placeholder` when the credential must inject only for requests
that carry the placeholder. Requests that do not carry it go upstream
unchanged, with the agent's own token. Use this when the workload
can also hold a real token of its own for the same service.

```hcl
credential "github_oauth" "github" {
  endpoint    = https.github
  placeholder = "ghp_clawpatrol_placeholder_do_not_use"
}

profile "default" {
  credentials = [github_oauth.github]
}
```

You can also set it on the profile entry:
`{ credential = github_oauth.github, placeholder = "..." }`. The
profile value overrides the block value and applies to that profile
only.

| Request carries | Result |
|---|---|
| The placeholder | The gateway injects the real secret. |
| Another token, or none | The request goes upstream unchanged. |

Rules pinned with `credential = github_oauth.github` apply only to
requests that carry the placeholder. Put rules that must apply to all
traffic on the endpoint without a `credential` pin.

Env pushdown sends the configured placeholder. Using the built-in
value (`ghp_clawpatrol_placeholder_do_not_use` for GitHub) keeps the
agent's tools working without other changes.

## Two credentials at one endpoint: placeholder dispatch

When a profile wields **two credentials of the same family at the
same endpoint** — for example, both a prod and a staging GitHub PAT
in one profile — the built-in placeholder no longer disambiguates.
Two credentials, one `Authorization: Bearer …` slot, one wire: the
gateway can't tell which token to substitute.

Resolution: assign your own placeholder strings in the profile, one
per credential.

```hcl
endpoint "https" "github" { hosts = ["api.github.com"] }

credential "bearer_token" "github-prod"    { endpoint = https.github }
credential "bearer_token" "github-staging" { endpoint = https.github }

profile "ci" {
  credentials = [
    { placeholder = "PH_gh_prod",    credential = bearer_token.github-prod },
    { placeholder = "PH_gh_staging", credential = bearer_token.github-staging },
  ]
}
```

At request time the gateway scans the auth slot for one of those
placeholders and substitutes the matching credential's real bytes.
A bare-name entry in the same list (no inline object) is the
**fallback** for that (profile, endpoint) pair — used when the
agent sends nothing matching a placeholder. At most one fallback
per (profile, endpoint). Without a fallback, a request that matches
no placeholder goes upstream unchanged.

### Getting the placeholder into the agent's env

Env pushdown exports one value per env var name. Each credential
pushes its own placeholder, but when two credentials of the same type
push the same name, the first one in the profile's list wins. So for
placeholder dispatch you set the env var manually before launching
the workflow that should use the other credential:

```bash
GITHUB_TOKEN=PH_gh_prod    clawpatrol run ./prod-job
GITHUB_TOKEN=PH_gh_staging clawpatrol run ./staging-job
```

The agent reads `GITHUB_TOKEN` normally; the gateway sees
`PH_gh_prod` in the wire and picks `github-prod`. No SDK changes,
no agent awareness.

### When you don't need placeholder dispatch

You only need it when **the same profile** actively wields two
credentials at one endpoint. Two GitHub credentials defined
globally but split across two profiles (one each) need no
placeholders — each profile's resolution is already unambiguous.
The example config under `examples/gateway.example.hcl` has
`anthropic_oauth_subscription` and `anthropic_manual_key` both
bound to the `anthropic` endpoint, but they live in disjoint
profiles, so there's no dispatch problem.

## Where the real secret lives

A credential with a `secret` block reads only its Kubernetes Secret
(see [Kubernetes Secrets](#kubernetes-secrets)). For every other
credential, the gateway resolves the secret bytes through three
backends, in this order:

1. **Dashboard** — values pasted into the credential's slot(s) in
   the operator UI, persisted in the gateway's sqlite store. This
   is the path most operators use.
2. **OAuth registry** — for OAuth-flow credentials (Claude,
   Codex, GitHub OAuth, Notion, …) the gateway runs the device
   flow at first dashboard visit, then refreshes tokens
   automatically.
3. **Env vars on the gateway host** —
   `CLAWPATROL_SECRET_<UPPER_NAME>`, with hyphens normalized to
   underscores. A credential named `github-prod` falls back to
   `CLAWPATROL_SECRET_GITHUB_PROD`. Used as a last-resort
   fallback for ops-by-deploy / systemd / Kubernetes workflows.

For multi-slot credentials (mTLS in particular), each slot is its
own env-var key under the credential's base name —
`CLAWPATROL_SECRET_<NAME>_CERT`, `_KEY`, `_CA`. Single-slot
credentials (`bearer_token`, `postgres_credential`, …) use the
bare key.

Env-var values starting with `@` are read as a file path — keeps
PEM bundles out of the env table:

```bash
export CLAWPATROL_SECRET_K8S_PROD_CERT=@/etc/clawpatrol/k8s-prod.crt
export CLAWPATROL_SECRET_K8S_PROD_KEY=@/etc/clawpatrol/k8s-prod.key
```

Dashboard-pasted values win over env vars when both exist — once
an operator commits a value through the UI, the gateway treats it
as the source of truth and stops consulting env fallbacks for that
credential. Precedence is per-credential, not per-slot: once any
slot is set via the dashboard, the gateway treats the dashboard as
the source of truth for **all** slots of that credential and
ignores env fallbacks even for slots you didn't paste. So for
multi-slot credentials like mTLS, paste every required slot through
the same channel — mixing dashboard for `cert` and env for `key`
will silently fall through to an empty key.

### Kubernetes Secrets

A gateway that runs in Kubernetes can read a credential's value from a
Secret. Add a `secret "kubernetes"` block to the credential:

```hcl
credential "bearer_token" "github" {
  endpoint = https.github

  secret "kubernetes" {
    name = "github"   # Secret name
    key  = "token"    # key for the unnamed slot; default "value"
  }
}

credential "mtls_credential" "corp-mtls" {
  endpoint = https.internal

  secret "kubernetes" {
    name      = "corp-tls"
    namespace = "clawpatrol"   # default: the gateway namespace
    keys      = { cert = "tls.crt", key = "tls.key", ca = "ca.crt" }
  }
}
```

`keys` maps a slot name to a Secret key. A slot that is not in `keys`
reads the key with the same name. The loader rejects the block on OAuth
and Tailscale credentials, and on slots that the type does not declare.

A credential with a `secret` block reads only that Secret. The gateway
does not fall back to dashboard values or env vars for it, and the
dashboard shows the credential as read-only. Credentials without the
block keep the order above.

The gateway reads each referenced Secret at start and then every
`refresh_interval` (default 30s), and keeps the values in memory:

```hcl
gateway {
  secrets {
    kubernetes {
      refresh_interval = "30s"
    }
  }
}
```

A changed Secret takes effect without a restart. A deleted Secret leaves
the credential with no value. If a read fails, the gateway keeps the last
value and logs the error. `/readyz` returns 503 until every referenced
Secret has been read once (or found missing).

The gateway uses the bytes as they are. It does not remove a trailing
newline. `kubectl create secret --from-file` and `echo` can add one, and
a header value with a newline fails. Use `--from-literal`, `printf`, or an
ExternalSecret.

The gateway ServiceAccount needs `get` on each Secret. Limit the Role
with `resourceNames`. See
[`examples/kubernetes/gateway-secrets.yaml`](https://github.com/denoland/clawpatrol/blob/main/examples/kubernetes/gateway-secrets.yaml)
for the Role, RoleBinding, and sample ExternalSecrets.

## Matching on credential in rules

Rules can scope by which credential the gateway selected. The
`credential = X` predicate on a rule is the dispatch hook back into
policy: only that rule arm runs when the gateway resolved to `X`.
The canonical use is gating writes:

```hcl
credential "postgres_credential" "pg-readonly" {
  endpoint = postgres.pg
  user     = "agent_ro"
}
credential "postgres_credential" "pg-writer" {
  endpoint = postgres.pg
  user     = "agent_rw"
}

rule "pg-writes" {
  endpoint   = postgres.pg
  credential = postgres_credential.pg-writer
  condition  = "sql.verb in ['insert', 'update', 'delete', 'merge']"
  approve    = [human_approver.db-ops]
}
```

Postgres dispatches on the StartupMessage `user`, so the gateway
already knows which credential is in play before any SQL parses —
the rule's `credential = pg-writer` clause is what tells policy "I
only apply when the writer is the one talking."

## What's next

- The full HCL field list lives in
  [Config Reference › credential](/docs/config-reference/#credential).
- For the broader request flow (where credential injection sits
  relative to TLS termination, rule matching, and the audit log)
  see [Architecture](/docs/architecture/).
- For the threat model — why a hostile agent can't extract the
  real credential, swap its placeholder for another credential's,
  or coerce the gateway into leaking the real secret — see
  [Security Model](/docs/security-model/).
