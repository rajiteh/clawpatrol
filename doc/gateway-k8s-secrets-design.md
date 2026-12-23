# Gateway secrets from Kubernetes Secrets

Status: draft. This note describes a new secret source for a gateway that
runs in Kubernetes. A credential block names the Kubernetes Secret that holds
its value. ExternalSecrets (or any other tool) creates those Secrets. The
gateway pod spec does not change.

## Goals

- Secret values come from an external store through ExternalSecret
  resources.
- The gateway database holds no long-lived static token.
- No env variable names, volumes, or other pod spec changes for each
  credential.
- A rotation reaches the gateway without a restart.
- Every credential type works, including types with several slots.
- The HCL shows which credentials come from Kubernetes, and which Secret
  holds each one.

## Non-goals

- Values that the gateway writes itself. OAuth refresh tokens rotate, and the
  Tailscale node key is gateway state. These stay in SQLite.
- Declaring credentials from cluster objects. Credential blocks stay in the
  gateway HCL. Only the secret bytes come from the cluster.
- Reading ExternalSecret resources. The gateway reads the Secret that an
  ExternalSecret creates, so it also works with Sealed Secrets, Helm, or a CSI
  sync.
- Other `secret` sources, such as env or files. The block label leaves room
  for them later.
- A secret source plugin protocol. External plugins run with `network = none`
  and cannot act as a secret source.

## Current behavior

`runtime.SecretStore.Get(name)` returns the secret for one credential name
([`internal/config/runtime/secrets.go`](../internal/config/runtime/secrets.go)).
The gateway calls it for each request. `gatewaySecretStore.Get`
([`cmd/clawpatrol/secrets.go`](../cmd/clawpatrol/secrets.go)) tries these
sources in order and stops at the first hit:

1. The `credential_secrets` SQLite table (values pasted in the dashboard).
2. The OAuth registry.
3. Environment variables (`EnvSecretStore`).

Two limits matter here:

- The env store reads only six suffixes (`_CA`, `_CERT`, `_KEY`,
  `_ACCESS_KEY_ID`, `_SECRET_ACCESS_KEY`, `_SESSION_TOKEN`). Slack `app` and
  `signing_secret`, Signal `api_url`, `number` and `auth`, and GKE `sa_key`
  cannot come from env.
- SQLite is first. A value pasted in the dashboard hides every later value
  from the other sources.

The new source avoids both.

## Design

```
external store ──ExternalSecret──► Secret
                                      │  GET each referenced Secret
                                      │  every refresh_interval
                                      ▼
                          gateway: in-memory snapshot
                                      │  Get(name)
                                      ▼
                            credential plugin
```

### Credential reference

A credential block can contain one `secret` block. The block label is the
source. This note defines only `"kubernetes"`.

```hcl
credential "bearer_token" "github" {
  secret "kubernetes" {
    name = "github"
    key  = "token"
  }
}

credential "mtls" "corp-mtls" {
  secret "kubernetes" {
    name = "corp-tls"
    keys = { cert = "tls.crt", key = "tls.key", ca = "ca.crt" }
  }
}
```

| Field | Required | Meaning |
|---|---|---|
| `name` | yes | Secret name. |
| `namespace` | no | Secret namespace. The default is the gateway namespace, read from the ServiceAccount namespace file. |
| `key` | no | Secret key for the unnamed slot (`Secret.Bytes`). The default is `value`. |
| `keys` | no | Map from slot name to Secret key (`Secret.Extras[slot]`). A slot that is not in the map reads the key with the same name. |

Validation at config load:

- The credential type must implement `SecretSlotsProvider`. The loader
  rejects `secret` on OAuth-flow credentials and on credentials whose state
  the gateway writes (Tailscale).
- `key` is valid only if the type declares an unnamed slot.
- Each entry in `keys` must name a slot that the type declares in
  `SecretSlots()`.
- If a credential has a `secret "kubernetes"` block and the gateway is not in
  a cluster, the gateway fails at start with a clear error.

Value handling:

- The gateway decodes the base64 `data` field and uses the bytes as they are.
  It does not trim, the same as env, `@path`, and dashboard values. A Secret
  made with `kubectl create secret --from-file` or `echo` can carry a
  trailing newline, and a header value with a newline fails. Use
  `--from-literal`, `printf`, or an ExternalSecret, which does not add one.
- The gateway ignores Secret keys that no slot reads.
- Two credentials can reference the same Secret. The gateway fetches it once.

Example ExternalSecrets for the credentials above:

```yaml
apiVersion: external-secrets.io/v1
kind: ExternalSecret
metadata:
  name: github
  namespace: clawpatrol
spec:
  refreshInterval: 1h
  secretStoreRef: { kind: ClusterSecretStore, name: aws-sm }
  target: { name: github }
  data:
    - secretKey: token
      remoteRef: { key: prod/clawpatrol/github }
---
apiVersion: external-secrets.io/v1
kind: ExternalSecret
metadata:
  name: corp-tls
  namespace: clawpatrol
spec:
  refreshInterval: 1h
  secretStoreRef: { kind: ClusterSecretStore, name: aws-sm }
  target:
    name: corp-tls
    template: { type: kubernetes.io/tls }
  dataFrom:
    - extract: { key: prod/clawpatrol/corp-tls }   # JSON keys: tls.crt, tls.key, ca.crt
```

### Gateway config

An optional `secrets` block inside `gateway { ... }`, next to `wireguard` and
`tailscale`:

```hcl
gateway {
  secrets {
    kubernetes {
      refresh_interval = "30s"   # default
    }
  }
}
```

The source is active when at least one credential has a
`secret "kubernetes"` block. The `secrets` block only changes the defaults.

### Lookup order

`gatewaySecretStore.Get` checks the credential first:

1. The credential has a `secret` block: return the snapshot value. No other
   source is read. If the snapshot has no value, the credential has no
   secret.
2. The credential has no `secret` block: use the current chain (SQLite,
   OAuth, env).

A stale pasted value cannot hide a rotation, and cannot return when a Secret
disappears. You can move credentials one by one, and the HCL shows which ones
moved.

### Refresh

- The compiled policy gives the set of referenced Secrets, as
  `(namespace, name)` pairs.
- A background goroutine sends a `GET` for each Secret in the set every
  `refresh_interval`. If the `resourceVersion` did not change, it keeps the
  current value.
- It builds a new snapshot and replaces the old one atomically. `Get` is a map
  lookup. A request never calls the API server.
- The first scan runs at start. It is complete when every referenced Secret
  has a definite result: `200` or `404`. Other errors (`403`, timeout) retry
  each interval and keep the scan incomplete.
- The gateway reports not ready until the first scan is complete. It does not
  serve a request with a referenced credential that it has not fetched yet.
  Later failures do not change readiness.
- If a fetch fails, the gateway keeps the last value for that Secret, logs the
  error, and the dashboard shows its age. A `404` removes the value.
- On a config reload, the gateway fetches newly referenced Secrets at once and
  drops Secrets that no credential references.
- The gateway logs each change per Secret: name, resource version, and the
  slots it fills. It never logs a value.

Rotation delay is the ExternalSecret `refreshInterval` plus the gateway
`refresh_interval`. The ExternalSecret interval is usually much longer, so
polling adds little delay.

The refresher is the only code that knows how values arrive. A watch for each
Secret name can replace polling later without changes to the snapshot or to
`Get`. It needs the `list` and `watch` verbs, a `metadata.name` field
selector, and handling for `410 Gone`.

### Readiness

The gateway gets a `/readyz` endpoint on the dashboard listener, and on
`enrollment_listen` when set. It returns
`200` when the first scan is complete, or when no credential has a `secret`
block. Otherwise it returns `503`. The route needs no login, so the body does
not name Secrets; the gateway log names each Secret that it cannot read. The
example gateway manifest adds a `readinessProbe` for it.

With one gateway replica, a scan that does not complete (for example, a
missing Role) keeps the Service without endpoints. With a rolling update, the
old pods keep serving and the rollout stops.

### Kubernetes client

The gateway has `inClusterK8sClient`
([`cmd/clawpatrol/enrollment.go`](../cmd/clawpatrol/enrollment.go)). It is a
small REST client that reads the ServiceAccount token on each request. Today
the gateway builds it only for Kubernetes enrollment. The new code builds it
when either feature needs it (`sharedK8sClient`), shares one instance, and
adds a `getSecret` method. There is no client-go dependency (see
[`binary-size.md`](binary-size.md)).

### RBAC

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: { name: clawpatrol-secrets, namespace: clawpatrol }
rules:
  - apiGroups: [""]
    resources: ["secrets"]
    verbs: ["get"]
    resourceNames: ["github", "corp-tls"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: { name: clawpatrol-secrets, namespace: clawpatrol }
roleRef: { apiGroup: rbac.authorization.k8s.io, kind: Role, name: clawpatrol-secrets }
subjects:
  - { kind: ServiceAccount, name: clawpatrol-gateway, namespace: clawpatrol }
```

The gateway can read only the Secrets that the Role names. A Secret in another
namespace needs a Role and RoleBinding in that namespace. The `resourceNames`
list must match the config. If you omit it, the gateway can read every Secret
in the namespace.

### Dashboard

- The status row (`agents.go`) reports slots from the snapshot for
  credentials that have a `secret` block. The Tailscale card is not affected,
  because the loader rejects the block on Tailscale credentials.
- Such a credential shows its source (`Kubernetes Secret <namespace>/<name>`),
  its filled slots, and the age of its value. The dashboard never shows
  values.
- The connect endpoint (`web.go`) returns 409 for a credential that has a
  `secret` block. The dashboard shows the credential as read-only.
- The clear endpoint still works. It removes only the unused stored value
  and keeps the verification result for the Secret value.
- When a Secret value changes, the gateway runs `CredentialVerifier` if the
  type implements it, and stores the result as it does after a paste.
- The "not configured" log line in `main.go` names the Secret for a
  credential that has a `secret` block.

## Failure behavior

| Case | Result |
|---|---|
| API server unreachable at start | Not ready. Retry each interval. |
| `403` on the first scan | Not ready. The log names the Secret and the missing RBAC verb. |
| A later fetch fails | The last value stays. Error logged. The dashboard shows the age. |
| `403` on a later fetch | Same as above. The log names the Secret and the missing RBAC verb. |
| Secret not found (`404`) | The credential has no secret. Error logged with the Secret name. The gateway forwards the request without injection, as it does today. |
| Secret lacks a mapped key | The slot is empty. The credential plugin returns its existing error, for example "no bot token". |
| Invalid base64 in a key | The gateway skips the key and logs it. |

## Security

- The new permission is `get` on the named Secrets. A holder of the gateway
  ServiceAccount token can read those Secrets.
- The gateway already holds secret values in memory when it injects them. The
  snapshot keeps them for the refresh period.
- External plugins keep a scrubbed environment and a sandbox. They do not get
  the ServiceAccount token.
- A gateway without Kubernetes enrollment does not call the API server today.
  With this source it does. If a NetworkPolicy limits gateway egress, allow
  the API server.

## Implementation touch points

- `internal/config/secret_ref.go` (new), `framework.go`: the `secret` block in
  the framework extraction, so every credential type accepts it without
  changes to the plugin, and its validation against `SecretSlots()`.
- `internal/config/emit.go`, `dump.go`: emit and dump the `secret` block.
- `internal/config/extplugin/register.go`: reserve `secret` for external
  credential schemas.
- `internal/config/config.go`: the `secrets` gateway block and validation.
  Regenerate the generated config reference (CI checks it).
- `internal/tools/docgen`: the credential `secret` block in the generated
  reference.
- `cmd/clawpatrol/secrets_k8s.go` (new): `getSecret`, snapshot, refresher,
  mapping from Secret to `runtime.Secret` with `Kind: "kubernetes"`, and the
  verification after a change.
- `cmd/clawpatrol/enrollment.go`: the shared client.
- `cmd/clawpatrol/secrets.go`: the lookup change.
- `cmd/clawpatrol/main.go`: start, reload, and the "not configured" log line.
- `cmd/clawpatrol/agents.go`, `web.go`: dashboard changes above and the
  `/readyz` endpoint.
- `dashboard/src`: the read-only display.
- `examples/kubernetes/`: the Role, RoleBinding, sample ExternalSecrets, and
  the readiness probe.
- `site/doc/credentials.md`: an operator section. `site/doc/security-model.md`:
  `/readyz` in the public routes.

## Tests

Unit tests for the config:

- `secret` on each credential kind, round trip through emit;
- rejection on OAuth and Tailscale credentials;
- `key` on a type with no unnamed slot, and an unknown slot in `keys`;
- `secret` named in an external plugin schema.

Unit tests for the source use a fake API server (`k8sServiceAccountDir` is
already a test hook):

- default and mapped keys, exact bytes (no trimming), invalid base64;
- one Secret shared by two credentials;
- unchanged `resourceVersion`;
- stale value on error, recovery, and `404`;
- reload adds and drops Secrets;
- `/readyz` before, during, and after the first scan, with `200`, `404` and
  `403` results;
- no fallback to SQLite or env for a credential with a `secret` block;
- the connect endpoint returns 409.

The kind e2e adds these checks:

- a referenced Secret reaches the injected request;
- a changed Secret takes effect within `refresh_interval`, with no restart;
- a deleted Secret gives "not configured";
- without the Role, the gateway logs the `403` and stays not ready.

## Rollout

1. Deploy the image that has the source. Add the Role and RoleBinding.
2. Create the ExternalSecrets.
3. Add a `secret` block to each credential, one at a time. Check that the
   dashboard shows "Kubernetes Secret".
4. Disconnect the pasted values in the dashboard.

At start the gateway lists credentials that have a `secret` block and also a
stored SQLite value that it never uses.

## Alternatives

- **Label lookup.** The gateway lists Secrets with the label
  `clawpatrol.dev/credential: <name>`, and the HCL does not change. RBAC
  needs `list` on every Secret in the namespace, and a label typo fails
  silently. Two Secrets can claim one credential. Credential names must be
  valid label values. A global `exclusive` flag is needed to stop the
  fallback to SQLite.
- **Reference string** (`secret = "k8s:name/key"`). It is shorter, but it is
  ambiguous when a namespace is added, and it cannot map keys to slots.
- **Env variables.** An ExternalSecret writes `CLAWPATROL_SECRET_<NAME>` keys
  and the pod uses `envFrom`. This changes the pod spec, needs a restart for
  each rotation, and cannot fill every slot.
- **Secret volume with `@path` pointers in env.** This rotates without a
  restart. It changes the pod spec, needs a pointer for each credential, and
  has the same slot and shadowing limits.
- **Admission policy that adds the volume.** The manifest stays the same, but
  the pod still changes, and the limits of the volume option stay.
- **External credential plugin.** It needs `network = outbound` and a
  ServiceAccount token, which removes the sandbox protection. It covers only
  credential types that the plugin defines.
