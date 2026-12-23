# e2e gateway config. Same shape as the base example but scoped to the
# isolated *-e2e namespaces with a short peer TTL so the e2e exercises
# enrollment + liveness reaping quickly. The overlay mounts this in place
# of the base config via a configMapGenerator with `behavior: replace`.
# The gateway loads the config directory, so the profile lives in
# profile.hcl, which the Kubernetes Secret checks replace with
# secrets/secrets.hcl.
gateway {
  dashboard_listen              = "127.0.0.1:8080"
  enrollment_listen             = "0.0.0.0:8081"
  dashboard_deny_enrolled_peers = true
  state_dir                     = "/opt/clawpatrol"

  # Short so the Kubernetes Secret checks see a changed Secret quickly.
  secrets {
    kubernetes {
      refresh_interval = "2s"
    }
  }

  wireguard {
    subnet_cidr = "10.55.0.0/24"
    listen_port = 51820
    endpoint    = "clawpatrol-wg.clawpatrol-e2e.svc:51820"
  }
}

enrollment "kubernetes_token_review" "agents" {
  audience = "clawpatrol"

  match {
    namespace       = "agents-e2e"
    service_account = "agent-runner"
    profile_label   = "clawpatrol.dev/profile"
    profiles        = ["default"]
  }

  # Fast reap for the e2e: 10s keepalive × 3 missed = 30s liveness window.
  keepalive_interval = "10s"
  keepalive_reap_count = 3

  # Only the direct echo Service skips the tunnel; the other checks still
  # send in-cluster traffic through the gateway.
  tunnel_split_cidrs = ["10.96.200.10/32"]
}

# The e2e targets are cluster Service and Pod IPs, which the relay refuses
# by default. These are kind's default Service and Pod CIDRs.
defaults {
  relay_allow_cidrs = ["10.96.0.0/12", "10.244.0.0/16"]
}
