// Sample config for `clawpatrol test` (see site/doc/clawpatrol-test.md). Pair
// with the *.json fixtures alongside it to verify the runner
// end-to-end:
//
//   ./clawpatrol test testdata/example.hcl testdata/
//
// Edit any rule below and re-run to see a mismatch.

schema_version = 1

gateway {
  state_dir  = "/opt/clawpatrol"
  public_url = "https://gw.example.test"

  wireguard {
    subnet_cidr = "10.55.0.0/24"
  }
}

endpoint "https" "github" {
  hosts = ["api.github.com"]
}

credential "bearer_token" "github" {
  endpoint = https.github
}

rule "github-reads" {
  endpoint  = https.github
  condition = "http.method in ['GET', 'HEAD']"
  verdict   = "allow"
}

rule "github-writes" {
  endpoint  = https.github
  condition = "http.method in ['POST', 'PATCH', 'PUT', 'DELETE']"
  verdict   = "deny"
  reason    = "writes go through PR review"
}

endpoint "ssh" "build-host" {
  hosts = ["build.example.com:2222"]
}

credential "ssh_key" "build-host-key" {
  endpoint = ssh.build-host
}

// Block interactive terminal sessions while allowing commands — the
// headline ssh use case. The robust signal is the pty (terminal)
// request, not the `shell` verb: denying pty refuses both `ssh host`
// and `ssh -t host bash` before any shell/exec runs, whereas a
// `shell`-only rule is bypassed by `ssh host bash` (an exec'd shell).
rule "ssh-no-interactive" {
  endpoint  = ssh.build-host
  condition = "ssh.verb == 'pty'"
  verdict   = "deny"
  reason    = "interactive terminals are not permitted; run a command instead"
}

rule "ssh-no-sftp" {
  endpoint  = ssh.build-host
  condition = "ssh.verb == 'subsystem' && ssh.subsystem == 'sftp'"
  verdict   = "deny"
  reason    = "file transfer is not permitted on the build host"
}

rule "ssh-no-db-forward" {
  endpoint  = ssh.build-host
  condition = "ssh.verb == 'forward' && ssh.forward_port == 5432"
  verdict   = "deny"
  reason    = "no direct database tunnels"
}

// Inspect the stdin a session pipes in (`ssh host < script`). This
// flips the endpoint onto the stdin pre-gate: the script is buffered
// and judged before the remote shell reads it, so a denied script
// never runs. Only the bounded (non-interactive) case is judged.
rule "ssh-no-destructive-stdin" {
  endpoint  = ssh.build-host
  condition = "ssh.stdin.contains('rm -rf /')"
  verdict   = "deny"
  reason    = "destructive command in piped script"
}

// Catch-all for commands not otherwise denied. Lower priority so the
// deny rules above win when they match.
rule "ssh-exec-allowed" {
  endpoint  = ssh.build-host
  priority  = -10
  condition = "ssh.verb == 'exec'"
  verdict   = "allow"
}

// Relayed flows that no endpoint above claims. Declaring a net
// endpoint turns on the flow firewall: such a flow needs an allow rule.
endpoint "net" "egress" {}

credential "passthrough" "egress" {
  endpoint = net.egress
}

rule "egress-allow" {
  endpoint     = net.egress
  verdict      = "allow"
  destinations = ["*.pypi.org:443", "udp://pool.ntp.org:123", "192.0.2.0/24:5432"]
}

// At equal priority a deny beats an allow, so this carves one address
// out of the range above.
rule "egress-no-db-primary" {
  endpoint     = net.egress
  verdict      = "deny"
  destinations = ["192.0.2.10:5432"]
  reason       = "the primary database is reached through an endpoint"
}

profile "default" {
  credentials = [bearer_token.github, ssh_key.build-host-key, passthrough.egress]
}
