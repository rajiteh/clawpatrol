gateway {
  state_dir  = "/opt/clawpatrol"
  public_url = "https://gw.example.test"

  wireguard {
    subnet_cidr = "10.55.0.0/24"
  }

  secrets {
    kubernetes {
      refresh_interval = "45s"
    }
  }
}

endpoint "https" "github" {
  hosts = ["api.github.com"]
}

endpoint "https" "internal" {
  hosts = ["internal.example.test"]
}

credential "bearer_token" "github" {
  endpoint = https.github

  secret "kubernetes" {
    name = "github"
    key  = "token"
  }
}

credential "mtls_credential" "corp-mtls" {
  endpoint = https.internal

  secret "kubernetes" {
    name      = "corp-tls"
    namespace = "clawpatrol-secrets"
    keys      = { cert = "tls.crt", key = "tls.key", ca = "ca.crt" }
  }
}

profile "default" {
  credentials = [bearer_token.github, mtls_credential.corp-mtls]
}
