gateway {
  state_dir  = "/opt/clawpatrol"
  public_url = "https://gw.example.test"

  wireguard {
    subnet_cidr = "10.55.0.0/24"
  }
}

endpoint "https" "github" {
  hosts = ["api.github.com", "github.com"]
}

endpoint "https" "datadog" {
  hosts = ["api.datadoghq.com"]
}

endpoint "https" "internal" {
  hosts = ["internal.example.test"]
}

broker "webhook_broker" "agentcore" {
  url               = "https://agent-connect-grant.agent-connect-grant.svc:8443/v1/grant/clawpatrol"
  token_file        = "/var/run/secrets/clawpatrol/broker/token"
  ca_file           = "/etc/clawpatrol/broker-ca/ca.crt"
  timeout           = "5s"
  max_cache_ttl     = "60s"
  refusal_cache_ttl = "5s"
  refresh_after     = 0.75
}

broker "webhook_broker" "defaults" {
  url = "https://broker.example.test/v1/grant"
}

broker "webhook_broker" "local" {
  url               = "http://127.0.0.1:8080/grant"
  allow_insecure    = true
  timeout           = "1s"
  max_cache_ttl     = "3600s"
  refusal_cache_ttl = "0s"
  refresh_after     = 0.5
}

credential "github_oauth" "owner-github" {
  endpoint = https.github

  secret "broker" {
    via  = webhook_broker.agentcore
    name = "github-delegated"
  }
}

credential "bearer_token" "datadog" {
  endpoints = [https.datadog]

  secret "broker" {
    via  = webhook_broker.defaults
    name = "datadog-api"
  }
}

credential "header_token" "internal" {
  endpoint = https.internal
  header   = "X-Api-Key"

  secret "broker" {
    via  = webhook_broker.local
    name = "github-delegated"
  }
}

profile "omnigent-sandboxes" {
  credentials = [github_oauth.owner-github, bearer_token.datadog, header_token.internal]
}
