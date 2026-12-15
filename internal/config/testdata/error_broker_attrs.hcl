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

broker "webhook_broker" "plain-http" {
  url = "http://broker.example.test/v1/grant"
}

broker "webhook_broker" "query" {
  url = "https://user@broker.example.test/v1/grant?x=1"
}

broker "webhook_broker" "ranges" {
  url               = "https://broker.example.test/v1/grant"
  timeout           = "31s"
  max_cache_ttl     = "0s"
  refusal_cache_ttl = "61s"
  refresh_after     = 0.99
}

broker "webhook_broker" "bad-duration" {
  url     = "https://broker.example.test/v1/grant"
  timeout = "soon"
}
