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

broker "webhook_broker" "delegated" {
  url = "https://broker.example.test/v1/grant"
}

credential "cookie_token" "gh" {
  endpoint    = https.github
  cookie_name = "session"

  secret "broker" {
    via  = webhook_broker.delegated
    name = "github-delegated"
  }
}
