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

credential "bearer_token" "undeclared" {
  endpoint = https.github

  secret "broker" {
    via  = webhook_broker.missing
    name = "github-delegated"
  }
}

credential "bearer_token" "wrong-kind" {
  endpoint = https.github

  secret "broker" {
    via  = https.github
    name = "github-delegated"
  }
}

credential "bearer_token" "not-a-ref" {
  endpoint = https.github

  secret "broker" {
    via  = "delegated"
    name = "github-delegated"
  }
}
