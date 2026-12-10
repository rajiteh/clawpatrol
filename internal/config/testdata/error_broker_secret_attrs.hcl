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

broker "webhook_broker" "agentcore" {
  url = "https://broker.example.test/v1/grant"
}

credential "bearer_token" "k8s-attrs" {
  endpoint = https.github

  secret "broker" {
    via       = webhook_broker.agentcore
    name      = "github-delegated"
    namespace = "default"
    key       = "token"
    keys      = { a = "b" }
  }
}

credential "bearer_token" "bad-name" {
  endpoint = https.github

  secret "broker" {
    via  = webhook_broker.agentcore
    name = "Github_Delegated"
  }
}

credential "bearer_token" "no-via" {
  endpoint = https.github

  secret "broker" {
    name = "github-delegated"
  }
}

credential "bearer_token" "two-sources" {
  endpoint = https.github

  secret "broker" {
    via  = webhook_broker.agentcore
    name = "github-delegated"
  }

  secret "kubernetes" {
    name = "github"
  }
}
