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

credential "github_oauth" "owner-github" {
  endpoint    = https.github
  placeholder = "ghp_owner_placeholder"

  secret "broker" {
    via  = webhook_broker.delegated
    name = "github-delegated"
  }
}

credential "bearer_token" "bot-github" {
  endpoint = https.github

  secret "broker" {
    via  = webhook_broker.delegated
    name = "github-bot"
  }
}

profile "sandboxes" {
  credentials = [github_oauth.owner-github, bearer_token.bot-github]
}
