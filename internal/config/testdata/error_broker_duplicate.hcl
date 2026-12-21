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

broker "webhook_broker" "delegated" {
  url = "https://other.example.test/v1/grant"
}
