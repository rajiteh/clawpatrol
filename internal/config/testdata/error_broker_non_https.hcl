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

endpoint "kubernetes" "cluster" {
  hosts = ["k8s.example.test"]
}

broker "webhook_broker" "delegated" {
  url = "https://broker.example.test/v1/grant"
}

credential "bearer_token" "kube" {
  endpoint = kubernetes.cluster

  secret "broker" {
    via  = webhook_broker.delegated
    name = "kube-token"
  }
}
