# Kubernetes Secret checks: the script puts this file in the gateway config
# in place of profile.hcl. The credential reads the token from the Secret
# e2e-k8s-token in the gateway namespace and stamps it on requests to the
# cluster API server. The server then names the ServiceAccount that owns the
# token, which shows which value the gateway injected.
endpoint "kubernetes" "e2e-apiserver" {
  hosts = ["kubernetes.default.svc.cluster.local"]
  # From the kube-root-ca.crt ConfigMap, projected into the config directory.
  ca_cert = "<<file:ca.crt>>"
}

credential "bearer_token" "e2e-k8s-token" {
  endpoint = kubernetes.e2e-apiserver
  secret "kubernetes" {
    name = "e2e-k8s-token"
  }
}

profile "default" {
  credentials = [bearer_token.e2e-k8s-token]
}
