# Brokered credential checks: the script puts this file in the gateway
# config in place of profile.hcl. The credential gets its value from the
# fake broker (fake-broker.yaml) and stamps it on requests to the cluster API
# server. The server names the ServiceAccount that owns the token, which
# shows which value the gateway injected. The script sets SSL_CERT_FILE on
# the gateway to the cluster CA so that the https endpoint trusts the server.
broker "webhook_broker" "e2e" {
  url            = "http://clawpatrol-e2e-fake-broker.clawpatrol-e2e.svc:8080/v1/grant"
  allow_insecure = true
  # Short, so that each mode change of the fake broker shows quickly.
  max_cache_ttl     = "1s"
  refusal_cache_ttl = "0s"
}

endpoint "https" "e2e-apiserver" {
  hosts = ["kubernetes.default.svc.cluster.local"]
}

credential "bearer_token" "e2e-brokered" {
  endpoint = https.e2e-apiserver
  secret "broker" {
    via  = webhook_broker.e2e
    name = "e2e-apiserver"
  }
}

profile "default" {
  credentials = [bearer_token.e2e-brokered]
}
