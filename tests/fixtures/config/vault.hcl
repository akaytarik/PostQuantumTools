listener "tcp" {
  address         = "0.0.0.0:8200"
  tls_cert_file   = "/etc/vault/tls.crt"
  tls_key_file    = "/etc/vault/tls.key"
  tls_min_version = "tls11"
  tls_max_version = "tls12"
}
