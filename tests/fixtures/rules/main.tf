resource "tls_private_key" "k" {
  algorithm = "RSA"
  rsa_bits  = 2048
}
resource "aws_kms_key" "s" {
  customer_master_key_spec = "RSA_4096"
}
resource "aws_lb_listener" "l" {
  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-2021-06"
}
resource "aws_lb_listener" "pq" {
  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09"
}
resource "aws_acm_certificate" "c" {
  key_algorithm = "EC_prime256v1"
}
resource "google_kms_crypto_key" "g" {
  version_template {
    algorithm = "EC_SIGN_P256_SHA256"
  }
}
resource "azurerm_key_vault_key" "a" {
  key_type = "RSA"
  key_size = 2048
}
