# One positive example per Terraform rule (see tests/rule_fixtures.rs).
resource "aws_cloudfront_distribution" "cdn" {
  viewer_certificate {
    minimum_protocol_version = "TLSv1_2016"
  }
}

resource "aws_transfer_server" "sftp" {
  security_policy_name = "TransferSecurityPolicy-2024-01"
}

resource "google_compute_ssl_policy" "legacy" {
  min_tls_version = "TLS_1_0"
}

resource "azurerm_storage_account" "data" {
  min_tls_version = "TLS1_1"
}

resource "google_kms_crypto_key" "pq" {
  version_template {
    algorithm = "KEM_XWING"
  }
}
