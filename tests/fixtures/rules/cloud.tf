resource "aws_api_gateway_domain_name" "api" {
  domain_name     = "api.example.com"
  security_policy = "TLS_1_0"
}

resource "aws_db_instance" "orders" {
  engine             = "postgres"
  ca_cert_identifier = "rds-ca-rsa2048-g1"
}

resource "aws_db_instance" "ledger" {
  engine             = "postgres"
  ca_cert_identifier = "rds-ca-ecc384-g1"
}

resource "aws_msk_cluster" "events" {
  cluster_name = "events"
  encryption_info {
    encryption_in_transit {
      client_broker = "TLS_PLAINTEXT"
    }
  }
}

resource "aws_cloudfront_distribution" "site" {
  origin {
    domain_name = "origin.example.com"
    origin_id   = "origin"
    custom_origin_config {
      http_port              = 80
      https_port             = 443
      origin_protocol_policy = "https-only"
      origin_ssl_protocols   = ["TLSv1", "TLSv1.2"]
    }
  }
}

resource "google_compute_ssl_policy" "legacy" {
  name            = "legacy"
  profile         = "COMPATIBLE"
  min_tls_version = "TLS_1_2"
}

resource "google_compute_ssl_policy" "modern" {
  name    = "modern"
  profile = "MODERN"
}

resource "azurerm_application_gateway" "old" {
  ssl_policy {
    policy_type = "Predefined"
    policy_name = "AppGwSslPolicy20150501"
  }
}

resource "azurerm_application_gateway" "older" {
  ssl_policy {
    policy_type = "Predefined"
    policy_name = "AppGwSslPolicy20170401"
  }
}

resource "azurerm_cdn_frontdoor_custom_domain" "www" {
  name = "www"
  tls {
    certificate_type    = "ManagedCertificate"
    minimum_tls_version = "TLS10"
  }
}
