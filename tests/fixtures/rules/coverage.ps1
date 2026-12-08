# One positive example per PowerShell rule (see tests/rule_fixtures.rs).
New-SelfSignedCertificate -DnsName "app.example.org" -KeyAlgorithm ECDSA_nistP384 -CertStoreLocation Cert:\LocalMachine\My
New-SelfSignedCertificate -DnsName "legacy.example.org" -CertStoreLocation Cert:\LocalMachine\My
