#!/bin/sh
# One positive example per shell rule (see tests/rule_fixtures.rs).
keytool -genkeypair -alias app -keyalg RSA -keysize 3072 -sigalg SHA1withRSA -keystore ks.p12
gpg --batch --quick-gen-key "Ops <ops@example.org>" ky768_cv25519 default never
gpg --batch --quick-add-key FPR elg3072 encr
step certificate create example.org cert.pem key.pem --kty OKP --crv Ed25519
mkcert -ecdsa example.org
