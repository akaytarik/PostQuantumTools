# Migration plan

**PQC readiness: 16/100 — Grade F**

## 1. Remove broken cryptography now

These algorithms are already broken classically. Replace them before any post-quantum work: they are exploitable today.

**Deadline:** 2026-12-08

| Effort (S/M/L) | Algorithm | Rule | Replace with | Findings | Location |
|---|---|---|---|---:|---|
| S | TLS 1.1 | `conf.nginx.protocols-legacy` | TLS 1.3 + X25519MLKEM768 | 1 | `deploy/nginx/site.conf:6` |
| M | TLS 1.1 | `java.jsse.sslcontext-legacy` | TLS 1.3 + X25519MLKEM768 | 1 | `services/auth/src/main/java/com/example/auth/TokenSigner.java:25` |
| M | TLS 1.0 | `js.node.tls-minversion` | TLS 1.3 + X25519MLKEM768 | 1 | `services/web/src/session.ts:19` |
| M | MD5 | `js.node.weak-hash` | SHA-256 / SHA-384 | 1 | `services/web/src/session.ts:16` |
| M | SHA-1 | `py.cryptography.weak-hash` | SHA-256 / SHA-384 | 1 | `services/payments/signing.py:24` |
| M | SHA-1 | `py.hashlib.weak` | SHA-256 / SHA-384 | 1 | `services/payments/signing.py:34` |

## 2. Upgrade crypto libraries and runtimes

Most PQC migration is a library or runtime upgrade away. Upgrading first unlocks ML-KEM and ML-DSA everywhere else.

**Deadline:** 2030-12-31

| Effort (S/M/L) | Algorithm | Rule | Replace with | Findings | Location |
|---|---|---|---|---:|---|
| S | ECDH | `dep.runtime-outdated` | X25519MLKEM768 / ML-KEM-768 | 3 | `services/auth/Dockerfile:1`<br>`services/auth/pom.xml:7`<br>`services/web/package.json:5` |
| S | RSA | `dep.library` | ML-KEM-768 (encryption/key transport) · ML-DSA-65 (signatures) | 4 | `services/payments/requirements.txt:1`<br>`services/payments/requirements.txt:2`<br>`services/web/package.json:7`<br>`services/web/package.json:8` |
| S | RSA | `dep.library-upgrade` | ML-KEM-768 (encryption/key transport) · ML-DSA-65 (signatures) | 1 | `services/auth/pom.xml:13` |

## 3. Hybrid post-quantum key exchange (ML-KEM)

Traffic recorded today can be decrypted once a quantum computer exists (harvest now, decrypt later). Enable hybrid groups such as X25519MLKEM768 first.

**Deadline:** 2030-12-31

| Effort (S/M/L) | Algorithm | Rule | Replace with | Findings | Location |
|---|---|---|---|---:|---|
| S | RSA | `conf.ciphers.static-rsa` | ML-KEM-768 (encryption/key transport) · ML-DSA-65 (signatures) | 1 | `deploy/nginx/site.conf:8` |
| S | ECDH | `conf.nginx.ecdh-curve` | X25519MLKEM768 / ML-KEM-768 | 1 | `deploy/nginx/site.conf:7` |
| M | ECDH P-256 | `js.node.ecdh` | X25519MLKEM768 / ML-KEM-768 | 1 | `services/web/src/session.ts:6` |
| M | ECDH | `py.cryptography.ecdh` | X25519MLKEM768 / ML-KEM-768 | 1 | `services/payments/signing.py:30` |
| M | RSA | `py.cryptography.rsa-padding` | ML-KEM-768 (encryption/key transport) · ML-DSA-65 (signatures) | 1 | `services/payments/signing.py:24` |

## 4. Post-quantum signatures and PKI (ML-DSA / SLH-DSA)

Signatures only need to be quantum-safe before a quantum computer exists, but certificate lifetimes and PKI roll-outs are long: plan the CA and code-signing migration now.

**Deadline:** 2030-12-31

| Effort (S/M/L) | Algorithm | Rule | Replace with | Findings | Location |
|---|---|---|---|---:|---|
| M | RSA-2048 | `cert.public-key` | ML-KEM-768 (encryption/key transport) · ML-DSA-65 (signatures) | 1 | `certs/shop.crt:1` |
| M | ECDSA | `java.jca.signature` | ML-DSA-65 (FIPS 204) | 1 | `services/auth/src/main/java/com/example/auth/TokenSigner.java:18` |
| M | RSA | `js.jwt.algorithm` | ML-KEM-768 (encryption/key transport) · ML-DSA-65 (signatures) | 1 | `services/web/src/session.ts:12` |
| M | RSA | `py.cryptography.rsa-pss` | ML-KEM-768 (encryption/key transport) · ML-DSA-65 (signatures) | 1 | `services/payments/signing.py:15` |

## 5. Crypto hygiene and remaining items

Weak but not urgent items: raise key sizes, hash and cipher strengths to the profile minimums.

**Deadline:** 2035-12-31

| Effort (S/M/L) | Algorithm | Rule | Replace with | Findings | Location |
|---|---|---|---|---:|---|
| S | TLS 1.2 | `conf.nginx.protocols-no13` | TLS 1.3 + X25519MLKEM768 | 1 | `deploy/nginx/site.conf:6` |
| M | TLS | `tf.aws.lb-ssl-policy` | TLS 1.3 + X25519MLKEM768 | 1 | `deploy/terraform/main.tf:10` |
| M | RSA-2048 | `tf.tls.private-key` | ML-KEM-768 (encryption/key transport) · ML-DSA-65 (signatures) | 1 | `deploy/terraform/main.tf:1` |
| M | EC | `java.jca.keypairgenerator` | ML-DSA-65 (signatures) · ML-KEM-768 (key establishment) | 1 | `services/auth/src/main/java/com/example/auth/TokenSigner.java:12` |
| M | EC P-256 | `py.cryptography.ec-keygen` | ML-DSA-65 (signatures) · ML-KEM-768 (key establishment) | 1 | `services/payments/signing.py:29` |
| M | RSA-2048 | `py.cryptography.rsa-keygen` | ML-KEM-768 (encryption/key transport) · ML-DSA-65 (signatures) | 1 | `services/payments/signing.py:9` |

