# Post-Quantum Readiness Report

**PQC readiness: 16/100 — Grade F** · Compliance profile: NIST IR 8547 (final) · Generated: 2026-12-11 20:15 UTC

| Summary | |
|---|---|
| Findings | 30 (1 suppressed) |
| critical | 2 |
| high | 11 |
| medium | 12 |
| low | 5 |
| Harvest-now-decrypt-later exposed | 8 |
| Next deadline | 2026-12-11 |
| Files scanned | 14 |

## Readiness by area

| | Score | |
|---|---:|---|
| Key exchange | 0 | 0/12 |
| Signatures | 0 | 0/9 |
| Crypto hygiene | 67 | 24/36 |
| Symmetric & hashes | 0 | 0/6 |
| Network endpoints | — | 0/0 |

## Open work by owner (CODEOWNERS)

| Owner | Findings | Critical | High | HNDL | Auto-fixable | Next deadline |
|---|---:|---:|---:|---:|---:|---|
| `@example-shop/payments` | 9 | 2 | 4 | 2 | 0 | 2026-12-11 |
| `@example-shop/sre` | 8 | 0 | 4 | 2 | 6 | 2026-12-11 |
| `@example-shop/frontend` | 7 | 0 | 2 | 2 | 1 | 2026-12-11 |
| `@example-shop/identity` | 6 | 0 | 1 | 2 | 0 | 2026-12-11 |
| `@example-shop/security` | 1 | 0 | 1 | 0 | 0 | 2030-12-31 |

## Findings

| Severity | Score | Algorithm | Location | Replace with | Deadline |
|---|---:|---|---|---|---|
| critical | 90 | ECDH<br><sub>ECDH key agreement (pyca/cryptography)</sub> | `services/payments/signing.py:30`<br><sub>@example-shop/payments</sub> | X25519MLKEM768 / ML-KEM-768 | 2030-12-31 |
| critical | 85 | RSA<br><sub>RSA encryption (pyca/cryptography)</sub> | `services/payments/signing.py:24`<br><sub>@example-shop/payments</sub> | ML-KEM-768 (encryption/key transport) · ML-DSA-65 (signatures) | 2030-12-31 |
| high | 84 | ECDH<br><sub>nginx ssl_ecdh_curve has no hybrid post-quantum group (prime256v1:secp384r1)</sub> | `deploy/nginx/site.conf:7`<br><sub>@example-shop/sre</sub> | X25519MLKEM768 / ML-KEM-768 | 2030-12-31 |
| high | 84 | RSA<br><sub>Static RSA key exchange cipher suite enabled (AES256-SHA) — no forward secrecy, harvest-now-decrypt-later exposed</sub> | `deploy/nginx/site.conf:8`<br><sub>@example-shop/sre</sub> | ML-KEM-768 (encryption/key transport) · ML-DSA-65 (signatures) | 2030-12-31 |
| high | 78 | ECDH P-256<br><sub>ECDH P-256 key agreement (node:crypto)</sub> | `services/web/src/session.ts:6`<br><sub>@example-shop/frontend</sub> | X25519MLKEM768 / ML-KEM-768 | 2030-12-31 |
| high | 76 | TLS 1.1<br><sub>TLS 1.1 configured (nginx)</sub> | `deploy/nginx/site.conf:6`<br><sub>@example-shop/sre</sub> | TLS 1.3 + X25519MLKEM768 | 2026-12-11 |
| high | 70 | TLS 1.1<br><sub>TLS 1.1 configured (JSSE SSLContext)</sub> | `services/auth/src/main/java/com/example/auth/TokenSigner.java:25`<br><sub>@example-shop/identity</sub> | TLS 1.3 + X25519MLKEM768 | 2026-12-11 |
| high | 70 | SHA-1<br><sub>SHA-1 hash (pyca/cryptography)</sub> | `services/payments/signing.py:24`<br><sub>@example-shop/payments</sub> | SHA-256 / SHA-384 | 2026-12-11 |
| high | 70 | EC P-256<br><sub>EC P-256 key generation (pyca/cryptography)</sub> | `services/payments/signing.py:29`<br><sub>@example-shop/payments</sub> | ML-DSA-65 (signatures) · ML-KEM-768 (key establishment) | 2035-12-31 |
| high | 70 | RSA-2048<br><sub>RSA-2048 key generation (pyca/cryptography)</sub> | `services/payments/signing.py:9`<br><sub>@example-shop/payments</sub> | ML-KEM-768 (encryption/key transport) · ML-DSA-65 (signatures) | 2035-12-31 |
| high | 70 | TLS 1.0<br><sub>TLS 1.0 configured (node:tls)</sub> | `services/web/src/session.ts:19`<br><sub>@example-shop/frontend</sub> | TLS 1.3 + X25519MLKEM768 | 2026-12-11 |
| high | 68 | RSA-2048<br><sub>Certificate shop.example.com has a RSA-2048 public key (valid until 2031-12-07)</sub> | `certs/shop.crt:1`<br><sub>@example-shop/sre @example-shop/security</sub> | ML-KEM-768 (encryption/key transport) · ML-DSA-65 (signatures) | 2030-12-31 |
| high | 65 | SHA-1<br><sub>SHA-1 hash (hashlib)</sub> | `services/payments/signing.py:34`<br><sub>@example-shop/payments</sub> | SHA-256 / SHA-384 | 2026-12-11 |
| medium | 64 | TLS 1.2<br><sub>nginx ssl_protocols excludes TLS 1.3 (TLSv1.1 TLSv1.2) — no post-quantum key exchange possible</sub> | `deploy/nginx/site.conf:6`<br><sub>@example-shop/sre</sub> | TLS 1.3 + X25519MLKEM768 | 2035-12-31 |
| medium | 64 | RSA-2048<br><sub>RSA-2048 key generation (terraform tls_private_key)</sub> | `deploy/terraform/main.tf:1`<br><sub>@example-shop/sre</sub> | ML-KEM-768 (encryption/key transport) · ML-DSA-65 (signatures) | 2035-12-31 |
| medium | 64 | TLS<br><sub>Load balancer TLS policy ELBSecurityPolicy-2016-08 has no hybrid post-quantum key exchange (use an ELBSecurityPolicy-TLS13-\*-PQ-\* policy)</sub> | `deploy/terraform/main.tf:10`<br><sub>@example-shop/sre</sub> | TLS 1.3 + X25519MLKEM768 | 2035-12-31 |
| medium | 64 | TLS<br><sub>TLS listener grpc sets no ssl_policy, so AWS applies ELBSecurityPolicy-2016-08: TLS 1.0 and RSA key transport, no TLS 1.3 and no post-quantum key exchange</sub> | `deploy/terraform/main.tf:17`<br><sub>@example-shop/sre</sub> | TLS 1.3 + X25519MLKEM768 | 2035-12-31 |
| medium | 62 | RSA<br><sub>RSA signature (pyca/cryptography)</sub> | `services/payments/signing.py:15`<br><sub>@example-shop/payments</sub> | ML-KEM-768 (encryption/key transport) · ML-DSA-65 (signatures) | 2030-12-31 |
| medium | 58 | EC<br><sub>EC key generation (JCA KeyPairGenerator)</sub> | `services/auth/src/main/java/com/example/auth/TokenSigner.java:12`<br><sub>@example-shop/identity</sub> | ML-DSA-65 (signatures) · ML-KEM-768 (key establishment) | 2035-12-31 |
| medium | 58 | MD5<br><sub>MD5 hash (node:crypto)</sub> | `services/web/src/session.ts:16`<br><sub>@example-shop/frontend</sub> | SHA-256 / SHA-384 | 2026-12-11 |
| medium | 50 | ECDSA<br><sub>ECDSA signature (JCA Signature)</sub> | `services/auth/src/main/java/com/example/auth/TokenSigner.java:18`<br><sub>@example-shop/identity</sub> | ML-DSA-65 (FIPS 204) | 2030-12-31 |
| medium | 50 | RSA<br><sub>RSA signature (jsonwebtoken / jose)</sub> | `services/web/src/session.ts:12`<br><sub>@example-shop/frontend</sub> | ML-KEM-768 (encryption/key transport) · ML-DSA-65 (signatures) | 2030-12-31 |
| medium | 48 | ECDH<br><sub>Java 17-jre predates built-in post-quantum support (needs 24+)</sub> | `services/auth/Dockerfile:1`<br><sub>@example-shop/identity</sub> | X25519MLKEM768 / ML-KEM-768 | 2030-12-31 |
| medium | 48 | ECDH<br><sub>Java 17 predates built-in post-quantum support (needs 24+)</sub> | `services/auth/pom.xml:7`<br><sub>@example-shop/identity</sub> | X25519MLKEM768 / ML-KEM-768 | 2030-12-31 |
| medium | 48 | ECDH<br><sub>Node.js &gt;=18 predates built-in post-quantum support (needs 24.7+)</sub> | `services/web/package.json:5`<br><sub>@example-shop/frontend</sub> | X25519MLKEM768 / ML-KEM-768 | 2030-12-31 |
| low | 27 | RSA<br><sub>cryptography 41.0.7: crypto library without post-quantum algorithms (pypi)</sub> | `services/payments/requirements.txt:1`<br><sub>@example-shop/payments</sub> | ML-KEM-768 (encryption/key transport) · ML-DSA-65 (signatures) | 2030-12-31 |
| low | 27 | RSA<br><sub>pyjwt 2.8.0: crypto library without post-quantum algorithms (pypi)</sub> | `services/payments/requirements.txt:2`<br><sub>@example-shop/payments</sub> | ML-KEM-768 (encryption/key transport) · ML-DSA-65 (signatures) | 2030-12-31 |
| low | 15 | RSA<br><sub>org.bouncycastle:bcprov-jdk15on 1.70: upgrade to 1.79+ for standardised post-quantum algorithms</sub> | `services/auth/pom.xml:13`<br><sub>@example-shop/identity</sub> | ML-KEM-768 (encryption/key transport) · ML-DSA-65 (signatures) | 2030-12-31 |
| low | 15 | RSA<br><sub>jsonwebtoken ^9.0.2: crypto library without post-quantum algorithms (npm)</sub> | `services/web/package.json:7`<br><sub>@example-shop/frontend</sub> | ML-KEM-768 (encryption/key transport) · ML-DSA-65 (signatures) | 2030-12-31 |
| low | 15 | RSA<br><sub>node-forge ^1.3.1: crypto library without post-quantum algorithms (npm)</sub> | `services/web/package.json:8`<br><sub>@example-shop/frontend</sub> | ML-KEM-768 (encryption/key transport) · ML-DSA-65 (signatures) | 2030-12-31 |

## Regulatory milestones — NIST IR 8547 (final)

- **2030-12-31** — Quantum-vulnerable public-key algorithms deprecated (all key sizes); 112-bit algorithms disallowed
- **2035-12-31** — Quantum-vulnerable public-key algorithms disallowed

> NIST IR 8547 (final, 2026): RSA, ECDSA, EdDSA, (EC)DH are deprecated after 2030 and disallowed after 2035 regardless of key size. Hybrid modes pairing an approved PQC algorithm remain acceptable. On 3 Dec 2026 NIST announced a revised, more aggressive deprecation timeline; treat these dates as a ceiling.

## Latest PQC developments

- **2026-12-05** — [OpenAI and Anthropic report weaknesses in some currently deployed cryptography](https://openai.com/index/joint-statement-recent-advances-cryptography/): Prioritise moving classical public-key cryptography to NIST PQC (ML-KEM/ML-DSA/SLH-DSA); do not wait for a quantum computer.
- **2026-12-04** — [Netherlands: NCSC and the Quantum-safe Cryptography Network call for faster PQC migration](https://www.dutchitchannel.nl/news/766654/ncsc-pleit-voor-snelle-pqc-migratie): European organisations: plan high-risk systems against 2030 (--profile eu) and start with an inventory and a hybrid TLS roll-out.
- **2026-12-03** — [Cloudflare brings its fully post-quantum target forward from 2029 to 2027](https://blog.cloudflare.com/project-quantum-leap/): Post-quantum authentication (signatures, JWTs, certificates) is now on large providers' 2027 roadmaps, not only key exchange: check JWT and certificate sizes with pqtools plan, and ask your vendors for their dates.
- **2026-12-03** — [NIST: confident in its PQC standards, a more aggressive deprecation timeline is coming](https://www.nist.gov/node/1924576): The 2030/2035 dates in the nist profile are a ceiling, not a target. Until the new timeline is out, plan against an earlier date: use --profile cnsa2 (2033) or lower crqc_year.
- **2026-12-02** — [NSA urges National Security Systems to accelerate PQC migration 'immediately'](https://thehackernews.com/2026/12/nsa-urges-immediate-post-quantum.html): Exactly the pqtools workflow: inventory (scan), TLS 1.3 + hybrid groups (probe), certificate reissue plan (plan).

<sub>pqtools 0.1.0 · Static analysis can miss cryptography that is configured at runtime or compiled into programs without a recognisable library version; treat this report as an inventory starting point, not a certification.</sub>
