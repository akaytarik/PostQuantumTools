<div align="center">

# pqtools

**Post-Quantum Cryptography (PQC) Scanner, CycloneDX 1.6 CBOM Generator & Migration Toolkit**

*Discover → Assess → Plan → Fix → Verify — find cryptography quantum computers break and ship the fix before deadlines.*

[![CI](https://github.com/akaytarik/PostQuantumTools/actions/workflows/ci.yml/badge.svg)](https://github.com/akaytarik/PostQuantumTools/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)
[![Rust 1.88+](https://img.shields.io/badge/rust-1.88%2B-orange.svg?logo=rust)](https://www.rust-lang.org)
[![Platforms](https://img.shields.io/badge/platform-linux%20%7C%20macOS%20%7C%20windows-lightgrey.svg)](#install)
[![Docker](https://img.shields.io/badge/docker-ready-2496ED.svg?logo=docker&logoColor=white)](#install)
<br>
[![NIST FIPS 203 · 204 · 205](https://img.shields.io/badge/NIST-FIPS%20203%20%C2%B7%20204%20%C2%B7%20205-6f42c1.svg)](https://csrc.nist.gov/projects/post-quantum-cryptography)
[![CBOM: CycloneDX 1.6](https://img.shields.io/badge/CBOM-CycloneDX%201.6-2ea44f.svg)](docs/samples/cbom.cdx.json)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-2ea44f.svg)](docs/samples/results.sarif)
[![390 rules](https://img.shields.io/badge/rules-390%20in%2017%20packs-informational.svg)](docs/rules.md)
[![GitHub Action](https://img.shields.io/badge/GitHub%20Action-ready-2088FF.svg?logo=githubactions&logoColor=white)](#ci-integration)
[![llms.txt](https://img.shields.io/badge/AI-llms.txt-7952b3.svg)](llms.txt)
[![Türkçe](https://img.shields.io/badge/dil-T%C3%BCrk%C3%A7e-e30a17.svg)](README.tr.md)

[Quick start](#quick-start) · [Architecture](#architecture) · [What it does](#what-it-does) · [Coverage](#coverage) · [Live probes & traffic](#measure-real-traffic) · [CI integration](#ci-integration) · [FAQ](#faq) · [llms.txt](llms.txt) · [Türkçe](README.tr.md)

<br>

<img src="docs/images/dashboard.png" alt="pqtools HTML dashboard showing PQC readiness score, area breakdown, severity counts, and quantum-vulnerable algorithms" width="92%">

</div>

---

`pqtools` is a fast, offline-first **post-quantum cryptography (PQC) scanner**, **Cryptographic Bill of Materials (CycloneDX 1.6 CBOM)** generator, and automated remediation CLI built in Rust. It discovers every use of RSA, ECDSA, ECDH, EdDSA, Diffie-Hellman, legacy TLS, weak symmetric ciphers, and outdated hashes across **source code, X.509 certificates, cryptographic keys, server configs, Infrastructure-as-Code (Terraform, Kubernetes, CloudFormation, Bicep), software dependencies, OCI/Docker container images, compiled ELF/PE/Mach-O/WASM binaries, live TLS/SSH endpoints, and PCAP/Zeek traffic captures**.

Built for security engineers, DevSecOps teams, platform/SRE leads, and CISOs answering *"where do we depend on quantum-vulnerable cryptography, what is exposed to Harvest-Now-Decrypt-Later (HNDL), and what should we upgrade first?"* — see the [organisation roll-out guide](docs/organizations.md) for company-wide adoption.

```text
$ pqtools scan examples/vulnerable-app
pqtools 0.1.0 — Post-Quantum Readiness Report
Compliance profile: NIST IR 8547 (final)
Targets: examples/vulnerable-app  ·  Files scanned: 14

  PQC readiness ████░░░░░░░░░░░░░░░░  16/100  Grade F
    Key exchange           ░░░░░░░░░░░░   0  (0/12)
    Signatures             ░░░░░░░░░░░░   0  (0/9)
    Crypto hygiene         █████████░░░  67  (24/30)
    Symmetric & hashes     ░░░░░░░░░░░░   0  (0/3)
    Network endpoints      n/a

  Findings: 30 active (+1 suppressed)  2 critical · 11 high · 12 medium · 5 low
  Harvest-now-decrypt-later exposed: 8
  Next deadline: 2026-12-14
  Quantum exposure: Data encrypted today: 16% (9–23%) chance to become readable within its 5-year secrecy period  (pqtools exposure)
  Quantum-vulnerable algorithms: RSA ×9, ECDH ×5, RSA-2048 ×3, SHA-1 ×2, TLS ×2, TLS 1.1 ×2, EC ×1, EC P-256 ×1
  Open work by owner (CODEOWNERS): @example-shop/payments ×9 (6 critical + high) · @example-shop/sre ×8 (4 critical + high) · @example-shop/frontend ×7 (2 critical + high) · @example-shop/identity ×6 (1 critical + high) · @example-shop/security ×1 (1 critical + high)

Top findings
  CRITICAL  90  ECDH key agreement (pyca/cryptography)
               services/payments/signing.py:30  ·  quantum-vulnerable  ·  HNDL  ·  Deadline 2030-12-31  ·  @example-shop/payments
               → X25519MLKEM768 / ML-KEM-768
```

## Architecture

```mermaid
flowchart LR
  IN["Code · Keys · Certs · IaC · Containers · Binaries"] --> SCAN["pqtools scan"]
  LIVE["Live TLS · STARTTLS · SSH Endpoints"] --> PROBE["pqtools probe"]
  NET["PCAP / pcapng · Zeek Logs"] --> SNIFF["pqtools sniff"]
  SCAN --> ENGINE["KB + Risk Engine (Mosca · 11 Profiles · GRI 2025)"]
  PROBE --> ENGINE
  SNIFF --> ENGINE
  ENGINE --> OUT["HTML Dashboard · CycloneDX 1.6 CBOM · SARIF 2.1.0 · MD / CSV / JSON"]
  ENGINE --> PLAN["pqtools plan (5-Wave Roadmap) & pqtools fix (Auto Patch)"]
```

## Highlights

- **Single binary, offline by default.** Zero runtime dependencies, zero telemetry, zero outbound requests unless explicitly asked to `probe` an authorised host. Detection rules, OID/library knowledge bases, and translations are compiled in.
- **Complete cryptographic discovery.** 31 source/config scanners (390 rules in 17 packs), certificates/keystores (X.509, PKCS#12, JWK, JKS, OpenSSH, OpenPGP), 14 package ecosystems & lockfiles, OCI/Docker container images (with dpkg/apk vendor-default filtering), ELF/PE/Mach-O/WASM binaries, active TLS 1.3 / SSH probing, and passive PCAP/Zeek analysis.
- **Decision-ready risk & exposure modeling.** 0–100 risk scores, **Harvest-Now-Decrypt-Later (HNDL)** detection via **Mosca's theorem** (`shelf_life + migration_years > years_to_CRQC`), 11 built-in regulatory profiles (**NIST IR 8547**, **NSA CNSA 2.0**, **EU Roadmap**, **US EO 14412**, **BSI**, **ANSSI**, **UK NCSC**, **AU ASD ISM**, **CA CCCS**, **PCI DSS v4.0.1**, **TR**) plus `[risk.custom_profile]`, A–F readiness grades, 5-wave migration plans, and **Global Risk Institute (GRI) 2025** CRQC timeline probabilities.
- **Automated, safe configuration patches.** `pqtools fix` produces reviewable unified diffs migrating nginx, Apache httpd, HAProxy, Caddy, Traefik, Envoy, OpenSSH, strongSwan, PostgreSQL, MySQL, AWS ALB/NLB (Terraform & CloudFormation), Node.js, Go, and more to hybrid ML-KEM (`X25519MLKEM768`, `SecP384r1MLKEM1024`, `mlkem768x25519-sha256`) and TLS 1.3.
- **Standards-compliant reporting & SBOM enrichment.** Generates **CycloneDX 1.6 CBOM**, merges crypto assets losslessly into existing Syft/Trivy/cdxgen SBOMs (`pqtools cbom enrich`), exports **SARIF 2.1.0** for code scanning, plus an offline interactive HTML dashboard, Markdown, CSV, and canonical JSON.
- **Monorepo & CI-native.** Composite GitHub Action, PR diff & `--baseline` debt gating, `--changed-since`, GitHub/GitLab `CODEOWNERS` routing (`--owner @org/team`), `pre-commit` hook, and full **English and Turkish** support.

## Contents

- [Architecture](#architecture) · [Why now](#why-now) · [Install](#install) · [Quick start](#quick-start)
- [What it does](#what-it-does) · [Coverage](#coverage) · [Fix configuration automatically](#fix-configuration-automatically)
- [Measure real traffic](#measure-real-traffic) · [Scan container images and binaries](#scan-container-images-and-compiled-programs)
- [Owners and quantum exposure](#owners-and-quantum-exposure) · [Compliance profiles](#compliance-profiles)
- [CI integration](#ci-integration) · [Output formats](#output-formats) · [How scoring works](#how-scoring-works)
- [Performance](#performance) · [FAQ](#faq) · [Documentation](#documentation) · [Limitations](#limitations)
- [Contributing](#contributing) · [Security](#security) · [License](#license)

## Why now

Quantum-vulnerable asymmetric cryptography (RSA, ECDSA, ECDH, EdDSA, classical Diffie-Hellman) has fixed regulatory deprecation dates, and encrypted traffic captured today is already exposed to **Harvest-Now-Decrypt-Later (HNDL)** attacks once a cryptographically relevant quantum computer (CRQC) arrives.

| Milestone | Date |
|---|---|
| NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA) published | Aug 2024 |
| EU Coordinated PQC Roadmap: crypto inventories & migration plans due | end of 2026 |
| NIST IR 8547: RSA, ECDSA, ECDH, EdDSA **deprecated** at every key size | after 2030 |
| EU: critical infrastructure and high-risk systems migrated | end of 2030 |
| NSA CNSA 2.0: national security systems exclusively post-quantum | 2033 |
| NIST IR 8547: quantum-vulnerable public-key algorithms **disallowed** | after 2035 |

December 2026 events accelerated transition timelines (`pqtools news` maintains the sourced log in [`kb/landscape.toml`](kb/landscape.toml)):

- **5 Dec:** OpenAI and Anthropic reported mathematical weaknesses in some deployed classical cryptography (NIST PQC standards are unaffected; both pulled their internal migrations forward to H1 2027).
- **3 Dec:** NIST reaffirmed confidence in ML-KEM and ML-DSA, urged organisations to *"aggressively accelerate"* migration, and announced a revised, stricter deprecation schedule. Treat 2030/2035 dates as ceilings.
- **3 Dec:** Cloudflare moved its full post-quantum target forward from 2029 to 2027 across certificates, JWTs, TLS, and SSH.
- **2 Dec:** NSA's *Immediate Actions to Push Toward Post-Quantum* called for immediate public-key inventories, TLS 1.3 with hybrid PQC groups, and PQC certificate readiness (`scan`, `probe`, `plan`).

## Install

**From source** (Rust 1.88 or newer):

```bash
cargo install --locked --git https://github.com/akaytarik/PostQuantumTools pqtools
```

**Container image:**

```bash
docker build -t pqtools https://github.com/akaytarik/PostQuantumTools.git
docker run --rm -v "$PWD:/src:ro" pqtools scan /src
```

**Prebuilt binaries** for Linux (`x86_64` glibc and static `musl`, `aarch64`), macOS (Apple Silicon & Intel), and Windows (`x86_64`) are published on tagged releases alongside `SHA256SUMS`.

**Shell completions:**

```bash
pqtools completions bash > ~/.local/share/bash-completion/completions/pqtools
```

## Quick start

```bash
pqtools init                                  # 1. create .pqtools.toml
pqtools scan . -o report.html -o report.json  # 2. crypto inventory + dashboard
pqtools plan report.json -o MIGRATION.md      # 3. 5-wave migration roadmap
pqtools fix .                                 # 4. reviewable patch (dry run)
pqtools fix . --apply                         #    apply edits safely (.pqtools.bak backups)
pqtools probe tls example.com:443             # 5. verify hybrid ML-KEM on live endpoint
```

<details>
<summary><b>More CLI workflows (CBOM, SBOM enrichment, STARTTLS, PCAP/Zeek, multi-repo merge, teams)</b></summary>

```bash
pqtools scan . -o cbom.cdx.json                # CycloneDX 1.6 CBOM
pqtools cbom enrich sbom.cdx.json --scan report.json -o merged.cdx.json
pqtools explain conf.nginx.ecdh-curve          # rule details + fix preview
pqtools scan app.tar                           # docker save / OCI image archive
pqtools scan ./dist                            # compiled ELF/PE/Mach-O/WASM binaries
pqtools probe tls smtp://mail.example.com      # STARTTLS (or --starttls smtp|imap|pop3|ftp|postgres|ldap)
pqtools probe ssh -f hosts.txt --concurrency 32
pqtools sniff capture.pcapng -o traffic.html   # post-quantum share of network traffic
pqtools scan . --probe-tls example.com -o report.json
pqtools merge repo-a.json repo-b.json -o all.json -o dashboard.html -o cbom.cdx.json
pqtools report all.json --owner @org/payments -o payments.html   # team-scoped dashboard
pqtools exposure . -f markdown -o EXPOSURE.md  # GRI 2025 CRQC timeline risk model
pqtools diff base.json head.json               # pull request delta
pqtools scan . --changed-since origin/main     # incremental branch scan
pqtools validate-rules my-rules/               # validate custom TOML rule packs
pqtools profiles                               # list 11 compliance profiles
pqtools news                                   # recent PQC standards & advisories
pqtools --lang tr scan .                       # Turkish CLI & report output
```

Only probe systems you own or are explicitly authorised to test.

</details>

## What it does

| Step | Command | Outcome |
|---|---|---|
| **Inventory** | `pqtools scan <path>` | Finds RSA, ECC, DH, legacy TLS, weak hashes/ciphers across source, keys, certs, configs, IaC, and dependencies |
| **Images & Binaries** | `pqtools scan app.tar`, `pqtools scan ./bin` | Extracts OpenSSL/GnuTLS/NSS/OpenSSH/Go versions inside Docker/OCI images and compiled binaries (`DefaultGODEBUG` checks) |
| **Live Probe** | `pqtools probe tls\|ssh <host>` | Tests TLS 1.3 hybrid ML-KEM negotiation, browser-size ~1.6 KB split-TCP ClientHello middlebox survival, full RFC 10024 handshake verification, cert chain, STARTTLS, and SSH Terrapin/KEX |
| **Assess** | every scan | Computes 0–100 risk scores, HNDL exposure (Mosca), compliance profile deadlines, and an A–F PQC readiness grade |
| **Report** | `-o report.html -o cbom.cdx.json -o results.sarif` | Writes offline HTML dashboard, CycloneDX 1.6 CBOM, SARIF 2.1.0, Markdown, CSV, and JSON |
| **Enrich SBOM** | `pqtools cbom enrich sbom.cdx.json --scan report.json` | Losslessly augments Syft, Trivy, or cdxgen SBOMs with crypto assets and dependency links |
| **Plan** | `pqtools plan <path\|report.json>` | Orders remediation into 5 waves with effort estimates, readiness projection, key/signature size deltas, and code examples |
| **Fix** | `pqtools fix <path>` | Generates reviewable patches for servers, runtimes & cloud IaC; `--apply` edits atomically, `--check` gates CI |
| **Sniff Traffic** | `pqtools sniff capture.pcapng`, `pqtools sniff zeek/` | Measures post-quantum session & byte share passively (TLS, QUIC/HTTP-3, SSH) and attributes missing PQC support |
| **Route by Owner** | `CODEOWNERS`, `--owner @org/team` | Assigns every finding to code owners and scopes reports, plans, fixes, and CI gates per team |
| **Model Exposure** | `pqtools exposure <path\|report.json>` | Computes HNDL & usage-exposure probabilities and cost-of-delay per shelf life on the GRI 2025 CRQC distribution |
| **Explain & Extend** | `pqtools explain <id>`, `pqtools validate-rules <dir>` | Explains findings/rules with fix previews; validates custom TOML packs against inline tests |
| **Track & Merge** | `pqtools diff`, `--baseline`, `pqtools merge` | Compares PR deltas, suppresses baseline debt, and deduplicates multi-repo reports cleanly |

<p align="center">
  <img src="docs/images/plan.png" alt="5-wave post-quantum migration plan showing readiness score improvement from 16/100 to 100/100" width="90%">
</p>

## Coverage

<details>
<summary><b>Source code & crypto agility</b>: 390 built-in rules in 17 packs</summary>

Python, Java/Kotlin/Scala/Groovy (JCA, Bouncy Castle, Android Keystore `KeyGenParameterSpec`, XML Signature/Encryption), Go, JavaScript/TypeScript, C/C++/ObjC (OpenSSL, Windows CNG & CryptoAPI, PKCS#11), C#, Rust, PHP, Ruby, Swift, Dart/Flutter, Elixir, Solidity (`ecrecover`, OpenZeppelin ECDSA, P-256/BN254/BLS12-381 precompiles), Shell/PowerShell, plus cross-language JWT/JOSE, SAML, WebAuthn/passkey COSE, PKCS#11 HSM mechanisms, and Web3 SDKs (`ethers`, `noble-curves`, `go-ethereum`, `k256`/`arkworks`). Lexer-aware comment stripping keeps line/column offsets exact; see the [rule reference](docs/rules.md).

**Crypto agility:** detects public-key pinning (OkHttp `CertificatePinner`, Android `<pin-set>`, `NSPinnedDomains`, `sha256/…` pins) and fixed-size signature/key buffers likely to break when migrating to 2.4–4.6 KB ML-DSA signatures.

</details>

<details>
<summary><b>Certificates, keys & keystores</b></summary>

X.509 (PEM/DER, chains, CSRs), PKCS#1/#8, SEC1, OpenSSH, PuTTY, OpenPGP (armored & binary), JWK/JWKS, JKS/JCEKS, PKCS#7/CMS (`.p7b`, `.p7s`), encrypted PKCS#12 (`--keystore-password` / `PQTOOLS_KEYSTORE_PASSWORD`), JAR/APK v2/v3 signatures, DH/DSA parameters, `authorized_keys`. Recognizes ML-DSA, SLH-DSA, and composite ML-DSA as quantum-safe; redacts private key material before writing any snippet or report.

</details>

<details>
<summary><b>Server configuration & Infrastructure-as-Code (IaC)</b></summary>

nginx, Apache httpd, HAProxy, Caddy, Traefik, Envoy, OpenSSL `openssl.cnf`, OpenSSH `sshd_config`/`ssh_config`, OpenVPN, WireGuard, strongSwan/IPsec (`ke1_` ML-KEM proposals), Spring Boot, Tomcat, Postfix, Dovecot, PostgreSQL (`ssl_groups`, `ssl_min_protocol_version`, MD5, `pg_hba.conf`), MySQL/MariaDB, Kafka, Elasticsearch/OpenSearch, Redis, MongoDB, RabbitMQ, etcd, and HashiCorp Vault.

Terraform (AWS API Gateway, RDS CA, MSK, CloudFront PQ TLS, ALB/NLB listeners including default legacy policies, GCP SSL policy, Azure Application Gateway & Front Door, `tls_private_key`), Azure Bicep, CloudFormation, Kubernetes (`cert-manager`, `ingress-nginx`, Istio, Envoy Gateway, Cilium WireGuard), Docker Compose, and Ansible (`community.crypto`).

</details>

<details>
<summary><b>Software dependencies, containers & binaries</b></summary>

Manifests & lockfiles for npm, PyPI, Go, Cargo, Maven, Gradle (incl. version catalogs), NuGet, RubyGems, Composer, SwiftPM, Hex, pub, CMake, Conan, vcpkg, and Dockerfiles. Tracks minimum PQC releases across libraries (OpenSSL 3.5, Go 1.24, Node.js 24.7, Java 24 / JDK 27 JEP 527, .NET 10, Bouncy Castle 1.79, `aws-lc-rs`, `rustls`, OpenSSH 9.9 …).

</details>

<details>
<summary><b>Active network probes (TLS 1.3 & SSH)</b></summary>

TLS 1.3 group discovery via `HelloRetryRequest` (hybrid & standalone ML-KEM, Kyber drafts, preferred vs supported groups), certificate chain & signature scheme inspection, ALPN, CNSA 2.0 AES-256 suites, legacy TLS 1.0–1.2, static RSA key transport, and STARTTLS (`smtp`, `imap`, `pop3`, `ftp`, `postgres`, `ldap`). Sends a real ~1.6 KB hybrid `ClientHello` split across two TCP segments (`tls.pq-first-flight-failed`) and verifies ML-KEM decapsulation + server `Finished` MAC per RFC 10024 before marking an endpoint verified. SSH checks `KEXINIT`, strict-KEX Terrapin mitigation, `mlkem768x25519-sha256`, `sntrup761x25519-sha512`, and host key sizes.

</details>

## Fix configuration automatically

`pqtools fix` rewrites configuration findings into reviewable patches without modifying files unless `--apply` is given:

```text
$ pqtools fix examples/vulnerable-app
Using configuration /home/antigravity/akaytarik/PostQuantumTools/examples/vulnerable-app/.pqtools.toml
pqtools fix — 6 change(s) in 3 file(s) · hybrid group X25519MLKEM768

examples/vulnerable-app/deploy/nginx/site.conf
     6  Allow only TLS 1.2 and TLS 1.3 (hybrid key exchange needs TLS 1.3)  [conf.nginx.protocols-legacy, conf.nginx.protocols-no13]
        requires: nginx must use OpenSSL ≥ 1.1.1 for TLS 1.3
     7  Add the hybrid post-quantum group X25519MLKEM768 in front of the existing groups  [conf.nginx.ecdh-curve]
        requires: nginx must use OpenSSL ≥ 3.5 (or BoringSSL / AWS-LC with ML-KEM): older OpenSSL rejects the group name and the service will not start
     8  Remove legacy and static-RSA cipher suites: AES256-SHA  [conf.ciphers.static-rsa]
  validate: nginx -t
…
-    ssl_protocols TLSv1.1 TLSv1.2;
-    ssl_ecdh_curve prime256v1:secp384r1;
-    ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256:AES256-SHA;
+    ssl_protocols TLSv1.2 TLSv1.3;
+    ssl_ecdh_curve X25519MLKEM768:prime256v1:secp384r1;
+    ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256;
```

- **Safe by version:** Pass `--openssl 3.0` or `--openssh 8.9` to downgrade unsupported edits to manual items or fall back safely to `sntrup761x25519-sha512`.
- **CI configuration gate:** `--format diff -o pq.patch`, `--check` (exits 1 while fixes are pending), `--apply` (atomic replace + `.pqtools.bak`), `--profile cnsa2` (`SecP384r1MLKEM1024`).

## Measure real traffic

`pqtools sniff` passively parses packet captures (`.pcap`, `.pcapng`, `.gz`, or truncated captures) and Zeek `ssl.log`/`ssh.log`/`conn.log` without opening sockets or decrypting application data:

```text
$ pqtools sniff capture.pcapng -o traffic.html
Captured traffic  1 source(s) · 378 packets
  Sessions   ██████████░░░░░░░░░░  21 · 48% post-quantum
  Bytes      ████████████░░░░░░░░  111.6 KB · 57% post-quantum
  Recordable now, decryptable later: 48.2 KB in 11 classical session(s)
    Server declined the client's post-quantum offer            6
    Client offered no post-quantum key exchange                5
  → Fixing 4 server(s) that declined post-quantum key exchange raises post-quantum sessions from 48% to 76%.
  By protocol: TLS 14 (50% post-quantum) · QUIC 4 (50% post-quantum) · SSH 3 (33% post-quantum)
```

Covers TLS 1.0–1.3 (incl. HelloRetryRequest & STARTTLS), QUIC v1/v2 Initial packets (RFC 9001), and SSH. Reproducible fixture lab in [`tools/sniff-lab`](tools/sniff-lab/).

## Scan container images and compiled programs

Verify what ships inside built artifacts — not just source manifests:

```text
$ docker save alpine:3.19 -o alpine.tar
$ pqtools scan alpine.tar
  MEDIUM    48  OpenSSL 3.1.8 predates built-in post-quantum support (needs 3.5+)
               alpine.tar!/lib/apk/db/installed:458  ·  quantum-vulnerable  ·  HNDL
               → X25519MLKEM768 / ML-KEM-768
```

Supports `docker save`, OCI image directories/tars, and rootfs tarballs with safe path-confined layer whiteouts, dpkg/apk/Python package inspection (unchanged vendor defaults automatically suppressed), ELF/PE/Mach-O/WASM library scanning, and Go `debug/buildinfo` (`DefaultGODEBUG` flags like `tlsmlkem=0`).

## Owners and quantum exposure

**CODEOWNERS routing:** Automatically assigns findings from GitHub or GitLab `CODEOWNERS` so teams filter dashboards and CI gates cleanly:

```bash
pqtools report report.json --owner @example-shop/payments -o payments.html
pqtools scan . --owner @example-shop/payments --fail-on high
```

<p align="center">
  <img src="docs/images/owners.png" alt="Open work per CODEOWNERS owner showing findings, critical/high counts, HNDL exposure, and auto-fixable count" width="90%">
</p>

**Quantum exposure modeling (`pqtools exposure`):** Fits deterministic log-normal curves to the [Global Risk Institute Quantum Threat Timeline Report 2025](https://globalriskinstitute.org/publication/quantum-threat-timeline-report-2025b/) conditioned on no CRQC today:

```text
$ pqtools exposure examples/vulnerable-app
Quantum exposure
Model: Global Risk Institute, Quantum Threat Timeline Report 2025. A cryptographically relevant quantum computer (CRQC) within 10 years: 28–49%; within 15 years: 51–70%.

When a CRQC may exist
  by 2030  11% (5–17%)
  by 2035  38% (28–49%)
  by 2040  60% (51–70%)
  by 2045  75% (68–82%)
  Median 2038 · 1 in 10 by 2030 · 9 in 10 by 2057

Harvest now, decrypt later: chance that data protected until the migration is done becomes readable while it must stay secret
  Migration done by      now   2027   2028   2029   2031   2034
  5-year secrets (6)     16%    22%    27%    33%    44%    57%
  10-year secrets (2)    43%    48%    53%    57%    64%    72%
  Each year of delay adds about 5.5 percentage points for 5-year secrets.
```

<p align="center">
  <img src="docs/images/exposure.png" alt="Quantum exposure dashboard card showing CRQC arrival probabilities and Harvest-Now-Decrypt-Later delay matrix" width="90%">
</p>

## Compliance profiles

Select regulatory deadlines and minimum strengths via `--profile` (`pqtools profiles`):

| Profile | Standard | Key exchange | Signatures | Everything |
|---|---|---|---|---|
| `nist` (default) | NIST IR 8547 (final) | 2030 | 2030 | 2035 |
| `cnsa2` | NSA CNSA 2.0 | 2030 | 2030 | 2033 |
| `eu` | EU Coordinated PQC Roadmap | 2030 | 2035 | 2035 |
| `us-federal` | US Executive Order 14412 | 2030 | 2031 | 2035 |
| `uk` | UK NCSC migration timeline | 2031 | 2035 | 2035 |
| `au` | Australia ASD ISM | 2030 | 2030 | 2030 |
| `ca` | Canada CCCS roadmap | 2031 | 2035 | 2035 |
| `bsi` | BSI TR-02102-1 (hybrid ML-KEM mandatory) | 2031 | 2035 | 2035 |
| `anssi` | ANSSI France (hybrid mandatory) | 2030 | 2030 | 2030 |
| `pci` | PCI DSS v4.0.1 / financial sector | 2030 | 2035 | 2035 |
| `tr` | Türkiye (recommended, EU-aligned) | 2030 | 2035 | 2035 |

Under `bsi` and `anssi`, non-hybrid lattice algorithms are marked `weak` until paired classically. Define organisation-specific policies under `[risk.custom_profile]` in `.pqtools.toml`.

## CI integration

```yaml
name: pqc
on: [push, pull_request]
permissions:
  contents: read
  security-events: write          # upload SARIF to GitHub Code Scanning
jobs:
  pqtools:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0          # required for changed-since
      - uses: akaytarik/PostQuantumTools@main
        with:
          fail-on: high
          profile: nist
          changed-since: ${{ github.event.pull_request.base.sha }}
```

The action publishes Markdown step summaries, uploads SARIF 2.1.0 alerts, and outputs `readiness`, `grade`, `findings`, and `report-dir` (holding `report.json`, `report.sarif`, `report.html`, `report.cdx.json`, and `report.md`). See [docs/ci.md](docs/ci.md) for `--baseline`, `pqtools fix --check`, GitLab CI, and [`.pre-commit-hooks.yaml`](.pre-commit-hooks.yaml).

## Output formats

| Extension | Format | Use |
|---|---|---|
| `.html` | Self-contained HTML dashboard (light/dark, search/filters, Mosca slider, CSV/JSON export) | Human review & stakeholders |
| `.cdx.json` | CycloneDX 1.6 CBOM | Cryptographic asset inventory & SBOM enrichment |
| `.sarif` | SARIF 2.1.0 with rule reference links | GitHub / GitLab / Azure DevOps code scanning |
| `.md` | Markdown | PR summaries, wikis, tickets |
| `.csv` | Flat CSV table (with spreadsheet formula neutralization) | Spreadsheets & BI |
| `.json` | Canonical report | `report`, `plan`, `diff`, `merge`, `--baseline` |

Inspect all generated samples in [docs/samples](docs/samples/).

## How scoring works

Findings receive a 0–100 risk score derived from quantum status (`broken`, `vulnerable`, `weak`, `hybrid`, `safe`), HNDL confidentiality exposure (`shelf_life + migration_years > years_to_CRQC`), deployment surface (network endpoint, server config, CA cert, dependency, test code), confidence, certificate expiry against profile deadlines, and asset criticality. The overall PQC readiness score (0–100, grade A–F) weights five dimensions: Key exchange `35`, Signatures `20`, Crypto hygiene `20`, Network endpoints `15`, Symmetric & hashes `10`. Full details in [docs/methodology.md](docs/methodology.md).

## Performance

Measured with the `cargo build --release --locked` binary (`pqtools 0.1.0`):

| Workload | Machine | Time |
|---|---|---|
| Start-up (empty directory scan) | 2-core Linux VM | 0.20 s |
| `src/` (67 Rust files, `--no-config`) | 2-core Linux VM | 0.38 s |
| `examples/vulnerable-app` (14 files, 31 findings) | 2-core Linux VM | 0.40 s |
| 6,300-file Rust source tree (68 MB) | 4-core Linux ref | 0.46 s |
| 120 MB Node.js binary scan | 4-core Linux ref | < 1 s |
| 2 million Zeek sessions (`pqtools sniff`) | 4-core Linux ref | ~12 s |

## FAQ

<details>
<summary><b>How does pqtools generate a CycloneDX 1.6 CBOM without breaking existing SBOM tools?</b></summary>

Pass `-o cbom.cdx.json` to write a schema-validated CycloneDX 1.6 CBOM, or run `pqtools cbom enrich sbom.cdx.json --scan report.json -o merged.cdx.json` to merge algorithms, certificates, keys, protocols, runtimes, and dependency links into an existing Syft, Trivy, or cdxgen SBOM without removing any existing components.

</details>

<details>
<summary><b>Does pqtools test real post-quantum TLS 1.3 handshakes or only banner strings?</b></summary>

`pqtools probe tls` performs a real ML-KEM key encapsulation/decapsulation, runs the TLS 1.3 key schedule, decrypts the server's encrypted handshake flight, and checks the server's `Finished` MAC (RFC 10024) — AND tests split-TCP ~1.6 KB hybrid `ClientHello` first-flight compatibility to catch broken middleboxes and WAFs.

</details>

<details>
<summary><b>Does pqtools send telemetry or make unprompted network requests during code scans?</b></summary>

No. `pqtools` has zero telemetry. `pqtools scan` and `pqtools sniff` are strictly offline unless you explicitly pass `--probe-tls`, `--probe-ssh`, or opt-in `--probe-config` on the CLI. Even a malicious `.pqtools.toml` inside a scanned repo cannot trigger network probes without `--probe-config`.

</details>

<details>
<summary><b>Can teams gate individual services inside a monorepo?</b></summary>

Yes. `pqtools` discovers GitHub and GitLab `CODEOWNERS` automatically and lets each team run scoped gates (`--owner @org/payments --fail-on high`) and generate team-specific HTML dashboards (`pqtools report all.json --owner @org/payments -o payments.html`).

</details>

<details>
<summary><b>Can we add internal proprietary crypto rules or custom regulatory deadlines?</b></summary>

Yes. Write declarative TOML packs (`--rules custom-rules/`) with inline `# expect:` / `# ok:` assertions verified by `pqtools validate-rules`, and configure `[risk.custom_profile]` in `.pqtools.toml`. Custom profile definitions travel inside generated JSON reports for reproducible downstream `report`, `plan`, and `merge` commands.

</details>

## Documentation

- [AI & crawler index (`llms.txt`)](llms.txt)
- [Organisation roll-out guide](docs/organizations.md) ([Türkçe](docs/tr/kurum-rehberi.md))
- [Methodology: classification, scoring & deadlines](docs/methodology.md)
- [Rule reference (`docs/rules.md`)](docs/rules.md)
- [Writing custom rule packs](docs/writing-rules.md)
- [CI/CD integration guide](docs/ci.md)
- [Architecture overview](docs/architecture.md)
- [Sample reports](docs/samples/) · [Changelog](CHANGELOG.md)

## Limitations

Static analysis discovers cryptography present in source, configs, packages, and recognizable compiled library strings; it does not cover algorithms dynamically chosen only at runtime, stripped binaries lacking recognizable version strings, RPM package databases (RPM-based images rely on binary scanning), or unexported cloud KMS/HSM console policies. `pqtools probe` and `pqtools sniff` cover only probed endpoints and captured traffic. Always treat outputs as an inventory starting point, review `pqtools fix` patches with the printed validation commands (`nginx -t`, `sshd -t`), and note `pqtools exposure` is a quantitative survey model rather than a prophecy.

## Contributing · Security · License

- **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md) — rules live in [`rules/`](rules/), translations in [`locales/`](locales/).
- **Security:** Responsible probing rules and private vulnerability disclosure in [SECURITY.md](SECURITY.md).
- **License:** Dual-licensed under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT) at your option.
