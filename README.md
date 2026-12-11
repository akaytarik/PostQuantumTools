<div align="center">

# pqtools

**Find the cryptography a quantum computer will break, and fix it before the deadline.**

A post-quantum migration toolkit in one offline binary: inventory → risk → plan → fix.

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
[![Türkçe](https://img.shields.io/badge/dil-T%C3%BCrk%C3%A7e-e30a17.svg)](README.tr.md)

[Quick start](#quick-start) · [What it does](#what-it-does) · [CI](#ci-integration) · [Docs](#documentation) · [Türkçe](README.tr.md)

</div>

---

`pqtools` finds every use of RSA, ECC, Diffie-Hellman, legacy TLS and weak
hashes and ciphers across your code, certificates, keys, configuration,
infrastructure-as-code, dependencies, container images, live endpoints and
captured traffic. It scores how urgent each finding is under your regulator's
deadlines, turns the result into a wave-by-wave migration plan and writes the
configuration changes for you as a reviewable patch.

It is built for any organisation that relies on cryptography (a bank, a
hospital, a SaaS start-up, a factory, a university) and for the people who
have to answer *"where do we use RSA, and what do we change first?"*. The
[organisation guide](docs/organizations.md) walks through a company-wide
roll-out.

```text
$ pqtools scan examples/vulnerable-app
  PQC readiness ████░░░░░░░░░░░░░░░░  16/100  Grade F
    Key exchange           ░░░░░░░░░░░░   0  (0/12)
    Signatures             ░░░░░░░░░░░░   0  (0/9)
    Crypto hygiene         █████████░░░  67  (24/36)
    Symmetric & hashes     ░░░░░░░░░░░░   0  (0/6)

  Findings: 30 active (+1 suppressed)  2 critical · 11 high · 12 medium · 5 low
  Harvest-now-decrypt-later exposed: 8
  Open work by owner (CODEOWNERS): @example-shop/payments ×9 · @example-shop/sre ×8 · …

Top findings
  CRITICAL  90  ECDH key agreement (pyca/cryptography)
               services/payments/signing.py:30  ·  quantum-vulnerable  ·  HNDL  ·  Deadline 2030-12-31
               → X25519MLKEM768 / ML-KEM-768
```

![HTML dashboard: readiness score, findings by severity and category](docs/images/dashboard.png)

## Highlights

- **One binary, offline by default.** No runtime dependencies, no telemetry,
  no network access unless you ask it to probe an endpoint. Rules, knowledge
  base and translations are compiled in.
- **Everywhere cryptography hides.** Source code in 20+ languages,
  certificates and keystores, server and cloud configuration, Terraform,
  Kubernetes and CloudFormation, lockfiles, container images, compiled
  programs, live TLS/SSH endpoints and packet captures.
- **Answers, not just findings.** A 0–100 risk score per finding,
  harvest-now-decrypt-later exposure (Mosca's theorem), deadlines from 11
  compliance profiles, an A–F readiness grade, a migration plan in five waves
  and a quantum-exposure model built on the Global Risk Institute's expert
  survey.
- **It fixes what it can.** `pqtools fix` rewrites nginx, Apache, HAProxy,
  OpenSSH, strongSwan, AWS load-balancer policies and 15 more to hybrid ML-KEM
  and TLS 1.3, as a patch you review.
- **Standard outputs.** CycloneDX 1.6 CBOM, SARIF 2.1.0 for code scanning, a
  self-contained HTML dashboard, Markdown, CSV and JSON.
- **Built for CI and teams.** GitHub Action, baselines and pull-request diffs,
  `--changed-since`, per-team gates from `CODEOWNERS`, pre-commit hook.
- **English and Turkish** throughout: CLI, reports and documentation.

## Contents

- [Why now](#why-now)
- [Install](#install)
- [Quick start](#quick-start)
- [What it does](#what-it-does)
- [Coverage](#coverage)
- [Fix configuration automatically](#fix-configuration-automatically)
- [Measure real traffic](#measure-real-traffic)
- [Scan container images and compiled programs](#scan-container-images-and-compiled-programs)
- [Owners and quantum exposure](#owners-and-quantum-exposure)
- [Compliance profiles](#compliance-profiles)
- [CI integration](#ci-integration)
- [Output formats](#output-formats)
- [How scoring works](#how-scoring-works)
- [Performance](#performance)
- [Documentation](#documentation)
- [Limitations](#limitations)
- [Contributing](#contributing) · [Security](#security) · [License](#license)

## Why now

Quantum-vulnerable public-key cryptography has fixed end dates, and data
encrypted today can be recorded now and decrypted once a cryptographically
relevant quantum computer (CRQC) exists.

| Milestone | Date |
|---|---|
| NIST FIPS 203 (ML-KEM), 204 (ML-DSA), 205 (SLH-DSA) published | Aug 2024 |
| EU coordinated roadmap: inventory and plans done | end of 2026 |
| NIST IR 8547: RSA, ECDSA, ECDH, EdDSA **deprecated** at every key size | after 2030 |
| EU: critical infrastructure and high-risk systems migrated | end of 2030 |
| NSA CNSA 2.0: national security systems fully migrated | 2033 |
| NIST IR 8547: quantum-vulnerable algorithms **disallowed** | after 2035 |

December 2026 made it more urgent (`pqtools news` keeps the dated log in
[`kb/landscape.toml`](kb/landscape.toml)):

- **5 Dec:** OpenAI and Anthropic reported weaknesses in the mathematics
  behind some deployed cryptography. NIST's PQC standards are not affected;
  both companies moved their own migration to the first half of 2027.
- **3 Dec:** NIST said it remains confident in ML-KEM and ML-DSA, asked
  organisations to "aggressively accelerate" their transition and announced a
  revised, more aggressive deprecation timeline. Treat 2030/2035 as a ceiling.
- **3 Dec:** Cloudflare brought its fully post-quantum target forward from
  2029 to 2027, certificates, JWTs, TLS and SSH included, and will require
  post-quantum cryptography from its critical vendors.
- **2 Dec:** the NSA advisory *Immediate Actions to Push Toward Post-Quantum*
  asks for a public-key inventory, TLS 1.3 with post-quantum settings,
  PQC-capable CAs and certificate reissue: exactly `scan`, `probe` and `plan`.

## Install

**From source** (Rust 1.88 or newer):

```bash
cargo install --locked --git https://github.com/akaytarik/PostQuantumTools pqtools
```

**Container image:**

```bash
docker build -t pqtools https://github.com/akaytarik/PostQuantumTools.git
```

```bash
docker run --rm -v "$PWD:/src:ro" pqtools scan /src
```

**Prebuilt binaries** for Linux (x86_64 glibc and static musl, aarch64),
macOS (Apple silicon, Intel) and Windows (x86_64) are attached to every
tagged release together with `SHA256SUMS`.

**Shell completion:**

```bash
pqtools completions bash > ~/.local/share/bash-completion/completions/pqtools
```

## Quick start

The usual path, from inventory to a fix:

```bash
pqtools init                                  # 1. write a commented .pqtools.toml
pqtools scan . -o report.html -o report.json  # 2. inventory + dashboard
pqtools plan report.json -o MIGRATION.md      # 3. migration plan in five waves
pqtools fix .                                 # 4. reviewable config patch (dry run)
pqtools fix . --apply                         #    write it, keep .pqtools.bak copies
pqtools probe tls example.com:443             # 5. confirm on the live endpoint
```

<details>
<summary><b>More commands</b></summary>

```bash
pqtools scan . -o cbom.cdx.json                # CycloneDX 1.6 CBOM
pqtools cbom enrich sbom.cdx.json --scan report.json -o merged.cdx.json
pqtools explain conf.nginx.ecdh-curve          # why a rule fires, how to fix it
pqtools scan app.tar                           # docker save / OCI image
pqtools scan ./dist                            # compiled programs
pqtools probe tls smtp://mail.example.com      # STARTTLS (or --starttls smtp)
pqtools probe ssh -f hosts.txt --concurrency 32
pqtools sniff capture.pcapng -o traffic.html   # post-quantum share of real traffic
pqtools scan . --probe-tls example.com -o report.json
pqtools merge repo-a.json repo-b.json -o all.json -o dashboard.html -o cbom.cdx.json
pqtools report all.json --owner @org/payments -o payments.html   # one team's view
pqtools exposure . -f markdown -o EXPOSURE.md  # CRQC timeline model
pqtools diff base.json head.json               # new / fixed findings
pqtools scan . --changed-since origin/main     # only what a branch changed
pqtools validate-rules my-rules/               # test your own rule packs
pqtools profiles                               # compliance deadlines
pqtools news                                   # latest PQC developments
pqtools --lang tr scan .                       # Turkish output
```

Only probe systems you own or are authorised to test.

</details>

## What it does

| Step | Command | Output |
|---|---|---|
| **Inventory** | `pqtools scan <path>` | every use of RSA, ECC, DH, legacy TLS, weak hashes and ciphers in code, certificates, keys, configs, IaC and dependencies |
| **Images** | `pqtools scan app.tar`, `pqtools scan ./bin` | the OpenSSL, GnuTLS, NSS, OpenSSH, Go … versions inside container images and compiled programs, installed packages, and Go build settings that switch ML-KEM off |
| **Probe** | `pqtools probe tls\|ssh <host>` | whether a live endpoint negotiates hybrid ML-KEM (X25519MLKEM768, mlkem768x25519-sha256 …), survives a real browser-size post-quantum ClientHello and completes a verified hybrid handshake; its certificate chain, legacy versions and Terrapin exposure |
| **Assess** | every scan | risk score per finding, harvest-now-decrypt-later exposure (Mosca), deadline from the chosen compliance profile, readiness grade A–F |
| **Report** | `-o report.html -o cbom.cdx.json -o results.sarif` | offline HTML dashboard, CycloneDX 1.6 CBOM, SARIF, Markdown, CSV, JSON |
| **Enrich** | `pqtools cbom enrich sbom.cdx.json --scan report.json` | adds the cryptographic inventory to an SBOM from Syft, Trivy or cdxgen without losing anything in it |
| **Plan** | `pqtools plan <path\|report.json>` | five migration waves with work items, effort, the readiness score after each wave, size and bandwidth impact, and a before → after example in the finding's language |
| **Fix** | `pqtools fix <path>` | a reviewable patch for server and TLS configuration; `--apply` writes it, `--check` gates CI |
| **Measure** | `pqtools sniff capture.pcapng`, `pqtools sniff zeek/` | the post-quantum share of sessions and bytes on your network, what can be recorded today and decrypted later, and whether server or client is to blame |
| **Route** | `CODEOWNERS`, `--owner @org/team` | every finding assigned to the team that owns the file; per-team reports, plans, fixes and CI gates |
| **Quantify** | `pqtools exposure <path\|report.json>` | the chance that data protected today becomes readable while it must stay secret, per finding and per year of delay |
| **Explain** | `pqtools explain <rule\|finding\|algorithm>` | what a rule finds, why it matters, how to fix it and the exact change `pqtools fix` makes |
| **Track** | `pqtools diff base.json head.json`, `--baseline` | new and fixed findings per pull request; fail only on new debt |
| **Combine** | `pqtools merge a.json b.json -o all.json` | one deduplicated, re-scored report across repositories and probes |
| **Extend** | `pqtools validate-rules rules/` | checks your own rule packs and runs the `# expect:` / `# ok:` samples next to each rule |

`pqtools plan` orders the work in five waves and simulates the readiness score
after each one; ⚙ marks the items `pqtools fix` can do for you:

![Migration plan with the readiness score after each wave](docs/images/plan.png)

## Coverage

<details>
<summary><b>Source code</b>: 390 rules in 17 packs</summary>

Python, Java/Kotlin (JCA, Bouncy Castle, Android Keystore
`KeyGenParameterSpec`, XML Signature), Go, JavaScript/TypeScript, C/C++
(OpenSSL, Windows CNG and CryptoAPI, PKCS#11), C#, Rust, PHP, Ruby, Swift,
Dart/Flutter, Elixir, Solidity (`ecrecover`, OpenZeppelin ECDSA, the P-256,
BN254 and BLS12-381 precompiles), shell, plus generic patterns: JWT/JOSE, SAML
and XML Signature/Encryption algorithm URIs, WebAuthn/passkey COSE algorithms,
PKCS#11 HSM mechanisms and Web3 libraries such as ethers, noble-curves,
go-ethereum and k256/arkworks. Comments are stripped before matching; key
sizes, curves and hash names are captured from the call. See the
[rule reference](docs/rules.md).

**Crypto agility:** certificate and public-key pinning (OkHttp
`CertificatePinner`, Android `<pin-set>`, `NSPinnedDomains`, HPKP-style
`sha256/…` pins) and fixed-size signature or key buffers. They break when
certificates move to ML-DSA, whose signatures are 2.4–4.6 KB.

</details>

<details>
<summary><b>Certificates and keys</b></summary>

X.509 (PEM/DER, chains, CSRs), PKCS#1/#8, SEC1, OpenSSH, PuTTY, OpenPGP
(armored and binary), JWK/JWKS, JKS/JCEKS, PKCS#7/CMS (`.p7b`, `.p7s`),
PKCS#12 (with `--keystore-password` or `PQTOOLS_KEYSTORE_PASSWORD` the
certificates and keys inside are listed, including legacy RC2/3DES
protection), JAR and APK (v2/v3) signatures, DH and DSA parameters,
`authorized_keys`. Expired certificates and RSASSA-PSS hashes are reported;
ML-DSA, SLH-DSA and composite ML-DSA certificates are recognised as
quantum-safe. The password is never written to a report.

</details>

<details>
<summary><b>Configuration and infrastructure-as-code</b></summary>

nginx, Apache, HAProxy, Caddy, Traefik, Envoy, OpenSSL `openssl.cnf`, OpenSSH
`sshd_config`/`ssh_config`, OpenVPN, WireGuard (pre-shared keys),
strongSwan/IPsec (ML-KEM `ke1_` proposals), Spring, Tomcat, Postfix, Dovecot,
PostgreSQL (`ssl_groups`, `ssl_min_protocol_version`, MD5 passwords,
`pg_hba.conf`), MySQL/MariaDB, Kafka, Elasticsearch/OpenSearch, Redis,
MongoDB, RabbitMQ (including Erlang `advanced.config`), etcd and HashiCorp
Vault.

Terraform (AWS API Gateway, RDS CA, MSK, CloudFront post-quantum TLS and
origin protocols, GCP SSL policy profiles, Azure Application Gateway and Front
Door, `tls_private_key`, AWS HTTPS/TLS listeners without a policy), Azure
Bicep, CloudFormation, Kubernetes cert-manager and ingress-nginx, Istio
(`minProtocolVersion`, cipher suites, mTLS `DISABLE`), Envoy Gateway, Cilium
WireGuard encryption, Docker Compose (Node.js and JVM TLS options) and
Ansible (`community.crypto`).

</details>

<details>
<summary><b>Dependencies</b></summary>

npm, PyPI, Go modules, Cargo, Maven, Gradle (including version catalogs),
NuGet, RubyGems, Composer, SwiftPM, Hex, pub, CMake, Conan and vcpkg
manifests, lockfiles (`package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`,
`Cargo.lock`, `poetry.lock`, `go.sum` …) and Dockerfiles (base-image
OpenSSL). A catalogue of crypto libraries says which ones ship ML-KEM/ML-DSA
and from which version (Go 1.24, Node 24.7, Java 24, .NET 10, OpenSSL 3.5,
Bouncy Castle 1.79 …).

</details>

<details>
<summary><b>Network</b>: active probes</summary>

TLS 1.3 group discovery through HelloRetryRequest (hybrid and pure ML-KEM,
pre-standard Kyber drafts, "supported but not preferred"), the TLS 1.3
certificate chain and signature scheme, ALPN, AES-256 suites for CNSA 2.0,
legacy versions, static RSA suites and STARTTLS
(`--starttls smtp|imap|pop3|ftp|postgres|ldap`).

A first-flight test sends the ~1.6 KB hybrid ClientHello browsers send, split
across two TCP segments, to catch load balancers and middleboxes that break
real post-quantum clients, and completes the hybrid key agreement (ML-KEM
decapsulation, TLS 1.3 key schedule, the server's `Finished` checked): an
endpoint is only called post-quantum when the handshake verifies.

SSH: `KEXINIT` in both directions, Terrapin (strict key exchange),
sntrup761-only servers and the host key size. Targets can also live in
`.pqtools.toml` under `[probe]`; a scan only contacts them with
`--probe-config`, so a scanned repository cannot make pqtools open
connections.

</details>

## Fix configuration automatically

`pqtools fix` turns configuration findings into a patch you review like any
other change. Nothing is written unless you pass `--apply`:

```text
$ pqtools fix examples/vulnerable-app
pqtools fix — 6 change(s) in 3 file(s) · hybrid group X25519MLKEM768

examples/vulnerable-app/deploy/nginx/site.conf
     6  Allow only TLS 1.2 and TLS 1.3 (hybrid key exchange needs TLS 1.3)  [conf.nginx.protocols-legacy, …]
        requires: nginx must use OpenSSL ≥ 1.1.1 for TLS 1.3
     7  Add the hybrid post-quantum group X25519MLKEM768 in front of the existing groups  [conf.nginx.ecdh-curve]
        requires: nginx must use OpenSSL ≥ 3.5 (or BoringSSL / AWS-LC with ML-KEM): …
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

- **What it rewrites:** nginx, ingress-nginx, Apache httpd, HAProxy, Caddy,
  Traefik, Envoy, `openssl.cnf`, OpenVPN, PostgreSQL, MySQL, Dovecot, Tomcat,
  Spring Boot, Kafka, Elasticsearch, OpenSSH (`KexAlgorithms` with
  `mlkem768x25519-sha256`), strongSwan (ML-KEM IKE proposals), Node.js `tls`
  options, Go `tls.Config`, and AWS load-balancer TLS policies in Terraform
  and CloudFormation (each TLS 1.3 policy to its post-quantum twin, older ones
  to `ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09`). Everything else is listed
  as manual work with the reason.
- **It will not break a service it cannot see.** With `--openssl 3.0`, group
  changes that version would reject become manual items; `--openssh 8.9`
  picks `sntrup761x25519-sha512` instead of `mlkem768x25519-sha256`. Each
  change says what it requires and prints the command that validates the
  result (`nginx -t`, `sshd -t`, `haproxy -c` …).
- **Made for CI and review:** `--format diff -o pq.patch` for `git apply`,
  `--check` exits 1 while changes are pending, `--apply` keeps
  `<file>.pqtools.bak`, and `--profile cnsa2` switches to
  `SecP384r1MLKEM1024`.

## Measure real traffic

Code and configuration show what should happen; `pqtools sniff` shows what
does. It reads a packet capture or Zeek logs, never sends a packet, and
reports per server how much real traffic was protected by post-quantum key
exchange and whose fault the rest is:

```text
$ pqtools sniff capture.pcapng -o traffic.html
Captured traffic  1 source(s) · 378 packets · 2026-12-09 10:47 UTC
  Sessions   ██████████░░░░░░░░░░  21 · 48% post-quantum
  Bytes      ████████████░░░░░░░░  111.6 KB · 57% post-quantum
  Recordable now, decryptable later: 48.2 KB in 11 classical session(s)
    Server declined the client's post-quantum offer            6
    Client offered no post-quantum key exchange                5
  → Fixing 4 server(s) that declined post-quantum key exchange raises post-quantum sessions from 48% to 76%.
  By protocol: TLS 14 (50% post-quantum) · QUIC 4 (50% post-quantum) · SSH 3 (33% post-quantum)
```

- **Inputs:** pcap and pcapng (gzip-compressed or not, or a directory of
  them) and Zeek `ssl.log`, `ssh.log` and `conn.log` in TSV or JSON.
  Everything is streamed: two million Zeek sessions take about 12 seconds. A
  capture cut off mid-record keeps every packet before the cut.
- **Protocols:** TLS 1.0–1.3 including HelloRetryRequest and STARTTLS,
  QUIC/HTTP-3 (Initial packets decrypted with the keys RFC 9001 makes public)
  and SSH. Key exchanges are classified as post-quantum, pre-standard Kyber
  draft, classical, or RSA key transport (no forward secrecy).
- **Only metadata is read:** handshakes are parsed and payload bytes counted;
  application data is never decrypted. Findings (`net.server-declined-pq`,
  `net.classical-kex` …) work with `plan`, `diff`, `merge` and `--fail-on`.
- **Reproducible:** [`tools/sniff-lab`](tools/sniff-lab/) rebuilds the test
  capture from real Node.js (OpenSSL 3.5), Go, quic-go, curl and OpenSSH
  clients and servers.

## Scan container images and compiled programs

What a repository asks for is not always what ships. Give `pqtools scan` a
container image or a directory of programs and it reports the cryptography
that is actually inside:

```text
$ docker save alpine:3.19 -o alpine.tar
$ pqtools scan alpine.tar
  MEDIUM    48  OpenSSL 3.1.8 predates built-in post-quantum support (needs 3.5+)
               alpine.tar!/lib/apk/db/installed:458  ·  quantum-vulnerable  ·  HNDL
               → X25519MLKEM768 / ML-KEM-768
```

- **Images:** `docker save` archives, OCI image layouts (directory or tar)
  and root file-system tars. Layers are applied with their whiteouts inside a
  private temporary directory that nothing can leave. Only targets named on
  the command line are unpacked, never a tar found inside a repository.
- **Installed packages:** dpkg (Debian, Ubuntu, distroless), apk (Alpine) and
  Python distributions: OpenSSL, OpenSSH, GnuTLS, NSS, Mbed TLS, wolfSSL, Go,
  Java and .NET with the release that brings post-quantum support.
- **Compiled programs:** ELF, PE, Mach-O and WebAssembly files are searched
  for library version strings, statically linked copies included (a 120 MB
  Node.js binary takes under a second). Go programs are read through their
  build information: a module whose `go.mod` says `go 1.22`, built with Go
  1.24, ships with `tlsmlkem=0` and no ML-KEM, and pqtools says so.
- **Only the image builder's changes count:** files the package manager
  installed and nobody changed are suppressed as vendor defaults; what the
  builder added or edited stays active.

## Owners and quantum exposure

**Who has to act.** With a `CODEOWNERS` file (GitHub or GitLab syntax), every
finding carries the owners of its file and every report shows the open work
per team:

```bash
pqtools report report.json --owner @example-shop/payments -o payments.html
pqtools scan . --owner @example-shop/payments --fail-on high    # this team's CI gate
pqtools fix . --owner @example-shop/sre                         # only their files
```

![Open work per CODEOWNERS owner in the HTML dashboard](docs/images/owners.png)

**What waiting costs.** "When will a quantum computer break RSA?" has no single
answer, so `pqtools exposure` models the arrival of a CRQC on the
[Global Risk Institute's Quantum Threat Timeline Report 2025](https://globalriskinstitute.org/publication/quantum-threat-timeline-report-2025b/)
and asks, for every finding, how likely it is that the data it protects
becomes readable while it must still be secret:

```text
$ pqtools exposure examples/vulnerable-app
When a CRQC may exist
  by 2030  11% (5–17%)
  by 2035  38% (28–49%)
  by 2040  60% (51–70%)

Harvest now, decrypt later
  Migration done by      now   2027   2028   2029   2031   2034
  5-year secrets (6)     16%    22%    27%    33%    44%    57%
  10-year secrets (2)    43%    48%    53%    57%    64%    72%
  Each year of delay adds about 5.5 percentage points for 5-year secrets.
```

The model is deterministic and shows the optimistic and pessimistic ends in
brackets. Use your own assumptions with `--shelf-life`, `--migration-years`,
`--crqc-10y 20-40` and `--crqc-15y 45-65`.

## Compliance profiles

`--profile` selects the deadlines used for scoring (`pqtools profiles` prints
them):

| Profile | Standard | Key exchange | Signatures | Everything |
|---|---|---|---|---|
| `nist` (default) | NIST IR 8547 (final) | 2030 | 2030 | 2035 |
| `cnsa2` | NSA CNSA 2.0 | 2030 | 2030 | 2033 |
| `eu` | EU Coordinated PQC Roadmap | 2030 | 2035 | 2035 |
| `us-federal` | Executive Order 14412 | 2030 | 2031 | 2035 |
| `uk` | UK NCSC migration timeline | 2031 | 2035 | 2035 |
| `au` | Australia ASD ISM | 2030 | 2030 | 2030 |
| `ca` | Canada CCCS roadmap | 2031 | 2035 | 2035 |
| `bsi` | BSI TR-02102-1: hybrid ML-KEM required | 2031 | 2035 | 2035 |
| `anssi` | ANSSI (France): hybridisation mandatory | 2030 | 2030 | 2030 |
| `pci` | PCI DSS v4.0.1 / financial sector | 2030 | 2035 | 2035 |
| `tr` | Türkiye (recommended, EU-aligned) | 2030 | 2035 | 2035 |

All dates are 31 December. Under `bsi` and `anssi`, stand-alone ML-KEM and
ML-DSA are reported as weak until they run in a hybrid. Your own policy goes
in `.pqtools.toml`:

```toml
[risk]
profile = "custom"

[risk.custom_profile]
base = "nist"                  # inherit everything not set here
name = "Acme Bank PQC policy"
kex_deadline = "2029-06-30"
signature_deadline = "2031-12-31"
final_deadline = "2032-12-31"
min_mlkem = 1024               # 512, 768 or 1024
min_mldsa = 87                 # 44, 65 or 87
hybrid_required = true
```

The definition is stored in the JSON report, so `report`, `plan` and `merge`
reproduce the same assessment without the configuration file.

## CI integration

```yaml
name: pqc
on: [push, pull_request]
permissions:
  contents: read
  security-events: write          # SARIF upload to code scanning
jobs:
  pqtools:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0          # for changed-since
      - uses: akaytarik/PostQuantumTools@v0.1.0
        with:
          fail-on: high
          profile: nist
          changed-since: ${{ github.event.pull_request.base.sha }}
```

Until the first release is published, use `@main`. Pinned to a release tag,
the action downloads that release's binary and checks it against the
release's `SHA256SUMS` before running it; otherwise it builds from source. It
writes the Markdown report to the job summary, uploads SARIF to code scanning
and exposes `readiness`, `grade` and `findings` outputs.

[docs/ci.md](docs/ci.md) covers baselines, pull-request diffs,
`pqtools fix --check` as a configuration gate, per-team gates, GitLab CI and
the [pre-commit](https://pre-commit.com) hook.

## Output formats

The format follows the file extension; `-o` can be given several times.

| Extension | Format | Use |
|---|---|---|
| `.html` | self-contained dashboard: light/dark theme, filters, expandable findings, Mosca what-if slider, CSV/JSON export | people |
| `.cdx.json` | CycloneDX 1.6 CBOM | asset inventories, SBOM tooling |
| `.sarif` | SARIF 2.1.0, each rule linked to its reference entry | GitHub / GitLab / Azure DevOps code scanning |
| `.md` | Markdown | job summaries, wikis, tickets |
| `.csv` | one row per finding | spreadsheets |
| `.json` | canonical report | `report`, `plan`, `diff`, `merge`, `--baseline` |

Samples generated from [`examples/vulnerable-app`](examples/vulnerable-app)
are in [docs/samples](docs/samples/).

## How scoring works

Each finding gets a 0–100 risk score from its quantum status (broken,
vulnerable, weak), what it protects (key establishment is exposed to
harvest-now-decrypt-later), where it lives (network-facing configuration, CA,
dependency, test code), confidence, certificate lifetime and asset
criticality. Mosca's theorem (`shelf_life + migration_years > years_to_CRQC`)
decides HNDL exposure. The readiness score weights five areas: key exchange
35, signatures 20, hygiene 20, network 15, symmetric 10. Details:
[docs/methodology.md](docs/methodology.md).

## Performance

Measured with the release build on a 4-core Linux machine:

| Workload | Time |
|---|---|
| Start-up (scan of an empty directory) | 0.07 s |
| `examples/vulnerable-app` (14 files, 31 findings) | 0.13 s |
| 6,300-file Rust source tree, 68 MB | 0.46 s |
| 120 MB Node.js binary | < 1 s |
| 2 million Zeek sessions | ~12 s |

Files are scanned in parallel; a language's rules are compiled the first time
a file of that language is seen.

## Documentation

- [Organisation guide: roll-out, roles, KPIs, sector notes](docs/organizations.md)
  ([Türkçe](docs/tr/kurum-rehberi.md))
- [Methodology: classification, scoring, deadlines](docs/methodology.md)
- [Rule reference](docs/rules.md) (`pqtools explain --all --format markdown`)
- [Writing rules](docs/writing-rules.md)
- [CI integration](docs/ci.md)
- [Architecture](docs/architecture.md)
- [Sample reports](docs/samples/)
- [Changelog](CHANGELOG.md)

## Limitations

Static analysis finds cryptography that is written down. It misses algorithms
chosen at runtime, cryptography compiled into programs without a recognisable
library version string, RPM package databases (RHEL, UBI and Amazon Linux
images are covered through their binaries only) and HSM or cloud KMS policies
that are not in the repository. `pqtools probe` and `pqtools sniff` cover what
actually runs on the network, but only for the endpoints you probe and the
traffic you capture. Treat the report as an inventory starting point, not a
certification. `pqtools fix` edits configuration text: review the patch, run
the validation command it prints and roll it out like any other change.
`pqtools exposure` is a model built on one expert survey, not a forecast.

## Contributing

Bug reports, new rules and translations are welcome. [CONTRIBUTING.md](CONTRIBUTING.md)
explains how to build, test and add a rule; most rules are a few lines of TOML
in [`rules/`](rules/).

## Security

`pqtools scan` opens no network connection unless asked to probe. Only probe
systems you own or are authorised to test. See [SECURITY.md](SECURITY.md) for
responsible probing and how to report a vulnerability.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or
  <https://www.apache.org/licenses/LICENSE-2.0>)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or <https://opensource.org/licenses/MIT>)

at your option.

Unless you explicitly state otherwise, any contribution intentionally
submitted for inclusion in the work by you, as defined in the Apache-2.0
license, shall be dual licensed as above, without any additional terms or
conditions.
