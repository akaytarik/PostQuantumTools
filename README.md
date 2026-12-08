# pqtools — post-quantum migration toolkit

[Türkçe](README.tr.md)

`pqtools` finds the cryptography a quantum computer will break, tells you how
urgent each item is under your regulator's deadlines, and turns the result into
a migration plan. It is a single Rust binary with no runtime dependencies and
no network access unless you ask it to probe an endpoint.

```text
$ pqtools scan examples/vulnerable-app
  PQC readiness ████░░░░░░░░░░░░░░░░  16/100  Grade F
    Key exchange           ░░░░░░░░░░░░   0  (0/12)
    Signatures             ░░░░░░░░░░░░   0  (0/9)
    Crypto hygiene         ████████░░░░  66  (23/35)
  Findings: 29 active (+1 suppressed)  2 critical · 11 high · 11 medium · 5 low
  Harvest-now-decrypt-later exposed: 8

  CRITICAL  90  ECDH key agreement (pyca/cryptography)
               services/payments/signing.py:30  ·  quantum-vulnerable  ·  HNDL
               → X25519MLKEM768 / ML-KEM-768
```

## What it does

| Step | Command | Output |
|---|---|---|
| **Inventory** | `pqtools scan <path>` | every use of RSA, ECC, DH, legacy TLS, weak hashes and ciphers in code, certificates, keys, configs, IaC and dependencies |
| **Probe** | `pqtools probe tls\|ssh <host>`, `scan --probe-tls <host>` | whether a live endpoint negotiates hybrid ML-KEM key exchange (X25519MLKEM768, mlkem768x25519-sha256 …), its certificate chain, legacy versions and Terrapin exposure |
| **Assess** | built into every scan | risk score per finding, harvest-now-decrypt-later exposure (Mosca's theorem), deadline from the chosen compliance profile, readiness score A–F |
| **Report** | `-o report.html -o cbom.cdx.json -o results.sarif` | HTML dashboard, CycloneDX 1.6 CBOM, SARIF for code scanning, Markdown, CSV, JSON |
| **Enrich** | `pqtools cbom enrich sbom.cdx.json --scan report.json` | adds the cryptographic inventory to an SBOM from Syft, Trivy or cdxgen without losing anything in it |
| **Plan** | `pqtools plan <path\|report.json>` | five migration waves with grouped work items and effort estimates |
| **Track** | `pqtools diff base.json head.json`, `--baseline` | new / fixed findings per pull request; fail only on new debt |
| **Combine** | `pqtools merge a.json b.json -o all.json -o all.html` | one deduplicated, re-scored report across repositories and probes |

### Coverage

- **Source code:** 270 rules in 15 packs: Python, Java/Kotlin, Go, JavaScript/TypeScript,
  C/C++ (OpenSSL), C#, Rust, PHP, Ruby, Swift, Elixir, shell, plus generic
  patterns. Comments are stripped before matching; key sizes, curves and hash
  names are captured from the call.
- **Certificates and keys:** X.509 (PEM/DER, chains, CSRs), PKCS#1/#8, SEC1,
  OpenSSH, PuTTY, OpenPGP (armored and binary), JWK/JWKS, JKS/JCEKS, PKCS#7/CMS
  (`.p7b`, `.p7s`), PKCS#12 (with `--keystore-password` or
  `PQTOOLS_KEYSTORE_PASSWORD` the certificates and keys inside are listed,
  including legacy RC2/3DES protection), JAR and APK (v2/v3) signatures, DH and
  DSA parameters, `authorized_keys`. Expired certificates and RSASSA-PSS hashes
  are reported. ML-DSA, SLH-DSA and composite ML-DSA certificates are recognised
  as quantum-safe. The password is never written to a report.
- **Configuration and IaC:** nginx, Apache, HAProxy, Caddy, Traefik, Envoy,
  OpenSSL `openssl.cnf`, OpenSSH `sshd_config`/`ssh_config`, OpenVPN, WireGuard
  (pre-shared keys), strongSwan/IPsec (ML-KEM `ke1_` proposals), Spring, Tomcat,
  Postfix, Terraform (AWS/GCP/Azure TLS policies, `tls_private_key`),
  Kubernetes cert-manager and ingress-nginx, CloudFormation.
- **Dependencies:** npm, PyPI, Go modules, Cargo, Maven, Gradle (including
  version catalogs), NuGet, RubyGems, Composer, SwiftPM, Hex, pub, CMake,
  Conan and vcpkg manifests, lockfiles (`package-lock.json`, `yarn.lock`,
  `pnpm-lock.yaml`, `Cargo.lock`, `poetry.lock`, `go.sum` …) and Dockerfiles
  (base-image OpenSSL). A catalogue of crypto libraries
  says which ones ship ML-KEM/ML-DSA and from which version (for example Go
  1.24, Node 24.7, Java 24, .NET 10, OpenSSL 3.5, Bouncy Castle 1.79).
- **Network:** TLS 1.3 group discovery through HelloRetryRequest (hybrid and
  pure ML-KEM, pre-standard Kyber drafts, "supported but not preferred"), the
  TLS 1.3 certificate chain and signature scheme through a minimal handshake,
  ALPN, AES-256 suites for CNSA 2.0, legacy versions, static RSA suites and
  STARTTLS (`--starttls smtp|imap|pop3|ftp|postgres|ldap`); SSH `KEXINIT` in both
  directions, Terrapin (strict key exchange), sntrup761-only servers and the
  host key size. Targets can also live in `.pqtools.toml` under `[probe]`.

## Install

```bash
cargo install --locked --git https://github.com/akaytarik/PostQuantumTools pqtools
```

Or build from a checkout with `cargo build --release` (Rust 1.88 or newer), or
use the container image:

```bash
docker build -t pqtools .
```

```bash
docker run --rm -v "$PWD:/src:ro" pqtools scan /src
```

## Quick start

```bash
pqtools init                                   # writes .pqtools.toml
pqtools scan . -o report.html                  # dashboard
pqtools scan . -o cbom.cdx.json                # CycloneDX 1.6 CBOM
pqtools cbom enrich sbom.cdx.json --scan report.json -o merged.cdx.json
pqtools plan . -f markdown -o MIGRATION.md     # migration plan
pqtools probe tls example.com:443              # only systems you may test
pqtools probe tls smtp://mail.example.com      # STARTTLS (or --starttls smtp)
pqtools probe ssh -f hosts.txt --concurrency 32
pqtools scan . --probe-tls example.com -o report.json
pqtools merge repo-a.json repo-b.json -o all.json -o dashboard.html -o cbom.cdx.json
pqtools news                                   # latest PQC developments
pqtools --lang tr scan .                       # Turkish output
```

`--profile` selects the deadlines used for scoring: `nist` (NIST IR 8547),
`cnsa2`, `eu`, `us-federal` (EO 14412), `uk`, `au`, `ca`, `tr`. Run
`pqtools profiles` for the dates.

## CI

GitHub Actions:

```yaml
permissions:
  contents: read
  security-events: write
steps:
  - uses: actions/checkout@v4
  - uses: akaytarik/PostQuantumTools@main
    with:
      fail-on: high
      profile: nist
```

The action writes the Markdown report to the job summary, uploads SARIF to code
scanning and exposes `readiness`, `grade` and `findings` outputs. See
[docs/ci.md](docs/ci.md) for baselines, pull-request diffs, GitLab and
pre-commit.

## Why now — December 2026

`pqtools news` keeps a dated log in [`kb/landscape.toml`](kb/landscape.toml).
The last weeks changed the urgency:

- **5 Dec 2026:** OpenAI and Anthropic reported weaknesses in the mathematics
  behind some deployed cryptography. NIST's PQC standards are not affected, and
  both companies moved their own migration to the first half of 2027.
- **3 Dec 2026:** NIST said it remains confident in ML-KEM and ML-DSA after
  reviewing the research, asked organisations to "aggressively accelerate"
  their transition and announced a revised, more aggressive deprecation
  timeline. Treat the 2030/2035 dates as a ceiling.
- **2 Dec 2026:** the NSA advisory *Immediate Actions to Push Toward
  Post-Quantum* asks for a public-key inventory, TLS 1.3 with post-quantum
  settings, PQC-capable CAs and certificate reissue. A joint industry statement
  backs PQC adoption "as soon as possible".
- **30 Nov 2026:** a new quantum algorithm for certain module-lattice problems
  was published. The initial assessment: little practical impact on ML-KEM and
  ML-DSA, but a reason to deploy hybrids and keep a hash-based (SLH-DSA/LMS)
  hedge for long-lived roots.
- **28 Oct 2026:** NIST IR 8547 final: RSA, ECDSA, ECDH and EdDSA deprecated
  after 2030 at every key size, disallowed after 2035.

## How scoring works

Each finding gets a 0–100 risk score from its quantum status (broken,
vulnerable, weak), what it protects (key establishment is exposed to
harvest-now-decrypt-later), where it lives (network-facing config, CA,
dependency, test code), confidence, certificate lifetime and asset criticality.
Mosca's theorem (`shelf_life + migration_years > years_to_CRQC`) decides HNDL
exposure. The readiness score weights five areas: key exchange 35, signatures
20, hygiene 20, network 15, symmetric 10. Details:
[docs/methodology.md](docs/methodology.md).

## Documentation

- [Methodology: classification, scoring, deadlines](docs/methodology.md)
- [Architecture](docs/architecture.md)
- [Writing rules](docs/writing-rules.md)
- [CI integration](docs/ci.md)
- [Sample reports](docs/samples/)
- [Security and responsible probing](SECURITY.md)

## Limitations

Static analysis finds cryptography that is written down. It misses algorithms
chosen at runtime, crypto inside compiled binaries and HSM/cloud KMS policies
that are not in the repository. Treat the report as an inventory starting
point, not a certification.

## License

Not yet chosen. Until a license is added, all rights are reserved by the
authors.
