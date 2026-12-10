# pqtools — post-quantum migration toolkit

[Türkçe](README.tr.md)

`pqtools` finds the cryptography a quantum computer will break, tells you how
urgent each item is under your regulator's deadlines, turns the result into a
migration plan and writes the configuration changes for you as a reviewable
patch. It is a single Rust binary with no runtime dependencies and no network
access unless you ask it to probe an endpoint.

It is meant for any organisation that relies on cryptography — a bank, a
hospital, a SaaS start-up, a factory or a university — and for the people who
have to answer "where do we use RSA, and what do we change first?". See the
[organisation guide](docs/organizations.md) for a step-by-step roll-out.

```text
$ pqtools scan examples/vulnerable-app
  PQC readiness ████░░░░░░░░░░░░░░░░  16/100  Grade F
    Key exchange           ░░░░░░░░░░░░   0  (0/12)
    Signatures             ░░░░░░░░░░░░   0  (0/9)
    Crypto hygiene         █████████░░░  67  (24/36)
  Findings: 30 active (+1 suppressed)  2 critical · 11 high · 12 medium · 5 low
  Harvest-now-decrypt-later exposed: 8

  CRITICAL  90  ECDH key agreement (pyca/cryptography)
               services/payments/signing.py:30  ·  quantum-vulnerable  ·  HNDL
               → X25519MLKEM768 / ML-KEM-768
```

![HTML dashboard: readiness score, findings by severity and category](docs/images/dashboard.png)

## What it does

| Step | Command | Output |
|---|---|---|
| **Inventory** | `pqtools scan <path>` | every use of RSA, ECC, DH, legacy TLS, weak hashes and ciphers in code, certificates, keys, configs, IaC and dependencies |
| **Images** | `pqtools scan app.tar`, `pqtools scan ./bin` | the OpenSSL, GnuTLS, NSS, OpenSSH, Go … versions inside container images and compiled programs, installed packages, and Go build settings that switch ML-KEM off; distribution files nobody changed are set apart |
| **Probe** | `pqtools probe tls\|ssh <host>`, `scan --probe-tls <host>` | whether a live endpoint negotiates hybrid ML-KEM key exchange (X25519MLKEM768, mlkem768x25519-sha256 …), whether it survives a real browser-size post-quantum ClientHello, its certificate chain, legacy versions and Terrapin exposure |
| **Assess** | built into every scan | risk score per finding, harvest-now-decrypt-later exposure (Mosca's theorem), deadline from the chosen compliance profile, readiness score A–F |
| **Report** | `-o report.html -o cbom.cdx.json -o results.sarif` | HTML dashboard (light/dark theme, filters by severity, status, category and HNDL, expandable findings with the code and its context, a suppressed/baseline tab, a Mosca what-if slider for the CRQC year, CSV/JSON export of what the filters show — all offline in one file), CycloneDX 1.6 CBOM, SARIF for code scanning, Markdown, CSV, JSON |
| **Enrich** | `pqtools cbom enrich sbom.cdx.json --scan report.json` | adds the cryptographic inventory to an SBOM from Syft, Trivy or cdxgen without losing anything in it |
| **Plan** | `pqtools plan <path\|report.json>` | five migration waves with grouped work items, effort estimates, the readiness score after each wave, the size and bandwidth impact of each change (signatures, keys, ciphertexts, TLS key shares, JWT and cookie limits) and a before → after example in the finding's language or server configuration |
| **Fix** | `pqtools fix <path>` | a reviewable patch for server and TLS configuration: hybrid ML-KEM groups, TLS 1.3, post-quantum SSH key exchange, no legacy ciphers; `--apply` writes it, `--check` gates CI |
| **Measure** | `pqtools sniff capture.pcapng`, `pqtools sniff zeek/` | what share of the sessions and bytes on your network already use post-quantum key exchange, how much can be recorded today and decrypted later, and whether the server or the client is to blame for each classical session — from a packet capture or Zeek logs, without sending a packet |
| **Route** | automatic with a `CODEOWNERS` file, `--owner @org/team` | every finding assigned to the team that owns the file (GitHub and GitLab syntax), open work per team in every report, and one team's own report, plan, fix or CI gate in a monorepo |
| **Quantify** | `pqtools exposure <path\|report.json>` | the chance that data protected today becomes readable while it must stay secret, per finding and per year of delay, from the Global Risk Institute's 2025 expert survey instead of one guessed "Q-day" |
| **Explain** | `pqtools explain <rule\|finding\|algorithm>` | what a rule finds, why it matters, how to fix it and the exact change `pqtools fix` makes |
| **Track** | `pqtools diff base.json head.json`, `--baseline` | new / fixed findings per pull request; fail only on new debt |
| **Combine** | `pqtools merge a.json b.json -o all.json -o all.html` | one deduplicated, re-scored report across repositories and probes (`scan --project <name>` keeps identical paths of different repositories apart) |
| **Review changes** | `pqtools scan . --changed-since origin/main` | only the files a branch or pull request touches (staged, unstaged and untracked files included) |
| **Extend** | `pqtools validate-rules rules/` | checks your own rule packs and runs the `# expect:` / `# ok:` samples written next to each rule |
| **Shell** | `pqtools completions bash\|zsh\|fish\|powershell` | tab completion for every command and option |

`pqtools plan` orders the work in five waves and simulates the readiness score
after each one; ⚙ marks the items `pqtools fix` can do for you:

![Migration plan with the readiness score after each wave](docs/images/plan.png)

### Coverage

- **Source code:** 390 rules in 17 packs: Python, Java/Kotlin (JCA, Bouncy
  Castle, Android Keystore `KeyGenParameterSpec`, XML Signature), Go,
  JavaScript/TypeScript, C/C++ (OpenSSL, Windows CNG and CryptoAPI, PKCS#11),
  C#, Rust, PHP, Ruby, Swift, Dart/Flutter, Elixir, Solidity (`ecrecover`,
  OpenZeppelin ECDSA, the P-256, BN254 and BLS12-381 precompiles), shell, plus
  generic patterns (JWT/JOSE, SAML and XML Signature/Encryption algorithm URIs,
  WebAuthn/passkey COSE algorithms, PKCS#11 HSM mechanisms, Web3 libraries
  such as ethers, noble-curves, go-ethereum and k256/arkworks).
- **Crypto agility:** certificate and public-key pinning (OkHttp
  `CertificatePinner`, Android `<pin-set>`, `NSPinnedDomains`, HPKP-style
  `sha256/…` pins) and fixed-size signature or key buffers, tagged
  `crypto-agility`: they break when certificates move to ML-DSA, whose
  signatures are 2.4–4.6 KB. Comments are stripped before matching; key sizes,
  curves and hash names are captured from the call.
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
  Postfix, Dovecot, PostgreSQL (`ssl_groups`, `ssl_min_protocol_version`, MD5
  passwords, `pg_hba.conf`), MySQL/MariaDB (`tls_version`,
  `mysql_native_password`), Kafka, Elasticsearch/OpenSearch, Redis, MongoDB,
  RabbitMQ (including Erlang `advanced.config`), etcd, HashiCorp Vault;
  Terraform (AWS API Gateway, RDS CA, MSK, CloudFront post-quantum TLS and
  origin protocols, GCP SSL policy profiles, Azure Application Gateway and
  Front Door, `tls_private_key`, AWS HTTPS/TLS listeners without a policy),
  Azure Bicep, CloudFormation, Kubernetes cert-manager and ingress-nginx,
  Istio (`minProtocolVersion`, cipher suites, mTLS `DISABLE`), Envoy Gateway,
  Cilium WireGuard encryption, Docker Compose (Node.js and JVM TLS options) and
  Ansible (`community.crypto` keys and certificates).
- **Dependencies:** npm, PyPI, Go modules, Cargo, Maven, Gradle (including
  version catalogs), NuGet, RubyGems, Composer, SwiftPM, Hex, pub, CMake,
  Conan and vcpkg manifests, lockfiles (`package-lock.json`, `yarn.lock`,
  `pnpm-lock.yaml`, `Cargo.lock`, `poetry.lock`, `go.sum` …) and Dockerfiles
  (base-image OpenSSL). A catalogue of crypto libraries
  says which ones ship ML-KEM/ML-DSA and from which version (for example Go
  1.24, Node 24.7, Java 24, .NET 10, OpenSSL 3.5, Bouncy Castle 1.79).
- **Container images and compiled programs:** `docker save` archives, OCI
  layouts and root file-system tars; dpkg, apk and Python package databases;
  ELF, PE, Mach-O and WebAssembly files (OpenSSL, BoringSSL, LibreSSL, OpenSSH,
  GnuTLS, NSS, Mbed TLS and Node.js versions, statically linked or not); Go
  build information and the `GODEBUG` defaults frozen into a Go program — see
  [below](#scan-container-images-and-compiled-programs).
- **Network:** TLS 1.3 group discovery through HelloRetryRequest (hybrid and
  pure ML-KEM, pre-standard Kyber drafts, "supported but not preferred"), the
  TLS 1.3 certificate chain and signature scheme through a minimal handshake,
  ALPN, AES-256 suites for CNSA 2.0, legacy versions, static RSA suites and
  STARTTLS (`--starttls smtp|imap|pop3|ftp|postgres|ldap`); a first-flight
  test that sends the ~1.6 KB hybrid ClientHello browsers send, split across two
  TCP segments, to catch load balancers and middleboxes that break real
  post-quantum clients, and completes the hybrid key agreement (ML-KEM
  decapsulation, TLS 1.3 key schedule, the server's `Finished` checked) so an
  endpoint is only called post-quantum when the handshake verifies; SSH `KEXINIT` in both directions, Terrapin (strict key
  exchange), sntrup761-only servers and the host key size. Targets can also
  live in `.pqtools.toml` under `[probe]`; a scan only contacts them with
  `--probe-config`, so a scanned repository cannot make pqtools open
  connections.

## Fix configuration automatically

`pqtools fix` turns configuration findings into a patch you can review like any
other change. Nothing is written unless you pass `--apply`:

```text
$ pqtools fix examples/vulnerable-app
pqtools fix — 6 change(s) in 3 file(s) · hybrid group X25519MLKEM768

examples/vulnerable-app/deploy/nginx/site.conf
     6  Allow only TLS 1.2 and TLS 1.3 (hybrid key exchange needs TLS 1.3)
     7  Add the hybrid post-quantum group X25519MLKEM768 in front of the existing groups
        requires: nginx must use OpenSSL ≥ 3.5 (or BoringSSL / AWS-LC with ML-KEM)
     8  Remove legacy and static-RSA cipher suites: AES256-SHA
  validate: nginx -t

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
  `mlkem768x25519-sha256`), strongSwan (ML-KEM IKE proposals, IKEv2), Node.js
  `tls` options, Go `tls.Config` and AWS load balancer TLS policies in
  Terraform and CloudFormation (each TLS 1.3 policy to its post-quantum twin
  with the same protocols and ciphers, older ones to AWS's recommended
  `ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09`, and a policy line for HTTPS/TLS
  listeners that name none and so silently get `ELBSecurityPolicy-2016-08`).
  Everything else is listed as manual work with the reason (for example
  `pg_hba.conf` and WireGuard pre-shared keys).
- **It will not break a service it cannot see.** With `--openssl 3.0`, group
  changes that version would reject (an unknown group name stops nginx from
  starting) become manual items; `--openssh 8.9` picks
  `sntrup761x25519-sha512` instead of `mlkem768x25519-sha256`. Each change
  says what it requires and what clients lose and, where the server has one,
  prints the command that validates the result (`nginx -t`, `sshd -t`,
  `haproxy -c`, `doveconf -n` …).
- **Made for CI and review:** `--format diff -o pq.patch` for `git apply`,
  `--check` exits 1 while changes are pending, `--apply` keeps
  `<file>.pqtools.bak`, test directories are left alone unless
  `--include-tests`, and `--profile cnsa2` switches to `SecP384r1MLKEM1024`.

## Measure real traffic

Code and configuration show what should happen; `pqtools sniff` shows what
does. It reads a packet capture or Zeek logs and reports, per server, how many
real sessions and bytes were protected by post-quantum key exchange, how much
an adversary can record today and decrypt later, and whose fault the rest is.
A server that declined the post-quantum group its client offered is fixed in
one place; a client that offered none needs an upgrade. Nothing is sent on the
network.

```text
$ pqtools sniff capture.pcapng -o traffic.html
Captured traffic  1 source(s) · 378 packets · 2026-12-09 10:47 UTC
  Sessions   ██████████░░░░░░░░░░  21 · 48% post-quantum
  Bytes      ████████████░░░░░░░░  111.6 KB · 57% post-quantum
  Recordable now, decryptable later: 48.2 KB in 11 classical session(s)
    Server declined the client's post-quantum offer            6
    Client offered no post-quantum key exchange                5
    Below TLS 1.3: 2 · RSA key transport: 1
  → Fixing 4 server(s) that declined post-quantum key exchange raises post-quantum sessions from 48% to 76%.
  By protocol: TLS 14 (50% post-quantum) · QUIC 4 (50% post-quantum) · SSH 3 (33% post-quantum)
…
Top findings
  CRITICAL  90  127.0.0.1:18444 (classic.test): in 3 of 3 TLS sessions the client offered post-quantum key exchange but the server chose x25519 — 10.8 KB recorded today can be decrypted later; fix the server
               127.0.0.1:18444 (classic.test)  ·  quantum-vulnerable  ·  HNDL  ·  Deadline 2030-12-31
               → X25519MLKEM768
```

- **Inputs:** pcap and pcapng files (gzip-compressed or not, or a directory of
  them) and Zeek `ssl.log`, `ssh.log` and `conn.log` in TSV or JSON. With
  Zeek's `policy/protocols/ssl/ssl-log-ext` loaded the client's offered groups
  are known, so every classical session gets a cause; `conn.log` adds the byte
  counts. Everything is streamed: two million Zeek sessions take about 12
  seconds.
- **Protocols:** TLS 1.0–1.3 including HelloRetryRequest and STARTTLS (SMTP,
  IMAP, POP3, FTP, LDAP, XMPP, PostgreSQL), QUIC/HTTP-3 (Initial packets are
  decrypted with the keys RFC 9001 makes public, so the hellos inside are
  readable) and SSH. Key exchanges are told apart as post-quantum
  (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, ML-KEM,
  mlkem768x25519-sha256, sntrup761x25519-sha512), pre-standard Kyber drafts
  (to be moved to the standard, not harvestable), classical and RSA key
  transport (no forward secrecy).
- **Output:** a traffic section in every report format (console, HTML, JSON,
  Markdown), one finding per server and cause (`net.server-declined-pq`,
  `net.classical-kex`, `net.static-rsa` …, see `pqtools explain net.`), so
  `plan`, `diff`, `merge` and `--fail-on` work on traffic just as on code.
- **Only metadata is read:** handshakes are parsed and payload bytes counted;
  application data is never decrypted. Reports name servers, SNI names and the
  most frequent client addresses: handle them like other network logs.
- **Reproducible:** [`tools/sniff-lab`](tools/sniff-lab/) builds the capture in
  `tests/fixtures/sniff` from real Node.js (OpenSSL 3.5), Go 1.24, quic-go,
  curl and OpenSSH clients and servers on the loopback interface.

## Scan container images and compiled programs

What a repository asks for is not always what ships. Give `pqtools scan` a
container image or a directory of programs and it reports the cryptography
that is actually inside: the OpenSSL a base image installed, the copy of it a
vendor linked statically, the Go build setting that quietly switches
post-quantum key exchange off.

```text
$ docker save alpine:3.19 -o alpine.tar
$ pqtools scan alpine.tar
Targets: alpine.tar (alpine:3.19)  ·  Files scanned: 88  ·  Duration: 967 ms
  PQC readiness ████████░░░░░░░░░░░░  36/100  Grade E
  Findings: 1 active (+6 suppressed)  1 medium
Top findings
  MEDIUM    48  OpenSSL 3.1.8 predates built-in post-quantum support (needs 3.5+)
               alpine.tar!/lib/apk/db/installed:458  ·  quantum-vulnerable  ·  HNDL  ·  Deadline 2030-12-31
               → X25519MLKEM768 / ML-KEM-768
```

- **Images:** `docker save` archives (gzip-compressed or not), OCI image
  layouts as a directory or a tar (from a multi-platform index, linux/amd64 is
  chosen) and plain root file-system tars. Layers are applied in order with
  their whiteouts, nothing leaves a private temporary directory (links,
  devices and `..` are never written) and the image's environment is checked
  for `GODEBUG`. Only targets named on the command line are unpacked, never a
  tar found inside a repository.
- **Installed packages:** dpkg (Debian, Ubuntu, distroless), apk (Alpine) and
  Python distributions: OpenSSL, OpenSSH, GnuTLS, NSS, Mbed TLS, wolfSSL, Go,
  Java and .NET with the release that brings post-quantum support.
- **Compiled programs:** ELF, PE, Mach-O and WebAssembly files are searched for
  the version strings of OpenSSL, BoringSSL, LibreSSL, OpenSSH, GnuTLS, NSS,
  Mbed TLS and Node.js, statically linked copies included; a 120 MB Node.js
  binary takes under a second. Go programs are read through their build
  information: toolchain, modules and the `DefaultGODEBUG` the build froze in.
  A module whose `go.mod` still says `go 1.22`, built with Go 1.24, ships with
  `tlsmlkem=0` — no ML-KEM — and `bin.go-godebug-disable-pq` says so;
  `tlsrsakex=1`, `tls3des=1`, `x509sha1=1` and similar settings are reported
  as well.
- **Only the image builder's changes count:** a key or configuration file that
  the package manager installed and that still matches the checksum it
  recorded (dpkg `md5sums` and `Conffiles`, apk `Z:` checksums) is the
  distribution's to migrate. It stays in the report, suppressed as a vendor
  default with the package named; what the builder added or edited stays
  active. A library found both in the package database and on disk is one
  finding that lists the files.
- `--scanners binaries` limits a scan to compiled programs and `--scanners
  deps` to package databases and manifests.

## Know who has to act, and what waiting costs

A finding nobody owns is a finding nobody fixes. When the repository has a
`CODEOWNERS` file (`.github/`, the root, `docs/` or `.gitlab/`), every finding
carries the owners of its file and every report shows the open work per team:

```text
$ pqtools scan examples/vulnerable-app
  Open work by owner (CODEOWNERS): @example-shop/payments ×9 (6 critical + high) · @example-shop/sre ×8 (4 critical + high) · …
$ pqtools report report.json --owner @example-shop/payments -o payments.html
$ pqtools scan . --owner @example-shop/payments --fail-on high    # this team's CI gate
$ pqtools fix . --owner @example-shop/sre                         # only their files
```


![Open work per CODEOWNERS owner in the HTML dashboard](docs/images/owners.png)

- GitHub rules: gitignore patterns, `dir/*` for direct children only, the last
  matching line wins. GitLab rules: sections with default owners, optional
  sections, `!` exclusions, relative patterns matching at any depth. A
  scanned sub-directory is resolved against the repository root; a nested
  project with its own file uses that file.
- `--owner` works on `scan`, `report`, `merge`, `plan`, `fix` and `exposure`;
  `none` selects files nobody owns. Owners appear in JSON, SARIF
  (`properties.owners`), CSV, Markdown, HTML and in the plan's work items.

"When will a quantum computer break RSA?" has no single answer, so `pqtools
exposure` does not pretend it has one. It models the arrival of a
cryptographically relevant quantum computer (CRQC) on the [Global Risk
Institute's Quantum Threat Timeline Report 2025](https://globalriskinstitute.org/publication/quantum-threat-timeline-report-2025b/)
— "quite possible" within 10 years (28–49 %), "likely" within 15 (51–70 %) —
and asks, for every finding, how likely it is that the data it protects
becomes readable while it must still be secret, if the plan's waves are done
on time:

```text
$ pqtools exposure examples/vulnerable-app
When a CRQC may exist
  by 2030  11% (5–17%)
  by 2035  38% (28–49%)
  by 2040  60% (51–70%)
  Median 2038 · 1 in 10 by 2030 · 9 in 10 by 2057

Harvest now, decrypt later: chance that data protected until the migration is done becomes readable while it must stay secret
  Migration done by      now   2027   2028   2029   2031   2034
  5-year secrets (6)     16%    22%    27%    33%    44%    57%
  10-year secrets (2)    43%    48%    53%    57%    64%    72%
  Each year of delay adds about 5.5 percentage points for 5-year secrets.

Most exposed findings (plan waves done one after the other within 3 year(s))
  52% (41–62%)     RSA  services/payments/signing.py:24
                   harvest now, decrypt later · 10-year secrets · migrated in 2028 · @example-shop/payments
```

![Quantum exposure card: CRQC arrival by year and the cost of each year of delay](docs/images/exposure.png)

- **Horizon per finding:** harvest-now-decrypt-later findings must not meet a
  CRQC before their migration year plus the years their data stays secret
  (asset classes in `.pqtools.toml` set it per path); everything else must be
  gone before a CRQC exists. The migration year comes from the plan, its waves
  spread over `risk.migration_years`.
- **Honest ranges:** the arrival time is log-normal; every reading of the
  survey ranges, from the most optimistic to the most pessimistic, is one
  curve, the model averages them and shows the two ends in brackets. Nothing
  is random: the same report always gives the same numbers. With a traffic
  capture (`pqtools sniff`), the recorded classical bytes are turned into the
  volume expected to become readable.
- Your own assumptions: `--shelf-life`, `--migration-years`, `--crqc-10y 20-40`,
  `--crqc-15y 45-65`. Output as text, Markdown or JSON; the scan report shows
  the headline and the HTML dashboard a card.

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
pqtools fix .                                  # reviewable patch (dry run)
pqtools fix . --apply                          # write it, keep .pqtools.bak
pqtools explain conf.nginx.ecdh-curve          # why, and how to fix it
pqtools scan app.tar                           # docker save / OCI image
pqtools scan ./dist                            # compiled programs
pqtools probe tls example.com:443              # only systems you may test
pqtools probe tls smtp://mail.example.com      # STARTTLS (or --starttls smtp)
pqtools probe ssh -f hosts.txt --concurrency 32
pqtools scan . --probe-tls example.com -o report.json
pqtools merge repo-a.json repo-b.json -o all.json -o dashboard.html -o cbom.cdx.json
pqtools report all.json --owner @org/payments -o payments.html   # one team's view
pqtools exposure . -f markdown -o EXPOSURE.md  # CRQC timeline model
pqtools scan . --changed-since origin/main     # only what a branch changed
pqtools validate-rules my-rules/               # test your own rule packs
pqtools news                                   # latest PQC developments
pqtools --lang tr scan .                       # Turkish output
```

`--profile` selects the deadlines used for scoring: `nist` (NIST IR 8547),
`cnsa2`, `eu`, `us-federal` (EO 14412), `uk`, `au`, `ca`, `bsi` (BSI
TR-02102: classical key agreement until 2031, hybrid ML-KEM required), `anssi`
(sensitive systems by 2030, hybridisation mandatory), `pci` (PCI DSS 4.0
requirement 12.3.3 inventory), `tr`, or `custom`. Under `bsi` and `anssi`,
stand-alone ML-KEM and ML-DSA are reported as weak until they run in a hybrid.
Run `pqtools profiles` for the dates. Your own deadlines and minimum
parameter sets go in `.pqtools.toml`:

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

The definition is stored in the JSON report, so `pqtools report`, `plan` and
`merge` reproduce the same assessment without the configuration file.

Shell completion:

```bash
pqtools completions bash > ~/.local/share/bash-completion/completions/pqtools
```

## CI

GitHub Actions:

```yaml
permissions:
  contents: read
  security-events: write
steps:
  - uses: actions/checkout@v4
    with:
      fetch-depth: 0             # for changed-since
  - uses: akaytarik/PostQuantumTools@v0.1.0
    with:
      fail-on: high
      profile: nist
      changed-since: ${{ github.event.pull_request.base.sha }}
```

Until the first release is published, use `@main`. Pinned to a release tag, the action downloads that release's binary for the
runner and checks it against the release's `SHA256SUMS` before running it;
when no binary fits (or the check fails) it builds the tag with `cargo
install`. Pinned to a branch or commit, it builds its own checkout. The action
writes the Markdown report to the job summary, uploads SARIF to code
scanning and exposes `readiness`, `grade` and `findings` outputs. See
[docs/ci.md](docs/ci.md) for baselines, pull-request diffs, `pqtools fix
--check` as a configuration gate, per-team gates with `--owner`, GitLab and
pre-commit.

## Why now — December 2026

`pqtools news` keeps a dated log in [`kb/landscape.toml`](kb/landscape.toml).
The last weeks changed the urgency:

- **5 Dec 2026:** OpenAI and Anthropic reported weaknesses in the mathematics
  behind some deployed cryptography. NIST's PQC standards are not affected, and
  both companies moved their own migration to the first half of 2027.
- **4 Dec 2026:** the Dutch NCSC and QvC-NL asked organisations to start their
  post-quantum migration now, backing the EU roadmap (high-risk systems first,
  2030 for central government).
- **3 Dec 2026:** Cloudflare brought its fully post-quantum target forward from
  2029 to 2027, including post-quantum certificates, JWTs, TLS and SSH, and
  will require post-quantum cryptography from its critical vendors.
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
- **27 Oct 2026:** NIST IR 8547 final: RSA, ECDSA, ECDH and EdDSA deprecated
  after 2030 at every key size, disallowed after 2035.
- **15 Sep 2026:** Java 27 shipped with X25519MLKEM768 as the preferred TLS
  1.3 group: upgrading the runtime is often the cheapest post-quantum fix.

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

- [Organisation guide: roll-out, roles, KPIs, sector notes](docs/organizations.md)
  ([Türkçe](docs/tr/kurum-rehberi.md))
- [Methodology: classification, scoring, deadlines](docs/methodology.md)
- [Rule reference](docs/rules.md) (`pqtools explain --all --format markdown`)
- [Architecture](docs/architecture.md)
- [Writing rules](docs/writing-rules.md)
- [CI integration](docs/ci.md)
- [Sample reports](docs/samples/)
- [Security and responsible probing](SECURITY.md)
- [Changelog](CHANGELOG.md)

## Limitations

Static analysis finds cryptography that is written down. It misses algorithms
chosen at runtime, cryptography compiled into programs without a recognisable
library version string, RPM package databases (RHEL, UBI and Amazon Linux
images are covered through their binaries only) and HSM/cloud KMS policies
that are not in the repository; `pqtools probe` and `pqtools sniff` cover what
actually runs on the network, but only for the endpoints you probe and the
traffic you capture. Treat the report as an inventory starting
point, not a certification. `pqtools fix` edits configuration text: review the
patch, run the validation command it prints and roll it out like any other
change. `pqtools exposure` is a model built on one expert survey, not a
forecast: use it to compare options and explain urgency, with the assumptions
it prints.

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
