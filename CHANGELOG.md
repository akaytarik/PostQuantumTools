# Changelog

All notable changes to pqtools. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- **AI-discoverable documentation (`llms.txt`) and revamped bilingual READMEs.**
  Added a repository root [`llms.txt`](llms.txt) index for AI coding assistants,
  LLMs, and search crawlers alongside restructured English and Turkish READMEs
  with architecture Mermaid flowcharts, exposure screenshots, FAQ sections, and
  verified benchmarks.
- **Quantum exposure model (`pqtools exposure`).** Instead of one assumed
  "Q-day", the arrival of a cryptographically relevant quantum computer is a
  log-normal distribution calibrated on the Global Risk Institute's Quantum
  Threat Timeline Report 2025 (within 10 years 28–49 %, within 15 years
  51–70 %); every reading of the survey ranges is one curve, the model averages
  them and shows the most optimistic and most pessimistic readings as a range,
  conditioned on no CRQC existing today. For every quantum-vulnerable finding
  it gives the probability that the data it protects becomes readable while it
  must stay secret (harvest now, decrypt later: plan wave completion plus the
  asset class's shelf life) or that it is still in use when a CRQC exists,
  a cost-of-delay table per shelf life, the expected number of exposed
  findings and, with a traffic capture, the expected readable volume. Computed
  by numerical integration, so the same report gives the same numbers; text,
  Markdown and JSON; `--shelf-life`, `--migration-years`, `--crqc-10y`,
  `--crqc-15y` and `--owner` change the assumptions. The scan report shows the
  headline and the HTML dashboard a card. Findings carry their shelf life
  (`shelf_life_years`).
- **CODEOWNERS routing.** The scan reads the repository's `CODEOWNERS`
  (`.github/`, root, `docs/`, `.gitlab/`; the closest one from the scanned
  directory up to the repository root) and records each finding's owners in
  its `owners` context. GitHub semantics (gitignore patterns without negation,
  `dir/*` for direct children, last match wins) and GitLab semantics
  (sections with default owners, optional sections, approval counts, `!`
  exclusions, relative patterns at any depth, `[...]` and `{a,b}` globs).
  The summary counts open work per owner (`summary.by_owner`: findings,
  critical, high, HNDL, auto-fixable, next deadline; unowned files last),
  shown in the console, Markdown and HTML reports; owners also appear in SARIF
  (`properties.owners`), CSV (new last column `owners`), the plan's work items
  and each finding's location. `--owner` (repeatable, `none` for unowned
  files) narrows `scan`, `report`, `merge`, `plan`, `fix` and `exposure` to
  one team, so each team of a monorepo can gate its own pipeline;
  re-rendered reports keep their scores and only the summary is recomputed.
  The example app has a CODEOWNERS file.
- **AWS load balancer policies, end to end.** HTTPS and TLS listeners in
  Terraform (`aws_lb_listener`, `aws_alb_listener`) and CloudFormation (YAML
  and JSON) that name no security policy are reported
  (`tf.aws.lb-default-ssl-policy`, `cfn.elb-default-ssl-policy`): created
  outside the console they get `ELBSecurityPolicy-2016-08` — TLS 1.0, RSA key
  transport, no TLS 1.3, no post-quantum key exchange. `pqtools fix` moves each
  TLS 1.3 policy to its post-quantum twin with the same protocols and ciphers
  (`…-2021-06` → `…-PQ-2025-09`, FIPS policies to `…-FIPS-PQ-2025-09`), older
  policies to AWS's recommended `ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09`,
  and adds a policy line, aligned for `terraform fmt`, to listeners without
  one; RFC 9151 and unknown policies are left to a person.
- **Container images and compiled programs.** `pqtools scan` reads `docker
  save` archives, OCI image layouts (directory or tar, multi-platform indexes)
  and root file-system tars named on the command line, and finds the
  cryptography that actually ships.
  - Layers are applied in order with whiteouts and opaque directories into a
    private temporary directory; tar names are confined to it (no links,
    devices, absolute paths or `..`) and extraction stops at 8 GiB.
  - Installed packages: dpkg `status` and distroless `status.d/`, apk
    `installed` and Python `METADATA`/`PKG-INFO` — OpenSSL, OpenSSH, GnuTLS,
    NSS, Mbed TLS, wolfSSL, LibreSSL, Botan, liboqs, Go, Java and .NET, with
    upstream versions (epochs, Debian revisions and Alpine releases removed)
    checked against the release that brings post-quantum support.
  - Compiled programs (ELF, PE, Mach-O, WebAssembly) anywhere in a scan:
    version strings of OpenSSL, BoringSSL, LibreSSL, OpenSSH, GnuTLS, NSS, Mbed
    TLS and Node.js, read in overlapping 8 MiB chunks (a 120 MB Node.js binary
    in under a second). Go build information gives the toolchain, the modules
    and the `DefaultGODEBUG` frozen into the program: `bin.go-godebug-disable-pq`
    when `tlsmlkem=0`, `tlssecpmlkem=0` or `tlskyber=0` switch post-quantum TLS
    off (an old `go` line in `go.mod` does that even with Go 1.24), and
    `bin.go-godebug-weak` for `tlsrsakex=1`, `tls3des=1`, `tls10server=1`,
    `x509sha1=1` and `rsa1024min=0`. `GODEBUG` in an image's environment is
    checked too.
  - Keys and configuration files the distribution installed and nobody changed
    (the dpkg `md5sums`/`Conffiles` or apk checksum still matches) are
    suppressed as vendor defaults with the package named; a library found in
    the package database and on disk is reported once, listing the files.
  - `--scanners binaries`; OpenSSH and NSS / LibreSSL post-quantum releases in
    the knowledge base (OpenSSH 9.0 `sntrup761x25519-sha512`, 9.9
    `mlkem768x25519-sha256`, NSS 3.105, LibreSSL 4.3.1).
- **`pqtools sniff`** measures post-quantum key exchange in real traffic,
  passively, from pcap/pcapng captures (gzip-compressed or not, directories)
  and Zeek `ssl.log`, `ssh.log` and `conn.log` (TSV or JSON, with the
  `ssl-log-ext` fields when present).
  - TLS 1.0–1.3 with HelloRetryRequest and STARTTLS (SMTP, IMAP, POP3, FTP,
    LDAP, XMPP, PostgreSQL), QUIC v1/v2 (Initial packets decrypted as RFC 9001
    allows any observer to, CRYPTO frames reassembled) and SSH `KEXINIT`.
  - Every session is classified as post-quantum, pre-standard Kyber draft,
    classical or RSA key transport, and every classical session gets a cause:
    the server declined the post-quantum group the client offered, or the
    client offered none.
  - Sessions and bytes per protocol, server and key exchange; bytes that can
    be recorded today and decrypted later; the post-quantum share after fixing
    the servers that declined.
  - Findings per server and cause (`net.server-declined-pq`,
    `net.classical-kex`, `net.static-rsa`, `net.legacy-tls`, `net.pq-kex-draft`,
    `net.ssh-*` …) flow into `plan`, `diff`, `merge`, `--fail-on` and every
    report format; console, HTML, JSON and Markdown get a traffic section.
  - Streams its input (two million Zeek sessions in about 12 seconds), bounds
    per-flow work and memory, and survives corrupted captures (fuzz test).
  - The capture in `tests/fixtures/sniff` comes from real Node.js 22
    (OpenSSL 3.5), Go 1.24, quic-go, curl and OpenSSH clients and servers;
    [`tools/sniff-lab`](tools/sniff-lab/) rebuilds it.
- **Verified hybrid handshakes in the TLS probe:** the probe generates a real
  ML-KEM key pair, decapsulates the server's ciphertext, runs the TLS 1.3 key
  schedule, decrypts the server's handshake flight and checks its `Finished`
  MAC. Only then is an endpoint reported as "ML-KEM handshake verified"
  (`pq_verified` in JSON). A server whose hybrid key share or `Finished` does
  not verify is reported as `tls.pq-key-agreement-broken`. X25519MLKEM768,
  SecP256r1MLKEM768 and SecP384r1MLKEM1024 follow RFC 10024 and were checked
  against Node.js 22 with OpenSSL 3.5 and Go 1.24 `crypto/tls`.
- **`pqtools fix`** rewrites configuration for post-quantum readiness and
  prints a reviewable unified diff. It covers 48 rules: hybrid ML-KEM groups,
  TLS 1.2/1.3 only, legacy and static-RSA cipher suites, post-quantum SSH key
  exchange, legacy SSH algorithms, strongSwan ML-KEM IKE proposals and IKEv2,
  `GODEBUG` opt-outs, OpenSSL `default_md`, OpenVPN `auth`, PostgreSQL
  `scram-sha-256` and MySQL `caching_sha2_password`. Targets: nginx,
  ingress-nginx, Apache httpd, HAProxy, Caddy, Traefik, Envoy, `openssl.cnf`,
  OpenVPN, PostgreSQL, MySQL, Dovecot, Tomcat, Spring Boot, Kafka,
  Elasticsearch, OpenSSH, strongSwan, Node.js and Go.
  - Dry run by default; `--apply` writes atomically and keeps
    `<file>.pqtools.bak`; `--check` exits 1 while changes are pending;
    `--format text|diff|json`.
  - `--openssl` and `--openssh` turn changes the installed versions would
    reject into manual items instead of breaking the service; `--group` and
    `--profile cnsa2` choose `SecP384r1MLKEM1024`.
  - Every change states what it requires, what clients lose and the command
    that validates it, where the server has one (`nginx -t`, `sshd -t`,
    `haproxy -c`, `doveconf -n`, `mysqld --validate-config` …). What cannot be
    rewritten safely (`pg_hba.conf`, WireGuard pre-shared keys, PostgreSQL ≤ 17
    `ssl_ecdh_curve`) is listed as manual work with the reason.
  - Files in test directories are left alone unless `--include-tests`.
- **`pqtools explain`** for a rule, a finding of a saved report (unique id
  prefix) or an algorithm: what it finds, why it matters, how to fix it and the
  exact change `pqtools fix` makes. Curated guides for 34 rules in English and
  Turkish. `explain --all --format markdown` generates the
  [rule reference](docs/rules.md).
- **Readiness projection in `pqtools plan`:** the readiness score after each
  wave (text, Markdown, HTML), and work items `pqtools fix` can rewrite are
  marked.
- **First-flight test in the TLS probe:** sends a ClientHello with a real-size
  hybrid key share (a valid ML-KEM encapsulation key plus X25519 or a
  P-256/P-384 point, about 1.6 KB like browsers send) split across two TCP
  segments. Servers, load balancers and middleboxes that fail it are reported
  as `tls.pq-first-flight-failed` and the endpoint is not counted as
  post-quantum ready. Reports record `hybrid_first_flight` and
  `client_hello_bytes`.
- **`scan --project <name>`**: the project is stored in the report, and
  `pqtools merge` prefixes paths of different projects so identical relative
  paths stay apart.
- **`scan --probe-config`**: opt-in to probe the endpoints listed under
  `[probe]` in `.pqtools.toml`.
- **62 new detection rules** (332 in 16 packs, previously 270 in 15):
  - SAML, WS-Security and XAdES: XML Signature and XML Encryption algorithm
    URIs (RSA-PKCS#1 v1.5 key transport and CBC block encryption reported as
    broken), Java `SignatureMethod` / `XMLCipher` constants.
  - PKCS#11 mechanisms (`CKM_RSA_*`, `CKM_EC*`, `CKM_DES*` …, and the PKCS#11
    3.2 `CKM_ML_KEM`, `CKM_ML_DSA`, `CKM_SLH_DSA` as quantum-safe),
    `pkcs11-tool --key-type`.
  - WebAuthn / passkeys: COSE algorithm identifiers, including ML-DSA
    (-48, -49, -50).
  - Windows CNG (`BCRYPT_*_ALGORITHM`, including `BCRYPT_MLKEM_ALGORITHM` and
    `BCRYPT_MLDSA_ALGORITHM`) and CryptoAPI `CALG_*` identifiers.
  - Android Keystore `KeyProperties` (algorithms, digests, PKCS#1 encryption
    padding, ECB block mode).
  - Rust `jsonwebtoken` and `rcgen`.
  - A new **Dart/Flutter** pack: PointyCastle, `package:crypto`,
    `package:cryptography`, `package:encrypt`, `basic_utils` and
    `dart_jsonwebtoken`.
  - Configuration: PostgreSQL (`ssl_min_protocol_version`, `ssl_groups` /
    `ssl_ecdh_curve`, MD5 passwords, `pg_hba.conf`), MySQL/MariaDB
    (`tls_version`, `mysql_native_password`), Kafka, Elasticsearch and
    Dovecot.
- MD2 is its own algorithm in the knowledge base (it was an alias of MD4).
- Documentation: [organisation guide](docs/organizations.md)
  ([Türkçe](docs/tr/kurum-rehberi.md)) with roll-out phases, roles, KPIs and
  sector notes; the configuration gate in [CI](docs/ci.md); this changelog.

### Changed

- **Subsystem performance and allocation optimizations across reporting, risk, and KB.**
  Pre-indexed `kb::libraries` with `LazyLock`, added `FastModel` exposure caching
  and reused `plan::build` in HTML dashboards, switched console terminal
  sanitization to direct string cleaning instead of whole-report JSON round-trips,
  indexed CycloneDX `enrich` dependencies via `HashMap` with streaming SHA-256
  BOM UUID generation, split static `EN_CATALOG`/`TR_CATALOG` lookups with
  single-pass template formatting, and avoided intermediate allocations across
  `risk` sorting, `diff` ignoring, CSV cell escaping, and `sniff` Zeek field parsing.
- **Start-up is about 8× faster.** The rule prefilter of a language is
  compiled the first time a file of that language is scanned instead of all
  31 up front, and the embedded packs compile in parallel: an empty scan takes
  0.07 s instead of 0.52 s, `examples/vulnerable-app` 0.13 s instead of
  0.56 s, a 6,300-file tree 0.46 s instead of 0.93 s. Findings are unchanged.
  Dependencies are optimised in debug and test builds, so the test suite runs
  in about 10 seconds instead of 90.
- SARIF rules link to their own entry in the rule reference
  (`docs/rules.md#…`); rules of custom packs link to the rule-writing guide.
  Links use `blob/HEAD`, which follows the default branch.
- The HTML report labels every finding detail (endpoint, group, sessions,
  NIST category, OID …) in English and Turkish instead of showing raw keys.
- `pqtools mosca` also accepts `--migration-years`, the spelling of
  `exposure` and `.pqtools.toml`; `--scanners` help lists `binaries`.
- HMAC-MD5 and HMAC-SHA1 are reported as weak, not broken: collisions do not
  break HMAC. Dedicated `weak-hmac` rules for JavaScript, C#, PHP and Elixir and
  a new `py.hmac.weak`.
- Harvest-now-decrypt-later exposure only applies to public-key
  confidentiality (key exchange, key transport), not to symmetric ciphers or
  hashes.
- `.pqtools.toml` discovery stops at the root of the work tree (`.git`,
  `.hg`, `.svn`); outside a work tree only the start directory is used.
- A scan without findings says what static analysis cannot see instead of
  implying full coverage.
- `pqtools news`: NIST IR 8547 final dated 27 October 2026 with the NIST
  publication as source, the Java 27 release (15 September 2026), the status
  of FIPS 206 and HQC.
- Release workflow: Intel macOS binaries are cross-compiled on the
  Apple-silicon runner (the `macos-13` image was retired). The action uploads
  SARIF with `github/codeql-action/upload-sarif@v4`.

### Fixed

- **Codebase audit fixes across KB, remediation, reporting, and CLI:**
  - Resolved `composite-ml-dsa` parameter sizes, `SHAKE128`/`SHAKE256`/`KMAC128`/`KMAC256`
    OID/hash classification, SHA-3-224 OID lookup, Cargo crate underscore normalization,
    and custom-profile validation before string leaking; guarded `QuantumStatus::Broken`
    status inheritance and tracked unweighted dimension counts alongside weighted totals.
  - Preserved outer quotes, HCL/CloudFormation comments/strings, YAML indentation,
    duplicate guards, and cipher edge cases in `pqtools fix`; exposed manual remediation
    guidance in `pqtools explain` and fixed `ssh.*` snippet / `wireguard.*` size hints.
  - Fixed baseline debt retention and IPv6 endpoint matching in `plan`/`model`/`merge`,
    strict `Lang::from_str` locale subtag matching (`"true"` rejected), missing `report.endpoint`
    and `report.ctx.*` localization keys, early `--fail-on` validation, parent directory creation
    in `init`/`emit`/`fix`, `cbom::enrich` in-place `pqtools:*` updates and `dependsOn` dedup,
    HTML dashboard double-escaping / `Unknown` safe-signal exclusion / CRQC slider range /
    strict JS numeric table sorting, and `CODEOWNERS` GitLab `/` brace expansion & GitHub `/*`.
- `pqtools sniff` keeps the packets before a damaged or cut-off record (a
  capture copied while tcpdump was still writing) and warns, instead of
  rejecting the whole capture with "truncated capture".
- Rule capture groups numbered because a regex cannot repeat a name (`len`,
  `len2` …) share one context key, so reports no longer show `len2`.
- Files with CRLF line ends (a Windows checkout) are matched like LF files:
  rules that span lines, such as Istio `cipherSuites:` lists, no longer miss
  them.
- `pqtools scan` exits with code 2 when none of its targets can be read (a
  mistyped path, an unreadable image) instead of reporting a clean result that
  passes `--fail-on`; with several targets the unreadable ones stay listed as
  issues.
- Re-assessing a saved report (`report --profile`, `merge`) recomputes
  certificate-deadline annotations instead of keeping those of the previous
  profile.
- `pqtools merge` dropped findings when two repositories contained the same
  relative path and snippet (identical finding ids).
- Markdown reports, plans and diffs escape backticks and pipes in paths and
  host names.
- Endpoint group lists name each group once.
- `go.tls.curvepreferences` no longer fires on an empty list.
- Writing to a closed pipe (`pqtools rules | head`) no longer panics; the exit
  codes of `--fail-on` and `fix --check` are kept.

### Security

- Hardened report exporters and CI wrappers: CSV and HTML JavaScript CSV exports
  neutralize formula prefixes preceded by whitespace; Markdown reports escape all
  interpolated header/table cells; SARIF percent-encodes URI paths and enforces
  trailing-slash `automationDetails.id`; GitHub Action disables shell globbing
  around user path/arg inputs, omits empty `--profile`/`--fail-on`, and cleans up
  temporary download directories; pre-commit appends `--` before passed filenames;
  and `CODEOWNERS` discovery stops at the enclosing work-tree boundary.
- A `.pqtools.toml` inside a scanned repository can no longer make
  `pqtools scan` open network connections: endpoints listed there are only
  probed with `--probe-config`.
- Private key material — PEM private keys, private JWK members, secret
  settings — is redacted from snippets before it reaches JSON, SARIF, CBOM or
  any other output.
- Console output removes terminal control sequences from file names,
  certificate subjects and server banners.
- TLS probe key shares come from the operating system's random number
  generator.
- `fix --apply` replaces files atomically, keeps owner and permissions, refuses
  files that changed since they were read, and creates backups and temporary
  files exclusively with the original permissions, never through an existing
  symlink.
