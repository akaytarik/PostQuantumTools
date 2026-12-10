# Architecture

```
                 ┌────────────── pqtools scan ──────────────┐
 paths ─► walker ─► per file (rayon) ─► source rules  ─┐     │
          (.gitignore,     │            config parsers ─┤     │
          .pqtoolsignore)  │            dependency     ─┼─► Draft ─► Finding
                           │            key/cert parser ┤     │
                           │            binaries,       │     │
                           │            package DBs    ─┘     │
 images ─► layers + whiteouts ─► temporary root ─► walker ────┤
          (docker save, OCI)        (vendor files unchanged since │
                                     install are suppressed)      │
 hosts ─► pqtools probe ─► TLS HelloRetryRequest / SSH KEXINIT ─┤
          (or scan --probe-tls/--probe-ssh,     + verified hybrid    │
           scan --probe-config for [probe])       handshake          │
 pcap/pcapng ─► pqtools sniff ─► packets ─► flows ─► TLS/QUIC/SSH    │
 Zeek logs   ─►  (streamed)      sessions ─► per-server aggregate ───┘
                                             + TrafficSummary
                                        │
                     kb/ (algorithms, OIDs, curves, TLS/SSH codepoints,
                          libraries, profiles, landscape)
                                        │
                         risk::Engine::assess  (status, score, HNDL,
                                                deadline, policy, summary)
                                        │
          report::render ─► console · JSON · SARIF · CycloneDX CBOM · HTML · Markdown · CSV
          plan::build    ─► migration waves + readiness after each wave
          fix::build     ─► FixPlan (patches + manual items) ─► diff / --apply / --check
          explain        ─► rule, finding or algorithm ─► text / Markdown / JSON
          diff::compare  ─► new / fixed / unchanged
          pqtools merge  ─► ScanReport::merge + dedup ─► re-assessed report
```

## Modules

| Module | Responsibility |
|---|---|
| `scan::walker` | file discovery with the `ignore` crate, default excludes (`node_modules`, `vendor`, `target` …), binary detection, size limit |
| `scan::lang` | language detection from extension and file name |
| `scan::lexer` | replaces comments with spaces so offsets and line numbers stay correct |
| `scan::rules` | loads the TOML rule packs in `rules/` (embedded at build time) and user packs |
| `scan::source` | runs rules, extracts captured algorithm / size / curve / hash, inline `pqtools:ignore` |
| `scan::keys`, `scan::der` | PEM/DER/OpenSSH/PGP/JKS/PKCS#12 parsing; certificate and key assets |
| `scan::config` | structured parsers for OpenSSH, WireGuard and IPsec |
| `scan::deps` | manifest parsers and the crypto-library catalogue |
| `scan::binary` | compiled programs (ELF, PE, Mach-O, WebAssembly): library version strings found in overlapping chunks, Go build information (`debug/buildinfo` layout: toolchain, modules, `DefaultGODEBUG`) and the `GODEBUG` settings that switch ML-KEM off or bring weak algorithms back; merges a library found on disk into the package that installed it |
| `scan::packages` | dpkg, distroless `status.d`, apk and Python package metadata; upstream versions; the files each package installed with their recorded checksums, so unchanged vendor files can be told apart |
| `scan::image` | `docker save` and OCI layouts: a bounds-checked tar reader (ustar, PAX, GNU long names), layers applied with whiteouts into a private temporary directory that nothing can leave, the image configuration's environment; the extracted root is scanned like a directory, with system trees read for binaries and packages only |
| `probe::tls`, `probe::ssh` | hand-written ClientHello / KEXINIT clients; no TLS library involved. The TLS probe also sends a real-size hybrid key share (ML-KEM encapsulation key plus X25519 or P-256/P-384 point) in two TCP segments, the way browsers' ~1.6 KB ClientHello crosses a network, and reports servers or middleboxes that fail it (`tls.pq-first-flight-failed`) |
| `probe::tls13` | minimal TLS 1.3 client (X25519/P-256/P-384 and the hybrids X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024 with a real ML-KEM key pair; AES-GCM, ChaCha20-Poly1305) that decrypts the server's handshake flight to read the certificate chain and, for hybrid groups, checks the server's `Finished` MAC to prove the key agreement worked. It does not validate certificates and never sends application data |
| `probe::starttls` | SMTP, IMAP, POP3, FTP, PostgreSQL and LDAP STARTTLS preambles |
| `sniff::capture` | pcap (µs/ns, both byte orders) and pcapng (sections, interfaces, `if_tsresol`) readers; streaming gzip (`GzReader`, multi-member) |
| `sniff::packet` | Ethernet (802.1Q/QinQ), Linux cooked v1/v2, BSD loopback, raw IP; IPv4/IPv6 with extension headers; TCP and UDP |
| `sniff::flows` | per-flow state: TCP reassembly only as far as the handshake (also after STARTTLS), bytes counted in sequence space, QUIC Initial decryption, attempt caps and idle sweeps that bound memory |
| `sniff::hello`, `sniff::quic`, `sniff::sshwire` | passive parsers for ClientHello / ServerHello / HelloRetryRequest / TLS 1.2 ServerKeyExchange, QUIC v1/v2 Initial packets (RFC 9001 keys, CRYPTO frames) and SSH banners and `KEXINIT` |
| `sniff::zeek` | Zeek `ssl.log` (with `ssl-log-ext`), `ssh.log` and `conn.log`, TSV or JSON, row by row |
| `sniff` | classifies each session (post-quantum, Kyber draft, classical, RSA key transport) and its cause (server declined, client did not offer), aggregates per server and writes findings and the `TrafficSummary` into a normal `ScanReport` |
| `owners` | CODEOWNERS discovery (closest file up to the repository root) and matching with GitHub semantics (gitignore patterns, `dir/*` direct children, last match wins) or GitLab semantics (sections, default owners, `!` exclusions, relative patterns at any depth); per-owner open work for the summary and the `--owner` filter |
| `exposure` | the CRQC timeline model: a family of log-normal arrival curves fitted to the expert survey's ranges (Global Risk Institute 2025), averaged by numerical integration and conditioned on no CRQC today; per-finding horizons from the plan's wave schedule and each finding's shelf life; cost-of-delay table |
| `kb` | the knowledge base; all data is TOML or Rust tables compiled into the binary |
| `risk` | Mosca, profiles, scoring, deadlines, policy ignores, readiness summary |
| `report` | renderers; JSON is the canonical format, everything else can be regenerated with `pqtools report` |
| `plan`, `diff` | migration waves, with the readiness score re-computed after each wave as if its findings were fixed; report comparison and baselines |
| `fix` | maps finding rules to rewrite kinds (hybrid groups, protocol versions, cipher strings, SSH KEX, IKE proposals, password hashing …) per server; edits only the matched line, keeps formatting and quoting, gates group and KEX changes on `--openssl` / `--openssh`, and returns a `FixPlan` of file patches plus manual items with reasons. `--apply` writes atomically next to a `.pqtools.bak` copy |
| `explain` | renders a rule (pattern, status, note, references), a finding from a report, or an algorithm from the knowledge base, together with the `fix` demo for that rule; `--all --format markdown` produces [the rule reference](rules.md) |
| `report::cbom` | CycloneDX 1.6 CBOM and `cbom enrich` (lossless merge into an existing SBOM) |
| `i18n` | English and Turkish catalogues in `locales/` |

## Design choices

- **Offline by default.** Only probes open sockets, and only to the targets
  given on the command line (`probe`, `scan --probe-tls/--probe-ssh`) or listed
  under `[probe]` in `.pqtools.toml`. `scan` reads `[probe]` only with
  `--probe-config`: a `.pqtools.toml` inside a scanned repository cannot make
  pqtools contact hosts.
- **Fixes are reviewable text edits.** `pqtools fix` never runs a service or
  touches files outside the findings it was given. It prints a unified diff by
  default; what it cannot change safely (unknown syntax, a server version that
  would reject the new value, `pg_hba.conf`, WireGuard keys) is listed as manual
  work with the reason instead of being guessed.
- **Single binary.** Rules, knowledge base and translations are embedded with
  `include_str!`; extra rule packs can be added at runtime with `--rules`.
- **Stable fingerprints.** A finding id is a hash of rule, file, matched snippet
  and algorithm plus an occurrence counter. It does not include the line
  number, so baselines and diffs survive unrelated edits.
- **Probing without a TLS stack.** The TLS probe sends a ClientHello with an
  empty `key_share`; the server's HelloRetryRequest names the group it would
  choose. That works for hybrid groups even when the local machine has no
  post-quantum TLS library. The certificate chain of a TLS 1.3 server is
  encrypted, so a second connection runs a classical (EC)DHE handshake far
  enough to decrypt EncryptedExtensions, Certificate and CertificateVerify; the
  key schedule is tested against the RFC 8448 vectors. The SSH probe likewise
  sends one ECDH init to receive the host key, then disconnects.
- **Passive means passive.** `pqtools sniff` never opens a socket. It parses
  handshakes and counts payload bytes but never decrypts application data;
  QUIC Initial packets are the exception RFC 9001 makes for every on-path
  observer. Inputs are streamed and every flow's buffering and parse attempts
  are capped, so a large or hostile capture costs time, not unbounded memory.
- **Offline probe tests.** `probe::mock` runs scripted TLS and SSH servers on
  localhost (HelloRetryRequest, TLS 1.3 with a certificate, TLS 1.2/1.0, static
  RSA, SMTP STARTTLS, IGNORE/DEBUG packets, legacy algorithms) so the probes
  are tested without network access.
