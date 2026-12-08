# Architecture

```
                 ┌────────────── pqtools scan ──────────────┐
 paths ─► walker ─► per file (rayon) ─► source rules  ─┐     │
          (.gitignore,     │            config parsers ─┤     │
          .pqtoolsignore)  │            dependency     ─┼─► Draft ─► Finding
                           │            key/cert parser ┘     │
 hosts ─► pqtools probe ─► TLS HelloRetryRequest / SSH KEXINIT ─┘
          (or scan --probe-tls/--probe-ssh, [probe] in .pqtools.toml)
                                        │
                     kb/ (algorithms, OIDs, curves, TLS/SSH codepoints,
                          libraries, profiles, landscape)
                                        │
                         risk::Engine::assess  (status, score, HNDL,
                                                deadline, policy, summary)
                                        │
          report::render ─► console · JSON · SARIF · CycloneDX CBOM · HTML · Markdown · CSV
          plan::build    ─► migration waves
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
| `probe::tls`, `probe::ssh` | hand-written ClientHello / KEXINIT clients; no TLS library involved |
| `probe::tls13` | minimal TLS 1.3 client (X25519/P-256/P-384, AES-GCM, ChaCha20-Poly1305) that decrypts the server's handshake flight to read the certificate chain; it never verifies or completes the handshake |
| `probe::starttls` | SMTP, IMAP, POP3, FTP, PostgreSQL and LDAP STARTTLS preambles |
| `kb` | the knowledge base; all data is TOML or Rust tables compiled into the binary |
| `risk` | Mosca, profiles, scoring, deadlines, policy ignores, readiness summary |
| `report` | renderers; JSON is the canonical format, everything else can be regenerated with `pqtools report` |
| `plan`, `diff` | migration waves; report comparison and baselines |
| `report::cbom` | CycloneDX 1.6 CBOM and `cbom enrich` (lossless merge into an existing SBOM) |
| `i18n` | English and Turkish catalogues in `locales/` |

## Design choices

- **Offline by default.** Only probes open sockets, and only to the targets
  given on the command line (`probe`, `scan --probe-tls/--probe-ssh`) or listed
  under `[probe]` in `.pqtools.toml`.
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
- **Offline probe tests.** `probe::mock` runs scripted TLS and SSH servers on
  localhost (HelloRetryRequest, TLS 1.3 with a certificate, TLS 1.2/1.0, static
  RSA, SMTP STARTTLS, IGNORE/DEBUG packets, legacy algorithms) so the probes
  are tested without network access.
