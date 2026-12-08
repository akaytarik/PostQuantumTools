# Architecture

```
                 ┌────────────── pqtools scan ──────────────┐
 paths ─► walker ─► per file (rayon) ─► source rules  ─┐     │
          (.gitignore,     │            config parsers ─┤     │
          .pqtoolsignore)  │            dependency     ─┼─► Draft ─► Finding
                           │            key/cert parser ┘     │
 hosts ─► pqtools probe ─► TLS HelloRetryRequest / SSH KEXINIT ─┘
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
| `kb` | the knowledge base; all data is TOML or Rust tables compiled into the binary |
| `risk` | Mosca, profiles, scoring, deadlines, policy ignores, readiness summary |
| `report` | renderers; JSON is the canonical format, everything else can be regenerated with `pqtools report` |
| `plan`, `diff` | migration waves; report comparison and baselines |
| `report::cbom` | CycloneDX 1.6 CBOM and `cbom enrich` (lossless merge into an existing SBOM) |
| `i18n` | English and Turkish catalogues in `locales/` |

## Design choices

- **Offline by default.** Only `probe` opens sockets, and only to the targets
  given on the command line.
- **Single binary.** Rules, knowledge base and translations are embedded with
  `include_str!`; extra rule packs can be added at runtime with `--rules`.
- **Stable fingerprints.** A finding id is a hash of rule, file, matched snippet
  and algorithm plus an occurrence counter. It does not include the line
  number, so baselines and diffs survive unrelated edits.
- **Probing without a TLS stack.** The TLS probe sends a ClientHello with an
  empty `key_share`; the server's HelloRetryRequest names the group it would
  choose. That works for hybrid groups even when the local machine has no
  post-quantum TLS library.
