# Methodology

This page explains how `pqtools` decides what a finding is, how urgent it is and
how the readiness score is computed. All numbers below come from
`src/risk/mod.rs` and `kb/`.

## 1. Classification

Every algorithm in [`kb/algorithms.toml`](../kb/algorithms.toml) has a
**quantum status**:

| Status | Meaning | Examples |
|---|---|---|
| `broken` | insecure today, without a quantum computer | MD5, SHA-1 signatures, DES/3DES, RC4, RSA-1024, DH-1024, SSL 3.0, TLS 1.0/1.1 |
| `vulnerable` | secure classically, broken by Shor's algorithm | RSA, DSA, DH, ECDH, ECDSA, EdDSA, X25519 at any size |
| `weak` | Grover halves the security level, or below a profile minimum | AES-128 under CNSA 2.0, SHA-256 under CNSA 2.0, ML-KEM-512 under a profile that wants ML-KEM-768 |
| `hybrid` | classical and post-quantum combined | X25519MLKEM768, composite ML-DSA certificates |
| `safe` | standardised post-quantum or adequate symmetric | ML-KEM, ML-DSA, SLH-DSA, LMS/XMSS, AES-256, SHA-384 |

Key sizes, curves and hash names captured by a rule refine the status (an RSA
key of 1024 bits is `broken`, 2048 bits `vulnerable`). The compliance profile
then applies its minimums (`min_aes_bits`, `min_hash_bits`, `min_mlkem`,
`min_mldsa`). Hybrid key exchanges are checked against `min_mlkem` through
their ML-KEM component: under `cnsa2` (ML-KEM-1024) X25519MLKEM768, X-Wing and
mlkem768x25519-sha256 become `weak`, SecP384r1MLKEM1024 stays `hybrid`.

The profile is applied on top of the scanner's classification, never on top of
an earlier profile: re-assessing a JSON report with another `--profile`
(`pqtools report r.json --profile eu`) restores the original status first. The
risk settings used (profile, CRQC year, migration time, shelf life) are stored
in the report under `scan.risk`; `pqtools report` and `pqtools plan` reuse
them, and only re-assess when `--profile`, `--baseline` or `--config` is given.

## 2. Harvest now, decrypt later (HNDL)

A finding is **HNDL-exposed** when it protects confidentiality with
quantum-vulnerable key establishment: ECDH, DH, X25519, RSA key transport, TLS
groups, SSH key exchange, IPsec proposals, WireGuard peers without a
pre-shared key. Ciphertext recorded today can be decrypted once a
cryptographically relevant quantum computer (CRQC) exists.

**Mosca's theorem** decides whether the data is at risk:

```
x = shelf life of the data (years it must stay secret)
y = migration time (years)
z = years until a CRQC
at risk  ⇔  x + y > z
```

Defaults: CRQC in 2033, migration 3 years, shelf life 5 years. Override them in
`.pqtools.toml` and per asset class (`[[risk.assets]]` by path glob). Try it
with `pqtools mosca --shelf-life 10 --migration 4 --crqc-year 2032`.

## 3. Risk score (0–100)

| Base | |
|---|---|
| broken public-key | 88 |
| broken protocol (TLS 1.0/1.1, SSL) | 70 |
| broken hash / cipher / MAC | 58 |
| vulnerable + HNDL | 70 |
| vulnerable signature | 50 |
| other vulnerable | 58 |
| weak | 25 |
| unknown | 15 |
| hybrid / safe | 0 |

| Modifier | |
|---|---|
| network endpoint | +12 |
| configuration or infrastructure | +6 |
| dependency (indirect) | −30 |
| CA certificate | +10 |
| certificate expires after the deadline | +8 |
| test code | −25 |
| medium / low confidence | −5 / −15 |
| HNDL and Mosca says "at risk" | +8 |
| asset criticality critical / high / low | +12 / +6 / −10 |

Severity follows the score: critical ≥ 85, high ≥ 65, medium ≥ 40, low ≥ 15,
otherwise info. Positive findings (hybrid or safe crypto already in place) are
always `info`.

## 4. Deadlines

Each profile in `src/kb/profiles.rs` defines three dates. A finding gets:

- **today** when it is `broken`,
- the **key-establishment deadline** when it is HNDL-exposed,
- the **signature deadline** for signatures and certificates,
- the **final deadline** for everything else.

| Profile | Key establishment | Signatures | Everything |
|---|---|---|---|
| `nist` (NIST IR 8547 final) | 2030-12-31 | 2030-12-31 | 2035-12-31 |
| `cnsa2` (NSA CNSA 2.0) | 2030-12-31 | 2030-12-31 | 2033-12-31 |
| `eu` (NIS CG roadmap) | 2030-12-31 | 2035-12-31 | 2035-12-31 |
| `us-federal` (EO 14412) | 2030-12-31 | 2031-12-31 | 2035-12-31 |
| `uk` (NCSC) | 2031-12-31 | 2035-12-31 | 2035-12-31 |
| `au` (ASD ISM) | 2030-12-31 | 2030-12-31 | 2030-12-31 |
| `ca` (CCCS) | 2031-12-31 | 2035-12-31 | 2035-12-31 |
| `bsi` (BSI TR-02102-1, 2026) | 2031-12-31 | 2035-12-31 | 2035-12-31 |
| `anssi` (ANSSI) | 2030-12-31 | 2030-12-31 | 2030-12-31 |
| `pci` (PCI DSS 4.0) | 2030-12-31 | 2035-12-31 | 2035-12-31 |
| `tr` (recommended, EU-aligned) | 2030-12-31 | 2035-12-31 | 2035-12-31 |
| `custom` (`[risk.custom_profile]`) | your dates | your dates | your dates |

`bsi` and `anssi` require hybrids: a stand-alone ML-KEM or ML-DSA finding is
reported as `weak` (with the reason in `profile_requires`) until it is
combined with a classical algorithm; hash-based signatures (SLH-DSA, LMS,
XMSS) are exempt. `pci` has no post-quantum deadline of its own: PCI DSS 4.0
requirement 12.3.3 (in force since 31 March 2025) asks for a yearly inventory
of cipher suites and protocols, which this report is, so the NIST dates are
used. A `custom` profile starts from `base` (default `nist`) and overrides any
of the three deadlines, the minimum AES and hash sizes, the minimum ML-KEM and
ML-DSA parameter sets and `hybrid_required`; deadlines must not come after
`final_deadline`. Its definition is written into the JSON report.

## 5. Readiness score

Findings are sorted into five areas. Each area's score is the weighted share of
its items that are already post-quantum ready; the overall score is the
weighted average of the areas that have items.

| Area | Weight | Counts as ready |
|---|---|---|
| Key exchange | 35 | hybrid or PQ key establishment |
| Signatures | 20 | PQ or hybrid signatures and certificates |
| Crypto hygiene | 20 | nothing broken (no MD5, SHA-1, 3DES, TLS 1.0 …) |
| Network endpoints | 15 | endpoint negotiates hybrid ML-KEM |
| Symmetric and hashes | 10 | meets the profile's AES/SHA minimums |

Test code weighs ×0.25, low-confidence matches ×0.5, broken findings ×2.

Each finding counts once per area it belongs to. Network findings (probed TLS
and SSH settings) land in *Network endpoints* only when the report has no
reachable probed endpoints; when it does, each endpoint is counted once
there and the per-setting findings only feed key exchange, signatures and
hygiene, so a single server is never counted twice. A finding with no specific
primitive (key generation, a library or runtime) counts towards key exchange,
unless it is a broken symmetric or hash component, which only counts in
hygiene; asymmetric keys (RSA, DH, ECDH, ECC, ElGamal, SM2, X25519, X448)
always count towards key exchange.

Grades: A ≥ 85, B ≥ 70, C ≥ 55, D ≥ 40, E ≥ 25, F below. Findings suppressed
by a `--baseline` still count towards readiness; findings ignored by policy do
not.

## 6. Migration waves

`pqtools plan` groups actionable findings by rule, algorithm and replacement
and orders them in five waves:

1. **Broken cryptography**: exploitable today, fix first.
2. **Enablers**: upgrade libraries and runtimes that ship ML-KEM / ML-DSA.
3. **Key exchange**: hybrid ML-KEM everywhere data is in transit (HNDL).
4. **Signatures and PKI**: ML-DSA / SLH-DSA, CA and code-signing roll-out.
5. **Hygiene**: weak-but-not-urgent items up to the profile minimums.

Effort is S/M/L from the category (configuration and dependency changes are
small, code and PKI changes medium) and grows with the number of files.

Each work item also carries:

- **Size impact** — the bytes a change adds, for the profile's target
  parameter sets (at least ML-KEM-768 and ML-DSA-65; ML-KEM-1024/ML-DSA-87 or
  SecP384r1MLKEM1024 under `cnsa2` or a stricter custom profile): signature
  and public-key sizes (Ed25519 64 B → ML-DSA-65 3,309 B), KEM ciphertexts,
  and the TLS ClientHello/ServerHello key shares (X25519 32 B →
  X25519MLKEM768 1,216/1,120 B). Warnings point at what usually breaks: JWTs
  in cookies (4 KB) and headers (8 KB), certificate chains, database columns,
  fixed buffers, middleboxes that drop a ClientHello split across two TCP
  segments. Dependency upgrades have no size line.
- **Before → After** — the finding's own line (the highest-scoring finding
  with a snippet) and the replacement for its language or server: Python
  (liboqs), Java (JDK 24 JEP 496/497, JDK 26 JEP 527 for TLS), Go
  (`crypto/mlkem`, `tls.X25519MLKEM768`, CIRCL ML-DSA), Node.js 24.7, C/C++
  (OpenSSL 3.5 EVP), .NET 10, Rust (aws-lc-rs, rustls), nginx, Apache,
  HAProxy, OpenSSL, Envoy, PostgreSQL 18 and OpenSSH. The Markdown plan has
  them in a "Size impact and code examples" section per wave.
