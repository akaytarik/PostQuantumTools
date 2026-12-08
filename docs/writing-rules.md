# Writing rules

Source rules are TOML files. The built-in packs live in [`rules/`](../rules);
add your own with `--rules path/to/pack.toml` (or a directory) or `[scan] rules`
in `.pqtools.toml`. Check a pack with `pqtools rules --rules my-pack.toml`.

```toml
# Which languages the pack applies to (see `src/scan/lang.rs`).
languages = ["python"]

[[rule]]
id = "acme.sign-legacy"                       # unique, dotted
pattern = '''\bacme_sign\s*\(\s*["'](?P<alg>RSA|ECDSA)'''
algorithm = "{alg}"                           # or a fixed id from kb/algorithms.toml
operation = "sign"                            # keygen, sign, verify, encrypt, decrypt,
                                              # key-agreement, encapsulate, digest, mac,
                                              # cipher, key-load, certificate,
                                              # configuration, negotiation, usage
api = "acme-crypto"                           # shown in the title
confidence = "high"                           # high, medium, low
title.en = "Legacy ACME signature ({alg})"
title.tr = "Eski ACME imzası ({alg})"
note.en = "Use acme_sign_mldsa() from acme-crypto 4.0."
```

## Capture groups

| Group name starts with | Used as |
|---|---|
| `alg` | algorithm token, resolved through aliases in `kb/algorithms.toml` |
| `bits` | key size (RSA 1024 → broken, EC 256 → P-256) |
| `curve` | curve name (`prime256v1`, `secp384r1`, `X25519` …) |
| `param` | parameter set (ML-KEM-512, AES-128 …) |
| `hash` | a second finding `<rule>#hash` is added when the hash is broken or weak |

Other named groups are stored in the finding's context and can be used in
titles as `{name}`.

## Optional keys

| Key | Effect |
|---|---|
| `requires` | regex that must also match somewhere in the file (for example an import) |
| `absent = { pattern = "...", group = "@file" }` | fire only when this pattern is absent (in the match, a named group, or the whole file with `@file`) |
| `primitive` | override the primitive (`kem`, `key-agree`, `pke`, `signature`, `hash` …) |
| `status` | force a status (`broken`, `vulnerable`, `weak`, `hybrid`, `safe`) |
| `category` | `code` (default for code), `config`, `infrastructure` |
| `case_sensitive` | default `false` |
| `tags` | free-form labels stored on the finding |

## Testing

Add a line that should match to a sample file in `tests/fixtures/rules/`, add
the rule id to the `expected` list in `tests/rule_fixtures.rs`, then run
`cargo test --test rule_fixtures`. The test fails when an expected rule does
not fire or when a captured algorithm token does not resolve in the knowledge
base. `PQTOOLS_DUMP=1 cargo test --test rule_fixtures -- --nocapture` prints
every finding.

## Suppressing a finding

- Inline: `pqtools:ignore` or `pqtools:ignore[rule-id]` on the line or the line
  above.
- Policy: `[[policy.ignore]]` in `.pqtools.toml` by rule prefix, path glob,
  algorithm and optional `until` date (expired ignores stop working).
- Baseline: `--baseline previous-report.json`.
