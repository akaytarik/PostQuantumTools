# Writing rules

Source rules are TOML files. The built-in packs live in [`rules/`](../rules);
add your own with `--rules path/to/pack.toml` (or a directory) or `[scan] rules`
in `.pqtools.toml`. Check a pack with `pqtools validate-rules my-pack.toml`
(see [Testing your own pack](#testing-your-own-pack)).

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
# expect: sig = acme_sign("RSA", key, body)
# ok: sig = acme_sign_mldsa(key, body)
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
titles as `{name}`. A regex cannot use a name twice, so alternatives of one
value are numbered (`len`, `len2`, `len3` …): reserved groups match by prefix,
and other numbered groups share the context key of their base name.

## Optional keys

| Key | Effect |
|---|---|
| `requires` | regex that must also match somewhere in the file (for example an import) |
| `absent = { pattern = "...", group = "@file" }` | fire only when this pattern is absent (in the match, a named group, or the whole file with `@file`) |
| `suppress = { pattern = "...", reason = "..." }` | keep the finding but mark it suppressed with `reason` when the matched call contains the pattern (e.g. `usedforsecurity=False`) |
| `primitive` | override the primitive (`kem`, `key-agree`, `pke`, `signature`, `hash` …) |
| `status` | force a status (`broken`, `vulnerable`, `weak`, `hybrid`, `safe`) |
| `category` | `code` (default for code), `config`, `infrastructure` |
| `case_sensitive` | default `false` |
| `tags` | free-form labels stored on the finding |

## Cipher suites

An `{alg}` capture that is an IANA cipher-suite name
(`TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA`) is decomposed: the finding reports
the key exchange (ECDH, DH or RSA key transport), and a broken bulk cipher or
MD5 MAC is reported as `<rule>#cipher` / `<rule>#hash`. The suite name is
available in titles as `{suite}`.

## Duplicates

When several rules report the same algorithm on the same line, only the most
specific finding is kept (unsuppressed, parameterised, highest confidence,
most severe). A generic rule can also step aside explicitly with `absent`.

## Testing

Every rule must fire on a positive fixture: add a line that should match to a
file in `tests/fixtures/rules/` (or `tests/fixtures/config/` for
configuration files). `cargo test --test rule_fixtures` then checks that:

- every one of the built-in rules fires at least once;
- every literal an `alg` / `hash` group can capture resolves in the knowledge
  base (`kb/algorithms.toml` or the resolver patterns in `src/kb/mod.rs`); for
  open groups such as `\w+` a representative filling must resolve;
- the files in `tests/fixtures/negative/` raise no active, actionable finding.

`PQTOOLS_DUMP=1 cargo test --test rule_fixtures -- --nocapture` prints every
finding. While writing a pack, `pqtools scan <dir> --rules my-pack.toml
--debug-unresolved` lists captures that did not resolve.

## Testing your own pack

Write samples next to each rule as comments, then run `pqtools validate-rules`
on the pack (a file or a directory of `.toml` packs):

```toml
[[rule]]
id = "acme.crypto.legacy-digest"
languages = ["python", "go"]
pattern = '''\bacme_crypto\.digest\(\s*["'](?P<alg>md5|sha1)["']'''
algorithm = "{alg}"
operation = "digest"
# expect: h = acme_crypto.digest("md5", body)
# expect[alg=sha1]: h = acme_crypto.digest('sha1', body)
# expect[go]: h := acme_crypto.digest("md5", body)
# ok: h = acme_crypto.digest("sha256", body)
# ok: # acme_crypto.digest("md5", body) in a comment
```

- `# expect:` — the rule must report a finding, and its algorithm must resolve
  in the knowledge base.
- `# ok:` — the rule must not report an active finding (a `suppress` check may
  still keep a suppressed one).
- Options in brackets: a language (`[kotlin]` or `[lang=kotlin]`; default: the
  rule's first language) and the algorithm the finding must resolve to
  (`[alg=sha1]`). Combine them with a comma: `[go, alg=rsa]`.
- `\n` in a sample is a line break, for rules that need an import
  (`requires`) or span lines.

```text
$ pqtools validate-rules tests/fixtures/custom-rules
tests/fixtures/custom-rules/acme.toml
  ✓ acme.crypto.legacy-digest  2 expect · 2 ok  → md5, sha1
  ✓ acme.crypto.rsa-keygen  2 expect · 1 ok  → rsa

1 pack(s), 2 rule(s), 7 sample(s): 0 failed, 0 without samples.
```

Each rule runs on its own, so another rule of the pack cannot hide its
finding. The command also flags ids that repeat a built-in rule or another
pack, and packs whose TOML or regular expressions do not compile. It exits
with 1 when anything fails (0 otherwise), so it fits a CI step;
`-f json` prints a machine-readable result. Rules without any `# expect:`
sample are listed as untested but do not fail.

## Explanations and fixes

`pqtools explain <rule-id>` shows the rule's title, note, pattern and status.
For the rules people meet most, add a short remediation guide in both
catalogues: `[explain.guide]` in `locales/en.toml` and `locales/tr.toml`, keyed
by rule id. When the finding can be fixed by rewriting one configuration line,
map the rule to a rewrite kind in `src/fix.rs` (`kind_of`) and add an entry to
`EXAMPLES`: the unit tests check that every example is rewritten exactly once
and left alone on the second run, and `explain` shows the example as a
before/after diff.

The [rule reference](rules.md) is generated; refresh it after changing a
pack:

```bash
pqtools explain --all --format markdown -o docs/rules.md
```

## Suppressing a finding

- Inline: `pqtools:ignore` or `pqtools:ignore[rule-id]` on the line or the line
  above.
- Policy: `[[policy.ignore]]` in `.pqtools.toml` by rule prefix, path glob,
  algorithm and optional `until` date (expired ignores stop working).
- Baseline: `--baseline previous-report.json`.
