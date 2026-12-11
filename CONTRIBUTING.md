# Contributing to pqtools

Thanks for helping organisations get ready for post-quantum cryptography.
Bug reports, new detection rules, configuration fixers, translations and
documentation are all welcome.

## Build and test

You need Rust 1.88 or newer.

```bash
cargo build                     # debug build
cargo test --all-targets        # unit, CLI, CBOM and rule-fixture tests (~10 s)
cargo fmt --all
cargo clippy --all-targets -- -D warnings
cargo build --release           # target/release/pqtools
```

CI runs the same steps on Linux, macOS and Windows, checks the minimum Rust
version and scans [`examples/vulnerable-app`](examples/vulnerable-app) with
the freshly built binary.

## Adding a detection rule

Most rules are a few lines of TOML in [`rules/`](rules/). The
[rule-writing guide](docs/writing-rules.md) covers the format; in short:

1. Add the rule to the pack of its language (`rules/python.toml`,
   `rules/config.toml` …) with English and Turkish titles.
2. Add a line it must match to a fixture under `tests/fixtures/rules/` (or
   `tests/fixtures/config/` for configuration files). Code that must *not*
   match goes under `tests/fixtures/negative/`.
3. If the rule captures an algorithm name the knowledge base does not know
   yet, add it (or an alias) to [`kb/algorithms.toml`](kb/algorithms.toml).
4. Run `cargo test --test rule_fixtures`, then regenerate the rule reference:

   ```bash
   cargo run --release -- explain --all --format markdown -o docs/rules.md
   ```

A test fails if `docs/rules.md` is out of date.

## Adding a configuration fix

`pqtools fix` rewrites one configuration line at a time. Map the rule to a
rewrite kind in `src/fix.rs` (`kind_of`) and add a before/after entry to
`EXAMPLES`; the unit tests check that every example is rewritten exactly once
and left alone on a second run.

## Translations

Every user-facing string lives in [`locales/en.toml`](locales/en.toml) and
[`locales/tr.toml`](locales/tr.toml); both catalogues must have the same keys.
Rule titles and notes carry `title.en` / `title.tr` in the rule packs. A new
language needs a catalogue and an entry in `src/i18n.rs`.

## Knowledge base and news

Algorithm data, crypto-library versions, compliance profiles and the dated
news log are in [`kb/`](kb/) and `src/kb/`. Every entry in
[`kb/landscape.toml`](kb/landscape.toml) needs a `source` link; keep it
factual.

## Pull requests

- Keep each pull request to one topic, with tests for new behaviour.
- Describe user-visible changes under `[Unreleased]` in
  [CHANGELOG.md](CHANGELOG.md).
- Refresh [`docs/samples`](docs/samples/) when report output changes (the
  commands are in its README).
- Never commit real keys or certificates: test material is generated for the
  fixtures and protects nothing.

## Reporting security problems

Please do not open a public issue for a vulnerability in pqtools itself; see
[SECURITY.md](SECURITY.md).

By contributing you agree that your contribution is dual-licensed under the
MIT and Apache-2.0 licenses, as described in the [README](README.md#license).
