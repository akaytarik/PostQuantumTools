# CI integration

## GitHub Actions

```yaml
name: pqc
on: [push, pull_request]
permissions:
  contents: read
  security-events: write     # SARIF upload
jobs:
  pqtools:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - id: pq
        uses: akaytarik/PostQuantumTools@main
        with:
          path: .
          profile: nist          # nist, cnsa2, eu, us-federal, uk, au, ca, bsi, anssi, pci, tr, custom
          fail-on: high          # critical, high, medium, low, never
          lang: en               # en, tr
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: pqtools-report
          path: ${{ steps.pq.outputs.report-dir }}
```

Inputs: `path`, `profile`, `fail-on`, `baseline`, `sarif`, `lang`,
`changed-since`, `args` (extra `pqtools scan` arguments) and `version`.

Installation: with `version` empty, an action pinned to a release tag
(`uses: akaytarik/PostQuantumTools@v0.1.0`) downloads that release's binary
for the runner (Linux x64 musl, Linux arm64, macOS arm64/x64, Windows x64),
checks it against the release's `SHA256SUMS` and only then runs it. If the
release has no binary for the runner, or the checksum does not match, the
action warns and builds the tag with `cargo install --locked`. Pinned to a
branch or commit (`@main`), or with `version: source`, it builds its own
checkout. `version: v0.1.0` picks a release explicitly.

Outputs: `readiness`, `grade`, `findings`, `report-dir` (holds `report.json`,
`report.sarif`, `report.html`, `report.cdx.json`, `report.md`).

## Scan only what a pull request changes

`changed-since` (`scan --changed-since <ref>`) limits the scan to files that
differ from a commit: modified, added, renamed or copied files, staged or not,
plus untracked files that are not ignored. Deleted files are skipped. The
checkout needs the history:

```yaml
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: akaytarik/PostQuantumTools@main
        with:
          changed-since: ${{ github.event.pull_request.base.sha }}
          fail-on: high
```

pqtools runs git with its file-system monitor, external diff drivers and text
conversion turned off, so the scanned repository's own git configuration
cannot make the scan run programs; references that start with `-` are
refused. The report records the reference (`scan.changed_since`) and the
dashboard shows it. Combine it with `--baseline` to see only new debt in the
changed files.

## Fail only on new findings

Existing debt should not block every pull request. Two options:

**Baseline file.** Commit a report once and pass it on every run. Findings in the
baseline that need action (broken, vulnerable, weak) are suppressed; safe and
hybrid findings stay visible in the inventory. Suppressed findings still count
towards the readiness score:

```bash
pqtools scan . -o .pqtools-baseline.json
```

```bash
pqtools scan . --baseline .pqtools-baseline.json --fail-on high
```

`pqtools report report.json -o report.sarif` re-renders a saved report as is.
It only re-scores when `--profile`, `--baseline` or `--config` is given, and
then reuses the risk settings stored in the report. `pqtools plan` and
`pqtools probe` read `.pqtools.toml` like `scan` does (`--config`,
`--no-config`).

**Diff against the target branch.** Scan both checkouts from the same
relative root and compare. Exit code 1 when a new finding reaches the level:

```bash
pqtools diff base.json head.json --format markdown --fail-on high
```

The Markdown output is suitable for a pull-request comment.

## Keep configuration post-quantum: `pqtools fix --check`

Once a server configuration has hybrid groups and TLS 1.3, a gate keeps it that
way. `--check` writes nothing and exits 1 while `pqtools fix` would still change
something, so a pull request that brings back `ssl_protocols TLSv1.1` or drops
`X25519MLKEM768` fails:

```yaml
      - name: Post-quantum configuration gate
        run: pqtools fix deploy/ --check --openssl 3.5 --format diff
```

Pass the versions your servers really run (`--openssl`, `--openssh`): changes
those versions cannot take are reported as manual work and do not fail the
check. To open the fix as a pull request instead, write the patch and apply it
in a branch:

```bash
pqtools fix deploy/ --format diff -o pq.patch
```

```bash
git apply pq.patch
```

Where the server has one, each change prints the command that validates it (`nginx -t`,
`sshd -t`, `haproxy -c -f …`); run it in the same job before merging.

## Scan the image you are about to ship

The repository says what you asked for; the image says what you ship. Scan the
image after it is built and before it is pushed, so an old OpenSSL in the base
image or a Go service built with ML-KEM switched off never reaches a registry:

```yaml
      - name: Build the image
        run: docker build -t app:${{ github.sha }} . && docker save app:${{ github.sha }} -o app.tar
      - name: Post-quantum image gate
        run: pqtools scan app.tar --fail-on high -o image.sarif -o image.html
```

Keys and configuration files the base image's packages installed unchanged are
suppressed as vendor defaults, so the gate fails on what the Dockerfile added,
on outdated libraries and on Go build settings, not on the distribution's own
signing keys. `--baseline` works here as for source scans.

## One gate per team in a monorepo

With a `CODEOWNERS` file every finding knows its owners, so each team can gate
its own pipeline on its own findings while the organisation-wide report keeps
everything:

```yaml
      - name: Payments team gate
        run: pqtools scan . --owner @acme/payments --fail-on high -o payments.sarif
```

With the action, pass it through `args`:

```yaml
      - uses: akaytarik/PostQuantumTools@main
        with:
          fail-on: high
          args: --owner @acme/payments
```

`--owner` is repeatable and accepts `none` for files nobody owns; it also
narrows `report`, `merge`, `plan`, `fix` and `exposure`.

## GitLab CI

```yaml
pqtools:
  image: rust:1
  script:
    - cargo install --locked --git https://github.com/akaytarik/PostQuantumTools pqtools
    - pqtools scan . --fail-on high -o gl-pqtools.sarif -o pqtools.html -o cbom.cdx.json
  artifacts:
    when: always
    paths: [gl-pqtools.sarif, pqtools.html, cbom.cdx.json]
```

## CBOM and existing SBOMs

`-o cbom.cdx.json` writes a CycloneDX 1.6 CBOM that validates against the
official 1.6 schema:

- one component per `bom-ref`; an algorithm used in many places is listed once
  with every place under `evidence.occurrences`;
- algorithms (with `cryptoProperties.oid` where one exists), certificates
  (RFC 3339 validity), keys (`securedBy` with the PBE scheme for encrypted
  keys), protocols (TLS/SSL, SSH, IKE from configuration, code and probes, as
  `assetType: protocol`), runtimes (`platform` / `framework`) and libraries;
- a `dependencies` graph from the scanned application (`metadata.component`)
  to libraries, runtimes, certificates, keys and protocols, and from those to
  the algorithms they use.

To add the cryptographic inventory to an SBOM you already produce:

```bash
syft dir:. -o cyclonedx-json > sbom.cdx.json
pqtools scan . -o report.json
pqtools cbom enrich sbom.cdx.json --scan report.json -o sbom.cbom.cdx.json
```

Nothing in the input is removed or rewritten. Libraries already listed
(matched by purl, ignoring qualifiers, or by name and version) keep their
`bom-ref` and gain `pqtools:*` properties; everything else is appended, the
dependency graph is extended, pqtools is added to `metadata.tools`, the BOM
`version` is incremented and `specVersion` is raised to 1.6 when older. Running
it again on its own output adds nothing.

## pre-commit

```yaml
repos:
  - repo: https://github.com/akaytarik/PostQuantumTools
    rev: main
    hooks:
      - id: pqtools
```

The hook scans the staged files and blocks the commit on high or critical
findings.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | success, nothing at or above `--fail-on` |
| 1 | at least one active finding at or above `--fail-on` (`diff`: a new one); `fix --check`: changes are pending; `fix --apply`: a file could not be written |
| 2 | usage or runtime error |

A reader that closes the output early (`pqtools scan . | head`) does not
change the exit code.
