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
          profile: nist          # nist, cnsa2, eu, us-federal, uk, au, ca, tr
          fail-on: high          # critical, high, medium, low, never
          lang: en               # en, tr
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: pqtools-report
          path: ${{ steps.pq.outputs.report-dir }}
```

Inputs: `path`, `profile`, `fail-on`, `baseline`, `sarif`, `lang`, `args`
(extra `pqtools scan` arguments), `version` (`source` builds the action's own
checkout; a tag such as `v0.1.0` installs that release with cargo).

Outputs: `readiness`, `grade`, `findings`, `report-dir` (holds `report.json`,
`report.sarif`, `report.html`, `report.cdx.json`, `report.md`).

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
| 1 | at least one active finding at or above `--fail-on` (`diff`: a new one) |
| 2 | usage or runtime error |
