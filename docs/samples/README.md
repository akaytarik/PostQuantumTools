# Sample reports

Generated from [`examples/vulnerable-app`](../../examples/vulnerable-app), run
from the repository root:

```bash
pqtools scan examples/vulnerable-app -o docs/samples/report.json -o docs/samples/report.html -o docs/samples/report.md -o docs/samples/cbom.cdx.json -o docs/samples/results.sarif
pqtools plan docs/samples/report.json -o docs/samples/plan.md
pqtools --lang tr plan docs/samples/report.json -o docs/samples/plan.tr.md
pqtools --lang tr scan examples/vulnerable-app -o docs/samples/rapor.html   # titles are written in the scan language
pqtools fix examples/vulnerable-app --format diff -o docs/samples/fix.patch
pqtools exposure docs/samples/report.json -o docs/samples/exposure.md
pqtools --lang tr exposure docs/samples/report.json -o docs/samples/exposure.tr.md
```

The example app has a [`CODEOWNERS`](../../examples/vulnerable-app/.github/CODEOWNERS)
file, so every finding names its team and the reports list the open work per
owner.

| File | Format |
|---|---|
| [report.html](report.html) | HTML dashboard (download and open in a browser) |
| [rapor.html](rapor.html) | the same dashboard in Turkish |
| [report.md](report.md) | Markdown (job summaries, wikis) |
| [plan.md](plan.md) / [plan.tr.md](plan.tr.md) | migration plan with the readiness score after each wave; ⚙ marks work `pqtools fix` can do |
| [exposure.md](exposure.md) / [exposure.tr.md](exposure.tr.md) | quantum exposure model: when a CRQC may exist, what each year of delay costs, the most exposed findings |
| [fix.patch](fix.patch) | the configuration patch from `pqtools fix` (`git apply docs/samples/fix.patch`) |
| [cbom.cdx.json](cbom.cdx.json) | CycloneDX 1.6 cryptography bill of materials |
| [results.sarif](results.sarif) | SARIF 2.1.0 for code scanning |
| [report.json](report.json) | canonical JSON (input for `report`, `plan`, `diff`, `--baseline`) |
