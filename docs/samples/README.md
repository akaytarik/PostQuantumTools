# Sample reports

Generated from [`examples/vulnerable-app`](../../examples/vulnerable-app) with:

```bash
pqtools scan examples/vulnerable-app -o report.json -o report.html -o report.md -o cbom.cdx.json -o results.sarif
pqtools plan report.json -o plan.md
pqtools --lang tr scan examples/vulnerable-app -o rapor.html   # titles are written in the scan language
```

| File | Format |
|---|---|
| [report.html](report.html) | HTML dashboard (download and open in a browser) |
| [rapor.html](rapor.html) | the same dashboard in Turkish |
| [report.md](report.md) | Markdown (job summaries, wikis) |
| [plan.md](plan.md) / [plan.tr.md](plan.tr.md) | migration plan |
| [cbom.cdx.json](cbom.cdx.json) | CycloneDX 1.6 cryptography bill of materials |
| [results.sarif](results.sarif) | SARIF 2.1.0 for code scanning |
| [report.json](report.json) | canonical JSON (input for `report`, `plan`, `diff`, `--baseline`) |
