# Quantum exposure

Model: Global Risk Institute, Quantum Threat Timeline Report 2025. A cryptographically relevant quantum computer (CRQC) within 10 years: 28–49%; within 15 years: 51–70%.

<https://globalriskinstitute.org/publication/quantum-threat-timeline-report-2025b/>

## When a CRQC may exist

| | Probability |
|---|---:|
| by 2030 | 11% (5–17%) |
| by 2035 | 38% (28–49%) |
| by 2040 | 60% (51–70%) |
| by 2045 | 75% (68–82%) |

Median 2038 · 1 in 10 by 2030 · 9 in 10 by 2057

## Harvest now, decrypt later: chance that data protected until the migration is done becomes readable while it must stay secret

| Migration done by | now | 2027 | 2028 | 2029 | 2031 | 2034 |
|---|---:|---:|---:|---:|---:|---:|
| 5-year secrets (6) | 16% | 22% | 27% | 33% | 44% | 57% |
| 10-year secrets (2) | 43% | 48% | 53% | 57% | 64% | 72% |

Each year of delay adds about 5.5 percentage points for 5-year secrets.

## Most exposed findings (plan waves done one after the other within 3 year(s))

| Probability | Algorithm | Location | Why |
|---:|---|---|---|
| 52% (41–62%) | RSA | `services/payments/signing.py:24` | harvest now, decrypt later · 10-year secrets · migrated in 2028<br><sub>@example-shop/payments</sub> |
| 52% (41–62%) | ECDH | `services/payments/signing.py:30` | harvest now, decrypt later · 10-year secrets · migrated in 2028<br><sub>@example-shop/payments</sub> |
| 26% (17–35%) | ECDH | `deploy/nginx/site.conf:7` | harvest now, decrypt later · 5-year secrets · migrated in 2028<br><sub>@example-shop/sre</sub> |
| 26% (17–35%) | RSA | `deploy/nginx/site.conf:8` | harvest now, decrypt later · 5-year secrets · migrated in 2028<br><sub>@example-shop/sre</sub> |
| 26% (17–35%) | ECDH P-256 | `services/web/src/session.ts:6` | harvest now, decrypt later · 5-year secrets · migrated in 2028<br><sub>@example-shop/frontend</sub> |
| 23% (14–31%) | ECDH | `services/auth/Dockerfile:1` | harvest now, decrypt later · 5-year secrets · migrated in 2028<br><sub>@example-shop/identity</sub> |
| 23% (14–31%) | ECDH | `services/auth/pom.xml:7` | harvest now, decrypt later · 5-year secrets · migrated in 2028<br><sub>@example-shop/identity</sub> |
| 23% (14–31%) | ECDH | `services/web/package.json:5` | harvest now, decrypt later · 5-year secrets · migrated in 2028<br><sub>@example-shop/frontend</sub> |
| 6% (2–10%) | TLS 1.2 | `deploy/nginx/site.conf:6` | must be gone before a CRQC exists · migrated in 2029<br><sub>@example-shop/sre</sub> |
| 6% (2–10%) | RSA-2048 | `deploy/terraform/main.tf:1` | must be gone before a CRQC exists · migrated in 2029<br><sub>@example-shop/sre</sub> |

_… and 14 more (use --format json for all)_

- Expected: 2.5 of 8 harvest-exposed finding(s) protect data that becomes readable while it must still be secret.
- Expected: 0.6 of 16 other quantum-vulnerable finding(s) are still in use when a CRQC exists.
- 6 finding(s) use cryptography that is already broken: exposed today, whatever the quantum timeline.

_A model, not a forecast: expert-survey ranges, log-normal arrival times, no CRQC before 2026-12-10. Brackets read the survey from its most optimistic to its most pessimistic answers. Change the assumptions with --shelf-life, --migration-years, --crqc-10y and --crqc-15y._
