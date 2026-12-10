# pqtools for organisations

[Türkçe](tr/kurum-rehberi.md)

Every organisation that has a website, an API, a VPN, a database, a mobile app
or a signing key uses public-key cryptography, and almost all of it is RSA or
elliptic curves — exactly what a quantum computer breaks. This guide shows how
to run pqtools across an organisation of any size: who does what, in which
order, what to measure and what to hand to auditors.

> Data recorded today can be decrypted later ("harvest now, decrypt later").
> NIST IR 8547 deprecates RSA, ECDSA, ECDH and EdDSA after 2030 at every key
> size and disallows them after 2035, and NIST announced in December 2026 that
> a more aggressive timeline is coming. The first milestone everywhere is the
> same: know where your cryptography is.

## What each audience gets

| Audience | Output | Command |
|---|---|---|
| Developers | findings in pull requests and code scanning, a patch for configuration, an explanation per rule | GitHub Action (SARIF), `pqtools fix`, `pqtools explain` |
| Platform, SRE, network | which endpoints negotiate hybrid ML-KEM, which break real post-quantum clients, the change for each server | `pqtools probe`, `pqtools fix --openssl … --openssh …` |
| Security operations, network monitoring | the share of real sessions and bytes protected by post-quantum key exchange, the traffic that can be recorded today and decrypted later, and the servers that decline post-quantum clients — from captures or the Zeek logs you already keep | `pqtools sniff` |
| Security architecture | one dashboard across repositories and endpoints, a migration plan in five waves with effort and readiness after each wave | `pqtools merge`, `pqtools plan` |
| Compliance, audit, risk | a CycloneDX 1.6 CBOM, deadlines from the regulator's profile, dated evidence | `-o cbom.cdx.json`, `--profile`, JSON reports |
| Management | a readiness score (0–100, A–F) and its trend | `summary.readiness_score` in every report |

## Roll-out in six phases

The phases overlap; the durations are typical for a mid-sized organisation
(50–500 repositories) and shrink a lot for a small one.

### Phase 0 — Prepare (one day)

1. Name an owner for the programme, usually in security architecture.
2. Pick the compliance profile that applies to you (`pqtools profiles`):
   `nist`, `cnsa2` (US national security systems and their suppliers),
   `eu`, `us-federal` (EO 14412), `uk`, `au`, `ca`, `tr`. When in doubt use
   `nist` and lower `crqc_year`: the official dates are a ceiling.
3. Write one shared `.pqtools.toml` and keep it in a repository the teams can
   read. Mark the data that must stay confidential for long:

   ```toml
   [risk]
   profile = "nist"
   crqc_year = 2032          # be more careful than the regulator
   migration_years = 4

   [[risk.assets]]
   name = "Customer records"
   path = "services/customer/**"
   shelf_life = 15           # years the data must stay confidential
   criticality = "critical"
   ```

4. Decide where reports live. A pqtools report is a map of your weak
   cryptography: store it like any other confidential security document, not
   in a public issue tracker.

### Phase 1 — Inventory (weeks 1–2)

Scan every repository, then combine the results. `--project` keeps
`api/src/app.py` and `web/src/app.py` apart in the merged report:

```bash
mkdir -p out
for r in repos/*/; do
  name=$(basename "$r")
  pqtools scan "$r" --project "$name" -o "out/$name.json" -q
done
```

```bash
pqtools merge out/*.json -o org.json -o org.html -o org.cdx.json
```

Probe the endpoints you own — public websites, APIs, mail servers, SSH
bastions, VPN gateways. Only probe systems you own or are authorised to test:

```bash
pqtools probe tls --file endpoints.txt -o tls.json
pqtools probe ssh --file bastions.txt -o ssh.json
pqtools merge org.json tls.json ssh.json -o all.json -o all.html -o all.cdx.json
```

`endpoints.txt` takes one target per line (`www.example.com`,
`api.example.com:8443`, `smtp://mail.example.com` for STARTTLS). Besides the
groups a server supports, the TLS probe sends the ~1.6 KB hybrid ClientHello
that Chrome, Firefox and Safari send, split across two TCP segments: load
balancers, WAFs and middleboxes that drop it are reported as
`tls.pq-first-flight-failed`, the most common reason a "post-quantum ready"
server still serves classical key exchange to real users.

Probes show what a server can do; traffic shows what your users and services
actually get. If you run Zeek, or can take a packet capture at a load
balancer or a mirror port, measure it. Nothing is sent on the network:

```bash
pqtools sniff /opt/zeek/logs/2026-12-08/ -o traffic.json -o traffic.html
pqtools merge all.json traffic.json -o all.json -o all.html
```

Load `policy/protocols/ssl/ssl-log-ext` in Zeek so that `ssl.log` records
the groups each client offered. Every classical session is then attributed to
a server that declined the client's post-quantum offer (fix the server with
`pqtools fix`) or to a client that offered none (upgrade the client: often an
old OpenSSL, Java or Go runtime). `conn.log` adds the byte counts behind
"recordable now, decryptable later", and the summary says how far fixing the
declining servers alone would raise the post-quantum share.

Code shows what you wrote; images show what you ship. Scan the images your
registry serves, and the directories where vendors' programs are installed:

```bash
docker save registry.example.com/payments:1.4 -o payments.tar
pqtools scan payments.tar --project payments-image -o out/payments-image.json -q
pqtools scan /opt/vendor-app --project vendor-app -o out/vendor-app.json -q
```

An old OpenSSL in a base image, a vendor's statically linked copy, or a Go
service whose `go.mod` still names an old Go release (which keeps ML-KEM off
even when it is built with Go 1.24) shows up here and nowhere else. Keys and
configuration files the distribution installed and nobody changed are
suppressed as vendor defaults; base-image upgrades fix them.

If you already produce SBOMs, add the cryptography to them instead of keeping
a second inventory:

```bash
pqtools cbom enrich sbom.cdx.json --scan all.json -o sbom.cbom.cdx.json
```

### Phase 2 — Stop new debt (weeks 2–4)

Existing findings should not block every pull request; new ones should. Commit
a baseline per repository and enable the GitHub Action (or the GitLab job in
[ci.md](ci.md)):

```yaml
- uses: akaytarik/PostQuantumTools@main
  with:
    fail-on: high
    baseline: .pqtools-baseline.json
```

For deployment repositories, add the configuration gate. It fails when a
change brings back TLS 1.0 or drops the hybrid group:

```bash
pqtools fix deploy/ --check --openssl 3.5 --openssh 9.9
```

### Phase 3 — Quick wins (months 1–3)

`pqtools plan all.json -f markdown -o MIGRATION.md` orders the work in five
waves and shows the readiness score after each one. Waves 1 and 2 are cheap
and remove most of the risk:

- **Wave 1 — broken cryptography:** MD5, SHA-1 signatures, DES/3DES, RC4,
  TLS 1.0/1.1, static RSA key exchange. These are exploitable today.
- **Wave 2 — library and runtime upgrades:** OpenSSL 3.5, Java 27 (hybrid TLS
  by default), Go 1.24+, Node.js 24.7+, .NET 10, Bouncy Castle 1.79+. One
  upgrade often turns dozens of findings into hybrid key exchange.

Then rewrite the server configuration in a reviewable pull request:

```bash
pqtools fix deploy/ --openssl 3.5 --format diff -o pq.patch
```

Apply it in a branch, run the validation command printed for each file
(`nginx -t`, `sshd -t`, `haproxy -c -f …`), roll out, and probe again.

### Phase 4 — Hybrid key exchange everywhere (months 3–12)

Wave 3 targets harvest-now-decrypt-later: everything that negotiates keys.
External TLS first (load balancers, CDN-to-origin, API gateways), then
internal service-to-service TLS and mTLS, SSH (`mlkem768x25519-sha256`), VPN
and IPsec (ML-KEM IKE proposals), databases and message brokers (PostgreSQL,
MySQL, Kafka, Elasticsearch), mail. Code that does its own key agreement (ECDH
in application code, RSA key transport) needs development work: `pqtools
explain <rule>` gives the replacement for each library.

### Phase 5 — Signatures and PKI (year 1–3)

Wave 4 is the long one: certificate authorities, code signing, document
signing, JWT and SAML signing keys, WebAuthn, firmware signing, HSMs. Most of
it depends on vendors: ask for ML-DSA support (FIPS 204), PKCS#11 3.2
mechanisms (`CKM_ML_DSA`, `CKM_ML_KEM`) in HSM firmware, and a dated roadmap.
For roots and firmware keys that must live for decades, keep a hash-based
signature (SLH-DSA, LMS/XMSS) as a hedge that does not depend on lattices.

### Phase 6 — Keep it that way

Scan monthly, compare with the last report and report the trend:

```bash
pqtools diff last-month.json all.json --format markdown -o CHANGES.md
```

Retire exceptions when they expire (`until` in `[[policy.ignore]]`), and update
pqtools: rules, the knowledge base and the compliance deadlines ship with the
binary (`pqtools news` shows what changed).

## Roles

| Role | Responsibility |
|---|---|
| Executive sponsor (CISO, CTO) | approves the target dates and the budget; receives the readiness trend |
| Programme owner (security architecture) | runs the organisation-wide scans and probes, owns `.pqtools.toml`, the plan and the exceptions |
| Development teams | fix findings in their repositories; keep the CI gate green (in a monorepo: their own gate with `--owner`) |
| Platform, SRE, network | TLS terminators, load balancers, SSH, VPN, databases and brokers; apply `pqtools fix`; re-probe |
| PKI and identity | certificates, internal CAs, code signing, HSMs, JWT/SAML/WebAuthn keys |
| Procurement and vendor management | PQC requirements in new contracts (ML-KEM, ML-DSA, CNSA 2.0 where relevant) and vendor roadmaps |
| Compliance and internal audit | CBOM and dated reports as evidence; deadlines per profile |

### Route the work to the teams that own it

Keep a `CODEOWNERS` file in each repository (most already have one for code
review). pqtools assigns every finding to the owners of its file, and every
report lists the open work per owner, unowned files last:

```bash
pqtools report all.json --owner @acme/payments -o payments.html    # each team's own dashboard
pqtools plan all.json --owner @acme/payments -f markdown -o payments-plan.md
pqtools scan . --owner @acme/payments --fail-on high                # each team's CI gate
pqtools report all.json --owner none -o unowned.html               # work nobody owns yet
```

```bash
jq '.summary.by_owner[] | {owner, findings, critical, high, hndl, next_deadline}' all.json
```

Unowned findings are a governance finding in themselves: give those paths an
owner before the next review.

### Explain the urgency in probabilities

`pqtools exposure all.json -f markdown -o EXPOSURE.md` turns the inventory into
the numbers a risk committee asks for: the chance that a quantum computer
exists by 2030, 2035 and 2040 according to the Global Risk Institute's 2025
expert survey, and for data that must stay secret 5, 10 or 25 years (asset
classes) the chance that what is encrypted until the migration is done
becomes readable in time — for every year the migration is delayed. Use it
to compare plans ("finishing in 2028 instead of 2031 removes 17 points of
exposure"), not as a forecast; state the assumptions it prints.

## Exceptions

Some findings cannot be fixed yet: a vendor appliance, a partner that only
speaks TLS 1.2, a checksum that is not security-relevant. Record them with a
reason and an expiry date so they come back:

```toml
[[policy.ignore]]
rule = "conf.ciphers.legacy"
path = "partners/legacy-bank/**"
reason = "partner supports only TLS 1.2 until their Q3 upgrade (ticket SEC-123)"
until = "2027-09-30"
```

A single line can also be accepted in code with a comment on the line or the
line above, `pqtools:ignore[rule-id]`; write the reason in the same comment.
Ignored findings stay in the report with the reason but no longer count
against the readiness score — which is why every exception needs an owner and
an expiry date. Findings hidden by a baseline are different: they are not
reported as new, but they still count, because they are still debt.

## Measuring progress

Every JSON report carries a summary, so the indicators come straight from it:

| Indicator | Where | Target |
|---|---|---|
| Readiness score and grade | `.summary.readiness_score`, `.summary.grade` | rising every quarter |
| Broken algorithms in use | `.summary.by_status.broken` | 0 within 90 days |
| Harvest-now-decrypt-later exposure | `.summary.hndl_exposed` | falling first: it is the urgent part |
| Endpoints with hybrid key exchange | `.endpoints[] \| select(.pq_ready)` | all external endpoints, then internal |
| Post-quantum share of real traffic | `.traffic.pq_sessions / .traffic.sessions` (`pqtools sniff`) | rising every month |
| Traffic recordable today | `.traffic.harvestable_bytes` | falling |
| Repositories with the CI gate | your CI configuration | 100 % |
| Next deadline | `.summary.next_deadline` | none in the past |
| Open work per team | `.summary.by_owner[]` | every team falling; no unowned row |
| Chance today's secrets become readable in time | `pqtools exposure -f json` → `.today_data.mid` | falling as hybrid key exchange spreads |

```bash
jq '.summary | {readiness_score, grade, hndl_exposed, broken: .by_status.broken}' all.json
```

```bash
jq '[.endpoints[] | select(.protocol == "tls")] | {total: length, hybrid: (map(select(.pq_ready)) | length)}' all.json
```

```bash
jq '.traffic | {sessions, pq_percent: (100 * .pq_sessions / .sessions | round), harvestable_bytes, server_declined, client_no_pq}' traffic.json
```

## Sector notes

The tool and the phases are the same everywhere; what differs is which data
must stay secret for long and which systems are hard to change.

**Banking, payments and insurance.** Customer and transaction data often has
to stay confidential for ten years or more, so key exchange is urgent. HSMs,
payment networks and partner connections depend on vendors: start the
procurement questions early. PCI DSS v4 requirement 12.3.3 asks for an
up-to-date inventory of the cipher suites and protocols in use, reviewed every
12 months; in the EU, the DORA rules on ICT risk management ask for a policy on
encryption and a register of certificates. A pqtools report and CBOM are
direct evidence for both. Banks in Türkiye operate under the BDDK regulation on
banks' information systems; the same reports serve as inventory evidence
there.

**Healthcare and life sciences.** Patient records and genomic data keep their
value for decades — the clearest harvest-now-decrypt-later case. Medical
devices stay in service for many years: firmware signing keys need a
post-quantum or hash-based plan now. Check HL7/FHIR APIs, DICOM TLS and VPNs to
partner hospitals.

**Public sector.** Deadlines are set by government: in the US EO 14412
requires PQC key establishment by the end of 2030 for high-value assets and
signatures by the end of 2031; the EU roadmap asks for first steps by the end
of 2026 and high-risk systems by 2030. Citizen identity PKI, long-term archives
and suppliers all need plans — put PQC requirements into tenders.

**Software and SaaS.** Usually the fastest movers: much traffic already
arrives through a CDN that speaks X25519MLKEM768, but the origin, internal
mTLS, SSH, database connections and signing keys (JWT `RS256`/`ES256`, SAML,
WebAuthn) do not. `pqtools fix` and a runtime upgrade cover a large share in
weeks. Customers will ask: a CBOM answers security questionnaires.

**Telecommunications.** Long-lived infrastructure, IPsec backhaul (strongSwan
supports ML-KEM proposals), SSH to network equipment, SIM and eSIM ecosystems
and subscriber-identity protection that relies on elliptic curves. Vendor
roadmaps dominate: inventory first, then contract requirements.

**Manufacturing, energy, IoT and OT.** Devices live 10–20 years and cannot
always be updated: the firmware signing and secure-boot keys chosen today
must survive a quantum computer. Prefer ML-DSA or LMS/XMSS for new device
generations, check MQTT/TLS and VPN gateways, and isolate what cannot be
upgraded.

**Retail and e-commerce.** Payment pages, payment-provider integrations and
session tokens (JWT) are the core; PCI DSS 12.3.3 applies here too. Most of
the work is TLS configuration and library upgrades — the quick-win waves.

**Education and research.** Many independent services with small teams:
enable the GitHub Action for every repository, run `pqtools fix` on shared web
and mail servers, and protect research data with long confidentiality needs
first.

## Safety

- pqtools runs offline and sends no telemetry. It opens network connections
  only to endpoints you name, and a scan never contacts the endpoints listed
  in a repository's configuration unless you pass `--probe-config`.
- Probe only systems you own or are authorised to test. The probes send
  ordinary handshakes and disconnect; `--concurrency` limits the load.
- `pqtools sniff` only reads files. Captures and Zeek logs contain addresses
  and server names, and its reports list servers, SNI names and the most
  frequent client addresses: store and share them like the logs they come
  from.
- Keystore passwords: use `PQTOOLS_KEYSTORE_PASSWORD` rather than a command
  line argument. They are never written to a report.
- `pqtools fix --apply` keeps a backup, refuses files that changed since they
  were read, replaces each file atomically and creates its backup and temporary
  files with the original permissions, never through an existing symlink. Still
  review the patch and roll it out like any configuration change.

## Frequently asked questions

**Our CDN already does post-quantum TLS. Are we done?** No. The CDN protects
the browser-to-CDN hop. CDN-to-origin, internal traffic, SSH, VPN, databases,
data encrypted at rest with RSA-wrapped keys and every signature are separate.

**Can we just move to RSA-4096 or P-384?** No. The final NIST IR 8547 removed
the exemption for larger classical keys: they are deprecated after 2030 like
RSA-2048.

**Will hybrid key exchange break old clients?** No: a client that does not
offer X25519MLKEM768 negotiates a classical group as before. What breaks are
middleboxes that cannot handle the larger ClientHello — which is what the
first-flight test checks before you roll out.

**Do we need to wait for a quantum computer to be built?** No. Recorded
traffic is already at risk, and PKI and vendor changes take years. Regulators
now set dates in this decade.

**Is the readiness score a certification?** No. It is a consistent measure of
progress on what static analysis and probes can see; crypto inside binaries,
HSM policies and cloud KMS settings need their own review.
