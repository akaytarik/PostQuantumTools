# Security

## Responsible probing

`pqtools probe` opens TCP connections to the hosts you name and sends TLS
ClientHello or SSH version/KEXINIT messages, including one ClientHello with a
real-size hybrid post-quantum key share. It never completes a handshake,
authenticates or sends application data, but it is still active scanning.
**Only probe systems you own or are explicitly authorised to test.** Many
organisations treat unsolicited scanning as hostile, and it can be illegal in
your jurisdiction.

`pqtools scan` opens no network connection unless you pass `--probe-tls`,
`--probe-ssh` or `--probe-config`. A `.pqtools.toml` inside a scanned
repository cannot make it contact hosts: endpoints listed under `[probe]` are
only probed with `--probe-config`.

## Changing files

Only `pqtools fix --apply` writes to the files it scans. It replaces each file
atomically, keeps a `.pqtools.bak` copy unless `--no-backup`, refuses a file
that changed since it was read, and creates its backup and temporary files
with the original permissions and never through an existing symlink. Review
the patch first (`pqtools fix` without `--apply` only prints it).

## Test material in this repository

The certificates and keys under `tests/fixtures/keys/` and
`examples/vulnerable-app/certs/` were generated for tests and demos. They
protect nothing and must never be used for anything else.

## Reporting a vulnerability

Please report security problems in pqtools itself privately through GitHub's
"Report a vulnerability" (Security → Advisories) on
https://github.com/akaytarik/PostQuantumTools rather than in a public issue.
Include the version (`pqtools --version`), the command and, if possible, a
minimal input file.
