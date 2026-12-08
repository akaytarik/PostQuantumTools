# Security

## Responsible probing

`pqtools probe` opens TCP connections to the hosts you name and sends TLS
ClientHello or SSH version/KEXINIT messages. It does not complete a key
exchange, authenticate or send application data, but it is still active
scanning. **Only probe systems you own or are explicitly authorised to test.**
Many organisations treat unsolicited scanning as hostile, and it can be illegal
in your jurisdiction. `pqtools scan` never touches the network.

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
