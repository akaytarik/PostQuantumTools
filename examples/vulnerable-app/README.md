# vulnerable-app — demo project for pqtools

A deliberately crypto-heavy, **non-functional** sample service used in the
documentation and CI. Every file contains realistic cryptography that a
post-quantum migration has to find: RSA/ECDSA signatures, ECDH and static RSA
key exchange, legacy TLS, weak hashes, an RSA certificate and outdated crypto
libraries.

```bash
pqtools scan examples/vulnerable-app -o report.html
pqtools plan examples/vulnerable-app -f markdown
```

The certificate in `certs/` was generated for this demo only; its private key
was discarded. Nothing here is a secret.
