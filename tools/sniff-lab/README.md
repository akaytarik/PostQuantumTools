# sniff lab

`run.sh` produces the capture behind `tests/fixtures/sniff/lab.pcapng.gz`: 21 real
handshakes on the loopback interface between post-quantum and classical
clients and servers. The expected classification is asserted by the
`sniff_classifies_a_real_capture` test in `tests/cli.rs`.

| Port | Server | Clients | Expected |
|---|---|---|---|
| 18443 | Node.js 22 (OpenSSL 3.5), X25519MLKEM768 + X25519 | Node.js ×3, HRR ×1 | post-quantum |
| 18443 | same | curl (OpenSSL 3.0) ×2 | classical — client offered no post-quantum group |
| 18444 | Node.js, X25519 + P-256 only | Node.js ×2, Go 1.24 ×1 | classical — server declined |
| 18445 | Node.js, TLS 1.2 only, RSA certificate | Node.js (ECDHE), Node.js (`AES128-GCM-SHA256`) | server declined; RSA key transport |
| 18446 | Go 1.24 crypto/tls | Go 1.24 ×2 | post-quantum |
| 18425 | Node.js SMTP with STARTTLS | Node.js | post-quantum |
| 18447 | quic-go (Go 1.24 defaults) | quic-go ×2; quic-go pinned to X25519 ×1 | post-quantum; client offered none |
| 18448 | quic-go pinned to X25519 | quic-go | server declined |
| 18022 | OpenSSH 9.6 defaults | OpenSSH 9.6; OpenSSH pinned to curve25519-sha256 | sntrup761x25519 post-quantum; client offered none |
| 18023 | OpenSSH 9.6, `KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256` | OpenSSH 9.6 | server declined |

```bash
sudo DIV=100 tools/sniff-lab/run.sh /tmp/lab.pcap
python3 tools/sniff-lab/topcapng.py /tmp/lab.pcap /tmp/lab.pcapng && gzip -9 /tmp/lab.pcapng
pqtools sniff /tmp/lab.pcapng.gz
```

Keys and certificates are generated per run and deleted afterwards. Nothing
is sent beyond 127.0.0.1. Note that curl honours `HTTPS_PROXY`; the script
passes `--noproxy '*'` so the handshake goes to the lab server.
