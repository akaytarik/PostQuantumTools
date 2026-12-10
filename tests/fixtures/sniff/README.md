# Captured traffic fixtures

- `lab.pcapng.gz` — a real loopback capture (pcapng, nanosecond timestamps,
  gzip) made with `tools/sniff-lab/run.sh` (`DIV=100`): OpenSSL 3.5 through
  Node.js 22, OpenSSL 3.0 through curl, Go 1.24 crypto/tls, quic-go v0.56 and
  OpenSSH 9.6, each post-quantum and classical client against each kind of
  server. See `tools/sniff-lab/README.md` for the session list. The keys used
  were generated for that run and discarded; the capture holds no secret
  that decrypts anything beyond these throw-away sessions.
- `zeek/` — Zeek logs in both encodings pqtools reads: `ssl.log` (TSV, with the
  `policy/protocols/ssl/ssl-log-ext` fields `client_curves`,
  `client_key_share_groups`, `client_supported_versions`,
  `server_key_share_group`), `ssh.log` (TSV) and `conn.log` (JSON lines).
  Written by hand in Zeek's format; addresses are private or documentation
  ranges (RFC 1918, RFC 5737).
