#!/bin/bash
# Reproduces tests/fixtures/sniff/lab.pcapng.gz: real TLS, SMTP STARTTLS, QUIC
# and SSH sessions between post-quantum and classical clients and servers on
# the loopback interface, captured to a pcap file.
#
#   sudo DIV=100 tools/sniff-lab/run.sh lab.pcap      # small bodies (the fixture)
#   python3 tools/sniff-lab/topcapng.py lab.pcap lab.pcapng && gzip -9 lab.pcapng
#
# Needs root (AF_PACKET capture), Node.js >= 22.20 (bundled OpenSSL 3.5), Go >= 1.24,
# curl linked against OpenSSL < 3.5, OpenSSH server and client >= 8.5, Python 3.
# Ports 18022-18023 and 18425-18448 on 127.0.0.1 must be free. Nothing leaves the host.
set -euo pipefail
LAB=$(cd "$(dirname "$0")" && pwd)
OUT=$(realpath -m "${1:-lab.pcap}")
DIV=${DIV:-1}
export WORK=$(mktemp -d)
trap 'kill ${pids[@]:-} 2>/dev/null || true; rm -rf "$WORK"' EXIT
cd "$WORK"

# Keys and certificates, generated for this run only.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
  -keyout ec-key.pem -out ec-cert.pem -subj /CN=localhost 2>/dev/null
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -keyout rsa-key.pem -out rsa-cert.pem \
  -subj /CN=localhost -addext "subjectAltName=DNS:legacy.test" 2>/dev/null
ssh-keygen -q -t ed25519 -N '' -f host_key
ssh-keygen -q -t ed25519 -N '' -f client_key
cp client_key.pub authorized_keys
mkdir -p /run/sshd
for kind in pq classic; do
  port=$([ $kind = pq ] && echo 18022 || echo 18023)
  {
    echo "Port $port"; echo "ListenAddress 127.0.0.1"; echo "HostKey $WORK/host_key"
    echo "PidFile $WORK/sshd-$kind.pid"; echo "UsePAM no"; echo "PasswordAuthentication no"
    echo "KbdInteractiveAuthentication no"; echo "PermitRootLogin prohibit-password"
    echo "AuthorizedKeysFile $WORK/authorized_keys"; echo "StrictModes no"
    [ $kind = classic ] && echo "KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256"
  } > sshd_$kind.conf
done
(cd "$LAB/gotls" && go build -o "$WORK/gotls" .)
(cd "$LAB/goquic" && go build -o "$WORK/goquic" .)

pids=()
python3 "$LAB/cap.py" "$OUT" lo 2> cap.log & CAP=$!
sleep 0.5
node "$LAB/srv.js" 18443 X25519MLKEM768:X25519 ec $((200000 / DIV)) > s1.log 2>&1 & pids+=($!)
node "$LAB/srv.js" 18444 X25519:P-256 ec $((50000 / DIV)) > s2.log 2>&1 & pids+=($!)
node "$LAB/srv.js" 18445 X25519 rsa $((30000 / DIV)) TLSv1.2 > s3.log 2>&1 & pids+=($!)
node "$LAB/srv.js" 18425 X25519MLKEM768:X25519 ec $((20000 / DIV)) - smtp > s4.log 2>&1 & pids+=($!)
./gotls server 18446 ec-cert.pem ec-key.pem $((80000 / DIV)) > s5.log 2>&1 & pids+=($!)
./goquic server 18447 $((120000 / DIV)) pq > s6.log 2>&1 & pids+=($!)
./goquic server 18448 $((60000 / DIV)) classic > s7.log 2>&1 & pids+=($!)
/usr/sbin/sshd -D -e -f sshd_pq.conf > s8.log 2>&1 & pids+=($!)
/usr/sbin/sshd -D -e -f sshd_classic.conf > s9.log 2>&1 & pids+=($!)
sleep 1.5
CLI="node $LAB/cli.js"
# TLS: post-quantum client -> post-quantum server (3); OpenSSL 3.0 curl -> same server (2)
for i in 1 2 3; do $CLI 18443 api.test; done
for i in 1 2; do curl -sk --noproxy '*' --resolve api.test:18443:127.0.0.1 https://api.test:18443/ -o /dev/null || true; done
# HelloRetryRequest: the client's first key share (P-384) is not one the server has
$CLI 18443 hrr.test P-384:X25519MLKEM768
# Post-quantum clients -> X25519-only server: the server declines (Node.js 2, Go 1)
for i in 1 2; do $CLI 18444 classic.test; done
./gotls client 18444 classic.test
# TLS 1.2-only server: ECDHE (client offered ML-KEM) and RSA key transport
$CLI 18445 legacy.test
$CLI 18445 legacy.test - TLSv1.2 AES128-GCM-SHA256
# Go 1.24 client -> Go server: X25519MLKEM768 (2)
for i in 1 2; do ./gotls client 18446 go.test; done
# SMTP STARTTLS
$CLI 18425 mail.test - - - smtp
# QUIC: post-quantum (2), classical client (1), classical server (1)
for i in 1 2; do ./goquic client 18447 quic.test pq; done
./goquic client 18447 quic.test classic
./goquic client 18448 h3.test pq
# SSH: default (post-quantum), client pinned to classical, server pinned to classical
SSHO="-o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -i client_key"
ssh $SSHO -p 18022 root@127.0.0.1 "head -c $((250000 / DIV)) /dev/zero" > /dev/null
ssh $SSHO -o KexAlgorithms=curve25519-sha256 -p 18022 root@127.0.0.1 "head -c $((40000 / DIV)) /dev/zero" > /dev/null
ssh $SSHO -p 18023 root@127.0.0.1 "head -c $((90000 / DIV)) /dev/zero" > /dev/null
sleep 1
kill "${pids[@]}" 2>/dev/null || true
pids=()
sleep 0.5
kill $CAP; wait $CAP 2>/dev/null || true
cat cap.log
echo "wrote $OUT"
