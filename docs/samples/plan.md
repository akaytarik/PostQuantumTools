# Migration plan

**PQC readiness: 16/100 — Grade F**

| # | Wave | Findings | Readiness after | Still open |
|---:|---|---:|---:|---|
| 1 | Remove broken cryptography now | 6 | 35/100 (E) | 24 |
| 2 | Upgrade crypto libraries and runtimes | 8 | 59/100 (C) | 16 |
| 3 | Hybrid post-quantum key exchange (ML-KEM) | 5 | 76/100 (B) | 11 |
| 4 | Post-quantum signatures and PKI (ML-DSA / SLH-DSA) | 4 | 86/100 (A) | 7 |
| 5 | Crypto hygiene and remaining items | 7 | 100/100 (A) | 0 |

## 1. Remove broken cryptography now

These algorithms are already broken classically. Replace them before any post-quantum work: they are exploitable today.

**Deadline:** 2026-12-11

| Effort (S/M/L) | Algorithm | Rule | Replace with | Findings | Location |
|---|---|---|---|---:|---|
| S | TLS 1.1 | `conf.nginx.protocols-legacy` ⚙ | TLS 1.3 + X25519MLKEM768 | 1 | `deploy/nginx/site.conf:6`<br><sub>Owners: @example-shop/sre</sub> |
| M | TLS 1.1 | `java.jsse.sslcontext-legacy` | TLS 1.3 + X25519MLKEM768 | 1 | `services/auth/src/main/java/com/example/auth/TokenSigner.java:25`<br><sub>Owners: @example-shop/identity</sub> |
| M | TLS 1.0 | `js.node.tls-minversion` ⚙ | TLS 1.3 + X25519MLKEM768 | 1 | `services/web/src/session.ts:19`<br><sub>Owners: @example-shop/frontend</sub> |
| M | SHA-1 | `py.cryptography.weak-hash` | SHA-256 / SHA-384 | 1 | `services/payments/signing.py:24`<br><sub>Owners: @example-shop/payments</sub> |
| M | SHA-1 | `py.hashlib.weak` | SHA-256 / SHA-384 | 1 | `services/payments/signing.py:34`<br><sub>Owners: @example-shop/payments</sub> |
| M | MD5 | `js.node.weak-hash` | SHA-256 / SHA-384 | 1 | `services/web/src/session.ts:16`<br><sub>Owners: @example-shop/frontend</sub> |

### Size impact and code examples

**TLS 1.1** · `conf.nginx.protocols-legacy`

Before (nginx):

```
ssl_protocols TLSv1.1 TLSv1.2;
```

After:

```
ssl_protocols TLSv1.2 TLSv1.3;
ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;   # OpenSSL 3.5+
```

**TLS 1.1** · `java.jsse.sslcontext-legacy`

Before (java):

```java
return SSLContext.getInstance("TLSv1.1");
```

After:

```java
// JDK 26+ (JEP 527)
SSLContext sslContext = SSLContext.getInstance("TLSv1.3");
sslContext.init(keyManagers, trustManagers, null);
SSLParameters params = sslContext.getDefaultSSLParameters();
params.setProtocols(new String[] {"TLSv1.3"});
params.setNamedGroups(new String[] {"X25519MLKEM768", "x25519", "secp256r1"});
```

**TLS 1.0** · `js.node.tls-minversion`

Before (typescript):

```typescript
export const tlsOptions = { minVersion: "TLSv1" as const };
```

After:

```typescript
// Node.js + OpenSSL 3.5+
const server = tls.createServer({ ...options, minVersion: 'TLSv1.3', ecdhCurve: 'X25519MLKEM768:X25519' });
```

**SHA-1** · `py.cryptography.weak-hash`

Before (python):

```python
padding.OAEP(mgf=padding.MGF1(hashes.SHA1()), algorithm=hashes.SHA1(), label=None),
```

After:

```python
digest = hashlib.sha256(data).hexdigest()
hashes.SHA256()  # pyca/cryptography
```

**SHA-1** · `py.hashlib.weak`

Before (python):

```python
return hashlib.sha1(data).hexdigest()
```

After:

```python
digest = hashlib.sha256(data).hexdigest()
hashes.SHA256()  # pyca/cryptography
```

**MD5** · `js.node.weak-hash`

Before (typescript):

```typescript
return crypto.createHash("md5").update(body).digest("hex");
```

After:

```typescript
const digest = crypto.createHash('sha256').update(data).digest('hex');
```

## 2. Upgrade crypto libraries and runtimes

Most PQC migration is a library or runtime upgrade away. Upgrading first unlocks ML-KEM and ML-DSA everywhere else.

**Deadline:** 2030-12-31

| Effort (S/M/L) | Algorithm | Rule | Replace with | Findings | Location |
|---|---|---|---|---:|---|
| S | ECDH | `dep.runtime-outdated` | X25519MLKEM768 / ML-KEM-768 | 3 | `services/auth/Dockerfile:1`<br>`services/auth/pom.xml:7`<br>`services/web/package.json:5`<br><sub>Owners: @example-shop/identity, @example-shop/frontend</sub> |
| S | RSA | `dep.library` | ML-KEM-768 (encryption/key transport) · ML-DSA-65 (signatures) | 4 | `services/payments/requirements.txt:1`<br>`services/payments/requirements.txt:2`<br>`services/web/package.json:7`<br>`services/web/package.json:8`<br><sub>Owners: @example-shop/frontend, @example-shop/payments</sub> |
| S | RSA | `dep.library-upgrade` | ML-KEM-768 (encryption/key transport) · ML-DSA-65 (signatures) | 1 | `services/auth/pom.xml:13`<br><sub>Owners: @example-shop/identity</sub> |

## 3. Hybrid post-quantum key exchange (ML-KEM)

Traffic recorded today can be decrypted once a quantum computer exists (harvest now, decrypt later). Enable hybrid groups such as X25519MLKEM768 first.

**Deadline:** 2030-12-31

| Effort (S/M/L) | Algorithm | Rule | Replace with | Findings | Location |
|---|---|---|---|---:|---|
| M | ECDH | `py.cryptography.ecdh` | X25519MLKEM768 / ML-KEM-768 | 1 | `services/payments/signing.py:30`<br><sub>Owners: @example-shop/payments</sub> |
| M | RSA | `py.cryptography.rsa-padding` | ML-KEM-768 (encryption/key transport) · ML-DSA-65 (signatures) | 1 | `services/payments/signing.py:24`<br><sub>Owners: @example-shop/payments</sub> |
| S | RSA | `conf.ciphers.static-rsa` ⚙ | ML-KEM-768 (encryption/key transport) · ML-DSA-65 (signatures) | 1 | `deploy/nginx/site.conf:8`<br><sub>Owners: @example-shop/sre</sub> |
| S | ECDH | `conf.nginx.ecdh-curve` ⚙ | X25519MLKEM768 / ML-KEM-768 | 1 | `deploy/nginx/site.conf:7`<br><sub>Owners: @example-shop/sre</sub> |
| M | ECDH P-256 | `js.node.ecdh` | X25519MLKEM768 / ML-KEM-768 | 1 | `services/web/src/session.ts:6`<br><sub>Owners: @example-shop/frontend</sub> |

### Size impact and code examples

**ECDH** · `py.cryptography.ecdh`

- Size: ECDH → ML-KEM-768: ciphertext 65 B → 1,088 B (×17) · public key 65 B → 1,184 B (×18)
- ⚠ Stored or transmitted key-transport values grow from 65 to 1,088 bytes per message: check message size limits, columns and fixed buffers.

Before (python):

```python
return private.exchange(ec.ECDH(), peer_public_key)
```

After:

```python
import oqs  # liboqs-python
with oqs.KeyEncapsulation("ML-KEM-768") as receiver:
    public_key = receiver.generate_keypair()
    ciphertext, secret = oqs.KeyEncapsulation("ML-KEM-768").encap_secret(public_key)
    assert receiver.decap_secret(ciphertext) == secret
```

**RSA** · `py.cryptography.rsa-padding`

- Size: RSA → ML-KEM-768: ciphertext 256 B → 1,088 B (×4.2) · public key 256 B → 1,184 B (×4.6)
- ⚠ Stored or transmitted key-transport values grow from 256 to 1,088 bytes per message: check message size limits, columns and fixed buffers.

Before (python):

```python
padding.OAEP(mgf=padding.MGF1(hashes.SHA1()), algorithm=hashes.SHA1(), label=None),
```

After:

```python
import oqs  # liboqs-python
with oqs.KeyEncapsulation("ML-KEM-768") as receiver:
    public_key = receiver.generate_keypair()
    ciphertext, secret = oqs.KeyEncapsulation("ML-KEM-768").encap_secret(public_key)
    assert receiver.decap_secret(ciphertext) == secret
```

**RSA** · `conf.ciphers.static-rsa`

- Size: RSA → X25519MLKEM768: client key share 256 B → 1,216 B (×4.8) · server key share 256 B → 1,120 B (×4.4)
- ⚠ The ClientHello grows to about 1,516 bytes and spans two TCP segments: middleboxes that expect a one-packet ClientHello may drop it — check with `pqtools probe`.

**ECDH** · `conf.nginx.ecdh-curve`

- Size: ECDH → X25519MLKEM768: client key share 65 B → 1,216 B (×19) · server key share 65 B → 1,120 B (×17)
- ⚠ The ClientHello grows to about 1,516 bytes and spans two TCP segments: middleboxes that expect a one-packet ClientHello may drop it — check with `pqtools probe`.

Before (nginx):

```
ssl_ecdh_curve prime256v1:secp384r1;
```

After:

```
ssl_protocols TLSv1.2 TLSv1.3;
ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;   # OpenSSL 3.5+
```

**ECDH P-256** · `js.node.ecdh`

- Size: ECDH P-256 → ML-KEM-768: ciphertext 65 B → 1,088 B (×17) · public key 65 B → 1,184 B (×18)
- ⚠ Stored or transmitted key-transport values grow from 65 to 1,088 bytes per message: check message size limits, columns and fixed buffers.

Before (typescript):

```typescript
const ecdh = crypto.createECDH("prime256v1");
```

After:

```typescript
// Node.js 24.7+ (OpenSSL 3.5)
const { publicKey, privateKey } = crypto.generateKeyPairSync('ml-kem-768');
const { sharedKey, ciphertext } = crypto.encapsulate(publicKey);
const same = crypto.decapsulate(privateKey, ciphertext);
```

## 4. Post-quantum signatures and PKI (ML-DSA / SLH-DSA)

Signatures only need to be quantum-safe before a quantum computer exists, but certificate lifetimes and PKI roll-outs are long: plan the CA and code-signing migration now.

**Deadline:** 2030-12-31

| Effort (S/M/L) | Algorithm | Rule | Replace with | Findings | Location |
|---|---|---|---|---:|---|
| M | RSA-2048 | `cert.public-key` | ML-KEM-768 (encryption/key transport) · ML-DSA-65 (signatures) | 1 | `certs/shop.crt:1`<br><sub>Owners: @example-shop/security, @example-shop/sre</sub> |
| M | RSA | `py.cryptography.rsa-pss` | ML-KEM-768 (encryption/key transport) · ML-DSA-65 (signatures) | 1 | `services/payments/signing.py:15`<br><sub>Owners: @example-shop/payments</sub> |
| M | ECDSA | `java.jca.signature` | ML-DSA-65 (FIPS 204) | 1 | `services/auth/src/main/java/com/example/auth/TokenSigner.java:18`<br><sub>Owners: @example-shop/identity</sub> |
| M | RSA | `js.jwt.algorithm` | ML-KEM-768 (encryption/key transport) · ML-DSA-65 (signatures) | 1 | `services/web/src/session.ts:12`<br><sub>Owners: @example-shop/frontend</sub> |

### Size impact and code examples

**RSA-2048** · `cert.public-key`

- Size: RSA-2048 → ML-DSA-65: signature 256 B → 3,309 B (×13) · public key 256 B → 1,952 B (×7.6)
- ⚠ Each ML-DSA-65 certificate carries about 5.4 KB of key and signature; a three-certificate chain adds about 16.3 KB to every full handshake (QUIC's 3× amplification limit may cost a round trip).

**RSA** · `py.cryptography.rsa-pss`

- Size: RSA → ML-DSA-65: signature 256 B → 3,309 B (×13) · public key 256 B → 1,952 B (×7.6)
- ⚠ Database columns, protobuf/ASN.1 fields and fixed buffers sized for 256-byte signatures (e.g. BINARY(64), VARCHAR(255)) must hold 3,309 bytes.

Before (python):

```python
padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
```

After:

```python
import oqs  # liboqs-python
with oqs.Signature("ML-DSA-65") as signer:
    public_key = signer.generate_keypair()
    signature = signer.sign(message)
ok = oqs.Signature("ML-DSA-65").verify(message, signature, public_key)
```

**ECDSA** · `java.jca.signature`

- Size: ECDSA → ML-DSA-65: signature 64 B → 3,309 B (×52) · public key 65 B → 1,952 B (×30)
- ⚠ Database columns, protobuf/ASN.1 fields and fixed buffers sized for 64-byte signatures (e.g. BINARY(64), VARCHAR(255)) must hold 3,309 bytes.

Before (java):

```java
Signature sig = Signature.getInstance("SHA256withECDSA");
```

After:

```java
// JDK 24+ (JEP 497)
KeyPairGenerator kpg = KeyPairGenerator.getInstance("ML-DSA");
kpg.initialize(NamedParameterSpec.ML_DSA_65);
KeyPair kp = kpg.generateKeyPair();
Signature s = Signature.getInstance("ML-DSA");
s.initSign(kp.getPrivate());
s.update(message);
byte[] signature = s.sign();
```

**RSA** · `js.jwt.algorithm`

- Size: RSA → ML-DSA-65: signature 256 B → 3,309 B (×13) · public key 256 B → 1,952 B (×7.6)
- ⚠ JWT: with ML-DSA-65 a token grows to about 4.6 KB (base64url) — check the 4 KB cookie limit and the 8 KB request-header limit of many proxies and load balancers.
- ⚠ Database columns, protobuf/ASN.1 fields and fixed buffers sized for 256-byte signatures (e.g. BINARY(64), VARCHAR(255)) must hold 3,309 bytes.

Before (typescript):

```typescript
return jwt.sign({ sub: userId }, privateKey, { algorithm: "RS256" });
```

After:

```typescript
// Node.js 24.7+ (OpenSSL 3.5)
const { publicKey, privateKey } = crypto.generateKeyPairSync('ml-dsa-65');
const signature = crypto.sign(null, message, privateKey);
const ok = crypto.verify(null, message, publicKey, signature);
```

## 5. Crypto hygiene and remaining items

Weak but not urgent items: raise key sizes, hash and cipher strengths to the profile minimums.

**Deadline:** 2035-12-31

| Effort (S/M/L) | Algorithm | Rule | Replace with | Findings | Location |
|---|---|---|---|---:|---|
| M | EC P-256 | `py.cryptography.ec-keygen` | ML-DSA-65 (signatures) · ML-KEM-768 (key establishment) | 1 | `services/payments/signing.py:29`<br><sub>Owners: @example-shop/payments</sub> |
| M | RSA-2048 | `py.cryptography.rsa-keygen` | ML-KEM-768 (encryption/key transport) · ML-DSA-65 (signatures) | 1 | `services/payments/signing.py:9`<br><sub>Owners: @example-shop/payments</sub> |
| S | TLS 1.2 | `conf.nginx.protocols-no13` ⚙ | TLS 1.3 + X25519MLKEM768 | 1 | `deploy/nginx/site.conf:6`<br><sub>Owners: @example-shop/sre</sub> |
| M | TLS | `tf.aws.lb-default-ssl-policy` ⚙ | TLS 1.3 + X25519MLKEM768 | 1 | `deploy/terraform/main.tf:17`<br><sub>Owners: @example-shop/sre</sub> |
| M | TLS | `tf.aws.lb-ssl-policy` ⚙ | TLS 1.3 + X25519MLKEM768 | 1 | `deploy/terraform/main.tf:10`<br><sub>Owners: @example-shop/sre</sub> |
| M | RSA-2048 | `tf.tls.private-key` | ML-KEM-768 (encryption/key transport) · ML-DSA-65 (signatures) | 1 | `deploy/terraform/main.tf:1`<br><sub>Owners: @example-shop/sre</sub> |
| M | EC | `java.jca.keypairgenerator` | ML-DSA-65 (signatures) · ML-KEM-768 (key establishment) | 1 | `services/auth/src/main/java/com/example/auth/TokenSigner.java:12`<br><sub>Owners: @example-shop/identity</sub> |

### Size impact and code examples

**EC P-256** · `py.cryptography.ec-keygen`

Before (python):

```python
private = ec.generate_private_key(ec.SECP256R1())
```

After:

```python
import oqs  # liboqs-python
with oqs.Signature("ML-DSA-65") as signer:
    public_key = signer.generate_keypair()
    signature = signer.sign(message)
ok = oqs.Signature("ML-DSA-65").verify(message, signature, public_key)
```

**RSA-2048** · `py.cryptography.rsa-keygen`

Before (python):

```python
return rsa.generate_private_key(public_exponent=65537, key_size=2048)
```

After:

```python
import oqs  # liboqs-python
with oqs.Signature("ML-DSA-65") as signer:
    public_key = signer.generate_keypair()
    signature = signer.sign(message)
ok = oqs.Signature("ML-DSA-65").verify(message, signature, public_key)
```

**TLS 1.2** · `conf.nginx.protocols-no13`

Before (nginx):

```
ssl_protocols TLSv1.1 TLSv1.2;
```

After:

```
ssl_protocols TLSv1.2 TLSv1.3;
ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;   # OpenSSL 3.5+
```

**EC** · `java.jca.keypairgenerator`

Before (java):

```java
KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
```

After:

```java
// JDK 24+ (JEP 497)
KeyPairGenerator kpg = KeyPairGenerator.getInstance("ML-DSA");
kpg.initialize(NamedParameterSpec.ML_DSA_65);
KeyPair kp = kpg.generateKeyPair();
Signature s = Signature.getInstance("ML-DSA");
s.initSign(kp.getPrivate());
s.update(message);
byte[] signature = s.sign();
```

