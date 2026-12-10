# Geçiş planı

**PQC hazırlığı: 16/100 — Not F**

| # | Dalga | Bulgular | Dalga sonrası hazırlık | Açık kalan |
|---:|---|---:|---:|---|
| 1 | Kırık kriptografiyi hemen kaldırın | 6 | 35/100 (E) | 24 |
| 2 | Kripto kütüphanelerini ve çalışma ortamlarını yükseltin | 8 | 59/100 (C) | 16 |
| 3 | Hibrit post-kuantum anahtar değişimi (ML-KEM) | 5 | 76/100 (B) | 11 |
| 4 | Post-kuantum imzalar ve PKI (ML-DSA / SLH-DSA) | 4 | 86/100 (A) | 7 |
| 5 | Kripto hijyeni ve kalan işler | 7 | 100/100 (A) | 0 |

## 1. Kırık kriptografiyi hemen kaldırın

Bu algoritmalar klasik olarak zaten kırık. Post-kuantum çalışmasından önce değiştirin: bugün istismar edilebilirler.

**Son tarih:** 2026-12-10

| Efor (K/O/B) | Algoritma | Kural | Yerine | Bulgular | Konum |
|---|---|---|---|---:|---|
| K | TLS 1.1 | `conf.nginx.protocols-legacy` ⚙ | TLS 1.3 + X25519MLKEM768 | 1 | `deploy/nginx/site.conf:6`<br><sub>Sahipler: @example-shop/sre</sub> |
| O | TLS 1.1 | `java.jsse.sslcontext-legacy` | TLS 1.3 + X25519MLKEM768 | 1 | `services/auth/src/main/java/com/example/auth/TokenSigner.java:25`<br><sub>Sahipler: @example-shop/identity</sub> |
| O | TLS 1.0 | `js.node.tls-minversion` ⚙ | TLS 1.3 + X25519MLKEM768 | 1 | `services/web/src/session.ts:19`<br><sub>Sahipler: @example-shop/frontend</sub> |
| O | SHA-1 | `py.cryptography.weak-hash` | SHA-256 / SHA-384 | 1 | `services/payments/signing.py:24`<br><sub>Sahipler: @example-shop/payments</sub> |
| O | SHA-1 | `py.hashlib.weak` | SHA-256 / SHA-384 | 1 | `services/payments/signing.py:34`<br><sub>Sahipler: @example-shop/payments</sub> |
| O | MD5 | `js.node.weak-hash` | SHA-256 / SHA-384 | 1 | `services/web/src/session.ts:16`<br><sub>Sahipler: @example-shop/frontend</sub> |

### Boyut etkisi ve kod örnekleri

**TLS 1.1** · `conf.nginx.protocols-legacy`

Önce (nginx):

```
ssl_protocols TLSv1.1 TLSv1.2;
```

Sonra:

```
ssl_protocols TLSv1.2 TLSv1.3;
ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;   # OpenSSL 3.5+
```

**TLS 1.1** · `java.jsse.sslcontext-legacy`

Önce (java):

```java
return SSLContext.getInstance("TLSv1.1");
```

Sonra:

```java
// JDK 26+ (JEP 527)
SSLContext sslContext = SSLContext.getInstance("TLSv1.3");
sslContext.init(keyManagers, trustManagers, null);
SSLParameters params = sslContext.getDefaultSSLParameters();
params.setProtocols(new String[] {"TLSv1.3"});
params.setNamedGroups(new String[] {"X25519MLKEM768", "x25519", "secp256r1"});
```

**TLS 1.0** · `js.node.tls-minversion`

Önce (typescript):

```typescript
export const tlsOptions = { minVersion: "TLSv1" as const };
```

Sonra:

```typescript
// Node.js + OpenSSL 3.5+
const server = tls.createServer({ ...options, minVersion: 'TLSv1.3', ecdhCurve: 'X25519MLKEM768:X25519' });
```

**SHA-1** · `py.cryptography.weak-hash`

Önce (python):

```python
padding.OAEP(mgf=padding.MGF1(hashes.SHA1()), algorithm=hashes.SHA1(), label=None),
```

Sonra:

```python
digest = hashlib.sha256(data).hexdigest()
hashes.SHA256()  # pyca/cryptography
```

**SHA-1** · `py.hashlib.weak`

Önce (python):

```python
return hashlib.sha1(data).hexdigest()
```

Sonra:

```python
digest = hashlib.sha256(data).hexdigest()
hashes.SHA256()  # pyca/cryptography
```

**MD5** · `js.node.weak-hash`

Önce (typescript):

```typescript
return crypto.createHash("md5").update(body).digest("hex");
```

Sonra:

```typescript
const digest = crypto.createHash('sha256').update(data).digest('hex');
```

## 2. Kripto kütüphanelerini ve çalışma ortamlarını yükseltin

PQC geçişinin çoğu bir kütüphane veya çalışma ortamı yükseltmesi uzağında. Önce yükseltmek, ML-KEM ve ML-DSA'yı her yerde kullanılabilir kılar.

**Son tarih:** 2030-12-31

| Efor (K/O/B) | Algoritma | Kural | Yerine | Bulgular | Konum |
|---|---|---|---|---:|---|
| K | ECDH | `dep.runtime-outdated` | X25519MLKEM768 / ML-KEM-768 | 3 | `services/auth/Dockerfile:1`<br>`services/auth/pom.xml:7`<br>`services/web/package.json:5`<br><sub>Sahipler: @example-shop/identity, @example-shop/frontend</sub> |
| K | RSA | `dep.library` | ML-KEM-768 (encryption/key transport) · ML-DSA-65 (signatures) | 4 | `services/payments/requirements.txt:1`<br>`services/payments/requirements.txt:2`<br>`services/web/package.json:7`<br>`services/web/package.json:8`<br><sub>Sahipler: @example-shop/frontend, @example-shop/payments</sub> |
| K | RSA | `dep.library-upgrade` | ML-KEM-768 (encryption/key transport) · ML-DSA-65 (signatures) | 1 | `services/auth/pom.xml:13`<br><sub>Sahipler: @example-shop/identity</sub> |

## 3. Hibrit post-kuantum anahtar değişimi (ML-KEM)

Bugün kaydedilen trafik, kuantum bilgisayar ortaya çıktığında çözülebilir (şimdi topla, sonra çöz). Önce X25519MLKEM768 gibi hibrit grupları etkinleştirin.

**Son tarih:** 2030-12-31

| Efor (K/O/B) | Algoritma | Kural | Yerine | Bulgular | Konum |
|---|---|---|---|---:|---|
| O | ECDH | `py.cryptography.ecdh` | X25519MLKEM768 / ML-KEM-768 | 1 | `services/payments/signing.py:30`<br><sub>Sahipler: @example-shop/payments</sub> |
| O | RSA | `py.cryptography.rsa-padding` | ML-KEM-768 (encryption/key transport) · ML-DSA-65 (signatures) | 1 | `services/payments/signing.py:24`<br><sub>Sahipler: @example-shop/payments</sub> |
| K | RSA | `conf.ciphers.static-rsa` ⚙ | ML-KEM-768 (encryption/key transport) · ML-DSA-65 (signatures) | 1 | `deploy/nginx/site.conf:8`<br><sub>Sahipler: @example-shop/sre</sub> |
| K | ECDH | `conf.nginx.ecdh-curve` ⚙ | X25519MLKEM768 / ML-KEM-768 | 1 | `deploy/nginx/site.conf:7`<br><sub>Sahipler: @example-shop/sre</sub> |
| O | ECDH P-256 | `js.node.ecdh` | X25519MLKEM768 / ML-KEM-768 | 1 | `services/web/src/session.ts:6`<br><sub>Sahipler: @example-shop/frontend</sub> |

### Boyut etkisi ve kod örnekleri

**ECDH** · `py.cryptography.ecdh`

- Boyut: ECDH → ML-KEM-768: şifreli metin 65 B → 1.088 B (×17) · açık anahtar 65 B → 1.184 B (×18)
- ⚠ Saklanan veya iletilen anahtar taşıma değerleri mesaj başına 65 bayttan 1.088 bayta çıkar: mesaj boyutu sınırlarını, sütunları ve sabit arabellekleri kontrol edin.

Önce (python):

```python
return private.exchange(ec.ECDH(), peer_public_key)
```

Sonra:

```python
import oqs  # liboqs-python
with oqs.KeyEncapsulation("ML-KEM-768") as receiver:
    public_key = receiver.generate_keypair()
    ciphertext, secret = oqs.KeyEncapsulation("ML-KEM-768").encap_secret(public_key)
    assert receiver.decap_secret(ciphertext) == secret
```

**RSA** · `py.cryptography.rsa-padding`

- Boyut: RSA → ML-KEM-768: şifreli metin 256 B → 1.088 B (×4,2) · açık anahtar 256 B → 1.184 B (×4,6)
- ⚠ Saklanan veya iletilen anahtar taşıma değerleri mesaj başına 256 bayttan 1.088 bayta çıkar: mesaj boyutu sınırlarını, sütunları ve sabit arabellekleri kontrol edin.

Önce (python):

```python
padding.OAEP(mgf=padding.MGF1(hashes.SHA1()), algorithm=hashes.SHA1(), label=None),
```

Sonra:

```python
import oqs  # liboqs-python
with oqs.KeyEncapsulation("ML-KEM-768") as receiver:
    public_key = receiver.generate_keypair()
    ciphertext, secret = oqs.KeyEncapsulation("ML-KEM-768").encap_secret(public_key)
    assert receiver.decap_secret(ciphertext) == secret
```

**RSA** · `conf.ciphers.static-rsa`

- Boyut: RSA → X25519MLKEM768: istemci anahtar payı 256 B → 1.216 B (×4,8) · sunucu anahtar payı 256 B → 1.120 B (×4,4)
- ⚠ ClientHello yaklaşık 1.516 bayta çıkar ve iki TCP segmentine yayılır: tek paketlik ClientHello bekleyen ara cihazlar onu düşürebilir — `pqtools probe` ile kontrol edin.

**ECDH** · `conf.nginx.ecdh-curve`

- Boyut: ECDH → X25519MLKEM768: istemci anahtar payı 65 B → 1.216 B (×19) · sunucu anahtar payı 65 B → 1.120 B (×17)
- ⚠ ClientHello yaklaşık 1.516 bayta çıkar ve iki TCP segmentine yayılır: tek paketlik ClientHello bekleyen ara cihazlar onu düşürebilir — `pqtools probe` ile kontrol edin.

Önce (nginx):

```
ssl_ecdh_curve prime256v1:secp384r1;
```

Sonra:

```
ssl_protocols TLSv1.2 TLSv1.3;
ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;   # OpenSSL 3.5+
```

**ECDH P-256** · `js.node.ecdh`

- Boyut: ECDH P-256 → ML-KEM-768: şifreli metin 65 B → 1.088 B (×17) · açık anahtar 65 B → 1.184 B (×18)
- ⚠ Saklanan veya iletilen anahtar taşıma değerleri mesaj başına 65 bayttan 1.088 bayta çıkar: mesaj boyutu sınırlarını, sütunları ve sabit arabellekleri kontrol edin.

Önce (typescript):

```typescript
const ecdh = crypto.createECDH("prime256v1");
```

Sonra:

```typescript
// Node.js 24.7+ (OpenSSL 3.5)
const { publicKey, privateKey } = crypto.generateKeyPairSync('ml-kem-768');
const { sharedKey, ciphertext } = crypto.encapsulate(publicKey);
const same = crypto.decapsulate(privateKey, ciphertext);
```

## 4. Post-kuantum imzalar ve PKI (ML-DSA / SLH-DSA)

İmzaların yalnızca kuantum bilgisayar ortaya çıkmadan önce güvenli olması gerekir; ancak sertifika ömürleri ve PKI dağıtımları uzundur: CA ve kod imzalama geçişini şimdi planlayın.

**Son tarih:** 2030-12-31

| Efor (K/O/B) | Algoritma | Kural | Yerine | Bulgular | Konum |
|---|---|---|---|---:|---|
| O | RSA-2048 | `cert.public-key` | ML-KEM-768 (encryption/key transport) · ML-DSA-65 (signatures) | 1 | `certs/shop.crt:1`<br><sub>Sahipler: @example-shop/security, @example-shop/sre</sub> |
| O | RSA | `py.cryptography.rsa-pss` | ML-KEM-768 (encryption/key transport) · ML-DSA-65 (signatures) | 1 | `services/payments/signing.py:15`<br><sub>Sahipler: @example-shop/payments</sub> |
| O | ECDSA | `java.jca.signature` | ML-DSA-65 (FIPS 204) | 1 | `services/auth/src/main/java/com/example/auth/TokenSigner.java:18`<br><sub>Sahipler: @example-shop/identity</sub> |
| O | RSA | `js.jwt.algorithm` | ML-KEM-768 (encryption/key transport) · ML-DSA-65 (signatures) | 1 | `services/web/src/session.ts:12`<br><sub>Sahipler: @example-shop/frontend</sub> |

### Boyut etkisi ve kod örnekleri

**RSA-2048** · `cert.public-key`

- Boyut: RSA-2048 → ML-DSA-65: imza 256 B → 3.309 B (×13) · açık anahtar 256 B → 1.952 B (×7,6)
- ⚠ Her ML-DSA-65 sertifikası yaklaşık 5,4 KB anahtar ve imza taşır; üç sertifikalık bir zincir her tam el sıkışmaya yaklaşık 16,3 KB ekler (QUIC'in 3× büyütme sınırı bir tur gecikmeye yol açabilir).

**RSA** · `py.cryptography.rsa-pss`

- Boyut: RSA → ML-DSA-65: imza 256 B → 3.309 B (×13) · açık anahtar 256 B → 1.952 B (×7,6)
- ⚠ 256 baytlık imzalara göre boyutlandırılmış veritabanı sütunları, protobuf/ASN.1 alanları ve sabit arabellekler (ör. BINARY(64), VARCHAR(255)) 3.309 bayt alabilmelidir.

Önce (python):

```python
padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
```

Sonra:

```python
import oqs  # liboqs-python
with oqs.Signature("ML-DSA-65") as signer:
    public_key = signer.generate_keypair()
    signature = signer.sign(message)
ok = oqs.Signature("ML-DSA-65").verify(message, signature, public_key)
```

**ECDSA** · `java.jca.signature`

- Boyut: ECDSA → ML-DSA-65: imza 64 B → 3.309 B (×52) · açık anahtar 65 B → 1.952 B (×30)
- ⚠ 64 baytlık imzalara göre boyutlandırılmış veritabanı sütunları, protobuf/ASN.1 alanları ve sabit arabellekler (ör. BINARY(64), VARCHAR(255)) 3.309 bayt alabilmelidir.

Önce (java):

```java
Signature sig = Signature.getInstance("SHA256withECDSA");
```

Sonra:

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

- Boyut: RSA → ML-DSA-65: imza 256 B → 3.309 B (×13) · açık anahtar 256 B → 1.952 B (×7,6)
- ⚠ JWT: ML-DSA-65 ile bir belirteç yaklaşık 4,6 KB'a (base64url) çıkar — 4 KB'lık çerez sınırını ve birçok proxy ile yük dengeleyicinin 8 KB'lık istek başlığı sınırını kontrol edin.
- ⚠ 256 baytlık imzalara göre boyutlandırılmış veritabanı sütunları, protobuf/ASN.1 alanları ve sabit arabellekler (ör. BINARY(64), VARCHAR(255)) 3.309 bayt alabilmelidir.

Önce (typescript):

```typescript
return jwt.sign({ sub: userId }, privateKey, { algorithm: "RS256" });
```

Sonra:

```typescript
// Node.js 24.7+ (OpenSSL 3.5)
const { publicKey, privateKey } = crypto.generateKeyPairSync('ml-dsa-65');
const signature = crypto.sign(null, message, privateKey);
const ok = crypto.verify(null, message, publicKey, signature);
```

## 5. Kripto hijyeni ve kalan işler

Zayıf ama acil olmayan işler: anahtar boyutlarını, özet ve şifre güçlerini profil minimumlarına yükseltin.

**Son tarih:** 2035-12-31

| Efor (K/O/B) | Algoritma | Kural | Yerine | Bulgular | Konum |
|---|---|---|---|---:|---|
| O | EC P-256 | `py.cryptography.ec-keygen` | ML-DSA-65 (signatures) · ML-KEM-768 (key establishment) | 1 | `services/payments/signing.py:29`<br><sub>Sahipler: @example-shop/payments</sub> |
| O | RSA-2048 | `py.cryptography.rsa-keygen` | ML-KEM-768 (encryption/key transport) · ML-DSA-65 (signatures) | 1 | `services/payments/signing.py:9`<br><sub>Sahipler: @example-shop/payments</sub> |
| K | TLS 1.2 | `conf.nginx.protocols-no13` ⚙ | TLS 1.3 + X25519MLKEM768 | 1 | `deploy/nginx/site.conf:6`<br><sub>Sahipler: @example-shop/sre</sub> |
| O | TLS | `tf.aws.lb-default-ssl-policy` ⚙ | TLS 1.3 + X25519MLKEM768 | 1 | `deploy/terraform/main.tf:17`<br><sub>Sahipler: @example-shop/sre</sub> |
| O | TLS | `tf.aws.lb-ssl-policy` ⚙ | TLS 1.3 + X25519MLKEM768 | 1 | `deploy/terraform/main.tf:10`<br><sub>Sahipler: @example-shop/sre</sub> |
| O | RSA-2048 | `tf.tls.private-key` | ML-KEM-768 (encryption/key transport) · ML-DSA-65 (signatures) | 1 | `deploy/terraform/main.tf:1`<br><sub>Sahipler: @example-shop/sre</sub> |
| O | EC | `java.jca.keypairgenerator` | ML-DSA-65 (signatures) · ML-KEM-768 (key establishment) | 1 | `services/auth/src/main/java/com/example/auth/TokenSigner.java:12`<br><sub>Sahipler: @example-shop/identity</sub> |

### Boyut etkisi ve kod örnekleri

**EC P-256** · `py.cryptography.ec-keygen`

Önce (python):

```python
private = ec.generate_private_key(ec.SECP256R1())
```

Sonra:

```python
import oqs  # liboqs-python
with oqs.Signature("ML-DSA-65") as signer:
    public_key = signer.generate_keypair()
    signature = signer.sign(message)
ok = oqs.Signature("ML-DSA-65").verify(message, signature, public_key)
```

**RSA-2048** · `py.cryptography.rsa-keygen`

Önce (python):

```python
return rsa.generate_private_key(public_exponent=65537, key_size=2048)
```

Sonra:

```python
import oqs  # liboqs-python
with oqs.Signature("ML-DSA-65") as signer:
    public_key = signer.generate_keypair()
    signature = signer.sign(message)
ok = oqs.Signature("ML-DSA-65").verify(message, signature, public_key)
```

**TLS 1.2** · `conf.nginx.protocols-no13`

Önce (nginx):

```
ssl_protocols TLSv1.1 TLSv1.2;
```

Sonra:

```
ssl_protocols TLSv1.2 TLSv1.3;
ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;   # OpenSSL 3.5+
```

**EC** · `java.jca.keypairgenerator`

Önce (java):

```java
KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
```

Sonra:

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

