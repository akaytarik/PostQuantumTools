# Geçiş planı

**PQC hazırlığı: 16/100 — Not F**

## 1. Kırık kriptografiyi hemen kaldırın

Bu algoritmalar klasik olarak zaten kırık. Post-kuantum çalışmasından önce değiştirin: bugün istismar edilebilirler.

**Son tarih:** 2026-12-08

| Efor (K/O/B) | Algoritma | Kural | Yerine | Bulgular | Konum |
|---|---|---|---|---:|---|
| K | TLS 1.1 | `conf.nginx.protocols-legacy` | TLS 1.3 + X25519MLKEM768 | 1 | `deploy/nginx/site.conf:6` |
| O | TLS 1.1 | `java.jsse.sslcontext-legacy` | TLS 1.3 + X25519MLKEM768 | 1 | `services/auth/src/main/java/com/example/auth/TokenSigner.java:25` |
| O | TLS 1.0 | `js.node.tls-minversion` | TLS 1.3 + X25519MLKEM768 | 1 | `services/web/src/session.ts:19` |
| O | MD5 | `js.node.weak-hash` | SHA-256 / SHA-384 | 1 | `services/web/src/session.ts:16` |
| O | SHA-1 | `py.cryptography.weak-hash` | SHA-256 / SHA-384 | 1 | `services/payments/signing.py:24` |
| O | SHA-1 | `py.hashlib.weak` | SHA-256 / SHA-384 | 1 | `services/payments/signing.py:34` |

## 2. Kripto kütüphanelerini ve çalışma ortamlarını yükseltin

PQC geçişinin çoğu bir kütüphane veya çalışma ortamı yükseltmesi uzağında. Önce yükseltmek, ML-KEM ve ML-DSA'yı her yerde kullanılabilir kılar.

**Son tarih:** 2030-12-31

| Efor (K/O/B) | Algoritma | Kural | Yerine | Bulgular | Konum |
|---|---|---|---|---:|---|
| K | ECDH | `dep.runtime-outdated` | X25519MLKEM768 / ML-KEM-768 | 3 | `services/auth/Dockerfile:1`<br>`services/auth/pom.xml:7`<br>`services/web/package.json:5` |
| K | RSA | `dep.library` | ML-KEM-768 (encryption/key transport) · ML-DSA-65 (signatures) | 4 | `services/payments/requirements.txt:1`<br>`services/payments/requirements.txt:2`<br>`services/web/package.json:7`<br>`services/web/package.json:8` |
| K | RSA | `dep.library-upgrade` | ML-KEM-768 (encryption/key transport) · ML-DSA-65 (signatures) | 1 | `services/auth/pom.xml:13` |

## 3. Hibrit post-kuantum anahtar değişimi (ML-KEM)

Bugün kaydedilen trafik, kuantum bilgisayar ortaya çıktığında çözülebilir (şimdi topla, sonra çöz). Önce X25519MLKEM768 gibi hibrit grupları etkinleştirin.

**Son tarih:** 2030-12-31

| Efor (K/O/B) | Algoritma | Kural | Yerine | Bulgular | Konum |
|---|---|---|---|---:|---|
| K | RSA | `conf.ciphers.static-rsa` | ML-KEM-768 (encryption/key transport) · ML-DSA-65 (signatures) | 1 | `deploy/nginx/site.conf:8` |
| K | ECDH | `conf.nginx.ecdh-curve` | X25519MLKEM768 / ML-KEM-768 | 1 | `deploy/nginx/site.conf:7` |
| O | ECDH P-256 | `js.node.ecdh` | X25519MLKEM768 / ML-KEM-768 | 1 | `services/web/src/session.ts:6` |
| O | ECDH | `py.cryptography.ecdh` | X25519MLKEM768 / ML-KEM-768 | 1 | `services/payments/signing.py:30` |
| O | RSA | `py.cryptography.rsa-padding` | ML-KEM-768 (encryption/key transport) · ML-DSA-65 (signatures) | 1 | `services/payments/signing.py:24` |

## 4. Post-kuantum imzalar ve PKI (ML-DSA / SLH-DSA)

İmzaların yalnızca kuantum bilgisayar ortaya çıkmadan önce güvenli olması gerekir; ancak sertifika ömürleri ve PKI dağıtımları uzundur: CA ve kod imzalama geçişini şimdi planlayın.

**Son tarih:** 2030-12-31

| Efor (K/O/B) | Algoritma | Kural | Yerine | Bulgular | Konum |
|---|---|---|---|---:|---|
| O | RSA-2048 | `cert.public-key` | ML-KEM-768 (encryption/key transport) · ML-DSA-65 (signatures) | 1 | `certs/shop.crt:1` |
| O | ECDSA | `java.jca.signature` | ML-DSA-65 (FIPS 204) | 1 | `services/auth/src/main/java/com/example/auth/TokenSigner.java:18` |
| O | RSA | `js.jwt.algorithm` | ML-KEM-768 (encryption/key transport) · ML-DSA-65 (signatures) | 1 | `services/web/src/session.ts:12` |
| O | RSA | `py.cryptography.rsa-pss` | ML-KEM-768 (encryption/key transport) · ML-DSA-65 (signatures) | 1 | `services/payments/signing.py:15` |

## 5. Kripto hijyeni ve kalan işler

Zayıf ama acil olmayan işler: anahtar boyutlarını, özet ve şifre güçlerini profil minimumlarına yükseltin.

**Son tarih:** 2035-12-31

| Efor (K/O/B) | Algoritma | Kural | Yerine | Bulgular | Konum |
|---|---|---|---|---:|---|
| K | TLS 1.2 | `conf.nginx.protocols-no13` | TLS 1.3 + X25519MLKEM768 | 1 | `deploy/nginx/site.conf:6` |
| O | TLS | `tf.aws.lb-ssl-policy` | TLS 1.3 + X25519MLKEM768 | 1 | `deploy/terraform/main.tf:10` |
| O | RSA-2048 | `tf.tls.private-key` | ML-KEM-768 (encryption/key transport) · ML-DSA-65 (signatures) | 1 | `deploy/terraform/main.tf:1` |
| O | EC | `java.jca.keypairgenerator` | ML-DSA-65 (signatures) · ML-KEM-768 (key establishment) | 1 | `services/auth/src/main/java/com/example/auth/TokenSigner.java:12` |
| O | EC P-256 | `py.cryptography.ec-keygen` | ML-DSA-65 (signatures) · ML-KEM-768 (key establishment) | 1 | `services/payments/signing.py:29` |
| O | RSA-2048 | `py.cryptography.rsa-keygen` | ML-KEM-768 (encryption/key transport) · ML-DSA-65 (signatures) | 1 | `services/payments/signing.py:9` |

