<div align="center">

# pqtools

**Post-Kuantum Kriptografi (PQC) Tarayıcısı, CycloneDX 1.6 CBOM Üreticisi ve Geçiş Araç Seti**

*Keşfet → Değerlendir → Planla → Düzelt → Doğrula — kuantum bilgisayarların kıracağı kriptografiyi bulun, son tarihten önce düzeltin.*

[![CI](https://github.com/akaytarik/PostQuantumTools/actions/workflows/ci.yml/badge.svg)](https://github.com/akaytarik/PostQuantumTools/actions/workflows/ci.yml)
[![Lisans: MIT OR Apache-2.0](https://img.shields.io/badge/lisans-MIT%20OR%20Apache--2.0-blue.svg)](#lisans)
[![Rust 1.88+](https://img.shields.io/badge/rust-1.88%2B-orange.svg?logo=rust)](https://www.rust-lang.org)
[![Platformlar](https://img.shields.io/badge/platform-linux%20%7C%20macOS%20%7C%20windows-lightgrey.svg)](#kurulum)
[![Docker](https://img.shields.io/badge/docker-haz%C4%B1r-2496ED.svg?logo=docker&logoColor=white)](#kurulum)
<br>
[![NIST FIPS 203 · 204 · 205](https://img.shields.io/badge/NIST-FIPS%20203%20%C2%B7%20204%20%C2%B7%20205-6f42c1.svg)](https://csrc.nist.gov/projects/post-quantum-cryptography)
[![CBOM: CycloneDX 1.6](https://img.shields.io/badge/CBOM-CycloneDX%201.6-2ea44f.svg)](docs/samples/cbom.cdx.json)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-2ea44f.svg)](docs/samples/results.sarif)
[![390 kural](https://img.shields.io/badge/kural-17%20pakette%20390-informational.svg)](docs/rules.md)
[![GitHub Action](https://img.shields.io/badge/GitHub%20Action-haz%C4%B1r-2088FF.svg?logo=githubactions&logoColor=white)](#ci-entegrasyonu)
[![llms.txt](https://img.shields.io/badge/AI-llms.txt-7952b3.svg)](llms.txt)
[![English](https://img.shields.io/badge/lang-English-blue.svg)](README.md)

[Hızlı başlangıç](#hızlı-başlangıç) · [Mimari](#mimari) · [Ne yapar?](#ne-yapar) · [Kapsam](#kapsam) · [Canlı test ve trafik](#gerçek-trafiği-ölçme) · [CI](#ci-entegrasyonu) · [SSS](#sıkça-sorulan-sorular) · [llms.txt](llms.txt) · [English](README.md)

<br>

<img src="docs/images/pano.png" alt="PQC hazırlık puanını, alan dağılımını, önem sayılarını ve kuantuma karşı savunmasız algoritmaları gösteren Türkçe HTML panosu" width="92%">

</div>

---

`pqtools`; Rust ile yazılmış, hızlı ve varsayılan olarak çevrimdışı çalışan bir **post-kuantum kriptografi (PQC) tarayıcısı**, **CycloneDX 1.6 CBOM (Kriptografik Malzeme Listesi)** üreticisi ve otomatik yapılandırma düzeltme aracıdır. **Kaynak kod, X.509 sertifikalar, şifreleme anahtarları, sunucu yapılandırmaları, kod olarak altyapı (Terraform, Kubernetes, CloudFormation, Bicep), yazılım bağımlılıkları, OCI/Docker konteyner imajları, derlenmiş ELF/PE/Mach-O/WASM ikili dosyaları, canlı TLS/SSH uç noktaları ve PCAP/Zeek ağ kayıtları** içindeki tüm RSA, ECDSA, ECDH, EdDSA, Diffie-Hellman, eski TLS ve zayıf özet/şifre kullanımlarını bulur.

Güvenlik mühendisleri, DevSecOps ekipleri, platform liderleri ve CISO'lar için *"RSA/ECC'yi nerede kullanıyoruz, hangi veriler 'Şimdi Topla, Sonra Çöz' (HNDL) riskine açık ve önce neyi yükseltmeliyiz?"* sorularını yanıtlar. Kurumsal yaygınlaştırma için [kurum rehberine](docs/tr/kurum-rehberi.md) bakın.

```text
$ pqtools --lang tr scan examples/vulnerable-app
pqtools 0.1.0 — Post-Kuantum Hazırlık Raporu
Uyum profili: NIST IR 8547 (final)
Hedefler: examples/vulnerable-app  ·  Taranan dosya: 14

  PQC hazırlığı ████░░░░░░░░░░░░░░░░  16/100  Not F
    Anahtar değişimi       ░░░░░░░░░░░░   0  (0/12)
    İmzalar                ░░░░░░░░░░░░   0  (0/9)
    Kripto hijyeni         █████████░░░  67  (24/30)
    Simetrik ve özetler    ░░░░░░░░░░░░   0  (0/3)
    Ağ uç noktaları        veri yok

  Bulgular: 30 aktif (+1 bastırılmış)  2 kritik · 11 yüksek · 12 orta · 5 düşük
  "Şimdi topla, sonra çöz" riskine açık: 8
  Sıradaki son tarih: 2026-12-14
  Kuantum maruziyeti: Bugün şifrelenen veri: gizli kalması gereken 5 yıl içinde okunabilir hale gelme olasılığı %16 (%9–23)  (pqtools exposure)
  Kuantuma karşı savunmasız algoritmalar: RSA ×9, ECDH ×5, RSA-2048 ×3, SHA-1 ×2, TLS ×2, TLS 1.1 ×2, EC ×1, EC P-256 ×1
  Sahiplere göre açık iş (CODEOWNERS): @example-shop/payments ×9 (6 kritik + yüksek) · @example-shop/sre ×8 (4 kritik + yüksek) · @example-shop/frontend ×7 (2 kritik + yüksek) · @example-shop/identity ×6 (1 kritik + yüksek) · @example-shop/security ×1 (1 kritik + yüksek)

Öne çıkan bulgular
  KRİTİK    90  ECDH anahtar anlaşması (pyca/cryptography)
               services/payments/signing.py:30  ·  kuantuma karşı savunmasız  ·  HNDL  ·  Son tarih 2030-12-31  ·  @example-shop/payments
               → X25519MLKEM768 / ML-KEM-768
```

## Mimari

```mermaid
flowchart LR
  IN["Kod · Anahtarlar · Sertifikalar · IaC · İmajlar · İkili Dosyalar"] --> SCAN["pqtools scan"]
  LIVE["Canlı TLS · STARTTLS · SSH Uç Noktaları"] --> PROBE["pqtools probe"]
  NET["PCAP / pcapng · Zeek Logları"] --> SNIFF["pqtools sniff"]
  SCAN --> ENGINE["KB + Risk Motoru (Mosca · 11 Profil · GRI 2025)"]
  PROBE --> ENGINE
  SNIFF --> ENGINE
  ENGINE --> OUT["HTML Panosu · CycloneDX 1.6 CBOM · SARIF 2.1.0 · MD / CSV / JSON"]
  ENGINE --> PLAN["pqtools plan (5 Dalgalı Plan) & pqtools fix (Otomatik Yama)"]
```

## Öne çıkanlar

- **Tek ikili dosya, varsayılan olarak çevrimdışı.** Çalışma zamanı bağımlılığı yok, telemetri yok; siz `probe` çalıştırmadıkça ağa tek paket gitmez. Kurallar, bilgi tabanı ve çeviriler derlenmiş ikili dosyanın içindedir.
- **Kapsamlı kripto keşfi.** 31 kaynak/yapılandırma tarayıcısı (17 pakette 390 kural), sertifika ve anahtar depoları (X.509, PKCS#12, JWK, JKS, OpenSSH, OpenPGP), 14 paket ekosistemi ve kilit dosyaları, OCI/Docker konteyner imajları (değişmemiş satıcı dosyaları filtrelenir), ELF/PE/Mach-O/WASM programları, canlı TLS 1.3/SSH testleri ve pasif PCAP/Zeek analizi.
- **Karar odaklı risk ve maruziyet modelleme.** 0–100 risk puanları, **Mosca teoremi** (`saklama_süresi + geçiş_süresi > CRQC'ye_kalan_yıl`) ile **Şimdi Topla, Sonra Çöz (HNDL)** analizi, 11 yerleşik düzenleyici profil (**NIST IR 8547**, **NSA CNSA 2.0**, **AB Yol Haritası**, **ABD EO 14412**, **BSI**, **ANSSI**, **UK NCSC**, **AU ASD ISM**, **CA CCCS**, **PCI DSS v4.0.1**, **TR**) ve `[risk.custom_profile]`, A–F hazırlık notu, beş dalgalı geçiş planı ve **Global Risk Institute (GRI) 2025** CRQC olasılık modeli.
- **Güvenli otomatik yapılandırma yamaları.** `pqtools fix`; nginx, Apache httpd, HAProxy, Caddy, Traefik, Envoy, OpenSSH, strongSwan, PostgreSQL, MySQL, AWS ALB/NLB (Terraform & CloudFormation), Node.js ve Go ayarlarını hibrit ML-KEM (`X25519MLKEM768`, `SecP384r1MLKEM1024`, `mlkem768x25519-sha256`) ve TLS 1.3'e taşıyan yamalar üretir.
- **Standart çıktılar ve SBOM zenginleştirme.** **CycloneDX 1.6 CBOM** üretir, mevcut Syft/Trivy/cdxgen SBOM'larını veri kaybı olmadan zenginleştirir (`pqtools cbom enrich`), **SARIF 2.1.0**, tek dosyalık etkileşimli HTML panosu, Markdown, CSV ve JSON sunar.
- **CI ve ekipler için hazır.** GitHub Action, PR fark (`diff`) ve `--baseline` borç kapıları, `--changed-since`, GitHub/GitLab `CODEOWNERS` yönlendirmesi (`--owner @kurum/ekip`), `pre-commit` kancası ve tam **Türkçe / İngilizce** desteği.

## İçindekiler

- [Mimari](#mimari) · [Neden şimdi?](#neden-şimdi) · [Kurulum](#kurulum) · [Hızlı başlangıç](#hızlı-başlangıç)
- [Ne yapar?](#ne-yapar) · [Kapsam](#kapsam) · [Yapılandırmayı otomatik düzeltme](#yapılandırmayı-otomatik-düzeltme)
- [Gerçek trafiği ölçme](#gerçek-trafiği-ölçme) · [Konteyner imajları ve ikili dosyalar](#konteyner-imajlarını-ve-derlenmiş-programları-tarama)
- [Sahipler ve kuantum maruziyeti](#sahipler-ve-kuantum-maruziyeti) · [Uyum profilleri](#uyum-profilleri)
- [CI entegrasyonu](#ci-entegrasyonu) · [Çıktı biçimleri](#çıktı-biçimleri) · [Puanlama nasıl çalışır?](#puanlama-nasıl-çalışır)
- [Performans](#performans) · [Sıkça sorulan sorular](#sıkça-sorulan-sorular) · [Belgeler](#belgeler) · [Sınırlamalar](#sınırlamalar)
- [Katkıda bulunma](#katkıda-bulunma) · [Güvenlik](#güvenlik) · [Lisans](#lisans)

## Neden şimdi?

Kuantuma karşı savunmasız açık anahtar kriptografisinin kesin bitiş tarihleri var ve bugün şifrelenip kaydedilen veriler, kriptografik olarak anlamlı bir kuantum bilgisayar (CRQC) geldiğinde çözülmeye (**Şimdi Topla, Sonra Çöz / HNDL**) şimdiden açık.

| Kilometre taşı | Tarih |
|---|---|
| NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA) yayımlandı | Ağustos 2024 |
| AB koordineli PQC yol haritası: kripto envanterleri ve geçiş planları | 2026 sonu |
| NIST IR 8547: RSA, ECDSA, ECDH, EdDSA tüm boyutlarda **önerilmiyor** | 2030 sonrası |
| AB: kritik altyapı ve yüksek riskli sistemler taşınmış olmalı | 2030 sonu |
| NSA CNSA 2.0: ulusal güvenlik sistemleri tamamen post-kuantum | 2033 |
| NIST IR 8547: kuantuma karşı savunmasız algoritmalar **yasak** | 2035 sonrası |

Aralık 2026 gelişmeleri geçişi hızlandırdı (`pqtools --lang tr news` kaynaklı günlüğü [`kb/landscape.toml`](kb/landscape.toml) içinde tutar):

- **5 Aralık:** OpenAI ve Anthropic bazı klasik kriptografide matematiksel zayıflıklar bildirdi (NIST PQC standartları etkilenmedi; iki şirket kendi geçişini 2027 ilk yarıya çekti).
- **3 Aralık:** NIST, ML-KEM ve ML-DSA'ya güvendiğini yineledi, kurumlardan geçişi *"agresif biçimde hızlandırmalarını"* istedi ve daha sıkı bir takvim duyurdu. 2030/2035 tarihlerini üst sınır olarak görün.
- **3 Aralık:** Cloudflare sertifikalar, JWT'ler, TLS ve SSH dahil tam post-kuantum hedefini 2029'dan 2027'ye çekti.
- **2 Aralık:** NSA'nın *Immediate Actions to Push Toward Post-Quantum* uyarısı acil açık anahtar envanteri, hibrit TLS 1.3 ve PQC sertifika hazırlığı istedi (`scan`, `probe`, `plan`).

## Kurulum

**Kaynaktan** (Rust 1.88 veya üstü):

```bash
cargo install --locked --git https://github.com/akaytarik/PostQuantumTools pqtools
```

**Konteyner imajı:**

```bash
docker build -t pqtools https://github.com/akaytarik/PostQuantumTools.git
docker run --rm -v "$PWD:/src:ro" pqtools --lang tr scan /src
```

**Hazır ikili dosyalar:** Linux (`x86_64` glibc ve statik `musl`, `aarch64`), macOS (Apple Silicon ve Intel) ile Windows (`x86_64`) sürümleri her sürüm etiketinde `SHA256SUMS` ile yayımlanır.

**Kabuk tamamlama:**

```bash
pqtools completions bash > ~/.local/share/bash-completion/completions/pqtools
```

Dil seçimi `--lang tr` bayrağı veya `PQTOOLS_LANG=tr` ortam değişkeni ile yapılır.

## Hızlı başlangıç

```bash
pqtools init                                         # 1. .pqtools.toml oluşturur
pqtools --lang tr scan . -o rapor.html -o rapor.json # 2. envanter + HTML panosu
pqtools --lang tr plan rapor.json -o GECIS.md        # 3. 5 dalgalı geçiş planı
pqtools --lang tr fix .                              # 4. gözden geçirilecek yama (kuru çalıştırma)
pqtools fix . --apply                                #    güvenli yazma (.pqtools.bak yedeği ile)
pqtools --lang tr probe tls ornek.com.tr:443         # 5. canlı uç noktada hibrit ML-KEM doğrulama
```

<details>
<summary><b>Diğer CLI iş akışları (CBOM, SBOM zenginleştirme, STARTTLS, PCAP/Zeek, birleştirme, ekipler)</b></summary>

```bash
pqtools scan . -o cbom.cdx.json                      # CycloneDX 1.6 CBOM
pqtools cbom enrich sbom.cdx.json --scan rapor.json -o birlesik.cdx.json
pqtools --lang tr explain conf.nginx.ecdh-curve      # kural açıklaması + düzeltme örneği
pqtools --lang tr scan uygulama.tar                  # docker save / OCI imaj arşivi
pqtools --lang tr scan ./dist                        # derlenmiş ELF/PE/Mach-O/WASM dosyaları
pqtools probe tls smtp://posta.ornek.com.tr          # STARTTLS (veya --starttls smtp|imap|pop3|ftp|postgres|ldap)
pqtools probe ssh -f sunucular.txt --concurrency 32
pqtools --lang tr sniff kayit.pcapng -o trafik.html  # gerçek ağ trafiğinde PQC payı
pqtools scan . --probe-tls ornek.com.tr -o rapor.json
pqtools merge depo-a.json depo-b.json -o hepsi.json -o pano.html -o cbom.cdx.json
pqtools --lang tr report hepsi.json --owner @kurum/odeme -o odeme.html
pqtools --lang tr exposure . -f markdown -o MARUZIYET.md
pqtools diff eski.json yeni.json                     # PR fark raporu
pqtools --lang tr scan . --changed-since origin/main # yalnızca dalın değiştirdiği dosyalar
pqtools --lang tr validate-rules kurallarim/         # özel TOML kural paketlerini sına
pqtools --lang tr profiles                           # 11 uyum profilini listele
pqtools --lang tr news                               # güncel PQC gelişmeleri
```

Yalnızca sahibi olduğunuz veya test etme yetkiniz bulunan sistemleri yoklayın.

</details>

## Ne yapar?

| Adım | Komut | Çıktı |
|---|---|---|
| **Envanter** | `pqtools scan <yol>` | Kod, anahtar, sertifika, yapılandırma, IaC ve bağımlılıklarda RSA, ECC, DH, eski TLS ve zayıf özet/şifre taraması |
| **İmaj ve İkili Dosyalar** | `pqtools scan uygulama.tar`, `pqtools scan ./bin` | Docker/OCI imajları ve derlenmiş programlarda OpenSSL/GnuTLS/NSS/OpenSSH/Go sürümleri ve `DefaultGODEBUG` kontrolleri |
| **Canlı Test** | `pqtools probe tls\|ssh <sunucu>` | TLS 1.3 hibrit ML-KEM desteği, ~1,6 KB parçalanmış TCP ClientHello ara kutu dayanıklılığı, RFC 10024 el sıkışma doğrulaması ve SSH Terrapin/KEX |
| **Değerlendirme** | her taramada | 0–100 risk puanı, HNDL maruziyeti (Mosca), profil son tarihleri, A–F hazırlık notu |
| **Rapor** | `-o rapor.html -o cbom.cdx.json -o sonuc.sarif` | Çevrimdışı HTML panosu, CycloneDX 1.6 CBOM, SARIF 2.1.0, Markdown, CSV, JSON |
| **SBOM Zenginleştirme** | `pqtools cbom enrich sbom.cdx.json --scan rapor.json` | Syft, Trivy veya cdxgen SBOM'larına kripto envanterini kayıpsız ekler |
| **Plan** | `pqtools plan <yol\|rapor.json>` | 5 dalgalı geçiş planı, efor tahmini, dalga sonrası hazırlık puanı, boyut artışı uyarısı ve dil bazlı kod örnekleri |
| **Düzeltme** | `pqtools fix <yol>` | Sunucu ve bulut IaC için yamalar; `--apply` atomik yazar, `--check` CI'da kapı olur |
| **Trafik Analizi** | `pqtools sniff kayit.pcapng`, `pqtools sniff zeek/` | Oturum ve baytların PQC oranını pasif hesaplar (TLS, QUIC/HTTP-3, SSH) |
| **Ekip Yönlendirme** | `CODEOWNERS`, `--owner @kurum/ekip` | Her bulguyu dosya sahibine atar; ekip bazlı rapor, plan ve CI kapısı sağlar |
| **Maruziyet Modeli** | `pqtools exposure <yol\|rapor.json>` | GRI 2025 CRQC eğrisiyle HNDL olasılığı ve yıllık gecikme maliyetini hesaplar |
| **Açıkla ve Genişlet** | `pqtools explain <kimlik>`, `pqtools validate-rules <dizin>` | Kural/bulgu açıklamaları ve düzeltme önizlemesi; özel TOML kuralları için birim testleri |
| **Takip ve Birleştirme** | `pqtools diff`, `--baseline`, `pqtools merge` | PR farklarını çıkarır, temel çizgi borcunu bastırır, çoklu repo raporlarını tekilleştirir |

<p align="center">
  <img src="docs/images/plan.tr.png" alt="Her dalgadan sonra hazırlık puanının 16/100'den 100/100'e yükseldiğini gösteren 5 dalgalı geçiş planı" width="90%">
</p>

## Kapsam

<details>
<summary><b>Kaynak kod ve kripto çevikliği</b>: 17 pakette 390 yerleşik kural</summary>

Python, Java/Kotlin/Scala/Groovy (JCA, Bouncy Castle, Android Keystore `KeyGenParameterSpec`, XML imza/şifreleme), Go, JavaScript/TypeScript, C/C++/ObjC (OpenSSL, Windows CNG ve CryptoAPI, PKCS#11), C#, Rust, PHP, Ruby, Swift, Dart/Flutter, Elixir, Solidity (`ecrecover`, OpenZeppelin ECDSA, P-256/BN254/BLS12-381 ön derlemeleri), Shell/PowerShell ve dil bağımsız JWT/JOSE, SAML, WebAuthn/passkey COSE, PKCS#11 HSM mekanizmaları ile Web3 SDK'ları (`ethers`, `noble-curves`, `go-ethereum`, `k256`/`arkworks`). Sözcüksel yorum ayıklama satır ve sütunları tam korur; bkz. [kural başvurusu](docs/rules.md).

**Kripto çevikliği:** Sertifika/anahtar sabitlemeleri (OkHttp `CertificatePinner`, Android `<pin-set>`, `NSPinnedDomains`, `sha256/…`) ve 2,4–4,6 KB boyutundaki ML-DSA imzalarıyla taşabilecek sabit arabellekler tespit edilir.

</details>

<details>
<summary><b>Sertifikalar, anahtarlar ve anahtar depoları</b></summary>

X.509 (PEM/DER, zincirler, CSR'lar), PKCS#1/#8, SEC1, OpenSSH, PuTTY, OpenPGP, JWK/JWKS, JKS/JCEKS, PKCS#7/CMS, şifreli PKCS#12 (`--keystore-password` / `PQTOOLS_KEYSTORE_PASSWORD`), JAR/APK imzaları, DH/DSA parametreleri. ML-DSA, SLH-DSA ve kompozit ML-DSA sertifikalarını kuantum-güvenli tanır; özel anahtar materyali raporlara yazılmadan önce gizlenir.

</details>

<details>
<summary><b>Yapılandırma ve kod olarak altyapı (IaC)</b></summary>

nginx, Apache httpd, HAProxy, Caddy, Traefik, Envoy, OpenSSL `openssl.cnf`, OpenSSH, OpenVPN, WireGuard, strongSwan/IPsec (`ke1_` ML-KEM), Spring Boot, Tomcat, Postfix, Dovecot, PostgreSQL, MySQL/MariaDB, Kafka, Elasticsearch/OpenSearch, Redis, MongoDB, RabbitMQ, etcd ve HashiCorp Vault; Terraform (AWS ALB/NLB, CloudFront, API Gateway, RDS, GCP, Azure), Azure Bicep, CloudFormation, Kubernetes (`cert-manager`, `ingress-nginx`, Istio, Envoy Gateway, Cilium), Docker Compose ve Ansible.

</details>

<details>
<summary><b>Bağımlılıklar, konteynerler ve ikili dosyalar</b></summary>

npm, PyPI, Go, Cargo, Maven, Gradle, NuGet, RubyGems, Composer, SwiftPM, Hex, pub, CMake, Conan, vcpkg ve Dockerfile'lar. OpenSSL 3.5, Go 1.24, Node.js 24.7, Java 24 / JDK 27 JEP 527, .NET 10, Bouncy Castle 1.79, `aws-lc-rs`, `rustls`, OpenSSH 9.9 gibi PQC sürümlerini izler.

</details>

<details>
<summary><b>Etkin ağ testleri (TLS 1.3 ve SSH)</b></summary>

`HelloRetryRequest` üzerinden TLS 1.3 grup keşfi, sertifika zinciri/imza incelemesi, STARTTLS (`smtp`, `imap`, `pop3`, `ftp`, `postgres`, `ldap`), tarayıcı boyutundaki ~1,6 KB hibrit `ClientHello`'yu iki TCP segmentine bölerek ara kutu testi (`tls.pq-first-flight-failed`) ve RFC 10024 uyumlu ML-KEM + `Finished` MAC doğrulaması. SSH tarafında `KEXINIT`, Terrapin koruması, `mlkem768x25519-sha256`, `sntrup761x25519-sha512` ve anahtar boyutları denetlenir.

</details>

## Yapılandırmayı otomatik düzeltme

`pqtools fix`, yapılandırma bulgularını gözden geçirilebilir yamalara çevirir (`--apply` olmadan dosya değiştirmez):

```text
$ pqtools --lang tr fix examples/vulnerable-app
Kullanılan yapılandırma: /home/antigravity/akaytarik/PostQuantumTools/examples/vulnerable-app/.pqtools.toml
pqtools fix — 3 dosyada 6 değişiklik · hibrit grup X25519MLKEM768

examples/vulnerable-app/deploy/nginx/site.conf
     6  Yalnızca TLS 1.2 ve TLS 1.3'e izin verilir (hibrit anahtar değişimi TLS 1.3 gerektirir)  [conf.nginx.protocols-legacy, conf.nginx.protocols-no13]
     7  Hibrit post-kuantum grup X25519MLKEM768 mevcut grupların önüne eklenir  [conf.nginx.ecdh-curve]
     8  Eski ve statik RSA şifre takımları kaldırılır: AES256-SHA  [conf.ciphers.static-rsa]
  doğrulama: nginx -t
…
-    ssl_protocols TLSv1.1 TLSv1.2;
-    ssl_ecdh_curve prime256v1:secp384r1;
-    ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256:AES256-SHA;
+    ssl_protocols TLSv1.2 TLSv1.3;
+    ssl_ecdh_curve X25519MLKEM768:prime256v1:secp384r1;
+    ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256;
```

- **Sürüm duyarlı güvenlik:** `--openssl 3.0` veya `--openssh 8.9` ile uyumsuz değişiklikler servisi bozmak yerine elle yapılacak işe dönüştürülür veya `sntrup761x25519-sha512` seçilir.
- **CI kapısı:** `--format diff -o pq.patch`, `--check` (bekleyen yama varsa çıkış 1), `--apply` (atomik yazma + `.pqtools.bak`), `--profile cnsa2` (`SecP384r1MLKEM1024`).

## Gerçek trafiği ölçme

`pqtools sniff`; pcap/pcapng (veya `.gz`) paket kayıtlarını ve Zeek `ssl.log`/`ssh.log`/`conn.log` loglarını ağa paket atmadan ve uygulama verisini çözmeden analiz eder:

```text
$ pqtools --lang tr sniff kayit.pcapng -o trafik.html
Yakalanan trafik  1 kaynak · 378 paket
  Oturumlar  ██████████░░░░░░░░░░  21 · %48 post-kuantum
  Bayt       ████████████░░░░░░░░  111,6 KB · %57 post-kuantum
  Bugün kaydedilip ileride çözülebilir: 11 klasik oturumda 48,2 KB
    Sunucu istemcinin post-kuantum önerisini reddetti          6
    İstemci post-kuantum anahtar değişimi önermedi             5
  → Post-kuantum anahtar değişimini reddeden 4 sunucu düzeltilirse post-kuantum oturum oranı %48 → %76 olur.
```

TLS 1.0–1.3, QUIC v1/v2 Initial (RFC 9001) ve SSH destekler; test laboratuvarı [`tools/sniff-lab`](tools/sniff-lab/) içindedir.

## Konteyner imajlarını ve derlenmiş programları tarama

Sahaya çıkan imajların içindeki gerçek kriptografiyi inceleyin:

```text
$ docker save alpine:3.19 -o alpine.tar
$ pqtools --lang tr scan alpine.tar
  ORTA      48  OpenSSL 3.1.8 yerleşik post-kuantum desteğinden önceki bir sürüm (3.5+ gerekli)
               alpine.tar!/lib/apk/db/installed:458  ·  kuantuma karşı savunmasız  ·  HNDL
               → X25519MLKEM768 / ML-KEM-768
```

`docker save`, OCI imajları ve kök dosya sistemi arşivlerinde katman whiteout'larını güvenli biçimde çözer, değişmemiş dpkg/apk sistem dosyalarını bastırır ve ELF/PE/Mach-O/WASM ikili dosyalarıyla Go `DefaultGODEBUG` ayarlarını okur.

## Sahipler ve kuantum maruziyeti

**CODEOWNERS yönlendirmesi:** GitHub ve GitLab `CODEOWNERS` kurallarını okuyarak bulguları ekiplere böler:

```bash
pqtools --lang tr report rapor.json --owner @example-shop/payments -o odeme.html
pqtools scan . --owner @example-shop/payments --fail-on high
```

<p align="center">
  <img src="docs/images/owners.png" alt="HTML panosunda CODEOWNERS sahiplerine göre açık bulgular, kritik/yüksek sayıları ve HNDL maruziyeti" width="90%">
</p>

**Kuantum maruziyeti (`pqtools exposure`):** [Global Risk Institute Quantum Threat Timeline 2025](https://globalriskinstitute.org/publication/quantum-threat-timeline-report-2025b/) verilerine log-normal CRQC eğrileri oturtarak gecikmenin maliyetini hesaplar:

```text
$ pqtools --lang tr exposure examples/vulnerable-app
Kuantum maruziyeti
Model: Global Risk Institute, Quantum Threat Timeline Report 2025. Kriptografik olarak anlamlı bir kuantum bilgisayarın (CRQC) 10 yıl içinde ortaya çıkma olasılığı: %28–49; 15 yıl içinde: %51–70.

CRQC ne zaman ortaya çıkabilir
  2030 sonuna kadar  %11 (%5–17)
  2035 sonuna kadar  %38 (%28–49)
  2040 sonuna kadar  %60 (%51–70)
  2045 sonuna kadar  %75 (%68–82)
  Medyan 2038 · 10'da 1 olasılıkla 2030 · 10'da 9 olasılıkla 2057

Şimdi topla, sonra çöz: geçiş bitene kadar korunan verinin, gizli kalması gereken süre içinde okunabilir hale gelme olasılığı
  Geçişin bittiği zaman  şimdi   2027   2028   2029   2031   2034
  5 yıllık sırlar (6)      %16    %22    %27    %33    %44    %57
  10 yıllık sırlar (2)     %43    %48    %53    %57    %64    %72
  5 yıllık sırlar için her gecikme yılı olasılığı yaklaşık 5,5 puan artırıyor.
```

<p align="center">
  <img src="docs/images/exposure.png" alt="GRI 2025 CRQC olasılıkları ve Şimdi Topla Sonra Çöz gecikme tablosunu gösteren kuantum maruziyeti kartı" width="90%">
</p>

## Uyum profilleri

`--profile` ile uyum takvimi seçin (`pqtools profiles`):

| Profil | Standart | Anahtar değişimi | İmzalar | Tümü |
|---|---|---|---|---|
| `nist` (varsayılan) | NIST IR 8547 (nihai) | 2030 | 2030 | 2035 |
| `cnsa2` | NSA CNSA 2.0 | 2030 | 2030 | 2033 |
| `eu` | AB Koordineli PQC Yol Haritası | 2030 | 2035 | 2035 |
| `us-federal` | ABD 14412 sayılı Kararname | 2030 | 2031 | 2035 |
| `uk` | Birleşik Krallık NCSC | 2031 | 2035 | 2035 |
| `au` | Avustralya ASD ISM | 2030 | 2030 | 2030 |
| `ca` | Kanada CCCS yol haritası | 2031 | 2035 | 2035 |
| `bsi` | BSI TR-02102-1 (hibrit ML-KEM zorunlu) | 2031 | 2035 | 2035 |
| `anssi` | ANSSI Fransa (hibritleme zorunlu) | 2030 | 2030 | 2030 |
| `pci` | PCI DSS v4.0.1 / finans sektörü | 2030 | 2035 | 2035 |
| `tr` | Türkiye (önerilen, AB ile uyumlu) | 2030 | 2035 | 2035 |

`bsi` ve `anssi` altında hibrit olmayan kafes algoritmaları `weak` sayılır. Kendi takvimlerinizi `.pqtools.toml` içindeki `[risk.custom_profile]` bölümünde tanımlayabilirsiniz.

## CI entegrasyonu

```yaml
name: pqc
on: [push, pull_request]
permissions:
  contents: read
  security-events: write          # GitHub Code Scanning'e SARIF yükleme
jobs:
  pqtools:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0          # changed-since için gerekir
      - uses: akaytarik/PostQuantumTools@main
        with:
          fail-on: high
          profile: tr
          lang: tr
          changed-since: ${{ github.event.pull_request.base.sha }}
```

Eylem iş özetini yazar, SARIF 2.1.0 yükler ve `readiness`, `grade`, `findings` ile `report-dir` çıktılarını verir. Temel çizgi (`--baseline`), `fix --check`, GitLab CI ve [`.pre-commit-hooks.yaml`](.pre-commit-hooks.yaml) için [docs/ci.md](docs/ci.md) dosyasına bakın.

## Çıktı biçimleri

| Uzantı | Biçim | Kullanım |
|---|---|---|
| `.html` | Tek dosyalık HTML panosu (açık/koyu tema, filtreler, Mosca kaydırıcısı, CSV/JSON dışa aktarım) | İnsan incelemesi |
| `.cdx.json` | CycloneDX 1.6 CBOM | Kripto varlık envanteri ve SBOM zenginleştirme |
| `.sarif` | Kural bağlantılı SARIF 2.1.0 | GitHub / GitLab / Azure DevOps kod taraması |
| `.md` | Markdown | PR özetleri, wiki ve iş kayıtları |
| `.csv` | CSV tablosu (formül enjeksiyon korumalı) | Elektronik tablolar |
| `.json` | Asıl JSON rapor | `report`, `plan`, `diff`, `merge`, `--baseline` |

Tüm örnek çıktılar [docs/samples](docs/samples/) içinde ([Türkçe pano](docs/samples/rapor.html)).

## Puanlama nasıl çalışır?

Her bulgu kuantum durumu (`broken`, `vulnerable`, `weak`, `hybrid`, `safe`), HNDL gizlilik maruziyeti (Mosca teoremi), bulunduğu katman (ağ uç noktası, yapılandırma, CA sertifikası, bağımlılık, test kodu), güven düzeyi, sertifika bitiş tarihi ve varlık kritikliğine göre 0–100 risk puanı alır. Genel PQC hazırlık puanı beş alanı ağırlıklandırır: Anahtar değişimi `35`, İmzalar `20`, Kripto hijyeni `20`, Ağ uç noktaları `15`, Simetrik ve özetler `10`. Ayrıntılar: [docs/methodology.md](docs/methodology.md).

## Performans

`cargo build --release --locked` derlemesiyle (`pqtools 0.1.0`) ölçüldü:

| İş yükü | Ortam | Süre |
|---|---|---|
| Başlangıç (boş dizin taraması) | 2 çekirdekli Linux VM | 0,20 sn |
| `src/` (67 Rust dosyası, `--no-config`) | 2 çekirdekli Linux VM | 0,38 sn |
| `examples/vulnerable-app` (14 dosya, 31 bulgu) | 2 çekirdekli Linux VM | 0,40 sn |
| 6.300 dosyalık, 68 MB Rust kaynak ağacı | 4 çekirdekli Linux ref | 0,46 sn |
| 120 MB Node.js ikili dosya taraması | 4 çekirdekli Linux ref | < 1 sn |
| 2 milyon Zeek oturumu (`pqtools sniff`) | 4 çekirdekli Linux ref | ~12 sn |

## Sıkça sorulan sorular

<details>
<summary><b>pqtools mevcut SBOM araçlarını bozmadan CycloneDX 1.6 CBOM üretebiliyor mu?</b></summary>

Evet. `-o cbom.cdx.json` şema uyumlu CycloneDX 1.6 CBOM üretir; `pqtools cbom enrich sbom.cdx.json --scan rapor.json -o birlesik.cdx.json` komutu ise Syft, Trivy veya cdxgen çıktısı SBOM'lara mevcut bileşenleri silmeden kripto varlık ve bağımlılık grafiğini ekler.

</details>

<details>
<summary><b>Canlı TLS 1.3 taraması gerçekten ML-KEM el sıkışması yapıyor mu?</b></summary>

Evet. `pqtools probe tls` gerçek bir ML-KEM anahtar değişimi çalıştırır, TLS 1.3 anahtar takvimini türetir, sunucunun `Finished` MAC'ini RFC 10024'e göre doğrular ve tarayıcıların gönderdiği ~1,6 KB'lık hibrit `ClientHello`'yu iki TCP segmentine bölerek bozuk ara kutuları (`tls.pq-first-flight-failed`) yakalar.

</details>

<details>
<summary><b>Kod taraması sırasında dış ağa bağlantı açılıyor mu veya telemetri gönderiliyor mu?</b></summary>

Hayır. `pqtools` sıfır telemetri içerir. `scan` ve `sniff` tamamen çevrimdışıdır; yalnızca `--probe-tls`, `--probe-ssh` veya açıkça `--probe-config` verdiğinizde yetkili uç noktalara bağlanır.

</details>

<details>
<summary><b>Bir monorepo içinde ekip bazlı CI kapısı koyabilir miyiz?</b></summary>

Evet. GitHub/GitLab `CODEOWNERS` dosyalarını otomatik okur; `--owner @kurum/ekip --fail-on high` ile ekip bazlı CI kapıları ve `pqtools report ... --owner` ile ekibe özel HTML panoları oluşturabilirsiniz.

</details>

<details>
<summary><b>Kuruma özel kripto kuralları veya kendi mevzuat tarihlerimizi ekleyebilir miyiz?</b></summary>

Evet. `--rules ozel-kurallar/` ile `# expect:` / `# ok:` satır içi testli TOML kural paketleri (`pqtools validate-rules`) yazabilir ve `.pqtools.toml` içinde `[risk.custom_profile]` tanımlayabilirsiniz.

</details>

## Belgeler

- [Yapay zekâ ve tarayıcı dizini (`llms.txt`)](llms.txt)
- [Kurum rehberi: yaygınlaştırma, roller, göstergeler, sektör notları](docs/tr/kurum-rehberi.md) ([English](docs/organizations.md))
- [Yöntem: sınıflandırma, puanlama, son tarihler](docs/methodology.md)
- [Kural başvurusu (`docs/rules.md`)](docs/rules.md)
- [Kural yazma rehberi](docs/writing-rules.md)
- [CI/CD entegrasyonu](docs/ci.md) · [Mimari](docs/architecture.md)
- [Örnek raporlar](docs/samples/) · [Değişiklik günlüğü](CHANGELOG.md)

## Sınırlamalar

Statik analiz yazılı veya tanınabilir derlenmiş kütüphane dizgilerindeki kriptografiyi yakalar; çalışma zamanında seçilen algoritmaları, tanınabilir sürüm dizgisi olmayan stripped ikili dosyaları, RPM paket veritabanlarını ve depoda bulunmayan bulut KMS/HSM politikalarını görmez. `probe` ve `sniff` yalnızca test ettiğiniz hedefleri ve kaydettiğiniz trafiği kapsar. Raporları sertifikasyon değil envanter başlangıcı olarak değerlendirin ve `fix` yamalarını yazdırılan doğrulama komutlarıyla (`nginx -t`, `sshd -t`) kontrol edin.

## Katkıda bulunma · Güvenlik · Lisans

- **Katkı:** Bkz. [CONTRIBUTING.md](CONTRIBUTING.md) (`rules/`, `locales/`).
- **Güvenlik:** Sorumlu ağ testi ve bildirim kuralları [SECURITY.md](SECURITY.md) içindedir.
- **Lisans:** [Apache-2.0](LICENSE-APACHE) veya [MIT](LICENSE-MIT) ile çift lisanslıdır.
