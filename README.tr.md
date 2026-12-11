<div align="center">

# pqtools

**Kuantum bilgisayarın kıracağı kriptografiyi bulun, son tarihten önce düzeltin.**

Tek, çevrimdışı çalışan bir ikili dosyada post-kuantum geçiş araç seti: envanter → risk → plan → düzeltme.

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
[![English](https://img.shields.io/badge/lang-English-blue.svg)](README.md)

[Hızlı başlangıç](#hızlı-başlangıç) · [Ne yapar?](#ne-yapar) · [CI](#ci-entegrasyonu) · [Belgeler](#belgeler) · [English](README.md)

</div>

---

`pqtools`; kodunuzda, sertifikalarınızda, anahtarlarınızda, yapılandırmanızda,
kod olarak altyapınızda (IaC), bağımlılıklarınızda, konteyner imajlarınızda,
canlı uç noktalarınızda ve kaydedilmiş ağ trafiğinizde RSA, ECC,
Diffie-Hellman, eski TLS ve zayıf özet/şifre kullanımlarının tamamını bulur.
Her bulgunun bağlı olduğunuz düzenleyicinin son tarihlerine göre ne kadar acil
olduğunu puanlar, sonucu dalga dalga ilerleyen bir geçiş planına dönüştürür ve
yapılandırma değişikliklerini gözden geçirilebilir bir yama olarak sizin için
yazar.

Kriptografi kullanan her kurum için tasarlandı: banka, hastane, SaaS girişimi,
fabrika ya da üniversite. *"RSA'yı nerede kullanıyoruz, önce neyi
değiştirmeliyiz?"* sorusunu yanıtlaması gereken herkes içindir. Kurum genelinde
adım adım yaygınlaştırma için [kurum rehberine](docs/tr/kurum-rehberi.md)
bakın.

```text
$ pqtools --lang tr scan examples/vulnerable-app
  PQC hazırlığı ████░░░░░░░░░░░░░░░░  16/100  Not F
    Anahtar değişimi       ░░░░░░░░░░░░   0  (0/12)
    İmzalar                ░░░░░░░░░░░░   0  (0/9)
    Kripto hijyeni         █████████░░░  67  (24/36)
    Simetrik ve özetler    ░░░░░░░░░░░░   0  (0/6)

  Bulgular: 30 aktif (+1 bastırılmış)  2 kritik · 11 yüksek · 12 orta · 5 düşük
  "Şimdi topla, sonra çöz" riskine açık: 8
  Sahiplere göre açık iş (CODEOWNERS): @example-shop/payments ×9 · @example-shop/sre ×8 · …

Öne çıkan bulgular
  KRİTİK    90  ECDH anahtar anlaşması (pyca/cryptography)
               services/payments/signing.py:30  ·  kuantuma karşı savunmasız  ·  HNDL  ·  Son tarih 2030-12-31
               → X25519MLKEM768 / ML-KEM-768
```

![HTML panosu: hazırlık puanı, öneme ve kategoriye göre bulgular](docs/images/pano.png)

## Öne çıkanlar

- **Tek ikili dosya, varsayılan olarak çevrimdışı.** Çalışma zamanı bağımlılığı
  yok, telemetri yok; siz bir uç noktayı test etmesini istemedikçe ağa
  çıkmaz. Kurallar, bilgi tabanı ve çeviriler dosyanın içine gömülüdür.
- **Kriptografinin saklandığı her yer.** 20'den fazla dilde kaynak kod,
  sertifikalar ve anahtar depoları, sunucu ve bulut yapılandırması,
  Terraform, Kubernetes ve CloudFormation, kilit dosyaları, konteyner
  imajları, derlenmiş programlar, canlı TLS/SSH uç noktaları ve paket
  kayıtları.
- **Yalnızca bulgu değil, cevap.** Bulgu başına 0–100 risk puanı, "şimdi
  topla, sonra çöz" (HNDL) maruziyeti (Mosca teoremi), 11 uyum profilinden
  son tarihler, A–F hazırlık notu, beş dalgalı geçiş planı ve Global Risk
  Institute uzman anketine dayanan bir kuantum maruziyeti modeli.
- **Düzeltebildiğini düzeltir.** `pqtools fix`; nginx, Apache, HAProxy,
  OpenSSH, strongSwan, AWS yük dengeleyici politikaları ve 15 sistemi daha
  hibrit ML-KEM ve TLS 1.3'e taşıyan, gözden geçirebileceğiniz bir yama
  üretir.
- **Standart çıktılar.** CycloneDX 1.6 CBOM, kod taraması için SARIF 2.1.0,
  tek dosyalık HTML panosu, Markdown, CSV ve JSON.
- **CI ve ekipler için.** GitHub Action, temel çizgi (baseline) ve pull
  request farkları, `--changed-since`, `CODEOWNERS` ile ekip başına kapılar,
  pre-commit kancası.
- **Baştan sona Türkçe ve İngilizce:** komut satırı, raporlar ve belgeler.

## İçindekiler

- [Neden şimdi?](#neden-şimdi)
- [Kurulum](#kurulum)
- [Hızlı başlangıç](#hızlı-başlangıç)
- [Ne yapar?](#ne-yapar)
- [Kapsam](#kapsam)
- [Yapılandırmayı otomatik düzeltme](#yapılandırmayı-otomatik-düzeltme)
- [Gerçek trafiği ölçme](#gerçek-trafiği-ölçme)
- [Konteyner imajlarını ve derlenmiş programları tarama](#konteyner-imajlarını-ve-derlenmiş-programları-tarama)
- [Sahipler ve kuantum maruziyeti](#sahipler-ve-kuantum-maruziyeti)
- [Uyum profilleri](#uyum-profilleri)
- [CI entegrasyonu](#ci-entegrasyonu)
- [Çıktı biçimleri](#çıktı-biçimleri)
- [Puanlama nasıl çalışır?](#puanlama-nasıl-çalışır)
- [Performans](#performans)
- [Belgeler](#belgeler)
- [Sınırlamalar](#sınırlamalar)
- [Katkıda bulunma](#katkıda-bulunma) · [Güvenlik](#güvenlik) · [Lisans](#lisans)

## Neden şimdi?

Kuantuma karşı savunmasız açık anahtar kriptografisinin belirli bir bitiş
tarihi var. Bugün şifrelenen veri şimdi kaydedilip kriptografik olarak anlamlı
bir kuantum bilgisayar (CRQC) ortaya çıktığında çözülebilir.

| Kilometre taşı | Tarih |
|---|---|
| NIST FIPS 203 (ML-KEM), 204 (ML-DSA), 205 (SLH-DSA) yayımlandı | Ağustos 2024 |
| AB koordineli yol haritası: envanter ve planlar tamam | 2026 sonu |
| NIST IR 8547: RSA, ECDSA, ECDH, EdDSA tüm anahtar boyutlarında **önerilmiyor** | 2030 sonrası |
| AB: kritik altyapı ve yüksek riskli sistemler taşınmış | 2030 sonu |
| NSA CNSA 2.0: ulusal güvenlik sistemleri tamamen taşınmış | 2033 |
| NIST IR 8547: kuantuma karşı savunmasız algoritmalar **yasak** | 2035 sonrası |

Aralık 2026 aciliyeti artırdı (`pqtools --lang tr news` tarihli günlüğü
[`kb/landscape.toml`](kb/landscape.toml) dosyasında tutar):

- **5 Aralık:** OpenAI ve Anthropic, kullanımdaki bazı kriptografinin
  matematiğinde zayıflıklar bildirdi. NIST PQC standartları etkilenmiyor; iki
  şirket de kendi geçişini 2027'nin ilk yarısına çekti.
- **3 Aralık:** NIST, ML-KEM ve ML-DSA'ya güvenmeye devam ettiğini söyledi,
  kurumlardan geçişi "agresif biçimde hızlandırmalarını" istedi ve daha
  agresif yeni bir kullanımdan kaldırma takvimi duyurdu. 2030/2035
  tarihlerini üst sınır olarak görün.
- **3 Aralık:** Cloudflare tamamen post-kuantum olma hedefini 2029'dan
  2027'ye çekti (sertifikalar, JWT'ler, TLS ve SSH dahil) ve kritik
  tedarikçilerinden post-kuantum kriptografi isteyecek.
- **2 Aralık:** NSA'nın *Immediate Actions to Push Toward Post-Quantum*
  uyarısı açık anahtar envanteri, post-kuantum ayarlarıyla TLS 1.3, PQC
  destekli CA'lar ve sertifikaların yeniden üretilmesini istiyor: tam olarak
  `scan`, `probe` ve `plan`.

## Kurulum

**Kaynaktan** (Rust 1.88 veya üstü):

```bash
cargo install --locked --git https://github.com/akaytarik/PostQuantumTools pqtools
```

**Konteyner imajı:**

```bash
docker build -t pqtools https://github.com/akaytarik/PostQuantumTools.git
```

```bash
docker run --rm -v "$PWD:/src:ro" pqtools --lang tr scan /src
```

**Hazır ikili dosyalar:** Linux (x86_64 glibc ve statik musl, aarch64), macOS
(Apple silicon, Intel) ve Windows (x86_64) için her sürüm etiketine
`SHA256SUMS` ile birlikte eklenir.

**Kabuk tamamlama:**

```bash
pqtools completions bash > ~/.local/share/bash-completion/completions/pqtools
```

Dil `--lang tr` ya da `PQTOOLS_LANG=tr` ortam değişkeniyle seçilir.

## Hızlı başlangıç

Envanterden düzeltmeye olağan yol:

```bash
pqtools init                                         # 1. açıklamalı .pqtools.toml yazar
pqtools --lang tr scan . -o rapor.html -o rapor.json # 2. envanter + pano
pqtools --lang tr plan rapor.json -o GECIS.md        # 3. beş dalgalı geçiş planı
pqtools --lang tr fix .                              # 4. gözden geçirilecek yama (kuru çalıştırma)
pqtools fix . --apply                                #    yamayı yazar, .pqtools.bak yedeği bırakır
pqtools --lang tr probe tls ornek.com.tr:443         # 5. canlı uç noktada doğrulama
```

<details>
<summary><b>Diğer komutlar</b></summary>

```bash
pqtools scan . -o cbom.cdx.json                      # CycloneDX 1.6 CBOM
pqtools cbom enrich sbom.cdx.json --scan rapor.json -o birlesik.cdx.json
pqtools --lang tr explain conf.nginx.ecdh-curve      # kural neden çalıştı, nasıl düzeltilir
pqtools --lang tr scan uygulama.tar                  # docker save / OCI imajı
pqtools --lang tr scan ./dist                        # derlenmiş programlar
pqtools probe tls smtp://posta.ornek.com.tr          # STARTTLS (veya --starttls smtp)
pqtools probe ssh -f sunucular.txt --concurrency 32
pqtools --lang tr sniff kayit.pcapng -o trafik.html  # gerçek trafikte post-kuantum payı
pqtools merge depo-a.json depo-b.json -o hepsi.json -o pano.html -o cbom.cdx.json
pqtools --lang tr report hepsi.json --owner @kurum/odeme -o odeme.html   # bir ekibin görünümü
pqtools --lang tr exposure . -f markdown -o MARUZIYET.md   # CRQC zaman çizelgesi modeli
pqtools diff eski.json yeni.json                     # yeni / düzeltilen bulgular
pqtools --lang tr scan . --changed-since origin/main # yalnızca dalın değiştirdikleri
pqtools --lang tr validate-rules kurallarim/         # kendi kural paketlerinizi test edin
pqtools --lang tr profiles                           # uyum takvimleri
pqtools --lang tr news                               # son PQC gelişmeleri
```

Yalnızca sahibi olduğunuz veya test etme yetkiniz bulunan sistemleri yoklayın.

</details>

## Ne yapar?

| Adım | Komut | Çıktı |
|---|---|---|
| **Envanter** | `pqtools scan <yol>` | kodda, sertifikalarda, anahtarlarda, yapılandırmalarda, IaC'de ve bağımlılıklarda RSA, ECC, DH, eski TLS, zayıf özet ve şifre kullanımları |
| **İmajlar** | `pqtools scan uygulama.tar`, `pqtools scan ./bin` | konteyner imajlarının ve derlenmiş programların içindeki OpenSSL, GnuTLS, NSS, OpenSSH, Go … sürümleri, kurulu paketler ve ML-KEM'i kapatan Go derleme ayarları |
| **Uç nokta testi** | `pqtools probe tls\|ssh <sunucu>` | canlı bir sunucunun hibrit ML-KEM (X25519MLKEM768, mlkem768x25519-sha256 …) yapıp yapmadığı, tarayıcı boyutundaki gerçek post-kuantum ClientHello'yu kaldırıp kaldırmadığı ve doğrulanmış bir hibrit el sıkışmayı tamamlayıp tamamlamadığı; sertifika zinciri, eski sürümler ve Terrapin açığı |
| **Değerlendirme** | her taramada | bulgu başına risk puanı, HNDL maruziyeti (Mosca), seçilen uyum profiline göre son tarih, A–F hazırlık notu |
| **Rapor** | `-o rapor.html -o cbom.cdx.json -o sonuc.sarif` | çevrimdışı HTML panosu, CycloneDX 1.6 CBOM, SARIF, Markdown, CSV, JSON |
| **Zenginleştirme** | `pqtools cbom enrich sbom.cdx.json --scan rapor.json` | Syft, Trivy veya cdxgen SBOM'una içindekileri kaybetmeden kriptografik envanteri ekler |
| **Plan** | `pqtools plan <yol\|rapor.json>` | iş kalemleri, efor, her dalgadan sonraki hazırlık puanı, boyut ve bant genişliği etkisi ve bulgunun dilinde "önce → sonra" örneğiyle beş geçiş dalgası |
| **Düzeltme** | `pqtools fix <yol>` | sunucu ve TLS yapılandırması için gözden geçirilebilir yama; `--apply` yazar, `--check` CI'da kapı görevi görür |
| **Ölçüm** | `pqtools sniff kayit.pcapng`, `pqtools sniff zeek/` | ağınızdaki oturumların ve baytların post-kuantum payı, bugün kaydedilip yarın çözülebilecek trafik ve kusurun sunucuda mı istemcide mi olduğu |
| **Yönlendirme** | `CODEOWNERS`, `--owner @kurum/ekip` | her bulgu dosyanın sahibi olan ekibe atanır; ekip başına rapor, plan, düzeltme ve CI kapısı |
| **Maruziyet** | `pqtools exposure <yol\|rapor.json>` | bugün korunan verinin gizli kalması gerekirken okunabilir hale gelme olasılığı; bulgu başına ve her gecikme yılı için |
| **Açıklama** | `pqtools explain <kural\|bulgu\|algoritma>` | kuralın neyi bulduğu, neden önemli olduğu, nasıl düzeltileceği ve `pqtools fix`'in yapacağı değişiklik |
| **Takip** | `pqtools diff eski.json yeni.json`, `--baseline` | pull request başına yeni ve düzeltilen bulgular; yalnızca yeni borçta başarısız olur |
| **Birleştirme** | `pqtools merge a.json b.json -o hepsi.json` | depolar ve uç nokta testleri genelinde tekilleştirilmiş, yeniden puanlanmış tek rapor |
| **Genişletme** | `pqtools validate-rules kurallar/` | kendi kural paketlerinizi denetler, her kuralın yanındaki `# expect:` / `# ok:` örneklerini çalıştırır |

`pqtools plan` işi beş dalgaya böler ve her dalgadan sonraki hazırlık puanını
hesaplar; ⚙ işareti `pqtools fix`'in sizin yerinize yapabileceği işleri
gösterir:

![Her dalgadan sonraki hazırlık puanıyla geçiş planı](docs/images/plan.tr.png)

## Kapsam

<details>
<summary><b>Kaynak kod</b>: 17 pakette 390 kural</summary>

Python, Java/Kotlin (JCA, Bouncy Castle, Android Keystore
`KeyGenParameterSpec`, XML imza), Go, JavaScript/TypeScript, C/C++ (OpenSSL,
Windows CNG ve CryptoAPI, PKCS#11), C#, Rust, PHP, Ruby, Swift, Dart/Flutter,
Elixir, Solidity (`ecrecover`, OpenZeppelin ECDSA, P-256, BN254 ve BLS12-381
ön derlemeleri), shell ve genel kalıplar: JWT/JOSE, SAML ve XML
imza/şifreleme algoritma URI'leri, WebAuthn/passkey COSE algoritmaları, HSM
(PKCS#11) mekanizmaları ve Web3 kütüphaneleri (ethers, noble-curves,
go-ethereum, k256/arkworks). Eşleştirmeden önce yorumlar çıkarılır; anahtar
boyutları, eğriler ve özet adları çağrının kendisinden okunur. Bkz.
[kural başvurusu](docs/rules.md).

**Kripto çevikliği:** sertifika ve açık anahtar sabitleme (OkHttp
`CertificatePinner`, Android `<pin-set>`, `NSPinnedDomains`, `sha256/…`
pinleri) ve sabit boyutlu imza/anahtar arabellekleri. Sertifikalar imzaları
2,4–4,6 KB olan ML-DSA'ya geçtiğinde bunlar kırılır.

</details>

<details>
<summary><b>Sertifikalar ve anahtarlar</b></summary>

X.509 (PEM/DER, zincirler, CSR'lar), PKCS#1/#8, SEC1, OpenSSH, PuTTY, OpenPGP
(zırhlı ve ikili), JWK/JWKS, JKS/JCEKS, PKCS#7/CMS (`.p7b`, `.p7s`), PKCS#12
(`--keystore-password` veya `PQTOOLS_KEYSTORE_PASSWORD` ile içindeki
sertifika ve anahtarlar da listelenir; eski RC2/3DES koruması dahil), JAR ve
APK (v2/v3) imzaları, DH ve DSA parametreleri, `authorized_keys`. Süresi
dolmuş sertifikalar ve RSASSA-PSS özetleri raporlanır; ML-DSA, SLH-DSA ve
kompozit ML-DSA sertifikaları kuantuma dayanıklı olarak tanınır. Parola hiçbir
rapora yazılmaz.

</details>

<details>
<summary><b>Yapılandırma ve kod olarak altyapı</b></summary>

nginx, Apache, HAProxy, Caddy, Traefik, Envoy, OpenSSL `openssl.cnf`, OpenSSH
`sshd_config`/`ssh_config`, OpenVPN, WireGuard (ön paylaşımlı anahtarlar),
strongSwan/IPsec (ML-KEM `ke1_` önerileri), Spring, Tomcat, Postfix, Dovecot,
PostgreSQL (`ssl_groups`, `ssl_min_protocol_version`, MD5 parolalar,
`pg_hba.conf`), MySQL/MariaDB, Kafka, Elasticsearch/OpenSearch, Redis,
MongoDB, RabbitMQ (Erlang `advanced.config` dahil), etcd ve HashiCorp Vault.

Terraform (AWS API Gateway, RDS CA, MSK, CloudFront post-kuantum TLS ve
origin protokolleri, GCP SSL politika profilleri, Azure Application Gateway ve
Front Door, `tls_private_key`, politikasız AWS HTTPS/TLS dinleyicileri), Azure
Bicep, CloudFormation, Kubernetes cert-manager ve ingress-nginx, Istio
(`minProtocolVersion`, şifre takımları, mTLS `DISABLE`), Envoy Gateway,
Cilium WireGuard şifrelemesi, Docker Compose (Node.js ve JVM TLS seçenekleri)
ve Ansible (`community.crypto`).

</details>

<details>
<summary><b>Bağımlılıklar</b></summary>

npm, PyPI, Go modülleri, Cargo, Maven, Gradle (sürüm katalogları dahil),
NuGet, RubyGems, Composer, SwiftPM, Hex, pub, CMake, Conan ve vcpkg
manifestleri, kilit dosyaları (`package-lock.json`, `yarn.lock`,
`pnpm-lock.yaml`, `Cargo.lock`, `poetry.lock`, `go.sum` …) ve Dockerfile'lar
(temel imajdaki OpenSSL). Kripto kütüphaneleri kataloğu hangisinin hangi
sürümden itibaren ML-KEM/ML-DSA içerdiğini söyler (Go 1.24, Node 24.7, Java
24, .NET 10, OpenSSL 3.5, Bouncy Castle 1.79 …).

</details>

<details>
<summary><b>Ağ</b>: etkin testler</summary>

HelloRetryRequest ile TLS 1.3 grup keşfi (hibrit ve saf ML-KEM, standart
öncesi Kyber taslakları, "destekliyor ama tercih etmiyor"), TLS 1.3 sertifika
zinciri ve imza şeması, ALPN, CNSA 2.0 için AES-256 takımları, eski sürümler,
statik RSA takımları ve STARTTLS
(`--starttls smtp|imap|pop3|ftp|postgres|ldap`).

İlk uçuş testi, tarayıcıların gönderdiği ~1,6 KB'lık hibrit ClientHello'yu iki
TCP segmentine bölerek gönderir; gerçek post-kuantum istemcileri bozan yük
dengeleyicileri ve ara kutuları yakalar. Hibrit anahtar anlaşmasını da
tamamlar (ML-KEM decapsulation, TLS 1.3 anahtar takvimi, sunucunun
`Finished` mesajı denetlenir): bir uç nokta ancak el sıkışma doğrulandığında
post-kuantum sayılır.

SSH: iki yönde `KEXINIT`, Terrapin (katı anahtar değişimi), yalnızca
sntrup761 sunan sunucular ve ana makine anahtarı boyutu. Hedefler
`.pqtools.toml` içinde `[probe]` altında da tutulabilir; tarama onlara yalnızca
`--probe-config` ile bağlanır, böylece taranan bir depo pqtools'a bağlantı
açtıramaz.

</details>

## Yapılandırmayı otomatik düzeltme

`pqtools fix`, yapılandırma bulgularını diğer değişiklikler gibi gözden
geçirebileceğiniz bir yamaya dönüştürür. `--apply` vermedikçe hiçbir dosya
değişmez:

```text
$ pqtools --lang tr fix examples/vulnerable-app
pqtools fix — 3 dosyada 6 değişiklik · hibrit grup X25519MLKEM768

examples/vulnerable-app/deploy/nginx/site.conf
     6  Yalnızca TLS 1.2 ve TLS 1.3'e izin verilir (hibrit anahtar değişimi TLS 1.3 gerektirir)  [conf.nginx.protocols-legacy, …]
        gereksinim: nginx TLS 1.3 için OpenSSL ≥ 1.1.1 kullanmalı
     7  Hibrit post-kuantum grup X25519MLKEM768 mevcut grupların önüne eklenir  [conf.nginx.ecdh-curve]
        gereksinim: nginx OpenSSL ≥ 3.5 (veya ML-KEM destekli BoringSSL / AWS-LC) kullanmalı: …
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

- **Neyi düzeltir:** nginx, ingress-nginx, Apache httpd, HAProxy, Caddy,
  Traefik, Envoy, `openssl.cnf`, OpenVPN, PostgreSQL, MySQL, Dovecot, Tomcat,
  Spring Boot, Kafka, Elasticsearch, OpenSSH (`mlkem768x25519-sha256` ile
  `KexAlgorithms`), strongSwan (ML-KEM IKE önerileri), Node.js `tls`
  seçenekleri, Go `tls.Config` ve Terraform ile CloudFormation'daki AWS yük
  dengeleyici TLS politikaları (her TLS 1.3 politikası post-kuantum ikizine,
  eskiler `ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09`'a). Kalanlar gerekçesiyle
  birlikte elle yapılacak iş olarak listelenir.
- **Göremediği bir servisi bozmaz:** `--openssl 3.0` verildiğinde o sürümün
  reddedeceği grup değişiklikleri elle yapılacak işe dönüşür; `--openssh 8.9`
  `mlkem768x25519-sha256` yerine `sntrup761x25519-sha512` seçer. Her
  değişiklik neyi gerektirdiğini söyler ve sonucu doğrulayan komutu yazar
  (`nginx -t`, `sshd -t`, `haproxy -c` …).
- **CI ve kod incelemesi için:** `--format diff -o pq.patch` ile `git apply`,
  `--check` ile bekleyen değişiklik varken çıkış kodu 1, `--apply` ile
  `<dosya>.pqtools.bak` yedeği; `--profile cnsa2` grubu `SecP384r1MLKEM1024`
  yapar.

## Gerçek trafiği ölçme

Kod ve yapılandırma ne olması gerektiğini gösterir; `pqtools sniff` ise
gerçekte ne olduğunu. Bir paket kaydını veya Zeek loglarını okur, ağa tek
paket göndermez ve her sunucu için gerçek trafiğin ne kadarının post-kuantum
anahtar değişimiyle korunduğunu ve geri kalanında kusurun kimde olduğunu
raporlar:

```text
$ pqtools --lang tr sniff kayit.pcapng -o trafik.html
Yakalanan trafik  1 kaynak · 378 paket · 2026-12-09 10:47 UTC
  Oturumlar  ██████████░░░░░░░░░░  21 · %48 post-kuantum
  Bayt       ████████████░░░░░░░░  111,6 KB · %57 post-kuantum
  Bugün kaydedilip ileride çözülebilir: 11 klasik oturumda 48,2 KB
    Sunucu istemcinin post-kuantum önerisini reddetti          6
    İstemci post-kuantum anahtar değişimi önermedi             5
  → Post-kuantum anahtar değişimini reddeden 4 sunucu düzeltilirse post-kuantum oturum oranı %48 → %76 olur.
```

- **Girdiler:** pcap ve pcapng (gzip'li veya değil, ya da bunları içeren bir
  dizin) ve TSV veya JSON biçiminde Zeek `ssl.log`, `ssh.log`, `conn.log`.
  Her şey akış halinde işlenir: iki milyon Zeek oturumu yaklaşık 12 saniye
  sürer. Bir kaydın ortasında kesilmiş dosyada kesintiden önceki tüm
  paketler korunur.
- **Protokoller:** HelloRetryRequest ve STARTTLS dahil TLS 1.0–1.3,
  QUIC/HTTP-3 (Initial paketleri RFC 9001'in herkese açık kıldığı
  anahtarlarla çözülür) ve SSH. Anahtar değişimleri post-kuantum, standart
  öncesi Kyber taslağı, klasik ya da RSA anahtar taşıma (ileri gizlilik yok)
  olarak sınıflanır.
- **Yalnızca üst veri okunur:** el sıkışmalar ayrıştırılır, yük baytları
  sayılır; uygulama verisi asla çözülmez. Bulgular (`net.server-declined-pq`,
  `net.classical-kex` …) `plan`, `diff`, `merge` ve `--fail-on` ile çalışır.
- **Yeniden üretilebilir:** [`tools/sniff-lab`](tools/sniff-lab/) test
  kaydını gerçek Node.js (OpenSSL 3.5), Go, quic-go, curl ve OpenSSH istemci
  ve sunucularıyla yeniden üretir.

## Konteyner imajlarını ve derlenmiş programları tarama

Bir deponun istediği, her zaman sahaya çıkan değildir. `pqtools scan`'e bir
konteyner imajı ya da programların bulunduğu bir dizin verdiğinizde gerçekten
içeride olan kriptografiyi raporlar:

```text
$ docker save alpine:3.19 -o alpine.tar
$ pqtools --lang tr scan alpine.tar
  ORTA      48  OpenSSL 3.1.8 yerleşik post-kuantum desteğinden önceki bir sürüm (3.5+ gerekli)
               alpine.tar!/lib/apk/db/installed:458  ·  kuantuma karşı savunmasız  ·  HNDL
               → X25519MLKEM768 / ML-KEM-768
```

- **İmajlar:** `docker save` arşivleri, OCI imaj düzenleri (dizin veya tar) ve
  düz kök dosya sistemi tar'ları. Katmanlar silme işaretleriyle (whiteout)
  birlikte, hiçbir şeyin dışına çıkamadığı özel bir geçici dizinde uygulanır.
  Yalnızca komut satırında verilen hedefler açılır; depo içinde bulunan bir
  tar asla açılmaz.
- **Kurulu paketler:** dpkg (Debian, Ubuntu, distroless), apk (Alpine) ve
  Python dağıtımları: OpenSSL, OpenSSH, GnuTLS, NSS, Mbed TLS, wolfSSL, Go,
  Java ve .NET, post-kuantum desteğin geldiği sürümle birlikte.
- **Derlenmiş programlar:** ELF, PE, Mach-O ve WebAssembly dosyalarında
  kütüphane sürüm dizgileri aranır, statik bağlanmış kopyalar dahil (120
  MB'lık bir Node.js programı bir saniyeden kısa sürer). Go programları
  derleme bilgileriyle okunur: `go.mod` dosyasında `go 1.22` yazan bir modül
  Go 1.24 ile derlense bile `tlsmlkem=0` ile, yani ML-KEM olmadan çıkar;
  pqtools bunu söyler.
- **Yalnızca imajı hazırlayanın değişiklikleri sayılır:** paket yöneticisinin
  kurduğu ve kimsenin değiştirmediği dosyalar satıcı varsayılanı olarak
  bastırılır; imajı hazırlayanın eklediği veya değiştirdiği her şey etkin
  kalır.

## Sahipler ve kuantum maruziyeti

**Kim harekete geçmeli?** Bir `CODEOWNERS` dosyası (GitHub veya GitLab
sözdizimi) varsa her bulgu dosyasının sahiplerini taşır ve her rapor ekip
başına açık işi gösterir:

```bash
pqtools --lang tr report rapor.json --owner @example-shop/payments -o odeme.html
pqtools scan . --owner @example-shop/payments --fail-on high    # bu ekibin CI kapısı
pqtools fix . --owner @example-shop/sre                         # yalnızca onların dosyaları
```

![HTML panosunda CODEOWNERS sahiplerine göre açık iş](docs/images/owners.png)

**Beklemenin bedeli ne?** "Kuantum bilgisayar RSA'yı ne zaman kıracak?"
sorusunun tek bir cevabı yok; bu yüzden `pqtools exposure` CRQC'nin ortaya
çıkışını [Global Risk Institute Quantum Threat Timeline 2025](https://globalriskinstitute.org/publication/quantum-threat-timeline-report-2025b/)
raporuna göre modeller ve her bulgu için koruduğu verinin hâlâ gizli kalması
gerekirken okunabilir hale gelme olasılığını hesaplar:

```text
$ pqtools --lang tr exposure examples/vulnerable-app
CRQC ne zaman ortaya çıkabilir
  2030 sonuna kadar  %11 (%5–17)
  2035 sonuna kadar  %38 (%28–49)
  2040 sonuna kadar  %60 (%51–70)

Şimdi topla, sonra çöz
  Geçişin bittiği zaman  şimdi   2027   2028   2029   2031   2034
  5 yıllık sırlar (6)      %16    %22    %27    %33    %44    %57
  10 yıllık sırlar (2)     %43    %48    %53    %57    %64    %72
  5 yıllık sırlar için her gecikme yılı olasılığı yaklaşık 5,5 puan artırıyor.
```

Model deterministiktir; iyimser ve kötümser uçları parantez içinde gösterir.
Kendi varsayımlarınızı `--shelf-life`, `--migration-years`,
`--crqc-10y 20-40` ve `--crqc-15y 45-65` ile verin.

## Uyum profilleri

`--profile` puanlamada kullanılan son tarihleri seçer (`pqtools profiles`
hepsini listeler):

| Profil | Standart | Anahtar değişimi | İmzalar | Tümü |
|---|---|---|---|---|
| `nist` (varsayılan) | NIST IR 8547 (nihai) | 2030 | 2030 | 2035 |
| `cnsa2` | NSA CNSA 2.0 | 2030 | 2030 | 2033 |
| `eu` | AB Koordineli PQC Yol Haritası | 2030 | 2035 | 2035 |
| `us-federal` | ABD 14412 sayılı Kararname | 2030 | 2031 | 2035 |
| `uk` | Birleşik Krallık NCSC takvimi | 2031 | 2035 | 2035 |
| `au` | Avustralya ASD ISM | 2030 | 2030 | 2030 |
| `ca` | Kanada CCCS yol haritası | 2031 | 2035 | 2035 |
| `bsi` | BSI TR-02102-1: hibrit ML-KEM zorunlu | 2031 | 2035 | 2035 |
| `anssi` | ANSSI (Fransa): hibritleme zorunlu | 2030 | 2030 | 2030 |
| `pci` | PCI DSS v4.0.1 / finans sektörü | 2030 | 2035 | 2035 |
| `tr` | Türkiye (önerilen, AB ile uyumlu) | 2030 | 2035 | 2035 |

Tüm tarihler 31 Aralık'tır. `bsi` ve `anssi` altında tek başına ML-KEM ve
ML-DSA, hibrit kullanılana kadar zayıf sayılır. Kurumunuzun kendi takvimi
`.pqtools.toml` içine yazılır:

```toml
[risk]
profile = "custom"

[risk.custom_profile]
base = "nist"                  # burada verilmeyen her şey bu profilden gelir
name = "Örnek Banka PQC politikası"
kex_deadline = "2029-06-30"
signature_deadline = "2031-12-31"
final_deadline = "2032-12-31"
min_mlkem = 1024               # 512, 768 veya 1024
min_mldsa = 87                 # 44, 65 veya 87
hybrid_required = true
```

Tanım JSON raporuna kaydedilir; `report`, `plan` ve `merge` yapılandırma
dosyası olmadan aynı değerlendirmeyi üretir.

## CI entegrasyonu

```yaml
name: pqc
on: [push, pull_request]
permissions:
  contents: read
  security-events: write          # SARIF'in kod taramasına yüklenmesi
jobs:
  pqtools:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0          # changed-since için
      - uses: akaytarik/PostQuantumTools@v0.1.0
        with:
          fail-on: high
          profile: tr
          lang: tr
          changed-since: ${{ github.event.pull_request.base.sha }}
```

İlk sürüm yayımlanana kadar `@main` kullanın. Bir sürüm etiketine
sabitlendiğinde eylem o sürümün hazır ikili dosyasını indirir ve
çalıştırmadan önce `SHA256SUMS` ile doğrular; aksi halde kaynaktan derler.
Markdown raporunu iş özetine yazar, SARIF'i kod taramasına yükler ve
`readiness`, `grade`, `findings` çıktılarını verir.

Yapılandırmanın post-kuantum ayarlardan geri kaymasını engellemek için
`pqtools fix --check .` adımını ekleyin; monorepo'da her ekip
`--owner @kurum/ekip` ile kendi kapısını koyabilir. Temel çizgiler, pull
request farkları, GitLab CI ve [pre-commit](https://pre-commit.com) kancası
için: [docs/ci.md](docs/ci.md).

## Çıktı biçimleri

Biçim dosya uzantısından anlaşılır; `-o` birden çok kez verilebilir.

| Uzantı | Biçim | Kullanım |
|---|---|---|
| `.html` | tek dosyalık pano: açık/koyu tema, filtreler, açılabilir bulgular, Mosca senaryo kaydırıcısı, CSV/JSON dışa aktarma | insanlar |
| `.cdx.json` | CycloneDX 1.6 CBOM | varlık envanterleri, SBOM araçları |
| `.sarif` | SARIF 2.1.0, her kural başvurudaki kendi bölümüne bağlı | GitHub / GitLab / Azure DevOps kod taraması |
| `.md` | Markdown | iş özetleri, wiki'ler, kayıtlar |
| `.csv` | bulgu başına bir satır | elektronik tablolar |
| `.json` | asıl rapor | `report`, `plan`, `diff`, `merge`, `--baseline` |

[`examples/vulnerable-app`](examples/vulnerable-app) ile üretilmiş örnekler
[docs/samples](docs/samples/) içinde; Türkçe pano:
[rapor.html](docs/samples/rapor.html).

## Puanlama nasıl çalışır?

Her bulgu kuantum durumundan (kırık, savunmasız, zayıf), neyi koruduğundan
(anahtar kurulumu "şimdi topla, sonra çöz" riskine açıktır), nerede
bulunduğundan (ağa açık yapılandırma, CA, bağımlılık, test kodu), güven
düzeyinden, sertifika ömründen ve varlığın kritikliğinden 0–100 arası bir
risk puanı alır. HNDL maruziyetine Mosca teoremi
(`saklama_süresi + geçiş_süresi > CRQC'ye_kalan_yıl`) karar verir. Hazırlık
puanı beş alanı ağırlıklandırır: anahtar değişimi 35, imzalar 20, hijyen 20,
ağ 15, simetrik 10. Ayrıntılar: [docs/methodology.md](docs/methodology.md)
(İngilizce).

## Performans

4 çekirdekli bir Linux makinede sürüm (release) derlemesiyle ölçüldü:

| İş yükü | Süre |
|---|---|
| Açılış (boş bir dizinin taranması) | 0,07 sn |
| `examples/vulnerable-app` (14 dosya, 31 bulgu) | 0,13 sn |
| 6.300 dosyalık, 68 MB Rust kaynak ağacı | 0,46 sn |
| 120 MB'lık Node.js programı | < 1 sn |
| 2 milyon Zeek oturumu | ~12 sn |

Dosyalar paralel taranır; bir dilin kuralları o dilde ilk dosya görüldüğünde
derlenir.

## Belgeler

- [Kurum rehberi: yaygınlaştırma, roller, göstergeler, sektör notları](docs/tr/kurum-rehberi.md)
- [Yöntem: sınıflandırma, puanlama, son tarihler](docs/methodology.md) (İngilizce)
- [Kural başvurusu](docs/rules.md) (Türkçesi: `pqtools --lang tr explain --all --format markdown`)
- [Kural yazma](docs/writing-rules.md) (İngilizce)
- [CI entegrasyonu](docs/ci.md) (İngilizce)
- [Mimari](docs/architecture.md) (İngilizce)
- [Örnek raporlar](docs/samples/)
- [Değişiklik günlüğü](CHANGELOG.md)

## Sınırlamalar

Statik analiz yazılı olan kriptografiyi bulur. Çalışma zamanında seçilen
algoritmaları, tanınabilir bir kütüphane sürüm dizgisi olmadan programlara
derlenmiş kriptografiyi, RPM paket veritabanlarını (RHEL, UBI ve Amazon Linux
imajları yalnızca içlerindeki programlar üzerinden kapsanır) ve depoda
bulunmayan HSM/KMS politikalarını kaçırabilir. `pqtools probe` ve
`pqtools sniff` ağda gerçekte çalışanı görür, ama yalnızca test ettiğiniz uç
noktalar ve kaydettiğiniz trafik için. Raporu bir sertifikasyon değil,
envanterin başlangıç noktası olarak kullanın. `pqtools fix` yapılandırma
metnini düzenler: yamayı gözden geçirin, yazdırdığı doğrulama komutunu
çalıştırın ve her değişiklik gibi kontrollü biçimde yayına alın.
`pqtools exposure` tek bir uzman anketine dayanan bir modeldir, kehanet
değildir.

## Katkıda bulunma

Hata bildirimleri, yeni kurallar ve çeviriler memnuniyetle karşılanır.
[CONTRIBUTING.md](CONTRIBUTING.md) derleme, test ve kural eklemeyi anlatır;
çoğu kural [`rules/`](rules/) içinde birkaç satırlık TOML'dur.

## Güvenlik

`pqtools scan`, uç nokta testi istenmedikçe hiçbir ağ bağlantısı açmaz.
Yalnızca sahibi olduğunuz veya test etme yetkiniz bulunan sistemleri
yoklayın. Sorumlu test ve güvenlik açığı bildirimi için
[SECURITY.md](SECURITY.md).

## Lisans

İsteğinize göre şu iki lisanstan biriyle lisanslanmıştır:

- Apache Lisansı, Sürüm 2.0 ([LICENSE-APACHE](LICENSE-APACHE) veya
  <https://www.apache.org/licenses/LICENSE-2.0>)
- MIT lisansı ([LICENSE-MIT](LICENSE-MIT) veya <https://opensource.org/licenses/MIT>)

Aksini açıkça belirtmediğiniz sürece, Apache-2.0 lisansında tanımlandığı
şekilde esere dahil edilmek üzere bilerek gönderdiğiniz her katkı, ek koşul
olmaksızın yukarıdaki gibi çift lisanslı olur.
