# pqtools — post-kuantum geçiş araç seti

[English](README.md)

`pqtools`, bir kuantum bilgisayarın kıracağı kriptografiyi bulur. Her bulgunun
bağlı olduğunuz düzenleyicinin son tarihlerine göre ne kadar acil olduğunu
söyler ve sonucu bir geçiş planına dönüştürür. Çalışma zamanı bağımlılığı
olmayan tek bir Rust ikili dosyasıdır. Siz bir uç noktayı test etmesini
istemedikçe ağa çıkmaz.

```text
$ pqtools --lang tr scan examples/vulnerable-app
  PQC hazırlığı ████░░░░░░░░░░░░░░░░  16/100  Not F
    Anahtar değişimi       ░░░░░░░░░░░░   0  (0/12)
    İmzalar                ░░░░░░░░░░░░   0  (0/9)
    Kripto hijyeni         ████████░░░░  66  (23/35)
```

## Ne yapar?

| Adım | Komut | Çıktı |
|---|---|---|
| **Envanter** | `pqtools scan <yol>` | kodda, sertifikalarda, anahtarlarda, yapılandırmalarda, IaC'de ve bağımlılıklarda RSA, ECC, DH, eski TLS, zayıf özet ve şifre kullanımları |
| **Uç nokta testi** | `pqtools probe tls\|ssh <sunucu>` | canlı bir sunucunun hibrit ML-KEM anahtar değişimi (X25519MLKEM768, mlkem768x25519-sha256 …) yapıp yapmadığı |
| **Değerlendirme** | her taramada | bulgu başına risk puanı, "şimdi topla, sonra çöz" (HNDL) maruziyeti (Mosca teoremi), seçilen uyum profiline göre son tarih, A–F hazırlık notu |
| **Rapor** | `-o rapor.html -o cbom.cdx.json -o sonuc.sarif` | HTML panosu, CycloneDX 1.6 CBOM, kod taraması için SARIF, Markdown, CSV, JSON |
| **Plan** | `pqtools plan <yol\|rapor.json>` | gruplanmış iş kalemleri ve efor tahminleriyle beş geçiş dalgası |
| **Takip** | `pqtools diff eski.json yeni.json`, `--baseline` | pull request başına yeni / düzeltilen bulgular; yalnızca yeni borçta başarısız olur |

Kapsam: 15 paket halinde 260 kaynak kodu kuralı (Python, Java, Go,
JavaScript/TypeScript, C/C++, C#, Rust, PHP, Ruby, Swift, Elixir, shell);
X.509, PKCS#12, JKS, OpenSSH, PGP anahtar ve sertifikaları; nginx, Apache,
HAProxy, OpenSSL, OpenSSH, OpenVPN, WireGuard, IPsec, Spring, Tomcat, Terraform,
Kubernetes yapılandırmaları; npm, PyPI, Go, Cargo, Maven, Gradle, NuGet ve diğer
paket yöneticileri. Ayrıntılar için [İngilizce README](README.md#coverage).

## Kurulum

```bash
cargo install --locked --git https://github.com/akaytarik/PostQuantumTools pqtools
```

## Hızlı başlangıç

```bash
pqtools init                                       # .pqtools.toml oluşturur
pqtools --lang tr scan . -o rapor.html             # pano
pqtools scan . -o cbom.cdx.json                    # CycloneDX 1.6 CBOM
pqtools --lang tr plan . -f markdown -o GECIS.md   # geçiş planı
pqtools probe tls ornek.com.tr:443                 # yalnızca test yetkiniz olan sistemler
pqtools --lang tr news                             # son PQC gelişmeleri
```

Dil, `--lang tr` ya da `PQTOOLS_LANG=tr` ortam değişkeniyle seçilir.
`--profile tr` Türkiye için AB ile uyumlu önerilen takvimi kullanır:
anahtar değişimi 2030, imzalar ve tümü 2035. `pqtools profiles` tüm
profilleri listeler.

## Neden şimdi? Aralık 2026

- **5 Aralık 2026:** OpenAI ve Anthropic, kullanımdaki bazı kriptografinin
  matematiğinde zayıflıklar bildirdi. NIST PQC standartları etkilenmiyor. İki
  şirket de kendi geçişini 2027'nin ilk yarısına çekti.
- **3 Aralık 2026:** NIST, araştırmayı inceledikten sonra ML-KEM ve ML-DSA'ya
  güvenmeye devam ettiğini söyledi. Kurumlardan geçişi "agresif biçimde
  hızlandırmalarını" istedi ve daha agresif yeni bir kullanımdan kaldırma
  takvimi açıkladı. 2030/2035 tarihlerini üst sınır olarak görün.
- **2 Aralık 2026:** NSA'nın *Immediate Actions to Push Toward Post-Quantum*
  uyarısı açık anahtar envanteri, post-kuantum ayarlarıyla TLS 1.3, PQC destekli
  CA'lar ve sertifikaların yeniden üretilmesini istiyor. Büyük teknoloji
  şirketleri de geçişin "mümkün olan en kısa sürede" yapılmasını destekledi.
- **30 Kasım 2026:** belirli modül-kafes problemleri için yeni bir kuantum
  algoritması yayımlandı. İlk değerlendirmeye göre ML-KEM ve ML-DSA'ya pratik
  etkisi küçük. Yine de hibrit kullanım ve uzun ömürlü kök sertifikalar için
  özet tabanlı (SLH-DSA/LMS) bir yedek önerilir.
- **28 Ekim 2026:** NIST IR 8547 nihai: RSA, ECDSA, ECDH ve EdDSA tüm anahtar
  boyutlarında 2030 sonrası önerilmiyor, 2035 sonrası yasak.

## CI

```yaml
- uses: akaytarik/PostQuantumTools@main
  with:
    fail-on: high
    lang: tr
```

Ayrıntılar: [docs/ci.md](docs/ci.md).

## Sınırlamalar

Statik analiz yazılı olan kriptografiyi bulur. Çalışma zamanında seçilen
algoritmaları, derlenmiş ikili dosyalardaki kriptografiyi ve depoda bulunmayan
HSM/KMS politikalarını kaçırabilir. Raporu bir sertifikasyon değil, envanterin
başlangıç noktası olarak kullanın.

## Lisans

Henüz seçilmedi.
