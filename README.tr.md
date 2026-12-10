# pqtools — post-kuantum geçiş araç seti

[English](README.md)

`pqtools`, bir kuantum bilgisayarın kıracağı kriptografiyi bulur. Her bulgunun
bağlı olduğunuz düzenleyicinin son tarihlerine göre ne kadar acil olduğunu
söyler, sonucu bir geçiş planına dönüştürür ve yapılandırma değişikliklerini
gözden geçirilebilir bir yama olarak sizin için yazar. Çalışma zamanı
bağımlılığı olmayan tek bir Rust ikili dosyasıdır. Siz bir uç noktayı test
etmesini istemedikçe ağa çıkmaz.

Kriptografi kullanan her kurum için tasarlandı: banka, hastane, SaaS girişimi,
fabrika ya da üniversite. "RSA'yı nerede kullanıyoruz, önce neyi
değiştirmeliyiz?" sorusunu yanıtlaması gereken herkes içindir. Adım adım
kurumsal yaygınlaştırma için [kurum rehberine](docs/tr/kurum-rehberi.md)
bakın.

```text
$ pqtools --lang tr scan examples/vulnerable-app
  PQC hazırlığı ████░░░░░░░░░░░░░░░░  16/100  Not F
    Anahtar değişimi       ░░░░░░░░░░░░   0  (0/12)
    İmzalar                ░░░░░░░░░░░░   0  (0/9)
    Kripto hijyeni         ████████░░░░  66  (23/35)
```

![HTML panosu: hazırlık puanı, öneme ve kategoriye göre bulgular](docs/images/pano.png)

## Ne yapar?

| Adım | Komut | Çıktı |
|---|---|---|
| **Envanter** | `pqtools scan <yol>` | kodda, sertifikalarda, anahtarlarda, yapılandırmalarda, IaC'de ve bağımlılıklarda RSA, ECC, DH, eski TLS, zayıf özet ve şifre kullanımları |
| **İmajlar** | `pqtools scan uygulama.tar`, `pqtools scan ./bin` | konteyner imajlarının ve derlenmiş programların içindeki OpenSSL, GnuTLS, NSS, OpenSSH, Go … sürümleri, kurulu paketler ve ML-KEM'i kapatan Go derleme ayarları; kimsenin değiştirmediği dağıtım dosyaları ayrı tutulur |
| **Uç nokta testi** | `pqtools probe tls\|ssh <sunucu>` | canlı bir sunucunun hibrit ML-KEM anahtar değişimi (X25519MLKEM768, mlkem768x25519-sha256 …) yapıp yapmadığı, tarayıcıların gönderdiği gerçek boyutlu post-kuantum ClientHello'yu kaldırıp kaldırmadığı ve hibrit anahtar anlaşmasının gerçekten doğrulanıp doğrulanmadığı (ML-KEM decapsulation, TLS 1.3 anahtar takvimi, sunucunun `Finished` mesajı) |
| **Değerlendirme** | her taramada | bulgu başına risk puanı, "şimdi topla, sonra çöz" (HNDL) maruziyeti (Mosca teoremi), seçilen uyum profiline göre son tarih, A–F hazırlık notu |
| **Rapor** | `-o rapor.html -o cbom.cdx.json -o sonuc.sarif` | HTML panosu (açık/koyu tema; önem, durum, kategori ve HNDL filtreleri; kodu ve bağlamıyla açılabilen bulgu satırları; bastırılan/temel çizgi sekmesi; CRQC yılı için Mosca senaryo kaydırıcısı; filtrelenen tablonun CSV/JSON olarak indirilmesi — hepsi tek dosyada, çevrimdışı), CycloneDX 1.6 CBOM, kod taraması için SARIF, Markdown, CSV, JSON |
| **Plan** | `pqtools plan <yol\|rapor.json>` | gruplanmış iş kalemleri, efor tahminleri ve her dalgadan sonraki hazırlık puanıyla beş geçiş dalgası; her değişikliğin boyut ve bant genişliği etkisi (imza, anahtar, şifreli metin, TLS anahtar payı, JWT ve çerez sınırları) ve bulgunun dilinde ya da sunucu yapılandırmasında "Önce → Sonra" örneği |
| **Düzeltme** | `pqtools fix <yol>` | sunucu ve TLS yapılandırması için gözden geçirilebilir yama: hibrit ML-KEM grupları, TLS 1.3, post-kuantum SSH anahtar değişimi, eski şifrelerin kaldırılması; `--apply` yazar, `--check` CI'da kapı görevi görür |
| **Ölçüm** | `pqtools sniff kayit.pcapng`, `pqtools sniff zeek/` | ağınızdaki oturumların ve baytların ne kadarının post-kuantum anahtar değişimi kullandığı, bugün kaydedilip yarın çözülebilecek trafik miktarı ve her klasik oturumda kusurun sunucuda mı istemcide mi olduğu; paket kaydından veya Zeek loglarından, tek paket göndermeden |
| **Yönlendirme** | `CODEOWNERS` dosyasıyla otomatik, `--owner @kurum/ekip` | her bulgu dosyanın sahibi olan ekibe atanır (GitHub ve GitLab sözdizimi); her raporda ekip başına açık iş; monorepo'da her ekibe kendi raporu, planı, düzeltmesi ve CI kapısı |
| **Ölçme (risk)** | `pqtools exposure <yol\|rapor.json>` | bugün korunan verinin, gizli kalması gereken süre içinde okunabilir hale gelme olasılığı; bulgu başına ve her gecikme yılı için; tek bir tahmini "Q-günü" yerine Global Risk Institute 2025 uzman anketiyle |
| **Açıklama** | `pqtools explain <kural\|bulgu\|algoritma>` | bir kuralın neyi bulduğu, neden önemli olduğu, nasıl düzeltileceği ve `pqtools fix`'in yapacağı değişikliğin kendisi |
| **Takip** | `pqtools diff eski.json yeni.json`, `--baseline` | pull request başına yeni / düzeltilen bulgular; yalnızca yeni borçta başarısız olur |
| **Birleştirme** | `pqtools merge a.json b.json -o hepsi.json -o hepsi.html` | depolar ve uç nokta testleri genelinde tekilleştirilmiş, yeniden puanlanmış tek rapor |
| **Değişiklik incelemesi** | `pqtools scan . --changed-since origin/main` | yalnızca bir dalın veya pull request'in değiştirdiği dosyalar (hazırlanmış, hazırlanmamış ve izlenmeyen dosyalar dahil) |
| **Genişletme** | `pqtools validate-rules kurallar/` | kendi kural paketlerinizi denetler, her kuralın yanına yazılan `# expect:` / `# ok:` örneklerini çalıştırır |
| **Kabuk** | `pqtools completions bash\|zsh\|fish\|powershell` | tüm komut ve seçenekler için sekme tamamlama |

`pqtools plan` işi beş dalgaya böler ve her dalgadan sonraki hazırlık puanını
hesaplar. ⚙ işareti `pqtools fix`'in sizin yerinize yapabileceği işleri
gösterir:

![Her dalgadan sonraki hazırlık puanıyla geçiş planı](docs/images/plan.tr.png)

Kapsam: 17 paket halinde 390 kural. Python, Java/Kotlin (JCA, Bouncy Castle,
Android Keystore `KeyGenParameterSpec`, XML imza), Go, JavaScript/TypeScript,
C/C++ (OpenSSL, Windows CNG ve CryptoAPI, PKCS#11), C#, Rust, PHP, Ruby,
Swift, Dart/Flutter, Elixir, Solidity (`ecrecover`, OpenZeppelin ECDSA,
P-256, BN254 ve BLS12-381 ön derlemeleri) ve shell kurallarının yanında
JWT/JOSE, SAML ve XML imza/şifreleme algoritma URI'leri, WebAuthn/passkey COSE
algoritmaları, HSM (PKCS#11) mekanizmaları ve Web3 kütüphaneleri (ethers,
noble-curves, go-ethereum, k256/arkworks) için genel kalıplar da var. Kripto
çevikliği bulguları (`crypto-agility` etiketi): sertifika ve açık anahtar
sabitleme (OkHttp `CertificatePinner`, Android `<pin-set>`,
`NSPinnedDomains`, `sha256/…` pinleri) ve sabit boyutlu imza/anahtar
tamponları; sertifikalar 2,4–4,6 KB imzalı ML-DSA'ya geçince kırılırlar. X.509, PKCS#12, JKS,
OpenSSH ve PGP anahtar ve sertifikaları taranır. Taranan yapılandırmalar:
nginx, Apache, HAProxy, OpenSSL, OpenSSH, OpenVPN, WireGuard, IPsec, Spring,
Tomcat, Postfix, Dovecot, PostgreSQL, MySQL/MariaDB, Kafka,
Elasticsearch/OpenSearch, Redis, MongoDB, RabbitMQ, etcd, HashiCorp Vault,
Terraform (AWS API Gateway, RDS CA, MSK, CloudFront post-kuantum TLS, GCP SSL
politikaları, Azure Application Gateway ve Front Door), Azure Bicep,
CloudFormation, Kubernetes, Istio, Envoy Gateway, Cilium WireGuard, Docker
Compose ve Ansible. npm, PyPI, Go, Cargo, Maven, Gradle, NuGet, pub ve
diğer paket yöneticileri de kapsamda. Konteyner imajları (`docker save`, OCI),
dpkg/apk paket veritabanları ve derlenmiş programlar (ELF, PE, Mach-O,
WebAssembly; Go derleme bilgisi dahil) da taranır. Ayrıntılar için
[İngilizce README](README.md#coverage).

## Yapılandırmayı otomatik düzeltme

`pqtools fix`, yapılandırma bulgularını diğer değişiklikler gibi gözden
geçirebileceğiniz bir yamaya dönüştürür. `--apply` vermedikçe hiçbir dosya
değişmez:

```text
$ pqtools --lang tr fix examples/vulnerable-app
-    ssl_protocols TLSv1.1 TLSv1.2;
-    ssl_ecdh_curve prime256v1:secp384r1;
+    ssl_protocols TLSv1.2 TLSv1.3;
+    ssl_ecdh_curve X25519MLKEM768:prime256v1:secp384r1;
```

- **Neyi düzeltir:** nginx, ingress-nginx, Apache httpd, HAProxy, Caddy,
  Traefik, Envoy, `openssl.cnf`, OpenVPN, PostgreSQL, MySQL, Dovecot, Tomcat,
  Spring Boot, Kafka, Elasticsearch, OpenSSH (`mlkem768x25519-sha256`),
  strongSwan (ML-KEM IKE önerileri, IKEv2), Node.js `tls` seçenekleri, Go
  `tls.Config` ve Terraform ile CloudFormation'daki AWS yük dengeleyici TLS
  politikaları (her TLS 1.3 politikası aynı protokol ve şifrelere sahip
  post-kuantum ikizine, eskiler AWS'nin önerdiği
  `ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09`'a taşınır; hiç politika
  belirtmediği için sessizce `ELBSecurityPolicy-2016-08` alan HTTPS/TLS
  dinleyicilerine politika satırı eklenir). Kalanlar gerekçesiyle birlikte elle
  yapılacak iş olarak listelenir (örneğin `pg_hba.conf` ve WireGuard ön
  paylaşımlı anahtarları).
- **Göremediği bir servisi bozmaz:** `--openssl 3.0` verildiğinde o sürümün
  reddedeceği grup değişiklikleri elle yapılacak işe dönüşür. Bilinmeyen bir
  grup adı nginx'in açılmasını engeller. `--openssh 8.9` ise
  `mlkem768x25519-sha256` yerine `sntrup761x25519-sha512` seçer. Her
  değişiklik neyi gerektirdiğini ve hangi istemcilerin bağlanamayacağını
  söyler. Sunucunun bir doğrulama komutu varsa onu da yazar (`nginx -t`,
  `sshd -t`, `haproxy -c`, `doveconf -n` …).
- **CI ve kod incelemesi için:** `--format diff -o pq.patch` ile `git apply`,
  `--check` ile bekleyen değişiklik varken çıkış kodu 1, `--apply` ile
  `<dosya>.pqtools.bak` yedeği. Test dizinleri `--include-tests` verilmedikçe
  değiştirilmez. `--profile cnsa2` grubu `SecP384r1MLKEM1024` yapar.

## Gerçek trafiği ölçme

Kod ve yapılandırma ne olması gerektiğini gösterir; `pqtools sniff` ise
gerçekte ne olduğunu. Bir paket kaydını (pcap/pcapng) veya Zeek loglarını
okur. Her sunucu için gerçek oturumların ve baytların ne kadarının
post-kuantum anahtar değişimiyle korunduğunu, bir saldırganın bugün kaydedip
ileride çözebileceği trafik miktarını ve geri kalanında kusurun kimde
olduğunu raporlar. İstemcisinin önerdiği post-kuantum grubu reddeden bir
sunucu tek noktadan düzeltilir; hiç öneri yapmayan bir istemcinin ise
güncellenmesi gerekir. Ağa hiçbir şey gönderilmez.

```text
$ pqtools --lang tr sniff kayit.pcapng -o trafik.html
Yakalanan trafik  1 kaynak · 378 paket · 2026-12-09 10:47 UTC
  Oturumlar  ██████████░░░░░░░░░░  21 · %48 post-kuantum
  Bayt       ████████████░░░░░░░░  111,6 KB · %57 post-kuantum
  Bugün kaydedilip ileride çözülebilir: 11 klasik oturumda 48,2 KB
    Sunucu istemcinin post-kuantum önerisini reddetti          6
    İstemci post-kuantum anahtar değişimi önermedi             5
    TLS 1.3 altı: 2 · RSA anahtar taşıma: 1
  → Post-kuantum anahtar değişimini reddeden 4 sunucu düzeltilirse post-kuantum oturum oranı %48 → %76 olur.
```

- **Girdiler:** pcap ve pcapng dosyaları (gzip'li veya değil, ya da bunları
  içeren bir dizin) ve TSV veya JSON biçiminde Zeek `ssl.log`, `ssh.log`,
  `conn.log`. Zeek'te `policy/protocols/ssl/ssl-log-ext` yüklüyse istemcinin
  önerdiği gruplar bilinir ve her klasik oturumun nedeni belirlenir;
  `conn.log` bayt sayılarını ekler. Her şey akış halinde işlenir: iki milyon
  Zeek oturumu yaklaşık 12 saniye sürer.
- **Protokoller:** HelloRetryRequest ve STARTTLS (SMTP, IMAP, POP3, FTP, LDAP,
  XMPP, PostgreSQL) dahil TLS 1.0–1.3, QUIC/HTTP-3 (Initial paketleri RFC
  9001'in herkese açık kıldığı anahtarlarla çözülür, böylece içindeki el
  sıkışma okunur) ve SSH. Anahtar değişimleri post-kuantum (X25519MLKEM768,
  SecP256r1MLKEM768, SecP384r1MLKEM1024, ML-KEM, mlkem768x25519-sha256,
  sntrup761x25519-sha512), standart öncesi Kyber taslağı (standarda
  taşınmalı, ama kaydedilip çözülemez), klasik ve RSA anahtar taşıma (ileri
  gizlilik yok) olarak ayrılır.
- **Çıktı:** her rapor biçiminde (konsol, HTML, JSON, Markdown) bir trafik
  bölümü ve sunucu ile neden başına bir bulgu (`net.server-declined-pq`,
  `net.classical-kex`, `net.static-rsa` …; bkz. `pqtools explain net.`).
  Böylece `plan`, `diff`, `merge` ve `--fail-on` trafikte de kodda olduğu
  gibi çalışır.
- **Yalnızca üst veri okunur:** el sıkışmalar ayrıştırılır, yük baytları
  sayılır; uygulama verisi asla çözülmez. Raporlarda sunucular, SNI adları ve
  en sık görülen istemci adresleri yer alır: bunlara diğer ağ logları gibi
  davranın.
- **Yeniden üretilebilir:** [`tools/sniff-lab`](tools/sniff-lab/),
  `tests/fixtures/sniff` içindeki kaydı loopback arayüzünde gerçek Node.js
  (OpenSSL 3.5), Go 1.24, quic-go, curl ve OpenSSH istemci ve sunucularıyla
  üretir.

## Konteyner imajlarını ve derlenmiş programları tarama

Bir deponun istediği, her zaman sahaya çıkan değildir. `pqtools scan`'e bir
konteyner imajı ya da programların bulunduğu bir dizin verdiğinizde gerçekten
içeride olan kriptografiyi raporlar: temel imajın kurduğu OpenSSL, bir
üreticinin statik olarak bağladığı kopyası, post-kuantum anahtar değişimini
sessizce kapatan Go derleme ayarı.

```text
$ docker save alpine:3.19 -o alpine.tar
$ pqtools --lang tr scan alpine.tar
Hedefler: alpine.tar (alpine:3.19)  ·  Taranan dosya: 88  ·  Süre: 941 ms
  PQC hazırlığı ████████░░░░░░░░░░░░  36/100  Not E
  Bulgular: 1 aktif (+6 bastırılmış)  1 orta
Öne çıkan bulgular
  ORTA      48  OpenSSL 3.1.8 yerleşik post-kuantum desteğinden önceki bir sürüm (3.5+ gerekli)
               alpine.tar!/lib/apk/db/installed:458  ·  kuantuma karşı savunmasız  ·  HNDL  ·  Son tarih 2030-12-31
               → X25519MLKEM768 / ML-KEM-768
```

- **İmajlar:** `docker save` arşivleri (gzip'li veya değil), dizin ya da tar
  olarak OCI imaj düzenleri (çok platformlu bir dizinden linux/amd64 seçilir)
  ve düz kök dosya sistemi tar'ları. Katmanlar silme işaretleriyle
  (whiteout) birlikte sırayla uygulanır; hiçbir şey özel bir geçici dizinin
  dışına çıkmaz (bağlantılar, aygıtlar ve `..` asla yazılmaz) ve imajın ortam
  değişkenlerinde `GODEBUG` aranır. Yalnızca komut satırında verilen hedefler
  açılır; depo içinde bulunan bir tar asla açılmaz.
- **Kurulu paketler:** dpkg (Debian, Ubuntu, distroless), apk (Alpine) ve
  Python dağıtımları: OpenSSL, OpenSSH, GnuTLS, NSS, Mbed TLS, wolfSSL, Go,
  Java ve .NET, post-kuantum desteğin geldiği sürümle birlikte.
- **Derlenmiş programlar:** ELF, PE, Mach-O ve WebAssembly dosyalarında
  OpenSSL, BoringSSL, LibreSSL, OpenSSH, GnuTLS, NSS, Mbed TLS ve Node.js
  sürüm dizgileri aranır; statik bağlanmış kopyalar da bulunur. 120 MB'lık bir
  Node.js programı bir saniyeden kısa sürer. Go programları derleme
  bilgileriyle okunur: araç zinciri, modüller ve derlemenin içine dondurduğu
  `DefaultGODEBUG`. `go.mod` dosyasında hâlâ `go 1.22` yazan bir modül Go 1.24
  ile derlense bile `tlsmlkem=0` ile, yani ML-KEM olmadan çıkar;
  `bin.go-godebug-disable-pq` bunu söyler. `tlsrsakex=1`, `tls3des=1`,
  `x509sha1=1` gibi ayarlar da raporlanır.
- **Yalnızca imajı hazırlayanın değişiklikleri sayılır:** Paket yöneticisinin
  kurduğu ve kaydettiği özetle (dpkg `md5sums` ve `Conffiles`, apk `Z:`
  özetleri) hâlâ birebir aynı olan bir anahtar ya da yapılandırma dosyası,
  dağıtımın taşıması gereken bir şeydir. Raporda kalır, ama paket adıyla
  birlikte satıcı varsayılanı olarak bastırılır; imajı hazırlayanın eklediği
  veya değiştirdiği her şey etkin kalır. Hem paket veritabanında hem diskte
  bulunan bir kütüphane, dosyaları listeleyen tek bir bulgudur.
- `--scanners binaries` taramayı derlenmiş programlarla, `--scanners deps`
  paket veritabanları ve manifestlerle sınırlar.

## Kim harekete geçmeli, beklemenin bedeli ne?

Sahibi olmayan bulguyu kimse düzeltmez. Depoda bir `CODEOWNERS` dosyası
varsa (`.github/`, kök, `docs/` ya da `.gitlab/`), her bulgu dosyasının
sahiplerini taşır ve her rapor ekip başına açık işi gösterir:

```text
$ pqtools --lang tr scan examples/vulnerable-app
  Sahiplere göre açık iş (CODEOWNERS): @example-shop/payments ×9 (6 kritik + yüksek) · @example-shop/sre ×8 (4 kritik + yüksek) · …
$ pqtools --lang tr report rapor.json --owner @example-shop/payments -o odeme.html
$ pqtools scan . --owner @example-shop/payments --fail-on high    # bu ekibin CI kapısı
$ pqtools fix . --owner @example-shop/sre                         # yalnızca onların dosyaları
```


![HTML panosunda CODEOWNERS sahiplerine göre açık iş](docs/images/owners.png)

- GitHub kuralları: gitignore desenleri, `dizin/*` yalnızca doğrudan
  altındakiler, son eşleşen satır kazanır. GitLab kuralları: varsayılan
  sahipli bölümler, isteğe bağlı bölümler, `!` hariç tutmaları, her derinlikte
  eşleşen göreli desenler. Taranan alt dizin deponun köküne göre çözülür;
  kendi dosyası olan iç içe bir proje kendi dosyasını kullanır.
- `--owner`; `scan`, `report`, `merge`, `plan`, `fix` ve `exposure` ile
  çalışır; `none` sahibi olmayan dosyaları seçer. Sahipler JSON, SARIF
  (`properties.owners`), CSV, Markdown, HTML ve plan iş kalemlerinde yer alır.

"Kuantum bilgisayar RSA'yı ne zaman kıracak?" sorusunun tek bir cevabı yok;
`pqtools exposure` da varmış gibi davranmaz. Kriptografik olarak anlamlı bir
kuantum bilgisayarın (CRQC) ortaya çıkışını [Global Risk Institute Quantum
Threat Timeline 2025](https://globalriskinstitute.org/publication/quantum-threat-timeline-report-2025b/)
raporuna göre modeller (10 yıl içinde "oldukça olası" %28–49, 15 yıl içinde
"olası" %51–70) ve her bulgu için, plan dalgaları zamanında biterse koruduğu
verinin hâlâ gizli kalması gerekirken okunabilir hale gelme olasılığını
hesaplar:

```text
$ pqtools --lang tr exposure examples/vulnerable-app
CRQC ne zaman ortaya çıkabilir
  2030 sonuna kadar  %11 (%5–17)
  2035 sonuna kadar  %38 (%28–49)
  2040 sonuna kadar  %60 (%51–70)
  Medyan 2038 · 10'da 1 olasılıkla 2030 · 10'da 9 olasılıkla 2057

Şimdi topla, sonra çöz: geçiş bitene kadar korunan verinin, gizli kalması gereken süre içinde okunabilir hale gelme olasılığı
  Geçişin bittiği zaman  şimdi   2027   2028   2029   2031   2034
  5 yıllık sırlar (6)      %16    %22    %27    %33    %44    %57
  10 yıllık sırlar (2)     %43    %48    %53    %57    %64    %72
  5 yıllık sırlar için her gecikme yılı olasılığı yaklaşık 5,5 puan artırıyor.
```

![Kuantum maruziyeti kartı: yıllara göre CRQC olasılığı ve her gecikme yılının bedeli](docs/images/exposure.png)

- **Bulgu başına ufuk:** "şimdi topla, sonra çöz" riskine açık bulgular, geçiş
  yılı artı verinin gizli kalması gereken yıl sayısından önce bir CRQC ile
  karşılaşmamalıdır (`.pqtools.toml` varlık sınıfları bunu yol bazında
  belirler); diğerleri CRQC ortaya çıkmadan kaldırılmış olmalıdır. Geçiş yılı
  plandan gelir: dalgalar `risk.migration_years` süresine yayılır.
- **Dürüst aralıklar:** ortaya çıkış süresi log-normaldir; anket aralıklarının
  en iyimserinden en kötümserine her okuma bir eğridir, model bunların
  ortalamasını alır ve iki ucu parantez içinde gösterir. Rastgelelik yoktur:
  aynı rapor her zaman aynı sonucu verir. Bir trafik kaydı varsa
  (`pqtools sniff`), klasik yöntemle kaydedilmiş baytlar, okunabilir hale
  gelmesi beklenen veri hacmine çevrilir.
- Kendi varsayımlarınız: `--shelf-life`, `--migration-years`,
  `--crqc-10y 20-40`, `--crqc-15y 45-65`. Çıktı metin, Markdown ya da JSON;
  tarama raporu özet satırını, HTML panosu bir kartı gösterir.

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
pqtools --lang tr fix .                            # gözden geçirilecek yama (kuru çalıştırma)
pqtools fix . --apply                              # yamayı yazar, .pqtools.bak yedeği bırakır
pqtools --lang tr explain conf.nginx.ecdh-curve    # neden önemli, nasıl düzeltilir
pqtools --lang tr scan uygulama.tar                # docker save / OCI imajı
pqtools --lang tr scan ./dist                      # derlenmiş programlar
pqtools probe tls ornek.com.tr:443                 # yalnızca test yetkiniz olan sistemler
pqtools --lang tr report rapor.json --owner @kurum/odeme -o odeme.html   # bir ekibin görünümü
pqtools --lang tr exposure . -f markdown -o MARUZIYET.md   # CRQC zaman çizelgesi modeli
pqtools --lang tr news                             # son PQC gelişmeleri
pqtools --lang tr scan . --changed-since origin/main   # yalnızca dalın değiştirdikleri
pqtools --lang tr validate-rules kurallarim/       # kendi kural paketlerinizi test edin
pqtools completions bash > ~/.local/share/bash-completion/completions/pqtools
```

Dil, `--lang tr` ya da `PQTOOLS_LANG=tr` ortam değişkeniyle seçilir.
`--profile tr` Türkiye için AB ile uyumlu önerilen takvimi kullanır:
anahtar değişimi 2030, imzalar ve tümü 2035. Diğer profiller: `nist`,
`cnsa2`, `eu`, `us-federal`, `uk`, `au`, `ca`, `bsi` (BSI TR-02102: klasik
anahtar anlaşması 2031'e kadar, hibrit ML-KEM zorunlu), `anssi` (hassas
sistemler 2030'a kadar, hibritleme zorunlu), `pci` (PCI DSS 4.0 gereksinim
12.3.3 envanteri) ve `custom`. `bsi` ve `anssi` altında tek başına ML-KEM ve
ML-DSA, hibrit kullanılana kadar zayıf sayılır. `pqtools profiles` tüm
profilleri listeler. Kurumunuzun kendi takvimi `.pqtools.toml` içine yazılır:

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

Tanım JSON raporuna kaydedilir; `pqtools report`, `plan` ve `merge`
yapılandırma dosyası olmadan aynı değerlendirmeyi üretir.

## Neden şimdi? Aralık 2026

- **5 Aralık 2026:** OpenAI ve Anthropic, kullanımdaki bazı kriptografinin
  matematiğinde zayıflıklar bildirdi. NIST PQC standartları etkilenmiyor. İki
  şirket de kendi geçişini 2027'nin ilk yarısına çekti.
- **4 Aralık 2026:** Hollanda NCSC ve QvC-NL, kurumlardan post-kuantum
  geçişine hemen başlamalarını istedi; AB yol haritasını destekliyorlar (önce
  yüksek riskli sistemler, merkezi yönetim için 2030).
- **3 Aralık 2026:** Cloudflare tamamen post-kuantum olma hedefini 2029'dan
  2027'ye çekti: post-kuantum sertifikalar, JWT'ler, TLS ve SSH dahil; kritik
  tedarikçilerinden de post-kuantum kriptografi isteyecek.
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
- **27 Ekim 2026:** NIST IR 8547 nihai: RSA, ECDSA, ECDH ve EdDSA tüm anahtar
  boyutlarında 2030 sonrası önerilmiyor, 2035 sonrası yasak.
- **15 Eylül 2026:** Java 27, tercih edilen TLS 1.3 grubu X25519MLKEM768
  olarak yayımlandı. Çalışma ortamını yükseltmek çoğu zaman en ucuz
  post-kuantum düzeltmesidir.

## CI

```yaml
- uses: actions/checkout@v4
  with:
    fetch-depth: 0               # changed-since için
- uses: akaytarik/PostQuantumTools@main
  with:
    fail-on: high
    lang: tr
    changed-since: ${{ github.event.pull_request.base.sha }}
```

Eylem bir sürüm etiketine sabitlendiğinde (`@v0.1.0`), çalıştırıcıya uygun
hazır ikili dosyayı indirir ve çalıştırmadan önce sürümün `SHA256SUMS`
dosyasıyla doğrular; uygun dosya yoksa ya da doğrulama başarısız olursa
etiketi `cargo install` ile derler. Bir dala veya commit'e sabitlendiğinde
kendi kaynağını derler.

Yapılandırmanın post-kuantum ayarlardan geri kaymasını engellemek için
`pqtools fix --check .` adımını ekleyin: bekleyen bir değişiklik varsa çıkış
kodu 1 olur. Monorepo'da her ekip `--owner @kurum/ekip` ile yalnızca kendi
bulgularında kapı koyabilir. Ayrıntılar: [docs/ci.md](docs/ci.md).

## Belgeler

- [Kurum rehberi: yaygınlaştırma, roller, göstergeler, sektör notları](docs/tr/kurum-rehberi.md)
- [Yöntem: sınıflandırma, puanlama, son tarihler](docs/methodology.md) (İngilizce)
- [Kural başvurusu](docs/rules.md) (`pqtools --lang tr explain --all --format markdown` ile Türkçesi üretilebilir)
- [CI entegrasyonu](docs/ci.md) (İngilizce)
- [Değişiklik günlüğü](CHANGELOG.md)
- [Güvenlik ve sorumlu test](SECURITY.md)

## Sınırlamalar

Statik analiz yazılı olan kriptografiyi bulur. Çalışma zamanında seçilen
algoritmaları, tanınabilir bir kütüphane sürüm dizgisi olmadan programlara
derlenmiş kriptografiyi, RPM paket veritabanlarını (RHEL, UBI ve Amazon Linux
imajları yalnızca içlerindeki programlar üzerinden kapsanır) ve depoda
bulunmayan HSM/KMS politikalarını kaçırabilir. `pqtools probe` ve `pqtools sniff` ağda
gerçekte çalışanı görür, ama yalnızca test ettiğiniz uç noktalar ve
kaydettiğiniz trafik için. Raporu bir sertifikasyon değil, envanterin
başlangıç noktası olarak kullanın. `pqtools fix` yapılandırma metnini düzenler:
yamayı gözden geçirin, yazdırdığı doğrulama komutunu çalıştırın ve her
değişiklik gibi kontrollü biçimde yayına alın. `pqtools exposure` tek bir
uzman anketine dayanan bir modeldir, kehanet değildir: seçenekleri
karşılaştırmak ve aciliyeti anlatmak için, yazdırdığı varsayımlarla birlikte
kullanın.

## Lisans

İsteğinize göre şu iki lisanstan biriyle lisanslanmıştır:

- Apache Lisansı, Sürüm 2.0 ([LICENSE-APACHE](LICENSE-APACHE) veya
  <https://www.apache.org/licenses/LICENSE-2.0>)
- MIT lisansı ([LICENSE-MIT](LICENSE-MIT) veya <https://opensource.org/licenses/MIT>)

Aksini açıkça belirtmediğiniz sürece, Apache-2.0 lisansında tanımlandığı
şekilde esere dahil edilmek üzere bilerek gönderdiğiniz her katkı, ek koşul
olmaksızın yukarıdaki gibi çift lisanslı olur.
