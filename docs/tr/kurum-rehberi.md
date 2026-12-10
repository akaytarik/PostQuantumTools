# Kurumlar için pqtools rehberi

[English](../organizations.md)

Web sitesi, API'si, VPN'i, veritabanı, mobil uygulaması ya da bir imza anahtarı
olan her kurum açık anahtar kriptografisi kullanır. Bunun neredeyse tamamı RSA
ya da eliptik eğrilerdir ve kuantum bilgisayarın kıracağı şey tam olarak budur.
Bu rehber pqtools'un her ölçekte bir kurumda nasıl çalıştırılacağını anlatır:
kim neyi, hangi sırayla yapar, neyi ölçersiniz ve denetçiye ne verirsiniz.

> Bugün kaydedilen veri ileride çözülebilir ("şimdi topla, sonra çöz").
> NIST IR 8547, RSA, ECDSA, ECDH ve EdDSA'yı her anahtar boyutunda 2030'dan
> sonra önerilmeyen, 2035'ten sonra yasak algoritmalar arasına aldı. NIST,
> Aralık 2026'da daha agresif bir takvimin geleceğini de duyurdu. Her yerde
> ilk kilometre taşı aynı: kriptografinizin nerede olduğunu bilmek.

## Kim ne elde eder?

| Kitle | Çıktı | Komut |
|---|---|---|
| Yazılımcılar | pull request'lerde ve kod taramasında bulgular, yapılandırma için yama, her kural için açıklama | GitHub Action (SARIF), `pqtools fix`, `pqtools explain` |
| Platform, SRE, ağ | hangi uç noktanın hibrit ML-KEM konuştuğu, hangisinin gerçek post-kuantum istemcileri bozduğu, her sunucu için gereken değişiklik | `pqtools probe`, `pqtools fix --openssl … --openssh …` |
| Güvenlik operasyonları (SOC), ağ izleme | gerçek oturumların ve baytların ne kadarının post-kuantum anahtar değişimiyle korunduğu, bugün kaydedilip ileride çözülebilecek trafik, post-kuantum istemcileri geri çeviren sunucular; zaten tuttuğunuz Zeek loglarından veya paket kayıtlarından | `pqtools sniff` |
| Güvenlik mimarisi | depolar ve uç noktalar genelinde tek pano; efor tahminli ve her dalgadan sonraki hazırlık puanını gösteren beş dalgalı geçiş planı | `pqtools merge`, `pqtools plan` |
| Uyum, iç denetim, risk | CycloneDX 1.6 CBOM, düzenleyicinin profiline göre son tarihler, tarihli kanıt | `-o cbom.cdx.json`, `--profile`, JSON raporları |
| Yönetim | hazırlık puanı (0–100, A–F) ve eğilimi | her rapordaki `summary.readiness_score` |

## Altı aşamada yaygınlaştırma

Aşamalar iç içe geçer. Süreler orta ölçekli bir kurum (50–500 depo) için
tipiktir; küçük bir kurumda çok daha kısadır.

### Aşama 0 — Hazırlık (bir gün)

1. Programa bir sahip atayın, genellikle güvenlik mimarisinden biri.
2. Size uyan uyum profilini seçin (`pqtools profiles`): `nist`, `cnsa2`
   (ABD ulusal güvenlik sistemleri ve tedarikçileri), `eu`, `us-federal`
   (14412 sayılı Kararname), `uk`, `au`, `ca`, `tr`. `tr` profili resmi bir
   düzenleme değildir; AB yol haritasıyla uyumlu, önerilen bir takvimdir.
   Emin değilseniz `nist` kullanın ve `crqc_year` değerini düşürün: resmi
   tarihler hedef değil, üst sınırdır.
3. Ekiplerin okuyabileceği bir depoda ortak bir `.pqtools.toml` tutun. Uzun
   süre gizli kalması gereken veriyi işaretleyin:

   ```toml
   [risk]
   profile = "nist"
   crqc_year = 2032          # düzenleyiciden daha temkinli olun
   migration_years = 4

   [[risk.assets]]
   name = "Müşteri kayıtları"
   path = "services/customer/**"
   shelf_life = 15           # verinin gizli kalması gereken yıl
   criticality = "critical"
   ```

4. Raporların nerede saklanacağına karar verin. Bir pqtools raporu zayıf
   kriptografinizin haritasıdır. Onu diğer gizli güvenlik belgeleri gibi
   saklayın, herkese açık bir hata takip sistemine koymayın.

### Aşama 1 — Envanter (1–2. haftalar)

Her depoyu tarayın ve sonuçları birleştirin. `--project`, birleşik raporda
`api/src/app.py` ile `web/src/app.py`'yi birbirinden ayrı tutar:

```bash
mkdir -p out
for r in repos/*/; do
  name=$(basename "$r")
  pqtools scan "$r" --project "$name" -o "out/$name.json" -q
done
```

```bash
pqtools merge out/*.json -o kurum.json -o kurum.html -o kurum.cdx.json
```

Sahibi olduğunuz uç noktaları test edin: web siteleri, API'ler, e-posta
sunucuları, SSH atlama sunucuları, VPN ağ geçitleri. Yalnızca sahibi olduğunuz
ya da test yetkiniz olan sistemleri test edin:

```bash
pqtools probe tls --file uc-noktalar.txt -o tls.json
pqtools probe ssh --file atlama-sunuculari.txt -o ssh.json
pqtools merge kurum.json tls.json ssh.json -o hepsi.json -o hepsi.html -o hepsi.cdx.json
```

`uc-noktalar.txt` dosyasında her satırda bir hedef bulunur: `www.ornek.com.tr`,
`api.ornek.com.tr:8443`, STARTTLS için `smtp://posta.ornek.com.tr`. TLS testi
sunucunun desteklediği grupları bulmakla yetinmez. Chrome, Firefox ve Safari'nin
gönderdiği ~1,6 KB'lık hibrit ClientHello'yu iki TCP parçasına bölerek
gönderir. Bunu düşüren yük dengeleyiciler, WAF'lar ve ara kutular
`tls.pq-first-flight-failed` olarak raporlanır. "Post-kuantuma hazır" görünen
bir sunucunun gerçek kullanıcılara hâlâ klasik anahtar değişimi sunmasının en
yaygın nedeni budur.

Testler bir sunucunun neler yapabildiğini gösterir; trafik ise kullanıcılarınızın
ve servislerinizin gerçekte ne aldığını. Zeek çalıştırıyorsanız ya da bir yük
dengeleyicide veya yansıtma (mirror) portunda paket kaydı alabiliyorsanız
bunu ölçün. Ağa hiçbir şey gönderilmez:

```bash
pqtools sniff /opt/zeek/logs/2026-12-08/ -o trafik.json -o trafik.html
pqtools merge hepsi.json trafik.json -o hepsi.json -o hepsi.html
```

`ssl.log` her istemcinin önerdiği grupları kaydetsin diye Zeek'te
`policy/protocols/ssl/ssl-log-ext` betiğini yükleyin. Böylece her klasik
oturum ya istemcinin post-kuantum önerisini reddeden bir sunucuya (sunucuyu
`pqtools fix` ile düzeltin) ya da hiç öneri yapmayan bir istemciye (istemciyi
güncelleyin; genellikle eski bir OpenSSL, Java veya Go sürümü) bağlanır.
`conn.log`, "bugün kaydedilip ileride çözülebilir" rakamının arkasındaki bayt
sayılarını ekler. Özet ayrıca yalnızca reddeden sunucuları düzeltmenin
post-kuantum oranını ne kadar yükselteceğini söyler.

Kod ne yazdığınızı, imajlar ne dağıttığınızı gösterir. Kayıt defterinizin
(registry) sunduğu imajları ve üreticilerin programlarının kurulu olduğu
dizinleri de tarayın:

```bash
docker save registry.ornek.com.tr/odeme:1.4 -o odeme.tar
pqtools scan odeme.tar --project odeme-imaj -o out/odeme-imaj.json -q
pqtools scan /opt/uretici-uygulamasi --project uretici -o out/uretici.json -q
```

Temel imajdaki eski bir OpenSSL, bir üreticinin statik bağladığı kopyası ya
da `go.mod` dosyası hâlâ eski bir Go sürümünü gösteren bir Go servisi (Go
1.24 ile derlense bile ML-KEM'i kapalı tutar) yalnızca burada görünür.
Dağıtımın kurduğu ve kimsenin değiştirmediği anahtar ve yapılandırma
dosyaları satıcı varsayılanı olarak bastırılır; bunlar temel imaj
güncellemesiyle düzelir.

Zaten SBOM üretiyorsanız ikinci bir envanter tutmak yerine kriptografiyi
onlara ekleyin:

```bash
pqtools cbom enrich sbom.cdx.json --scan hepsi.json -o sbom.cbom.cdx.json
```

### Aşama 2 — Yeni borcu durdurun (2–4. haftalar)

Mevcut bulgular her pull request'i engellememeli, yenileri engellemeli. Her
depo için bir referans rapor (baseline) ekleyin ve GitHub Action'ı (ya da
[ci.md](../ci.md) içindeki GitLab işini) etkinleştirin:

```yaml
- uses: akaytarik/PostQuantumTools@main
  with:
    fail-on: high
    baseline: .pqtools-baseline.json
    lang: tr
```

Dağıtım depolarına yapılandırma kapısını ekleyin. Bir değişiklik TLS 1.0'ı
geri getirdiğinde ya da hibrit grubu kaldırdığında iş başarısız olur:

```bash
pqtools fix deploy/ --check --openssl 3.5 --openssh 9.9
```

### Aşama 3 — Hızlı kazanımlar (1–3. aylar)

`pqtools plan hepsi.json -f markdown -o GECIS.md` işi beş dalgaya böler ve
her dalgadan sonraki hazırlık puanını gösterir. İlk iki dalga ucuzdur ve
riskin büyük kısmını kaldırır:

- **1. dalga — kırık kriptografi:** MD5, SHA-1 imzaları, DES/3DES, RC4,
  TLS 1.0/1.1, statik RSA anahtar değişimi. Bunlar bugün istismar edilebilir.
- **2. dalga — kütüphane ve çalışma ortamı yükseltmeleri:** OpenSSL 3.5,
  Java 27 (varsayılan olarak hibrit TLS), Go 1.24+, Node.js 24.7+, .NET 10,
  Bouncy Castle 1.79+. Tek bir yükseltme çoğu zaman onlarca bulguyu hibrit
  anahtar değişimine çevirir.

Ardından sunucu yapılandırmasını gözden geçirilebilir bir pull request ile
yeniden yazın:

```bash
pqtools fix deploy/ --openssl 3.5 --format diff -o pq.patch
```

Yamayı bir dalda uygulayın, her dosya için yazdırılan doğrulama komutunu
çalıştırın (`nginx -t`, `sshd -t`, `haproxy -c -f …`), yayına alın ve tekrar
test edin.

### Aşama 4 — Her yerde hibrit anahtar değişimi (3–12. aylar)

3. dalga "şimdi topla, sonra çöz" riskini hedefler, yani anahtar anlaşması
yapan her şeyi. Önce dış TLS gelir: yük dengeleyiciler, CDN'den kaynağa
trafik, API ağ geçitleri. Ardından servisler arası iç TLS ve mTLS, SSH
(`mlkem768x25519-sha256`), VPN ve IPsec (ML-KEM IKE önerileri), veritabanları
ve mesaj kuyrukları (PostgreSQL, MySQL, Kafka, Elasticsearch) ve e-posta
gelir. Anahtar anlaşmasını kendisi yapan kod (uygulama kodunda ECDH, RSA ile
anahtar taşıma) yazılım geliştirme gerektirir. `pqtools explain <kural>` her
kütüphane için yerine ne konacağını söyler.

### Aşama 5 — İmzalar ve PKI (1–3. yıllar)

4. dalga en uzun olanıdır: sertifika otoriteleri, kod imzalama, belge
imzalama, JWT ve SAML imza anahtarları, WebAuthn, donanım yazılımı imzalama ve
HSM'ler. Bunların çoğu üreticilere bağlıdır. Onlardan ML-DSA desteği (FIPS
204), HSM yazılımında PKCS#11 3.2 mekanizmaları (`CKM_ML_DSA`, `CKM_ML_KEM`)
ve tarihli bir yol haritası isteyin. Onlarca yıl yaşayacak kök ve donanım
yazılımı anahtarları için kafes yapılarına dayanmayan bir sigorta olarak özet
tabanlı bir imzayı (SLH-DSA, LMS/XMSS) elde tutun.

### Aşama 6 — Kazanımı koruyun

Her ay tarayın, son raporla karşılaştırın ve eğilimi raporlayın:

```bash
pqtools --lang tr diff gecen-ay.json hepsi.json --format markdown -o DEGISIKLIKLER.md
```

Süresi dolan istisnaları kaldırın (`[[policy.ignore]]` içindeki `until`) ve
pqtools'u güncel tutun. Kurallar, bilgi tabanı ve uyum takvimleri ikili dosyayla
birlikte gelir (`pqtools --lang tr news` nelerin değiştiğini gösterir).

## Roller

| Rol | Sorumluluk |
|---|---|
| Üst yönetim sponsoru (CISO, CTO) | hedef tarihleri ve bütçeyi onaylar; hazırlık eğilimini izler |
| Program sahibi (güvenlik mimarisi) | kurum genelindeki taramaları ve testleri yürütür; `.pqtools.toml`'un, planın ve istisnaların sahibidir |
| Yazılım ekipleri | kendi depolarındaki bulguları düzeltir; CI kapısını yeşil tutar (monorepo'da `--owner` ile kendi kapısını) |
| Platform, SRE, ağ | TLS sonlandırıcılar, yük dengeleyiciler, SSH, VPN, veritabanları ve mesaj kuyrukları; `pqtools fix` uygular; yeniden test eder |
| PKI ve kimlik yönetimi | sertifikalar, iç CA'lar, kod imzalama, HSM'ler, JWT/SAML/WebAuthn anahtarları |
| Satın alma ve tedarikçi yönetimi | yeni sözleşmelerde PQC gereksinimleri (ML-KEM, ML-DSA, gerekiyorsa CNSA 2.0) ve tedarikçi yol haritaları |
| Uyum ve iç denetim | kanıt olarak CBOM ve tarihli raporlar; profile göre son tarihler |

### İşi sahibi olan ekibe yönlendirin

Her depoda bir `CODEOWNERS` dosyası tutun (çoğu depoda kod incelemesi için
zaten vardır). pqtools her bulguyu dosyasının sahiplerine atar ve her rapor
sahip başına açık işi listeler; sahipsiz dosyalar en sonda:

```bash
pqtools --lang tr report hepsi.json --owner @kurum/odeme -o odeme.html     # her ekibin kendi panosu
pqtools --lang tr plan hepsi.json --owner @kurum/odeme -f markdown -o odeme-plan.md
pqtools scan . --owner @kurum/odeme --fail-on high                         # her ekibin CI kapısı
pqtools --lang tr report hepsi.json --owner none -o sahipsiz.html         # henüz sahibi olmayan iş
```

```bash
jq '.summary.by_owner[] | {owner, findings, critical, high, hndl, next_deadline}' hepsi.json
```

Sahipsiz bulgular başlı başına bir yönetişim bulgusudur: bir sonraki
gözden geçirmeden önce bu yollara bir sahip atayın.

### Aciliyeti olasılıklarla anlatın

`pqtools --lang tr exposure hepsi.json -f markdown -o MARUZIYET.md`, envanteri
risk komitesinin istediği sayılara çevirir: Global Risk Institute'un 2025
uzman anketine göre 2030, 2035 ve 2040'a kadar bir kuantum bilgisayarın var
olma olasılığı; 5, 10 ya da 25 yıl gizli kalması gereken veriler için
(varlık sınıfları) geçiş bitene kadar şifrelenen verinin zamanında okunabilir
hale gelme olasılığı — geçişin her gecikme yılı için. Bunu planları
karşılaştırmak için kullanın ("2031 yerine 2028'de bitirmek maruziyeti 17
puan düşürüyor"), kehanet olarak değil; yazdırdığı varsayımları da belirtin.

## İstisnalar

Bazı bulgular henüz düzeltilemez: bir üretici cihazı, yalnızca TLS 1.2
konuşan bir iş ortağı ya da güvenlikle ilgisi olmayan bir sağlama toplamı.
Bunları gerekçe ve bitiş tarihiyle kaydedin ki süre dolunca geri gelsinler:

```toml
[[policy.ignore]]
rule = "conf.ciphers.legacy"
path = "partners/eski-banka/**"
reason = "iş ortağı 3. çeyrek yükseltmesine kadar yalnızca TLS 1.2 destekliyor (talep SEC-123)"
until = "2027-09-30"
```

Kodda tek bir satır, aynı satırda ya da bir üst satırda yer alan
`pqtools:ignore[kural-id]` yorumuyla da kabul edilebilir. Gerekçeyi aynı yoruma
yazın. Yok sayılan bulgular gerekçeleriyle raporda kalır ama hazırlık puanını
artık düşürmez. Her istisnanın bir sahibi ve bitiş tarihi olması bu yüzden
şarttır. Referans raporla (baseline) gizlenen bulgular farklıdır. Yeni olarak
raporlanmazlar ama hâlâ borç oldukları için puana dahil edilirler.

## İlerlemeyi ölçmek

Her JSON raporu bir özet taşır. Göstergeler doğrudan bu özetten okunur:

| Gösterge | Nerede | Hedef |
|---|---|---|
| Hazırlık puanı ve notu | `.summary.readiness_score`, `.summary.grade` | her çeyrek yükselmeli |
| Kullanımdaki kırık algoritmalar | `.summary.by_status.broken` | 90 gün içinde 0 |
| "Şimdi topla, sonra çöz" maruziyeti | `.summary.hndl_exposed` | önce bu düşmeli, en acil kısım burası |
| Hibrit anahtar değişimi yapan uç noktalar | `.endpoints[] \| select(.pq_ready)` | önce tüm dış uç noktalar, sonra içtekiler |
| Gerçek trafikte post-kuantum oranı | `.traffic.pq_sessions / .traffic.sessions` (`pqtools sniff`) | her ay yükselmeli |
| Bugün kaydedilebilir trafik | `.traffic.harvestable_bytes` | düşmeli |
| CI kapısı olan depolar | CI yapılandırmanız | %100 |
| Sıradaki son tarih | `.summary.next_deadline` | geçmişte kalan tarih olmamalı |
| Ekip başına açık iş | `.summary.by_owner[]` | her ekipte düşmeli; sahipsiz satır kalmamalı |
| Bugünkü sırların zamanında okunabilir hale gelme olasılığı | `pqtools exposure -f json` → `.today_data.mid` | hibrit anahtar değişimi yayıldıkça düşmeli |

```bash
jq '.summary | {readiness_score, grade, hndl_exposed, broken: .by_status.broken}' hepsi.json
```

```bash
jq '[.endpoints[] | select(.protocol == "tls")] | {total: length, hybrid: (map(select(.pq_ready)) | length)}' hepsi.json
```

```bash
jq '.traffic | {sessions, pq_percent: (100 * .pq_sessions / .sessions | round), harvestable_bytes, server_declined, client_no_pq}' trafik.json
```

## Sektör notları

Araç ve aşamalar her yerde aynıdır. Değişen, hangi verinin uzun süre gizli
kalması gerektiği ve hangi sistemlerin zor değiştiğidir.

**Bankacılık, ödeme ve sigorta.** Müşteri ve işlem verisinin çoğu zaman on yıl
ya da daha uzun süre gizli kalması gerekir. Bu yüzden anahtar değişimi
acildir. HSM'ler, ödeme ağları ve iş ortağı bağlantıları üreticilere
bağlıdır; satın alma sorularını erkenden sorun. PCI DSS v4'ün 12.3.3
gereksinimi, kullanılan şifre takımlarının ve protokollerin güncel bir
envanterini ve bunun 12 ayda bir gözden geçirilmesini istiyor. AB'de DORA'nın
BİT risk yönetimi kuralları bir şifreleme politikası ve sertifika kaydı
istiyor. Bir pqtools raporu ve CBOM ikisi için de doğrudan kanıttır.
Türkiye'deki bankalar BDDK'nın Bankaların Bilgi Sistemleri ve Elektronik
Bankacılık Hizmetleri Hakkında Yönetmeliği'ne tabidir. Aynı raporlar orada da
envanter kanıtı olarak kullanılabilir.

**Sağlık ve yaşam bilimleri.** Hasta kayıtları ve genom verisi değerini
onlarca yıl korur. "Şimdi topla, sonra çöz" riskinin en açık örneği budur.
Tıbbi cihazlar uzun yıllar kullanımda kalır, bu yüzden donanım yazılımı
imzalama anahtarları için şimdiden post-kuantum ya da özet tabanlı bir plan
gerekir. HL7/FHIR API'lerini, DICOM TLS'i ve iş ortağı hastanelere giden
VPN'leri kontrol edin.

**Kamu.** Takvimi devlet belirler. ABD'de 14412 sayılı Kararname, yüksek
değerli varlıklarda anahtar kurulumu için 2030 sonuna, imzalar için 2031
sonuna kadar PQC istiyor. AB yol haritası ilk adımları 2026 sonuna, yüksek
riskli sistemleri 2030'a kadar bekliyor. Vatandaş kimlik PKI'si, uzun süreli
arşivler ve tedarikçilerin hepsi plan gerektirir. PQC gereksinimlerini ihale
şartnamelerine yazın.

**Yazılım ve SaaS.** Genellikle en hızlı ilerleyenlerdir. Trafiğin büyük
kısmı zaten X25519MLKEM768 konuşan bir CDN üzerinden gelir. Ancak kaynak
sunucu, iç mTLS, SSH, veritabanı bağlantıları ve imza anahtarları (JWT
`RS256`/`ES256`, SAML, WebAuthn) bu kapsamda değildir. `pqtools fix` ve bir
çalışma ortamı yükseltmesi bunun büyük kısmını haftalar içinde çözer.
Müşterileriniz soracak: bir CBOM güvenlik anketlerini yanıtlar.

**Telekomünikasyon.** Uzun ömürlü altyapı, IPsec omurga bağlantıları
(strongSwan ML-KEM önerilerini destekler), ağ cihazlarına SSH, SIM ve eSIM
ekosistemleri ve eliptik eğrilere dayanan abone kimliği koruması. Üretici yol
haritaları belirleyicidir. Önce envanter, sonra sözleşme gereksinimleri.

**İmalat, enerji, IoT ve OT.** Cihazlar 10–20 yıl yaşar ve her zaman
güncellenemez. Bugün seçilen donanım yazılımı imzalama ve güvenli önyükleme
anahtarları bir kuantum bilgisayara dayanmalıdır. Yeni cihaz nesillerinde
ML-DSA ya da LMS/XMSS'i tercih edin. MQTT/TLS ve VPN ağ geçitlerini kontrol
edin, yükseltilemeyeni ağda yalıtın.

**Perakende ve e-ticaret.** Ödeme sayfaları, ödeme kuruluşu entegrasyonları ve
oturum belirteçleri (JWT) işin merkezindedir. PCI DSS 12.3.3 burada da
geçerlidir. İşin çoğu TLS yapılandırması ve kütüphane yükseltmesidir, yani
hızlı kazanım dalgaları.

**Eğitim ve araştırma.** Küçük ekiplerin yönettiği çok sayıda bağımsız servis
vardır. Her depo için GitHub Action'ı açın, ortak web ve e-posta sunucularında
`pqtools fix` çalıştırın ve uzun süre gizli kalması gereken araştırma
verisini önceliklendirin.

## Güvenlik

- pqtools çevrimdışı çalışır ve telemetri göndermez. Yalnızca sizin
  belirttiğiniz uç noktalara bağlanır. Bir tarama, deponun yapılandırmasında
  listelenen uç noktalara `--probe-config` verilmedikçe asla bağlanmaz.
- Yalnızca sahibi olduğunuz ya da test yetkiniz olan sistemleri test edin.
  Testler sıradan el sıkışmalar gönderir ve bağlantıyı kapatır. Yükü
  `--concurrency` sınırlar.
- `pqtools sniff` yalnızca dosya okur. Paket kayıtları ve Zeek logları adres
  ve sunucu adı içerir; ürettiği raporlarda sunucular, SNI adları ve en sık
  görülen istemci adresleri yer alır. Bu raporları kaynak loglar gibi saklayın
  ve paylaşın.
- Anahtar deposu parolaları için komut satırı argümanı yerine
  `PQTOOLS_KEYSTORE_PASSWORD` kullanın. Parola hiçbir zaman rapora yazılmaz.
- `pqtools fix --apply` bir yedek tutar ve okunduktan sonra değişmiş dosyalara
  dokunmaz. Her dosyayı atomik olarak değiştirir. Yedek ve geçici dosyaları
  özgün izinlerle oluşturur, var olan bir sembolik bağlantının üzerinden asla
  yazmaz. Yine de yamayı gözden geçirin ve her yapılandırma değişikliği gibi
  kontrollü biçimde yayına alın.

## Sık sorulan sorular

**CDN'imiz zaten post-kuantum TLS konuşuyor. İşimiz bitti mi?** Hayır. CDN
yalnızca tarayıcıdan CDN'e olan bağlantıyı korur. CDN'den kaynağa trafik, iç
trafik, SSH, VPN, veritabanları ve RSA ile sarılmış anahtarlarla şifrelenmiş
duran veriler ayrı konulardır. İmzaların hepsi de öyle.

**RSA-4096'ya ya da P-384'e geçsek olmaz mı?** Olmaz. Nihai NIST IR 8547,
büyük klasik anahtarlar için tanınan istisnayı kaldırdı. Onlar da RSA-2048
gibi 2030'dan sonra önerilmiyor.

**Hibrit anahtar değişimi eski istemcileri bozar mı?** Hayır. X25519MLKEM768
sunmayan bir istemci eskisi gibi klasik bir grupla anlaşır. Bozulan, büyük
ClientHello'yu kaldıramayan ara kutulardır. İlk uçuş (first-flight) testi,
yayına almadan önce tam olarak bunu kontrol eder.

**Kuantum bilgisayarın yapılmasını beklememiz gerekmiyor mu?** Hayır.
Kaydedilen trafik zaten risk altında. PKI ve tedarikçi değişiklikleri yıllar
sürer. Düzenleyiciler artık bu on yılın içinde son tarihler koyuyor.

**Hazırlık puanı bir sertifikasyon mu?** Hayır. Statik analizin ve testlerin
görebildiği alanda ilerlemenin tutarlı bir ölçüsüdür. İkili dosyalardaki
kriptografi, HSM politikaları ve bulut KMS ayarları ayrıca incelenmelidir.
