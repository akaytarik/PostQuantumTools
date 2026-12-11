# Kuantum maruziyeti

Model: Global Risk Institute, Quantum Threat Timeline Report 2025. Kriptografik olarak anlamlı bir kuantum bilgisayarın (CRQC) 10 yıl içinde ortaya çıkma olasılığı: %28–49; 15 yıl içinde: %51–70.

<https://globalriskinstitute.org/publication/quantum-threat-timeline-report-2025b/>

## CRQC ne zaman ortaya çıkabilir

| | Olasılık |
|---|---:|
| 2030 sonuna kadar | %11 (%5–17) |
| 2035 sonuna kadar | %38 (%28–49) |
| 2040 sonuna kadar | %60 (%51–70) |
| 2045 sonuna kadar | %75 (%68–82) |

Medyan 2038 · 10'da 1 olasılıkla 2030 · 10'da 9 olasılıkla 2057

## Şimdi topla, sonra çöz: geçiş bitene kadar korunan verinin, gizli kalması gereken süre içinde okunabilir hale gelme olasılığı

| Geçişin bittiği zaman | şimdi | 2027 | 2028 | 2029 | 2031 | 2034 |
|---|---:|---:|---:|---:|---:|---:|
| 5 yıllık sırlar (6) | %16 | %22 | %27 | %33 | %44 | %57 |
| 10 yıllık sırlar (2) | %43 | %48 | %53 | %57 | %64 | %72 |

5 yıllık sırlar için her gecikme yılı olasılığı yaklaşık 5,5 puan artırıyor.

## En çok maruz kalan bulgular (plan dalgaları 3 yıl içinde sırayla tamamlanırsa)

| Olasılık | Algoritma | Konum | Neden |
|---:|---|---|---|
| %52 (%41–62) | RSA | `services/payments/signing.py:24` | şimdi topla, sonra çöz · 10 yıllık sırlar · geçiş 2028<br><sub>@example-shop/payments</sub> |
| %52 (%41–62) | ECDH | `services/payments/signing.py:30` | şimdi topla, sonra çöz · 10 yıllık sırlar · geçiş 2028<br><sub>@example-shop/payments</sub> |
| %26 (%17–35) | ECDH | `deploy/nginx/site.conf:7` | şimdi topla, sonra çöz · 5 yıllık sırlar · geçiş 2028<br><sub>@example-shop/sre</sub> |
| %26 (%17–35) | RSA | `deploy/nginx/site.conf:8` | şimdi topla, sonra çöz · 5 yıllık sırlar · geçiş 2028<br><sub>@example-shop/sre</sub> |
| %26 (%17–35) | ECDH P-256 | `services/web/src/session.ts:6` | şimdi topla, sonra çöz · 5 yıllık sırlar · geçiş 2028<br><sub>@example-shop/frontend</sub> |
| %23 (%14–31) | ECDH | `services/auth/Dockerfile:1` | şimdi topla, sonra çöz · 5 yıllık sırlar · geçiş 2028<br><sub>@example-shop/identity</sub> |
| %23 (%14–31) | ECDH | `services/auth/pom.xml:7` | şimdi topla, sonra çöz · 5 yıllık sırlar · geçiş 2028<br><sub>@example-shop/identity</sub> |
| %23 (%14–31) | ECDH | `services/web/package.json:5` | şimdi topla, sonra çöz · 5 yıllık sırlar · geçiş 2028<br><sub>@example-shop/frontend</sub> |
| %6 (%2–10) | TLS 1.2 | `deploy/nginx/site.conf:6` | CRQC'den önce kaldırılmalı · geçiş 2029<br><sub>@example-shop/sre</sub> |
| %6 (%2–10) | RSA-2048 | `deploy/terraform/main.tf:1` | CRQC'den önce kaldırılmalı · geçiş 2029<br><sub>@example-shop/sre</sub> |

_… ve 14 bulgu daha (tamamı için --format json)_

- Beklenen: "şimdi topla, sonra çöz" riskine açık 8 bulgudan 2,5 tanesinin koruduğu veri, hâlâ gizli kalması gerekirken okunabilir hale gelir.
- Beklenen: kuantuma açık diğer 16 bulgudan 0,6 tanesi, CRQC ortaya çıktığında hâlâ kullanımda olur.
- 6 bulgu zaten kırılmış kriptografi kullanıyor: kuantum takviminden bağımsız olarak bugün açık.

_Bu bir kehanet değil, bir modeldir: uzman anketi aralıkları, log-normal ortaya çıkış süresi ve 2026-12-11 tarihine kadar CRQC olmadığı varsayımı. Parantez içindeki aralık, anketin en iyimser ve en kötümser okumasıdır. Varsayımları --shelf-life, --migration-years, --crqc-10y ve --crqc-15y ile değiştirebilirsiniz._
