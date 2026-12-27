# Ölçümler

Bütün sayılar aşağıdaki komutlarla yeniden üretilebilir. Sentetik veriyle alınmıştır: gerçek trafikteki
başarımı GÖSTERMEZ (bkz. "Yorum ve sınırlar").

## Ortam

| | |
|---|---|
| Tarih | 2026-11-28 |
| İşlemci | AMD Ryzen 5 7500F, 6 çekirdek / 12 mantıksal |
| Bellek | 16 GB |
| Disk | NVMe SSD |
| İşletim sistemi | Windows 11 Pro 10.0.26200 |
| Derleyici | rustc 1.100.0, `--release` |
| Commit | 0.4 commit'i (bkz. `git log`) |
| Ayarlar | Varsayılanlar (brute force 5/60 sn, 404 eşiği 20/60 sn, tekrar 600 sn) |

## Veri

```powershell
cargo build --release --features olcum
target\release\loggen.exe --satir 1000000 --tohum 42   --cikti uretilen\a\access.log
target\release\loggen.exe --satir 1000000 --tohum 7    --cikti uretilen\s7\access.log
target\release\loggen.exe --satir 1000000 --tohum 2026 --cikti uretilen\s2026\access.log
```

Tohum 42: 1 000 000 satır (176.8 MB), normal 991 907 (bunun 7 163'ü "zor normal"), her saldırı türünden
50 bölüm. Ayrıntı: `docs/gunluk.md` 0.3. Aynı tohumla iki üretimin SHA-256'sı aynı.

## Hız ve bellek (tohum 42, 1 M satır)

```powershell
target\release\portfoy-guard.exe --benchmark uretilen\a\access.log --ayarlar uretilen\yok.json
```

| Aşama | Süre (sn) | Satır/sn | ns/satır | Ek tepe heap (MB) | Alarm |
|---|---:|---:|---:|---:|---:|
| parse | 0.956 | 1 046 051 | 956 | 0.0 | - |
| dedektör: brute_force | 0.008 | 132 548 645 | 8 | 0.1 | 75 |
| dedektör: injection | 0.302 | 3 311 597 | 302 | 0.1 | 860 |
| dedektör: tarama | 0.413 | 2 422 322 | 413 | 0.0 | 170 |
| uçtan uca (kanalsız) | 2.672 | 374 256 | 2 672 | 0.2 | 1 105 |
| uçtan uca + SQLite kayıt | 5.297 | 188 788 | 5 297 | 0.2 | 1 105 |

- Dosyadan okuma (bir kez, satırlar belleğe): 0.367 sn. Hız satırları bu okumayı içermez.
- Hız satırları 3 tekrarın ortancası; SQLite satırı tek çalıştırma.
- "Ek tepe heap": aşama başındaki heap kullanımına göre aşama içindeki tepe artış (`--features olcum`
  ile sayan allocator, `peak_alloc`). İşletim sisteminin gördüğü RSS değil; okunmuş 1 M satırın kendisi
  (aşamadan önce yüklü) dahil değil.
- brute_force dedektörü yalnızca 401/403 satırlarına bakar; bu yüzden çok hızlı.

## Tespit doğruluğu (3 tohum, her biri 1 M satır)

```powershell
target\release\portfoy-guard.exe --degerlendir uretilen\a\access.log uretilen\a\etiketler.csv --ayarlar uretilen\yok.json
```

Tanımlar:
- **Precision:** alarmı tetikleyen satır saldırı satırı mı (tür fark etmeksizin).
- **Recall:** o türden bölümlerin, o türden en az bir alarm alan oranı (bölüm düzeyi).
- **YP/100k:** 100 000 normal satır başına yanlış pozitif alarm. **YP IP:** yanlış alarm alan farklı IP.
- **Gecikme:** bölümün ilk satırından o türden ilk alarma kadar (log zamanı, saniye).

### Tohum 42

| Alarm türü | Alarm | Precision | YP | YP/100k | YP IP | Bölüm | Recall | Gecikme ortanca (sn) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| brute_force | 75 | 0.987 | 1 | 0.10 | 1 | 50 | 1.000 | 7 |
| sql_injection | 559 | 0.830 | 95 | 9.58 | 76 | 50 | 1.000 | 0 |
| xss | 301 | 1.000 | 0 | 0.00 | 0 | 50 | 1.000 | 0 |
| tarama | 50 | 1.000 | 0 | 0.00 | 0 | 50 | 1.000 | 0 |
| cok_404 | 70 | 1.000 | 0 | 0.00 | 0 | 50 | 1.000 | 11 |
| saldiri_araci | 50 | 1.000 | 0 | 0.00 | 0 | 50 | 1.000 | 0 |

Yanlış pozitif kaynağı: `zor:arama` 95, `zor:unutkan` 1.

### Üç tohumun özeti

| Alarm türü | Precision (42 / 7 / 2026) | YP/100k (42 / 7 / 2026) | Recall (hepsi) |
|---|---|---|---|
| brute_force | 0.987 / 1.000 / 1.000 | 0.10 / 0.00 / 0.00 | 1.000 |
| sql_injection | 0.830 / 0.845 / 0.821 | 9.58 / 8.77 / 10.29 | 1.000 |
| xss | 1.000 / 1.000 / 1.000 | 0 / 0 / 0 | 1.000 |
| tarama | 1.000 / 1.000 / 1.000 | 0 / 0 / 0 | 1.000 |
| cok_404 | 1.000 / 1.000 / 1.000 | 0 / 0 / 0 | 1.000 |
| saldiri_araci | 1.000 / 1.000 / 1.000 | 0 / 0 / 0 | 1.000 |

Tohum 7 ve 2026'da bütün sql_injection yanlış pozitifleri `zor:arama` satırlarından (87 ve 102).

## Yorum ve sınırlar

- **Recall'un 1.000 çıkması bir başarı iddiası DEĞİL.** Saldırı üreteci dedektörleri bilen kişi tarafından
  yazıldı (döngüsel değerlendirme). Bölüm düzeyinde ölçüldüğü için bölüm içindeki tek bir yakalanan satır
  yeterli; bilinçli konan atlatma yükleri (`/**/UNION/**/SELECT`, `AND 1=1`) bölümün diğer satırları
  yakalandığı için recall'u düşürmüyor. Faz 1'deki dağıtık düşük-yavaş senaryo bu değerlendirmenin asıl
  zorlu testi olacak.
- **sql_injection yanlış pozitifleri gerçek bir zayıflık:** `sleep (uyku) fonu` gibi masum bir arama
  `(sleep|benchmark|pg_sleep)\s*\(` kuralına takılıyor (~9-10 YP / 100k normal satır, 75-85 farklı IP).
  Doğrulama (tohum 42): logda 95 `q=sleep+(uyku)+fonu` satırı var, YP sayısı da 95; diğer üç zor arama
  (`union yatirim select fonu` 99, `l'oreal` 132, `ali's portfoy` 103 satır) hiç alarm üretmedi.
  Zor normal oranı sentetik ve keyfi; gerçek orana dair bir şey söylemez, ama kuralın masum metinle
  tetiklenebildiğini gösterir.
- **Alarm yorgunluğu:** injection dedektöründe tekrar bastırma yok; 50 SQLi bölümü ~560 alarm üretiyor
  (bölüm başına ~11). brute_force ve cok_404 uzun bölümlerde pencere dolunca yeniden alarm veriyor
  (50 bölüm → 70-75 alarm).
- **Hız:** uçtan uca kanalsız işlem (2 672 ns/satır), parse + dedektörlerin toplamından (~1 680 ns/satır)
  ~1 µs/satır daha yavaş. Olası neden: `Isleyici::satir_isle` her satırda `Local::now()` biçimlendirip
  Mutex altında saklıyor (panel için "son satır zamanı"). Ölçülmedi; profil çıkarılmadan iddia edilmez.
- **SQLite yazımı pahalı:** 1 105 alarmı kaydetmek ~2.6 sn ekliyor (alarm başına ~2.4 ms; her kayıt ayrı
  işlem ve diske senkronizasyon). Alarm patlamasında servisin satır işleme hızını düşürür.
- Bellek ölçümü yalnızca heap; 1 M satırlık ölçümde dedektörlerin kalıcı durumu 0.1-0.2 MB.

## Faz 1: dağıtık giriş saldırıları

### Baseline ve sonuç, demo site (gerçek HTTP, 2026-11-28)

Simülatör (`saldiri_sim`) üç senaryoyu aynı anda, kullanıcının demo verisinden ayrı geçici bir demo
örneğine (127.0.0.1:3100, boş veritabanı) karşı çalıştırdı. Log, senaryo özetlerindeki IP listeleriyle
etiketlendi (`etiketler.csv`, bölüm 1-3). Demo logunda normal trafik yok.

```powershell
target\release\saldiri_sim.exe brute    --hedef http://127.0.0.1:3100   # 30 deneme, 1 IP, 60 sn
target\release\saldiri_sim.exe spray    --hedef http://127.0.0.1:3100   # 60 deneme, 5 IP, 30 hesap, 900 sn
target\release\saldiri_sim.exe stuffing --hedef http://127.0.0.1:3100   # 461 deneme, 300 IP (en çok 2/IP), 181 hesap, 1800 sn
```

| Senaryo | İstek | Per-IP kurallar | + popülasyon dedektörü | İlk alarm gecikmesi |
|---|---:|---|---|---:|
| brute | 30 (hepsi 401) | yakalandı (`brute_force`) | yakalandı | 8 sn |
| spray | 60 (hepsi 401) | **kaçtı** | yakalandı (yavaş tek-IP, 5 IP'nin 5'i) | 674 sn |
| stuffing | 461 (hepsi 401) | **kaçtı** | yakalandı (dağıtık) | 38 sn |

Sınırlar: tek koşu; üç senaryo eşzamanlı olduğundan ilk dağıtık alarm (21:37:51) spray ve stuffing'in
birlikte ürettiği tabloya dayanıyor; normal trafik ve baz çizgi yok (dedektör ısınma modunda, yalnızca mutlak
eşikler). Başarılı giriş (302) olmadı: demo şifreleri listede yok.

### Sentetik, 5 tohum

Ayrıntı ve tekrarlama komutları: [kiyas.md](kiyas.md), [kiyas.csv](kiyas.csv).

| | Per-IP | + `dagitik_giris` (fark edildi) | + `dagitik_giris` (tür ve kampanya uyumlu, Faz 7.4) |
|---|---:|---:|---:|
| Stuffing (50 bölüm) | 0 | 50 | 50 (popülasyon kuralı 50) |
| Spray (50 bölüm) | 0 | 40 | 38 (yavaş tek-IP 36, popülasyon 5) |
| `dagitik_giris` YP, 10 M satır | - | 0 | 0 |

### Hız ve bellek (popülasyon dedektörü eklenmiş, tohum 42 Faz 1 verisi, 1 M satır)

`--benchmark uretilen\f1-42\access.log` (`--features olcum`, release):

| Aşama | Satır/sn | ns/satır | Ek tepe heap (MB) | Alarm |
|---|---:|---:|---:|---:|
| dedektör: populasyon | 10 719 354 | 93 | 0.5 | 56 |
| uçtan uca (kanalsız, 4 dedektör) | 361 760 | 2 764 | 0.7 | 1 161 |
| uçtan uca + SQLite kayıt | 186 510 | 5 362 | 0.7 | 1 161 |

Faz 0'daki uçtan uca 374 256 satır/sn ile kıyas: ~%3 yavaşlama (farklı veri dosyası; tek ölçüm, gürültü payı
ölçülmedi).

## Faz 3: oturum ve ID tarama (demo site, gerçek HTTP, 2026-11-28)

Geçici demo örneği (127.0.0.1:3101, boş veritabanı, README'deki `demo` test hesabı; şifre yalnızca
`SIM_SIFRE` ortam değişkeninde). Log oturum özeti alanlı (`"oturum=<16 hex>"`); logda 64 hex'lik ham kimlik yok
(kontrol edildi).

| Senaryo adımı | Beklenen | Sonuç |
|---|---|---|
| Kurban gezinir (3×), sonra ağ değiştirir (aynı tarayıcı, 198.51.100.77) | alarm yok | alarm yok |
| Saldırgan çalınan çerezle (203.0.113.66, curl) | `oturum_ele_gecirme` | alarm (demo 200 döndü) |
| Kurban çıkış yapar, saldırgan yeniden dener | `oturum_ele_gecirme` | alarm (demo 401 döndü) |
| Saldırgan kendi hesabıyla `/islemler?id=1..40` (38× 404) | `id_tarama` | alarm, 20. ID'de (+ `cok_404`) |

Yanlış pozitif (sentetik, 5 tohum × 1 M satır, tohum başına ~50 000 rastgele `/islemler?id=` isteği):
`id_tarama` 0. Oturum dedektörü için sentetik veride oturum alanı yok; FP ölçümü yapılamadı (sınır).

## Faz 4.1 sonrası hız (tohum 42 Faz 1 verisi, 1 M satır, `--features olcum`, tek ölçüm, 2026-11-29)

| Aşama | Satır/sn | ns/satır |
|---|---:|---:|
| dedektör: populasyon | 4 668 190 | 214 |
| dedektör: tarama | 1 841 817 | 543 |
| dedektör: oturum | 147 390 452 | 7 |
| dedektör: id_tarama | 14 426 288 | 69 |
| uçtan uca (kanalsız, 7 dedektör) | 315 014 | 3 174 |
| uçtan uca + SQLite kayıt | 170 051 | 5 881 |

Faz 1'de (4 dedektör) uçtan uca 361 760 satır/sn idi: ~%13 yavaşlama. Populasyon (93 → 214 ns) ve tarama
(413 → 543 ns) artışının büyük kısmı Faz 3.1'deki `ip_anahtari` (her dedektör her satırda IP'yi ayrıştırıp
metin üretiyor). Gürültü payı ölçülmedi.

## Faz 7.2: değerlendirme Isleyici yolunda (5 tohum, 2026-11-29)

`--degerlendir` artık servis ve `--tekrar-oynat` ile aynı yoldan (`Isleyici::olay_isle`, beyaz liste dahil)
geçiyor. Kontrol: aynı veride (yukarıdaki Faz 1 verisi, `uretilen\f1-<tohum>`; loggen bugün yeniden çalıştırıldı,
5 tohumun hepsinde dosya bayt bayt aynı) 7.2 öncesi (9212ead) ve sonrası release ikilisiyle varsayılan ayar ve
`populasyon-kapali.json` ile 10 çalıştırma:

| Tohum | Varsayılan ayar | Popülasyon kapalı |
|---|---|---|
| 42, 7, 2026, 11, 99 | çıktı bayt bayt aynı | çıktı bayt bayt aynı |

`scripts\kiyas-tablosu.ps1` ile yeniden üretilen CSV, `docs\kiyas.csv` ile birebir aynı (Faz 0 verisi de
yeniden üretildi). Beklenen sonuç: varsayılan ayarda beyaz liste boş, ayrılan tek davranış beyaz liste süzmesiydi.
Not: betik sabit sütun indeksi kullanıyordu ve Faz 3'te eklenen iki alarm sütunu yüzünden yanlış sütunu
okuyordu (yakalanan = 0); sütun artık başlık adından ("Herhangi") bulunuyor.

## Faz 7.4: "fark edildi" ve "tür/kampanya uyumlu" ölçüler (5 tohum, 2026-11-29)

Aynı veri (`uretilen\f1-<tohum>`), 7.4 sonrası release ikilisi, varsayılan ayar ve `populasyon-kapali.json`.
Tanımlar: [kiyas.md](kiyas.md) "Tanımlar". Mevcut tablolar (alarm sayıları, "fark edildi" precision/recall,
matris) 7.2 çıktısıyla aynı; `kiyas.csv`'nin ilk 10 sütunu öncekiyle birebir aynı, 5 sütun eklendi.

| Tohum | Stuffing fark edildi | Stuffing tür uyumlu | Spray fark edildi | Spray tür uyumlu | Spray: popülasyon kuralı | Spray: yavaş tek-IP | Spray tür uyumlu gecikme (sn) |
|---|---:|---:|---:|---:|---:|---:|---:|
| 42 | 10 | 10 | 6 | 5 | 0 | 5 | 1 478 |
| 7 | 10 | 10 | 8 | 8 | 0 | 8 | 1 047 |
| 2026 | 10 | 10 | 10 | 10 | 2 | 9 | 1 299 |
| 11 | 10 | 10 | 7 | 7 | 1 | 6 | 1 342 |
| 99 | 10 | 10 | 9 | 8 | 2 | 8 | 1 219 |
| **Toplam** | **50** | **50** | **40** | **38** | **5** | **36** | |

- Stuffing'de iki ölçü aynı; yakalamaların hepsi popülasyon kuralından.
- Spray'de 2 bölüm (tohum 42 ve 99) yalnızca, kampanya eşleşmesinde başka bir bölüme yazılan popülasyon alarmıyla
  "fark edilmişti". Spray'i yakalayan asıl kural kaynak başına çalışan yavaş tek-IP kuralı.
- `dagitik_giris` tür uyumlu precision her tohumda 1.000 (her dağıtık alarm tür uyumlu bir kampanyaya eşlendi).
- Rakam düştüğü için README, kiyas.md (+ kiyas.svg), tespit-katalogu.md ve ozgecmis-maddesi.md düzeltildi
  (90/100 → 88/100, spray 40/50 → 38/50, spray gecikmesi 17-27 → 17-25 dk).

## Faz 5.3: korelasyon (5 tohum, 2026-11-29)

Yeni veri: Faz 1 türlerine (`hepsi`) ek olarak `zincir` bölümleri (tek IP: tarama → 5-30 dk → SQLi → 5-30 dk →
kaba kuvvet; tanım [tasarim-korelasyon.md](tasarim-korelasyon.md)). Release ikilisi, varsayılan ayar, Ryzen 5 7500F.

```powershell
foreach ($t in 42,7,2026,11,99) {
  target\release\loggen.exe --satir 1000000 --tohum $t --turler brute_force,sql_injection,xss,tarama,cok_404,saldiri_araci,spray,stuffing,zincir --cikti uretilen\f53-$t\access.log
  target\release\portfoy-guard.exe --degerlendir uretilen\f53-$t\access.log uretilen\f53-$t\etiketler.csv --ayarlar uretilen\yok.json
}
```

| Tohum | Zincir bölümü | Yakalanan | Zincir | Saf zincir | Normal satır alarmlı | İki+ bölümlü | İlerleyen |
|---|---:|---:|---:|---:|---:|---:|---:|
| 42 | 50 | 50 | 50 | 49 | 0 | 1 | 50 |
| 7 | 50 | 50 | 51 | 47 | 0 | 4 | 51 |
| 2026 | 50 | 50 | 51 | 50 | 0 | 1 | 51 |
| 11 | 50 | 50 | 50 | 50 | 0 | 0 | 50 |
| 99 | 50 | 50 | 50 | 49 | 0 | 1 | 50 |
| **Toplam** | **250** | **250** | **252** | **245** | **0** | **7** | **252** |

- Saf olmayan 7 zincirin hepsi iki saldırı bölümünün aynı IP'yi paylaşmasından: üreteç 370 bölümü 254 adrese
  (`203.0.113.1-254`) dağıtıyor, aynı IP'yi 60 dk içinde iki farklı saldırı kullanınca tek zincir oluşuyor. Gerçekte
  paylaşılan IP (NAT) aynı etkiyi yapar.
- Normal satırın tetiklediği alarm (ör. `zor:arama` SQLi yanlış pozitifleri) hiçbir zincire girmedi: o kaynaklar
  ikinci bir aşama üretmiyor.
- Yakalama döngüsel: zincir bölümü, dedektörlerin zaten 50/50 yakaladığı üç türden kuruldu. Ölçülen şey
  dedektörler değil, bağlamanın doğru bölümü bir arada tutup başkalarını karıştırmaması.
- Zincirsiz Faz 1 verisinde (`uretilen\f1-<tohum>`, 320 bölüm) 5 tohumda toplam 2 zincir oluştu; ikisi de iki
  saldırının aynı IP'yi paylaşması (normal satır alarmlı 0).
- Değerlendirme çıktısının önceki bölümleri değişmedi: f6b26bd ikilisiyle (geçici worktree) Faz 1 verisinde 5
  tohumun çıktıları, yeni çıktının ilk satırlarıyla birebir aynı; yalnızca sona 9 satırlık "Korelasyon" bölümü
  eklendi. `zincir` bölümündeki tarama/SQLi/kaba kuvvet alarmları tür uyumlu sayılır (yalnızca `zincir`
  kullanıldığında etkili).

## Faz 5.4: Sigma alt kümesi (5 tohum, 2026-11-29)

Faz 1 verisi (`uretilen\f1-<tohum>`), `kurallar/sigma/` altındaki 4 örnek kural, release, Ryzen 5 7500F.

```powershell
[IO.File]::WriteAllText("$PWD\uretilen\sigma.json", '{ "sigma": { "aktif": true, "kural_dizini": "kurallar/sigma" } }')
target\release\portfoy-guard.exe --degerlendir uretilen\f1-$t\access.log uretilen\f1-$t\etiketler.csv --ayarlar uretilen\sigma.json
target\release\portfoy-guard.exe --benchmark uretilen\f1-42\access.log --ayarlar uretilen\sigma.json
```

| Kural | Alarm (5 tohum) | Saldırı satırı | YP | Yakalanan bölümler |
|---|---:|---:|---:|---|
| Bilinen saldırı aracı user-agent'ı | 250 | 1.000 | 0 | saldiri_araci 250/250 |
| Hassas dosya ya da yönetim yolu | 250 | 1.000 | 0 | tarama 250/250 |
| Sorguda SQL enjeksiyonu kalıbı | 250 | 1.000 | 0 | sql_injection 250/250 |
| Dizin atlama denemesi | 182 | 1.000 | 0 | tarama 182/250 (38, 41, 34, 36, 33) |

- Alarm = bölüm sayısı: kural + kaynak başına 600 sn tekrar bastırması (yerleşik SQLi dedektörü bölüm başına ~11 alarm
  veriyor, tekrar bastırması yok).
- Yerleşik `sql_injection` dedektörünün precision'ı 0.82-0.85 (masum `sleep (uyku)` ve `union yatirim select`
  aramaları). Örnek Sigma kuralı bu aramalara düşmüyor: `sleep(` boşluksuz, `union+select` bitişik. Bu bir
  üstünlük iddiası değil: kural, üretecin zor durumlarını bilen kişi tarafından yazıldı (döngüsel). Kural,
  bölümlerin hepsini yakaladı ama yorumla gizlenmiş UNION gibi atlatmalara karşı denenmedi.
- Dizin atlama yalnızca `/..%2F..%2Fetc%2Fpasswd` yolunu içeren tarama bölümlerinde tetikleniyor (bölümün HASSAS
  listesinden rastgele seçimine bağlı).
- Sigma kapalıyken (varsayılan) değerlendirme çıktısı 5.3 çıktısıyla 5 tohumda satır satır aynı.
- Hız (tohum 42, 1 M satır, uçtan uca kanalsız, iki ölçüm): Sigma kapalı 310 024 / 308 874 satır/sn; 4 kuralla
  214 828 / 213 800 satır/sn (≈ +1,4 µs/satır). Satır başına alan önbelleği öncesi 208 421 / 201 288 satır/sn.
- SigmaHQ deposundaki gerçek web kurallarıyla uyumluluk (kaçı yüklenir, kaçı reddedilir) ÖLÇÜLMEDİ: depoyu
  indirmek gerekiyor (DRL 1.1 lisansı; projeye kopyalanmaz).

## Faz 8.2: ortak olay kaydı (2026-11-30)

- Değerlendirme çıktısı (Faz 1 verisi, 5 tohum, varsayılan ayar): 8.2 öncesiyle **satır satır aynı**.
- Hız (tohum 42, 1 M satır, `--benchmark`, iki ölçüm): uçtan uca kanalsız 308 874-310 024 → **276 762-276 817
  satır/sn** (≈ %10, ≈ +0,37 µs/satır); SQLite kayıtlı 165 969-168 286 → 153 714-154 538 satır/sn. Neden: her
  satır için kalıcı olay kimliği (SHA-256) ve konum metni. Şimdilik kabul; gerekirse konum metni ayırmadan
  hesaplanabilir.

## Faz 8.4: ham olay deposu (2026-11-30)

Tohum 42 Faz 1 verisi, 1 M satır, release, `--benchmark` (yeni satır "uçtan uca + SQLite + ham depo"), iki ölçüm.

| Durum | Satır/sn | Ham depo |
|---|---:|---|
| Uçtan uca + SQLite kayıt (ham depo yok) | 155 051-155 396 | - |
| İlk uygulama: rastgele özet kimlik, UNIQUE + 3 indeks, her toplu işte fsync | 7 053-7 263 | 416,7 MB (437 bayt/olay) |
| + WAL, synchronous=NORMAL, 64 MB önbellek | 9 219 | 416,2 MB |
| **Zaman önekli kimlik, yalnızca UNIQUE(kimlik) + ms indeksi** | **78 729-78 830** | **365,1 MB (383 bayt/olay)** |

- Darboğaz deneyle bulundu (200 000 satırlık örnek): rastgele sıralı UNIQUE kimlik indeksi olay başına ~30 µs;
  IP indeksi ~24 µs. Kimliğe zaman öneki eklenince eklemeler indeksin sonuna yapılıyor.
- Ham depo olay başına ≈ 6 µs ekliyor. 2 GB kota ≈ 5,5 M olay; günde 100 000 istek alan bir site için ≈ 38 MB/gün.
- Değerlendirme çıktısı (5 tohum) 8.3 sonrasıyla aynı (ham depo değerlendirmede kullanılmıyor).

## Faz 8.11: hesap tabanlı giriş tespiti, JSON uygulama senaryosu (5 tohum, 2026-12-11)

Veri: `loggen --satir 1000000 --tohum <t> --turler hepsi --json-cikti <dizin>\guvenlik.jsonl`. Komut:
`portfoy-guard --degerlendir-json guvenlik.jsonl guvenlik-etiketler.csv`. Varsayılan ayar: eşik 5, pencere 15 dk.
Senaryo: ~6 000 satır/tohum. Normal girişlerin %6'sında 1-2, %2'sinde 3-4 yanlış şifre var (`zor:unutkan`).
50 NAT bölümünde tek ofis IP'sinden 8-15 farklı hesap 1-2 hatadan sonra giriyor (`zor:nat`). 50 saldırı bölümü:
6-15 başarısız giriş, yarısı dağıtık IP'den, ardından başarılı giriş.

| Tohum | Satır | Alarm | Bölüm | Yakalanan | Recall | YP | YP (unutkan) | YP (NAT) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 42 | 5 930 | 50 | 50 | 50 | 1.000 | 0 | 0 | 0 |
| 7 | 5 953 | 50 | 50 | 50 | 1.000 | 0 | 0 | 0 |
| 2026 | 5 966 | 50 | 50 | 50 | 1.000 | 0 | 0 | 0 |
| 11 | 6 045 | 50 | 50 | 50 | 1.000 | 0 | 0 | 0 |
| 99 | 5 995 | 49 | 50 | 49 | 0.980 | 0 | 0 | 0 |

- Tohum 99'daki kaçırma: iki bağımsız bölüm (32 ve 37) aynı hesaba (`muhasebe`) iki dakika arayla çakıştı.
  Bölüm 37'nin başarılı girişi seriyi tüketip tek alarm verdi. Bölüm 32'nin başarılı girişinde eşik kadar
  başarısız kalmadı. Kural tasarım gereği hesap başına seri başına bir alarm veriyor; hesap o pencerede bir kez
  ele geçirilmiş sayılıyor. Üreteç sonuç görüldükten sonra 1.000 çıksın diye değiştirilmedi.
- Bu senaryo kolay: saldırılar eşiğin üstünde (6+), normal hatalar altında (≤ 4). Recall'ün 1'e yakın çıkması
  beklenir. Ölçümün asıl işi, NAT ve unutkan kullanıcıda yanlış pozitif olmadığını göstermek; 5 tohumda 0.
  Eşik 16'ya çıkınca hiçbir bölüm yakalanmıyor (birim test `json_senaryosu_hesap_giris_olcumu`). Ölçüm kurala
  bağlı ve gerçek.
- Erişim logu ve etiketleri `--json-cikti` ile üretilince de Faz 1 verisiyle (`uretilen\f1-<t>`) bayt bayt aynı
  (5 tohumda dosya özeti karşılaştırıldı). `--degerlendir` çıktısı 8.10 ikilisiyle 5 tohumda satır satır aynı.

## Faz 8.12: yeniden başlatma (2026-12-11)

- `--benchmark` (tohum 42, 1 M satır, release): uçtan uca + SQLite + ham depo 80 984 satır/sn (8.4'te ~79 k).
  Not: benchmark satırları `satir:<n>` konumuyla işliyor. Dosya konumu kaydı (satır başına bir harita yazımı)
  bu ölçümde ÇALIŞMIYOR; maliyeti ölçülmedi.
- Değerlendirme çıktısı (Faz 1 verisi, 5 tohum) 8.10 ikilisiyle satır satır aynı.

## Faz 8.20: pilot 1 ölçümleri (5 tohum, 2026-12-17)

Önceki JSON senaryosu (8.11) kolaydı. `loggen --json-zor` ona üç zor bölüm türü ekler (her biri tohum başına 50);
temel olaylar değişmez (test: `json_zor_senaryo_temel_olaylari_degistirmez`). Beklentiler ölçümden önce
`docs/gunluk.md`'ye yazıldı. Komut: `loggen --satir 1000000 --tohum <t> --turler hepsi --json-cikti g.jsonl --json-zor`,
sonra `portfoy-guard --degerlendir-json g.jsonl g-etiketler.csv`. Varsayılan ayar: eşik 5, pencere 15 dk.

Yakalanan / bölüm:

| Tohum | Tek IP | Dağıtık IP | Yavaş (aralar 4-10 dk) |
|---|---:|---:|---:|
| 42 | 22 / 22 | 28 / 28 | 0 / 50 |
| 7 | 24 / 24 | 26 / 26 | 0 / 50 |
| 2026 | 24 / 24 | 26 / 26 | 0 / 50 |
| 11 | 25 / 25 | 25 / 25 | 1 / 50 |
| 99 | 25 / 26 | 24 / 24 | 0 / 50 |

Yanlış alarm / başarılı normal giriş:

| Tohum | Hatasız | 1-2 yanlış | Unutkan (3-4) | NAT | İki uygulamada aynı ad | Israrcı (5-9 yanlış) |
|---|---:|---:|---:|---:|---:|---:|
| 42 | 0 / 3 164 | 0 / 225 | 0 / 61 | 1 / 552 | 0 / 50 | 49 / 50 |
| 7 | 1 / 3 207 | 0 / 191 | 0 / 52 | 1 / 584 | 0 / 50 | 47 / 50 |
| 2026 | 0 / 3 198 | 0 / 202 | 0 / 50 | 0 / 573 | 0 / 50 | 50 / 50 |
| 11 | 0 / 3 178 | 1 / 193 | 0 / 79 | 0 / 576 | 0 / 50 | 49 / 50 |
| 99 | 1 / 3 186 | 0 / 196 | 0 / 68 | 0 / 577 | 0 / 50 | 49 / 50 |

Ne anlatıyor:
- **Yavaş saldırıya kör.** 250 yavaş saldırının 1'i yakalandı. 15 dakikalık pencereye 5 deneme sığmıyorsa kural
  görmez. Pencereyi büyütmek ısrarcı kullanıcı yanlış alarmını artırır; bu denge ölçülmedi.
- **Eşiği geçen gerçek kullanıcı alarm üretir** (250'de 244). Log, şifresini 6 kez yanlış yazan sahibi ile tahmin
  eden saldırganı ayıramıyor. Bu yüzden alarm "hesap ele geçirildi" demez, analist karar verir.
- İki uygulamadaki aynı hesap adı 250 denemede hiç birleşmedi.
- Hatasız / 1-2 yanlış / NAT sütunlarındaki 5 alarm, ısrarcı bölümle aynı hesabın rastgele çakışması: kullanıcının
  başka bir girişi ısrarcı serinin ortasına düşüyor, seriyi o bitiriyor. Zor bölümler olmadan bu sütunlar 0
  (8.11 tablosu bugünkü ikiliyle yeniden üretildi, aynı).
- Sentetik veri: yanlış alarm ORANI gerçek sitenin oranı değildir (ısrarcı kullanıcının gerçek sıklığı bilinmiyor).

Erişim logu kuralları: Faz 1 verisinde (5 tohum) `--degerlendir` tabloları Faz 5.4 çıktısıyla aynı (dosya yolu
satırları dışında). Faz 8'in hiçbir adımı eski kuralların sonucunu değiştirmedi.

Hız (tohum 42 Faz 1 verisi, 1 M satır, release; aynı makine, başka programlar açık):

| Ölçüm | Çalıştırma 1 | 2 | 3 |
|---|---:|---:|---:|
| `--benchmark` uçtan uca, kanalsız (satır/sn) | 222 010 | 224 881 | 282 923 |
| + SQLite | 119 009 | 118 223 | 162 924 |
| + SQLite + ham depo | 60 751 | 70 704 | 85 590 |
| Tek seferlik tarama, ham depo kapalı (süre, süreç başlatma dahil) | 6,7 sn | 6,8 sn | - |
| Tek seferlik tarama, ham depo açık | 12,3 sn | 12,3 sn | - |

- Çalıştırmalar arası fark %25-40; 8.12'deki 80 984 bu aralıkta, gerileme iddiası da iyileşme iddiası da kurulamaz.
- Tek seferlik tarama gerçek dosya konumlarıyla çalışır (8.12'de ölçülmeyen parça burada dahil): ~81 000 satır/sn.
  Ham depo işi kabaca iki katına çıkarıyor. Canlı takibin (`--takip`) üst sınırı ayrıca ölçülmedi.
- Ham depo: erişim logunda 1 M olay 365,1 MB (383 bayt/olay; günde 100 000 istek ≈ 38 MB/gün). JSON giriş
  olaylarında 5 930 olay 1,4 MB (≈ 246 bayt/olay).

Göç süresi (sürüm 1 veritabanı; yedek alma dahil ilk açılış; `cargo test --release goc_suresi -- --ignored --nocapture`):

| Alarm kaydı | Dosya | Göç | Zincirin tam doğrulaması |
|---:|---:|---:|---:|
| 1 000 | 0,3 MB | 0,04 sn | 0,003 sn |
| 100 000 | 33,1 MB | 0,16 sn | 0,28 sn |
| 1 000 000 | 332,5 MB | 1,22 sn | 2,58 sn |

Kabul ve canlı demo (8.21, 8.22):

- `tests/kabul.rs` `rastgele_anlarda_kesinti`: süreç, tetikleyen satır yazıldıktan 0-2 600 ms sonra 10 kez öldürüldü.
  8.22 düzeltmesinden önceki çalıştırmalarda 2'si alarmdan önceye, 6'sı alarm ile konum kaydı arasına, 2'si ikisinden
  sonraya denk geldi. Her hesapta tam bir alarm ve altı doğru dayanak olay. Düzeltmeden sonra alarm ile konum hemen
  ardı ardına yazıldığı için ara pencere neredeyse kapandı; o durumu `yeniden_baslatmada_tam_bir_alarm` kesin olarak kurar.
- Canlı demo: ikinci uygulamada giriş isteğinden analistin açık ekranında alarma kadar 132-204 ms (4 çalıştırma, aynı
  makine, isteğin kendi süresi dahil, 50 ms'lik yoklamayla).
- 8.22 düzeltmesi (alarm olunca ham depoya beklemeden yazma) hızı düşürmedi: + SQLite + ham depo 86 915 / 78 710 /
  79 045 satır/sn (önce 60 751 - 85 590); tek seferlik tarama 12,5 sn ve 18,1 sn (önce 12,3 sn; ikinci değerin nedeni
  incelenmedi, aynı ikiliyle sonraki çalıştırma 12,5 sn).

## Faz 8F.8: sağlamlaştırma öncesi ve sonrası (2026-12-27)

8F öncesi sürüm (`ace5fad`) ve 8F.3 sonrası (`f756b37`) aynı makinede, aynı derleyiciyle (rustc 1.100.0) derlenip yan yana
çalıştırıldı. Veri: Faz 1 erişim logu ve 8.11/8.20 JSON senaryoları, tohum 42, 7, 2026, 11, 99.

**Tespit: fark yok.**

| Karşılaştırma (5 tohum) | Sonuç |
|---|---|
| `--degerlendir` çıktısı | iki sürümde bayt bayt aynı; Faz 5.4'ün kayıtlı çıktısıyla da aynı |
| `--degerlendir-json`, kolay ve zor senaryo | iki sürümde bayt bayt aynı; 8.11 ve 8.20 tablolarıyla aynı |
| Tek seferlik tarama, `olaylar.db` (1161 + 1198 + 1235 + 1228 + 1240 = 6 062 alarm) | tür, IP, zaman, metin ve sıra aynı; zincirler sağlam |
| Aynı tarama, ham depo (5 M olay) | olay kimlikleri ve sırası aynı (F2: varsayılan adda kimlik değişmez) |

`--degerlendir` alarm deposunu kullanmaz; 8F'nin değiştirdiği yolu son iki satır ölçer. 8F.2'nin düzelttiği durum (aynı
saniyede aynı metinli iki seri) bu verilerde hiç geçmiyor, bu yüzden alarm sayısı artmadı.

**Hız: ölçülebilir gerileme yok** (tohum 42, 1 M satır, dönüşümlü çalıştırma):

| Ölçüm | 8F öncesi | 8F sonrası |
|---|---|---|
| `--benchmark` uçtan uca, kanalsız (satır/sn) | 290 336 / 290 192 / 290 379 | 290 055 / 293 019 / 291 738 |
| + SQLite | 156 268 / 164 311 / 165 199 | 167 564 / 168 031 / 167 177 |
| + SQLite + ham depo | 82 836 / 84 485 / 85 053 | 85 068 / 85 046 / 85 083 |
| Tek seferlik tarama, ham depo açık (sn) | 12,9 / 12,7 / 12,6 | 12,5 / 12,5 / 12,6 |
| Tek seferlik tarama, ham depo kapalı (sn) | 6,7 / 6,8 / 6,8 | **11,3** / 6,7 / 6,6 |

- 11,3 sn'lik değer tekrarlanmadı: ayrıca 5'er dönüşümlü çalıştırmada yeni 6,64-6,71, eski 6,74-6,84 sn. Nedeni bilinmiyor.
- Faz 2'deki 315 014 satır/sn artık geçerli değil. Düşüş 8F'den değil (eski sürüm de ~290 k); 8.3'te kalıcı olay
  kimliğinin maliyeti ölçülmüştü. README ve özgeçmiş maddesi düzeltildi.

**Göç: yavaşladı, beklenen.** Tablo artık sürüm 1 dosyada da yeniden kuruluyor (8F.2). `goc_suresi`, 3 dönüşümlü çalıştırma,
yedek alma dahil, veritabanı başına bir kez:

| Alarm kaydı | Dosya | 8F öncesi | 8F sonrası |
|---:|---:|---:|---:|
| 1 000 | 0,3 MB | 0,04 sn | 0,04 sn |
| 100 000 | 33,1 MB | 0,17-0,18 sn | 0,51-0,55 sn |
| 1 000 000 | 332,5 MB | 1,4-2,0 sn | 5,0-5,1 sn |

Süre yalnızca sürüm 1 dosyayla ölçüldü. Doğruluk ayrıca eski sürümün taramayla yazdığı gerçek bir sürüm 2 dosyada denendi
(1 161 alarm, 1 M olay): yeni sürüm yedek aldı, zincir sağlam ve son hash aynı, aynı logu yeniden taramak alarm ya da olay
eklemedi.

**Açılışta öğrenme sınırı (8F.7):** son 20 saate yayılmış 5,25 M olaylı ham depo (1,9 GB), `hesap_giris` penceresi 24 saat
(sınıra ulaşmak için seçildi), `--takip` ile açılış, ikişer çalıştırma. Yeni sürüm en yeni 5 M olayı 16,2 ve 18,7 sn'de öğrendi,
tepe bellek 85-86 MB. Eski sürüm en eski 5 M olayı 16,4 ve 17,1 sn'de öğreniyordu, 85 MB. Doğru olayları seçmek süreyi belirgin
artırmadı. Bu sürede kaynaklar izlenmez; okuma kayıtlı konumdan sürer.

Ölçülmedi: gerçek trafik, canlı takibin üst sınırı, aynı depoya aynı anda yazan iki süreç, varsayılan dışı uygulama adında hız.

## Yavaş şifre tahmini (5 tohum, 2026-12-28)

Komut: `loggen --satir 1000000 --tohum <t> --json-cikti y.jsonl --json-yavas`, sonra `portfoy-guard --degerlendir-json`. 5 tohumun
toplamı. "Yalnız pencere": yavaş kural yok, eski kuralın penceresi 15 dk yerine 360 dk (basit çözüm, kıyas için).

| Saldırı (yakalanan / bölüm) | Önce | Yalnız pencere 360 dk | Yavaş kural |
|---|---:|---:|---:|
| Tek IP + dağıtık (hızlı) | 249 / 250 | 249 / 250 | 249 / 250 |
| Yavaş (4-10 dk) | 1 / 250 | 242 / 250 | **242 / 250** |
| Çok yavaş (15-45 dk) | 0 / 250 | 250 / 250 | **250 / 250** |
| Dağıtık yavaş (4-30 dk, her deneme başka IP) | 0 / 250 | 250 / 250 | **250 / 250** |
| Yavaş, hesabın sahibi arada giriyor | 0 / 250 | 116 / 250 | **250 / 250** |

| Masum (yanlış alarm / giriş) | Önce | Yalnız pencere 360 dk | Yavaş kural |
|---|---:|---:|---:|
| Eski şifreyi deneyen cihaz, sonra aynı IP'den giriş | 0 / 200 | 200 / 200 | **0 / 200** |
| Aynısı, yeni IP'den giriş | 0 / 50 | 50 / 50 | 50 / 50 |
| Bırakıp saatler sonra dönen, aynı IP | 0 / 200 | 186 / 200 | **0 / 200** |
| Aynısı, yeni IP | 0 / 50 | 49 / 50 | **0 / 50** |
| Saldırı sürerken giren hesap sahibi | 0 / 250 | 196 / 250 | **0 / 250** |
| `--json-zor` sütunları (hatasız, 1-2 yanlış, unutkan, NAT, aynı ad, ısrarcı) | 249 | 249 | 249 (sütun sütun aynı) |

- Kaçan 8 yavaş bölümün hepsinde, saldırı sürerken aynı hesaba başka bir bölüm başarılı girmiş ve geriye 5'ten az deneme kalmış.
- Ayar taraması (pencere 120-1440 dk, eşik 4-6): 360 dk ve üstünde sonuç eşikten neredeyse bağımsız; 180 dk'da çok yavaş saldırı
  235/250, 120 dk'da 16/250 (eşik 5). Masum sütunlar 120 dk eşik 6 dışında hep aynı. Ölçümden önce konan 360 dk / 5 kaldı.
- Eski cihazdan sonra yeni IP'den giriş, logda saldırıyla aynı görünür; ayrılamaz.
- **Senaryolar ve kural aynı kişiden, veri sentetik:** oranlar gerçek sitenin oranı değildir. 6 saate 5 deneme sığmayan saldırı,
  başarıya ulaşmayan tahmin ve kurbanla aynı IP'den gelen saldırı bu kuralla görünmez.
- Varsayılan öğrenme penceresi 6 saate çıktı: açılış yoğun sitede uzar (üst sınır ölçülmüştü: 5 M olay 16-19 sn). Hız etkisi ayrıca
  ölçülmedi; kural yalnızca giriş olaylarında çalışır, erişim logu satırlarında erken döner.

## Hesap üzerinden korelasyon (5 tohum, 2026-12-28)

Komut: `cargo test --test korelasyon -- --nocapture` (derlenmiş program, web logu + JSON log; tohum başına tür başına 20 bölüm).
Sayılan: bölümün BÜTÜN alarmları tek zincirde mi.

| Bölüm | Önce | Şimdi | İstenen |
|---|---:|---:|---:|
| A tarar ve dener, B girer | 0 / 100 | 100 / 100 | 100 |
| A dener, B girer ve SQL enjeksiyonu dener | 0 / 100 | 100 / 100 | 100 |
| Aynı hesap iki ayrı IP'den ele geçirilir | 0 / 100 | 100 / 100 | 100 |
| Masum: şifresini çok yanlış yazan kişi (tek alarm) | 0 / 100 | 0 / 100 | 0 |
| Masum: aynı ofisten iki ayrı kişi | 0 / 100 | 0 / 100 | 0 |
| İki ayrı olay, mağdur bildik ofisinden bir kez yanılmış | 0 / 100 | 0 / 100 | 0 |
| Aynısı, mağdur o ofisten daha önce girmemiş | 0 / 100 | **100 / 100** | 0 |

- İlk uygulamada "bildik ofis" satırı da 100/100 yanlış birleşiyordu; hesabın tanıdığı IP'ler bağ dışı bırakılınca 0 oldu.
- Bölümlerin IP ve hesapları ayrıktır (son üç satırdaki ortak IP dışında): rakam bağın çalıştığını gösterir, gerçek trafikte ne sıklıkta
  yanlış birleştiğini değil. Senaryolar ve kural aynı kişiden.
- Hesap bilgisi olmayan veri (Faz 5.3 komutu, 5 tohum × 1 M satır): `--degerlendir` raporu önceki sürümle birebir aynı.
