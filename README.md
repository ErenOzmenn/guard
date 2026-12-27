# portfoy-guard

Bir web uygulamasının (portföy yönetimi sitesi) yanında ayrı süreç olarak çalışan, Rust ile yazılmış,
**uygulama farkında** güvenlik izleme servisi. Erişim logunu, uygulamaların JSON güvenlik loglarını ve sitenin veritabanını (salt-okunur) izler,
şüpheli davranışta alarm üretir; alarmlar konsola, hash zincirli bir denetim kaydına, yerel bir panele ve
Telegram'a gider.

> **In short (EN):** An application-aware security monitor in Rust (~30k lines, 409 tests). It watches the
> HTTP access log and the site's database read-only, and detects brute force, distributed credential
> stuffing and password spraying, injection, scanning, session hijacking and IDOR enumeration. Alarms go to
> a tamper-evident (hash-chained, externally anchored) audit log, a local web panel and Telegram. On
> synthetic labelled data (5 seeds × 1M lines) the distributed-login detector raised a correctly typed,
> campaign-matched alarm for **50/50 credential stuffing episodes (population-level rule) and 38/50 password
> spraying episodes (36 of them via its slow single-source rule)**, which the per-IP brute-force rule missed
> entirely (0/100), with **0 false positives in 10M lines**, at **~290k log lines/s** end-to-end (3 runs, Ryzen 5 7500F). Synthetic
> results; real-traffic performance is unmeasured.

## Neden

Log tabanlı yaygın savunmalar çoğunlukla **IP başına** kurallarla çalışır ("bir IP 60 sn'de 5 kez hatalı
giriş yaptıysa"). Bu, tek kaynaktan gelen kaba kuvveti yakalar ama:

- yüzlerce IP'ye dağılmış, IP başına 1-2 deneme yapan **credential stuffing**'i,
- saatlere yayılmış **password spraying**'i,
- çalınmış bir **oturum çerezinin** başka makinede kullanılmasını,
- giriş yapmış bir kullanıcının **başkasının kayıtlarını ID ile denemesini (IDOR)**

görmez. portfoy-guard uygulamanın bağlamını kullanır: giriş ucunun **toplam** davranışı (popülasyon), oturum
kimliğinin özeti, sitenin hesap olayları. (fail2ban / CrowdSec / Wazuh gibi araçlarla nicel karşılaştırma
**yapılmadı**; fark yaklaşım düzeyinde anlatılmıştır.)

## Mimari

```mermaid
flowchart LR
  subgraph Kaynaklar
    LOG["nginx erişim logu<br/>(takip, logrotate)"]
    JSON["uygulama güvenlik logları<br/>(JSON, eşleme dosyasıyla)"]
    DB[("site.db<br/>salt-okunur")]
    TLS["TLS hedefleri<br/>--tls-denetle"]
  end
  LOG -- "satır → parser → Olay::Log" --> ISL
  JSON -- "satır → eşleme → ortak olay kaydı" --> ISL
  DB -- "SiteDbKaynagi → Olay::Hesap" --> ISL
  TLS -- "TlsKaynagi → Olay::Tls" --> ISL
  ISL["Isleyici<br/>beyaz liste → dedektörler"]
  ISL --> DED["brute force · popülasyon (dağıtık)<br/>injection · tarama (kurallar JSON)<br/>oturum (L5) · ID tarama · hesap riski · hesap girişi · TLS (L6)"]
  ISL -- "sırları ayıklanmış olay" --> HAM[("olaylar-ham.db<br/>30 gün / 2 GB")]
  HAM -. "dayanak olaylar, arama, vaka kanıtı" .-> K3
  DED -- Alarm + kanıt --> KAN
  subgraph KAN["Kanallar"]
    K1[konsol]
    K2[("olaylar.db<br/>hash zinciri")]
    K3["panel<br/>127.0.0.1, girişli, SSE"]
    K4[Telegram]
  end
  K2 -. "periyodik çapa" .-> CAPA[".capa dosyası /<br/>Telegram"]
  AYAR["ayarlar.json<br/>(panelden canlı)"] -. watch .-> ISL
```

- Her gözlem ortak bir `Olay` tipine dönüşür; yeni bir kaynak eklemek için yalnızca bir `Kaynak` yazmak yeter
  ([tasarim-olay.md](docs/tasarim-olay.md)).
- Ayar değişince yalnızca ayarı değişen dedektör yeniden kurulur; diğerlerinin hafızası korunur.
- Bellek: hesap, popülasyon, oturum ve ID tarama yapılarının **sayıca üst sınırı** var (sahte kullanıcı adı / IP /
  oturum yağmuruyla şişirilemez); log satırı okurken 64 KiB'ta kesilir, log ve Telegram kuyrukları sınırlıdır,
  brute force IP başına en çok 10 000 deneme, tarama IP başına en çok 10 000 adet 404 tutar. **Sayıca sınırı
  olmayan** (yalnızca zaman penceresiyle temizlenen) yapılar: brute force ve tarama dedektörlerinin izlediği IP
  sayısı ve "son alarm" haritaları. Pencere içinde çok sayıda farklı IP'den gelen trafik bunları pencere boyunca
  büyütebilir ([tehdit-modeli.md](docs/tehdit-modeli.md)).

## Neler tespit edilir

Ayrıntılı tablo (katman, MITRE ATT&CK v20.1 eşlemesi, ölçülen sonuç, sınırlar):
**[docs/tespit-katalogu.md](docs/tespit-katalogu.md)**

| Alarm türü | Örnek |
|---|---|
| `brute_force` | Bir kaynaktan 60 sn'de 5 hatalı giriş (IPv6'da /64 tek kaynak) |
| `dagitik_giris` | Çok IP'den az denemeli stuffing; tek IP'den yavaş ve ısrarlı deneme |
| `sql_injection`, `xss` | Yolda (iki kez URL-çözülmüş) saldırı kalıpları |
| `tarama`, `saldiri_araci`, `cok_404` | `/.env`, `/.git`, yedek dosyaları, sqlmap/nikto UA, 404 yağmuru |
| `oturum_ele_gecirme` | Aynı oturum farklı makine + tarayıcıdan; çıkıştan sonra yeniden kullanım |
| `id_tarama` | Kısa sürede çok sayıda farklı ve ardışık ID (IDOR) |
| `hesap_riski` | Hatalı girişler → yeni IP'den giriş → şifre değişikliği → olağan dışı büyük işlem |
| `hesap_giris` | Aynı uygulamada aynı hesapta, pencere içinde ≥ N başarısız girişten sonra başarılı giriş (T1110; hesap = uygulama + kullanıcı). Yavaş tahmin: 6 saatte ≥ 5 ayrı zamanda denemeden sonra hesabın tanımadığı IP'den giriş |
| `tls_sertifika` | Sertifika süresi dolmuş/doluyor, ad uyuşmuyor |
| `kaynak_sagligi` | Kaynak okunamıyor (dosya yok, izin yok, okuma hatası) ya da ayarlanan sürede (`log_sessizlik_dk`, JSON kaynağında `sessizlik_dk`) olay gelmedi; düzelince kapanır, panelde "Kaynak sağlığı" tablosu |
| `sigma` | Kullanıcının Sigma kuralları (web sunucusu alt kümesi; varsayılan kapalı) |

Her alarm bir **kanıt** listesi taşır ("hangi kural, hangi sayılar, hangi eşik"): panelde "Neden?",
`--acikla` ve replay çıktısında görünür.

**Korelasyon (Faz 5.3):** aynı kaynağın ya da aynı hesabın (saldırgan IP değiştirse de) farklı aşamalara yayılan alarmları (keşif → ilk erişim → kimlik
bilgisi erişimi → etki, aralarında en çok 60 dk) tek bir saldırı zincirinde gösterilir: panelde "Zincirler"
sekmesi, komut satırında `--korelasyon`. Sorgu anında hesaplanır, denetim kaydına yazmaz. Tasarım:
[docs/tasarim-korelasyon.md](docs/tasarim-korelasyon.md).

**Sigma alt kümesi (Faz 5.4):** `ayarlar.json`'da `"sigma": { "aktif": true, "kural_dizini": "kurallar/sigma" }` ile
kullanıcının Sigma kuralları (YAML) log satırlarına uygulanır: `category: webserver`, alan haritası + `and/or/not`,
`1 of`/`all of`, `contains/startswith/endswith/all/cased/re`, `*`/`?` jokerleri. Desteklenmeyen her öğe kuralı
nedeniyle reddeder (`--sigma-kontrol`); kapsam ve sınırlar [docs/tasarim-sigma.md](docs/tasarim-sigma.md).

## Kurulum

Gereksinim: Rust (stable, 2021 edition). Windows'ta geliştirildi; CI her push'ta
Ubuntu ve Windows'ta derleyip testleri çalıştırır.

```powershell
cargo build --release
```

Sırlar yalnızca `.env`'de (git'e girmez), örnek: `.env.example` (`TELEGRAM_BOT_TOKEN=`).

## Kullanım

```powershell
# İlk kurulum: panelin ilk yöneticisi (şifre terminale bir kez yazılır)
portfoy-guard --kullanici-ekle ayse --rol yonetici

# Servis + panel (http://127.0.0.1:8080)
portfoy-guard --panel

# Panelsiz canlı takip / bir logu bir kez tara (olaylar.db'ye yazar)
portfoy-guard --takip erisim.log
portfoy-guard erisim.log

# İnceleme modları: hiçbir kanala ve denetim kaydına yazmaz
portfoy-guard --tekrar-oynat eski.log --ozet ozet.json     # replay
portfoy-guard --acikla "erisim.log:8719"                    # bu satır neden alarm verdi?
portfoy-guard --hesap-acikla ayse --site-db site.db         # kullanıcının risk etkenleri
portfoy-guard --tls-denetle ornek.com:443                   # yalnızca kendi sunucuların
portfoy-guard --sigma-kontrol kurallar/sigma                # Sigma kuralları: yüklenen / reddedilen (nedeniyle)

# Denetim kaydı
portfoy-guard --dogrula        # alarm ve eylem zincirleri + çapalar (bozuksa çıkış kodu 1)
portfoy-guard --capa-yaz       # zincirin şu anki halini çapa dosyasına ekle
portfoy-guard --korelasyon     # son alarmlardan saldırı zincirleri (salt-okunur)

# Ölçüm
loggen --satir 1000000 --tohum 42 --turler hepsi --cikti uretilen/access.log
portfoy-guard --degerlendir uretilen/access.log uretilen/etiketler.csv
cargo build --release --features olcum && portfoy-guard --benchmark uretilen/access.log
```

**Paneldeki iş akışı:** alarm kuyruğu (sahipsiz, sonra seviye, sonra en uzun bekleyen) → üstlen ya da vakaya ekle →
vakada not, devretme, gerekçeyle kapatma. Vakaya eklenen alarmın dayanak olayları ayrıca kopyalanır: ham kayıt silinse de
kalır, vaka kapandıktan 365 gün sonra silinir (`vaka.kanit_saklama_gun`). "Olaylar" ekranı ham depoda zaman, IP,
kullanıcı, eylem ve sonuca göre arar (en çok 31 gün, 500 olay). "Kaynaklar" ekranı sessiz ve okunamayan kaynağı ayırır.

**Panel kullanıcıları:** iki rol var. `yonetici` her şeyi yapar; `analist` alarm ve vakaları inceler, ayar, kural ve kullanıcı
değiştiremez (yetki sunucuda denetlenir). Yönetici panelin Ayarlar ekranından kullanıcı ekler, siler, rolünü değiştirir ve
şifresini sıfırlar. Şifresini unutan yönetici için guard'ın bilgisayarında `--kullanici-sifirla AD`. Kullanıcılar ayar
dosyasının yanındaki `panel-kullanicilar.json`'da durur (yalnızca Argon2id özetleri).

**Canlı takipte geç gelen kaynaklar.** `--takip` ve `--panel`, açılışta erişilemeyen log dosyasını veya etkin site
veritabanını 5 saniyede bir yeniden dener. Kayıtlı konum varsa takip oradan sürer. Konum yoksa ilk denemede
bulunmayan erişim veya JSON logu geldiğinde baştan okunur; dosya geçmişiyle gelirse (geç bağlanan disk, geri
yüklenen log) izleme başlamadan 10 dakikadan eski olaylar depoya yazılır ama alarm üretmez. Var olan dosyada, izin hatası dahil, takip sondan
başlar. `--bastan` verilirse eski satırlar da işlenir. Site veritabanının ilk başarılı okuması geçmişi alarm
üretmeden öğretir.

**Eski tek şifreli kurulumdan geçiş:** bir şey yapmak gerekmez. İlk açılışta `panel-sifre.hash` aynı şifreyle `yonetici`
kullanıcısına taşınır; girişte kullanıcı adı olarak `yonetici` yazılır. Eski dosya silinmez, artık okunmaz (kullanıcı
dosyası silinirse yeniden kullanılır; geçişten sonra elle silinebilir). `--panel-sifresi-sifirla` kaldırıldı.

**Eylem kaydı:** giriş, çıkış, ayar, kullanıcı, alarm ve vaka işlemleri ile reddedilen istekler, kullanıcı adıyla `olaylar.db`'de
ayrı bir hash zincirine yazılır. Yönetici Ayarlar ekranında görür; `--dogrula` ve çapa bu zinciri de denetler. Ayar ya da
kullanıcı değişikliği, kaydı yazılamazsa yapılmaz.

Her çağrı tek bir komut çalıştırır: iki komut birlikte (`--dogrula --panel`) ya da komutun kullanmadığı bir
seçenek (`--acikla ... --db x.db`) açıklayıcı hata ve çıkış kodu 2 verir. `--dogrula`, `--capa-yaz` ve
`--korelasyon` veritabanını salt-okunur açar; dosya yoksa oluşturmaz, hata verir.

**Tek seferlik tarama** sonunda son olaylar yazılır, ardından ham depoya süre ve kota sınırları uygulanır.
Okunamayan kaynaklar özette adlarıyla listelenir. Guard diğer kaynakları taramayı sürdürür.
Saklama süresinden (varsayılan 30 gün) eski bir log taranırsa alarmlar kalır, dayanak olayları tarama biter bitmez
silinir; eski log incelemek için önce `ham_depo.saklama_gun` uzatılmalıdır.

| Çıkış kodu | Anlamı |
|---|---|
| 0 | Etkin kaynakların tümü okundu. Boş `kaynaklar.site_db` veya kapalı hesap analizi site veritabanını tarama dışında bırakır. |
| 1 | Erişim logu okunamadı veya tarama başlatılamadı. Erişim logu hatası varsa ek kaynaklar da eksik olsa sonuç 1 olur. |
| 2 | Komut satırı seçenekleri geçersiz. |
| 3 | Kısmi sonuç. Erişim logu okundu ancak en az bir JSON olay dosyası veya etkin site veritabanı okunamadı; ya da bulunan alarm veya dayanak olayları kaydedilemedi (kilitli veritabanı, dolu disk). |

**Kayıt yazılamazsa:** `olaylar.db` yazılamıyorken guard alarmı bekletir ve yeni satır okumaz; düzelince kaldığı yerden sürer.
Yalnızca ham depo yazılamıyorsa tespit sürer, olaylar bellekte bekler (en çok 20.000). İkisi de Kaynaklar ekranında görünür.
Tek seferlik tarama birkaç denemeden sonra 3 koduyla biter; yeniden taramak eksiği tamamlar.

Ayarlar `ayarlar.json`'da tutulur. Dosya yoksa varsayılanlar kullanılır. Panel kaydederken her değeri doğrular.
Panel portu, ham depoyu açma veya kapama, depo yolu ve JSON kaynakları guard yeniden başlatılınca değişir.
Kaynaklar ekranı bekleyen değişiklikleri gösterir. Saklama süresi, kota ve ek sır parametreleri hemen uygulanır.
Tarama kuralları `kurallar/varsayilan.json` biçiminde bir dosyayla derlemeden genişletilebilir.

## Demo

Yanındaki `../portfoy-demo` (axum + SQLite) test hedefidir; oturum kimliğinin yalnızca özetini loglar.

```powershell
# 1) Demo siteyi ayrı bir klasörde, ayrı portta başlat (kendi demo verine dokunmaz)
$env:PORTFOY_DEMO_PORT = "3100"; portfoy-demo

# 2) Saldırı simülatörü (yalnızca http://127.0.0.1 kabul eder)
saldiri_sim brute    --hedef http://127.0.0.1:3100
saldiri_sim stuffing --hedef http://127.0.0.1:3100 --sure 600
$env:SIM_SIFRE = "<README'deki demo şifresi>"; saldiri_sim oturum --hedef http://127.0.0.1:3100

# 3) Guard'ın gördüğü
portfoy-guard --tekrar-oynat logs/access.log
```

Demo sitede gerçek HTTP ile alınan sonuçlar: [olcumler.md](docs/olcumler.md) ("Faz 1", "Faz 3").

### İki analist, bir vaka (Faz 8 pilotu)

Demo site ve ikinci bir bağımsız uygulama ([ornekler/ikinci-uygulama](ornekler/ikinci-uygulama), PowerShell) çalışırken,
iki ayrı tarayıcı oturumuyla oynatıldı. İkinci uygulama guard'a yalnızca bir eşleme dosyasıyla bağlı
([kaynaklar/ornek-uygulama.json](kaynaklar/ornek-uygulama.json)).

1. İkinci uygulamada `admin` hesabına 5 yanlış şifre, ardından doğru şifre. Alarm Ayşe'nin açık ekranına sayfa
   yenilenmeden düştü. Ayrıntıda kural ve dayandığı altı olay var; aynı IP'nin kayıtları yalnızca "ilişkili olabilir".

   ![Alarm kuyruğu ve alarm ayrıntısı](docs/ekran/1-alarm-ayrintisi.png)

2. Ayşe alarmı vakaya aldı, not bıraktı. Ali vakayı açtı: not, kanıt olayları ve "Devral" düğmesi.

   ![Ali'nin gördüğü vaka](docs/ekran/2-vaka-devir.png)

3. Ali gerekçesini yazıp kapattı. Kimin ne yaptığı geçmişte ve hash zincirli eylem kaydında.

   ![Kapatılmış vaka](docs/ekran/3-vaka-kapali.png)

4. Kaynakların ve ham deponun durumu:

   ![Kaynak sağlığı](docs/ekran/4-kaynaklar.png)

Aynı senaryonun otomatik hali `tests/kabul.rs`: yeniden başlatma, kesinti, sır taraması ve kotayla silme dahil, derlenmiş
programla çalışır.

## Ölçümler

Hepsi komut, tohum ve makine bilgisiyle tekrarlanabilir: [docs/olcumler.md](docs/olcumler.md),
[docs/kiyas.md](docs/kiyas.md). **Sentetik veri; gerçek trafikteki başarımı göstermez.**

| | Sonuç |
|---|---|
| Credential stuffing (5 tohum, 50 bölüm) | per-IP brute force **0/50**; + `dagitik_giris` **50/50** (hepsi popülasyon kuralıyla) |
| Password spraying (50 bölüm) | per-IP brute force **0/50**; + `dagitik_giris` **38/50** (36'sı yavaş tek-IP kuralıyla, 5'i popülasyon kuralıyla; herhangi bir alarmla fark edilen 40/50) |
| `hesap_giris` (JSON loglar, 5 tohum, 250 bölüm) | tek ve dağıtık IP'den tahmin: **249/250**; aralar 4-10 dk olan **yavaş tahmin: 242/250** (yavaş kuraldan önce 1/250); saatlere yayılan, dağıtık yavaş ve sahibi arada giren saldırı: 750/750 |
| `hesap_giris` yanlış alarm | şifresini 5-9 kez yanlış yazan gerçek kullanıcı: 244/250 (log bu ikisini ayıramaz, karar analistin); eski şifreyi deneyip duran cihazdan sonra yeni IP'den giren kullanıcı: 50/50, tanıdık IP'den giren: 0/200; iki uygulamada aynı hesap adı: 0/250 |
| `dagitik_giris` yanlış pozitif | **0** / 10 M satır (5 M dağıtık saldırılı + 5 M saldırısız) |
| İlk alarm gecikmesi (ortanca) | stuffing 137-181 sn, spray 17-25 dk |
| Korelasyon: çok aşamalı saldırı (5 tohum, 250 bölüm) | **250/250** bölümün en az iki aşaması tek zincirde; zincirlerin 245/252'si tek bir saldırıya ait (7 karışık zincirin hepsi iki saldırının aynı IP'yi paylaşması), normal trafik alarmı içeren zincir 0 |
| Korelasyon: IP değiştiren saldırı (5 tohum, 300 bölüm, kendi senaryomuz) | bütün alarmları tek zincirde: **300/300** (hesap bağından önce 0/300); aynı ofisten iki ilgisiz kullanıcı 0/100 birleşti. Mağdur daha önce girmediği ortak ağdan yanılmışsa ilgisiz alarm da bağlanır: 100/100 |
| Sigma: 4 örnek kural (5 tohum, Faz 1 verisi) | ilgili bölümler 50/50, YP **0**; maliyet ≈ +1,4 µs/satır (uçtan uca ~310 000 → ~214 000 satır/sn) |
| Hız (uçtan uca, 7 dedektör, kanalsız) | ~290 000 satır/sn (3 çalıştırma, Ryzen 5 7500F, 2026-12-27) |
| Hız (+ SQLite denetim kaydı) | ~167 000 satır/sn |
| Hız (+ SQLite + ham olay deposu) | ~85 000 satır/sn (3 çalıştırma; makine meşgulken 61 000'e kadar düştü; günde 100 000 istek ≈ 38 MB ham kayıt) |
| SQLi precision | 0.82-0.85 (masum `sleep (...)` aramaları; bilinen zayıflık) |

Yakalama, "tür ve kampanya uyumlu" ölçüdür: alarm türü bölümün türüne uyar ve dağıtık bir alarm en çok bir
saldırı bölümüne sayılır. Daha gevşek "fark edildi" ölçüsü (herhangi bir alarm, zamanı örtüşen her bölüme)
ayrıca raporlanır; tanımlar [docs/kiyas.md](docs/kiyas.md)'de.

![Tespit oranı](docs/kiyas.svg)

## Sınırlar

- Değerlendirme **döngüsel**: saldırı üreteci dedektörleri bilen kişi tarafından yazıldı. Bunu azaltmak için
  eşikler yalnızca bir tohumda ayarlandı ve hiç bakılmamış tohumlar ayrıca raporlandı; yine de gerçek trafik
  ölçümü yerine geçmez.
- Sentetik normal trafikte dağıtık saldırıya benzeyen zor durumlar (toplu şifre unutma, kampanya) yalnızca
  birim testlerinde var; **YP=0 gerçek trafik için bir iddia değildir**.
- Log'da kullanıcı adı yok: çok düşük hızlı spraying ayırt edilemez.
- İstek gövdesi (POST) görülmez; L3/L4 (port tarama) kapsam dışı.
- Oturum dedektörü log'da oturum özeti alanı gerektirir; yanlış pozitif oranı ölçülmedi.
- Hash çapası ancak saldırganın yazamadığı bir yerde saklanırsa koruma sağlar.
- Kalıcı alarm kanıtı ("neden bu alarm") zincir DIŞI bir tabloda: silme/değiştirme tetikleyicileri var ama hash
  zinciri korumaz; dosyaya yazabilen biri değiştirirse `--dogrula` görmez. Delil niteliğindeki özet zincirdeki
  açıklamadadır.
- Alarm metninde URL'nin sorgu değerleri ve token benzeri yol parçaları `***` olur; kural dışı bir yerde duran sır
  (ör. kullanıcı adı alanı) maskelenmez. Maskelemeden önce kaydedilmiş alarmlar değiştirilmedi (zincir korunur).
- `olaylar.db` yazılamadığı sürece guard yeni saldırıları görmez (alarm kaybetmemek için bilerek). Bu sırada süreç ölürse log
  alarmları yeniden üretilir, site veritabanı ve kaynak sağlığı alarmları kaybolur.
- Bellek: yukarıdaki "Mimari" notundaki sayıca sınırsız yapılar (brute force ve tarama dedektörlerinin IP sayısı).
- Sigma: yalnızca web sunucusu alt kümesi; değerler log'da yazıldığı haliyle (URL çözümü yok) karşılaştırılır;
  ölçüm döngüsel (örnek kurallar ve üreteç aynı kişiden), SigmaHQ kurallarıyla uyumluluk ölçülmedi.
- Korelasyon IP ve hesap üzerinden bağlar. Hesap yalnızca `hesap_giris` ve `hesap_riski` alarmlarında bilinir; taramayı hiç
  deneme yapmadığı bir IP'den yapan saldırganın zinciri kopar. Paylaşılan IP (NAT) ya da ortak hesap farklı kişileri tek
  zincirde gösterebilir.
- `hesap_giris` şifresini eşik kadar yanlış yazan gerçek kullanıcıda da alarm verir (yukarıdaki tablo). "Hesap ele
  geçirildi" demez, "bak" der. 6 saate 5 deneme sığmayacak kadar yavaş, başarıya ulaşmayan ya da hesabın tanıdığı IP'den
  gelen (aynı ağ) tahmini görmez. Tanıdık IP listesi bellekte: yeniden başlatma en çok öğrenme penceresini geri getirir.
- Vaka kanıtı ve üstlenme tabloları hash zincirinin dışında; zincirde yapılan işlemin kaydı var.
- Yeni bağlanan bir kaynağın ilk satırları okunup konum yazılmadan (en çok 2 sn) süreç ölürse o satırlar yeniden
  okunmayabilir. Kayıtlı konum yoksa açılışta var olan dosyanın sonundan başlanır.
- Otomatik engelleme yok (bilinçli: yalnızca alarm).
- Ayrıntı: [tehdit-modeli.md](docs/tehdit-modeli.md), [tespit-katalogu.md](docs/tespit-katalogu.md).

## Tasarım kararları ve dersler

Kararların tamamı tarihleriyle [docs/gunluk.md](docs/gunluk.md)'de. Mülakatta anlatmaya değer olanlar:

1. **IP başına değil, popülasyon düzeyinde düşünmek.** Dağıtık stuffing'i yakalayan, tek tek IP'lere değil giriş
   ucunun toplamına bakmaktı: başarısız giriş sayısı (IP başına en çok 2 sayılarak), farklı IP sayısı, yeni IP
   oranı, yeni IP'lerin başarı oranı ve öğrenilen bir baz çizgi.
2. **Ölçüm tasarımı düzeltti.** İlk popülasyon dedektörü 10 stuffing bölümünün yalnızca 2'sini yakaladı. Ölçüm dört
   kusur gösterdi: başarı oranını bütün girişler üzerinden hesaplamak (gündüz kapı hep kapalıydı), tek IP'nin
   çok denemesinin "dağıtık" sayılması, alarm yağmuru ve **baz çizgi zehirlenmesi** (yavaş süren kampanya alarmdan
   10 dk sonra "normal" diye öğreniliyordu). Her biri önce kırmızı testle yakalandı.
3. **Kontrol setini korumak.** Eşikler yalnızca bir tohumda ayarlandı. Bir hata kontrol setinde bulununca, o
   set artık "görülmemiş" sayılmadı ve hiç bakılmamış iki yeni tohum ayrıca raporlandı.
4. **Değerlendirme yöntemi de bir tasarım konusu.** Tek kaynağı olmayan bir alarmı tetikleyen satır, kampanyanın
   değil o an gelen normal bir kullanıcının satırı olabilir; bu alarmlar zamana göre eşlendi.
5. **En tehlikeli durumu kural dışı bırakmamak.** IDOR'da yalnızca "çok 403/404" kuralı, sitenin gerçekten açık
   olduğu (200 döndüğü) durumu kaçırırdı; ardışık ID kuralı eklendi.
6. **Gözcünün kendisi de hedef.** Kendi kodumuzu saldırgan gözüyle inceleme bir Yüksek (sahte kullanıcı adlarıyla
   sınırsız bellek) ve beş Orta bulgu çıkardı (giriş kilidinde yarış durumu, terminal kaçış dizisi, bozuk satırla
   izlemenin durması, hash'i silinen kaydın yeniden mühürlenmesi...). Hepsi testle kapatıldı.
7. **Hash zinciri tek başına yetmez.** Dosyaya yazabilen biri zinciri sondan kısaltabilir ya da yeniden
   hesaplayabilir; zincirin durumu dışarıya çapalandı.
8. **Ölçümde dürüstlük.** Recall'un 1.000 çıkması başarı değil döngüsellikti; bir ara eski binary ile alınan kıyas
   fark edilip baştan alındı; hız kaybı (%13) nedeniyle birlikte yazıldı.
9. **"Fark edildi" ile "doğru yakalandı" aynı şey değil.** Harici bir inceleme (Faz 7) ölçütü sorguladı: bir dağıtık
   alarm zamanı örtüşen her bölüme yazılıyordu ve tür farkı önemsenmiyordu. Ölçüler ayrılınca spray 40/50'den
   38/50'ye indi ve spray'i asıl yakalayanın popülasyon kuralı değil kaynak başına çalışan "yavaş tek-IP" kuralı
   olduğu görüldü; özgeçmiş rakamı 90/100'den 88/100'e düzeltildi.
10. **Aynı girdi, aynı tespit yolu.** Değerlendirme dedektörleri doğrudan çağırıp beyaz listeyi atlıyordu; replay ile
    farklı sonuç veriyordu. Artık servis, replay ve değerlendirme tek yoldan (`Isleyici`) geçiyor ve bunu bir test
    karşılaştırıyor.
11. **Doğrulayıcı doğruladığı şeyi değiştirmemeli.** `--dogrula` yanlış yolda boş bir veritabanı oluşturup "SAĞLAM: 0
    kayıt" diyordu; artık salt-okunur. UNIQUE anahtarı değiştiren göç ise yedekli ve tek işlemde, yarıda kesilince
    eski dosyayı bozmadığı testli.
12. **Güvenlik aracı da sır sızdırabilir.** Alarm metni URL'deki token'ı silinemez kayda ve telefona taşıyordu.
    Tespit maskesiz yolda kalıp yalnızca gösterilen metin maskelendi; test, sızıntının küçük harfe çevrilmiş halini
    de arıyor (büyük/küçük harf duyarlı bir test sızıntıyı kaçırırdı).

13. **Canlı demo, yeşil testlerin görmediğini buldu.** Alarmı tetikleyen olay ham depoya en çok 2 saniye gecikmeyle
    yazılıyordu. Test her adımda yazmanın bitmesini beklediği için yeşildi; gerçek hızda çalışan analistin vakasına ise
    en önemli kanıt satırı girmiyordu. Artık alarm varsa olaylar beklemeden yazılıyor ve bunu ayrı bir test denetliyor.

## Proje yapısı

```
src/
  main.rs, config.rs          giriş noktası, komut satırı (tek komut enum'u)
  olay.rs, isleyici.rs        ortak olay tipi, kaynaklar, tek işleme yolu
  detectors/                  bruteforce, populasyon, injection, tarama, oturum, id_tarama, hesap
  kurallar.rs                 tarama kuralları (JSON); kurallar/sigma/ örnek Sigma kuralları
  maske.rs                    alarm metninde URL değerlerini maskeleme
  satir.rs, takip.rs          okurken sınırlı satır okuma, canlı log takibi (dosya kimliğiyle değişim tespiti)
  storage.rs, capa.rs         hash zincirli denetim kaydı, kalıcı kanıt, çapa
  denetim.rs                  salt-okunur zincir/çapa doğrulaması (CLI ve panel ortak)
  eylem.rs                    analist eylemlerinin hash zincirli kaydı
  kuyruk.rs, vaka.rs          alarm kuyruğu ve üstlenme, vaka yönetimi ve vaka kanıtı
  ham_depo.rs                 ham olay deposu ve olay araması
  korelasyon.rs               alarmlardan saldırı zincirleri (keşif → ... → etki)
  sigma.rs                    Sigma kural alt kümesi (YAML okuma, joker, koşul ayrıştırıcı)
  panel.rs, giris.rs          yerel panel, kullanıcılar ve roller
  telegram.rs, tls.rs         Telegram kanalı, TLS denetçisi
  olcum.rs, tekrar.rs, acikla.rs   benchmark/değerlendirme, replay, explain
  bin/loggen.rs, bin/saldiri_sim.rs   etiketli log üreteci, yerel saldırı simülatörü
static/                       panel arayüzü (HTML, CSS, js/ altında ES modülleri; ikiliye gömülür)
docs/                         tasarım, ölçümler, inceleme, tehdit modeli, katalog, günlük
tests/cli.rs                  derlenmiş ikiliyle komut satırı testleri (geçici dizinde)
tests/kabul.rs                iki uygulama ve iki analistle uçtan uca kabul senaryosu
tests/depo_temizligi.rs       Git sızıntı denetimi: veri, sır ya da tanınmayan dosya türü kırmızı
scripts/kontrol.ps1           fmt, clippy -D warnings, test (Git sızıntı denetimi dahil), cargo audit, cargo deny
```

## Güvenlik ve lisans

- Açık bildirme: [SECURITY.md](SECURITY.md).
- Lisans: [MIT](LICENSE).
