# Tasarım: ortak olay şeması, dayanak olaylar ve ham olay deposu (Faz 8.1)

Tarih: 2026-11-30. Görevler: [GOREVLER_FAZ8.md](../GOREVLER_FAZ8.md) 8A ve 8.12. Olay değerleri:
[olay-sozlugu.md](olay-sozlugu.md).

## Bugünkü durum

- Olaylar kaynağa özel yapılar: `LogKaydi` (web logu), `HesapOlayi` (site DB), `TlsGozlemi`. İşleyici bunları
  `Olay<'a>` enum'u (referans) olarak dedektörlere verir (Faz 4.1).
- Olayın kalıcı bir kimliği yok; ham olay saklanmıyor. Alarm yalnızca `tur, ip, zaman, aciklama, kanit` taşıyor.
- Tekrar anahtarı `UNIQUE (tur, ip, zaman, aciklama)` (7.5); hash zinciri bu dört alan üzerinden.
- Canlı takip konum tutmaz: açılışta dosyanın sonundan başlar (`--bastan` hariç). Yeniden başlatmada aradaki
  satırlar kaçar, dedektör durumu sıfırlanır.

## Kararlar

### D1. Şema adları: Türkçe yapı, ECS karşılıklı

Rust yapısında ve ham depoda alan adları projenin dilinde (Türkçe) kalır; her alanın **ECS** (Elastic Common
Schema) karşılığı aşağıdaki tabloda yazılıdır. Dışa aktarma (sonraki aşama) bu tabloyla ECS adlarına çevrilir.

Neden ECS, OCSF değil:
- Sigma'nın alan eşlemeleri (taksonomi ve yaygın arka uçlar) ECS'e yakın düz alan adları kullanır; tek bir
  eşleme tablosu yeter.
- OCSF olay sınıfı + nesne yapısıyla daha ağır; 1-3 kişilik ekip ölçeğinde fazladan karmaşıklık.
- İkisi de ileride dışa aktarma biçimi olarak eklenebilir; iç yapıyı bağlamaz.

### D2. `OlayKaydi`: ortak alanlar + kaynağa özel gövde

```text
OlayKaydi {
  kimlik:    OlayKimligi (u128, deterministik; D3)
  kaynak:    String   // toplayıcı adı: "erisim_logu", "site_db", "tls", "json:<ad>"
  uygulama:  String   // izlenen uygulama: web logu ve site DB için ayardan (varsayılan "site")
  zaman:     DateTime<FixedOffset>
  kategori:  Kategori // web, kimlik_dogrulama, yetkilendirme, oturum, hesap_yonetimi, islem, tls
  eylem:     String   // sözlükten (ör. authn_login_fail, http_istek)
  sonuc:     Sonuc    // basarili | basarisiz | bilinmiyor
  kaynak_ip: Option<String>
  kullanici: Option<String>
  makine:    Option<String>
  govde:     OlayGovdesi  // Log(LogKaydi) | Hesap(HesapOlayi) | Tls(TlsGozlemi) | Json(izinli alanlar)
}
```

- **Dedektörler değişmez:** `OlayKaydi::olay()` bugünkü `Olay<'_>` görünümünü gövdeden üretir; mevcut 10 dedektör
  aynı girdiyi görür. Yeni dedektörler (8.11) ortak alanları kullanır.
- `govde`, kaynağın **ayrıştırılmış** alanlarını taşır, ham satırı değil (D8: izin listesi doğal olarak uygulanır).

| Alan | ECS karşılığı | Web logu | Site DB | TLS | JSON |
|---|---|---|---|---|---|
| zaman | `@timestamp` | log zamanı | kayıt zamanı | gözlem zamanı | eşlemedeki alan |
| kaynak | `event.module` | `erisim_logu` | `site_db` | `tls` | `json:<ad>` |
| uygulama | `service.name` | ayar | ayar | hedef | eşleme |
| kategori | `event.category` | web | kimlik_dogrulama / hesap_yonetimi / islem | tls | eşleme |
| eylem | `event.action` | http_istek | sözlük | tls_gozlem | eşleme |
| sonuc | `event.outcome` | durum < 400 → başarılı, 401/403 → başarısız, diğer → bilinmiyor | olaya göre | hata var mı | eşleme |
| kaynak_ip | `source.ip` | ip | ip | - | eşleme |
| kullanici | `user.name` | - | kullanıcı | - | eşleme |
| makine | `host.name` | - | - | hedef | eşleme |
| (gövde) metot, yol, durum, UA | `http.request.method`, `url.original`, `http.response.status_code`, `user_agent.original` | var | - | - | eşleme |

### D3. Deterministik olay kimliği

`OlayKimligi` (u128; gösterimde 32 hex) = **üst 48 bit olay zamanı (UTC ms) + alt 80 bit `SHA-256(kaynak ‖ 0x00 ‖
konum_anahtari)`**. Zaman öneki 8.4 ölçümüyle eklendi: tamamen rastgele kimliğin UNIQUE indeksine ekleme, ham
depo yazımını ~20 kat yavaşlatıyordu (7 000 satır/sn); zaman önekli kimlikle eklemeler indeksin sonuna yapılır
(79 000 satır/sn). Yeniden okunan olayın zamanı ve konumu aynıdır, kimlik deterministik kalır.

| Kaynak | Konum anahtarı |
|---|---|
| Dosya (web logu, JSON) | `dosya:<parmak izi>:<satır başının bayt konumu>` |
| Bellekteki satırlar (`--degerlendir`, testler) | `satir:<satır numarası>` |
| Site DB | `db:<tablo>:<satır id>` |
| TLS | `tls:<hedef>:<zaman>` |

- **Uygulama (8F.3):** aynı ham depoya birden çok uygulama yazabilir. Erişim logu ve site DB'de `kaynak` girdisi, uygulama adı
  varsayılan `site` değilse `<kaynak>:<uygulama>` olur; varsayılan adda kimlikler önceki sürümlerle birebir aynıdır. JSON
  kaynağının adı (`json:<uygulama>`) ve TLS konumu (hedef) bunu zaten taşır. Olayın `kaynak` alanı değişmez. Sınır: adı
  `site` olmayan kurulumda ya da ad değişince kimlikler de değişir; eski satırlar `--bastan` ya da tek seferlik taramayla
  yeniden okunursa olayları ve alarmları ikinci kez yazılır.
- **Dosya parmak izi:** dosyanın ilk 1 KiB'ının SHA-256'sı (ilk satır dahil; dosya 1 KiB'tan kısaysa o anki
  içerik ve uzunluk, dosya büyüyünce parmak izi değişmesin diye "ilk tam satıra kadar, en çok 1 KiB"). Windows'ta
  `same-file` dosya numarasını dışarı vermediği için kalıcı ve platformdan bağımsız kimlik budur. Sınır: ilk
  satırı aynı olan iki dosya aynı parmak izini alır (combined logda ilk satır zaman damgası taşır; kabul
  edilebilir). "Kopyala-kes" (copytruncate) rotasyonunda dosya baştan yazıldığında yeni ilk satır yeni parmak izi
  verir.
- **Neden içerik özeti değil:** aynı saniyede aynı IP'den aynı istek (iki ayrı hatalı giriş) iki ayrı olaydır;
  içerik özeti onları birleştirirdi (kaba kuvvet eksik sayılırdı). Konum benzersizdir.
- Aynı satır yeniden okunduğunda (yeniden başlatma, replay) aynı kimliği alır: ham depoya yazma ve alarm tekrar
  anahtarı bunun üstüne kurulur (D5, D9).

### D4. Uygulama ve hesap anahtarı

Hesap varlığı her zaman **(uygulama, kullanıcı)** çiftidir; iki uygulamadaki `admin` iki ayrı varlıktır. Web logu
ve site DB için uygulama adı ayardan (`kaynaklar.uygulama`, varsayılan `site`); JSON kaynağında eşleme dosyasında
zorunlu.

### D5. Zengin alarm, parmak izi ve dayanak olaylar

Alarma eklenen alanlar:

| Alan | Açıklama |
|---|---|
| `seviye` | bilgi / düşük / orta / yüksek / kritik; dedektör varsayılanı tespit kataloğundan, Sigma'da `level` |
| `kural` | kural kimliği: yerleşik dedektörde `guard:<tür>[:<alt kural>]`, Sigma'da `sigma:<id ya da dosya>` |
| `teknik` | ATT&CK teknik kimliği (ör. `T1110.001`); Sigma'da `tags` içindeki `attack.tXXXX` |
| `varliklar` | `{ ip, hesap: (uygulama, kullanıcı), makine }` (olanlar); `hesap_giris`te ek `ipler`: denemelerin geldiği, hesabın tanımadığı IP'ler (en çok 20) |
| `dayanak` | olay kimlikleri; **ilk eleman her zaman tetikleyen olay**; toplu alarmda penceredeki son en çok 50 |
| `dayanak_toplam` | toplu alarmda pencerede sayılan toplam olay |
| `parmak_izi` | `SHA-256(kural ‖ tetikleyen olay kimliği)` ilk 16 bayt |

- **Tekrar anahtarı:** yeni kayıtlarda `parmak_izi` (UNIQUE kısmi indeks, `WHERE parmak_izi IS NOT NULL`). Aynı
  satırdan aynı kural iki kez alarm üretemez; yeniden işleme (D9) tekrar alarm yazmaz. Eski `(tur, ip, zaman,
  aciklama)` anahtarı 8F.2'den beri yalnızca parmak izsiz kayıtlarda geçerli (kısmi indeks); tablo kısıtıyken aynı
  saniyedeki iki ayrı seriden birini düşürüyordu. Parmak izli alarm, eski sürümün parmak izsiz kaydıyla da bu dört alandan
  karşılaştırılır. Sınır: olay kimliği dosyanın parmak izine ve konumuna bağlıdır; aynı log başı kesilmiş ya da
  birleştirilmiş başka bir dosya olarak taranırsa alarmlar yeniden yazılır.
- **Dayanak takibi:** tetikleyen olayı işleyici kendisi ekler (dedektör değişikliği gerekmez). Toplu
  dedektörler (brute force, tarama/çok 404, popülasyon, ID tarama, oturum, hesap) penceredeki olayların
  kimliklerini mevcut kuyruklarının yanında tutar (u128, kuyruk sınırları aynı); alarmda son 50'yi verir.
- Dayanak olay kimlikleri ham depoya işaret eder; ham kayıt süre/kota ile silinmişse ayrıntı ekranı "kayıt
  saklama süresi dolmuş" der (kimlik ve zincir yine kanıttır). Vakaya alınan kanıt ayrı saklanır (8.18).

### D6. Denetim zinciri sürüm 2

- `alarmlar` tablosuna sütunlar eklenir (`ALTER TABLE ADD COLUMN`, tablo yeniden kurulmaz): `surum` (varsayılan
  1), `seviye`, `kural`, `teknik`, `varliklar` (JSON), `dayanak` (JSON), `dayanak_toplam`, `parmak_izi`.
- **v1 kayıtları** eski formülle doğrulanır: `SHA-256(onceki, tur, ip, zaman, aciklama)`.
- **v2 kayıtları:** `SHA-256(onceki, "v2", tur, ip, zaman, aciklama, seviye, kural, teknik, varliklar, dayanak,
  dayanak_toplam, parmak_izi)` (alanlar mevcut `kayit_hash` gibi uzunluk önekli birleştirilir). Dayanak
  listesinin kurcalanması zincirde görünür.
- Kanıt metni zincir dışında kalır (7.9 kararı değişmez).
- `alarmlar_degistirilemez` tetikleyicisi yeni sütunları da kapsayacak şekilde yeniden kurulur.
- Göç 7.5'in kalıbıyla: `VACUUM INTO` yedeği → `BEGIN IMMEDIATE` → kilit altında yeniden kontrol → sütunlar,
  indeks, tetikleyici → commit. Salt-okunur açılış (`--dogrula`, `--capa-yaz`, `--korelasyon`) göç etmez; v1-only
  dosyayı da doğrular.
- Analist eylemleri (8.15) ayrı bir zincir tablosunda: `eylemler` (alarmlarla karışmasın); not metinleri
  `eylem_notlari`'nda, özetleri zincirde. Çapa, `--dogrula` ve panel iki zinciri de kapsar.

### D7. Ham olay deposu

- Ayrı dosya: varsayılan `<olay db adı>-ham.db` (ör. `olaylar-ham.db`), yol ayardan. Denetim zincirinden ayrı
  (kişisel veri ve boyut farklı; silme serbest, zincirde silme yok).
- **Varsayılan açık.** Dayanak olaylar ve 8.12 toparlanması ona bağlı. Kapalıyken: alarm ayrıntısında "ham depo
  kapalı", açılışta durum kurma yapılmaz ve bu bildirilir.
- Tablo (8.4 uygulaması): `olaylar(id INTEGER PRIMARY KEY, kimlik TEXT UNIQUE, ms, zaman, kaynak, uygulama, kategori, eylem, sonuc,
  kaynak_ip, kullanici, makine, ayrinti JSON)`; satırlar ekleme sırasıyla (kota silmesi bitişik sayfaları boşaltır),
  tek ek indeks `ms`. **IP ve hesap indeksi yok:** rastgele sıralı indeksler yazmayı belirgin yavaşlatıyor
  (ölçüldü); bir varlığın son kayıtları zaman aralığıyla daraltılarak aranır. Gün bölümü sütunu yerine `ms`.
- Dosya WAL + `synchronous=NORMAL` (denetim kaydı değil; elektrik kesintisinde son işlem kaybolabilir, D9'a göre
  yeniden işlenir), önbellek 64 MB.
- Yazma `INSERT OR IGNORE` (kimlik deterministik → yeniden işleme idempotent), toplu ve sınırlı kuyrukla.
- **Saklama:** "30 gün ya da 2 GB, hangisine önce ulaşılırsa". Süre: `gun < bugün - 30` silinir. Kota: dosya
  boyutu sınırı aşınca en eski günden başlayarak silinir. Veritabanı oluşturulurken `auto_vacuum = INCREMENTAL`
  ayarlanır, silmeden sonra `incremental_vacuum` ile dosya küçülür (ayar tablo oluşturulmadan önce yapılmalı;
  mevcut dosyada değiştirmek tam `VACUUM` ister).
- Durum sorgusu: boyut, en eski kayıt, **gerçekte kalan gün sayısı**.

### D8. Sır ayıklama (K1b) nerede

- `OlayKaydi` kurulurken (kaynağa en yakın yerde) `yol` ve `user_agent` gibi metin alanları ayıklanır: sır adlı
  sorgu parametreleri ve token benzeri değerler/yol bölümleri `***`. Ham depoya ve kanıta ayıklanmış hali gider;
  **dedektörler ayıklanmamış değeri görür** (tespit kalitesi değişmez, 7.3'teki gibi).
- Ham satır hiçbir yere yazılmaz; `LogKaydi`'nda olmayan alanlar (ör. referer) depoya zaten girmez. 8.3'teki
  "referer" test maddesi bu yüzden "satırdaki referer depoda yok" biçiminde sınanır.
- Gösterim katmanı (`maske::yol_ozeti`: bütün sorgu değerleri) değişmez; alarm ayrıntısı ve vaka da onu kullanır.
- Ayrıştırma uyarıları bugün yalnızca hata türünü ve (durum kodu / zaman alanı gibi) kısa değeri basıyor, satırın
  tamamını basmıyor; bu korunur ve test edilir.

### D9. Kalıcılık sırası ve yeniden başlatma (8.12)

Sıra (her toplu iş için):

1. Satırlar işlenir; alarmlar **eşzamanlı** olarak `olaylar.db`'ye yazılır (bugünkü `OlayDeposu` kanalı zaten
   eşzamanlı).
2. Aynı toplu işin ham olayları ve kaynağın yeni konumu (`kaynak_konumlari(kaynak, parmak_izi, bayt)`) **ham
   depoda tek işlemle** yazılır.

Kesinti analizi:

| Kesinti anı | Yeniden açılışta | Sonuç |
|---|---|---|
| 1'den önce | konum eski; toplu iş yeniden işlenir | alarm bir kez yazılır |
| 1 ile 2 arasında | konum eski; toplu iş yeniden işlenir, alarm aynı `parmak_izi` ile yeniden üretilir | `INSERT OR IGNORE` → tek alarm |
| 2'den sonra | konum yeni | alarm zaten yazılı |
| 1'de alarm yazılamıyor (kilit, dolu disk) | olaylar ve konum da yazılmamıştır; toplu iş yeniden işlenir | tek alarm (8F.1) |
| 2'de ham depo yazılamıyor | konum eski; toplu iş yeniden işlenir | alarm tekilleşir, dayanak olaylar tamamlanır |

**Yazma hatası (8F.1).** 8.12'deki ilk sürüm "konum yazıldı, alarm yazılmadı" durumunu oluşamaz sayıyordu; yanlıştı: yazılamayan
alarm yalnızca uyarı basıyor, konum ilerliyordu. Şimdi:

- Alarm yazılamazsa sırada bekler; ham olaylar ve konum da yazılmaz, servis kaynaklardan okumaz (satırlar dosyada durur).
  Bedeli: sorun sürdükçe yeni saldırı görülmez; panelin Kaynaklar ekranı ve hata çıktısı bunu söyler.
- Olaylar ve konum **birlikte** bekler. Yalnızca konum beklese olaylar yeniden başlatmada hem depodan öğrenilir hem yeniden
  okunur, iki kez sayılırdı.
- Yeniden deneme yalnızca kayıt kanalına gider: konsol, panel ve Telegram aynı süreçte ikinci kez bildirmez.
- Yalnızca ham depo yazılamazsa tespit sürer, en çok 20.000 olay bellekte bekler. Aşılırsa en eskiler bırakılır; aralığı ve
  sayısı `bosluklar` tablosuna yazılır, alarm ayrıntısı ve açılış uyarısı bunu söyler.
- Konumla geri getirilemeyenler: site veritabanı ve kaynak sağlığı alarmları. Bunlar beklerken süreç ölürse kaybolur. Ham depo
  kapalıysa konum hiç saklanmadığı için log alarmları da öyledir.

- İki dosya arasında atomik işlem varsayılmaz. SQLite belgesine göre ekli (ATTACH) veritabanları arasında işlem,
  WAL kipinde ya da ana veritabanı bellekteyse dosyalar arasında atomik değildir
  (https://www.sqlite.org/lang_attach.html); bu tasarım ona dayanmadığı için kip bağımsızdır.
- **Durum kurma:** açılışta ham depodan son `P` dakikanın olayları (P = ayarlardaki en uzun dedektör penceresi,
  en çok 24 saat) "öğren" kipinde (`olay_isle(ogren = true)`) işlenir, sonra kaynaklar kayıtlı konumdan devam
  eder. Gereken pencere depoda yoksa (ham depo kapalı ya da kota silmiş) açılış uyarısı ve kaynak sağlığı durumu:
  "durum N dakikayla kuruldu, gereken P dakika". Sessiz eksiklik yok.
- Popülasyon dedektörünün uzun baz çizgisi (saatler-günler) bu pencereyle tamamen kurulamayabilir; ilk sürümde
  belgelenmiş sınır.
- Dosya parmak izi değişmişse (rotasyon) kayıtlı konum geçersizdir: yeni dosya baştan okunur, eski dosyanın
  kalanı 7.13'teki mantıkla okunur.
- Uygulama (8.12): kayıtlı konum son kalıcı satırın **başı** (`dosya:<parmak>:<bayt>`, olay kimliğiyle aynı metin).
  Devamda okuyucu o bayta konumlanır ve o satır atlanır (zaten işlenmiş); bozuk ve eşlenmeyen satırların konumu
  da ilerler. Konum yalnızca dosya kaynakları için tutulur (erişim logu, JSON kaynakları; anahtar `erisim_logu`
  (varsayılan dışı adda `erisim_logu:<uygulama>`, 8F.3; bu adla konum yoksa aynı parmak izli dosyanın başka adla yazılmış en
  ileri konumu kullanılır), `json:<uygulama>`; bu yüzden JSON kaynaklarında uygulama adı tekil olmak zorunda). Site DB kaynağı açılışta
  kendi tarihçesinden öğrenir (değişmedi) ve durum kurmada atlanır; TLS durumsuz.
- Bilinen sınır: kesinti 1 ile 2 arasında olursa yeniden üretilen alarm olay veritabanında tekilleşir, ama
  Telegram ve panel kanalına ikinci kez gidebilir (kanallar "yeni mi" bilgisini almıyor).
- Durum kurmada saklanan (ayıklanmış) metinler kullanılır: sır maskeli yol, dedektörler için yeterli; en çok
  5 M olay okunur, sınıra ulaşılırsa uyarı.

### D10. İkinci bağımsız uygulama (8.10)

PowerShell `HttpListener` ile `127.0.0.1`'de birkaç uçlu giriş sayfası (kurulum gerektirmez, Rust dışı teknoloji);
farklı alan adlarıyla JSON satırı yazar (uygulamada: `@timestamp` unix ms, `action`, `outcome`, `actor.name`,
`client.address`, `host.name`; ilk taslaktaki `ts`/`usr`/`src` adları 8.10'da böyle netleşti). Betik `ornekler/ikinci-uygulama/`
altında; guard'ın Rust kodunda bu uygulamaya özel hiçbir şey olmaz.

## Etki ve ölçüm

- Satır başına ek iş: kimlik için bir SHA-256 (kısa girdi), ayıklama, ham depo yazımı. 8.2 ve 8.4'te ölçülür
  (hedef değil, rapor: önce/sonra satır/sn).
- Bellek: toplu dedektör kuyruklarına olay başına 16 bayt kimlik; mevcut sayı sınırları aynı kalır.

## Doğrulanmadı

- ECS alan adları Elastic belgesinden bu oturumda yeniden okunmadı (yaygın ve kararlı adlar; dışa aktarma
  aşamasında doğrulanacak).
- `auto_vacuum = INCREMENTAL` + `incremental_vacuum` davranışı 8.4'te testle doğrulanacak.
