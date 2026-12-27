# Faz 8F: sağlamlaştırma görevleri

> Kaynak: Codex incelemesi (2026-12-17, `ace5fad`) ve bulguların Claude tarafından kod ve deneyle doğrulanması. Deneyler
> geçici kopyada, sentetik veriyle yapıldı; henüz regresyon testi değiller, her görevin ilk adımı o testi yazmaktır.
>
> **Çalışma kuralları:** `CLAUDE.md`, `YOL_HARITASI.md` bölüm 0 ve "Kullanıcıya SORMADAN yapma" listesi aynen geçerlidir.
> - Her görev: `docs/gunluk.md`'ye kısa plan → başarısız test (düştüğünü GÖR) → uygulama → `scripts\kontrol.ps1` →
>   yalnızca çıkış kodu 0 ise yerel commit. Görev başına bir commit.
> - Dosyalar adıyla eklenir; `git add -A` ve `git add .` YOK. `git push`, `reset --hard`, `clean -fd`, force YOK.
> - `.env`, `ayarlar.json`, `panel-sifre.hash`, `panel-kullanicilar.json`, `*.db` içeriği açılmaz. Testler geçici
>   dizinde çalışır; program proje kökünde, gerçek veritabanıyla çalıştırılmaz.
> - Testi geçirmek için test gevşetilmez ya da silinmez. Aynı hatada 3 denemeden sonra dur ve yaz.
> - Yeni özellik ve yeni bağımlılık yok. Liste dışı bulunan sorun düzeltilmez, "Bulunanlar" bölümüne yazılır.

## Kararlar

| No | Karar | Durum |
|---|---|---|
| F1 | Alarm deposu yazılamıyorsa okuma bekler. Yalnızca ham depo yazılamıyorsa tespit sürer; sınırlı bekletme dolunca eksik dayanak açıkça kaydedilir. | kesin (kullanıcı onayı, 2026-12-27) |
| F2 | Varsayılan `site` adı bugünkü olay kimliklerini korur; yalnızca başka uygulama adları yeni biçimi alır. | kesin, kullanıcı onayı 2026-12-27 |

## Sıra ve sahip

| Görev | Sahip | Bağımlılık |
|---|---|---|
| 8F.6 tarama sonu temizlik ve çıkış kodu | GPT, 1. | yok |
| 8F.4 geç gelen kaynak | GPT, 2. | yok |
| 8F.5 etkin ve kaydedilen ayar | GPT, 3. | yok |
| 8F.7 küçük düzeltmeler | Claude (kullanıcı kararı, 2026-12-27) | yok |
| 8F.1 kalıcılık | Claude | 8F.4-8F.7 incelendikten sonra |
| 8F.2 tekrar kararı ve göç | Claude | 8F.1 |
| 8F.3 uygulama kimliği | Claude | 8F.2 |
| 8F.8 ölçüm, belgeler, faz raporu | Claude | hepsi |

Aynı anda iki model çalışmaz: görevler `isleyici.rs`, `main.rs`, `servis.rs`, `panel.rs` dosyalarını paylaşıyor. **GPT, 8F.7'den
sonra DURUR.** 8F.1-8F.3 alarm kaydına, zincire ve olay kimliğine dokunur; kullanıcı açıkça istemeden başlanmaz.

## Görevler

### [x] 8F.6 Tarama sonunda temizlik, eksik kaynakta çıkış kodu (O2, O4)
- **Bugün:** temizlik yalnızca depo bağlanırken ve 600 sn'de bir çalışır (`src/isleyici.rs`, `ham_bosalt`). Deney: 42 günlük
  olay ilk taramadan sonra depoda. Eksik JSON kaynağı ya da site veritabanı varken çıkış kodu 0 (`src/main.rs`,
  `tek_seferlik`, `json_kaynaklarini_tara`).
- **Yap:** tek seferlik taramada son tampon yazıldıktan sonra temizliği bir kez zorla. Ayarda tanımlı bir kaynak okunamazsa
  diğerleri işlenir, özet hangi kaynağın okunamadığını yazar, süreç 3 ile biter (kısmi sonuç). Erişim logu
  okunamazsa bugünkü gibi 1. Kodlar README'ye yazılır.
- **Testler:** süre ve kota sınırı İLK komut bitince sağlanır; eksik JSON → 3 ve sağlam kaynağın olayları depoda; eksik
  site veritabanı → 3; `kaynaklar.site_db` boşken 0; her şey yerindeyken 0.
- **Dokunma:** "alarm yazılamadı" durumunun çıkış kodu 8F.1'in işi.

### [x] 8F.4 Geç gelen kaynak (O1 ve raporda olmayan JSON hatası)
- **Bugün:** erişim logu açılışta yoksa panelli modda bir daha denenmez, panelsiz modda süreç 1 ile kapanır
  (`src/servis.rs`, `log_takibini_baslat`, `calistir`). Site veritabanı da yalnızca açılışta denenir. JSON kaynağı 5 sn'de bir
  deneniyor, ama dosya dolu gelirse SONDAN başlıyor: deneyde 7 satırdan 1'i okundu, alarm çıkmadı.
- **Yap:** erişim logu ve site veritabanı 5 sn'de bir yeniden denensin; uyarı bir kez yazılsın, kaynak sağlığı "okunamıyor"
  göstersin. Ortak kural: kayıtlı konumu olmayan ve **açılışta dosyası bulunmayan** kaynak, dosya gelince BAŞTAN okunur
  (içindeki her satır açılıştan sonra gelmiştir). Açılışta var olan dosyanın davranışı (sondan) değişmez. "Dosya yok" ile "izin
  yok" ayrılır: izin hatasında dosya eskiden beri vardır, baştan okunmaz. Kayıtlı konum varsa ondan devam.
- **Testler:** geç gelen 7 satırlık JSON → 7 olay, 1 alarm; geç gelen erişim logu, panelli ve panelsiz; açılışta var olan
  dosyanın eski satırları hâlâ okunmaz; geç gelen site veritabanı izlenir ve geçmişi alarm üretmez; Ctrl+C çalışır.
- **Not:** panelsiz modda süreç artık kapanmaz; eski davranışı bekleyen test varsa gerekçesiyle güncellenir.

### [x] 8F.5 Etkin ve kaydedilen ayar (Y4)
- **Bugün:** panel kaydedilen ayarı gösterir, yazıcı açılıştakini kullanır. Deney: "kapalı" iken 6 olay yazıldı; `ham_depo.yol`
  değişince ayrıntı ekranı olmayan dosyayı okumaya çalıştı; silinen JSON kaynağı izlenmeye devam etti. Üçünde de uyarı yok.
  Panel formunda bu alanlar yok; API ile olur. (`src/panel.rs`: `ham_depo_yolu`, `api_ham_depo`, `api_ayarlari_kaydet`;
  `src/isleyici.rs`: `ayarlari_uygula`)
- **Yap:** çalışırken açma/kapama EKLENMEZ. Açılışta etkin olan ham depo (açık mı, yolu) ve JSON kaynakları saklanır; panelin
  bütün okumaları etkin yolu kullanır. Yeniden başlatma isteyen alan değişince `uyarilar`'a port uyarısı gibi bir satır
  eklenir ve Kaynaklar ekranı "yeniden başlatınca değişecek" der. Depo açılamadıysa etkin durum "kapalı" değil "açılamadı".
- **Testler:** açık→kapalı, kapalı→açık, yol değişimi ve JSON listesi değişimi; her biri yeniden başlatmadan önce (durum
  gerçeği söyler, uyarı var) ve sonra (yeni ayar geçerli, kapalıyken olay yazılmaz).

### [x] 8F.7 Küçük düzeltmeler
- **(a) En yeni olaylar:** `HamDepo::pencere_olaylari` sınıra ulaşınca en ESKİ olayları alıyor. En yeni `limit` olayı alsın,
  dedektörlere yine zaman sırasıyla versin; 5 milyon olayı belleğe toplamasın. Uyarı metni (`durum_kurma_uyarisi`) buna göre.
  Test: küçük sınırla en yeniler, artan sırada.
- **(b) Ayar kaydı:** `api_ayarlari_kaydet` dosya yazılmadan önce "başarılı" eylemi yazıyor. Önce istek, yazma sonrası sonuç
  kaydedilsin; denetim kaydı yazılamıyorsa ayar DEĞİŞMEZ (bugünkü kural korunur). Test: başarılı yazma, dosya yazma hatası
  ve yalnızca istek kalmış kayıt ayırt edilir; hiçbirinde gerçekleşmemiş değişiklik "başarılı" görünmez; `--dogrula` sağlam.

### [x] 8F.1 Alarm, dayanak ve konum birlikte kalıcı (Y1, Y2)
- **Bugün:** alarm yazılamazsa yalnızca uyarı basılır (`kanallara_gonder`), konum ilerler. Deney: 15 sn'yi aşan kilitte 0 alarm,
  yeniden başlatınca da 0. Ham depo 2,3 sn kilitli kalınca 8 olaydan 2'si, 6 dayanaktan 0'ı kaldı. Tek seferlik tarama alarmı
  yazamasa da 0 dönüyor. D9'daki "oluşamaz" satırı yanlış.
- **Tuzak:** yalnızca konumu bekletmek yetmez. Olaylar yazılıp konum geride kalınca yeniden başlatmada olaylar hem depodan
  öğrenildi hem yeniden işlendi: 3 başarısız giriş 6 sayıldı, yanlış alarm çıktı. Olaylar ve konum BİRLİKTE bekletilir.
- **Yap:** kalıcı kayıt sonucu bildirim sonucundan ayrılır; yazılamayan alarm sırası bozulmadan bekler, bu arada olaylar ve
  konum da bekler. Yeniden denemede Telegram'a ve panele ikinci kez gidilmez. Bekleme sınırlı (F1). Site veritabanı ve
  sağlık alarmları konumla geri getirilemez; süreç ölürse kaybı belgelenir. Panelde bekleyen sayı, en eski bekleme, son hata.
  Tek seferlik taramada yazılamayan alarm 0'dan farklı kodla biter. D9 ve README sınırları düzeltilir.
- **Testler:** iki kilit ayrı ayrı, süreç sürerken ve kesilerek: tek alarm, 6/6 dayanak, 8 olay, çift sayım yok; ikinci
  kaynağın olayları karışmaz; sınır dolunca F1'deki davranış.

### [x] 8F.2 Tekrar kararı yalnızca parmak iziyle (Y3)
- **Bugün:** tablo kısıtı `UNIQUE (tur, ip, zaman, aciklama)` hâlâ geçerli; aynı saniyedeki iki ayrı seri konsolda 2, kayıtta 1 alarm.
- **Yap:** eski anahtar yalnızca parmak izi olmayan kayıtlara uygulanır (kısmi indeks). Tablo 7.5 göçünün kalıbıyla, yedekli ve
  tek işlemde yeniden kurulur.
- **Testler:** iki seri 2 alarm, tekrar okumada 2; eski şemalardan göç; yarıda kesilen göç; alarm kimlikleri, vaka bağları,
  kanıt, zincir ve çapa aynı.

### [x] 8F.3 Olay kimliğinde uygulama (O3)
- **Bugün:** web ve site veritabanı kimliğinde uygulama adı yok; aynı depoya yazan ikinci uygulamanın 12 olayı ve alarmı kayboldu.
  Okuma konumu anahtarı `erisim_logu` da ortak.
- **Yap:** F2'ye göre. Alarm parmak izi olay kimliğinden türediği için kendiliğinden ayrılır (8F.2 gerekir).
- **Testler:** iki uygulama 24 olay, 2 alarm, iki ayrı konum; tekrar okumada aynı; varsayılan adda kimlikler bugünküyle birebir.

### [x] 8F.8 Ölçüm, belgeler, faz raporu
- 5 tohum (`42, 7, 2026, 11, 99`) `--degerlendir` ve `--degerlendir-json` öncekiyle karşılaştırılır; hız ölçülür. Fark açıklanır,
  düşen rakam README, kıyas ve özgeçmiş maddesinde düzeltilir. Her bulgu için test adı, önceki ve yeni sonuç, kalan risk.

## Faz raporu (2026-12-27)

8 görevin 8'i tamam. Test sayısı 409 (1 ölçüm testi elle çalıştırılır). Tespit sonuçları ve hız 8F öncesiyle aynı; ayrıntı
`docs/olcumler.md` "Faz 8F.8". Testler: `kalici_*`, `gec_kaynak_*`, `etkin_*` ve uygulama testleri `tests/kabul.rs`'de,
`tarama_8f6_*` `tests/cli.rs`'de, geri kalanı ilgili modülde.

| Bulgu | Test | Önce | Şimdi | Kalan risk |
|---|---|---|---|---|
| Y1 alarm yazılamıyor (8F.1) | `kalici_alarm_deposu_uzun_kilit`, `kalici_alarm_beklerken_kesinti` | 15 sn'yi aşan kilitte 0 alarm, yeniden başlatınca da 0 | tek alarm, 6/6 dayanak | Depo yazılamadıkça yeni saldırı görülmez; süreç ölürse site DB ve sağlık alarmları kaybolur |
| Y2 ham depo yazılamıyor (8F.1) | `kalici_ham_depo_kilitli`, `ham_depo_yazilamazsa_sinirli_bekler_bosluk_kaydedilir` | 8 olaydan 2'si, 6 dayanaktan 0'ı | 8/8 ve 6/6 | 20 000 olaydan uzun kesintide en eskiler bırakılır, boşluk kaydedilir |
| Y3 aynı saniyede iki seri (8F.2) | `ayni_saniyede_iki_seri_iki_alarm`, `eski_kisit_gocu_kimlik_bag_zincir_ve_capayi_korur` | kayıtta 1 alarm | 2 alarm, yeniden taramada 2 | Kullanıcının gerçek veritabanında göç denenmedi (yedek alınır) |
| Y4 kaydedilen ile etkin ayar (8F.5) | `etkin_*` (5) | panel kaydedileni etkinmiş gibi gösteriyordu | etkin durum ve "yeniden başlatınca değişecek" uyarısı | Ham depo ve JSON kaynakları hâlâ yeniden başlatma ister |
| O1 ve JSON: geç gelen kaynak (8F.4) | `gec_kaynak_*` (8) | 7 satırdan 1'i okundu, 0 alarm; panelsiz süreç kapandı | 7 olay, 1 alarm; süreç bekliyor | 10 dakikadan eski satırlar bilerek alarm vermez |
| O2 temizlik (8F.6) | `tarama_8f6_ilk_komutta_sure_ve_bos_site_db`, `tarama_8f6_ilk_komutta_kota` | 42 günlük olay ilk taramadan sonra depoda | ilk komutta silinir | Eski log taramasında dayanaklar hemen silinir (README) |
| O4 eksik kaynak (8F.6) | `tarama_8f6_eksik_json_sonraki_kaynagi_engellemez`, `tarama_8f6_eksik_site_db` | çıkış kodu 0 | çıkış kodu 3, özet eksik kaynağı yazar | - |
| O3 ortak depoda iki uygulama (8F.3) | `iki_uygulama_ayni_depoda_ayri_kalir`, `uygulama_adi_degisince_kaldigi_yerden_devam` | ikinci uygulamanın 12 web ve 6 giriş olayı kayıp | 12 + 6, ikişer alarm, iki konum | İki canlı süreç aynı anda denenmedi; açılışta öğrenme uygulamaları karıştırır ("Bulunanlar"); `site` dışı adda baştan tarama eski kayıtları yineler |
| Öğrenme sınırı (8F.7a) | `pencere_siniri_en_yenileri_verir` | en eski olaylar | en yeni olaylar | 5 M olayda açılış 16-19 sn |
| Ayar kaydı (8F.7b) | `ayar_dosyasi_yazilamazsa_basarili_gorunmez`, `ayar_sonucu_yazilamazsa_istek_kalir` | yazılmadan "başarılı" | önce istek, sonra sonuç | Kullanıcı işlemlerinde aynı kalıp duruyor ("Bulunanlar") |

"Bulunanlar"daki iki sorun 2026-12-28'de testle üretilip düzeltildi.

## 8F dışında (bilerek)
Yavaş saldırı kuralı, hesap bazlı korelasyon, kanıt içeriğini zincire bağlama, `chrono` geçişi, tek çekirdek takılması, SDK'nın
sonuç türleri (Faz 9 planı).

## Bulunanlar
(Liste dışı sorunlar buraya: tarih, dosya, ne görüldü, nasıl üretilir.)

- 2026-12-17 — DÜZELTİLDİ. `tests/cli.rs`, `acikla_alarm_dayanak_olaylari_gosterir`: tarih 30 Kasım 2026'ya sabitti. Deneyle görüldü:
  30 günden eskiyince test kırılmıyor, dayanaklar silinmiş olsa da geçiyordu (yalnızca "5 gösteriliyor" yazısına bakıyordu).
  Tarih bugüne göre yapıldı, dayanak içeriği de denetleniyor.
- 2026-12-27 — DÜZELTİLDİ (2026-12-28). `src/giris.rs`, `degistir`: kullanıcı ekleme, silme, rol ve şifre değişiminde "basarili" eylemi dosya
  yazılmadan ÖNCE kaydediliyor (8F.7'deki ayar kaydıyla aynı kalıp). Dosya yazılamazsa kayıtta önce "basarili", sonra
  "basarisiz" kalır. Kod okunarak bulundu, denenmedi. Üretmek için: kullanıcı dosyasını yazılamaz yapıp panelden kullanıcı ekle.
- 2026-12-27 — DÜZELTİLDİ (2026-12-28). `src/isleyici.rs`, `depodan_ogren`: açılışta depodaki BÜTÜN uygulamaların olaylarından öğreniliyor. Aynı depoyu
  paylaşan iki guard'da web dedektörleri (IP'ye göre sayar, uygulamaya bakmaz) öbür uygulamanın olaylarını da sayabilir;
  yeniden başlatma sonrası sayım normalden farklı olur. Kod okunarak bulundu, denenmedi.
