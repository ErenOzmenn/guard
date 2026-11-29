# Güvenlik kod incelemesi (Faz 0.1)

Tarih: 2026-11-28 · Kapsam: `giris.rs`, `panel.rs`, `telegram.rs`, `site_db.rs`, `servis.rs`, `ayarlar.rs`,
`storage.rs`, `static/panel.js`, ek olarak `alert.rs`, `isleyici.rs`, `parser.rs`, `detectors/*`.
Yöntem: kodu saldırgan gözüyle okuma, `grep` taramaları, bağımlılık kaynağına bakma (argon2/phc), geçici
veritabanıyla `--dogrula` denemesi. Bu adımda kod değiştirilmedi.

Tehdit varsayımı: saldırgan (a) siteye HTTP isteği atabilen uzak, kimliksiz biri (log satırının ve sitenin
`giris_denemeleri` tablosuna giden kullanıcı adının içeriğini kontrol eder); (b) aynı makinede çalışan yetkisiz
bir yerel süreç (paneli 127.0.0.1 üzerinden görebilir); (c) dosya sistemine yazabilen biri (olaylar.db'yi kurcalar).

## Bulgu özeti

| No | Önem | Bulgu | Yer | Durum |
|----|------|-------|-----|-------|
| Y1 | Yüksek | Hesap analizcisinde sınırsız büyüyen bellek: saldırganın seçtiği kullanıcı adları | `src/detectors/hesap.rs:51,67,71,122` | Kapandı (3770f27) |
| O1 | Orta | Panel giriş kilidi yarış durumu (TOCTOU): paralel isteklerle 5 deneme sınırı aşılır, paralel Argon2 ile CPU/RAM tüketimi | `src/giris.rs:67-80` | Kapandı (53f0dd2) |
| O2 | Orta | Terminal kaçış dizisi enjeksiyonu: hesap alarmındaki ham kullanıcı adı ve log'dan gelen IP konsola filtresiz yazılıyor | `src/alert.rs:22-29`, `src/detectors/hesap.rs:205`, `src/isleyici.rs:111` | Kapandı (697a882) |
| O3 | Orta | Site DB'sinde tek bozuk satır (NULL / tür uyuşmazlığı) bütün partiyi düşürüyor; okunmuş olaylar kayboluyor, satır sonsuza kadar hesap izlemeyi kör ediyor | `src/site_db.rs:91-135` | Kapandı (af89318) |
| O4 | Orta | Her açılışta `hash IS NULL` kayıtlar yeniden mühürleniyor: dosyaya yazabilen saldırgan değiştirdiği kayıtların hash'ini NULL yapıp guard'a "SAĞLAM" dedirtebilir | `src/storage.rs:127-128,146-167` | Kapandı (0cb5eae) |
| O5 | Orta | Şifre değiştirme ucunda mevcut şifre denemesi sınırsız: çalınmış oturumla panel şifresi kaba kuvvetle bulunabilir | `src/giris.rs:123-142` | Kapandı (53f0dd2) |
| O6 | Orta | Dış çapa olmadan hash zinciri, kurcalanan kayıttan sona kadar yeniden hesaplanırsa fark edilmez (sondan silme dahil) | `src/storage.rs` (tasarım) | Ertelendi → plan 4.3 |
| D1 | Düşük | Log satırı kanalı sınırsız (`unbounded_channel`): işleyici yavaşlarsa satırlar bellekte birikir | `src/servis.rs:91` | Kapatıldı (Faz 7.10: sınırlı kanal, geri basınç) |
| D2 | Düşük | Çıkış / oturum süresi dolması / şifre değişimi açık SSE akışlarını kapatmıyor | `src/panel.rs:344-351` | Kapatıldı (Faz 7.7) |
| D3 | Düşük | Giriş kilidi global: yerel bir süreç 5 yanlış denemeyle sahibini 5 dk dışarıda bırakabilir | `src/giris.rs:95-107` | Ertelendi (bilinçli ödünleşim) |
| D4 | Düşük | `UNIQUE(tur, ip, zaman)` aynı saniyedeki aynı türden farklı alarmları sessizce atar (denetim kaydında kanıt kaybı) | `src/storage.rs:98,294` | Kapatıldı (Faz 7.5) |
| D5 | Düşük | Ayar değişince hesap izleyici "sessiz öğren" ile yeniden kuruluyor; son kontrolden beri gelen olaylar alarmsız geçer | `src/servis.rs:177-179` | Ertelendi |
| D6 | Düşük | Medyan işlem tutarı 0 ise her işlem "büyük işlem" sayılır (`tutar / 0 = inf`, panik yok) | `src/detectors/hesap.rs:145-153` | Ertelendi |
| D7 | Düşük | Site DB'sinin ilk okumasında bütün geçmiş tek seferde belleğe alınıyor | `src/site_db.rs:81` | Ertelendi |
| D8 | Düşük | Giriş yapmış kullanıcı `log_yolu`/`site_db` olarak herhangi bir dosyayı gösterebilir (içerik geri dönmüyor, sadece parse sayacı) | `src/ayarlar.rs:239`, `src/panel.rs:317` | Ertelendi |

## Kontrol listesi

### Panel girişi
- **Argon2 parametreleri: sorun yok.** `Argon2::default()` = Argon2id, m=19 MiB, t=2, p=1
  (kaynakta doğrulandı: `argon2-0.6.0/src/params.rs` `DEFAULT_M_COST = 19 * 1024`, `DEFAULT_T_COST = 2`,
  `DEFAULT_P_COST = 1`). OWASP'ın önerdiği Argon2id alt sınırıyla aynı. Tuz her hash'te rastgele.
- **Sabit zamanlı karşılaştırma: sorun yok.** `verify_password` hash çıktısını `phc::Output` üzerinden
  `subtle::ConstantTimeEq` ile karşılaştırıyor (`phc-0.6.1/src/output.rs:226`). Oturum anahtarı ise HashMap
  aramasıyla bulunuyor; 256 bit rastgele anahtar için zamanlama sızıntısı pratikte sömürülemez.
- **Kilit mekanizması: BULGU O1.** `kilit_kalan()` kontrolü Argon2'den ÖNCE, başarısızlık kaydı Argon2'den
  SONRA yapılıyor. 100 paralel istek kilide takılmadan 100 deneme yapar. Ayrıca her istek 19 MiB'lik ayrı bir
  Argon2 çalıştırdığı için paralel istekler RAM/CPU tüketir. Düzeltme: denemeyi doğrulamadan önce "başarısız"
  olarak ayır (başarıda geri al) ve aynı anda tek doğrulama çalıştır (semafor).
- **Şifre değiştirme: BULGU O5.** `sifre_degistir` mevcut şifre yanlışsa sayaç tutmuyor. Düzeltme: aynı
  başarısızlık sayacını ve kilidi kullan.
- **Oturum çerezi bayrakları: sorun yok.** `HttpOnly; SameSite=Strict; Path=/; Max-Age=43200`. `Secure` yok
  ama panel yalnızca düz HTTP ile 127.0.0.1'de; `Secure` eklenirse çerez hiç gönderilmez. Çerez değeri 64 hex
  karakter değilse yok sayılıyor (`cerezden_anahtar`).
- **Oturum süresi: sorun yok.** 12 saat, sunucu tarafında `Instant` ile kontrol; girişte yeni anahtar
  (oturum sabitleme yok), çıkışta sunucudan silinir, şifre değişince diğer oturumlar kapanır.
  Kalan sorun: açık SSE akışları (D2), Faz 7.7'de kapatıldı.

### Panel ağ yüzeyi
- **Yalnızca 127.0.0.1: sorun yok.** `TcpListener::bind(("127.0.0.1", port))` (`panel.rs:81`).
- **Host kontrolü: sorun yok.** Yalnızca `127.0.0.1:<port>` ve `localhost:<port>`; DNS rebinding engelli.
  Kontrol bütün yollar için ara katmanda (`guvenlik`), handler'lardan önce.
- **CSRF başlığı: sorun yok.** Ara katman GET dışındaki HER isteği (`/api/giris` dahil) `X-Guard-Istegi`
  başlığı yoksa 403 ile reddediyor; route bazında unutma riski yok. Özel başlık tarayıcıda CORS ön kontrolü
  gerektirir, sunucu CORS izni vermez. Ek olarak çerez `SameSite=Strict`.
- **SSE ucu girişsiz: sorun yok.** `/api/canli` `ACIK_YOLLAR` içinde değil, girişsiz istek 401 alır
  (önceki turda canlı olarak denendi).

### Log verisinin panele etkisi
- **XSS: sorun yok.** `static/` içinde `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`,
  `eval`, `new Function` yok (grep). Bütün veri `textContent` ile basılıyor; `className`'e yalnızca sabit
  değerler ve sabit listeden alarm türü gidiyor; `style.background` `TUR_RENK` sabit tablosundan.
  CSP `default-src 'self'` ikinci katman.
- **`guvenli_ozet` yeterli mi: kısmen.** Kontrol karakterlerini kaçırıyor ve 120 karakterde kesiyor; panel ve
  Telegram için yeterli (ikisi de düz metin). Ancak her alarm alanından geçmiyor: hesap alarmındaki kullanıcı
  adı ve bütün alarmlardaki `ip` alanı ham. Panel/Telegram'da zararsız, **konsolda BULGU O2.**

### Ayar doğrulama
- **Sorun yok (sayısal alanlar).** `Ayarlar::dogrula` eşik 0, negatif, çok büyük ve NaN değerleri reddediyor
  (`mantiksiz_degerler_reddedilir` testi); hem panelden gelen hem dosyadan okunan ayar buradan geçiyor.
  Kullanıcının girdiği regex yok (desenler kodda sabit), dolayısıyla hatalı regex riski yok.
  Kalan: dosya yolları serbest (D8, yalnızca giriş yapmış kullanıcı).

### Telegram token'ı
- **Sorun yok.** Token yalnızca ortam değişkeni / `.env`'den okunuyor; `ayarlar.json`'a, panele, olay
  veritabanına yazılmıyor. URL içinde gittiği için `reqwest` hataları `without_url()` ile temizleniyor;
  Telegram'ın `description` alanı token içermiyor. Panelde görünen `telegram_durumu` bu temizlenmiş hatadan
  geliyor. Token biçimi doğrulanıyor (`token_gecerli`), URL'yi bozacak karakter kabul edilmiyor.
  `Debug` türetilmediği için `TelegramIstemci` yanlışlıkla `{:?}` ile basılamaz.

### Site DB salt-okunur garantisi
- **Sorun yok.** `SQLITE_OPEN_READ_ONLY` bayrağı + `PRAGMA query_only` + yalnızca SELECT sorguları
  (`veritabanina_yazilamaz` testi). Bütün sorgular `?1` parametreli; kaynakta SQL'e `format!` ile değer
  eklenen yer yok (grep).
- **Sağlamlık: BULGU O3.** `satir?` ilk hatalı satırda bütün fonksiyonu `Err` ile bitiriyor. O ana kadar
  `son_*_id` ilerlemiş olaylar dönmediği için kayboluyor; hatalı satırın id'si ilerlemediği için her turda
  aynı hata tekrar ediyor ve hesap izleme kalıcı olarak duruyor.

### olaylar.db tetikleyicileri ve `--dogrula`
- **Tetikleyiciler: sorun yok.** `DELETE` ve içerik `UPDATE`'i reddediliyor, `durum` güncellenebiliyor
  (`tetikleyiciler_silme_ve_degistirmeyi_engeller` testi). Silinen tetikleyiciler bir sonraki açılışta
  `CREATE TRIGGER IF NOT EXISTS` ile geri geliyor.
- **`--dogrula`: çalışıyor.** Geçici veritabanında (`test-data/sample.log` ile üretilen 7 kayıt) `SAĞLAM`,
  çıkış kodu 0. Kurcalama senaryoları birim testlerinde tetikleyiciler kaldırılarak deneniyor: içerik değişikliği,
  aradan silme ve "hash'i yeniden hesapla" durumları yakalanıyor. (Makinede Python/sqlite3 CLI olmadığı için
  binary üzerinden kurcalama denemesi birim testleriyle yapıldı.)
- **BULGU O4.** `hazirla()` her açılışta `eski_kayitlari_muhurle()` çağırıyor. Yazma erişimi olan saldırgan
  kurcaladığı kaydın ve sonrakilerin `hash`/`onceki_hash`'ini NULL yaparsa guard bir sonraki açılışta onları
  "eski kayıt" sanıp yeniden mühürler ve zincir sağlam görünür. Mühürleme yalnızca şema göçünün yapıldığı
  açılışta yapılmalı; sonradan NULL görülen hash bozulma sayılmalı (`zinciri_dogrula` zaten "hash bilgisi eksik"
  diyor).
- **BULGU O6 (tasarım).** SHA-256 anahtarsız; dosyaya yazabilen biri kurcaladığı noktadan sona kadar bütün
  zinciri yeniden hesaplayabilir. Dışarıda saklanan bir çapa olmadan bu fark edilmez. Plan adımı 4.3.

### panic / unwrap / indeksleme taraması
Test dışı kodda bulunanlar (`grep "\.unwrap\(\)|\.expect\(|panic!|unreachable!"` + indeksleme deseni):

| Yer | Ne | Girdiyle tetiklenir mi |
|-----|----|------------------------|
| `src/parser.rs:57` | `Regex::new(sabit).expect` | Hayır, sabit desen (başlangıçta bir kez) |
| `src/detectors/injection.rs:47` | `Regex::new(sabit).expect` | Hayır, sabit desen |
| `src/detectors/injection.rs:91` | `baytlar[i]` | Hayır, `while i < baytlar.len()` korumalı; komşular `.get()` ile |
| `src/detectors/hesap.rs:217,219` | `sirali[orta-1]`, `sirali[orta]` | Hayır, boş liste önceden `None` döner, çift uzunlukta `orta >= 1` |
| `src/parser.rs:69-84` | `yakalanan["ad"]` | Hayır, desendeki bütün gruplar zorunlu; eşleşme varsa hepsi var |
| `src/giris.rs:176` | `SIFRE_ALFABESI[b % 32]` | Hayır, dizi 32 elemanlı |

`unwrap()` çağrısı yalnızca testlerde. Kaynakta `unsafe` yok.

### Bellek şişmesi
- **`bruteforce.rs`: sorun yok.** IP haritası 1000 satırda bir pencere dışı girdilerden temizleniyor
  (`eski_ipler_bellekten_silinir` testi). Üst sınır: pencere içindeki farklı IP sayısı.
- **`tarama.rs`: sorun yok.** `hatalar_404` ve `son_alarm` 1000 satırda bir temizleniyor; 404 kuyruğu her
  eklemede pencereyle kırpılıyor.
- **`hesap.rs`: BULGU Y1.** `kullanicilar: HashMap<String, KullaniciDurumu>` hiç temizlenmiyor. Anahtar,
  sitenin `giris_denemeleri.kullanici_adi` alanı, yani giriş formuna yazılan HERHANGİ bir metin. Her başarısız
  denemede yeni anahtar oluşur; `basarisiz_girisler` kuyruğu da yalnızca başarılı girişte temizleniyor ve
  sınırsız; `bilinen_ipler` kümesi sınırsız. Kimliksiz uzak saldırgan, tam da projenin hedeflediği credential
  stuffing trafiğiyle (çok sayıda farklı kullanıcı adı) guard'ın belleğini sınırsız büyütebilir.
  Düzeltme: kuyruğu pencereyle ve sabit üst sınırla kırp, `bilinen_ipler`'e üst sınır koy, belirli aralıkla
  pencere dışında kalmış kullanıcıları sil ve toplam kullanıcı sayısına sert üst sınır koy.
- **`telegram.rs` kuyruğu (Faz 7.10'dan beri sınırlı: 100 mesaj, taşınca en eski atılıp sayılır).** O zamanki
  değerlendirme: `unbounded_channel` ama içine yalnızca hız sınırından geçen mesajlar
  girer (dakikada en fazla 60).
- **`servis.rs` log kanalı: D1.**
- **`giris.rs` oturum haritası: sorun yok.** Yalnızca başarılı girişle büyür, her girişte süresi dolanlar
  temizlenir.
- **`isleyici.rs` `alarm_sayilari`: sorun yok.** Anahtarlar `&'static str` dedektör adları.
