# Faz 7: Sağlamlaştırma görevleri (onaylanmış bulgular)

> Kaynak: harici bir inceleme (guard'ı ve demoyu Windows'ta çalıştırıp 175 + 9 testi, fmt, clippy, audit/deny
> kontrollerini ve uçtan uca akışı denedi) ile ayrı bir kod incelemesinin KESİŞİMİ: bulguların kodda
> doğrulanmış olanları. Her görevde sorunun yeri belirtilmiştir.
>
> **Çalışma kuralları:** `YOL_HARITASI.md` bölüm 0'daki otonom protokol, güvenlik sınırları ve "SORMADAN
> yapma" listesi aynen geçerlidir. Bu dosya Faz 7'nin görev listesidir; ilerleme kutularını burada işaretle.
> Alt fazlar (7A, 7B, 7C, 7D) bitince DUR ve faz raporu ver. `git push` yok.
>
> **Genel kurallar bu faz için:**
> - Her görev için önce başarısız olan test, sonra düzeltme. `scripts/kontrol.ps1` yeşil olmadan commit yok.
> - Mevcut `olaylar.db`, `ayarlar.json`, `.env`, `panel-sifre.hash` dosyalarının İÇERİĞİNİ açma; testlerde
>   geçici dosya/veritabanı kullan.
> - Davranış değişikliği ölçümleri etkileyebilecek görevlerde (7.2, 7.4) Faz 1 değerlendirmesini 5 tohumla
>   (`42, 7, 2026, 11, 99`) yeniden koştur, sonucu `docs/kiyas.csv` ile karşılaştır, `docs/olcumler.md` ve
>   `docs/gunluk.md`'ye yaz. Rakamlar DÜŞERSE README, kiyas.md ve `docs/ozgecmis-maddesi.md` düzeltilir (iyimser
>   rakam bırakma).
> - Emin olmadığın crate API'sini ya da platform davranışını doğrula, doğrulayamadığını "doğrulanmadı" diye yaz.

## İlerleme

- [x] **7A Doğruluk ve güven:** 7.1 salt-okunur doğrulama, 7.2 tek tespit yolu, 7.3 URL maskeleme, 7.4 ölçüt netleştirme, 7.5 olay kimliği, 7.6 ID eşiği
- [x] **7B Panel:** 7.7 açık akışlar oturuma bağlı, 7.8 denetim durumu ve arka plan doğrulama, 7.9 kanıtı kalıcı saklama (isteğe bağlı)
- [ ] **7C Dayanıklılık:** 7.10 sınırlı kuyruklar ve satır sınırı, 7.11 brute force kuyruk sınırı, 7.12 tek seferlik tarama, 7.13 Windows log rotasyonu, 7.14 TLS süre hesabı
- [ ] **7D Yapı ve dokümanlar:** 7.15 çalışma modu enum'u, 7.16 doküman güncellemeleri, 7.17 demo site düzeltmeleri (ayrı depo)

---

## FAZ 7A: Doğruluk ve güven

### 7.1 `--dogrula` salt-okunur olsun (Yüksek)
- **Sorun:** `main.rs`'te `OlayDeposu::ac(&arg.db_yolu)` doğrulamadan ÖNCE çalışıyor; `Connection::open` dosyayı
  oluşturuyor ve `hazirla` şema göçü/trigger kuruyor. Var olmayan yol verilince boş DB oluşuyor, "SAĞLAM: 0
  kayıt" yazılıp çıkış kodu 0 dönüyor. Yanlış dosya, "denetim geçti" izlenimi verir.
- **Yapılacaklar:**
  - `OlayDeposu::salt_okunur_ac(yol)`: `SQLITE_OPEN_READ_ONLY`, `hazirla`/şema göçü/trigger KURMAZ; dosya yoksa
    oluşturmaz, açık hata döner.
  - `--dogrula` (zincir + çapa) bunu kullansın. Dosya yoksa ya da göç gerektiren eski şemadaysa hata mesajı +
    çıkış kodu 1 ("göç gerekli, önce servisi bir kez çalıştırın" gibi, davranış kararını günlüğe yaz).
  - `--capa-yaz` da var olmayan DB'yi oluşturmasın (aynı kök neden); yalnızca okuma + çapa dosyasına ekleme.
  - Zincir/çapa doğrulayıcıları yalnızca SELECT kullandığı için ortak koddan çalışsın, kopya yazma.
- **Kabul (testli):** (a) var olmayan yol → çıkış kodu ≠ 0 ve dosya OLUŞMAMIŞ; (b) var olan DB doğrulandıktan
  sonra dosya baytları/değişiklik zamanı aynı; (c) kurcalanmış kayıt hâlâ yakalanıyor (salt-okunur açılışta da);
  (d) boş ama geçerli şemalı DB "0 kayıt" der ama bunu açıkça belirtir (hata değil).
- **Commit:** `fix: --dogrula ve --capa-yaz salt-okunur ac, eksik dosyada hata`

### 7.2 Üretim, replay ve değerlendirme aynı tespit yolunu kullansın (Yüksek)
- **Sorun:** `olcum::degerlendir` (`olcum.rs` ~402-430) `dedektorleri_kur`'dan aldığı dedektörleri doğrudan
  çağırıyor; `Isleyici::olay_isle`'nin beyaz liste süzmesini (ve gelecekte eklenecek her ön işlemi) atlıyor.
  Aynı kayıt + aynı ayar + aynı beyaz liste ile `--tekrar-oynat` 0 alarm, `--degerlendir` 1 alarm verdi.
  (Varsayılan ayarlarla alınan mevcut CV rakamları bundan ETKİLENMİYOR: beyaz liste boş.)
- **Yapılacaklar:** `degerlendir` içinde ayrı dedektör döngüsü yerine `Isleyici` yolunu kullan (alarmları
  toplayan, hiçbir dış kanala yazmayan bir `AlarmKanali` ile). Gerekirse `Isleyici`'ye "alarm toplayıcı"
  yardımcısı ekle. `benchmark`'taki dedektör-başına süre ölçümü (ayrı çağrı) kalabilir, ama amacını yorumla
  belirt. Yinelenen mantığı kaldır.
- **Kabul (testli):** Aynı girdi + ayar + beyaz liste verilince `tekrar` ve `degerlendir` AYNI alarm listesini
  üretir (beyaz listeli ve listesiz iki vaka). Faz 1 tohum sonuçları varsayılan ayarda öncekiyle bayt bayt aynı
  ya da fark açıklanmış.
- **Commit:** `refactor: degerlendirme ve replay Isleyici yolunu kullanir`

### 7.3 Alarm metninde hassas URL değerlerini maskele (Yüksek)
- **Sorun:** `injection.rs` alarm açıklamasına ve kanıta çözülmüş yolu (sorgu dahil, 120 karaktere kısaltılmış)
  koyuyor; bu metin `olaylar.db`'ye (silinemez), panele ve açıksa Telegram'a (`telegram.rs` `mesaj_metni`)
  gidiyor. URL'deki parola sıfırlama anahtarı/token/e-posta kalıcı kayda ve telefona sızabilir. Kısaltma ve
  kontrol karakteri temizliği var, değer maskeleme yok.
- **Yapılacaklar:**
  - Tespit ÖZGÜN (çözülmüş) yol üzerinde kalsın; alarmın `aciklama` ve `kanit` metni kanallara verilmeden önce
    `yol_maskele()` ile temizlensin: sorgu parametre DEĞERLERİ `***`; yol bölümlerinde token benzeri
    parçalar (örn. ≥ 20 karakterlik hex/base64 benzeri) `***`.
  - Gösterilebilir değerler açık bir izin listesiyle belirlensin (örn. yalnızca eşleşen kuralın KISA eşleşen
    parçası, kural adı, parametre ADLARI). Karar ve gerekçe günlükte.
  - Aynı maskeleme, yola/sorguya metin koyan TÜM dedektörlere uygulansın (`grep` ile `kayit.yol` kullanan
    `aciklama`/`kanit` üretimlerini tara: injection, tarama, id_tarama, oturum, populasyon...), ayrıca
    `--acikla` ve `--tekrar-oynat --ozet` JSON çıktısına.
  - Zaten kaydedilmiş alarmlara dokunma (zincir korunur); bunu dokümana yaz.
- **Kabul (testli):** `?token=abc123gizliXYZ&q=' or 1=1--` içeren satırda `abc123gizliXYZ` ne `aciklama`da ne
  `kanit`te ne Telegram mesajında ne panel API cevabında geçer; kural adı ve saldırı kalıbı hâlâ görünür.
  Kontrol karakteri ve uzunluk sınırı testleri bozulmaz.
- **Commit:** `fix: alarm aciklama ve kanitinda sorgu degerleri maskelenir`

### 7.4 "Doğru alarm" ölçütünü netleştir (Orta)
- **Sorun:** `olcum.rs` ~439: tek kaynaklı alarmda satır herhangi bir saldırı olarak etiketliyse doğru sayılıyor
  (tür farkı önemsiz); `ip = "dağıtık"` alarmları zaman aralığı örtüşen BİRDEN FAZLA bölüme yazılıyor.
  Bu, "şüpheli trafik fark edildi mi?" ölçüsüdür; "doğru türde, doğru kampanyada yakalandı mı?" ölçüsü değildir.
- **Yapılacaklar:** Raporda iki ayrı ölçü ver: (1) mevcut "fark edildi" ölçüsü (adını açıkça öyle koy), (2) "tür
  uyumlu" (alarm türü bölüm türüyle eşleşir) ve dağıtık alarmlar için "kampanya eşleşmesi" (her alarm en çok
  BİR bölüme: zamanı örtüşen bölümler arasından tür uyumlu ve başlangıcı en yakın olan). Bağımlılık: 7.2.
- **Kabul:** Faz 1 tohumları yeniden koşturuldu; yeni ölçülerle stuffing/spray yakalama sayıları ayrıca
  raporlandı; rakamlar düşerse README, `docs/kiyas.md`, `docs/olcumler.md` ve `docs/ozgecmis-maddesi.md`
  düzeltildi (örneğin spray'in büyük kısmının "yavaş tek-IP" kuralıyla yakalandığı ayrımı). Eşzamanlı bölüm
  testi eklendi.
- **Commit:** `feat: tur ve kampanya uyumlu dogruluk olculeri`

### 7.5 Farklı olaylar tek alarma düşmesin (Orta, denetim kaydı)
- **Sorun:** `storage.rs` `UNIQUE(tur, ip, zaman)` + `INSERT OR IGNORE`: aynı IP'den aynı saniyede aynı türde iki
  FARKLI olay (farklı açıklama) gelirse ikincisi sessizce atlanır; konsolda görülen alarm sonradan
  incelenemez. (Güvenlik incelemesinde D4 olarak ertelenmişti; denetim kaydı için delil kaybı.)
- **Yapılacaklar:** Tekrar işlemeyi engelleyen anahtarı olayın içeriğine bağla (örn. `(tur, ip, zaman, aciklama)`
  ya da kaynak olay kimliği). SQLite'ta UNIQUE kısıtı sonradan değiştirilemez: yeni DB'ler için yeni şema,
  mevcut DB'ler için GÜVENLİ göç tasarla (yeni tabloya `id`/`hash`/`onceki_hash` KORUNARAK kopyalama, tek
  işlemde, göç öncesi yedek dosya). Tasarımı `docs/tasarim-olay-kimligi.md`'ye yaz. Hash zinciri formatı
  (hash'e giren alanlar) DEĞİŞMEZ.
- **Kabul (testli):** (a) aynı saniye/IP/tür, farklı açıklama → iki kayıt; (b) aynı log yeniden taranınca çift
  kayıt yok; (c) göç sonrası eski DB'de kayıt sayısı, hash'ler ve `son_hash` AYNI, `--dogrula` SAĞLAM, tetikleyiciler
  yerinde; (d) göç yarıda kesilirse eski DB bozulmaz. Bağımlılık: 7.1.
- **Commit:** `fix: alarm tekrar anahtari olay icerigine baglandi (guvenli goc)`

### 7.6 ID tarama eşiği ve bellek sınırı tek sabit olsun (Orta)
- **Sorun:** `ayarlar.rs` ~464 `esik_farkli_id` için 2-100 000 kabul ediyor; `id_tarama.rs` kaynak başına en çok
  `MAKS_ISTEK = 512` istek tutuyor (satır ~177), yani 513+ eşik ASLA tetiklenemez ve panel bunu söylemiyor.
- **Yapılacaklar:** `MAKS_ISTEK`'i `pub const` yap, doğrulama üst sınırı o sabitten türesin (ya da sınır
  gerekçeyle artırılıp bellek testi güncellensin; karar günlükte). Panel formu gerçek sınırı göstersin (ayar
  doğrulama aralığını backend'den alsın ya da HTML `max`'ını sabitten üretsin, elle yazılı ikinci bir sayı
  kalmasın).
- **Kabul (testli):** eşik = sınır kabul, sınır + 1 ret ve açıklayıcı hata; panel formu aynı sayıyı gösterir;
  mevcut bellek sınırı testleri geçer.
- **Commit:** `fix: id_tarama esigi bellek sinirini asamaz`

---

## FAZ 7B: Panel

### 7.7 Açık canlı akış oturuma bağlı olsun (Orta)
- **Sorun:** `panel.rs` `api_canli` yetkiyi yalnızca bağlantı AÇILIRKEN kontrol ediyor. Çıkış, oturum süresi
  dolması ya da şifre değişince kapatılan oturumun açık SSE akışı alarm almaya devam eder (güvenlik
  incelemesinde D2).
- **Yapılacaklar:** Akış, kendi oturum anahtarının geçerliliğine bağlansın: oturum iptal/süre sonu/şifre
  değişiminde akış sonlansın (örn. `GirisYoneticisi` içinde oturum başına iptal sinyali, ya da akışa periyodik
  `oturum_gecerli` denetimi; seçimi gerekçelendir). Diğer oturumlar etkilenmesin.
- **Kabul (testli, gerçek dinleyici + akış istemcisiyle):** (a) çıkıştan sonra aynı oturumun açık akışı kapanır;
  (b) iki oturum açıkken yalnızca çıkış yapanınki kapanır; (c) şifre değişince bu oturum dışındakilerin akışı
  kapanır; (d) süresi dolan oturumun akışı kapanır.
- **Commit:** `fix: acik SSE akislari oturum iptali ve suresine baglanir`

### 7.8 Denetim durumu: zincir ve çapa ayrı, doğrulama arka planda bir kez (Orta)
- **Sorun:** CLI `--dogrula` zinciri VE çapaları doğruluyor; panelin `/api/denetim` ucu yalnızca zinciri.
  İkisi aynı "sağlam" kelimesini farklı kapsamla söylüyor. Ayrıca panel her açık sekme için dakikada bir
  (`panel.js` ~620) tüm zinciri senkron SQLite ile baştan tarıyor (`panel.rs` ~200).
- **Yapılacaklar:**
  - Doğrulamayı tek bir arka plan görevinde (`spawn_blocking`) periyodik çalıştır, sonucu (zincir durumu,
    çapa durumu AYRI, doğrulama zamanı, süresi) önbellekte tut; `/api/denetim` önbellekten dönsün.
  - "Şimdi doğrula" düğmesi bir doğrulama tetiklesin (art arda tıklamada yığılma olmasın).
  - Panel iki durumu ayrı göstersin: "Zincir: sağlam/bozuk", "Çapa: sağlam/bozuk/yok (sondan silme
    denetlenemiyor)", ve son doğrulama zamanı.
  - Zamanlayıcı/hesaplama sekme sayısından bağımsız olsun. Bağımlılık: 7.1 (salt-okunur açılış).
- **Kabul (testli):** çapa yokken panel "çapa yok" der (kendini "sağlam" saymaz); çapada fark varken zincir
  sağlam, çapa bozuk görünür; 10 eşzamanlı istek tek doğrulama çalıştırır.
- **Commit:** `feat: denetim durumu zincir/capa ayri ve arka planda tek dogrulama`

### 7.9 Maskelenmiş kanıtı kalıcı sakla (Orta, İSTEĞE BAĞLI, tasarım kararı gerekir)
- **Sorun:** `kanit` (neden bu alarm) yalnızca canlı akışta ve ekranda; geçmiş alarm API'si ve veritabanında
  yok. Sonradan inceleme gerekçesiz kalıyor. Kanıtın zincir dışı tutulması bilinçli bir karardı (hash formatı
  değişmesin), bu yüzden dikkatli tasarla.
- **Yapılacaklar:** Bağımlılık: 7.3 (yalnızca MASKELENMİŞ kanıt saklanır). Zinciri bozmadan seçenekler: ayrı
  `alarm_kanitlari(alarm_id, metin)` tablosu (hash'e dahil değil, silinemez tetikleyicili) ya da hash'e dahil
  edip şema sürümü artırma. Seçimi ve bütünlük sonucunu (kanıtın zincirle korunup korunmadığı) dokümana yaz.
  Geçmiş alarm ayrıntısı panelde kanıtı göstersin.
- **Kabul:** Yeni alarmın kanıtı yeniden başlatma sonrası panelde görünür; `--dogrula` etkilenmez; maskeleme
  testleri (7.3) kalıcı kayıt için de geçer; eski kayıtlarda "kanıt yok" doğru gösterilir.
- **Commit:** `feat: maskelenmis alarm kaniti kalici (zincir disi tablo)`

---

## FAZ 7C: Dayanıklılık

### 7.10 Sınırlı kuyruklar ve kesin satır sınırı (Orta)
- **Sorun:** `servis.rs` log satırı kanalı `unbounded_channel` (yorumunda kabul edilmiş), Telegram kuyruğu da
  sınırsız; tüketici yetişmezse bellek büyür. `takip.rs`'te 64 KiB sınırı yalnızca TAMAMLANMAMIŞ satırda ve
  `read_until` döndükten SONRA denetleniyor; tamamlanmış çok büyük satır belleğe girer. README'deki "bütün
  yapılar bellek sınırlıdır" iddiasıyla uyumsuz.
- **Yapılacaklar:**
  - Log kanalını sınırlı yap; geri basınç tercih edilir (okuyucu bekler, dosya zaten diskte), seçimi
    gerekçelendir. Telegram kuyruğu sınırlı olsun; taşınca en eskiyi at ve SAY (mevcut "bastırılan" sayacıyla
    birleştir).
  - Okuma döngüsünde satır uzunluğunu OKURKEN sınırla (örn. `take`/parça parça okuma): MAKS_SATIR'dan uzun
    satırın kalanını yeni satıra kadar atla, `uzun_satir` sayacını artır ve panelde göster.
  - Sınıra takılan/düşen her şey SAYILSIN ve panelde görünsün (sessiz kayıp yok).
- **Kabul (testli):** (a) tüketici yavaşken bellek üst sınırı aşılmaz (kuyruk uzunluğu sınırı); (b) 10 MB'lık
  tek satırlı dosyada bellek sınırlı kalır, sonraki normal satırlar okunur; (c) düşen/atlanan sayaçları doğru.
- **Commit:** `fix: sinirli kuyruklar ve okurken satir siniri`

### 7.11 Brute force IP başına kuyruk sınırı (Düşük-Orta)
- **Sorun:** `bruteforce.rs` IP başına `VecDeque` yalnızca zaman penceresiyle sınırlı; tek IP pencere içinde
  milyonlarca başarısız istek yollarsa kuyruk büyür (diğer dedektörlerde eleman üst sınırı var).
- **Yapılacaklar:** Kuyruk üst sınırı (eşikten yeterince büyük; `id_tarama`'daki gibi `pub const`), ayar
  doğrulaması eşiğin bu sınırı aşmasına izin vermesin (7.6'daki ilke). Alarm mantığı (pencerede ≥ eşik) değişmesin.
- **Kabul (testli):** 1 milyon istekte kuyruk ≤ sınır; mevcut brute force testleri ve değerlendirme sonuçları
  aynı; eşik > sınır reddedilir.
- **Commit:** `fix: brute force kuyruk siniri`

### 7.12 Tek seferlik taramada kayıtları bellekte biriktirme (Düşük)
- **Sorun:** `main.rs` `tek_seferlik_tara` her geçerli `LogKaydi`'ni `Vec`'e koyup sonda en çok 401/403 alan
  IP'leri hesaplıyor; yalnızca sayaç gerekiyor.
- **Yapılacaklar:** Okurken `IP → adet` sayacı tut (401/403), sonda ilk 10'u yaz; `analiz.rs` mantığıyla aynı
  sıralama/eşitlik davranışı korunsun, tek geçiş.
- **Kabul (testli):** Çıktı eski yöntemle aynı (eşitlik sırası dahil); büyük dosyada bellek kayıt sayısıyla
  artmaz.
- **Commit:** `perf: tek seferlik tarama IP sayacini okurken tutar`

### 7.13 Windows'ta log dosyası değişimini güvenilir tanı (Orta-Düşük)
- **Sorun:** `takip.rs` dosya kimliği Windows'ta alınmıyor (`dosya_kimligi` → `None`); yalnızca
  `yoldaki.len() < konum` bakılıyor. Eski dosyanın yerine, kontrol anında okuma konumundan ESİT ya da BÜYÜK
  yeni dosya geçerse değişim görülmez ve guard eski dosyada kalır. Yeni/küçük loglarda gerçekçi.
- **Yapılacaklar:** Std'de kararlı dosya kimliği yok. Seçenekler: (a) güvenilir, bakımda bir crate
  (örn. `same-file`; eklemeden önce `cargo audit/deny` ve bakım durumunu doğrula) ya da (b) bağımlılıksız
  "başlık parmak izi": açık dosyanın ilk N baytının özetini sakla, yoldaki dosyanınkiyle karşılaştır
  (kopya-kırp için mevcut `len < konum` kalır). UYARI: oluşturulma zamanına (`created()`) güvenme; NTFS "dosya
  sistemi tünellemesi" aynı adla hızlıca yeniden oluşturulan dosyada eski oluşturma zamanını koruyabilir
  (doğrula). Seçimi gerekçelendir.
- **Kabul (testli, Windows):** (a) eski dosya yeniden adlandırılıp yerine ESİT boyutlu yeni dosya konunca yeni
  satırlar okunur; (b) BÜYÜK yeni dosyada da; (c) kopya-kırp senaryosu çalışmaya devam eder; (d) normal
  eklemede gereksiz yeniden açma olmaz. Linux/unix yolu (inode) davranışı değişmez.
- **Commit:** `fix: Windows'ta log dosyasi degisimi parmak iziyle taninir`

### 7.14 TLS "süresi doldu" hesabı (Düşük)
- **Sorun:** `tls.rs` `kalan_gun()` `(bitis - zaman).num_days()` (sıfıra doğru keser). Süresi birkaç saat önce
  dolmuş sertifika `0` gün döner ve "0 gün içinde doluyor" diye tarif edilir.
- **Yapılacaklar:** Süre kararı bitiş ANI ile şimdiyi doğrudan karşılaştırsın (`bitis <= zaman` → doldu); gün
  sayısı yalnızca gösterim olsun (doldu ise "N saat/gün önce doldu", dolmak üzereyse saat/gün).
- **Kabul (testli):** 5 saat önce dolan → "süresi doldu"; 3 gün önce dolan → "süresi doldu"; 23 saat kalan →
  "yakında doluyor" (doldu DEĞİL); tam sınır anında davranış tanımlı.
- **Commit:** `fix: TLS bitis kontrolu aniyla yapilir, gun yalniz gosterim`

---

## FAZ 7D: Yapı ve dokümanlar

### 7.15 CLI modlarını tek seçim olarak modelle (Düşük)
- **Sorun:** `config.rs` çok sayıda bağımsız bayrak; `main()` erken çıkışlı dallarla büyümüş. Çakışan
  seçeneklerde kullanıcı hata almak yerine önce gelen dalın sonucunu alabiliyor (örn. `--dogrula` ile `--panel`).
- **Yapılacaklar:** `Komut`/`CalismaModu` enum'u (Servis, TekSeferlik, Dogrula, CapaYaz, SifreSifirla,
  Benchmark, Degerlendir, TekrarOynat, Acikla, HesapAcikla, TlsDenetle...). Her komutun hangi seçeneklerle
  kullanılabileceği açık olsun; uyumsuz birleşimler (`--dogrula --panel`, iki çevrimdışı mod, vb.) açıklayıcı
  hata + çıkış kodu 2 versin. Mevcut geçerli kullanımlar AYNEN çalışsın.
- **Kabul (testli):** Eski geçerli birleşimlerin hepsi aynı sonucu verir; uyumsuz birleşimler hata verir;
  `main()` anlamlı biçimde kısalmış (komut başına bir fonksiyon).
- **Commit:** `refactor: CLI komutlari enum, uyumsuz secenekler hata`

### 7.16 Eski açıklamaları güncelle (Düşük)
- **Yapılacaklar:** (a) `CLAUDE.md`: Telegram çapası artık var (gelecek iş olarak anlatılmasın); "Çalışma şekli
  (öğrenme projesi)" bölümünü otonom protokole göre güncelle; (b) `src/alert.rs` ve diğer modül yorumlarında
  Telegram "ileride eklenecek" geçen yerleri düzelt (`grep -rn "ileride\|ileriki" src/`); (c) README'deki "bütün
  dedektör yapıları bellek sınırlıdır" iddiasını 7.10/7.11 sonucuna göre doğrula/düzelt ve sınırsız kalan
  bir şey varsa açıkça yaz; (d) bu fazın bulgularından ve düzeltmelerinden "Sınırlar" ve "Tasarım kararları"
  bölümlerine ekle. Bağımlılık: 7.1-7.14.
- **Kabul:** `grep` ile eski ifadeler kalmamış; dokümandaki her iddia koddaki davranışla uyumlu.
- **Commit:** `docs: faz 7 sonrasi dokumanlar guncellendi`

### 7.17 Demo site düzeltmeleri (AYRI DEPO: `../portfoy-demo`)
- **Sorunlar (hepsi demo sitenin kendi deposunda):**
  - `cargo fmt --check` ve katı `clippy` başarısız; Clippy'nin bildirdiği tek hata `src/erisim_logu.rs` ~92'de
    elle yazılmış karakter aralığı kontrolü.
  - Oturumlar sunucu tarafında süresiz: `db.rs` `oturum_kullanicisi` sorgusunda süre/oluşturma zamanı
    denetimi yok.
  - Şifre değişimi ile güvenlik olayı kaydı iki ayrı yazım (`sifre_guncelle`: `UPDATE` sonra `INSERT`); ikincisi
    hata verirse şifre değişmiş ama denetim olayı eksik kalır. Şifre değişimi DİĞER oturumları kapatıyor mu
    ÖNCE DOĞRULA (çağıran kodu oku); kapatmıyorsa kapatsın.
- **Yapılacaklar:** Clippy'nin önerdiği aralık kontrolü; oturumlara son kullanma zamanı (TTL, ör. 12 saat;
  süresi dolanı sorguda yok say ve temizle); şifre değişimi + olay kaydı + diğer oturumların silinmesi TEK
  işlemde (transaction). `cargo fmt`. README'yi güncelle. "Bilerek güvenli demo" ilkesi ve guard ile log/DB
  sözleşmesi (oturum özeti alanı, tablo adları) AYNEN korunsun.
- **Kabul (testli):** demo'da `cargo fmt --check`, `cargo clippy -- -D warnings`, `cargo test` yeşil; süresi
  dolmuş oturum reddedilir; şifre değişiminde `sifre_degisiklikleri` kaydı atomik (olay yazımı zorla
  başarısız edilince şifre DE değişmez); diğer oturumlar kapanır; guard `--degerlendir`/demo uçtan uca
  akışı eskisi gibi çalışır.
- **Commit (demo deposunda):** `fix: oturum suresi, atomik sifre degisimi, clippy/fmt`

---

## Faz 7 bitiş raporu (`YOL_HARITASI.md`'deki şablon + şunlar)

1. Her görev için: değişen dosyalar, eklenen testler, kabul kriteri ✅/❌.
2. Yeniden koşturulan Faz 1 ölçümleri: önceki `docs/kiyas.csv` ile fark tablosu (7.2, 7.4) ve dokümanlarda
   yapılan düzeltmeler.
3. Test sayısı (öncesi 175 + demo 9) ve `scripts/kontrol.ps1` sonucu; demo için ayrıca fmt/clippy/test.
4. Bilerek yapılmayanlar/ertelenenler ve nedenleri.
