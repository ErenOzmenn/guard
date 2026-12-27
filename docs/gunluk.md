# Çalışma günlüğü

Kararlar, planlar ve plandan sapmalar. En yeni en altta.

## 2026-11-28

### 0.1 Güvenlik kod incelemesi
Plan: listelenen dosyaları saldırgan gözüyle oku; YOL_HARITASI'ndaki kontrol listesinin her maddesine
"sorun yok (neden)" ya da "bulgu" yaz; iddiaları bağımlılık kaynağından ve geçici DB ile doğrula. Kod değişmez.

Sonuç: `docs/guvenlik-inceleme.md`. 1 Yüksek, 6 Orta, 8 Düşük bulgu.
- Argon2 varsayılan parametreleri ve sabit zamanlı karşılaştırma crate kaynağından doğrulandı
  (argon2 0.6.0, phc 0.6.1).
- O6 (dış çapa yok) bilerek 4.3'e bırakıldı: planda zaten o adımın konusu.
- Makinede Python ve sqlite3 CLI yok; `--dogrula` kurcalama denemesi birim testlerine dayanıyor,
  binary yalnızca sağlam DB üzerinde denendi.
- `cargo install --locked cargo-audit cargo-deny` 0.2 için kuruldu.

### 0.1b Bulguları düzelt
Plan: her Yüksek/Orta bulgu için önce kırmızı test, sonra düzeltme, ayrı commit.
- Y1: kırmızı 4 test (20 000 uydurma ad, sert sınır, tek kullanıcıya 10 000 deneme, IP kümesi).
  Karar: sınır dolunca yalnızca başarısız giriş olayları atlanır; başarılı giriş/işlem gibi profil
  kuran olaylar profili olmayan bir girdiyi çıkarıp yer açar. Uydurma ad gerçek hesabı itemez.
  Sınır dolu IP kümesinde yeni IP eklenmez (sonraki her farklı IP "yeni" sayılmaya devam eder: bilinçli).
- O1+O5: kırmızı testte 20 paralel yanlış denemenin 20'si de doğrulamaya ulaştı. Deneme artık doğrulamadan
  önce aynı kilit altında kaydediliyor, eşzamanlı Argon2 en fazla 2. Şifre değiştirme aynı sayacı kullanır.
- O2: kontrol karakterleri konsolda `\u{1b}` biçiminde kaçırılıyor (tek nokta: `KonsolKanali`).
- O3: kırmızı testte okuma hatası sonrası 3 yerine 1 olay geldi (olay kaybı doğrulandı). Satır düzeyi
  hata atlanır, sorgu düzeyi hatada id'ler ilerlemez.
- O4: kırmızı testte NULL'lanan hash'ler yeniden mühürlenip zincir "sağlam" çıktı. Mühürleme artık
  yalnızca şema göçüyle aynı işlemde. Kullanıcının mevcut olaylar.db'si zaten göç görmüş, etkilenmez.
- Ertelenen: O6 → 4.3 (plan adımı). D1–D8 Düşük: `docs/guvenlik-inceleme.md`'de gerekçeleriyle.

### 0.2 Kalite kapıları
Plan: `scripts/kontrol.ps1` (fmt, clippy -D warnings, test, audit, deny), `deny.toml`, `forbid(unsafe_code)`,
CI dosyası.
- Kod daha önce hiç rustfmt'ten geçmemişti. `rustfmt.toml` ile `max_width = 120` seçildi (Türkçe uzun
  tanımlayıcılar; 100'de çok fazla satır bölünüyordu) ve tek seferde biçimlendirildi (16 dosya, yalnızca biçim).
- Clippy: 4 `manual_is_multiple_of`, 2 test içi `field_reassign_with_default` düzeltildi. `--all-targets` ile
  testler de kapsamda.
- `cargo audit`: 226 crate, bilinen açık yok. Tek uyarı RUSTSEC-2026-0543 (chrono bakımsız, düzeltilmiş
  sürüm yok). **Karar:** `--deny warnings` KULLANILIYOR ama bu kimlik `--ignore` ile ve deny.toml'da gerekçeyle
  istisna. Böylece yeni bir bakımsız/yanked uyarısı kapıyı kırmızıya çevirir; bilinen tek uyarı görünür kalır.
  chrono'nun yerine geçecek crate (ör. jiff) ayrı bir iş olarak değerlendirilmeli; şimdilik açık sayılmaz.
- `cargo deny`: proje crate'i lisanssız olduğu için hata verdi. `publish = false` eklendi (yayımlanmayacak),
  lisans kararı Faz 6'da kullanıcıya sorulacak. Kullanılmayan `BSD-2-Clause` izni çıkarıldı.
  Kalan uyarılar: `core-foundation` ve `syn` iki sürüm (reqwest/rustls ve derive zinciri); `multiple-versions = "warn"`.
- Kodda `unsafe` yok → `#![forbid(unsafe_code)]`.
- `.github/workflows/ci.yml` hazır (Linux + Windows; push yapılmadı).
- Not: Windows PowerShell 5.1 BOM'suz UTF-8 betikteki Türkçe karakterleri bozuyor; `kontrol.ps1` BOM'lu.
- Araç: cargo-audit ve cargo-deny 0.22.2 `cargo install --locked` ile kuruldu.

### 0.3 Etiketli sahte log üreteci
Plan: `src/uretec.rs` çekirdek + `src/bin/loggen.rs` arayüz; normal trafik akış halinde, saldırılar
bölüm (episode) olarak önceden üretilip zamana göre araya karıştırılır; her satıra etiket.
Kararlar:
- **Kendi PRNG'miz (SplitMix64).** `rand`'ın `StdRng` algoritması sürümler arasında garanti edilmiyor;
  "aynı tohum aynı log" kabul kriteri kütüphane güncellemesiyle bozulmasın.
- **Çekirdek paylaşımı `#[path]` ile.** Paket yalnızca binary (lib yok); loggen çekirdeği `#[path]` ile
  içeri alıyor, ana crate ise `#[cfg(test)] mod uretec` ile parser uyumunu test ediyor. Lib+bin yapısına
  geçiş 4.1'de (ortak olay tipi) ele alınacak. `loggen` için `test = false`, `default-run = "portfoy-guard"`.
- **Etiket birimi bölüm.** `etiketler.csv`: `satir,etiket,tur,bolum,ip,not`. Ölçüm hem satır hem bölüm
  düzeyinde yapılabilir; tespit "bölümde en az bir doğru alarm" olarak değerlendirilecek (0.4).
- **Zor normaller** (`not = zor:*`): şifresini unutan kullanıcı (3-4 yanlış + başarı), arama motoru botu
  (10-15 sayfa, ~%30 404), saldırı kalıbına benzeyen masum aramalar (`l'oreal`, `sleep (uyku) fonu`,
  `union yatirim select fonu`). Amaç yanlış pozitif ölçümünü dürüst yapmak.
- **Bilinçli atlatma yükleri:** SQLi listesinde iki örnek (`/**/` ile gizlenmiş UNION, boolean `AND 1=1`)
  mevcut kurallara takılmayacak biçimde; recall'u şişirmemek için.
- Saldırgan IP'leri 203.0.113.0/24'ten sırayla (bölüm numarasına göre); 254'ten fazla bölümde IP tekrar eder
  (farklı zamanlarda). Normal trafik 192.0.2.0/24 ve 198.51.100.0/24.

Doğrulama (tohum 42, 1 000 000 satır, release, 1.2 sn): iki üretimin log ve etiket dosyalarının SHA-256'sı
aynı; guard tek seferlik taramada `1000000 geçerli kayıt, 0 bozuk satır`. Etiketler: normal 991 907
(zor normal 7 163); her saldırı türünden 50 bölüm: brute_force 1 844, sql_injection 589, xss 301,
tarama 937, cok_404 3 503, saldiri_araci 919 satır.
İlk gözlem (ölçüm değil, 0.4'te ölçülecek): injection dedektörü 860 alarm verdi; tekrar bastırması yok,
her saldırı satırı ayrı alarm.

### 0.4 Benchmark ve tespit metrikleri
Plan: `src/olcum.rs`; `--benchmark LOG` ve `--degerlendir LOG CSV`; sonuçlar `docs/olcumler.md`.
Kararlar:
- **Bellek ölçümü özellik bayrağıyla** (`--features olcum`, `peak_alloc`): sayan global allocator
  üretim derlemesine girmesin. Ölçülen şey heap tepe artışı, RSS değil (dokümanda açıkça yazıyor).
  Alternatif (Windows API ile PeakWorkingSet) `unsafe` gerektiriyordu; `forbid(unsafe_code)` korunuyor.
- **Değerlendirme birimi:** alarm, onu tetikleyen satırın etiketiyle eşlenir (alarm IP'si = satır IP'si).
  Precision tür fark etmeksizin "kaynak doğru mu"; recall bölüm düzeyinde ve tür eşleşmeli.
- Ölçüm modları olay veritabanını açmaz, kanallara (konsol, Telegram) bir şey göndermez; SQLite ölçümü
  geçici dosyada yapılıp silinir.
- Hız 3 tekrarın ortancası.

Sonuçlar ve beklenmeyenler (`docs/olcumler.md`):
- Recall her türde 1.000: döngüsel (üreteci dedektörü bilen yazdı); başarı iddiası olarak KULLANILMAYACAK.
- sql_injection precision 0.82-0.85: bütün YP'ler masum `sleep (uyku) fonu` aramasından (95/95 doğrulandı).
- Alarm yorgunluğu: 50 SQLi bölümü ~560 alarm. brute_force/cok_404 uzun bölümlerde yeniden alarm.
- Uçtan uca işlem, parse + dedektör toplamından ~1 µs/satır yavaş (şüphe: her satırda `Local::now()`
  biçimlendirme; profil çıkarılmadı). SQLite: alarm başına ~2.4 ms.
- Plan etkisi (Faz 0): yukarıdaki üç bulgu (SQLi `sleep` kuralı, alarm tekrarı, satır başı zaman damgası) Faz 2
  (explain/whitelist) ve sonrası için aday; Faz 0 kapsamında düzeltilmedi.

### 1.1 Saldırı simülatörü
Plan: `src/bin/saldiri_sim.rs`; üç senaryo (brute, spray, stuffing), yalnızca 127.0.0.1, XFF ile belgeleme
IP'leri, hız ve toplam sınır, `senaryo-<ad>.json` özeti.
Kararlar:
- **Hedef doğrulama iki katlı:** ayrıştırılmış host `127.0.0.1` VE yazılı adres `http://127.0.0.1` ile
  başlamalı (ayrıştırıcı `http://2130706433`'ü de 127.0.0.1'e çeviriyor; testte yakalandı). localhost, ::1,
  https, kullanıcı bilgisi, yol reddedilir. Yönlendirme izlenmez, sistem proxy'si kullanılmaz.
- **Kullanıcının demo verisi korunur:** demo siteye isteğe bağlı `PORTFOY_DEMO_PORT` eklendi (portfoy-demo
  `7e45cb8`); simülasyon geçici klasörde, boş veritabanıyla açılan ikinci örneğe (127.0.0.1:3100) karşı
  çalışır. Şifre listesinde demo şifreleri yok: başarılı giriş/oturum oluşmaz (302 görülürse uyarı).
- **IP'ler:** 203.0.113.1-254, fazlası her biri ayrı /64 olan `2001:db8::/32` (RFC 3849 belgeleme bloğu).
  Senaryolar ayrık IP aralıkları kullanır (brute 10, spray 21-25, stuffing 101+) → aynı logda ayrılabilir.
- Varsayılanlar: brute 30 deneme/60 sn/1 IP; spray 2 şifre x 30 hesap, 5 IP, 900 sn (IP başına 12 deneme,
  dakikada <1); stuffing 300 IP, IP başına 1-2, 181 farklı hesap (3'ü gerçek), 1800 sn, hepsi aynı tarayıcı UA.
- Plan tohumla belirlenir (üretecin SplitMix64'ü paylaşılıyor). `--kuru` istek göndermeden planı özetler.
- Demo sitede önceden var olan bir clippy uyarısı (`manual_range_contains`) var; kapsam dışı, dokunulmadı.

### 1.2 Baseline ölçüm
Plan: (a) demo sitede simülatörün üç senaryosunu guard'dan geçir; (b) normal trafikle karışık, tekrarlanabilir
veri için loggen'e dağıtık bölümler ekle ve per-IP kuralların ne yakaladığını ölç. Yeni dedektör yok.
- loggen: `spray` ve `stuffing` bölüm türleri (`DAGITIK_TURLER`), `--turler` ve `--dagitik-yogunluk` ile açılır.
  **Varsayılan üretim değişmedi:** Faz 0 komutu (tohum 42, 1 M) yeni binary ile bayt bayt aynı (SHA-256 eşit).
  Dağıtık IP'ler bölüm başına ayrı /64'ler (`2001:db8:<bölüm>:<k>::1`).
- `--degerlendir`'e "bölüm türü x alarm türü" matrisi eklendi (spray/stuffing'in alarm türüyle aynı adı yok).
- Sonuç (sentetik, 3 tohum): per-IP kurallar 30 spray ve 30 stuffing bölümünün HİÇBİRİNİ yakalamadı (0/30, 0/30).
  "Dağıtık düşük-yavaş saldırı muhtemelen kaçıyor" varsayımı (YOL_HARITASI, KANITLANMADI) **kanıtlandı**.
- Demo site sonucu: `docs/olcumler.md` "Faz 1 baseline".

### 1.3 Popülasyon dedektörü tasarımı
`docs/tasarim-populasyon.md`. Ana kararlar: veri kaynağı erişim logu (kullanıcı adı sinyali Faz 4.1'e);
kayan pencere + EWMA baz çizgi + yeni IP oranı + başarı oranı; ek "yavaş tek-IP" kuralı; bütün yapılar sınırlı;
spray için kapsam kısmi (kullanıcı adı olmadan düşük hızlı spraying ayırt edilemez).
Not: dokümana 1.4'te ölçümle bulunan revizyonlar ayrı bir bölüm olarak eklendi; ilk hali korunarak.

### 1.4 Popülasyon dedektörü uygulaması
Plan: `src/detectors/populasyon.rs` tasarıma göre; testler: normal trafikte alarm yok, stuffing alarm, spray,
bellek sınırı. **Ayar disiplini:** eşik/kural değişikliği yalnızca tohum 42'ye bakarak; 7 ve 2026 kontrol seti.
İlk uygulamanın 8 testi geçti; ama tohum 42'de stuffing yalnızca 2/10. Ölçümle bulunan ve her biri önce kırmızı
testle yakalanan kusurlar (ayrıntı tasarım dokümanında "Revizyonlar"):
1. Başarı oranı bütün girişler üzerinden → gündüz kapı hep kapalı. Düzeltme: yalnızca yeni IP'ler. (2 → 5/10)
2. Brute force + normal hatalar dağıtık sanılıyordu (bölüm dışı alarm). Düzeltme: IP başına en çok 2 deneme
   sayılır, yeni oranı IP başına. (5 → 9/10, kural düzeyinde bölüm dışı alarm kalmadı)
3. "Büyüyor" alarm yağmuru (IP sayısı her ikiye katlandığında). Düzeltme: pencere başına bir kez.
4. **Baz çizgi zehirlenmesi** (kontrol seti tohum 7'de iki eşzamanlı kampanya hiç alarm almadı; tanı çıktısıyla
   ortalama 2.0 → 3.2/dk, üst sınır 56 → 70 tırmandığı görüldü). Düzeltme: öğrenme yalnızca sakin dakikalarda
   (alarm penceresi dışı ve pencere bileşimi şüpheli değil) + α 0.01 + μ+3σ kırpma. Mekanizma testi:
   3 saatlik kampanya sonrası öğrenilen ortalama 3.90 iken düzeltmeden sonra < 0.5.
- **Kontrol setinin bozulması:** 4. kusur tohum 7'de bulundu. Düzeltme eşik ayarı değil, hata düzeltmesi; yine
  de 7 artık "görülmemiş" sayılmaz. Bu yüzden hiç bakılmamış iki tohum (11, 99) üretildi; raporda ayrıca verildi.
- Ölçüm yöntemi düzeltmeleri (`olcum.rs`): (a) `ip = "dağıtık"` alarm zamanla eşlenir ([ilk, son + 10 dk]),
  çünkü alarmı kampanya sırasında gelen normal bir 401 tetikleyebilir; (b) aynı anda süren bölümlerin hepsi
  yakalanmış sayılır (precision alarm başına bir kez); (c) matrise ilk alarm gecikmesi eklendi.
- Süreç hatası (kayıt için): bir ara kıyas eski release binary'si ile alındı (test sonrası `--release`
  derlenmemişti); fark edilip bütün kıyas yeniden alındı. Raporlanan sayılar son binary'den.

### 1.5 Ayarlar ve entegrasyon
`ayarlar.json` → `populasyon` (11 alan, doğrulamalı: aralıklar, oranlar 0-1, sonlu sayılar, giriş yolları
`/` ile başlar, boşluk/`?` yok, 1-20 adet). `ALARM_TURLERI`'ne `dagitik_giris` (Telegram tür filtresi ve
panel filtresi bunu kullanır). Panelde "Dağıtık giriş saldırıları" ayar grubu; yol listesi için `liste` alan
tipi. Canlı uygulama testi: kapalı → açık ve eşik düşürme `ayarlari_uygula` ile yeniden başlatmadan etkili
(`isleyici::populasyon_ayari_yeniden_baslatmadan_uygulanir`). Geçersiz değerler testte reddediliyor.

### 1.6 Kıyas raporu
`docs/kiyas.md` + `docs/kiyas.csv` (`scripts/kiyas-tablosu.ps1` değerlendirme çıktılarından üretir, elle
aktarma yok) + `docs/kiyas.svg`. 5 tohum (42, 7, 2026 + hiç bakılmamış 11, 99), her biri 1 M satır:
stuffing per-IP 0/50 → 50/50, spray 0/50 → 40/50; `dagitik_giris` YP 0 (dağıtık saldırılı 5 M + saldırısız
5 M satır); ilk alarm ortanca stuffing 137-181 sn, spray 17-27 dk. Demo sitede gerçek HTTP ile tek koşu:
per-IP yalnızca brute'u yakaladı; popülasyon dedektörüyle üçü de (stuffing 38 sn, spray 674 sn).
Maliyet: 93 ns/satır, +0.5 MB heap; uçtan uca ~%3 yavaşlama.
Önemli sınır: sentetik normal trafikte dağıtık-benzeri zor durum yok; YP=0 gerçek trafik için iddia DEĞİL.

### 2.1 Replay modu
Plan: `--tekrar-oynat LOG [--ozet DOSYA]`; bellekte toplayan tek kanal; Telegram/olay deposu/panel hiç
kurulmaz; JSON özeti çalıştırma zamanı içermez (tekrarlanabilir).
Kararlar:
- "Deneme olarak işaretle" yerine **hiç yazmama** seçildi: denetim kaydı yalnızca canlı olayları taşısın,
  hash zinciri deneme kayıtlarıyla karışmasın.
- Güvence iki katmanlı: (1) replay dalı `main`'de olay deposu ve Telegram kurulmadan ÖNCE döner (ölçüm
  modlarıyla aynı `cevrimdisi_mod`); (2) kanal listesi testte doğrulanıyor (`AlarmKanali::ad`, yalnızca
  `toplayici`), Telegram açık ayarla bile.
- `AlarmKanali`'na `ad()` eklendi; canlı modda başlangıçta "Alarm kanalları: ..." yazılır.
- Hesap (site_db) analizi replay'e dahil değil; yalnızca log.
Doğrulama: `test-data/sample.log` iki kez → özet SHA-256 aynı, yeni `.db` oluşmadı; 7 alarm.
Not: varsayılan tek seferlik tarama (seçeneksiz) hâlâ `olaylar.db`'ye yazar; geçmiş incelemek için replay kullanılmalı.

### 2.2 Explain modu
Plan: `Alarm`'a `kanit: Vec<String>`; `Dedektor` trait'ine varsayılan gövdeli `acikla(&self, &LogKaydi)`
(mevcut imza bozulmadı); `--acikla SATIR|DOSYA:N`, `--hesap-acikla KULLANICI`.
Kararlar:
- **Kanıt kalıcı değil:** denetim kaydına yazılmıyor (hash zincirinin kayıt biçimi değişmesin, eski
  kayıtlar doğrulanabilir kalsın). Replay çıktısında, JSON özetinde, `--acikla`'da ve panelin canlı akışında
  ("Neden?" açılır listesi, yalnızca textContent) gösteriliyor. Panelin alarm listesinde (DB'den) yok.
- **Bağlamlı açıklama:** `DOSYA:N` ilk N-1 satırı dedektörlerden geçirir; durum gerçek (sayaçlar, pencere,
  baz çizgi). `acikla()` satır işlenmeden ÖNCEKİ durumu, kanıt SONRAKİ durumu gösterir.
- Popülasyon kanıtı koşulları ✓/✗ ile listeler (eşik, IP, yeni oranı, başarı, baz çizgi/ısınma).
- Hesap riski: alarm kanıtı etken listesi (+puan, neden, zaman); `--hesap-acikla` site DB'sini salt-okunur
  baştan işleyip kullanıcının skorunu, bilinen IP sayısını, işlem medyanını, penceredeki etkenleri yazar.
- Bütün çıktılar `kontrol_kacir`'dan geçer (saldırgan metni terminali bozamaz; testli).
Kabul: 7 alarm türünün her biri için "→ ALARM" + "kanıt: kural:" satırı testte doğrulanıyor
(`acikla::testler`, `hesap::testler::hesap_alarmi_etkenleri...`).
Örnek: Faz 0'daki SQLi yanlış pozitifi (`f1-42` satır 8719) açıklandı: eşleşen parça `"sleep ("`,
desen `(sleep|benchmark|pg_sleep)\s*\(`.

### 2.3 Beyaz liste
Plan: `ayarlar.json` → `beyaz_liste { ipler (IP/CIDR), yol_onekleri, user_agentlar }`; `src/beyaz_liste.rs`
(kendi CIDR eşleştirmesi, crate yok); işleyicide uygulama; sayaçlar; `--acikla` ve panel.
Kararlar:
- **Atla, bastırma değil:** eşleşen satır dedektörlerin HİÇBİRİNE gitmez. Alternatif (alarmı sonradan
  bastırmak) beyaz listedeki bir izleme botunun 401'lerini popülasyon penceresine ve baz çizgisine sokardı;
  ayrıca dağıtık alarm başka bir kaynağın satırıyla tetiklenebildiği için satıra göre bastırmak yanlış
  alarmları düşürürdü. Bedel: beyaz listedeki kaynak gerçekten saldırırsa yalnızca sayaçta görünür.
- **Görünürlük:** kural başına sayaç (`CalismaDurumu::beyaz_liste`) → panel Genel/Kaynaklar, `/api/durum`,
  tek seferlik özet, replay çıktısı ve JSON özeti. `--acikla` hangi kurala takıldığını yazar.
- Hesap alarmı: alarmın IP'si (son giriş IP'si) IP kuralına uyuyorsa gönderilmez, "ip ... (hesap_riski)"
  olarak sayılır.
- Eşleşme: IP alanı IpAddr'e çevrilemezse eşleşmez (panik yok); yol sorgusuz, iki kez URL-çözülmüş, küçük harf
  önek; UA büyük/küçük harf duyarsız alt metin.
- Doğrulama: CIDR önek 0-32/0-128, yol `/` ile başlar ve boşluk yok, UA en az 3 karakter (tek harflik kural
  her şeyi beyazlatırdı), liste başına en fazla 1 000 kural. Panel ve dosyadan gelen ayar aynı doğrulamadan geçer.
- `--degerlendir` beyaz listeyi uygulamaz (dedektörleri ölçer); replay uygular.
Doğrulama: 132 test; `sample.log` replay'inde `198.51.100.0/24` kuralıyla 7 alarm → 2, "11 satır atlandı"
raporlandı; geçici panel örneğinde sayaç satırı görüldü, geçersiz CIDR/UA 400 ile reddedildi.
Sınır: Faz 0'daki SQLi `sleep` yanlış pozitifi beyaz listeyle (`/arama` öneki) susturulabilir ama bu, aynı
yoldaki gerçek SQLi'yi de körleştirir; doğru çözüm kuralın kendisini daraltmak (ayrı iş, Faz 4.4 kurallar veri olarak).

### 3.1 IPv6 /64 gruplama
Plan: `detectors::ip_anahtari(&str) -> String`; brute force, tarama ve popülasyon sayaçlarının anahtarı.
Kararlar:
- IPv4 olduğu gibi; IPv6 → /64 öneki (u128 maske, `Ipv6Addr` Display ile kanonik yazım; büyük harf / baştaki
  sıfırlar aynı anahtar); IPv4-mapped IPv6 → IPv4; çözülemeyen değer olduğu gibi (panik yok).
- /64 sabit (ayar değil): RFC 6177 gereği abonelere en küçük /64 verilir; daha geniş gruplama (/56, /48)
  farklı abonelerin trafiğini birleştirip yanlış pozitif riski doğurur. İleride ayar olabilir.
- Alarmın `ip` alanı tetikleyen gerçek adres kalır (beyaz liste, panel, Telegram); grup açıklamada
  "(kaynak 2001:db8:5:6::/64)" ve kanıtta görünür.
- Popülasyon dedektöründe "farklı IP" artık "farklı kaynak": aynı /64 içinde 100 adres dağıtık sayılmaz (test).
- Hesap analizcisi (site_db) değişmedi: kullanıcı başına bilinen IP'ler adres düzeyinde (ayrı iş).
Doğrulama: 3 kırmızı test (brute force, cok_404, popülasyon) → yeşil; Faz 1 tohum 42 değerlendirme çıktısı
değişiklikten önce ve sonra bayt bayt aynı (sentetik dağıtık IP'ler zaten ayrı /64'ler).

### 3.2 Oturum ele geçirme dedektörü
Plan: demo site logunda oturumun yalnızca özeti; guard parser'ında isteğe bağlı alan; `OturumDedektoru`;
simülatöre `oturum` senaryosu; yanlış pozitif tartışması `docs/tasarim-oturum.md`.
Kararlar:
- **Veri:** log satırı sonuna `"oturum=<SHA-256 ilk 16 hex>"` (portfoy-demo). Ham kimlik loglanmaz (testli:
  logda 64 hex yok). Parser alanı isteğe bağlı okur; **eski guard yeni logu bozuk sayardı**, yeni guard eski
  logu okur → önce guard, sonra demo güncellenmeli (rapor notu).
- **Kural 1** varsayılanda kaynak VE user-agent değişimi ister (mobil ağ geçişi alarm vermesin); hassas mod
  ayarla. **Kural 2** çıkıştan sonra kullanım. Kaynak = `ip_anahtari` (/64).
- Simülatör: `oturum` ve `idor` senaryoları ayrı yol (`oturumlu` modülü). Şifre yalnızca `SIM_SIFRE` ortam
  değişkeninden, çerez değeri hiçbir yere yazılmaz; demo'nun README'deki test hesabı kullanıldı.
- Panel: ayar grubu, filtre, renk; `ALARM_TURLERI`'ne `oturum_ele_gecirme` ve (3.3 için) `id_tarama`.
Doğrulama: 7 birim testi; demo sitede (geçici örnek, 127.0.0.1:3101) senaryo: meşru ağ geçişi → alarm yok,
çalınan çerez (curl, 203.0.113.66) → alarm, çıkıştan sonra deneme (demo 401 döndü) → alarm. 8 satır, 2 alarm,
yanlış alarm yok. Gözlem: demo site çalınan çerezle isteğe 200 döndü (oturum IP'ye bağlı değil; yaygın).

### 3.3 IDOR / ID tarama dedektörü
Plan: `src/detectors/id_tarama.rs`; kaynak = oturum özeti varsa oturum, yoksa `ip_anahtari`; sayısal ID
sorgu parametreleri (`param_adlari`, varsayılan `id`); uç nokta başına değerlendirme.
Kararlar:
- **Kural:** pencerede (300 sn) ≥ 20 farklı ID VE (red oranı ≥ %50 YA DA ardışık ID oranı ≥ %80).
  Yol haritası "yüksek 403/404" diyordu; yalnızca ona bakmak, sitenin gerçekten IDOR'a açık olduğu (200
  döndüğü) en tehlikeli durumu kaçırırdı. Ardışıklık kuralı bunu yakalar (testli: hepsi 200, sıralı → alarm).
- **Kaynak oturum:** aynı NAT arkasındaki iki kullanıcı karışmaz (testli); oturum yoksa IP / /64.
- Sayısal olmayan, 18 haneden uzun ya da kodlanmış operatör içeren değerler ID sayılmaz (taşma ve sahte
  eşleşme yok); SQLi denemeleri (`id=1' OR ...`) bu dedektörü değil injection'ı tetikler.
- Bellek: kaynak başına 512 istek, en fazla 50 000 kaynak.
Doğrulama: 6 birim testi. Yanlış pozitif: 5 tohum Faz 1 verisinde (tohum başına ~50 000 `/islemler?id=`
isteği, rastgele ID, 200) **0 alarm**; aynı veride `oturum_ele_gecirme` de 0 (sentetik logda oturum alanı yok:
anlamlı bir FP ölçümü değil). Demo site (127.0.0.1:3101): demo hesabıyla 40 sıralı ID (38× 404) → 1
`id_tarama` alarmı (20. ID'de, %90 red, %100 ardışık) + 1 `cok_404` (aynı istekler 404 yağmuru; korelasyon
Faz 5.3'ün işi).
Süreç notu: simülasyon çıktısı `Select-Object -First` ile kesilince alt süreçler borusu kapandığı için
takıldı; görev durduruldu, 3101'de kalan geçici demo süreci kapatıldı, senaryo çıktı dosyaya yazılarak yeniden
çalıştırıldı.

### 4.1 Ortak olay tipi ve kaynaklar
Plan: `docs/tasarim-olay.md` → `src/olay.rs` (`Olay<'a>`, `Katman`, `Kaynak`, `OlayDedektoru` + eski
`Dedektor`'lar için adaptör) → işleyicide tek giriş (`olay_isle`) → hesap analizcisini işleyiciye taşı,
site DB izleyicisini `Kaynak` yap.
Kararlar:
- **Referans taşıyan olay** (`Olay<'a>`): satır başına kopya yok. Kaynaklar sahipli `SahipliOlay` döner.
- **`Dedektor` değişmedi**; 6 log dedektörü adaptörle (blanket impl) olay dedektörü. Metot adları farklı
  (`dedektor_adi`, `isle_olay`) ki iki trait'i uygulayan tiplerde belirsizlik olmasın. `katman()` `Dedektor`'a
  varsayılan gövdeyle eklendi (oturum L5).
- **Hesap taşındı:** `HesapRiskAnalizcisi: OlayDedektoru`; `HesapIzleyici` → `SiteDbKaynagi` (yalnızca okur).
  `hesap_alarmi` kaldırıldı; beyaz liste davranışı aynı (olay yolunda test edildi).
- **Yan iyileştirme:** `ayarlari_uygula` yalnızca ayar bölümü (JSON anahtarı) değişen dedektörü yeniden kurar;
  önceden her ayar değişikliği bütün dedektörlerin hafızasını sıfırlıyordu (testli). Hesap anahtarı site DB
  yolunu da içerir; servis yeniden kurulumda geçmişi sessizce öğretir (eski davranış korundu).
- Kullanılmayan `Katman::L4/L6` ve `SahipliOlay::Log` eklenmedi (log satırı `satir_isle` yolundan gelir);
  L6 4.2'de TLS ile gelecek.
Kabul: eski testler geçiyor (yalnızca `hesap_alarmi`'yi doğrudan çağıran test olay yoluna taşındı); yeni kaynak
örneği `olay::testler::yeni_kaynak_yalnizca_kaynak_yazarak_eklenir` (SSO denetim kaydı, yalnızca `Kaynak` impl).
Faz 1 tohum 42 değerlendirmesi: eski bütün sayılar aynı (fark yalnızca Faz 3'te eklenen iki yeni sütun).
Ölçüm (beklenmeyen): uçtan uca 362 k → 315 k satır/sn. Dedektör başına: populasyon 93 → 214 ns, tarama
413 → 543 ns; büyük kısmı 3.1'deki `ip_anahtari`'nın (IP ayrıştırma + String) her dedektörde her satırda
çalışmasından. İyileştirme adayı: anahtarı satır başına bir kez hesaplayıp olaya eklemek. Tek ölçüm.

### 4.2 TLS / sertifika denetçisi
Plan: `src/tls.rs`; `--tls-denetle HOST:PORT[,...]`; gözlem → `TlsKaynagi` (Kaynak) → işleyici →
`TlsDedektoru` (L6). Test yalnızca yerel (127.0.0.1) kendinden imzalı sertifikayla. **Hiçbir dış hedefe
bağlanılmadı.**
Kararlar ve doğrulamalar:
- Crate'ler: rustls 0.23.46 ve tokio-rustls 0.26.6 (projede zaten reqwest üzerinden vardı, aws-lc-rs
  sağlayıcısı derleniyordu) doğrudan bağımlılık oldu; `x509-parser 0.18.1` (sertifika ayrıştırma);
  `rcgen 0.14.10` yalnızca dev (test sertifikası). API imzaları (`ServerCertVerifier`,
  `verify_tls12/13_signature`, `ClientConfig::builder_with_provider`, `ASN1Time::timestamp`,
  `subject_alternative_name`, `CertificateParams::not_after`) crate kaynağından doğrulandı.
  cargo-deny (lisans/kaynak) ve cargo-audit yeşil.
- Doğrulayıcı her sertifikayı **kabul eder** (süresi dolmuş/kendinden imzalıyı da inceleyebilmek için),
  el sıkışma imzalarını sağlayıcıyla doğrular; bağlantıdan veri alınmaz/gönderilmez. Sağlayıcı açıkça
  `aws_lc_rs::default_provider()` (iki sağlayıcı birden etkin olursa `builder()` paniklemesin).
- Bulgular: süresi dolmuş, `uyari_gun` (14) içinde doluyor, ad uyuşmuyor (SAN; tam ya da tek etiket joker),
  el sıkışma/bağlantı hatası. Alarm türü `tls_sertifika`; yalnızca CLI'de, konsola (DB/Telegram yok).
- **Sınırlar (belgelendi):** zayıf şifre takımı yalnızca dolaylı (rustls zayıf takım ve TLS<1.2 desteklemez:
  yalnızca bunları sunan sunucu "el sıkışma başarısız" olarak görünür; güçlü takımların yanında zayıf takım
  sunulup sunulmadığı görülemez); zincirin güvenilir köke bağlanması denetlenmiyor.
- 4.1'in tasarım iddiası burada sınandı: yeni kaynak + yeni olay türü için `Olay::Tls` varyantı ve
  `Katman::L6` eklendi (derleyici bütün `match`'leri gösterdi), işleyici/beyaz liste/kanallar değişmedi.
Doğrulama: 5 test (geçerli: TLSv1_3, kalan 88-90 gün, ad uyuyor, alarm yok; 5 gün kala ve 3 gün önce dolmuş →
alarm; ad uyuşmazlığı → alarm; kapalı port ve geçersiz hedefler → panik yok). CLI: kapalı yerel port →
hata raporu + alarm; "kotu hedef" → reddedildi.

### 4.3 Hash çapası (kısmi)
Yapılan: `src/capa.rs`; çapa = {zaman, kayıt sayısı, son id, son hash}, JSON Lines olarak `<db>.capa`'ya
(ya da `capa.dosya`) EKLENİR. `--capa-yaz` çapa ekler; `--dogrula` zincire ek olarak her çapadaki kaydın
aynı hash'le durduğunu ve kayıt sayısının azalmadığını denetler (bozuksa çıkış kodu 1). Bozuk çapa dosyası
hata. `*.capa` git'e girmez.
Kabul: test `sondan_silme_zincirde_gorunmez_capada_gorunur` (zincir SAĞLAM derken çapa farkı yakalar) ve
`yeniden_yazilan_zincir_capada_gorunur` (hash yeniden hesaplanmış zincir). Sınır: çapa ancak saldırganın
yazamadığı yerde koruma sağlar (modül belgesi).
**YAPILMADI (kullanım limiti):** canlı modda periyodik çapa görevi ve Telegram'a çapa gönderme
(`CapaAyarlari.aktif/aralik_dk/telegram` alanları tanımlı ama henüz kullanılmıyor). Şimdilik `--capa-yaz`
zamanlanmış görevle çalıştırılabilir. Kullanıcının olaylar.db'si üzerinde çalıştırılmadı.

### 4.3 Hash çapası (tamamlandı)
Eklenen: canlı modda (`--takip`, `--panel`) periyodik çapa görevi (`capa::periyodik_baslat`): başlangıçta bir
kez, sonra `aralik_dk` (60) dakikada bir; zincir ilerlediyse dosyaya ekler (SQLite/dosya `spawn_blocking`'te).
Ayarlar her turda watch kanalından okunur (panelden değişiklik uygulanır). `capa.telegram` (varsayılan KAPALI)
ve Telegram kanalı açık + sohbet kimliği + token varsa son hash Telegram'a düz metin gider; bu oturumda hiç
gönderilmedi. Başlangıçta konsola çapa dosyası ve Telegram durumu yazılır.
Doğrulama: 166 test (Telegram kararı ve mesaj biçimi testli). Duman testi (geçici klasör, `.env` okunmaz):
boş veritabanıyla başlangıçta çapa yazılmadı (zincir boş: beklenen), 7 kayıtlı veritabanıyla yeniden başlatınca
çapa yazıldı, `--dogrula` "Çapalar SAĞLAM: 1 çapa".
Sınır: kapanışta (Ctrl+C) çapa yazılmıyor; son turdan sonraki kayıtlar bir sonraki başlangıca kadar çapasız.

### 4.4 Kurallar veri olarak
Plan: tarama dedektörünün sabit listelerini (26 hassas yol, 8 uzantı, 2 dizin atlama kalıbı, 18 araç UA'sı)
JSON'a taşı, genel kural şemasına geçir, hatalı dosyayı açıklayıcı hatayla reddet.
Kararlar:
- Biçim **JSON** (serde_json zaten var; YAML yeni bağımlılık ve belirsiz tip dönüşümleri getirirdi).
- Şema v1: `{ad, tur (tarama|saldiri_araci), alan (yol|user_agent), eslesme (onek|sonek|icerir), degerler}`.
  Regex bilerek yok (ReDoS ve doğrulama karmaşası; injection kuralları kodda kaldı, ileride ayrı iş).
- Yerleşik kurallar `kurallar/varsayilan.json` (`include_str!`, eski sabitlerle birebir; test sayıları doğruluyor).
  `tarama.kural_dosyasi` verilirse kurallar TAMAMEN oradan (yerleşiklerle birleştirme yok: açık ve öngörülebilir).
- Doğrulama: bilinmeyen alan (`deny_unknown_fields`), sürüm, tur/alan/eşleşme adları, boş değer (her isteğe
  uyardı), boyut sınırları (1 MB, 200 kural, 2 000 değer); hatalar satır/sütun ya da kural numarası verir.
  Ayar doğrulaması kural dosyasını da denetler (panelden geçersiz dosya yolu reddedilir).
- Dedektör anahtarında kural içeriği var: dosya değişince ayar uygulanırken tarama dedektörü yeniden kurulur.
Kabul: derlemeden kural ekleme testi (`/gizli-panel`, büyük/küçük harf duyarsız, yeni UA) ve geçersiz dosya
testleri (9 durum). Davranış korundu: Faz 1 tohum 42 değerlendirme çıktısı 4.4 öncesiyle bayt bayt aynı.

## Faz 6: Vitrin (2026-11-29)
- **Tespit kataloğu** (`docs/tespit-katalogu.md`): 12 alarm türü + guard'ın kendi bütünlüğü; ATT&CK kimlikleri
  attack.mitre.org'dan doğrulandı (content v20.1, 14 sayfa canlı, hiçbiri deprecated). Doğrudan karşılığı olmayan
  IDOR için "karşılık yok (OWASP A01, CWE-639), en yakın T1190" yazıldı; TLS hijyeni ATT&CK tekniği değil.
  Oturum dedektörü T1550.004'e (çalınan çerezin kullanımı) eşlendi; çalınmanın kendisi (T1539) görüş dışında.
- **Tehdit modeli** (`docs/tehdit-modeli.md`): varlıklar, 5 saldırgan profili, guard'ın 11 saldırı yüzeyi,
  uygulanmış önlemler ve kalan riskler; `SECURITY.md`.
- **README**: Türkçe gövde + üstte ölçülmüş rakamlarla İngilizce özet (CV için); Mermaid mimari diyagramı
  (tarayıcıda Mermaid 10.9.1 ile çizilip hatasız olduğu doğrulandı); kurulum, kullanım, demo, ölçümler, sınırlar,
  "Tasarım kararları ve dersler" (8 madde, günlükten). fail2ban/CrowdSec/Wazuh ile nicel kıyas yapılmadığı
  açıkça yazıldı. Demo GIF'i yok (ekran kaydı bu ortamda alınamadı).
- **Özgeçmiş maddesi** (`docs/ozgecmis-maddesi.md`): yalnızca ölçülmüş rakamlar (90/100, 0 YP / 10 M, ~315 k
  satır/sn) ve her birinin kaynağı; mülakatta söylenmesi gereken çekinceler.
- **Lisans:** kullanıcı MIT'i seçti; `LICENSE` (telif sahibi git yazar adı), `Cargo.toml` `license = "MIT"`, README.

## Faz 7: Sağlamlaştırma (2026-11-29)
Görev listesi: `GOREVLER_FAZ7.md` (harici inceleme + kod incelemesinin doğrulanmış kesişimi).

### 7.1 `--dogrula` ve `--capa-yaz` salt-okunur
Plan: iki komut da `OlayDeposu::ac` (oluştur + göç + tetikleyici) yerine yeni `salt_okunur_ac` kullansın;
komutlar `src/denetim.rs`'e taşınsın ki testlerden çağrılabilsin (çıktı `Write`'a).
Kararlar:
- `salt_okunur_ac`: dosya yoksa açmadan önce hata; `SQLITE_OPEN_READ_ONLY` (oluşturma bayrağı yok).
- Şema denetimi: `alarmlar` tablosunda `durum`, `onceki_hash`, `hash` sütunları yoksa "göç gerekli ... önce
  servisi bu veritabanıyla bir kez çalıştırın" + çıkış kodu 1. Doğrulayıcı göç YAPMAZ: eski şemayı sessizce
  mühürlemek, doğrulanan dosyayı doğrulama sırasında değiştirmek olurdu. Tetikleyicilerin varlığı denetlenmiyor
  (zincir doğrulaması zaten içeriğe bakıyor).
- Boş ama geçerli şemalı DB: hata değil (yeni kurulum), ama "SAĞLAM ama BOŞ: 0 kayıt ...; doğrulanacak alarm yok".
- Zincir/çapa doğrulayıcıları değişmedi (yalnızca SELECT); `main.rs`'teki kopya yardımcılar silindi.
Kabul: 5 yeni test (olmayan yol: kod 1 ve dosya oluşmaz, iki komut için; doğrulama sonrası bayt ve mtime aynı;
kurcalanmış kayıt yakalanır; boş DB açıkça "BOŞ"; eski şema "göç gerekli" ve dosya değişmez). Elle: derlenmiş
ikilide olmayan yol için iki komut da kod 1 verdi, dosya oluşmadı.

### 7.2 Tek tespit yolu
Plan: `degerlendir_hesapla` kendi dedektör döngüsü yerine `Isleyici` kullansın; alarmlar bellek içi toplayıcı
kanaldan her satırdan sonra alınıp o satırın etiketiyle eşlensin.
Kararlar:
- `tekrar.rs`'teki özel `Toplayici` → `alert::AlarmToplayici` (paylaşılan, `bosalt()`); replay ve değerlendirme
  aynı kanalı kullanıyor. Kanal listesinde yalnızca bu var (dış kanal yok).
- `Isleyici::olay_isle` doğrudan çağrılıyor (parse değerlendirmede yapılıyor; satırın zamanı bölüm sınırları için
  gerekli). Satır başına bir kilit alma maliyeti var; ölçülmedi, değerlendirme hız ölçüsü değil.
- `Degerlendirme.alarmlar`: üretilen alarmlar (sıralı). Replay ile karşılaştırma testi buna bakıyor.
- `--acikla DOSYA:N` da aynı açığa sahipti: bağlam satırları beyaz listeye bakmadan dedektörlere gidiyordu.
  Düzeltildi (açıklama, dedektör başına ayrıntı gerektirdiği için Isleyici'yi kullanamıyor; beyaz liste
  bağlama da uygulanıyor). Test eklendi.
- `--benchmark`'taki dedektör başına süre ölçümü bilerek ayrı kaldı (yalnızca maliyet; yorumda yazılı).
- Kaynak (alert.rs) başlık yorumundaki "Telegram ileride" ifadesi düzeltildi.
Kabul: replay = değerlendirme testi (beyaz listesiz 3 alarm, beyaz listeli 2; değişiklikten önce beyaz listeli vaka
kırmızıydı: değerlendirme brute force alarmını fazladan üretiyordu). 5 tohum × 2 ayar: 7.2 öncesi/sonrası
çıktılar bayt bayt aynı; `kiyas.csv` birebir yeniden üretildi (ayrıntı: olcumler.md "Faz 7.2"). Yan bulgu:
`kiyas-tablosu.ps1` Faz 3'ten beri yanlış sütun okuyordu; düzeltildi (yayımlanmış CSV doğruydu, Faz 1'de üretilmişti).

### 7.3 Alarm metninde URL değerleri maskeli
Plan: tespit çözülmüş özgün yolda kalsın; alarm metnine giren her yol tek bir yardımcıdan (`maske::yol_ozeti`)
geçsin. Uçtan uca test önce kırmızıydı: `?token=abc123gizliXYZ` açıklamada küçük harfle görünüyordu.
Kararlar:
- Gösterilebilir olanlar (izin listesi): yol bölümleri, sorgu parametre ADLARI, kural adı, kuralın kısa eşleşen
  parçası (en çok 40 karakter, token benzeri kelimeleri maskeli). Sorgu DEĞERLERİ her zaman `***`; değersiz
  parametre de `***` (adı yerine değer taşıyabilir); `#parça` atılır.
- Token benzeri yol bölümü: ≥ 20 karakter, yalnızca `[A-Za-z0-9-_=+.~%]`, en az bir rakam. Rakam şartı uzun okunur
  adları (slug) korumak için; rakamlı uzun bir slug da maskelenebilir (gizlilik okunabilirlikten önce).
- Sorgu değerleri maskelenince injection açıklamasında saldırı kalıbı kaybolacaktı: açıklamaya
  `| eşleşen: "' or 1="` eklendi. Böylece kalıcı kayıtta (yalnızca açıklama saklanıyor) kalıp görünür.
- Uygulanan yerler: injection (açıklama, kanıt, açıklama modu), tarama (hassas yol; zaten sorgusuz, token bölümü
  maskeli), oturum (yeniden kullanılan oturumun isteği), ID tarama (uç nokta zaten `yol?ad=`, bölüm maskeli),
  `--acikla` (ham satır yankısı `satir_maskele` ile: her `=` sonrası değer ve token kelimeleri; `yol=` alanı).
  `--tekrar-oynat --ozet` JSON'u alarm metinlerinden üretildiği için kaynakta maskeli. Popülasyon ve brute force
  yol yazmıyor; hesap kullanıcı adını yazıyor (URL değil, kapsam dışı).
- Mevcut kayıtlara dokunulmadı: zincir içeriği değişirse doğrulama bozulur (tasarım gereği). Tehdit modeline
  satır eklendi.
Kabul: 4 test (uçtan uca: açıklama, kanıt, Telegram mesajı, panel canlı akışı, panel API JSON'u; tarama + XSS +
ID tarama + `--acikla` çıktısında yol bölümü ve sorgudaki token yok, alarmlar yine üretiliyor; yol/parça/satır
maskeleme kuralları). Kontrol karakteri ve uzunluk testleri (`guvenli_ozet`) aynen geçiyor.

### 7.4 Doğruluk ölçütü: fark edildi ve tür/kampanya uyumlu
Plan: mevcut ölçüyü "fark edildi" diye adlandır; yanına tür uyumlu (tek kaynaklı alarm) ve kampanya eşleşmeli
(dağıtık alarm en çok bir bölüme) ölçü ekle; `dagitik_giris` yakalamalarını kurala göre ayır; 5 tohumu yeniden koştur.
Kararlar:
- Tür uyumu: alarm türü = bölüm türü; stuffing ve spray için `dagitik_giris`. Spray'de brute force alarmını uyumlu
  saymadım (bölüm türü tek kaynaklı kuralın değil dağıtık kuralın hedefi); veride spray'de brute force alarmı 0.
- Kampanya eşleşmesi: zamanı örtüşen ([ilk, son + 10 dk]) tür uyumlu bölümlerden başlangıcı alarma en yakın (en
  son başlayan); eşitlikte küçük bölüm numarası. Uyumlu bölüm yoksa alarm tür uyumlu sayılmaz (precision'a girer).
- Kural etiketi: popülasyon alarmı `ip = "dağıtık"`, yavaş tek-IP alarmı IP'li; ayrım buradan, metin aramadan.
- Mevcut tablolar korunarak başlık adı netleştirildi ("Precision (fark edildi)") ve sona sütun eklendi, böylece
  kıyas betiği ve eski çıktılarla karşılaştırma bozulmadı; yeni tablo ayrı.
- Ölçüm sonucu planı değiştirdi: spray 40/50 → 38/50 ve "popülasyon dedektörü yakaladı" ifadesi spray için yanlış
  (36/38 yavaş tek-IP kuralı). README/kiyas/katalog/özgeçmiş düzeltildi; özgeçmişte 88/100.
Kabul: 2 yeni test (eşzamanlı üç bölüm: eski ölçüde üçü de fark edildi, yeni ölçüde yalnızca başlangıcı en yakın
tür uyumlu bölüm; tür uyumsuz tek kaynaklı alarm yalnızca "fark edildi"). Önce derlenmiyordu (alanlar yoktu).
5 tohum yeniden koşturuldu (olcumler.md "Faz 7.4"); ilk 10 CSV sütunu birebir aynı.

### 7.5 Alarm tekrar anahtarı olay içeriğine bağlı
Plan: `UNIQUE (tur, ip, zaman)` → `UNIQUE (tur, ip, zaman, aciklama)`; eski dosyalar için yedekli, tek işlemli göç.
Tasarım ve gerekçe: `docs/tasarim-olay-kimligi.md`.
Kararlar:
- Anahtar olarak açıklama seçildi (kaynak olay kimliği alarm yapısında yok; dağıtık alarmın tek kaynak satırı yok).
  Hash'e giren alanlar değişmedi.
- Göç yalnızca yazılabilir açılışta (`OlayDeposu::ac`); `--dogrula`/`--capa-yaz` salt-okunur kalır ve eski
  anahtarlı dosyayı da doğrular (7.1 ile uyumlu: göç gerektiren tek durum eksik sütun).
- Yedek `VACUUM INTO` ile `<ad>.goc-yedek-<zaman>.db`; silinmez. Göç `BEGIN IMMEDIATE` + kilit altında yeniden
  kontrol (servis ve panel aynı dosyayı açıyor).
- Testte göçü yarıda kesmek için adımlar arasında çağrılan bir kanca (`ara`); üretimde her zaman `Ok`.
- İlk denemede yeni tablo tanımında UNIQUE kısıtı sütunlardan önce yazılmıştı (SQLite sözdizimi hatası); testler
  yakaladı, düzeltildi.
- Kullanıcının gerçek `olaylar.db`'sine dokunulmadı; servis bir sonraki açılışta onu göç ettirecek (yanında yedek
  oluşur). Bu, faz raporunda belirtildi.
Kabul: 4 test (farklı olay iki kayıt; aynı alarm tek kayıt; göç: satırlar/hash'ler/`son_hash`/durum aynı,
tetikleyiciler çalışıyor, `--dogrula` SAĞLAM, yedek doğru, ikinci açılışta göç/yedek yok; yarıda kesilen göç
eski dosyayı ve şemayı değiştirmiyor, sonraki açılış tamamlıyor). Değişiklikten önce üçü kırmızıydı.

### 7.6 ID tarama eşiği bellek sınırına bağlı
Plan: `MAKS_ISTEK` (kaynak başına tutulan istek, 512) `pub const`; ayar doğrulamasının üst sınırı ondan türesin;
panel formu sınırı backend'den alsın.
Kararlar:
- Sınır ARTIRILMADI: 512 farklı ID'lik eşik pratik IDOR taramasında zaten çok yüksek; bellek testi aynen geçerli.
  Doğrulama 2..=MAKS_ISTEK (eşik = sınır tetiklenebilir: pencerede 512 isteğin hepsi farklı ID olabilir).
- Hata mesajı nedenini söylüyor ("daha büyük eşik hiç tetiklenemez"). Pencere ve eşik hataları ayrıldı.
- Panel: yeni uç `/api/ayar-sinirlari` (giriş gerekli; `ayarlar::ayar_sinirlari()`, aynı sabit). Form alanında
  min/max yazılı değil; yüklemede uç noktadan uygulanıyor, yardım metni de sınırı gösteriyor. Mekanizma genel
  (anahtar = ayarın JSON yolu); şimdilik yalnızca koddan türeyen bu sınır için kullanılıyor.
Kabul: testler: eşik = 512 kabul, 513 ret ve açıklayıcı hata, 1 ret; sınır tablosu aynı sabitten; panel.js'de bu
alan için elle yazılı min/max yok ve uç nokta kullanılıyor (önce derlenmiyordu: sabit özeldi). Mevcut bellek sınırı
testleri geçiyor. Elle (geçici dizinde ayrı ayarlar/DB/şifre dosyasıyla açılan panel, port 8099): giriş yapmadan
uç 401; formda alan min 2, max 512 ve yardım metni; 513 ile PUT → 400 ve aynı hata metni.

### 7.7 Açık canlı akışlar oturuma bağlı
Plan: yetki yalnızca akış açılırken denetleniyordu (güvenlik incelemesi D2). Akışı kendi oturumunun yaşamına bağla.
Kararlar:
- Seçim: oturum başına iptal sinyali (periyodik `oturum_gecerli` denetimi değil). Her oturum bir
  `watch::Sender<()>` taşır; oturum haritadan çıkınca (çıkış, şifre değişiminde diğerleri, süresi dolanların
  temizliği) Sender düşer, bağlı akışlar `changed()` hatasıyla anında biter. Periyodik denetim gecikmeli olurdu
  ve her akış için zamanlayıcı gerektirirdi. Süre dolması için ayrıca oturumun bitiş anına `sleep_until`
  (süresi dolan oturum haritadan ancak bir sonraki girişte temizleniyor).
- Akış = alarm olayları + bitiş işareti (`merge` + `take_while`); bitiş görevi istemci kapanınca da biter.
- Akış ucu oturumu kendisi de denetler (katman zaten denetliyor; iz alınamazsa 401).
- Panel: sunucu akışı bitirince EventSource yeniden bağlanır, 401 alır ve kapanır; o anda durum isteği
  giriş sayfasına yönlendirir.
- Test için: router `yonlendirici()` olarak ayrıldı (gerçek dinleyici rastgele portta), oturum süresi testte
  kısaltılabilir, Telegram istemcisi testte token'sız kurulur (`.env` okunmaz).
Kabul: 3 test, gerçek sunucu + akış istemcisiyle (reqwest): (a)+(b) iki oturumdan çıkış yapanın akışı kapanır,
diğeri alarm almaya devam eder; (c) şifre değişince diğer oturumun akışı kapanır, değiştirenin akışı alarm alır;
(d) süresi dolan oturumun akışı kapanır. Önce üçü de "akış açık kaldı" ile kırmızıydı. Güvenlik incelemesinde
D2 kapatıldı.

### 7.8 Denetim durumu: zincir ve çapa ayrı, arka planda tek doğrulama
Plan: CLI `--dogrula` zincir + çapayı, panel `/api/denetim` yalnızca zinciri doğruluyordu ("sağlam" iki ayrı
kapsam). Panel her açık sekme için dakikada bir zinciri senkron SQLite ile baştan tarıyordu.
Kararlar:
- Tek doğrulama fonksiyonu `denetim::denetle` (salt-okunur, 7.1): zincir (`saglam`/`bozuk`/`hata`) ve çapa
  (`saglam`/`bozuk`/`yok`/`hata`) AYRI, zaman ve süre. CLI çıktısı ve çıkış kodu bundan üretiliyor (eski metinler
  ve testler aynen geçiyor); panel aynı sonucu JSON olarak veriyor.
- Panel: `DenetimOnbellegi` + tek arka plan görevi (`spawn_blocking`): başlangıçta, sonra 5 dk'da bir ya da
  tetiklenince doğrular. `GET /api/denetim` yalnızca önbelleği okur (doğrulama çalıştırmaz); `POST
  /api/denetim/dogrula` tetikler (202, `tetiklendi`). Doğrulama bekliyor/çalışıyorsa tetik yok sayılır (yığılma
  yok); bilinen sınır: doğrulama sürerken yapılan değişiklik o turda görülmez, bir sonrakinde görülür.
- Çapa yolu her doğrulamada güncel ayarlardan (panelden değişebilir).
- Panel: "Denetim zinciri", "Denetim çapası", "Son doğrulama" ayrı satırlar. Çapa yoksa "yok: sondan silme
  denetlenemiyor" uyarı renginde (kendini sağlam saymaz); boş zincir "sağlam ama boş" (CLI ile aynı). Düğme
  "Şimdi doğrula" tetikleyip bitmesini bekler. Sekmelerin 60 sn'lik yenilemesi artık yalnızca önbelleği okur.
- Sıra notu: oturum arası verdiğimiz molada `denetle`/önbellek kodu yeni testlerinden ÖNCE yazılmıştı; panel
  ucu testleri ise bağlantı yapılmadan önce derlenmiyordu (kırmızı). Yeni birim testleri yazıldıktan sonra geçti.
Kabul: 5 yeni test: çapa yokken zincir sağlam + çapa "yok"; çapa farkında zincir sağlam + çapa bozuk, çıkış kodu 1;
yavaş doğrulayıcıyla 10 eşzamanlı tetik → tam 1 doğrulama; gerçek sunucuda zincir/çapa ayrı ve "yok"; 10 eşzamanlı
GET doğrulama çalıştırmıyor, 10 eşzamanlı POST'ta doğrulama sayısı = kabul edilen tetik sayısı (5 kez tekrar,
kararlı). Elle (geçici dizinde ayrı panel örneği): çapa yokken uyarı, uydurma çapayla "BOZUK" + neden, düğme
yeniden doğruluyor, boş zincir metni.

### 7.9 Maskelenmiş kanıt kalıcı (zincir dışı tablo)
Plan: görev isteğe bağlı ve tasarım kararı gerektiriyordu; protokol gereği (madde 7) karar verildi, gerekçesi
`docs/tasarim-olay-kimligi.md` "Alarm kanıtı kalıcı" bölümünde.
Kararlar:
- Zincir dışı `alarm_kanitlari(alarm_id, metin JSON)` + silme/değiştirme tetikleyicileri. Hash'e dahil etme
  (şema sürümü) reddedildi: iki hash biçimi, eski kayıtlarda kanıt yok, yarar küçük (delil niteliğindeki özet
  zaten zincirdeki açıklamada).
- Bütünlük sonucu açıkça yazıldı: kanıt zincirle korunmaz; `--dogrula` kanıt değişikliğini görmez. Tehdit
  modeline satır eklendi.
- Yazma `kaydet` ile aynı işlemde, yalnızca alarm gerçekten eklendiyse. Panel: geçmiş alarmlarda "Neden?"
  ayrıntısı; kanıtı olmayanlarda "kanıt yok". Canlı akış ve geçmiş liste aynı yardımcıyı kullanıyor.
- Eski yorumlar (`detectors/mod.rs`, `alert.rs`: "denetim kaydına yazılmaz") güncellendi.
Kabul: 2 yeni test (kanıt yeniden açılışta duruyor, tekrar eden alarm ikinci kanıt yazmıyor, hash kanıtsız
hesaplanıyor ve zincir sağlam, kanıt silinemez/değiştirilemez; 7.5 öncesi biçimdeki kayıtlarda kanıt yok) önce
derlenmiyordu. 7.3 uçtan uca testi kalıcı kanıtı da denetliyor (API'de var, gizli değer yok). Elle (geçici dizin):
`--bastan` ile kayıt, durdur, yeniden başlat → panelin Alarmlar sekmesinde maskeli kanıt görünüyor; aynı dosyada
`--dogrula` zincir ve çapa SAĞLAM.

### 7.10 Sınırlı kuyruklar ve okurken satır sınırı
Plan: log satırı kanalı ve Telegram kuyruğu sınırsızdı; 64 KiB satır sınırı yalnızca yarım satırda ve
`read_until` SONRASI denetleniyordu (tamamlanmış dev satır belleğe giriyordu).
Kararlar:
- Satır sınırı okurken: yeni `satir.rs`, G/Ç yapmayan çekirdek (`besle`): satır `MAKS_SATIR`'ı aşınca tampon
  boşaltılır, kalanı yeni satıra kadar atlanır, bir kez sayılır. Senkron sarmalayıcı (`sonraki`) tek seferlik
  tarama, replay ve değerlendirmede; canlı takip aynı çekirdeği async okuyucuyla kullanıyor. Değerlendirmede
  atlanan satır boş satır olur (bozuk sayılır) ki etiket satır numaraları kaymasın.
- Log kanalı: `mpsc::channel(10 000)`, geri basınç (okuma bekler; veri zaten diskte, satır düşmez). Bunun için
  takip geri çağırımı future döndürüyor (`FnMut(String) -> Future`); `AsyncFnMut(&str)` tokio::spawn'da Send
  sorunu çıkardı (ödünç argümanlı async closure), sahipli String ile sade çözüm.
- Telegram: en çok 100 mesaj; taşınca EN ESKİ atılır (yeni alarm daha değerli). Atılan mesajın alarmı ve kendi
  bildirdiği bastırılmış sayı bir sonraki mesajın "+N ... gönderilmedi" notuna eklenir (sayı korunur), ayrıca
  `telegram_dusen` sayacı. Not metni "hız sınırı ya da kuyruk taşması" oldu.
- Görünürlük: `uzun_satir` ve `telegram_dusen` sayaçları `/api/durum`'da ve panelde (log kartı alt satırı,
  Telegram durumu); terminal özeti ve replay çıktısı da uzun satırı gösteriyor.
Kabul: önce kırmızı test: canlı takipte tamamlanmış 10 MB'lık satır olduğu gibi veriliyordu. Testler:
(a) tüketici okumazken 20 000 satırlık dosyada log kuyruğu tam sınırda (10 000) durur, sonra 20 000'i de sırayla
gelir (kayıp yok); Telegram kuyruğu 105 mesajda 100'de kalır, en eski 5 atılır, sayaç 5, bildirilen + bekleyen = 5;
(b) 10 MB'lık tek satır: canlı takipte atlanıyor, sonraki satır okunuyor, sayaç 1; çekirdekte 8 KiB parçalarla
tampon kapasitesi ≤ 2 × MAKS_SATIR; (c) sınıra eşit satır kabul, +1 atlanır; dosya sonunda yarım uzun satır bir
kez sayılır. Panel görüntüsü tarayıcıda denenmedi (yalnızca iki metin alanı).

### 7.11 Brute force IP başına kuyruk sınırı
Plan: IP başına `VecDeque` yalnızca zaman penceresiyle sınırlıydı; tek IP pencere içinde milyonlarca istekle
kuyruğu büyütebiliyordu.
Kararlar:
- `pub const MAKS_DENEME = 10_000` (mevcut eşik üst sınırıyla aynı: geçerli ayar aralığı değişmedi). Kuyruk
  sınırı aşınca en eski zaman atılır. Kuyruk sınırdayken sayı ≥ eşik olduğundan alarm mantığı (pencerede ≥ eşik)
  ve tekrar bastırma aynı; açıklamadaki "N başarısız deneme" en çok 10 000 gösterir.
- Ayar doğrulaması ve panel formu sınırı sabitten alıyor (7.6'daki `/api/ayar-sinirlari` mekanizması; formdaki
  elle yazılı 10000 kaldırıldı, yardım metni sınırı söylüyor).
Kabul: kırmızı test önce: 1 milyon istekte kuyruk 1 milyona büyüyordu; şimdi ≤ 10 000 ve pencere içinde tek alarm.
Eşik = sınır kabul, +1 ret ve açıklayıcı hata; panel.js'de elle sınır yok. Mevcut brute force testleri geçiyor;
5 tohum değerlendirme çıktısı 7.4 çıktısıyla bayt bayt aynı.

### 7.12 Tek seferlik tarama sayacı okurken tutar
Plan: `tek_seferlik_tara` her geçerli kaydı `Vec`'e koyup sonda en çok 401/403 alan IP'leri hesaplıyordu.
Kararlar:
- `analiz::RedSayaci` (IP → adet) okurken güncellenir; sıralama aynı (adet çoktan aza, eşitlikte IP alfabetik).
  Eski fonksiyon yalnızca testte, başvuru uygulaması olarak kaldı.
- Tarama döngüsü test edilebilir `satirlari_tara(okuyucu, isleyici) -> RedSayaci` oldu.
- Bellek artık kayıt sayısıyla değil, farklı reddedilen IP sayısıyla büyüyor (çevrimdışı mod; sınırsız sayıda
  sahte IP'li bir log bu haritayı büyütebilir, kabul edilen sınır).
Kabul: davranış değişikliği yok (yapısal iş), bu yüzden "önce kırmızı" derleme düzeyindeydi. Testler: 600 kayıt,
12 IP, çok eşitlikli veride sayaç eski yöntemle n = 1, 3, 10, 50 için aynı; 100 000 satır / 3 IP'de sayaç 3 kayıt.
Elle: tohum 42 (1 M satır) tek seferlik çıktısı 7.12 öncesi ikiliyle bayt bayt aynı (yalnızca veritabanı yolu
satırı farklı; üçlü eşitlik sırası dahil).

### 7.13 Windows'ta log dosyası değişimi dosya kimliğiyle
Plan: Windows'ta dosya kimliği alınmıyordu (`None`); yalnızca `yoldaki.len() < konum` bakılıyordu. Eski dosya
yeniden adlandırılıp yerine okuma konumuna EŞİT ya da BÜYÜK yeni dosya gelince guard eski dosyada kalıyordu.
Seçenekler ve karar:
- (b) başlık parmak izi REDDEDİLDİ: genç bir logda ilk N bayt büyürken parmak izi "değişir", yeniden açıp baştan
  okumak çift satır üretir; açık eski dosyanın başını okumak kullandığımız okuyucunun konumunu bozar.
- `created()` KULLANILMADI: NTFS dosya sistemi tünellemesi (aynı adla kısa sürede yeniden oluşturulan dosyaya
  eski oluşturma zamanını verme) bu kontrolü yanıltabilir. Bu davranış Microsoft belgelerine dayanıyor; bu
  makinede ayrıca denenmedi (çözüm oluşturma zamanına hiç bakmadığı için sonuç değişmiyor).
- (a) SEÇİLDİ: `same-file` 1.0.6 (MIT/Unlicense, BurntSushi). Windows'ta birim seri no + dosya dizini, Unix'te
  aygıt + inode (önceki Unix koduyla aynı anlam). Eklemeden önce: `cargo audit --deny warnings` uyarısız (RustSec'te
  bakımsız/açık kaydı yok), `cargo deny` advisories/bans/licenses/sources ok; yeni geçişli bağımlılık
  `winapi-util` (windows-sys ailesi zaten ağaçta). Açık dosyanın kimliği açılışta std dosyadan alınıyor, yoldaki
  dosyanınki dosya sonunda beklerken (250 ms'de bir) `spawn_blocking` ile.
- Kopyala-kırp için mevcut `len < konum` kaldı.
Kabul: önce kırmızı: Windows'ta eşit ve büyük yeni dosya senaryoları eski dosyada kalıyordu. Testler (Windows):
(a) eşit boyutlu, (b) büyük yeni dosyaya geçiliyor ve eski dosyanın son satırı da okunuyor; (c) kopyala-kırp ve
mevcut yeniden adlandırma testleri geçiyor; (d) normal eklemede yeniden açılmıyor (her satır bir kez). Zamanlamaya
bağlı testler 4 kez tekrarlandı, kararlı. Linux yolu yerelde denenmedi; aynı testler CI'da (ubuntu) push
sonrasında koşacak.

### 7.14 TLS bitiş kararı anla verilir
Plan: `kalan_gun()` `(bitis - zaman).num_days()` sıfıra doğru kesiyordu; birkaç saat önce dolan sertifika "0 gün
içinde doluyor" diye tarif ediliyordu.
Kararlar:
- `bitis_durumu()`: `bitis <= zaman` → `Doldu(ne kadar önce)`, değilse `Kaldi(ne kadar)`. Karar ve uyarı eşiği
  karşılaştırması `TimeDelta` ile (`kalan <= uyari_gun gün`); `kalan_gun()` kaldırıldı.
- Gösterim: bir günden azsa saat ya da dakika ("5 saat önce", "23 saat içinde"), değilse gün. Tam sınır anı
  (bitiş = gözlem) tanımlı: doldu.
Kabul: önce kırmızı: 5 saat önce dolan sertifika "0 gün içinde doluyor" diyordu. Test (ağsız gözlemle): 5 saat
önce ve 3 gün önce dolan → "süresi doldu"; 23 saat kalan → "23 saat içinde doluyor", "doldu" değil; sınır anında
doldu, 1 sn kala doluyor; 15 gün kala alarm yok. Gerçek yerel TLS sunucusuyla mevcut testler (90 gün, 5 gün,
-3 gün) geçiyor.

### 7.15 CLI komutları tek seçim (enum)
Plan: `config.rs` çok sayıda bağımsız bayraktı, `main()` erken çıkışlı dallarla büyümüştü; çakışan seçeneklerde önce
gelen dal sessizce kazanıyordu (ör. `--dogrula --panel` doğrulama yapıp çıkıyordu).
Kararlar:
- `Komut` enum'u: TekSeferlik, Servis{panel, bastan}, Dogrula, CapaYaz, SifreSifirla, Benchmark, Degerlendir,
  TekrarOynat{ozet}, Acikla, HesapAcikla, TlsDenetle. Ayrıştırma önce bayrakları toplar, sonra çözer: birden
  fazla komut hata ("X ile Y birlikte kullanılamaz").
- Ortak seçenek izin tablosu (`Komut::izinli`): LOG_DOSYASI yalnızca tarama/servis; `--db` tarama/servis/denetim;
  `--site-db` tarama/servis/`--hesap-acikla`; `--ayarlar` hepsinde; `--bastan` yalnızca servis; `--ozet` yalnızca
  replay. Kapsam dışı seçenek açık hata. `--panel --takip` birlikte geçerli kaldı (panel zaten takip eder).
- Bilinçli davranış değişikliği: çevrimdışı komutlarla verilen `--db` / `--site-db` (ve denetimle LOG_DOSYASI)
  önceden SESSİZCE yok sayılıyordu; artık hata. Belgelerdeki komutlar tarandı; etkilenen yok
  (`--hesap-acikla ... --site-db` geçerli).
- Yan bulgu ve düzeltme: `--panel-sifresi-sifirla` önceden olay veritabanını yazılabilir açıyordu (yoksa oluşturur,
  eskiyse göç ettirir). Artık hiçbir şey açmadan, ayarlar bile okunmadan çalışıyor.
- `main()` yalnızca ayrıştırma + ayar yükleme + `match`; komut başına fonksiyon (`sifre_sifirla`, `cevrimdisi`,
  `tek_seferlik_komutu`, `servis_komutu`, ortak `kanallari_kur`/`bitir`). Uzunluk ~145 satırdan 51 satıra indi (cargo fmt sonrası).
Kabul: önce kırmızı: 12 uyumsuz birleşim eski ayrıştırıcıda kabul ediliyordu. Testler: eski geçerli 15 kullanım
aynı komuta çözülüyor; uyumsuzlar hata ve mesaj çakışan seçenekleri adlandırıyor. Derlenmiş ikiliyle entegrasyon
testi (`tests/cli.rs`, geçici dizinde): uyumsuz seçenekte çıkış kodu 2 ve dosya oluşmuyor; şifre sıfırlama
`olaylar.db` oluşturmuyor (7.15 öncesi ikili aynı dizinde oluşturuyordu, elle doğrulandı); olmayan veritabanında
`--dogrula` 1.

### 7.16 Dokümanlar Faz 7 sonrasına göre
Plan: eski ifadeleri koddaki davranışla hizala; README iddialarını doğrula.
Yapılanlar:
- CLAUDE.md: "Çalışma şekli (öğrenme projesi)" bölümü otonom protokolün özetiyle değişti; Telegram çapası (Faz 4.3)
  ve saldırı aracı artık "sıradaki fikir" değil; güncel durum notu Faz 7'yi içeriyor.
- Kod yorumları: `grep -rn "ileride|ileriki" src/` ile tarandı. Telegram'ı gelecek iş diye anlatan yer kalmadı
  (`alert.rs` 7.2'de düzeltilmişti); `olay.rs`'te "ileride TLS denetçisi" → TLS denetçisi var. Kalan "ileride"
  ifadeleri gerçekten yapılmamış işler (yeni kaynaklar, dosya bütünlüğü).
- README "Bütün dedektör yapıları bellek sınırlıdır" iddiası DOĞRULANDI ve YANLIŞ çıktı: hesap, popülasyon, oturum,
  ID tarama sayıca sınırlı; brute force IP başına kuyruk 7.11'den beri sınırlı. Ama brute force ve tarama
  dedektörlerinin izlediği IP SAYISI, `cok_404`'ün IP başına 404 kuyruğu ve "son alarm" haritaları yalnızca zaman
  penceresiyle temizleniyor, sayıca sınırları yok. İddia tam listeyle değiştirildi (README "Mimari" ve "Sınırlar",
  tehdit modeli). `cok_404` IP başına kuyruk sınırı 7.11'in kardeşi; kapsam dışında kaldığı için faz raporunda
  ayrı iş olarak öneriliyor.
- README: satır/test sayısı (~15k satır, 222 test), tek komut kuralı ve salt-okunur denetim komutları, Sınırlar'a
  kanıtın zincir dışı olması, maskeleme kapsamı ve bellek sınırları; "Tasarım kararları" 9-12 (fark edildi/doğru
  yakalandı, tek tespit yolu, doğrulayıcının salt-okunurluğu, maskeleme ve büyük/küçük harf tuzağı); proje yapısı.
- Tehdit modeli: log ayrıştırma (okurken satır sınırı, sınırlı kuyruk), dedektör belleği (sınırlı/sınırsız ayrımı).
  Güvenlik incelemesi: D1 (log kanalı) kapatıldı, Telegram kuyruğu notu güncellendi. SECURITY.md ve YOL_HARITASI
  ilerleme tablosuna Faz 7 bağlantısı.
Kabul: `grep` ile eski ifadeler (Telegram "ileride", 175 test, 90/100, 40/50 yakalama iddiası) yalnızca bilinçli
"düzeltildi" açıklamalarında kalıyor; bellek iddiası koddaki sınırlarla tek tek karşılaştırıldı.

### 7.17 Demo site düzeltmeleri (ayrı depo `../portfoy-demo`, commit 2bdc5fe)
Önce doğrulandı: demo'da `cargo fmt --check` farklı, `clippy -D warnings` tek hata (`erisim_logu.rs:92` elle aralık
kontrolü); oturum sorgusunda süre denetimi yok; şifre değişimi iki ayrı yazım ve DİĞER oturumları KAPATMIYORDU
(ne `db::sifre_guncelle` ne çağıran `sayfalar::sifre_degistir` oturumlara dokunuyordu).
Kararlar:
- Oturum TTL 12 saat (şema değişmedi: `olusturulma` ISO 8601 UTC metni, aynı biçimle karşılaştırılıyor). Süresi
  dolan oturum sorguda yok sayılıp siliniyor; girişte süresi dolanlar toplu temizleniyor.
- Şifre değişimi tek işlem: şifre güncelleme + `sifre_degisiklikleri` kaydı + kullanıcının BU oturum dışındaki
  oturumlarının silinmesi (guard paneliyle aynı ilke). Olay yazılamazsa hepsi geri alınıyor.
- Clippy önerisi (`!(0x20..0x7f).contains(&b)`, aynı mantık), `cargo fmt` (yalnızca biçim), README güvenlik listesi.
- Sözleşme korundu: tablo/sütun adları ve log biçimi (oturum özeti alanı) değişmedi.
Kabul: demo'da fmt, clippy -D warnings, test yeşil (9 → 12 test). Önce kırmızı: süresi dolmuş oturum kabul
ediliyordu (şifre testleri yeni imza nedeniyle derleme düzeyinde kırmızıydı). Testler: süresi dolmuş oturum reddedilip
siliniyor; şifre değişiminde diğer oturum kapanıyor, bu oturum kalıyor, olay kaydı 1; olay yazımı tetikleyiciyle
zorla bozulunca şifre DEĞİŞMİYOR ve oturumlar da geri alınıyor. Uçtan uca (geçici dizinde ayrı demo örneği, port
3199, kendi site.db'si): 6 hatalı giriş, iki oturum, A'dan şifre değişimi → B 401, A 200; guard tek seferlik tarama
12 satırın hepsini ayrıştırdı (0 bozuk), brute force alarmı verdi; `--hesap-acikla ayse` "şifre değiştirildi"
olayını gördü. Kullanıcının demo `site.db` ve `logs/` dosyalarına dokunulmadı.

### Faz 7 sonrası: `cok_404` IP başına kuyruk sınırı (kullanıcı onayıyla)
Plan: 7.16'da bulunan açık; 7.11'in tarama tarafındaki karşılığı. Tarama dedektörünün IP başına 404 kuyruğu
yalnızca zaman penceresiyle sınırlıydı.
Kararlar:
- `pub const MAKS_404 = 10_000` (mevcut `esik_404` üst sınırıyla aynı: geçerli ayar aralığı değişmedi); kuyruk
  sınırı aşınca en eski atılır, sayı ≥ eşik kaldığından alarm mantığı aynı. Doğrulama ve panel sınırı sabitten
  (`/api/ayar-sinirlari`), formdaki elle yazılı 10000 kaldırıldı.
- Yan bulgu: kanıt metni (`zaman_listesi`, son 10 zaman) her 404 satırında, alarm olmasa da biçimlendiriliyordu;
  yalnızca alarm dalına taşındı (çıktı aynı). Debug test süresi 18 sn → 9 sn.
- IP SAYISI (brute force ve tarama) hâlâ sayıca sınırsız; README ve tehdit modeli buna göre güncellendi.
Kabul: önce kırmızı: tek IP'den 1 milyon 404'te kuyruk 1 milyona büyüyordu; şimdi ≤ 10 000 ve alarm veriliyor.
Eşik = sınır kabul, +1 ret; panel.js'de elle sınır yok. 5 tohum değerlendirme çıktısı 7.4 çıktısıyla bayt bayt aynı.

### 2026-11-29 Faz 5.3: korelasyon motoru
Plan: kaydedilmiş alarmları kaynağa göre aşama zincirlerine bağlayan saf bir modül; panel sekmesi, CLI komutu ve
değerlendirme raporunda ölçüm. Tasarım `docs/tasarim-korelasyon.md`.
Kararlar:
- Olay değil **alarm** bağlanır, **sorgu anında**: dedektörlere ve hash zincirine dokunulmaz, kural değişince
  geçmiş yeniden yorumlanır. Anahtar `ip_anahtari` (IPv6 /64); "dağıtık" gibi IP olmayan kaynak girmez.
- Zincir: ardışık alarmlar arası ≤ 60 dk, en az 2 farklı aşama. Sabit (ayar değil), ölçüm bu değerle.
- Aşamalar ve yaklaşık ATT&CK taktikleri (TA0043, TA0001, TA0006, TA0040); `oturum_ele_gecirme` kimlik bilgisi,
  `id_tarama` ve `hesap_riski` etki. TLS alarmları zincire girmez.
- Hesap üzerinden bağlama YAPILMADI: alarmda hesap alanı yok, maskeli açıklamayı ayrıştırmak kırılgan. Sınır
  olarak belgelendi.
- Sınırlar: son 5000 alarm, zincir başına 50 adım (gerisi sayılır). Panel ucu `spawn_blocking` içinde, DB
  salt-okunur; `--korelasyon` da salt-okunur (dosya yoksa oluşturmaz, çıkış 1).
- Ölçüm için üreteçte isteğe bağlı `zincir` bölümü (varsayılan ve "hepsi" dışında, eski çıktılar değişmesin).
Kabul: önce kırmızı (motor boş dönerken 5 test, değerlendirme alanı yokken derleme hatası, panel ucu yokken 404).
Testler: ilerleyen zincir, tek aşama zincir değil, 60/90 dk sınırı, /64 birleşme, IP olmayan kaynak, karışık sıra
ve sıralama, adım sınırı, DB'den son N + bozuk zaman sayımı, panel 401/200 JSON, CLI uçtan uca (DB baytları
değişmiyor), üreteç bölümü, değerlendirme (saf / normal alarmlı). 5 tohum: 250/250, saf 245/252 (7'si IP paylaşımı).
Panel geçici dizinde (port 8093, kendi DB'si) karanlık/aydınlık ve telefon genişliğinde gözle kontrol edildi.
Yan bulgu: BOM'lu `ayarlar.json` ("expected value at line 1 column 1") okunamıyor; PowerShell 5.1
`Set-Content -Encoding utf8` BOM yazar. Düzeltilmedi, not edildi.

### 2026-11-29 Faz 5.4: Sigma alt kümesi
Plan: web sunucusu Sigma kurallarının küçük bir alt kümesini YAML'dan okuyup log kaydına uygulayan yorumlayıcı;
desteklenmeyen her şey açık nedenle reddedilir. Tasarım `docs/tasarim-sigma.md`.
Doğrulama: şartname v2.1.0 ve taksonomi eki okundu (büyük/küçük harf duyarsızlık, joker kaçışları, değiştirici
listesi, koşul önceliği, webserver alan adları). Taksonomide web örneklerinin kullandığı `c-uri` `proxy` altında;
ikisi de kabul edildi.
Kararlar:
- YAML: `yaml-rust2` (saf Rust; `serde_yaml` bakımsız). `cargo audit` ve `cargo deny` temiz; yeni bağımlılıklar
  yaml-rust2, arraydeque, hashlink (+ encoding_rs ağacı).
- Kütüphane takma adı kopyalayarak açıyor (kaynak kodda doğrulandı): billion laughs riskine karşı ayrıştırmadan önce
  olay akışı taranıyor (takma ad, çok belge, 16 düzeyden derin iç içelik, 50 000 olay reddi).
- Joker eşleşmesi: `*` ile ayrılmış sabit uzunluklu parçalar, açgözlü en soldaki eşleşme. Doğruluğu 20 000
  rastgele desen/metin çiftinde üstel referans uygulamayla karşılaştırıldı; 64 KiB satırda kötü desen < 500 ms
  (debug).
- Değer log'daki haliyle (URL çözümü yok), Sigma arka uçlarıyla aynı. Varsayılan kapalı; kural dizini yalnızca
  dosyadan (panel yalnızca aç/kapa ve tekrar süresi).
- Tekrar tablosu 100 000 çift. Bulgu: tablo doluyken her yeni kaynakta tam temizlik O(n²) idi (sınır testi 38 sn);
  doluyken 1000 denemede bir temizliğe indirildi (0,75 sn).
- Maliyet ölçüldü: 4 kural ≈ +1,4 µs/satır. Kurallar arası alan önbelleği yalnızca ~%3 kazandırdı (belgelendi,
  daha fazla optimize edilmedi).
Kabul: önce kırmızı (iskelet `kural_oku` hata dönerken 11 test, değerlendirme alanı yokken derleme hatası).
Testler: contains/joker/kaçış, liste VEYA ve `all`, harita VE ve harita listesi VEYA, sayı/durum, koşul önceliği,
`1 of`/`all of`/`them`, regex ve `cased`, 17 ret nedeni, takma ad/çok belge/derinlik/boyut, bozuk YAML panik
yapmaz, joker referans karşılaştırması, örnek kurallar yüklenir, dedektör tekrar bastırması ve sınırı, ayar
doğrulaması, değerlendirme raporu, CLI (`--sigma-kontrol` ret nedeni ve çıkış kodu). 5 tohum ölçümü olcumler.md'de.
Yan iş: PowerShell `Set-Content` bir kaynak dosyada Türkçe karakterleri bozdu ve BOM ekledi; `iconv` ile geri
alındı, testler bozulmayı göremiyordu (dizgiler de bozuktu). Bundan sonra düzenleme yalnızca Edit/sed ile.

### 2026-11-30 SOC yol haritası (plan)
Kullanıcı guard'ı SOC / blue team yönünde geliştirmek istedi. Araştırma: NIST SP 800-61 Rev. 3 (Nisan 2025, CSF 2.0
profili), MITRE 11 Strategies (2022), CIS Controls v8.1 (8 ve 13), OWASP Logging / Logging Vocabulary, ECS/OCSF,
SOC metrikleri. Boşluk analizi ve Faz 8-14 planı `docs/soc-yol-haritasi.md`'de. Karar: SIEM kopyası değil, SOC iş
akışını küçük ama doğru kuran, ölçülebilir bir başlangıç aracı. Başlangıç önerisi Faz 8 (ortak şema, zengin
alarm, ham olay deposu, kaynak sağlığı) ve 9.1 (Linux auth.log). Uygulama kullanıcı onayı bekliyor.

### 2026-11-30 SOC ilerleme listesi 2. sürüm
Kullanıcının paylaştığı harici görüşle birleştirildi. Kabul edilenler: alarmdan dayanak olaylara geçiş ilk pilota;
uygulama JSON logu ve "Rust'a dokunmadan ikinci site" SSH'tan önce; öncelik başta seviye ve yaş (önceki plandaki
Aşama 9 bağımlılığı bir hataydı); kaynak sağlığında son olay ve son başarılı okuma ayrı; ortak IP yalnızca ipucu;
vaka kanıtı ayrı saklama; sırlar yazımdan önce ayıklanır; her kurala olumlu/olumsuz örnek. Farklı tutulanlar: ATT&CK
tekniği alarm alanı olarak Pilot 1'de (yalnızca harita sonra); sır ayıklama bilinen alanlarla sınırlı (saldırı yükü
kanıt olarak kalır). Pilot 1 tek bir 8 maddelik kabul senaryosuyla bitmiş sayılır.

### 2026-11-30 P1.0 kararları ve Faz 8 görev listesi
Harici görüşle K1, K2, K6 olduğu gibi kabul edildi. K1a netleşti: vaka kanıtı kapanıştan itibaren 1 yıl, ayarla
değiştirilebilir, "ham kayıt silindikten sonra kanıt açılabilir" testine bağlandı. K1b daraltıldı: izin listesi
(depoya yalnızca eşlemede tanımlı alanlar), URL'de sır adlı parametre ve token benzeri değer maskesi; "saldırı
yükü kalır" yalnızca izinli alanlar için geçerli. Kabul senaryosuna üç keskinleştirme: hesap kimliği uygulamaya
bağlı (iki uygulamada `admin`), yeniden başlatmada yarım kalan tespit (toplam tam bir alarm), ikinci uygulamanın
canlı demosu (otomatik testte sabit dosya). Yeniden başlatma için ham depodan "öğren" modunda durum kurma
önerildi (8.12). `GOREVLER_FAZ8.md`: 8A-8E, 22 görev; ilk teslim 8A sonu.

### 2026-11-30 Faz 8 görev listesi gözden geçirmesi
Harici incelemenin altı bulgusu kabul edildi. (1) 8.9: "yalnızca özeti yazılır" parolayı da kapsıyordu; parola ve
özeti hiçbir güvenlik loguna yazılmaz, ilişkilendirme oturum kimliğinden türetilmemiş ayrı kimlikle. (2) 8.3/K1b
mevcut URL maskelemesini zayıflatabilirdi: iki katmana ayrıldı (gösterimde tam maskeleme aynen; ham depo/kanıtta
izin listesi + sır adı + token benzeri; ayrıntı varsayılanı maskeli, ham değer denetlenen ayrı istekle); kısa sır
testi eklendi, kalan risk yazıldı. (3) 8.12: ham depo kapalı/kota eksik pencere için desteklenen davranış 8.1'de
seçilecek (sessiz eksiklik yok, uyarı); kalıcılık sırası tasarımı ve konum/alarm arası kesinti testi eklendi.
(4) Vaka denetimi testi 8.15'ten 8.18'e taşındı. (5) 8.18'e kanıt saklama süresi testi (açık korunur, kapalı süre
dolunca silinir). (6) Madde 9'un iki kanıtı (8.21 eşleme, 8.22 canlı) raporda ayrı.

### 2026-11-30 Harici bulguların yeniden sorgulanması
Kullanıcı, harici önerilerin sorgusuz kabul edilmemesini istedi. Kodla karşılaştırma:
- Parola özeti (8.9): yerinde. Eski metin ("Şifre ve oturum kimliği yazılmaz, yalnızca özeti yazılır") parola
  özetinin loga yazılmasına izin veriyordu.
- URL maskeleme: **yarı doğru.** Eski K1b alarm metnindeki maskelemeyi değiştirmiyordu (`maske::yol_maskele`
  bütün sorgu değerlerini gizlemeye devam edecekti). Asıl açık, 8.7'nin yeni bir gösterim yüzeyi (dayanak
  olaylar) açmasıydı. Önceki turda eklenen "ham değeri göster + denetim" pilottan **çıkarıldı**: ayrıntı da maskeli
  gösterir, "neden" sorusunu kural kanıtındaki eşleşen parça cevaplar. Daha az yüzey, daha az iş.
- Kesinti sonrası toparlanma (8.12): yerinde. Bugün takip kalıcı konum tutmuyor (açılışta dosya sonundan
  başlıyor), sorun planın getirdiği kalıcı konumla doğuyor. Önerinin atladığı ön şart eklendi: olay kimliği
  deterministik ve ham yazma idempotent olmalı; iki SQLite dosyası arasında atomik işlem varsayılmaz.
- 8.15 → 8.18 sıralaması ve kanıt süresi testi: yerinde (planın kendi bağımlılık hatası).
- Madde 9'un iki kanıtı: zaten plandaydı (8.10 sabit dosya, 8.22 canlı); yalnızca raporlama ayrıntısı.
- Kapsam: her inceleme turu pilota şart ekliyor. Bu turdan sonra görev listesi donduruluyor; yeni fikirler
  "Pilot 1 sonrası" bölümüne yazılır.

### 2026-11-30 Faz 8.1: olay şeması tasarımı ve olay sözlüğü
Plan: 8A'nın bütün kararlarını tek belgede vermek (`docs/tasarim-olay-semasi.md`), değerleri ayrı sözlükte
(`docs/olay-sozlugu.md`). Kararlar: Türkçe yapı + ECS karşılık tablosu (OCSF değil); `OlayKaydi` = ortak alanlar +
kaynağa özel gövde (dedektörler değişmez); deterministik olay kimliği (kaynak + dosya parmak izi + bayt konumu;
içerik özeti değil, çünkü aynı saniyedeki iki aynı istek ayrı olaydır); hesap varlığı (uygulama, kullanıcı); alarm
parmak izi = kural + tetikleyen olay, yeni tekrar anahtarı; zincir v2 (sürüm sütunu, v1 eski formülle); ham depo
ayrı dosya, varsayılan açık, auto_vacuum INCREMENTAL; sır ayıklama `OlayKaydi` kurulurken, dedektörler ayıklanmamış
değeri görür; kalıcılık sırası alarm → (ham olaylar + konum tek işlem), iki dosya arası atomiklik varsayılmaz
(SQLite ATTACH belgesi); ikinci uygulama PowerShell HttpListener. Bulgu: `LogKaydi` referer taşımıyor, 8.3 testi
"referer depoda yok" biçiminde sınanacak.

### 2026-11-30 Faz 8.2: ortak olay kaydı
Plan: `OlayKaydi` (src/olay_kaydi.rs) ve her olay yolunun ondan geçmesi; dedektörler değişmez.
Yapılanlar: deterministik `OlayKimligi` (SHA-256(kaynak ‖ 0 ‖ konum) ilk 16 bayt), `DosyaParmakIzi` (ilk tam satır,
en çok 1 KiB; yarımsa yok), `Konum` (dosya/satır/db/tls). `SatirOkuyucu` satır başı konumunu tutar; canlı takip
(rotasyon dahil), servis kanalı ve tek seferlik tarama satırı dosya konumuyla verir; değerlendirme ve replay
`satir:<n>` kullanır. `Kaynak::oku` artık konumlu olay döner; site DB tablo + satır id'sini verir. Yeni ayar
`kaynaklar.uygulama` (varsayılan `site`, doğrulanır). `--acikla` olay kaydının ortak alanlarını gösterir.
Kategoriler: yetkilendirme ve oturum 8.8'e kadar kodda yok (kullanılmayan varyant uyarısı); TLS sonucu hata →
başarısız (sözlük düzeltildi).
Kabul: önce kırmızı (5 test). 5 tohum değerlendirme çıktısı aynı; servis kanal testi canlı yolda konumları
(parmak izi + bayt) doğruluyor; satır başı konumu testi (\r\n, boş satır, son satır, başlangıç ofseti). Hız ≈ %10
düştü (olcumler.md).

### 2026-11-30 Faz 8.3: sır ayıklama (K1b)
Yapılanlar: `maske::depo_yolu` (sır adlı parametreler: kısa adlar tam ad ya da `_ad` soneki, uzunlar ad içinde;
ayarla eklenen adlar; URL kodu çözülmüş değeri token benzeri olanlar; token benzeri yol bölümleri; `#` parçası),
`maske::depo_metni` (token benzeri kelimeler). `OlayKaydi::saklanacak`: ham depo ve kanıt için izinli, ayıklanmış
alanlar (`SaklananOlay`); dedektörler özgün değeri görmeye devam eder. `--acikla` "Saklanacak hali" satırını
gösterir (operatör ham satırı zaten elinde tutuyor; sızıntı değil).
Bulgu: token sezgisi `%`'yi token karakteri saydığı için URL kodlu SQLi yükü (`1%27%20OR...`) token gibi
görünüyordu; depo tarafında yalnızca kodu çözülmüş değere bakılıyor (gösterim katmanı değişmedi, zaten bütün
değerleri maskeliyor).
Kabul: önce kırmızı (2 test). Sır adlı/ad içinde/URL kodlu ad/ek ad, kısa ad yanlış eşleşmesi yok (`inside`,
`zipcode`), adı sıradan token değeri, saldırı yükü korunur, kısa sır depoda kalır ama gösterimde maskeli (kalan
risk), alarm metni ve kanıtında kısa ve token sır yok, ayrıştırma uyarısında URL yok. Referer `LogKaydi`'nda yok,
depoya hiç girmez. "Ham depo dosyasında yok" testi 8.4'te dosya üzerinde yapılacak.
Düzeltme (aynı gün): 1a75a43 commit'i kontrol KIRMIZIYKEN atıldı (komutlar koşulsuz zincirlenmişti; protokol
ihlali). Kırmızının nedeni gerçekti: `--acikla`'nın "saklanacak hali" satırı, 7.3'ün testli garantisine (açıklama
çıktısında sorgu değeri yok) aykırı olarak sıradan adlı kısa sırrı gösteriyordu. Satır artık gösterim kuralıyla
maskeli ("Saklanacak alanlar"). Bundan sonra commit yalnızca kontrolün çıkış kodu 0 ise atılıyor.

### 2026-11-30 Faz 8.4: ham olay deposu
Yapılanlar: `src/ham_depo.rs` (ayrı dosya, varsayılan `<olay db>-ham.db`, INSERT OR IGNORE ile idempotent yazma,
süre + kota temizliği, kullanılan boyut ve "gerçekte tutulan gün", kimlikle okuma), `ham_depo` ayarları (aktif
varsayılan açık, 30 gün, 2048 MB, ek sır parametreleri; doğrulanır), işleyicide tampon (1000 olay ya da servis
2 sn'de bir; alarm yazımından SONRA, D9), açılışta ve 10 dk'da bir temizlik, kapanışta (Drop) boşaltma, özet
satırı, benchmark adımı.
Bulgular ve düzeltmeler (hepsi testle ya da ölçümle):
- Kota silmesi her şeyi siliyordu: (1) adım (5000) test verisinden büyüktü → adım taşmayla orantılı; (2) rastgele
  birincil anahtarda silinen satırlar sayfaları boşaltmıyordu → satırlar ekleme sırasıyla (rowid).
- WAL'a geçmek auto_vacuum'u etkisiz bırakıyordu (dosya küçülmedi) → auto_vacuum WAL'dan önce.
- Yazma 20 kat yavaştı (7 000 satır/sn): rastgele özet kimliğin UNIQUE indeksi. Kimliğe zaman öneki (üst 48 bit
  ms) eklendi, IP/hesap indeksleri kaldırıldı → 79 000 satır/sn. Tasarım D3 ve D7 güncellendi.
Kabul: önce kırmızı (kota testi). Yazma/okuma/tekrar yok, süre sınırı, kota en eskiden siler ve dosya küçülür,
sır dosya baytlarında yok (saldırı yükü var), işleyici yeniden işlemede çoğaltmıyor, kapanışta tampon yazılıyor.
5 tohum aynı.

### 2026-11-30 Faz 8.5: zengin alarm ve dayanak olaylar
Yapılanlar: `Alarm.ek: AlarmEki` (seviye, kural, teknik, hesap, makine, dayanak, dayanak toplamı, parmak izi);
`Seviye` (Sigma `level` eşlemesiyle). İşleyici zenginleştirir: tür tablosundan seviye ve ATT&CK tekniği (tespit
kataloğu; ID taramada ve TLS'te teknik yok), `guard:<tür>` kural, tetikleyen olaydan hesap (uygulama, kullanıcı)
ve makine, tetikleyen olay dayanağın başında, liste ≤ 50, parmak izi = SHA-256(kural ‖ tetikleyen) ilk 16 bayt.
Dedektörlere kalıcı kimlik `Dedektor::isle_kimlikli` / `OlayDedektoru::isle_kayit` ile gelir; toplu dedektörler
pencerelerinde kimlik tutar: brute force (denemeler), çok 404, ID tarama (istekler), popülasyon (pencere; ayrıca
yavaş tek-IP kuyruğu, iki kural ayrı kural kimliği ve teknik T1110.004 / T1110.003), hesap riski (etkenleri
oluşturan olaylar + başarısızlar sonrası girişte başarısız denemeler). Tek olaylık alarmlarda (injection, tarama,
araç, Sigma, oturum, TLS) dayanak tetikleyen olay; oturumda önceki kullanım kanıt metninde kalıyor. Sigma alarmı
seviyeyi `level`'dan, tekniği `tags`'tan (`attack.tNNNN[.NNN]`), kuralı `sigma:<id|dosya>` olarak alır. Panel
canlı akışı seviyeyi taşır.
Kabul: tek entegrasyon testi beş türün (brute force, SQLi, tarama, çok 404, ID tarama) dayanaklarını ham depodan
okuyor, tetikleyenin IP ve zamanını doğruluyor, toplu sayıları (5/5, 20) ve parmak izinin yeniden işlemede aynı
kaldığını sınıyor; hesap riski testi başarısız girişlerin dayanakta olduğunu sınıyor; Sigma etiketi testi. 5 tohum
aynı; hız değişmedi (olay başına kimlik dedektör kuyruklarında 16 bayt + Option).

### 2026-11-30 Faz 8.6: denetim zinciri sürüm 2 ve göç
Yapılanlar: `alarmlar` tablosuna `ALTER TABLE ADD COLUMN` ile sürüm 2 sütunları (surum varsayılan 1, seviye, kural,
teknik, varliklar, dayanak, dayanak_toplam, parmak_izi); yeni kayıtlar sürüm 2 hash'iyle (`[onceki, "v2", ...v1
alanları, ...zengin alanlar]`), eski kayıtlar sürüm 1 formülüyle doğrulanır; salt-okunur açılış göç etmez ve
sütunsuz dosyayı sürüm 1 sayarak doğrular. Tekrar anahtarı v2: `parmak_izi` üzerinde kısmi UNIQUE indeks (eski
anahtar da duruyor). Göç 7.5 kalıbıyla: yedek (kayıt varsa ve aynı açılışta 7.5 göçü yedek almadıysa) → BEGIN
IMMEDIATE → kilit altında yeniden kontrol → sütunlar → indeks → değiştirme tetikleyicisi yeni sütunlarla AYNI
işlemde yeniden kurulur (tetikleyicisiz an yok) → sayı kontrolü → commit.
Ek karar (tasarımda yoktu): **sürüm düşüşü** bozulma sayılır. Dosyaya yazabilen biri bir v2 kaydı v1'e çevirip v1
formülüyle yeniden mühürlerse halka tutarlı kalır ama dayanak zincir dışına çıkar; v2'den sonra v1 görülürse
zincir "geriye gitmiş" diye bozuk. (Bütün zinciri yeniden yazan saldırganı yine çapa yakalar.)
Kabul: sürüm 1 dosya → bir yedek, eski kayıtlar ve hash'ler aynı, karışık zincir sağlam, yeni tetikleyici dayanak
sütununu koruyor, ikinci açılış göç/yedek yok; salt-okunur açılış dosya baytlarını değiştirmeden sürüm 1 dosyayı
doğruluyor; göç sütunlar eklendikten ya da tetikleyici silindikten sonra kesilince her şey geri alınıyor (eski
tetikleyici dahil) ve sonraki açılış tamamlıyor; dayanak kurcalaması ve sürüm düşüşü yakalanıyor; aynı parmak izi
ikinci kez yazılmıyor. Saldırganı taklit eden 3 eski test sürüm 2 formülüne geçirildi (test yardımcısı
`satiri_yeniden_hashle`). Kullanıcının gerçek `olaylar.db`'si servis bir sonraki açılışta bir kez göç edecek, yanında
`olaylar.goc-yedek-<zaman>.db` kalacak.

### 2026-11-30 Faz 8.7: alarm ayrıntısı (8A ilk teslim)
Yapılanlar: `src/alarm_ayrinti.rs` (alarm + kural/seviye/teknik + kanıt + dayanak olaylar + aynı hesabın ve ayrı
başlıkta "ilişkili olabilir" aynı IP'nin alarmdan 60 dk önce - 5 dk sonraki kayıtları; ham kayıt silinmişse
"saklama süresi dolmuş"), gösterim maskesi (yol: bütün sorgu değerleri; user-agent kısaltılmış), `OlayDeposu::
alarm_getir` ve listede zengin alanlar (göç etmemiş dosyada boş), `HamDepo::salt_okunur_ac` ve zaman aralığıyla
varlık sorgusu, panel `GET /api/alarmlar/{id}` (girişli; ham depo salt-okunur, ayrı iş parçacığında), alarm
listesinde "Ayrıntı" düğmesi (satırın altında açılır; yalnızca textContent), `--acikla-alarm ID` (salt-okunur).
Kabul: modül testleri (brute force 5 dayanak, SQLi 1 dayanak + kanıtta eşleşen parça, `?ref=k9x2` maskeli, ham depo
kapalı, olmayan alarm, silinmiş dayanak), panel testi (401, 200, 404, maskeli JSON), CLI uçtan uca testi (tek
seferlik tarama ham depoyu oluşturur, `--acikla-alarm` veritabanını değiştirmez). Panel geçici kurulumda gözle
kontrol edildi (karanlık mod, masaüstü). Not: ayrıntı modülünün testleri uygulamayla birlikte yazıldı, ilk
koşuda yeşildi (önce kırmızı adımı panel ucu testinde: 404 → 200).

### 2026-11-30 Faz 8.8 — JSON satırlarını uygulama olaylarına dönüştürme
Önce geçici iki kaynağı farklı eşlemelerle normal tarama komutundan okutacağız. Test aynı
hesap adını ayrı uygulamalarda koruyacak, bozuk satırı sayacak ve eşlenmeyen alanı dışarıda bırakacak.
Canlı takip mevcut sınırlı satır okuyucusunu ve dosya değişimi denetimini kullanacak.
Uygulama (2026-12-11): `src/json_kaynak.rs`. Eşleme dosyası (JSON, `deny_unknown_fields`): `uygulama`, `zaman`
(+ `zaman_bicimi`: rfc3339 | unix_s | unix_ms), `eylem`, isteğe bağlı `kullanici`, `kaynak_ip`, `makine` (iç içe
`a.b`), `degerler` (ham değer → sözlük eylemi; sözlük dışı değer doğrulamada reddedilir), `izinli` (depoya girebilen
ek alanlar; sır adlı alan izinli yapılamaz). Kategori sözlükten, sonuç eylemden (`*_success/_created`, `*_fail`).
Eşlenmeyen değerli satır olay sayılmaz, ayrıca sayılır; bozuk satır uyarısında içerik basılmaz. Kaynak adı
`json:<uygulama>`, kimlik dosya parmak izi + bayt konumundan (log ile aynı). `Kategori`'ye yetkilendirme ve oturum,
`OlayGovdesi::Json` / `Olay::Json` eklendi (mevcut dedektörler görmezden gelir). Ayarlar `kaynaklar.json` (en çok 20,
eşleme doğrulanır); tek seferlik tarama kaynak başına ve toplam sayaç yazar; servis her kaynağı ayrı görevde takip
eder, satırlar tek sınırlı kanalda. Kabul: önce kırmızı (CLI testi: 0 ≠ 2). CLI testi (iki uygulamada `admin` iki
ayrı varlık, eşlenmeyen alan depoda yok, 2 bozuk satır sayıldı), modül testleri (çeviri, izinsiz/sır alanı yok,
eşlenmeyen/bozuk ayrımı, unix zaman, geçersiz eşlemeler), canlı takip testi (konum, geçersiz eşlemeli kaynak
atlanır), ayar doğrulama testi.
Bağımlılık güncellemesi (aynı commit): kontrol bu adımda `cargo audit` ile kırmızıya döndü. 2026-12-06'da yayımlanan
RUSTSEC-2026-0649, -0650 ve -0659 serde_json 1.0.154'ü etkiliyor. -0650 ("güvenilmeyen girdide Value ayrıştırma
yığını taşırabilir") 8.8'in tam yaptığı işle ilgili: güvenilmeyen JSON satırını `Value`'ya ayrıştırma.
serde_json 1.0.157'ye, geri çekilmiş (yanked) serde 1.0.229 → 1.0.230'a, pin-project-lite 0.2.19'a ve sha2
0.11.3'e güncellendi (yalnızca Cargo.lock). Regresyon testi: 64 KiB sınırı içinde 30 000 düzey iç içe dizi ve
10 000 düzey nesne çökertmeden "JSON değil" / hata dönüyor. Not: aynı bulgular push edilmiş `main` (f724d74)
için de geçerli; CI'da audit adımı kırmızı olacak, bu commit push edilince düzelir.

### 2026-12-11 — 8.9 Demo sitenin JSON güvenlik logu
portfoy-demo (ayrı depo, ccf55db) artık `logs/guvenlik.jsonl` yazıyor: `ts`, `event`, `user`, `ip`, isteğe bağlı
`kaynak`. Olay adları OWASP Logging Vocabulary'den: authn_login_success/fail, authn_password_change(_fail),
session_terminated, authz_fail. authz_fail yalnızca başkasının VAR OLAN işlemi istendiğinde yazılır; var olmayan
numara gürültü sayıldığından olay üretmez. Kullanıcıya her iki durumda da "bulunamadı" denir.
Yazılmayanlar: parola, parolanın SHA-256'sı, saklanan Argon2 özeti, oturum anahtarı, oturum özeti. Bunların
yokluğunu demo testi `guvenlik_loguna_parola_ve_oturum_yazilmaz` sınıyor. İlişkilendirme kullanıcı adı ve IP ile
yapılıyor; oturumdan türetilen bir kimlik loga girmiyor. JSON kaçışını serde_json yapıyor; satır bölme testi var.
Guard tarafı: sözlüğe `authn_password_change_fail` (hesap_yonetimi) eklendi. Eşleme dosyası
`kaynaklar/portfoy-demo.json`, birim testi `demo_site_eslemesi`.
Canlı uçtan uca: demo geçici dizinde 127.0.0.1:3189'da çalıştırıldı (3 yanlış giriş, doğru giriş, başkasının
işlemi, çıkış). Guard tek seferlik taraması "6 olay, 0 eşlenmeyen, 0 bozuk satır" verdi.

### 2026-12-11 — 8.10 İkinci bağımsız uygulama
`ornekler/ikinci-uygulama/sunucu.ps1`: PowerShell HttpListener ile çalışan, kurulum ve yönetici yetkisi
istemeyen bir giriş sayfası. Yalnızca 127.0.0.1'de dinliyor. Demo siteden bilerek farklı: alan adları `@timestamp`
(unix ms), `action`, `outcome`, `actor.name`, `client.address`, `host.name`. Parola ve oturum belirteci loga
girmiyor. PS 5.1 tuzakları: .ps1 BOM'lu olmalı (yoksa ANSI okunur); `RandomNumberGenerator.GetBytes(int)` statik
metodu .NET Framework'te yok, `Create()` örneği kullanıldı; log `UTF8Encoding($false)` ile BOM'suz yazılıyor.
Canlı koşu: 127.0.0.1:3290'da 2 yanlış giriş, doğru giriş, çıkış → 4 satır. Bu satırlar IP'ler belgeleme
bloklarına çevrilerek `test-data/ornek-uygulama.jsonl`'e alındı; buna ikinci hesap ve eşlenmeyen bir eylem
(`page.view`) eklendi. Eşleme dosyası `kaynaklar/ornek-uygulama.json`.
Testler: `ikinci_uygulama_yalnizca_eslemeyle_baglanir` gerçek eşleme dosyalarıyla örneği taratıyor (5 olay,
1 eşlenmeyen), alanların doğru düştüğünü ve iki uygulamanın `admin`'inin ayrı varlık olduğunu sınıyor.
`kaynak_kodda_ikinci_uygulamaya_ozel_kod_yok` src/ altında uygulama adı ve alan adlarını arıyor. Rust kodu
değişmediği için testler ilk koşuda yeşil geçti; bu kabulün kendisi. Ayırt edicilik mutasyonla doğrulandı:
eşlemede `actor.name` bozulunca test kırmızı.

### 2026-12-11 — 8.11 Hesap tabanlı giriş tespiti
Yeni dedektör `detectors/hesap_giris.rs` (tür `hesap_giris`, yüksek, T1110). Anahtar (uygulama, kullanıcı).
Başarısız girişler penceresiyle tutuluyor. Başarılı giriş, penceredeki başarısızlar eşiğe ulaştıysa tek alarm
veriyor ve seriyi sıfırlıyor. Dayanak: başarısızlar, tetikleyen olarak başarılı giriş. Ayar `hesap_giris`
(aktif, esik 5 [2-100], pencere_dk 15 [1-1440]). Bellek sınırları: hesap başına 100 başarısız, 50 000 hesap.
Kararlar:
- Aynı giriş iki kaynaktan gelebilir (demo site: site DB + JSON log). Başarılı giriş yalnızca KENDİ kaynağındaki
  başarısızlarla değerlendiriliyor; aksi halde 3 gerçek hata 6 sayılırdı. Test `baska_kaynagin_kopyasi_cift_sayilmaz`.
- Yalnızca ortak olay kaydıyla çalışıyor (`isle_kayit`). Kimliksiz yolda (`isle_olay`, `--acikla`) sessiz.
- NAT: korelasyonun (5.3, IP'ye göre zincir) `asama` tablosuna `hesap_giris` EKLENMEDİ. Eklenseydi aynı ofis
  IP'sindeki iki hesabın alarmı tek zincirde birleşirdi. "Ortak IP ipucu" gösterimi vaka ekranının işi (8C);
  burada kural düzeyinde aynı IP'den farklı hesapların birleşmediği sınanıyor.
Testler: 8 birim (eşik, eşik altı, başka hesap, başka uygulama, pencere dışı/içi, NAT, çift kaynak, bellek sınırı);
uçtan uca `hesap_tabanli_giris_tespiti_uctan_uca` (iki JSON kaynağı, kabul 2/7/8: tam bir alarm).
Üreteç: `uret_json` ayrı rastgele akışla JSON güvenlik logu üretiyor; `loggen --json-cikti`, ölçüm
`--degerlendir-json`. 5 tohum sonuçları olcumler.md'de (recall 1.0/1.0/1.0/1.0/0.98, YP 0). Üreteç ve ölçüm
testleri uygulamayla aynı adımda yazıldı. Ölçüm testi önce boş gövdeyle kırmızı görüldü.

### 2026-12-11 — 8.12 Yeniden başlatma tutarlılığı
D9 uygulandı:
- Ham depoya `kaynak_konumlari` tablosu eklendi. Tampon boşaltılırken olaylar ve kaynak konumları tek işlemle
  yazılıyor (`yaz_konumlu`). Alarmlar bundan önce eşzamanlı yazılmış oluyor (`isle_ortak` kanallara gönderir,
  boşaltma sonra gelir).
- Açılışta (`--bastan` değilse) `depodan_ogren`: son P dakikanın olayları depodan geri kuruluyor
  (`OlayKaydi::depodan`) ve öğren kipinde işleniyor. P = açık dedektörlerin en uzun penceresi ya da tekrar
  bastırma süresi, en çok 24 saat (`ogrenme_penceresi`).
- Kaynaklar kayıtlı konumdan devam ediyor (`takip::Baslangic::Devam`). Parmak izi farklıysa dosya baştan okunuyor.
- Ham depo kapalıysa ya da temizlik pencereden olay sildiyse açılış uyarısı veriliyor (`durum_kurma_uyarisi`).
  Temizlik, sildiği en yeni olayın zamanını `bilgi` tablosuna yazıyor.
Kabul testleri (servis.rs; gerçek takip, olay DB'si ve ham depo):
- 6a: yeniden okumada (devam ve `--bastan`) ikinci alarm yok.
- 6b: 5 başarısız, sonra yeniden başlatma, sonra başarılı giriş → tam bir alarm, dayanak 6 olay.
- 6c-i: alarmdan sonra ama konum ve ham olaylardan önce kesinti (`mem::forget`, tampon boşaltılmıyor) → yeniden
  işlenince tam bir alarm, aynı dayanak.
- 6c-ii: tetikleyen satır tamponu dolduran 1000. olay. Alarm kanala ulaştığı anda ham depodaki konum tetikleyeni
  göstermiyor. Böylece "konum yazıldı, alarm yazılmadı" sırasının oluşamadığı sınanıyor.
Mutasyon: öğrenme kapatılınca 6b'de alarm 0 (test ayırt edici). Uyarılar için birim testler var; kota testi gerçek
temizlikle.
Bilinen sınır: kesinti 1 ile 2 arasında olursa yeniden üretilen alarm Telegram'a ikinci kez gidebilir; olay
DB'sinde tektir (D9'a yazıldı). Ham depo testleri uygulamayla aynı adımda yazıldı. Kabul testleri ve mutasyon,
uygulamanın gerçekten gerektiğini gösteriyor.

### 2026-12-11 — 8.13 Kaynak sağlığı
`src/kaynak_sagligi.rs` kaynak başına şunları tutuyor:
- son olay zamanı;
- son başarılı okuma;
- son hata (yalnızca tür ve zaman; hata metni yol ya da sorgu içerebileceği için tutulmuyor);
- olay/sn (60 sn pencere);
- ayrıştırma hatası sayısı.

İki ayrı uyarı var, ikisi de `kaynak_sagligi` türünde ve orta seviyede alarm:
- `guard:kaynak_sagligi:okunamiyor`: dosya yok, izin yok ya da okuma hatası.
- `guard:kaynak_sagligi:sessiz`: kaynak okunabiliyor ama eşik boyunca olay yok. Eşik: `log_sessizlik_dk`, JSON
  kaynağında `sessizlik_dk`; 0 kapalı, en çok 1 hafta.

Her uyarı bir kez veriliyor, kaynak düzelince kapanıyor, yeniden bozulursa yeniden açılıyor. Okunamayan kaynağın
sessizliği ayrıca uyarılmıyor.

Karar: veri okunması "okunamıyor"u kapatmıyor; yalnızca erişim kontrolü (dosya yeniden açılabiliyor) kapatıyor.
Gerekçe: izni kaldırılmış dosya açık tanıtıcıdan okunmaya devam edebilir.

Takip (`takip_et_saglikli`):
- Okuma hatasında görev bitmiyor; bekliyor ve yeniden açıyor.
- Silinen dosya aynı içerikle geri gelirse (parmak izi aynı, boyu yetiyor) kaldığı yerden sürüyor.
- Boşta 8 turda bir erişim kontrolü yapıyor.
- JSON kaynağı açılışta yoksa 5 sn'de bir yeniden deneniyor.

Servis 30 sn'de bir denetliyor ve alarmları `Isleyici::harici_alarm` ile normal kanallara veriyor. Panelde
"Kaynak sağlığı" tablosu ve `/api/durum`da `kaynak_sagligi` alanı var.

Testler:
- Sessiz ile okunamayan farklı uyarı veriyor; uyarı tekrarlanmıyor; düzelince kapanıyor.
- Silinip geri gelen dosya kaldığı yerden okunuyor ve uyarı kapanıyor. Mutasyon: devam kapatılınca satırlar
  iki kez geldi, test kırmızı.
- Alarm kanala `kaynak_sagligi`/orta/kuralıyla gidiyor.

İzin kaldırma testi `#[cfg(unix)]`: Windows'ta izin bitleriyle sınanamıyor, bu ortamda çalıştırılmadı.

Canlı deneme (geçici klasör): JSON dosyası silinince "okunamıyor (NotFound)", boş erişim logunda 1 dk sonra
"sessiz" uyarısı geldi. 5 tohumlu `--degerlendir` çıktısı önceki ikiliyle bayt bayt aynı. Modül testleri
uygulamayla aynı adımda yazıldı. Takip testi mutasyonla ayırt edici.

### 2026-12-17 — 8.14 Kullanıcılar ve roller
Tek panel şifresinden kullanıcı adı + şifreye geçildi. Kararlar:
- **Dosya:** kullanıcılar ayar dosyasının yanında, `panel-kullanicilar.json` (ad, rol, Argon2id özeti). Dosya tek
  doğru kaynak: panel her değişiklikten önce yeniden okur, ayrıca 5 sn'de bir tazeler. Böylece guard çalışırken CLI'nin
  yaptığı değişiklik ezilmez ve oturumlara yansır. İki sürecin aynı anda yazması arasında kilit yok (bilinen sınır).
- **İlk yönetici** yalnızca yerelden: `--kullanici-ekle AD --rol yonetici`. Kullanıcı yoksa panel açılmaz, ne yapılacağını
  söyler. Son yönetici silinemez, rolü düşürülemez.
- **Geçiş:** `panel-sifre.hash` aynı şifreyle `yonetici` kullanıcısına taşınır. Kullanıcı dosyası bozuksa eski şifreye
  DÜŞÜLMEZ (hata verilir).
- **Yetki varsayılan ret:** `panel::gereken_rol`. Analiste açıkça açılmayan her değiştirici uç yönetici ister; yeni bir uç
  eklenip listeye konması unutulursa kapalı kalır.
- **Oturum** açıldığı andaki rol ve şifre özetine bağlı. Silme, rol değişimi ve sıfırlama oturumu ve canlı akışı kapatır.
- **Kilit** ada göre (5 dk'da 5) ve toplamda (20). Önceden tek sayaç vardı; bir analistin yanlışları yöneticiyi
  kilitlerdi, başarılı bir giriş de herkesin sayacını sıfırlardı. Olmayan ad aynı hatayı alır ve aynı Argon2 işini yapar.

Testler uygulamayla aynı adımda yazıldı. Mutasyon: yetki denetimi kapatılınca `analist_403_yonetici_200`, oturum kapatma
devre dışı kalınca 5 test kırmızı. Panel geçici klasörde iki rolle elle denendi.

### 2026-12-17 — 8.15 Analist eylemlerinin denetimi
`src/eylem.rs`. Kararlar:
- **Ayrı zincir:** `olaylar.db`'de `eylemler` tablosu. Alarm zincirine karıştırılmadı: alarm kaydının biçimi ve
  doğrulaması değişmiyor, alarm listesi ve sayıları etkilenmiyor. Hash girdisinin başındaki etiket iki zincirin
  kayıtlarının birbirinin yerine geçmesini önler.
- **Not:** serbest metin zincire özetiyle girer, kendisi `eylem_notlari`'nda; doğrulama metni özetle karşılaştırır.
  Henüz kullanan yok, 8.18 (vaka) kullanacak.
- **Sıra:** ayar ve kullanıcı değişikliğinde önce kayıt, sonra değişiklik. Kayıt yazılamazsa değişiklik yapılmaz;
  değişiklik sonradan başarısız olursa ikinci bir "basarisiz" kaydı düşer. Giriş, çıkış ve alarm durumunda kayıt hatası
  işlemi durdurmaz (yönetici sorunu panelden görebilsin), konsola uyarı yazılır.
- **Kayda girmeyenler:** şifre, oturum anahtarı, Telegram sohbet kimliği; kayıtlı olmayan giriş adı (şifre yanlışlıkla ad
  alanına yazılmış olabilir, `(bilinmeyen)` yazılır); kilitliyken gelen denemeler (kayıt taşırılmasın).
- **CLI işlemleri** `yerel:cli` adıyla kayıtta. Bu yüzden `--kullanici-*` artık olay veritabanını açar ve `--db` alır.
- **Çapa** iki zinciri de kapsar; eski çapa satırları okunmaya devam eder.
- **Yan bulgu:** iki ayrı yazıcı aynı anda "oku, sonra yaz" işlemine girince SQLite beklemeden hata veriyor. Panel artık
  eylem yazdığı için alarm kaydı düşebilirdi; iki yazıcı da `BEGIN IMMEDIATE` kullanıyor (eşzamanlılık testi var).

Mutasyon: ret kaydı, hash denetimi, not özeti denetimi, ham giriş adı, yutulan kayıt hatası, IMMEDIATE'in kaldırılması;
altısı da testlerde kırmızı. Testler uygulamayla aynı adımda yazıldı. Geçici klasörde canlı denendi (analist 403,
yönetici 200, `--dogrula` 0).

### 2026-12-17 — 8D planı
- Kullanıcı kararı: olay araması (8.19b, B seçeneği) 8D'ye eklendi.
- 8.16: `static/js/` altında ES modülleri (api, ortak, durum, canli ve ekran başına bir dosya), hepsi gömülü, derleme adımı
  ve bağımlılık yok. Menü: Alarmlar, Zincirler, Kaynaklar, Ayarlar (yönetici); Vakalar ve Olaylar kendi görevlerinde
  eklenir. "Genel" ekranı kalkıyor: kartlar ve tür dağılımı Alarmlar'a, kaynak ve denetim bilgisi Kaynaklar'a taşınıyor.
  Şifre değiştirme "Hesabım"a (analist Ayarlar'ı görmüyor). Canlı akış listesi kalkıyor, alarm listesi canlı yenileniyor.
- 8.17 sıralaması sunucuda (SQL): tek yerde, birim testli.

### 2026-12-17 — 8.16 ve 8.17
- 8.16: menü ve modüller plandaki gibi. Saatler artık tarayıcının diliminde: JSON kaynağı UTC, web logu +03:00 yazdığı
  için aynı ekranda 3 saat farklı görünüyordu (yalnızca gösterim; kayıttaki zaman doğruydu).
- 8.17 kuyruk (`src/kuyruk.rs`): bekleyenler üstlenilmemiş → seviye → en uzun bekleyen. Üstlenme ayrı tabloda (alarm
  kaydı değiştirilemez), eylem kaydıyla aynı işlemde. Başkasının alarmını yalnızca yönetici bırakabilir. Alarm durumu
  değişikliği de artık eylem kaydıyla aynı işlemde (8.15'te ayrıydı).
- Açık ekran, `/api/durum.son_eylem` değişince yenilenir: başka analistin işlemi en geç 5 sn'de görünür.
- **Yan bulgu (düzeltildi):** `hesap_giris`, `kaynak_sagligi` ve `tls_sertifika` türleri panelin tür süzgecinde ve Telegram tür
  seçiminde yoktu. Telegram'da tür seçmiş biri bu alarmları almıyordu ve seçemiyordu. Liste artık testle denetleniyor.
- Mutasyon: üstlenilmemiş önceliği, saat dilimi, baştan kilit; üçü de testte kırmızı.

### 2026-12-17 — 8.18 vaka yönetimi
- `src/vaka.rs`: yeni → araştırılıyor (ilk atamayla) → çözüldü | yanlış pozitif. Kapalı vaka yeniden açılmaz; yeni bulgu
  yeni vaka. Alarm en çok bir vakada. Kapatma: yalnızca atanan (ya da yönetici), gerekçe zorunlu; alarmları "incelendi" olur.
- Ayrı durum geçmişi tablosu YOK: geçmiş, eylem zincirinden `vaka:<no>` ile okunur (aynı bilgi iki yerde tutulup
  ayrışmasın). Her işlem değişiklikle aynı işlemde yazılır; reddedilen istek iz bırakmaz (testli).
- Atama isteği ekranda görülen atananı da gönderir; bu arada değiştiyse 409 (iki kişi aynı anda üstlenemez).
- Kanıt (K1a): dayanak olaylar ham depodaki ayıklanmış halleriyle kopyalanır; gösterimde yine maskelenir. Kapanıştan
  `vaka.kanit_saklama_gun` (varsayılan 365) sonra silinir; panel açıkken saatte bir bakılır, silme zincire `guard:saklama`
  adıyla yazılır. Ham kayıt çoktan silinmişse kanıt yerine açıkça "ham depoda yoktu" yazılır.
- **Sınır:** kanıt satırları hash zincirinde değil (alarm_kanitlari gibi); dosyaya yazabilen biri değiştirirse `--dogrula`
  görmez. Notlar ve gerekçeler zincirde.
- "Vaka öner": zincir ekranında, zincirin henüz vakada olmayan alarmlarını tek tıkla vakaya ekler; kendiliğinden vaka açılmaz.
- Mutasyon: kapalı vaka, açık vakanın kanıtı, atama yarışı, gösterim maskesi, tek vaka kuralı, rol listesi; altısı da kırmızı.

### 2026-12-17 — 8.19 kaynak sağlığı ekranı
- Durum simge + metin: ✓ sağlıklı, ◔ sessiz (olay gelmiyor), ✕ okunamıyor (dosyaya erişilemiyor); son olay ve son başarılı
  okuma ayrı sütunlar. Hız "olay/dk" gösteriliyor (görevdeki olay/sn, küçük sitede hep 0,0 görünürdü; API'de `olay_sn` duruyor).
- Ham depo: `/api/ham-depo` (ayrı uç; kayıt sayımı bütün tabloyu gezdiği için 5 sn'lik `/api/durum`a konmadı). Ayarlanan
  saklama ile gerçekte tutulan gün yan yana. Dosya açılamazsa "okunamadı"; boş depo gibi görünmez.

### 2026-12-17 — 8.19b olay araması
- `/api/olaylar`: zaman aralığı zorunlu ve en çok 31 gün; IP, uygulama, kullanıcı, eylem, sonuç tam eşleşme ve birlikte. En
  yeni 500 olay; fazlası varsa ekranda söylenir. Serbest SQL yok. Kullanıcıya tıklayınca uygulaması da seçilir (aynı ad iki
  uygulamada ayrı hesap).
- IP/hesap indeksi hâlâ yok (8.4 kararı: yazmayı yavaşlatıyor); aralıktaki satırlar geziliyor. Ölçüm (geliştirme makinesi,
  dosya önbellekte, aynı SQL Node'un SQLite'ıyla, 4 milyon satır / 1,47 GB / 29 gün): eşleşmeyen IP ile 30 gün 1,7 sn, 7 gün
  0,4 sn. Soğuk disk ölçülmedi. Yine de süre sınırı (15 sn, sorgu kesilir) ve aynı anda en çok 2 arama var.
- Mutasyon: uygulama filtresi, kesildi bilgisi, aralık sınırı, gösterim maskesi; dördü de kırmızı.
- Aramalar eylem kaydına yazılmıyor (yalnızca değiştiren işlemler yazılır).

### 2026-12-17 — Faz 8E planı ve 8.20 ölçüm öncesi beklentiler
- 8.11'in JSON senaryosu kolaydı: unutkan kullanıcı en çok 4 hata (eşik 5'in altında), saldırı en az 6. 8.20 için
  `loggen --json-zor`: aynı veriye EK bölümler (eski senaryo seçeneksiz üretilince bayt bayt aynı):
  - `zor:israrci`: gerçek kullanıcı kendi IP'sinden 5-9 yanlış şifre, sonra doğru. **Beklenti: kural hepsinde alarm verir**
    (tasarım gereği; kural "ele geçirildi" değil "bak" der). Amaç bu yanlış pozitifin oranını yazmak.
  - `zor:ayni_ad`: birinci uygulamada `admin`e 6-15 başarısız, ikinci uygulamada `admin` başarılı. Beklenti: 0 alarm.
  - `yavas` saldırı: 6-15 deneme, aralar 4-10 dk (pencere 15 dk). **Beklenti: çoğu kaçar.** Amaç körlüğü rakamla yazmak.
- Göç süresi ve canlı dosya yolunun hızı (8.12'de "ölçülmedi" denmişti) da bu adımda ölçülecek.

### 2026-12-17 — 8.20-8.22 sonuçları
- 8.20: beklentiler tuttu. Yavaş saldırı 1/250, ısrarcı gerçek kullanıcı 244/250 alarm, iki uygulamada aynı ad 0/250.
  Eşik ve pencere değiştirilmedi: sonucu gördükten sonra ayarlamak ölçümü anlamsız kılar; yavaş tahmin için ayrı bir
  kural "Pilot 1 sonrası" işidir.
- 8.21: `tests/kabul.rs`, 4 test. Kod 8 yerde bilerek bozuldu: 6'sı yakalandı; kalan ikisinde (hesap anahtarından
  uygulamayı çıkarmak, parmak izini rastgele yapmak) ikinci bir koruma devredeydi, iki katman birden bozulunca test kırıldı.
- 8.22: canlı demo iki hata buldu, ikisi de düzeltildi:
  1. Tetikleyen olay ham depoya 2 sn'ye kadar geç yazılıyordu; alarmı hemen vakaya ekleyen analistin kanıtında o olay
     yoktu. Artık alarm üretildiğinde tampon hemen boşaltılıyor (önce alarm, sonra olay ve konum: D9 sırası aynı).
     Dayanak bulunamazsa metin artık nedenini bildiğini iddia etmiyor ("silinmiş ya da yazılamamış").
  2. Konsol, Telegram ve canlı akış alarm saatini kaynağın diliminde yazıyordu (aynı an 13:38 ve 10:38). Artık yerel saat;
     kayıtta kaynağın dilimi korunuyor.
  Ayrıca tarama özetinde `hesap_giris` satırı yoktu, eklendi.
- Bilinen sınır (düzeltilmedi): yeni kaynakta ilk konum yazılmadan (≤ 2 sn) süreç ölürse o satırlar atlanır.

### 2026-12-17 — Push sonrası: kırmızı Windows CI ve sızan yan dosyalar
- Faz 8 sonu push edildi; ubuntu yeşil, windows test adımında kırmızı. CI günlüğü oturum istediği için hangi testin kırıldığı
  oradan okunmadı. Yerelde tek çekirdekle üretilen hata: `tests/kabul.rs`, "json:portfoy-demo okunmadı".
- Olası neden (CI günlüğü görülmeden kesin değil): testteki yarış. Servis "Takip ediliyor" yazdıktan sonra dosyaları açar; kayıtlı konumu olmayan kaynak açıldığı
  andaki SONDAN izlenir. Yavaş makinede testin yazdığı ilk satırlar açılıştan önceye düşüp atlanıyordu.
  Düzeltme: testlerde ilk açılış `--bastan` ile. Ürün davranışı değişmedi.
- Faz 9 planı commit'ine kullanıcının gerçek kurulumundaki `olaylar-ham.db-wal` ve `-shm` yan dosyaları girmiş
  (`.gitignore` yalnızca `*.db` diyordu) ve push ile herkese açık geçmişe çıktı. Takipten çıkarıldı, `*.db-wal`,
  `*.db-shm`, `*.db-journal` eklendi. Kullanıcının onayıyla iki dosya geçmişten çıkarıldı ve zorla push edildi; o
  commit ve sonrasının kimlikleri değişti, kodda fark yok. Önceki hal repo dışında yerel yedekte.
- Ders: push'tan önceki dosya adı denetimi push ile aynı komutta olmamalı; çıktı okunmadan push edilmez.
- Açık konu: tek çekirdeğe sabitlenmiş Windows sürecinde guard ara sıra girişten hemen sonra işlemciyi doldurup 2-8 dk
  cevap vermiyor. Sıklığı değişken (bir dizide 27 turda 0, başka dizide 8 turda 1); 2 ve 12 çekirdekte 12 şer turda
  görülmedi. Takılma anındaki tek yığın örneği guard kodunda değil, mio 1.2.5 in Windows bekleme döngüsündeydi
  (tokio 1.54.1, SelectorInner::feed_events). Kök neden kanıtlanmadı, bilinen bir mio/tokio kaydı bulunamadı;
  geçici çözüm eklenmedi. Tek çekirdekli Windows makinede çalıştırılacaksa önce buna dönülmeli.

### 2026-12-17 — Windows CI'ın gerçek nedeni: 2 sn'lik veritabanı kilidi
- CI günlüğü okundu (kullanıcı giriş yaptı): düşen `tests/kabul.rs` DEĞİL, yukarıdaki "olası neden" yanlıştı. Düşenler üç
  birim testi: `eylem::eszamanli_yazicilar...` ve `kuyruk::ayni_alarmi...` ("database is locked"), `panel::suresi_dolan...`
  (1 sn'lik oturum, akış açılmadan doldu). İlk koşuda yalnızca üçüncüsü düşmüştü.
- Kilit hatası üründe de önemli: `olaylar.db` 2 sn'den uzun kilitli kalırsa alarm yalnızca uyarı basıp kayboluyor; okuma
  konumu ilerlediği için yeniden de üretilmiyor.
- Plan: başarısız test (kilit 3 sn tutulurken alarm kaydı), bekleme süresi 15 sn; oturum testi yavaş makinede daha uzun
  ömürle yeniden dener.
- Sonuç: kilit testi 2 sn ile burada da aynı hatayla düştü, 15 sn ile geçti. Oturum testi 1, 5, 20 sn ömürle dener; oturum
  bitişi koddan çıkarılınca hâlâ düşüyor. Kalan sınır README'de: 15 sn'yi aşan kilitte alarm yine kaybolur (yeniden
  deneme kuyruğu yazılmadı).
- `tests/kabul.rs` yarışı da gerçekti (tek çekirdekte üretildi) ama CI'yı kıran o değildi: CI birim testlerde durduğu için
  kabul testleri Windows CI'da henüz hiç çalışmadı.
- 15 sn'lik bekleme push'ta da yetmedi: `eszamanli_yazicilar...` yine "database is locked". Ölçüm: SQLite bekleyenleri
  sıraya koymuyor; üç yazar hiç ara vermeden yazınca biri öbürlerinin bütün işini bekliyor (300 ms'lik yazımda 9,2 sn),
  yazımlar arasında 400 ms ara olunca en çok 0,7 sn. Üründe yazımlar aralıklı olduğu için süre değişmedi; iki eşzamanlılık
  testi artık yazımlar arasında 150 ms bekliyor. Kilidi baştan almayan (Deferred) kodu ikisi de hâlâ yakalıyor.
- Push'tan önce yavaş disk taklidi: her yazma işlemine 600 ms eklenmiş geçici kopyada 363 test yeşil; önceki commit aynı
  taklitte CI'daki hatayla düşüyor.

### 2026-12-17 — Sızıntı denetimi (repo silinip yeniden açıldıktan sonra)
- GitHub reposu kullanıcı onayıyla silinip aynı adla açıldı; eski commit'ler ve sızan dosya 404.
- Plan: `tests/depo_temizligi.rs`, hem `kontrol.ps1` hem CI'da çalışır. Takip edilen VE eklenmemiş (yok sayılmayan) dosyalara
  bakar, çünkü kontrol `git add`'den önce koşuyor. İzin listesi: tanınmayan tür ya da yer kırmızı. Ayrıca içerik imzası
  (SQLite, WAL, özel anahtar, Telegram token biçimi). İçerik yazdırılmaz, yalnızca dosya adı.
- Sonuç: önce boş denetimle 3 test düştü, kurallarla 4'ü geçti. Olayın kendisi geçici kopyada kuruldu: eski `.gitignore` ile
  eklenmemiş `-wal` ve yeni `.gitignore` ile zorla eklenmiş `-wal`, ikisi de kırmızı. Sınırı: izinli türdeki bir dosyaya
  elle yazılmış sıradan şifreyi tanıyamaz. Yeni dosya türü eklemek için izin listesi bilerek değiştirilir.

### 2026-12-17 — Faz 8F planı (Codex incelemesinin değerlendirmesi)
- Codex'in sekiz bulgusu (Y1-Y4, O1-O4) kod okunarak ve geçici kopyada sentetik veriyle denendi; hepsi gerçek (O2'nin kota
  kısmı yalnızca koddan). Görevler `GOREVLER_FAZ8F.md`'de.
- Raporda olmayanlar: geç gelen JSON dosyasının başı okunmuyor (7 satırdan 1'i); tek seferlik tarama alarmı yazamasa da 0
  dönüyor; JSON kaynağı ve ham depo yolu değişiklikleri uyarısız uygulanmıyor.
- Y1 için "yalnızca konumu bekletme" çözümü reddedildi: olaylar yazılı, konum geride kalınca aynı girişler iki kez sayılıyor (3
  yerine 6) ve yanlış alarm çıkıyor. Olaylar ve konum birlikte bekletilecek.
- 8F, Faz 9'dan önce bitecek: kod taşınırken davranışın aynı kaldığını kanıtlamak, aynı anda hata düzeltirken mümkün değil.
- İş bölümü: bağımsız görevler (8F.4-8F.7) GPT'ye, alarm kaydı ve kimliğe dokunanlar (8F.1-8F.3) sonraya.

### 2026-12-17 — 8F.6 Tek seferlik tarama
Önce geçici dizinde çalışan CLI testleriyle ilk taramada süre ve kota sınırlarını, eksik kaynakları ve
çıkış kodlarının önceliğini sınayacağım. Son tampon yazımından sonra saklama temizliğini çalıştıracağım.
Okunamayan ek kaynakları özette belirteceğim ve sağlam kaynakları işlemeyi sürdüreceğim.

- İlk koşu (`cargo test --locked --test cli tarama_8f6_`): 7 testten 6'sı düştü. Eksik JSON, eksik site ve
  sorgu hatası 3 yerine 0 verdi. Erişim logu hatasında özet yoktu. 42 günlük kayıt kaldı ve 10 MB kota
  denemesinde kullanılan alan 17.432.576 bayttı. Tüm kaynakların okunabildiği test geçti.
- Son tampon yazımından sonra süre ve kota denetimi çalışıyor. Ek kaynak okuma hatalarında tarama sürüyor,
  özet eksikleri listeliyor ve çıkış kodu 3 oluyor. Erişim logu hatasında 1 öncelikli. Aynı 7 test geçti.

- 8F.6 incelemesi (Claude): yeni testler eski kodda 7'de 6 düştü, temizlik ve çıkış kodu bilerek bozulunca yakalandı. Düzeltilen
  küçük noktalar: `--acikla-alarm` silinen dayanak için boş alanlar yerine "ham depoda yok" diyor (önce düşen test:
  `acikla_alarm_silinmis_dayanagi_soyler`); sabit tarihli test bugüne göre çalışıyor ve içeriğe bakıyor; `kur_ve_ogret`'in artık
  hep `true` olan parametresi silindi; eski log taramasında dayanakların hemen silindiği README'ye yazıldı.

### 2026-12-17 — 8F.4 Geç gelen kaynak
Önce geçici kurulumda erişim logu, JSON dosyası ve site veritabanı sonradan geldiğinde okunan olayları ve
alarmları sınayacağım. İlk açılışta dosya yoksa ve kayıtlı konum yoksa baştan okuyacağım. İzin hatasında
eski satırları atlayacağım. Site veritabanı ilk kez okunabildiğinde geçmişi sessiz öğreteceğim.

- İlk koşu (`cargo test --locked --test kabul gec_kaynak_ -- --test-threads=7`): 7 testin 4'ü düştü.
  JSON'da 7 olay yerine 1 geldi, panelsiz süreç kapandı, panelde log düzelmedi, site sağlık listesinde yoktu.
  Mevcut dosya, izin hatası ve kayıtlı konum testleri geçti.
- Erişim ve JSON loglarında ilk açma denemesi ortak. Yalnızca ilk hata NotFound ve başlangıç Son ise
  Bastan'a dönüyor. Site veritabanı ilk başarılı okumaya kadar 5 saniyede bir yeniden kuruluyor.
  Aynı hata iki uyarı veriyordu (ek kontrol 2 yerine 1 bekledi). Konsol kanalı sağlık alarmını zaten yazıyor.
- 7 test geçti. Başlangıç koşulu ve sessiz öğrenme bilerek bozulunca 4 test düştü: 1/7 JSON olayı, izin
  hatasında eski kayıtlardan alarm, 5 yerine 10 deneme ve site geçmişiyle 1 yerine 2 alarm. Bozma geri alındı.
  Windows'ta izin hatası için dosya yerine dizin açılarak PermissionDenied doğrulandı. Geçici dizinde erişim
  logu ve site beklenirken Ctrl+C ile özet yazıldı. Alt süreci izleyen Node, Guard'ın çıkış kodunu 0 bildirdi.

### 2026-12-17 — 8F.5 Etkin ve kaydedilen ayar
Önce geçici kurulumlarda ham depoyu açma, kapama, yol ve JSON kaynağı değişikliklerini kaydedip
yeniden başlatmanın iki yanında paneli ve yazılan olayları karşılaştıracağım. Depo açılamadığında
panelin ne gösterdiğini de sınayacağım. Panel okumalarını açılışta bağlanan depoya yönlendirip
bekleyen değişiklikleri kayıt yanıtında ve Kaynaklar ekranında göstereceğim.

- İlk koşuda (`cargo test --locked --test kabul etkin_ -- --test-threads=5`) beş test de düştü.
  Panel altı kaydı göstermedi, kapalı ve açılamayan depoya "okunamadı" dedi, ayrıntı yeni dosyayı
  okumaya çalıştı. JSON kaynağı kaldırılınca uyarı gelmedi.
- Panel açılıştaki depo bağlantısını ve JSON listesini saklıyor. Ayar kaydı ve Kaynaklar ekranı aynı
  karşılaştırmayı kullanıyor. Saklama süresi, kota ve ek sır parametreleri çalışırken değişebiliyor.
- Beş test geçti. Okumaları kaydedilen yola yönlendirip JSON listesini son kayıtla karşılaştırınca
  beş test de düştü. Bozma geri alındı. Kaynaklar modülünde uyarıların gösterilmesi ve temizlenmesi,
  kapalı ve açılamadı durumları Node ile sahte sayfa öğelerinde denendi.

### 2026-12-18 — Geç gelen dosyanın geçmişi alarm yağdırmasın (8F.4 incelemesi)
- İnceleme (Claude): 8F.4 ve 8F.5'in yeni testleri GPT'nin değişikliğinden önceki kodda 12'de 9 düştü (geçen 3'ü eski
  davranışı koruyan testler); kontrol yeşil. Bulunan risk görev tanımından: "geç gelen dosyanın her satırı yenidir" varsayımı
  geç bağlanan diskte ya da geri yüklenen logda yanlış; aylarca eski satırlar alarma dönüşür, Telegram'a yağar.
- Plan: açılışta dosya yok mu kararı takip kodundan servise taşınır (`acilis_baslangici`); dosya baştan okunur ama izleme
  başlamadan 10 dk'dan eski olaylar `ogren` kipinde işlenir (depoya yazılır, dedektör hafızasına girer, alarm yok). Pay, saati
  biraz geri olan kaynağın yeni olaylarını susturmamak için.
- Önce düşen test: `gec_kaynak_gecmisi_alarm_uretmez` (iki saat önceki seri de alarm verdi: 1 yerine 2). Sonra 8 geç
  kaynak testi geçti. Bilerek bozma: sınır yok sayılınca yeni test, eksik dosya sondan okununca 4 test düştü.
- Yan düzeltme: JSON görevi beklenmedik bir hatayla yeniden başlarsa artık dosyayı baştan okumuyor (olaylar iki kez
  sayılırdı); ilk turdan sonra kayıtlı başlangıç kullanılıyor. Bu yol test edilmedi (hatayı tetiklemek zor).

### 2026-12-18 — Kısa akış: AGENTS.md ve tek adımlı push
- Neden: kontrol üç kez (GPT, inceleme, CI), push iki adımda koşuyordu; her görevde GPT'ye uzun kural mesajı yazılıyordu.
- `AGENTS.md`: GPT/Codex'in kendiliğinden okuduğu kurallar (okuma sırası, kod, test, kendini inceleme, yasaklar, rapor).
- `scripts/gonder.ps1`: liste, sır taraması ve push tek komutta. Eski "listeyi ayrı adımda oku" kuralının yerini otomatik
  durma alıyor. Geçici kopyada sahte bir origin'e karşı denendi: temiz commit gitti; zorla eklenen `.db`, belgeleme dışı bir IP, token
  biçimi ve commit edilmemiş değişiklik push'u durdurdu (çıkış 1); token ekrana yazılmadı; projenin son 10 commit'i yanlış
  alarm vermedi. Desen dışı bir sır biçimini (ör. düz metin şifre) yakalamaz: dosyaları adıyla ekleme kuralı sürüyor.

### 2026-12-27 — 8F.7 Küçük düzeltmeler
- Kullanıcı görevi GPT yerine Claude'a verdi.
- Plan (a): `pencere_olaylari` sınırdaki olayın yerini `ms` indeksinden bulur, oradan artan sırayla okur; satırlar belleğe
  toplanmaz. Uyarı artık pencerenin sonunun değil başının eksik olabileceğini söyler.
- Plan (b): ayar kaydında önce `istendi`, dosya yazıldıktan sonra `basarili` ya da `basarisiz` yazılır. İstek yazılamazsa
  ayar değişmez. Sonuç yazılamazsa ayar değişmiştir: kayıtta yalnızca `istendi` kalır, cevap bunu uyarıyla söyler.
- Önce düşen testler: `pencere_siniri_en_yenileri_verir` (en eskiler geldi), `durum_kurma_uyarilari`,
  `ayar_dosyasi_yazilamazsa_basarili_gorunmez` (`basarili, basarisiz` yazılmıştı), `ayar_sonucu_yazilamazsa_istek_kalir`,
  `eylemler_denetim_kaydinda` (listeye `istendi` eklendi).
- Bilerek bozma: sınırın bir kayması, aynı andaki olayda sınır, isteğin "basarili" yazılması, istek hatasının yutulması ve
  uyarının kaldırılması testlerce yakalandı.
- Denenmedi: 5 milyon olayla sınırın süresi (8F.8'de ölçülecek). Kullanıcı işlemlerindeki aynı sıra "Bulunanlar"a yazıldı.

### 2026-12-27 — 8F.1 Alarm, dayanak ve konum birlikte kalıcı
- Kullanıcı F1'i onayladı: alarm deposu yazılamıyorsa okuma bekler; yalnızca ham depo yazılamıyorsa tespit sürer.
- Plan: `AlarmKanali::kalici` kayıt kanalını bildirim kanallarından ayırır. Yazılamayan alarm sırada bekler; o sırada ham
  olaylar ve konum da yazılmaz, servis kaynaklardan okumaz. Yeniden deneme yalnızca kayıt kanalına gider (ikinci bildirim yok).
- Ham depo yazılamazsa olaylar ve konum birlikte bellekte bekler (en çok 20.000 olay); taşarsa en eskiler bırakılır ve
  boşluk (`bosluklar` tablosu) ilk başarılı yazmayla aynı işlemde kaydedilir. Tek seferlik tarama 3 denemeden sonra 3 ile biter.
- Önce düşen testler (`tests/kabul.rs`, `kalici_*`): alarm deposu yazılamazken olaylar kalıcı oldu, kesintide ve 15 sn'yi aşan
  gerçek kilitte alarm sayısı 0 kaldı, kilitli ham depoda olaylar kayboldu, tek seferlik tarama 0 ile bitti.
  `kalici_ham_depo_kilitliyken_kesinti` eski kodda da geçiyordu (koruma testi).
- Bilerek bozma: beklerken JSON okumanın sürmesi, bildirimin tekrarı, yazılamayan olayın atılması, olayların konumsuz yazılması
  (3 başarısız giriş iki kez sayıldı, yanlış alarm çıktı) ve taramanın durmaması yakalandı.
- Test edilmedi: beklerken site veritabanı, erişim logu ve sağlık dallarının durması (aynı koşul, yalnızca JSON dalı denendi);
  panel uyarısının tarayıcıdaki görünümü. Hız etkisi 8F.8'de ölçülecek.

### 2026-12-27 — 8F.2 Tekrar kararı yalnızca parmak iziyle
- Plan: `alarmlar` tablosundaki `UNIQUE (tur, ip, zaman, aciklama)` kısıtı, yalnızca parmak izi olmayan kayıtları kapsayan
  kısmi indekse döner; parmak izli alarmda tekrar kararını parmak izi verir.
- Tuzak: eski sürümün parmak izsiz kaydettiği alarm, log yeniden taranınca parmak iziyle gelir ve ikinci kez yazılırdı. Bu
  yüzden parmak izli alarm, parmak izsiz kayıtlarla eski anahtara göre de karşılaştırılır.
- Göç: 7.5 kalıbı (yedek, `BEGIN IMMEDIATE`, tabloyu yeniden kurma, sayım). Tek göç iki eski anahtarı da kaldırır ve sürüm 2
  göçünden sonra çalışır; 7.5'in ayrı göçü ona katılır.
- Önce düşen test: `ayni_saniyede_iki_seri_iki_alarm` (gerçek programla 2 yerine 1 alarm). Göç testleri eski kodla ayrıca
  çalıştırılmadı (yeni göç işlevini çağırıyorlar).
- Bilerek bozma: eski kayıtla karşılaştırmanın kaldırılması, kimlik sayacının korunmaması, indeksin bütün kayıtlara
  uygulanması, bir sütunun kopyalanmaması ve yedeğin atlanması yakalandı.
- Yan düzeltme: `KILIT_BEKLEME` yorumu 8F.1 öncesi davranışı anlatıyordu.
- Denenmedi: gerçek `olaylar.db` ile göç (testler geçici dosyalarda). Göç süresi 8F.8'de yeniden ölçülecek: tablo artık
  sürüm 1 dosyada da yeniden kuruluyor, 8.20'deki rakam eskidi.

### 2026-12-27 — 8F.3 Olay kimliğinde uygulama
- Karar F2 kullanıcı onayıyla kesinleşti: varsayılan `site` adında kimlikler ve konum anahtarı bugünküyle aynı.
- Plan: başka adlarda erişim logu ve site veritabanı kimliğinin girdisi `<kaynak>:<uygulama>`, erişim logunun konum anahtarı
  `erisim_logu:<uygulama>` olur. JSON kaynağı adını zaten taşıyor, TLS hedefini; ikisi değişmez. `kaynak` alanı da değişmez.
- Tuzak: adı değişen ya da zaten başka ad kullanan kurulum yeni anahtarla konumunu bulamaz, dosyanın sonundan başlar ve
  kapalıyken yazılanları kaçırırdı. Kendi konumu yoksa aynı dosyanın (parmak izi aynı) başka adla yazılmış konumu kullanılır.
- Önce düşen testler: ikinci uygulamanın 12 web ve 6 giriş olayının hepsi kayboluyordu; düzeltmeden sonra ayrı ayrı 12 ve 6,
  her saldırıdan ikişer alarm, iki konum; ikinci taramada aynı. Varsayılan ad için sabit kimlikler Rust dışında hesaplandı.
- Bilerek bozma: web ve site DB kimliği, varsayılan adın korunması, konum anahtarı, dosya parmak izi koşulu, kendi konumunun
  önceliği ve servisin yedek konumu; yedisi de yakalandı.
- Denenmedi: aynı depoya aynı anda canlı yazan iki guard süreci (taramalar sırayla çalıştırıldı).
- Kalan sınır: ad değişimi ile log rotasyonu servis kapalıyken birlikte olursa dosya sondan izlenir, arada yazılanlar kaçar.

### 2026-12-27 — 8F.8 Ölçüm, belgeler, faz raporu
- Plan: 8F öncesi sürüm (`ace5fad`) ile bugünkü sürüm aynı makinede yan yana ölçülür. 5 tohumda `--degerlendir` ve
  `--degerlendir-json` (kolay ve zor senaryo) çıktıları satır satır karşılaştırılır; hız dönüşümlü çalıştırmalarla,
  göç süresi `goc_suresi` ile, açılışta öğrenme sınırı (5 M olay) geçici depoyla ölçülür.
- Beklenti (ölçümden önce): 8F kalıcılığı ve kimliği değiştirdi, kuralları değil; değerlendirme çıktıları birebir aynı olmalı.
  Hız farkı ölçüm gürültüsü içinde, göç eskisinden yavaş olmalı (tablo sürüm 1 dosyada da yeniden kuruluyor).

- Sonuç: 5 tohumda iki değerlendirme de bayt bayt aynı. Plana eklendi: `--degerlendir` depoyu kullanmadığı için tek seferlik
  taramanın yazdığı 6 062 alarm ve 5 M olay kimliği de karşılaştırıldı, onlar da aynı.
- Hız farkı yok (~290 k / ~167 k / ~85 k satır/sn). Göç 1 M alarmda 1,4-2,0 sn yerine 5,1 sn. 5 M olayla açılış 16-19 sn.
- Düzeltilen belgeler: README ve özgeçmişteki ~315 k satır/sn → ~290 k (düşüş 8F'den önce); README'de 8F.1 ile yanlış kalan
  "alarm sonradan yeniden üretilmez" maddesi silindi; ölçüm tablosundan kopmuş hız satırları yerine taşındı.
- Faz raporu `GOREVLER_FAZ8F.md`'de. Faz 8F bitti; sırada canlıya hazırlık, sonra Faz 9 planı (kullanıcıyla).

### 2026-12-27 — CI: Rust 1.101 uyarısı
- `213c99c` push'unda CI clippy adımında düştü; yerelde 1.100 ile temizdi. CI `stable` kullanıyor, 22 Aralık'ta 1.101 çıktı.
- 1.101 yan yana kurulup hata üretildi: `items_after_test_module` (`src/alert.rs`, test modülü dosyanın ortasında). Modül dosya
  sonuna taşındı, davranış değişmedi. Kontrol 1.100 ve 1.101 ile çalıştırıldı.

### 2026-12-28 — Canlıya hazırlık, Aşama 1: demo site
- Kullanıcı kararı: yayında demo site olacak; görevler ve C1-C4 kararları `GOREVLER_CANLI.md`'de. Kod `../portfoy-demo`'da.
- Plan: yeni davranışlar `PORTFOY_DEMO_CANLI=1` ile açılır (canlı kip); yerel kullanım ve verisi değişmez.
  - C.1/C.2: ortak hesap dışındakiler rastgele şifre alır, ortak hesabın şifresi değişmez, çerez `Secure`.
  - C.3: aynı anda çalışan Argon2 sayısı sınırlı; izin, istemci bağlantıyı kesse de iş bitene kadar tutulur.
  - C.4: her gece (ve açılışta) ortak hesabın işlemleri sıfırlanır, 30 günden eski kayıtlar silinir. Numaralar geri dönmez
    (AUTOINCREMENT): guard tabloları numarayla izliyor.
  - C.5: var olmayan kullanıcı adı yerine çalışma başına rastgele anahtarlı özet yazılır; aynı ad aynı özeti verir.
  - C.6: uyarı, aydınlatma sayfası, güvenlik başlıkları. İletişim bilgisi ortam değişkeninden, yoksa canlı kip açılmaz.
- Sonuç (portfoy-demo 627a316, 3ff8620, 1c39f15, 99139e8, 7c5fb7e; 31 test): her davranışın testi önce düştü. Bilerek bozmalardan
  biri yakalanmadı (numaraların geri dönmesi); test güçlendirildi, sonra yakalandı.
- Uçtan uca (geçici klasör, canlı kipte site + guard): README şifreleri 401, ortak hesap açık ve şifresi değişmiyor, eski kayıt dosyada
  iz bırakmadan silindi; silmeden sonra guard yeni girişleri kaçırmadı (6 başarısız + 1 başarılı, üç kaynakta da), alarmlar çıktı.
- Giriş yağmuru: 100 eşzamanlı istekte tepe bellek 387 MB → 88 MB.
- Kalanlar `GOREVLER_CANLI.md` "Aşama 1'den kalanlar"da. Aşama 2 (Linux kurulum dosyaları) kullanıcı onayıyla başlar.

### 2026-12-28 — Yayından önce geliştirme: açık sorunlar
- Kullanıcı kararı: önce geliştirme, sonra en ucuz sunucuda 1-2 aylık deneme.
- Çift alarm yeniden üretildi. İki ayrı sebep var, dünkü "iki kaynak yüzünden ikişer" kaydı `hesap_riski` için YANLIŞTI:
  - `hesap_giris`: aynı site iki adla görünüyor (`site/demo`, `portfoy-demo/demo`) ve kural her kaynağı ayrı sayıyor.
  - `hesap_riski`: yalnızca `site.db`'yi okur. Fazlası demo sitenin gece bakımından: başlangıç işlemleri silinip yeniden ekleniyor,
    guard bunu "olağan dışı işlem" sayıyor.
- Plan:
  - `hesap_giris`: başarılı giriş alarm verdiyse, başka kaynaktan gelen aynı girişin kopyası (aynı uygulama, hesap ve IP, en çok 2 sn
    fark) ikinci alarm vermez. Aynı ad için `kaynaklar.uygulama` eşlemedeki adla aynı yazılır.
  - Demo: bakım başlangıç işlemlerini yerinde bırakır, yalnızca eklenenleri siler; yeni satır oluşmaz.
  - `giris.rs`: 8F.7 kalıbı (önce "istendi", dosya yazılınca "basarili"); panelde ve komut satırında.
  - `depodan_ogren`: yalnızca bu guard'ın izlediği kaynakların olayları. Bilinen sınır: uygulama adı değiştirilen ilk açılışta eski
    adla yazılmış web olaylarından öğrenilmez (okuma konumu yine sürer).
- Sonuç: her düzeltmenin testi önce düştü. Bilerek bozmalardan biri (JSON kaynağı süzgeci) yakalanmadı, test eklendi.
- Uçtan uca (geçici klasör, canlı kipte site + guard, aynı saldırı): önce `hesap_giris` 2 ve bakımla birlikte `hesap_riski` 3; sonra
  `brute_force`, `hesap_giris`, `hesap_riski` birer alarm, bakımdan sonra yeni alarm yok.
- Demo sitede geri çekilmiş beş paket güncellendi.

### 2026-12-28 — Yavaş şifre tahmini (`hesap_giris`)
- Kullanıcı kararı: guard izleme aracı kalır; engelleme ileride ayrı bir projede yapılır (dil kararı o zaman).
- Bugün: 15 dk'ya 5 deneme sığmayan tahmin görünmüyor (1/250). Yalnızca pencereyi büyütmek, gün içinde yanılan gerçek kullanıcıyı
  da alarma çevirir. Hesabın sahibi arada girerse seri sıfırlanıyor, bu da saldırganı gizliyor.
- Tasarım (hızlı kural aynen kalır, yanına ikinci koşul):
  - Aralarında 2 dk'dan az boşluk olan başarısızlar tek "oturuş" sayılır. Yavaş pencerede en az N ayrı oturuştan sonra hesabın
    TANIMADIĞI bir IP'den başarılı giriş alarm verir (kural `guard:hesap_giris:yavas`, orta seviye).
  - Tanınan IP: hesaba son 7 günde alarmsız giriş yapmış IP. Bellekte durur; yeniden başlatınca yalnızca öğrenme penceresi kadarı
    geri gelir. Unutmak alarmı azaltmaz, artırır.
  - Başarılı giriş yalnızca kendi IP'sinin oturuşlarını siler; başkasının denemeleri kalır.
  - Ayrı haritalar, ayrı üst sınırlar: uydurma adlarla yavaş harita dolsa da hızlı kural etkilenmez.
- Ölçüm: `loggen --json-yavas` (`--json-zor` üstüne, ayrı hesaplarla): çok yavaş, dağıtık yavaş, sahibi arada giren saldırı; eski
  şifreyi deneyip duran istemci ve bırakıp sonra dönen kullanıcı (bir kısmı yeni IP'den girer).
- Beklenti (ölçümden önce): 4-10 dk aralıklı saldırının neredeyse tamamı; tanınan IP'den giren masum kullanıcıda 0 yanlış alarm;
  eski istemciden sonra yeni IP'den giren kullanıcıda alarm KAÇINILMAZ. Pencere ve N ölçümle seçilecek.
- Sonuç: yavaş saldırı 1/250 → 242/250, yeni üç saldırı türü 750/750; ek yanlış alarm yalnızca beklenen durumda (50/50).
  Ayrıntı `docs/olcumler.md`. Hızlı kuralın sonuçları sütun sütun aynı. Ayarlar panele eklendi (bu kuralın ayarı panelde hiç yoktu).
- Yayında (C.16): ortak `demo` hesabı sürekli denenirse yeni ziyaretçinin girişi yavaş tahmin alarmı verebilir.

### 2026-12-28 — Zincirleri hesap üzerinden de bağlamak
- Bugün: zincir yalnızca IP'ye göre. Saldırgan IP değiştirince kopuyor. Ayrıca `hesap_giris` türünün aşaması tanımlı değil: bu
  alarmlar hiçbir zincire girmiyor (8.11'de eklenirken unutulmuş).
- Tasarım:
  - `hesap_giris` "kimlik bilgisi erişimi" aşaması olur ve başarısız denemelerin IP'lerini taşır (`varliklar.ipler`, en çok 20, yalnızca
    varsa yazılır; eski kayıtların hash'i değişmez). Eski alarmlarda bu alan yok, geriye dönük doldurulmaz.
  - Bir alarm üç anahtara bağlanır: kendi IP'si, denemelerin IP'leri, hesabı (uygulama + kullanıcı). Aynı anahtarda en çok 60 dk
    arayla gelen alarmlar aynı zincirdedir. IP kuralının sonucu hesap bilgisi olmayan alarmlarda değişmez.
  - En az iki aşama şartı kalır; ek olarak hesabı bilinen bir alarm içeren ve en az iki farklı türe ya da kaynağa yayılan tek
    aşamalı grup da gösterilir (A'dan deneme, B'den giriş).
- Bilinen risk: ortak IP (NAT) ve ortak hesap ilgisiz alarmları köprüleyebilir. Ölçülecek, gizlenmeyecek.
- Ölçüm: `tests/korelasyon.rs`, derlenmiş programla web logu + JSON log üzerinden (5 tohum): IP değiştiren saldırılar ve masumlar.
- Sonuç: IP değiştiren saldırı 0/300 → 300/300 tek zincirde; Faz 5.3 raporu 5 tohumda birebir aynı. İlk sürüm, mağdurun kendi
  yanlışı yüzünden aynı ofisteki ilgisiz alarmı da bağlıyordu; hesabın tanıdığı IP'ler artık bağ kurmuyor. Hiç girilmemiş ortak ağ
  durumu kaldı (100/100 yanlış birleşme), belgelendi. Panelde geçici klasörde gözle bakıldı.
