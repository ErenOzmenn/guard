# Faz 8: SOC Pilot 1 görevleri

> Kaynak: [docs/soc-ilerleme-listesi.md](docs/soc-ilerleme-listesi.md) (2. sürüm) ve harici görüşle netleşen
> kararlar (aşağıda). Ne ve neden: [docs/soc-yol-haritasi.md](docs/soc-yol-haritasi.md).
>
> **Çalışma kuralları:** `YOL_HARITASI.md` bölüm 0'daki otonom protokol, güvenlik sınırları ve "SORMADAN yapma"
> listesi aynen geçerlidir. İlerleme kutularını burada işaretle. Her alt faz (8A-8E) bitince DUR ve faz raporu
> ver. `git push` yok.
>
> **Genel kurallar bu faz için:**
> - Her görevde önce başarısız test, sonra uygulama. `scripts/kontrol.ps1` yeşil olmadan commit yok.
> - Mevcut `olaylar.db`, `ayarlar.json`, `.env`, `panel-sifre.hash` dosyalarının İÇERİĞİNİ açma; testlerde geçici
>   dizin ve veritabanı kullan. Gerçek veritabanına dokunan göç yedekli ve geri dönüş testli olur.
> - Mevcut tespit davranışını değiştirebilecek görevlerde (8.2, 8.5) Faz 1 verisinde 5 tohum (`42, 7, 2026, 11,
>   99`) değerlendirme çıktısı önceki çıktıyla karşılaştırılır; fark varsa açıklanır, rakam düşerse belgeler düzeltilir.
> - Her yeni tespit kuralı, **uyması** ve **uymaması** gereken örnek olaylarla gelir.
> - Kaynak dosyalar Edit/sed ile düzenlenir; PowerShell `Set-Content` kullanılmaz (Türkçe karakter ve BOM sorunu).

## Kararlar (P1.0, 2026-11-30)

| No | Karar |
|---|---|
| K1 | Ham olaylar yalnızca yerelde, maskesiz IP ile; **30 gün ya da 2 GB, hangisine önce ulaşılırsa**. Panelde gerçekte kalan gün sayısı gösterilir. Silme yalnızca süre/kota ile ya da yönetici eliyle. Pilot varsayılanı, ayarla değiştirilebilir. |
| K1a | Vakaya alınan kanıt (olayın saklanmasına izin verilen alanları) ham depodan **ayrı** tutulur; varsayılan süre **vaka kapanışından itibaren 1 yıl**, ayarla değiştirilebilir. Ham kayıt silinince vaka kanıtı açılabilir kalır. |
| K1b | **İki katman.** (1) **Gösterim** (alarm metni, alarm listesi, kuyruk, Telegram, CLI çıktısı): mevcut maskeleme aynen korunur, yani URL'nin **bütün** sorgu değerleri ve token benzeri yol bölümleri `***` olur (`maske::yol_ozeti`). (2) **Ham depo ve vaka kanıtı:** izin listesi uygulanır; depoya yalnızca kaynağın eşlemesinde tanımlı alanlar girer, tanınmayan alanlar yazılmaz. Web logunda sır adlı parametrelerin değerleri (password, passwd, pwd, token, secret, session, sid, cookie, authorization, api_key, apikey, access_token, refresh_token, code, otp...; liste ayarla genişletilebilir) ve adı ne olursa olsun token benzeri değerler (`maske::token_benzeri`) **yazımdan önce** `***` olur. Alarm ayrıntısı ve vaka ekranında dayanak olayların sorgu değerleri de **maskeli** gösterilir; ham değeri gösterme pilotta yok (sonra, denetlenen eylem olarak). **Kalan risk (kabul edildi, belgelenir):** sıradan adlı bir parametredeki kısa sır (token'a benzemeyen) ham depoda kalabilir; yalnızca yerel veritabanı dosyasında durur, panelde gösterilmez. Sır hiçbir durumda alarm metninde, bildirimde ve hata/uyarı çıktısında görünmez. |
| K2 | Panel derleme adımı ve yeni bağımlılık olmadan; mevcut JS modüllere bölünür. Menüde yalnızca çalışan ekranlar. |
| K6 | İki rol: **analist** ve **yönetici**. İlk yönetici kurulumda yerelden (CLI, şifre terminalde bir kez). Yetki denetimi sunucu tarafında. |

## Pilot 1 kabul senaryosu (8.21'de otomatik test, 8.22'de elle demo)

1. Bir uygulama, giriş olaylarını JSON log olarak yazar ve guard'a **yalnızca eşleme ayarıyla** bağlanır.
2. Aynı uygulamada aynı hesapta art arda başarısız girişlerden sonra başarılı giriş olur; guard **tam bir** alarm üretir.
3. Analist A alarmı açar: hangi kuralın, **hangi olaylara dayanarak** çalıştığını ve aynı hesabın son kayıtlarını
   görür; vakayı üstlenir, not bırakır.
4. Analist B notu okur, incelemeyi devralır, sonucu **gerekçesiyle** kapatır.
5. Analist rolüyle kural/ayar değiştirme isteği **sunucuda reddedilir**; vakayı kimin açıp kapattığı denetim
   kaydında görünür.
6. **Yeniden başlatma:** (a) aynı kayıtlar yeniden okunduğunda ikinci alarm oluşmaz; (b) başarısız girişler
   kaydedildikten sonra guard yeniden başlar, ardından başarılı giriş gelir: toplamda **tam bir** alarm (ne iki,
   ne sıfır); (c) süreç, okuma konumunun ve alarmın kalıcı hale gelmesi arasında **kesilir** (her iki sırada da):
   yeniden açılışta **tam bir alarm ve doğru dayanak olaylar**.
7. **Hesap kimliği uygulamaya bağlıdır:** iki bağımsız uygulamada `admin` hesabı var; birinci uygulamadaki
   başarısız girişler ile ikincideki başarılı giriş birleşip alarm üretmez.
8. **NAT:** aynı IP'den gelen iki ayrı hesap tek kişi ya da tek vaka sayılmaz; ortak IP yalnızca "ilişkili
   olabilir" ipucu olarak görünür.
9. **İkinci uygulama:** farklı alan adları kullanan bağımsız bir uygulama, guard'ın Rust koduna dokunmadan
   yalnızca eşleme dosyasıyla bağlanır; o uygulamada oturum açıldığında yeni kayıt guard'a ulaşır. (İki kanıt:
   8.21'de sabit dosyayla otomatik eşleme testi, 8.22'de canlı uygulamayla demo; bitiş raporunda ikisi de yazılır.)
10. **Sır:** token benzeri sahte bir sır hem tanınmayan bir JSON alanına hem URL sorgusuna konur; ham depoda,
    vaka kanıtında, alarmda ve hata çıktısında görünmez. Sıradan adlı parametredeki kısa sır gösterim katmanında
    (alarm, liste, bildirim, CLI, alarm ayrıntısı, vaka) maskelidir. Parola ve parolanın özeti hiçbir
    güvenlik logunda yoktur.
11. **Kanıt saklama:** ham kayıt süre ya da kota nedeniyle silindikten sonra analist, vakaya alınan kanıtı hâlâ açar.

## İlerleme

- [x] **8A Veri modeli ve kanıt:** 8.1 tasarım ve olay sözlüğü, 8.2 ortak olay kaydı, 8.3 sır ayıklama, 8.4 ham olay deposu, 8.5 zengin alarm ve dayanak olaylar, 8.6 denetim zinciri sürümü, 8.7 alarm ayrıntısı (ilk teslim)
- [x] **8B Uygulama entegrasyonu ve tespit:** 8.8 JSON kaynağı ve eşleme, 8.9 demo sitenin güvenlik logu, 8.10 ikinci bağımsız uygulama, 8.11 hesap tabanlı tespit, 8.12 yeniden başlatma tutarlılığı, 8.13 kaynak sağlığı
- [x] **8C Ekip:** 8.14 kullanıcılar ve roller, 8.15 analist eylemlerinin denetimi
- [x] **8D Panel:** 8.16 modüler JS ve iskelet, 8.17 alarm kuyruğu, 8.18 vaka, 8.19 kaynak sağlığı ekranı, 8.19b olay araması
- [x] **8E Pilot:** 8.20 ölçüm, 8.21 uçtan uca kabul testi, 8.22 elle demo ve belgeler

**İlk teslim (8A sonu):** analist mevcut bir alarmı açtığında hangi kuralın hangi olaylara dayanarak çalıştığını görebiliyor.

---

## FAZ 8A: Veri modeli ve kanıt

### 8.1 Tasarım ve olay sözlüğü
- **Yapılacaklar:** `docs/tasarim-olay-semasi.md`:
  - ECS alt kümesi mi OCSF mi (gerekçeli)
  - alan adları ve tipleri
  - Sigma alan eşlemesi
  - hesap anahtarı (uygulama + hesap)
  - alarm ile dayanak olay ilişkisi ve toplu alarmlardaki sınır
  - zincir sürümleme
  - ham depo ve vaka kanıtı saklama
  - yeniden başlatmada dedektör durumunun nasıl kurulacağı (8.12) ve **desteklenen davranış**:
    - ham depo açık ve gerekli pencere depodaysa: tam toparlanma (hedef)
    - ham depo kapalıysa ya da kota gerekli pencerenin bir kısmını sildiyse: toparlanma eksik kalabilir; guard
      bunu açılışta uyarı ve kaynak sağlığı durumu olarak bildirir ("durum N dakikalık pencereyle kuruldu,
      gereken M dakika"), sessizce geçmez
  - **kalıcılık sırası:** okuma konumu, ham olaylar ve alarm hangi sırayla ve hangi işlemle kalıcı olur;
    kesintide ne kaybolabilir, ne tekrar işlenir (hedef: en az bir kez işle + tekrar anahtarıyla tekilleştir)
  - ham olay deposunun varsayılanı (öneri: **açık**, çünkü dayanak olaylar ve 8.12 ona bağlı)

  `docs/olay-sozlugu.md`: kategori, eylem, sonuç değerleri; OWASP Logging Vocabulary'den uyarlanır
  (`authn_login_success`, `authn_login_fail`, `authz_fail`, `authn_password_change`, `session_created`...).
- **Kabul:** belgeler yazılı, kararlar günlükte; doğrulanamayanlar "doğrulanmadı" diye işaretli.
- **Commit:** `docs: olay semasi tasarimi ve olay sozlugu`

### 8.2 Ortak olay kaydı (`OlayKaydi`)
- **Yapılacaklar:** Web logu, site DB olayı ve TLS gözlemi `OlayKaydi`'ya çevrilir. Her kaydın şu alanları olur:
  - kalıcı olay kimliği
  - kaynak adı
  - uygulama kimliği
  Dedektörler davranış değiştirmez. `Isleyici` tek yol olarak kalır.
- **Kabul (testli):** 5 tohum değerlendirme çıktısı önceki çıktıyla bayt bayt aynı; replay ve değerlendirme aynı
  alarmlar; her kaynaktan örnek olayın alanları doğru.
- **Commit:** `refactor: ortak olay kaydi`

### 8.3 Sır ayıklama (K1b)
- **Yapılacaklar:** Gösterim katmanındaki mevcut maskeleme (`maske::yol_ozeti`: bütün sorgu değerleri) **değişmez**;
  bu görev ham depoya ve kanıta giden olayları yazımdan önce ayıklar:
  - Web logunda: sır adlı sorgu parametreleri ve token benzeri değerler maskelenir; referer ve user-agent için de aynısı.
  - Alarm ayrıntısı ve vaka ekranı dayanak olayların sorgu değerlerini maskeli gösterir (gösterim katmanı); ham
    değeri gösterme pilotta yok.
  - JSON kaynaklarında: yalnızca eşlemede izin verilen alanlar kalır.
  - Ayrıştırma hatası ve uyarı çıktıları ham satır içeriği basmaz; yalnızca kaynak, satır numarası ve hata türü yazılır.
  - Sır parametre listesi ayarla genişletilebilir.
- **Kabul (testli):** Sahte sır (ör. `tok3nGizli0123456789abcd`) şu yerlere konur:
  - `?token=`
  - adı sır olmayan bir parametre (`?x=`)
  - referer
  - tanınmayan bir JSON alanı

  Bu sır ham depo dosyasında, alarm metninde ve kanıtında, stdout/stderr'de bulunmaz. SQLi yükü
  (`' OR '1'='1`) ham kanıtta okunabilir kalır (gösterimde yine maskeli).

  Ek test, **kısa sır ve sıradan parametre adı** (ör. `?ref=k9x2`):
  - Alarm metninde, alarm listesinde, Telegram mesajında ve CLI çıktısında maskeli (mevcut koruma geriledi mi
    testi).
  - Alarm ayrıntısında ve vaka ekranında maskeli.
  - Ham depoda bulunabilir; bu kabul edilmiş kalan risk olarak belgede yazılı.
- **Commit:** `feat: olaylarda sir ayiklama`

### 8.4 Ham olay deposu (K1)
- **Yapılacaklar:** Ayrı SQLite dosyası (`olaylar-ham.db`, yolu ayardan):
  - gün bazlı bölümler (tablo ya da alan)
  - indeksler: zaman, kaynak IP, uygulama + hesap, kategori
  - saklama: "30 gün ya da 2 GB, hangisine önce ulaşılırsa", en eski günden silinir
  - yazma toplu ve sınırlı kuyrukla
  - durum sorgusu: kalan gün sayısı, boyut, en eski kayıt

  Denetim zincirinden ayrı. Varsayılan 8.1 kararına göre (öneri: açık); kapalıyken dayanak olayların ve 8.12
  toparlanmasının olmayacağı panelde ve belgede açıkça yazılır.
- **Kabul (testli):**
  - Süre ve kota sınırının ikisi de ayrı testte siliyor. ✅ (ham_depo testleri)
  - Silme yalnızca bu iki yolla ya da yönetici komutuyla yapılabiliyor.
  - 1 M satırda depo boyutu ve hız etkisi ölçülüp `olcumler.md`'ye yazılıyor.
- **Commit:** `feat: ham olay deposu ve saklama`

### 8.5 Zengin alarm ve dayanak olaylar
- **Yapılacaklar:** Alarma şu alanlar eklenir:
  - seviye (bilgi/düşük/orta/yüksek/kritik)
  - varlıklar (IP, uygulama+hesap, makine)
  - ATT&CK tekniği
  - kural kimliği
  - parmak izi
  - dayanak olay kimlikleri

  Toplu alarmlarda dayanak listesi sınırlı tutulur (ör. son 50); toplam sayı ayrıca saklanır. Mevcut dedektörlere
  seviye ve teknik, tespit kataloğundan atanır. Sigma alarmında seviye kuralın `level` alanından, teknik `tags`
  alanından gelir.
- **Kabul (testli):** Her dedektörün alarmında dayanak olaylar ham depodan okunabiliyor (brute force: başarısız
  denemeler; SQLi: tek istek; dağıtık: sınırlı örnek + toplam sayı). 5 tohum çıktısı değişmiyor.
- **Commit:** `feat: zengin alarm ve dayanak olaylar`

### 8.6 Denetim zinciri sürümü ve göç
- **Yapılacaklar:** Yeni alanlar ya zincire sürümlü kayıt biçimiyle girer ya da zincir dışı korumalı tabloya
  yazılır (8.1 kararı).
  - Eski kayıtlar eski biçimle doğrulanmaya devam eder.
  - `--dogrula` ve çapa iki sürümü de doğrular.
  - Gerçek veritabanı için açılışta tek seferlik göç: `VACUUM INTO` yedeği, işlem içinde göç, hata olursa geri dönüş.
- **Kabul (testli):** Eski biçimli veritabanı göçten sonra doğrulanıyor. Yeni ve eski kayıtlar tek zincirde
  sağlam. Kurcalanan yeni alan yakalanıyor. Yedek dosya oluşuyor ve göç yarıda kesilirse veri bozulmuyor.
- **Commit:** `feat: denetim zinciri surum 2 ve goc`

### 8.7 Alarm ayrıntısı (ilk teslim)
- **Yapılacaklar:** `/api/alarmlar/{id}` şunları döner: alarm, kural, kanıt, dayanak olaylar, aynı varlığın
  (uygulama + hesap, ayrıca IP) son kayıtları. IP'den gelen kayıtlar "ilişkili olabilir" etiketiyle ayrı
  gösterilir. Dayanak olayların URL sorgu değerleri **maskeli** gösterilir (`maske::yol_ozeti`, alarm metniyle
  aynı); "neden" sorusunu kural kanıtındaki eşleşen parça (`maske::parca_maskele`) cevaplar. Ham değeri gösterme
  pilotta YOK (araştırma aşamasına, denetlenen bir eylem olarak). Mevcut panelin alarm listesine "Ayrıntı"
  görünümü eklenir (geçici; 8.17'de kuyruk ekranına taşınır). `--acikla-alarm ID` CLI karşılığı da eklenir.
- **Kabul (testli):** Örnek SQLi ve brute force alarmından dayanak olaylara ulaşılıyor. Girişsiz istek 401 alıyor.
  Olay metinleri yalnızca `textContent` ile basılıyor. Yanıtta `?ref=k9x2` maskeli; SQLi alarmının kanıtında
  eşleşen kural parçası okunabiliyor.
- **Commit:** `feat: alarm ayrintisi ve dayanak olaylar`

**8A sonunda DUR, faz raporu.**

---

## FAZ 8B: Uygulama entegrasyonu ve tespit

### 8.8 JSON-lines kaynağı ve eşleme dosyası
- **Yapılacaklar:** Genel JSON-lines kaynağı: canlı takip, satır sınırı (`satir.rs`), dosya kimliğiyle değişim
  tanıma (7.13). Eşleme dosyası (`kaynaklar/<ad>.json` ya da YAML) şunları tanımlar:
  - uygulama kimliği
  - zaman alanı ve biçimi
  - alan eşlemeleri (ör. `usr` → `kullanici`, `ok` → `sonuc`)
  - değer eşlemeleri (ör. `"LOGIN_FAILED"` → `authn_login_fail`)
  - saklanmasına izin verilen alanlar

  Eşleme dosyası doğrulanır ve hata satır/alan adıyla raporlanır. Bozuk JSON satırı atlanır ve sayılır.
- **Kabul (testli):** İki farklı biçimdeki örnek dosya aynı `OlayKaydi`'ya çevriliyor. Geçersiz eşleme
  açıklayıcı hata veriyor. Dev ya da bozuk satır panik yapmıyor.
- **Commit:** `feat: JSON kaynak ve alan esleme`

### 8.9 Demo sitenin güvenlik logu (AYRI DEPO: `../portfoy-demo`)
- **Yapılacaklar:** Demo site OWASP vocabulary ile JSON güvenlik logu yazar: giriş başarılı/başarısız, yetki
  reddi, şifre değişikliği, oturum açma/kapama. **Parola ve parolanın özeti hiçbir güvenlik loguna yazılmaz.**
  Oturum kimliği ve çerez yazılmaz. Olayları ilişkilendirmek gerekirse oturum açmaya yetki vermeyen ayrı bir
  olay/ilişki kimliği (rastgele, oturum kimliğinden türetilmemiş) kullanılır.
  Guard'da bunun eşleme dosyası `kaynaklar/portfoy-demo.json` olarak yer alır.
- **Kabul (testli):** Demo testleri yeşil. Uçtan uca: demoda hatalı ve doğru giriş yapılınca guard'da `OlayKaydi`
  olarak görünüyor. Test, girilen sahte parolanın, onun SHA-256 özetinin ve saklanan Argon2 özetinin güvenlik
  log dosyasında bulunmadığını; ilişki kimliğinin oturum çerezinden farklı olduğunu doğruluyor.
- **Commit (demo deposu):** `feat: JSON guvenlik logu`

### 8.10 İkinci bağımsız uygulama
- **Yapılacaklar:** Farklı alan adları ve farklı teknolojiyle JSON log yazan küçük bir uygulama. Teknoloji 8.1'de
  seçilir; kurulum gerektirmeyen bir seçenek tercih edilir, ör. PowerShell `HttpListener` ile birkaç uçlu giriş
  sayfası. Yalnızca `127.0.0.1`'de çalışır.
  - Otomatik eşleme testi için ondan alınmış sabit örnek dosya `test-data/` altına konur.
  - Eşleme dosyası `kaynaklar/ornek-uygulama.json`.
- **Kabul (testli):** Sabit örnek dosya eşlemeyle doğru `OlayKaydi`'ya çevriliyor ve guard'ın Rust kodunda bu
  uygulamaya özel kod yok (test, eşleme dosyası dışında kaynak değişmediğini belgeler). İkinci uygulamanın
  `admin` hesabı birinci uygulamanınkinden ayrı varlık.
- **Commit:** `feat: ikinci ornek uygulama ve eslemesi`

### 8.11 Hesap tabanlı tespit
- **Yapılacaklar:** "Aynı uygulamada aynı hesapta, pencere içinde ≥ N başarısız girişten sonra başarılı giriş"
  kuralı. Hesap anahtarı uygulama + hesap. Seviye yüksek, teknik T1110. Dayanak olaylar: başarısızlar ve başarılı
  giriş. Uyması ve uymaması gereken örnekler:
  - eşik altı
  - başarılı girişin başka hesapta olması
  - başka uygulamada olması
  - pencere dışında kalması
  - aynı IP'den farklı hesaplar (NAT)

  Korelasyon hesap üzerinden bağlar; ortak IP yalnızca ipucu olarak gösterilir.
- **Kabul (testli):** Kabul senaryosu madde 2, 7 ve 8 birim/entegrasyon testi olarak geçiyor. Üreteçte JSON
  uygulama senaryoları ile 5 tohum ölçümü yapılıyor.
- **Commit:** `feat: hesap tabanli giris tespiti`

### 8.12 Yeniden başlatma tutarlılığı
- **Yapılacaklar:** Açılışta dedektör durumu, ham depodaki son pencereden (en uzun kural penceresi kadar) "öğren"
  modunda (`olay_isle(ogren = true)`, alarm üretmez) yeniden kurulur. Kaynak okuma konumu kalıcı tutulur
  (kaldığı yerden devam). Kalıcılık sırası 8.1 kararına göre uygulanır: konum, ancak o konuma kadarki olaylar
  ve alarmlar kalıcı olduktan sonra ilerler; kesintide son parça yeniden işlenir ve alarm tekrar anahtarıyla
  (7.5, dayanak olay kimlikleriyle uyumlu) tekilleştirilir. Bunun ön şartı: **olay kimliği deterministik**
  (kaynak + dosya kimliği + bayt konumu gibi; rastgele ya da sayaç değil) ve ham depoya yazma bu kimlikle
  idempotent; yeniden işlenen olay yeni kayıt ya da yeni kimlik üretmez. Alarmlar (`olaylar.db`) ile ham olaylar
  ve konum (`olaylar-ham.db`) ayrı dosyalarda olduğundan iki dosya arasında tek bir atomik işlem varsayılmaz
  (SQLite WAL kipinde ekli veritabanları arasında işlem atomik değildir; 8.1'de doğrulanır). Hedef: en az bir kez
  işle + kimlikle tekilleştir. Ham depo kapalıysa ya da pencere eksikse açılış uyarısı ve kaynak sağlığı durumu
  üretilir.
- **Kabul (testli):**
  - Kabul senaryosu madde 6a ve 6b: aynı kayıtlar yeniden okununca ek alarm yok; yarım kalan tespit yeniden
    başlatmadan sonra tamamlanıyor, toplamda tam bir alarm.
  - Madde 6c, **kesinti testi:** test kancasıyla süreç (i) alarm yazıldıktan sonra ama konum kaydedilmeden,
    (ii) konum kaydedildikten sonra ama alarm yazılmadan (8.1'deki sıra bunu imkânsız kılıyorsa bunun kanıtı)
    durdurulur; yeniden açılışta tam bir alarm ve doğru dayanak olaylar.
  - Ham depo kapalıyken ve kota pencereyi kısalttığında açılış uyarısı veriliyor (sessiz eksiklik yok).
- **Commit:** `feat: yeniden baslatmada tespit durumu`

### 8.13 Kaynak sağlığı
- **Yapılacaklar:** Kaynak başına şu bilgiler tutulur:
  - son olay zamanı
  - son başarılı okuma zamanı
  - son hata (tür ve zaman; içerik yok)
  - olay/sn
  - ayrıştırma hatası sayısı

  İki ayrı uyarı: "beklenen sürede olay yok" (eşik kaynak başına ayarlanır) ve "kaynak okunamıyor". Uyarılar
  alarm olarak (tür `kaynak_sagligi`, seviye orta) ve panelde.
- **Kabul (testli):**
  - Sessiz kaynak ile okunamayan kaynak farklı uyarı veriyor.
  - Dosya silinip geri gelince ya da yetkisi kaldırılıp geri verilince okuma kaldığı yerden sürüyor ve uyarı kapanıyor.
- **Commit:** `feat: kaynak sagligi`

**8B sonunda DUR, faz raporu.**

---

## FAZ 8C: Ekip

### 8.14 Kullanıcılar ve roller (K6)
- **Yapılacaklar:** Tek şifreli girişten kullanıcı adı + şifreye geçiş (Argon2id korunur). Roller analist ve
  yönetici.
  - `--kullanici-ekle AD --rol yonetici|analist` (şifre terminalde bir kez); ilk yönetici böyle oluşturulur.
  - Mevcut tek şifreli kurulumdan geçiş yolu belgelenir.
  - Yetki denetimi her değiştirici uçta sunucu tarafında yapılır: ayar, kural ve kullanıcı işlemleri yalnızca
    yönetici; vaka işlemleri iki rol de.
  - Mevcut korumalar korunur: kilit, oturum süresi, açık akışların oturuma bağlı olması (7.7), CSRF başlığı,
    Host denetimi.
- **Kabul (testli):** Analist ayar/kural değiştirme isteğine 403 alıyor. Yönetici 200 alıyor. Silinen ya da
  rolü düşürülen kullanıcının oturumu ve akışı kapanıyor.
- **Commit:** `feat: kullanicilar ve roller`

### 8.15 Analist eylemlerinin denetimi
- **Yapılacaklar:** Analist eylemlerini denetim kaydına (hash zinciri) yazan ortak mekanizma. Kayıtta kim, ne
  zaman, hangi nesne, ne yapıldı yazılır; serbest metin (not) zincire özetiyle, kendisi korumalı tabloya (8.1
  kararı). Bu görevde bağlanan eylemler (şu an var olanlar):
  - ayar/kural değişikliği
  - kullanıcı işlemleri (ekleme, rol değişikliği, silme)
  - giriş/çıkış ve başarısız giriş

  Alarm üstlenme (8.17) ve vaka işlemleri (8.18) aynı mekanizmayı kendi görevlerinde kullanır.
- **Kabul (testli):** Kabul senaryosu madde 5'in yetki kısmı: analistin reddedilen ayar isteği ve yöneticinin
  kabul edilen değişikliği denetim kaydında doğru kullanıcıyla görünüyor; kayıt kurcalanırsa `--dogrula`
  yakalıyor. (Vaka açma/kapatma denetimi 8.18'de.)
- **Commit:** `feat: analist eylemleri denetim kaydinda`

**8C sonunda DUR, faz raporu.**

---

## FAZ 8D: Panel

### 8.16 Modüler JS ve iskelet (K2)
- **Yapılacaklar:** `panel.js` ES modüllerine bölünür (api, bileşenler, ekranlar); `include_str!` ile gömülü
  kalır, CSP `default-src 'self'` korunur. Sol menüde yalnızca çalışan ekranlar bulunur: Alarmlar, Vakalar,
  Kaynaklar, Zincirler, Ayarlar (yönetici). Üst çubukta kullanıcı ve rol. Karanlık/aydınlık mod ve telefon
  genişliği desteklenir.
- **Kabul:**
  - Mevcut panel testleri yeşil.
  - Tarayıcıda her ekran gözle kontrol ediliyor (karanlık/aydınlık, 375 px).
  - Konsolda hata yok.
- **Commit:** `refactor: panel moduler JS ve SOC iskeleti`

### 8.17 Alarm kuyruğu
- **Yapılacaklar:** Sıralama: önce üstlenilmemiş olanlar, sonra seviye, sonra yaş. Satırda şunlar görünür:
  - seviye (ikon + metin)
  - tür
  - varlık
  - yaş
  - üstlenen

  İşlemler: üstlen, vakaya ekle, ayrıntı (8.7 buraya taşınır). Canlı akışla güncellenir.
- **Kabul (testli):** Sıralama kuralı birim testli. Üstlenme denetim kaydına giriyor. Aynı alarmı iki analist
  aynı anda üstlenemiyor (yarış testi).
- **Commit:** `feat: alarm kuyrugu`

### 8.18 Vaka (K1a)
- **Yapılacaklar:** Vaka modeli şunları içerir:
  - başlık
  - durum: yeni → araştırılıyor → çözüldü | yanlış pozitif
  - atanan
  - alarmlar
  - notlar
  - kanıt
  - durum geçmişi

  İşlemler: oluştur ya da alarmdan aç, üstlen, not ekle, devret, gerekçeyle kapat (gerekçe zorunlu).
  - Vakaya eklenen alarmların dayanak olaylarından izin verilen alanlar ayrı kanıt tablosuna kopyalanır.
  - Kanıt saklama süresi kapanıştan itibaren 1 yıl (ayarla değiştirilebilir).
  - Korelasyon zincirinden "vaka öner".
- **Kabul (testli):**
  - Kabul senaryosu madde 3, 4 ve 11 geçiyor.
  - Kabul senaryosu madde 5'in vaka kısmı: vaka açma, not, devretme ve kapatma 8.15 mekanizmasıyla denetim
    kaydına aynı işlemde yazılıyor; vakayı kimin açıp kapattığı denetim kaydından okunuyor.
  - Ham kayıt süre/kota ile silindikten sonra vaka kanıtı açılabiliyor.
  - **Kanıt saklama süresi (geçici veritabanı, sahte saat):** açık vakanın kanıtı süre ne olursa olsun korunuyor;
    kapalı vakanın kanıtı ayarlanan süre dolunca siliniyor, dolmadan silinmiyor; silme denetim kaydına giriyor.
  - Gerekçesiz kapatma reddediliyor.
  - Durum geçişleri geçersiz sıraya izin vermiyor.
- **Commit:** `feat: vaka yonetimi ve vaka kaniti`

### 8.19 Kaynak sağlığı ekranı
- **Yapılacaklar:** Kaynak başına iki zaman (son olay, son başarılı okuma), durum, hata türü ve olay/sn.
  Ham depo için boyut, en eski kayıt ve gerçekte kalan gün sayısı.
- **Kabul:** Sessiz ve okunamayan kaynak ekranda farklı görünüyor (ikon + metin). API testli, ekran gözle
  kontrol edildi.
- **Commit:** `feat: kaynak sagligi ekrani`

### 8.19b Olay araması v1 (kullanıcı kararı, 2026-12-17)
- **Yapılacaklar:** Ham depoda arama ekranı: zaman aralığı (zorunlu), IP, kullanıcı, eylem, sonuç filtreleri; sonuç
  tablosu; IP ya da kullanıcıya tıklayınca daralma. Serbest SQL kutusu yok, yalnızca parametreli sorgu, en çok 500 satır.
- **Kabul (testli):** aralıksız ya da çok geniş istek reddediliyor; filtreler birlikte çalışıyor; sınır aşılınca
  kesildiği söyleniyor; URL sorgu değerleri maskeli.
- **Commit:** `feat: olay aramasi`

**8D sonunda DUR, faz raporu.**

---

## FAZ 8E: Pilot

### 8.20 Ölçüm
- **Yapılacaklar:** Şunlar ölçülür:
  - Hesap tabanlı kural: 5 tohum, üreteçte uygulama JSON senaryoları; zor normaller: unutkan kullanıcı, NAT, iki uygulamada aynı hesap adı.
  - Ham depo boyutu/gün.
  - Hız etkisi (ham depo açık/kapalı).
  - Göç süresi.

  Sonuçlar `docs/olcumler.md`'ye yazılır.
- **Commit:** `docs: pilot 1 olcumleri`

### 8.21 Uçtan uca kabul testi
- **Yapılacaklar:** Kabul senaryosunun 1-11. maddeleri `tests/` altında derlenmiş ikiliyle, geçici dizinde
  çalışır. İçerik:
  - iki uygulama (sabit dosya akışı)
  - iki kullanıcı
  - yeniden başlatma
  - sır taraması
  - kota ile silme
- **Kabul:** Test CI'da ubuntu ve windows'ta yeşil. Not: madde 9'da bu test yalnızca **alan eşlemesini** (sabit
  dosya) doğrular; canlı uygulamadan yeni kaydın ulaşması 8.22'de gösterilir.
- **Commit:** `test: pilot 1 kabul senaryosu`

### 8.22 Elle demo ve belgeler
- **Yapılacaklar:** Geçici dizinde canlı demo. Demo site ve ikinci uygulama çalışır; ikinci uygulamada oturum
  açılınca kayıt guard'a ulaşır. Senaryo baştan sona iki tarayıcı oturumuyla (iki analist) oynatılır. Ekran
  görüntüleri `docs/` altına konur.
  Güncellenecek belgeler:
  - README
  - tespit kataloğu
  - tehdit modeli (yeni yüzeyler: ham depo, JSON kaynak, kullanıcılar, vaka)
  - özgeçmiş maddesi
- **Kabul:** Belgelerdeki her rakam `olcumler.md`'de.
- **Commit:** `docs: pilot 1 demo ve belgeler`

## Faz 8 bitiş raporu

`YOL_HARITASI.md`'deki şablona ek olarak şunlar yazılır:
- kabul senaryosunun 11 maddesinin her biri için geçti/kaldı ve kanıtı (test adı); madde 9 için iki ayrı satır:
  otomatik eşleme testi (8.21) ve canlı demo sonucu (8.22)
- ölçümler
- gerçek `olaylar.db` göçünün sonucu
- açık kalan riskler
- bir sonraki aşama önerisi (Linux `auth.log` mı, triage geliştirme mi)
