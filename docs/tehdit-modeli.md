# Tehdit modeli

## Neyi koruyoruz

| Varlık | Neden önemli |
|---|---|
| Portföy sitesinin kullanıcı hesapları ve işlemleri | Asıl hedef: hesap ele geçirme, izinsiz işlem, başkasının kaydını görme |
| Guard'ın tespit yeteneği | Saldırgan önce gözcüyü kör etmeye çalışır |
| Ham olay deposu (`olaylar-ham.db`) ve vaka kanıtı | Kim, nereden, ne zaman girdi: kişisel veri; incelemenin dayanağı |
| Denetim kaydı (`olaylar.db`) | Olay sonrası inceleme ve hesap verebilirlik; silinirse iz kaybolur |
| Telegram bot token'ı (`.env`) | Ele geçirilirse sahte alarm gönderilebilir, sohbetler okunabilir |
| Panel erişimi | Ayarları değiştiren dedektörleri kapatabilir, beyaz listeye kendini ekleyebilir |

## Saldırgan profilleri

| Saldırgan | Yetenek | Bu projede ilgili tespitler |
|---|---|---|
| **A1. Uzak, kimliksiz** (internetten) | Siteye istediği HTTP isteğini atar; log satırının yol, user-agent, (proxy güvenilirse) IP alanlarını ve giriş formuna yazılan kullanıcı adını kontrol eder | Bütün dedektörler; ayrıca guard'ın kendisine karşı (aşağıda) |
| **A2. Geçerli hesabı olan kullanıcı** | Kendi oturumuyla başkasının kaydını dener | `id_tarama` |
| **A3. Çerez çalan** (XSS, kötü amaçlı eklenti, ele geçirilmiş cihaz) | Kurbanın oturumunu başka makineden kullanır | `oturum_ele_gecirme` |
| **A4. Sunucuda yerel, yetkisiz süreç** | 127.0.0.1'e bağlanabilir (panel), dosya izinlerine göre okur | Panel girişi (kullanıcı başına şifre, kilit), rol denetimi, Host denetimi, CSRF başlığı |
| **A5. Sunucuda dosyaya yazabilen** | `olaylar.db`, `ayarlar.json`, kural dosyası, çapa dosyasını değiştirebilir | Hash zinciri + tetikleyiciler + **dış** çapa; ayar/kural doğrulaması |

## Guard'ın kendi saldırı yüzeyi ve önlemler

| Yüzey | Tehdit | Önlem (uygulanmış) | Kalan risk |
|---|---|---|---|
| **Log ayrıştırma** (A1) | Bozuk/dev satırla çökertme, panik | `Result` dönen parser, girdiyle tetiklenen yerde `unwrap`/indeksleme yok (Faz 0.1 taraması), satır OKURKEN 64 KiB'ta kesilir (canlı takip, tek seferlik tarama, replay; Faz 7.10), atlanan satırlar sayılıp panelde görünür, geçersiz UTF-8 kayıpsız atlanır; log kuyruğu sınırlı (geri basınç) | - |
| **Dedektör belleği** (A1) | Sahte IP/kullanıcı adı yağmuruyla belleği şişirmek | Sayıca sınırlı ve periyodik temizlenen yapılar: hesap 50 000 kullanıcı; popülasyon 20 000 olay, 200 000 IP; oturum 100 000; ID tarama 50 000 kaynak × 512 istek; brute force IP başına 10 000 deneme (Faz 7.11); tarama IP başına 10 000 adet 404 (Faz 7 sonrası); Telegram kuyruğu 100 mesaj (Faz 7.10); testlerde 300 000 sahte IP | Sınır dolunca yeni kaynak izlenmeyebilir (bilinçli, sayılır). **Sayıca sınırsız (yalnızca zaman penceresiyle temizlenen):** brute force ve tarama dedektörlerinin izlediği IP sayısı, "son alarm" haritaları; çevrimdışı tek seferlik taramadaki IP sayacı |
| **Terminal / panel çıktısı** (A1) | Log'daki kaçış dizisiyle terminali bozmak, panelde XSS | Konsolda kontrol karakterleri kaçırılır; panel yalnızca `textContent`, CSP `default-src 'self'` | - |
| **Kaynak sahteciliği** (A1) | `X-Forwarded-For` ile IP taklidi, IPv6 /64 içinde adres değiştirme | Demo site XFF'ye yalnızca 127.0.0.1'den güvenir; sayaçlar IPv6'da /64 | Gerçek kurulumda proxy güven ayarı sitenin sorumluluğu |
| **Panel** (A4) | Yetkisiz erişim, DNS rebinding, CSRF, kaba kuvvet | Yalnızca 127.0.0.1; Host denetimi; her değiştirici istekte özel başlık; Argon2id + ad başına 5 dk'da 5 (toplam 20) yanlış denemede kilit (yarış durumu düzeltildi, eşzamanlı doğrulama sınırlı); `HttpOnly; SameSite=Strict` çerez | Kilit ada göre, ama toplam sınır (20) global: yerel bir süreç herkesi 5 dk dışarıda bırakabilir; açık SSE akışları artık oturuma bağlı (Faz 7.7) |
| **Ayarlar / kural dosyası** (A4, A5) | Mantıksız değer, her şeyi beyaz listeye alan kural, dev kural dosyası | Her değer doğrulanır (aralıklar, CIDR, en az 3 karakter UA, boş kural değeri reddi, 1 MB / 200 kural sınırı). Sigma YAML (5.4): takma ad (billion laughs), çok belge ve 16 düzeyden derin iç içelik ayrıştırmadan önce reddedilir; dosya 256 KiB, dizin 200 dosya, koşul 2000 karakter / 64 düzey; regex doğrusal zamanlı ve boyut sınırlı; joker eşleşmesi satır × desen uzunluğuyla sınırlı; tekrar tablosu 100 000 çift | Panel erişimi olan biri dedektörleri kapatabilir (yetkili kullanıcı varsayımı) |
| **Denetim kaydı** (A5) | Kayıt silme/değiştirme, zinciri yeniden yazma, hash'i NULL'layıp yeniden mühürletme | SQLite tetikleyicileri; hash zinciri; yeniden mühürleme yalnızca şema göçünde (Faz 0.1b O4); dış çapa + `--dogrula` | Çapa aynı disk ve yetkideyse saldırgan onu da değiştirebilir: çapa başka yerde tutulmalı |
| **Analist eylemleri** (iç kullanıcı, A5) | Yetkisiz ayar değişikliği, yapılanı inkâr, izi silme | Rol denetimi sunucuda, varsayılan ret; her eylem ayrı hash zincirinde (kim, ne, sonuç), çapa ve `--dogrula` kapsar; kayıt yazılamazsa ayar, kullanıcı, alarm ve vaka değişikliği yapılmaz (8.15; alarm ve vakada aynı veritabanı işlemi, 8.17-8.18) | Yönetici sunucuda dosyaya yazabiliyorsa A5 ile aynı sınır; kilitliyken gelen giriş denemeleri kaydedilmez (taşırma olmasın); giriş ve çıkış kaydı yazılamazsa işlem yine yapılır (konsola uyarı); vaka kanıtı satırları zincirde değil; olay aramaları kaydedilmez |
| **URL'deki sırlar** (A1, A3) | Parola sıfırlama anahtarı, token, e-posta içeren isteğin alarm metniyle silinemez kayda, panele, Telegram'a taşınması | Alarm metnine giren her yol `maske::yol_ozeti` ile: sorgu değerleri ve token benzeri yol bölümleri `***`; kural adı ve kısa eşleşen parça görünür; tespit maskesiz yolda (Faz 7.3, testli) | 7.3 öncesi kaydedilmiş alarmlar değiştirilmedi (zincir korunur); kural dışı bir yerde (ör. kullanıcı adı) duran sır maskelenmez |
| **Kalıcı alarm kanıtı** (A5) | Geçmiş alarmın gerekçesini (kanıt) değiştirip incelemeyi yanıltmak | Zincir dışı `alarm_kanitlari` tablosu, silme/değiştirme tetikleyicileri; yalnızca maskelenmiş metin (Faz 7.9) | Kanıt hash zincirine dahil değil: tetikleyicileri kaldırabilen biri değiştirebilir, `--dogrula` görmez (bilinçli karar, docs/tasarim-olay-kimligi.md) |
| **Ham olay deposu** (A1, A4, A5) | Sırların depoda birikmesi; diski doldurma; dayanak olayı silip incelemeyi boşa çıkarma | Yalnızca tanınan alanlar yazılır; sır adlı parametreler ve token benzeri değerler yazılmadan önce `***` (8.3); süre (30 gün) ve kota (2 GB) sınırı; panelde bütün sorgu değerleri maskeli; arama en çok 31 gün, 500 olay, 15 sn ve 2 eşzamanlı (8.19b) | Sıradan adlı parametredeki kısa sır dosyada kalabilir (K1b, kabul edildi); dosya şifreli değil ve hash zincirinde değil (A5 değiştirebilir; alarmdaki olay kimlikleri zincirde); log yağmuru kotayı doldurup eski kayıtları erken sildirebilir (vaka kanıtı etkilenmez) |
| **JSON uygulama logları** (A1) | Bozuk ya da dev satırla çökertme; kullanıcı adı alanıyla sahte kayıt; sır içeren alanın taşınması; başka uygulamanın hesabıyla karıştırma | Eşleme izin listesi: tanınmayan alan atılır; bozuk satırın içeriği hata çıktısına yazılmaz (yalnızca dosya, konum, neden); satır 64 KiB'ta kesilir; hesap = uygulama + kullanıcı; kaynak sustuğunda ya da okunamadığında alarm (8.13) | Guard logu kimin yazdığını doğrulamaz: log dosyasına yazabilen biri sahte giriş üretebilir. Kullanıcı adı alanına yazılan şifre (kullanıcı hatası) olduğu gibi saklanır |
| **Vakalar** (iç kullanıcı, A5) | Kanıtı ya da sonucu sonradan değiştirmek; başkasının işini sessizce üstlenmek | Kapalı vaka değişmez; her vaka işlemi eylem zincirinde (not ve gerekçenin özeti zincirde); devir "ekranda gördüğüm kişi" denetimli (çakışmada 409); kapatma yalnızca atanan ya da yönetici, gerekçe zorunlu; kanıt ham depodan ayrı kopyalanır | Kanıt satırları zincirde değil; kapandıktan 365 gün sonra silinir |
| **Telegram token'ı** (A1, A5) | Hata mesajı, panel, log ya da veritabanı üzerinden sızma | Yalnızca `.env`/ortam değişkeni; URL içeren hatalar temizlenir; `Debug` türetilmez; replay ve ölçüm modları Telegram kanalı kurmaz (testli) | `.env` dosya izinleri işletim sisteminin sorumluluğu |
| **Site veritabanı** (A1 dolaylı) | Guard'ın yazması, bozuk satırla izlemeyi durdurma | Salt-okunur bayrak + `query_only` + yalnızca parametreli SELECT; bozuk satır atlanır, olay kaybolmaz (Faz 0.1b O3) | Site şeması değişirse okuma hata verir (durum panelde görünür) |
| **Simülatör ve TLS denetçisi** | Aracın başka hedeflere karşı kullanılması | Simülatör yalnızca `http://127.0.0.1` (yazılı biçim dahil, testli); TLS denetçisi kullanıcının verdiği hedefe bağlanır, veri göndermez | TLS denetçisini kendi hedefleri dışında kullanmak kullanıcının sorumluluğu |
| **Bağımlılıklar** | Bilinen açıklı crate, beklenmeyen kaynak | `cargo audit --deny warnings` (bir gerekçeli istisna: chrono bakımsız), `cargo deny` (yalnızca crates.io, lisans listesi), `forbid(unsafe_code)` | chrono'nun yerine geçecek crate değerlendirilmedi |

## Güven varsayımları

- Guard sitenin yanında, aynı makinede ve ayrı bir kullanıcıyla çalışır; panel kullanıcısı yetkilidir.
- Erişim logu sitenin (ya da nginx'in) yazdığı haliyle güvenilirdir: guard log'u kimin yazdığını doğrulamaz.
- Saat (log zamanları) doğrudur; geriye giden zaman panik yaratmaz ama pencereleri kaydırabilir.

## Bilinçli olarak yapılmayanlar

- Otomatik engelleme (güvenlik duvarı, ban): yanlış alarm kullanıcıyı siteden atabilir; kullanıcı onayı gerekir.
- Ağ paketi yakalama (L3/L4).
