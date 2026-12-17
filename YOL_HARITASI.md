# portfoy-guard Yol Haritası (otonom çalışma sürümü)

> Claude Code için çalışma talimatı ve plan. `CLAUDE.md` kuralları geçerlidir. Bu dosya, `CLAUDE.md`'deki "Çalışma şekli (öğrenme projesi)" bölümünün YERİNE geçer: kullanıcı Rust'ı ve konuları biliyor ve işi tamamen Claude Code'a bırakıyor. Kodu Claude Code yazar, test eder ve commit'ler.
> Amaç: CV'ye girecek, ölçülmüş, uygulama farkında (application-aware) bir güvenlik izleme projesi. Satış amacı yok.

## 0. Otonom çalışma protokolü

1. **Oturum başlangıcı:** `CLAUDE.md`, bu dosya, `docs/gunluk.md` (varsa) ve `git log --oneline -15` oku. İlerleme tablosundaki ilk tamamlanmamış adımdan devam et. `git status` temiz değilse nedenini anla, kullanıcının yaptığı değişiklikleri ezme.
2. **Faz bazlı ilerle:** Bir fazın adımlarını sırayla, adımlar arasında onay beklemeden yap. **Her fazın sonunda DUR** ve faz raporunu ver (şablon en altta). Kullanıcı "devam" derse sonraki faza geç. Faz 5 isteğe bağlıdır, kullanıcı açıkça istemeden başlama.
3. **Her adımın döngüsü:** kısa plan (2-5 cümle, `docs/gunluk.md`'ye tarihli not) → uygula → testler → `scripts/kontrol.ps1` (0.2'den sonra) yeşil → kabul kriterlerini tek tek doğrula → commit. Kontrol kırmızıyken commit yok.
4. **Commit:** Her adım için yerel, anlamlı bir commit at (adımda önerilen mesajı kullanabilirsin). **`git push` yapma.** `git reset --hard`, `git clean -fd`, force işlemleri yapma.
5. **Takılma:** Aynı hatada 3 denemeden sonra dur, ne denediğini, ne bildiğini ve seçenekleri yaz, kullanıcıya sor.
6. **Kapsam:** Bir adım beklenenden büyükse alt adımlara böl ve ilerleme tablosuna ekle. Plana aykırı büyük sapma yapma. Ölçüm sonucu planı değiştiriyorsa (örn. 1.2'de mevcut guard saldırıyı zaten yakalıyorsa) bunu `docs/gunluk.md`'ye yaz, planı revize et ve faz raporunda belirt.
7. **Tasarım adımları** (1.3, 4.1, 5.3) artık onay beklemez: tasarımı `docs/` altına yaz, gerekçeli kararlar al, uygula. Kararlar günlükte görünür olsun.
8. **Kod stili:** Okunabilir ve test edilebilir Rust. Gereksiz macro/sihir yok. Girdiyle tetiklenebilen yerde `unwrap/expect/panic!/indeksleme` yok (`Result` dön). Public ve karmaşık fonksiyonlara kısa, Türkçe doküman yorumu. Her yeni davranışa test.
9. **Ölçüm dürüstlüğü (CV için kritik):** Ölçmeden "hızlı", "yüksek doğruluk" gibi iddia yazma. Tüm sayılar `docs/olcumler.md`'de komut, tarih, seed ve makine özetiyle tekrarlanabilir olmalı. Beklenmeyen/kötü sonuçları da yaz.
10. **Doğrulama:** Emin olmadığın bilgiyi (crate API'si, MITRE ATT&CK kimliği, yasal konu) varsayma: dokümandan doğrula ya da "doğrulanmadı" diye işaretle. `cargo add` kullan, sürümü elle yazma.

### Kullanıcıya SORMADAN yapma (dur ve sor)

- Otomatik engelleme/silme/sistem komutu çalıştıran herhangi bir kod (güvenlik duvarı, `netsh`, `iptables` vb.).
- Dış dünyaya yeni ağ bağlantısı yapan özellik veya yeni harici hesap/token gerektiren iş (Telegram dışında).
- `.env`, `ayarlar.json`, `panel-sifre.hash`, `*.db` dosyalarının içeriğini okuma, yazdırma veya commit etme (var olduklarını bil, içeriğini açma).
- Sistem seviyesinde kurulum (sürücü, servis, VM, yönetici yetkisi). `cargo install` ile araç kurulumu serbest, ama ne kurduğunu raporda belirt.
- Kullanıcının mevcut verisini (site.db, olaylar.db) silen veya sıfırlayan işlem. Testlerde ayrı geçici veritabanı kullan.

## Güvenlik sınırları (savunma amaçlı proje)

- Saldırı simülasyonu SADECE `portfoy-demo` için, `127.0.0.1` üzerinde. Araçlar başka hedefi reddetmeli.
- Paket yakalama ve ağ testleri SADECE kullanıcının kendi laboratuvar ağında/VM'inde.
- Gerçek sır, gerçek kullanıcı verisi, maskesiz IP projeye girmez. Test verisinde belgeleme IP blokları: `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`.
- Oturum kimliği, şifre, token LOGLANMAZ (gerekirse yalnızca hash).
- Tüm girdi güvenilmezdir: log satırı, panel formu, ayar dosyası, ağ paketi.

## İlerleme tablosu

- [x] **Faz 0 Temel ve ölçüm:** 0.1 güvenlik incelemesi, 0.1b düzeltmeler, 0.2 kalite kapıları, 0.3 sahte log üreteci, 0.4 benchmark ve metrikler
- [x] **Faz 1 Başlık özellik:** 1.1 saldırı simülatörü, 1.2 baseline ölçüm, 1.3 tasarım, 1.4 popülasyon dedektörü, 1.5 ayarlar ve entegrasyon, 1.6 kıyas raporu
- [x] **Faz 2 Güven:** 2.1 replay, 2.2 explain, 2.3 whitelist
- [x] **Faz 3 Derinlik:** 3.1 IPv6 /64, 3.2 oturum ele geçirme, 3.3 IDOR/ID tarama
- [x] **Faz 4 Mimari:** 4.1 ortak olay tipi, 4.2 TLS denetçisi, 4.3 hash çapası, 4.4 kurallar veri olarak
- [ ] **Faz 5 İleri (isteğe bağlı):** 5.1 Linux lab, 5.2 paket yakalama (L4), [x] 5.3 korelasyon, [x] 5.4 Sigma alt kümesi
- [x] **Faz 6 Vitrin:** README, diyagram, tespit kataloğu, tehdit modeli, demo, sınırlar
- [x] **Faz 7 Sağlamlaştırma:** harici incelemenin doğrulanmış bulguları, görev listesi `GOREVLER_FAZ7.md` (7A-7D tamam)
- [x] **Faz 8 SOC Pilot 1** (görevler `GOREVLER_FAZ8.md`): 8A-8E tamam (2026-12-17). Sırada Faz 9; başlamadan önce kullanıcıyla planlama.
- [ ] **Faz 8F Sağlamlaştırma:** dış incelemenin doğrulanmış bulguları, görev listesi `GOREVLER_FAZ8F.md`. Faz 9'dan önce biter.
- [ ] **Faz 9 SDK (kullanıcı kararı, 2026-12-11; Faz 8 bittikten sonra):** guard'ın başka projelere paket olarak gömülmesi.
  - Cargo workspace: `guard-motor` kütüphanesi ve bugünkü program; davranış birebir aynı kalır (5 tohum ve testler kanıtlar).
  - Kararlı açık API: başlat, olay bildir, alarm geri çağırması, kapat.
  - `guard-axum`: tower middleware'i ve isteğe bağlı panel router'ı; demo sitede nginx'siz uçtan uca test.
  - Gömülü kurallar: siteyi yavaşlatmaz (sınırlı kuyruk, doluysa düşür ve say), siteyi çökertmez (motor paniği yalıtılır), varsayılan yalnızca tespit, gövde/Cookie/Authorization okunmaz.
  - Python ve Node için ince sidecar istemcileri: çok süreçli sunucularda (gunicorn, PM2) gömülü motor tespit durumunu böler, bu yüzden motor tek süreçte kalır.
  - Belgeler ve örnek proje.
  - **Başlamadan önce DUR:** kullanıcıyla ayrıntılı araştırma (benzer SDK'lar, gömülü ve sidecar ödünleşimleri, paketleme) yapılır ve yol birlikte planlanır. `GOREVLER_FAZ9.md` ancak bundan sonra yazılır; yukarıdaki maddeler taslaktır.
- [ ] **Faz 10-15 SOC (önceden 9-14):** yeni kaynaklar, triage, arama, tespit mühendisliği, istihbarat, müdahale. Sıra ve kararlar `docs/soc-ilerleme-listesi.md` (C bölümü), ayrıntı `docs/soc-yol-haritasi.md`.

Hızlı yol (kullanıcı isterse): 0.1'den sonra doğrudan 1.1 ve 1.2'ye geçilebilir.

## Mevcut durum (başlangıç)

Tamamlanan 10 aşama (bkz. `CLAUDE.md`): parser, brute force (IP başına, kayan pencere), injection (SQLi/XSS), tarama, hesap risk skoru (kullanıcı başına), canlı takip, SQLite olay kaydı, panel (girişli), Telegram, hash zincirli audit log. Test hedefi: `../portfoy-demo`.

Bilinen eksikler: ölçüm yok, güvenlik kod incelemesi eksik (panel/giris/telegram/site_db/servis/ayarlar/storage), dağıtık düşük-yavaş saldırı muhtemelen kaçıyor (KANITLANMADI), CI/bağımlılık denetimi yok, replay/explain yok, hash zincirinde sondan silme açığı, kurallar kodda sabit, sadece L7.

---

## FAZ 0: Temel ve ölçüm

### 0.1 Güvenlik kod incelemesi (raporla)
- **Hedef:** Kendi kodumuzu saldırgan gözüyle oku, bulguları öncelik sırasıyla listele.
- **Yapılacaklar:** `giris.rs`, `panel.rs`, `telegram.rs`, `site_db.rs`, `servis.rs`, `ayarlar.rs`, `storage.rs`, `static/panel.js` incele. Kontrol listesi:
  - Panel girişi: Argon2 parametreleri, sabit zamanlı karşılaştırma, kilit mekanizması (5 yanlışta 5 dk) atlatılabilir mi, oturum çerezi bayrakları, oturum süresi.
  - Panel: yalnızca 127.0.0.1 dinliyor mu, Host kontrolü, CSRF başlığı (`X-Guard-Istegi`) tüm değiştiren uçlarda var mı, SSE ucu girişsiz erişilebiliyor mu.
  - Log verisi paneli etkiler mi? Alarm açıklamasındaki saldırgan kontrollü metin `panel.js`'de `innerHTML` ile mi basılıyor (XSS)? `guvenli_ozet` yeterli mi?
  - `ayarlar.json` / panelden gelen değerler doğrulanıyor mu (eşik 0, negatif, çok büyük, hatalı regex)?
  - Telegram token'ı log, hata mesajı, panel veya olay veritabanına sızıyor mu?
  - `site_db.rs` salt-okunur garantisi (dosya bayrağı, `query_only`, yalnızca SELECT) gerçekten sağlanıyor mu? SQL parametreli mi?
  - `olaylar.db` tetikleyicileri: UPDATE/DELETE gerçekten engelleniyor mu? `--dogrula` bozulmayı yakalıyor mu (geçici bir DB kopyasında dene)?
  - `unwrap()`, `expect()`, `panic!`, dizi indeksleme taraması: `grep` ile listele, girdiyle tetiklenebilenleri işaretle.
  - Bellek şişmesi: sınırsız büyüyen HashMap/Vec var mı (saldırgan sahte IP/kullanıcıyla şişirebilir mi)?
- **Çıktı:** `docs/guvenlik-inceleme.md`: bulgu, dosya:satır, önem (Yüksek/Orta/Düşük), önerilen düzeltme.
- **Kabul kriteri:** Her kontrol maddesi için "sorun yok (neden)" ya da "bulgu" yazılı. Bu adımda kod değişmez.
- **Commit:** `docs: guvenlik kod incelemesi raporu`

### 0.1b Bulguları düzelt
- Yüksek ve Orta bulguları teker teker düzelt; her biri için önce başarısız olan test, sonra düzeltme. Düşük bulguları günlüğe "ertelendi" diye yaz. Bağımlılık: 0.1.
- **Kabul:** Yüksek bulguların hepsi kapalı ve testli, Orta bulgular kapalı ya da gerekçeyle ertelenmiş.

### 0.2 Kalite kapıları
- **Yapılacaklar:**
  - `scripts/kontrol.ps1`: `cargo fmt --check`, `cargo clippy -- -D warnings`, `cargo test`, `cargo audit`, `cargo deny check`.
  - `cargo-audit` ve `cargo-deny` yoksa `cargo install --locked` ile kur (raporda belirt). `deny.toml`: advisories, licenses, bans, sources (yalnızca crates.io).
  - Kodda `unsafe` yoksa `#![forbid(unsafe_code)]` ekle.
  - `.github/workflows/ci.yml` hazırla (push yapmayacağız, dosya hazır dursun).
  - `cargo audit` bakımsız crate uyarıları: `--deny warnings` kararını gerekçesiyle günlüğe yaz.
- **Kabul:** `scripts/kontrol.ps1` temiz çalışıyor; kalan uyarı listelenmiş ve gerekçelendirilmiş.
- **Commit:** `chore: kalite kapilari (fmt, clippy, audit, deny)`

### 0.3 Sahte log üreteci (etiketli veri)
- **Hedef:** Gerçekçi trafik + etiketli saldırılar (ground truth).
- **Yapılacaklar:** `tools/loggen` (ayrı binary ya da `src/bin/`): normal kullanıcı trafiği (gündüz/gece dalgası, farklı yollar, çoğu 200), üstüne saldırı enjeksiyonu: brute force, injection, tarama, (Faz 1'de) dağıtık stuffing. Her satır için etiket dosyası (`etiketler.csv`: satır no, tür, normal/saldırı). Tohum (seed) parametresi. Belgeleme IP blokları. Hacim parametresi (örn. 1 milyon satır).
- **Kabul:** Aynı seed aynı log'u üretir; `parser` üretilen her satırı parse eder; etiket sayıları raporlanır.
- **Commit:** `tools: etiketli sahte log ureteci`

### 0.4 Benchmark ve tespit metrikleri
- **Yapılacaklar:**
  - Performans: `--benchmark <log>` (satır/sn, tepe bellek, dedektör başına süre).
  - Doğruluk: `--degerlendir <log> <etiketler.csv>`: dedektör bazında precision/recall/yanlış pozitif oranı.
  - Sonuçlar `docs/olcumler.md`'de tablo (komut, tarih, seed, makine özeti).
- **Kabul:** Komutlar tekrarlanabilir; tabloda en az brute force, injection, tarama için sayılar var.
- **Commit:** `feat: benchmark ve degerlendirme modlari`

---

## FAZ 1: Başlık özellik, dağıtık credential stuffing

### 1.1 Saldırı simülatörü
- **Yapılacaklar:** `tools/saldiri-sim`:
  - YALNIZCA `127.0.0.1` hedefi; başka host verilirse çalışmayı reddet (test).
  - Senaryolar: (a) klasik brute force (tek IP, tek hesap), (b) password spraying (az şifre, çok hesap), (c) düşük-yavaş dağıtık credential stuffing (çok sahte IP, IP başına 1-2 deneme, çok hesap, uzun süreye yayılmış).
  - IP'ler `X-Forwarded-For` ile (belgeleme blokları), hesap adları demo ve sahte karışık, hız sınırı ve toplam deneme üst sınırı.
  - Parametreler: IP sayısı, hesap sayısı, süre, IP başına deneme. Her çalıştırma `senaryo-<ad>.json` özeti yazar.
  - Saldırı sonrası demo veritabanını bozma: hesap kilitleme/silme yapma, gerekirse demo `site.db` kopyasıyla çalış.
- **Kabul:** Üç senaryo çalışıyor, demo `logs/access.log`'a satırlar düşüyor, başka hedefe karşı reddediyor.
- **Commit:** `tools: yerel saldiri simulatoru (3 senaryo)`

### 1.2 Baseline ölçüm (mevcut guard ne yakalıyor?)
- **Yapılacaklar:** Her senaryoyu guard'a karşı çalıştır (`--takip` ya da logu işleterek), hangi alarmların çıktığını ve neyin kaçtığını tablolaştır.
- **Kabul:** `docs/olcumler.md`'de senaryo × dedektör tablosu. Beklenmedik sonuçlar da yazılı. Henüz yeni dedektör yok.
- **Commit:** `docs: baseline olcumleri`

### 1.3 Popülasyon dedektörü tasarımı
- **Çıktı:** `docs/tasarim-populasyon.md`:
  - Sinyaller: pencere başına toplam başarısız giriş oranı (kayan baz çizgi, örn. üstel hareketli ortalama + sapma), farklı kullanıcı adı ve farklı IP sayısı, bilinmeyen kullanıcı adı oranı, aynı User-Agent'ın çok sayıda IP/hesapta görülmesi, başarı oranının düşmesi.
  - Çıktı: tek alarm "dağıtık saldırı olası" + kanıt (ilk N IP, UA özeti, oranlar).
  - Bellek: tüm yapılar SINIRLI (saldırgan sahte IP/kullanıcıyla belleği şişirememeli, `bruteforce.rs`'deki temizlik gibi).
  - Yanlış pozitifler: kampanya trafiği, toplu şifre unutma. Nasıl ayırt edilir, hangi karar alındı.
  - Veri kaynağı: log'da kullanıcı adı yoksa `giris_denemeleri` tablosu (site_db) mı, log'a alan mı? Karar ve gerekçe.
- **Kabul:** Doküman yazılı, kararlar gerekçeli.
- **Commit:** `docs: populasyon dedektoru tasarimi`

### 1.4 Popülasyon dedektörü uygulaması
- **Yapılacaklar:** `src/detectors/populasyon.rs`, tasarıma uygun. Mevcut trait yapısına uy, gerekiyorsa veri yolunu genişlet ama diğer dedektörleri bozma.
- **Kabul:** Birim testleri: normal trafikte alarm yok; senaryo (c)'de alarm var; senaryo (b) için alarm var ya da bilinçli kapsam dışı olarak belgelenmiş; bellek sınırı testi (çok sayıda sahte IP ile yapı büyümesi sınırlı).
- **Commit:** `feat: populasyon duzeyi dagitik saldiri dedektoru`

### 1.5 Ayarlar ve entegrasyon
- Eşikleri `ayarlar.json`/panele ekle (doğrulamalı), dedektör listesine, olay kaydına ve Telegram tür filtresine ekle. Panelde yeni alarm türü görünsün.
- **Kabul:** Panelden eşik değişince yeniden başlatmadan uygulanır; geçersiz değer reddedilir (test).
- **Commit:** `feat: populasyon dedektoru ayarlari ve panel entegrasyonu`

### 1.6 Kıyas raporu
- **Yapılacaklar:** Aynı senaryoları per-IP baseline ve yeni dedektörle karşılaştır: tespit oranı, yanlış pozitif, tespit gecikmesi (saldırı başlangıcından alarma süre). `docs/kiyas.md` + CSV; basit bir grafik (SVG/HTML). Komutlar tekrarlanabilir.
- **Commit:** `docs: dagitik saldiri kiyas raporu`

**Faz 1 sonunda DUR ve rapor ver.**

---

## FAZ 2: Güven (replay, explain, whitelist)

### 2.1 Replay modu
- `--tekrar-oynat <log>`: eski log'u dedektörlerden geçir, alarmları ekrana/özet dosyasına yaz. GERÇEK kanallara (Telegram) gönderme, audit log'a yazma (ya da ayrı "deneme" olarak işaretle).
- **Kabul:** Telegram'a hiçbir şey gitmediği test edilmiş; çıktı tekrarlanabilir.

### 2.2 Explain modu
- `--acikla <log satırı veya olay>`: parse sonucu, hangi dedektör neyi değerlendirdi, hesap risk etkenleri ve puanları (`hesap.rs`'deki `Etken` listesini görünür kıl). `Alarm`'a `kanit: Vec<String>` eklemeyi değerlendir (trait imzası bozulmadan).
- **Kabul:** Her alarm türü için "neden bu alarm" gerekçesi okunabilir.

### 2.3 Whitelist
- IP/CIDR, yol öneki, User-Agent için beyaz liste (ayarlardan); `--acikla` hangi kuralın beyaz listeye takıldığını gösterir. Testler.
- **Kabul:** Beyaz listedeki kaynaktan alarm üretilmez ama olay sayacı tutulur (görünürlük kaybolmasın).

**Faz 2 sonunda DUR ve rapor ver.**

---

## FAZ 3: Derinlik dedektörleri

### 3.1 IPv6 /64 gruplama
- `ip_anahtari(&str) -> String` benzeri fonksiyon: IPv4 aynı, IPv6 ise /64 öneki. `bruteforce`, `tarama` ve popülasyon dedektörü sayaçları bunu anahtar olarak kullanır. `std::net::Ipv6Addr`, bit işlemleri.
- **Kabul:** Aynı /64'ten farklı adresler tek kaynak sayılır, farklı /64'ler ayrı; geçersiz IP'de panik yok; testler.

### 3.2 Oturum ele geçirme dedektörü (L5)
- Demo site logunda/veritabanında oturum kimliğinin YALNIZCA HASH'ini sakla (ham oturum kimliğini asla loglama). Dedektör: aynı oturum hash'i kısa sürede farklı IP+UA'dan görüldü, çıkıştan sonra tekrar kullanıldı.
- **Kabul:** Simülasyon (aynı çerezle farklı IP) alarm üretir; meşru ağ geçişi (mobil) gibi yanlış pozitif riskleri `docs/` içinde tartışılmış.

### 3.3 IDOR / ID tarama dedektörü
- Aynı oturum/kullanıcıdan kısa sürede çok sayıda farklı `id` (`/islemler?id=N`) + yüksek 403/404 oranı, sıralı ID artışı → alarm. Demo sitede başkasının işlemi reddediliyor olmalı (README).
- **Kabul:** Simülasyon (sıralı ID tarama) alarm üretir; normal gezinme üretmez (test).

**Faz 3 sonunda DUR ve rapor ver.**

---

## FAZ 4: Mimari

### 4.1 Ortak olay tipi ve kaynaklar
- **Önce tasarım (`docs/tasarim-olay.md`):** `Olay` enum'u (Log, Hesap, Oturum, Ag...), alanlar: katman (L2-L7), kaynak, ip, zaman, ayrıntı. `Dedektor::isle` imzası nasıl değişir, geriye dönük uyum.
- **Sonra uygulama:** Mevcut dedektörleri bozmadan taşı (testler yeşil kalmalı), bir seferde bir dedektör.
- **Kabul:** Tüm eski testler geçiyor; yeni bir kaynak eklemek için yalnızca yeni bir `Kaynak` yazmak yeterli (küçük bir örnekle göster).

### 4.2 TLS / sertifika denetçisi (L6)
- `--tls-denetle <host:port>`: sertifika bitiş tarihi, protokol sürümü, (mümkünse) zayıf şifre takımı; bitişe N gün kala alarm. SADECE kullanıcının kendi hedefleri. Test için yerel self-signed sertifika. Crate seçimini ve güncel API'yi doğrula.
- **Kabul:** Yerel test sertifikasıyla süre hesabı doğru; ağ hatalarında panik yok.

### 4.3 Hash çapası
- Audit log'un son hash'ini periyodik olarak dışarı çapala (Telegram mesajı ve/veya harici dosya). `--dogrula` çapa ile karşılaştırır.
- **Kabul:** Test: sondaki kayıtları sil → `--dogrula` çapa farkıyla yakalar. Sınırlar `docs/`'ta yazılı.

### 4.4 Kurallar veri olarak
- `tarama.rs`'deki sabit listeleri (hassas yollar, uzantılar, saldırı aracı UA'ları) harici YAML/JSON dosyasına taşı, sonra kural şemasını genelleştir. Hatalı kural dosyası panik değil açıklayıcı hata ile reddedilsin.
- **Kabul:** Derleme olmadan kural eklenip çıkarılabilir; geçersiz dosya testi var.

**Faz 4 sonunda DUR ve rapor ver.**

---

## FAZ 5: İleri (isteğe bağlı, kullanıcı isterse)

- **5.1 Linux lab:** Linux VM + gerçek nginx + guard'ı Linux için derle, gerçek nginx logu ile test. (Sistem düzeyi kurulum: kullanıcıya sor.)
- **5.2 Paket yakalama (L4):** Kendi lab ağında port tarama dedektörü. Yakalama kütüphanesini ve Windows/Linux gereksinimlerini (sürücü, yetki) araştırıp doğrula. Sadece kendi ağ.
- ✅ **5.3 Korelasyon motoru:** Aynı kaynak/hesap için olayları "olay zincirine" bağla (keşif → ilk erişim → kimlik bilgisi erişimi → etki), panelde zaman çizelgesi. Tasarım: `docs/tasarim-korelasyon.md`.
- ✅ **5.4 Sigma alt kümesi:** Basit `selection` + `condition` mantığını okuyan küçük yorumlayıcı (kapsamı ve desteklenmeyenleri açıkça belgele).

---

## FAZ 6: Vitrin (CV'ye hazır paket)

İlgili kısımları her fazda README'ye ekle, hepsini en sona bırakma.

- `README.md`: problem, neden bu proje (fail2ban/CrowdSec/Wazuh'un uygulama-farkında tespitteki boşluğu), mimari diyagram, kurulum, kullanım, demo (GIF), ölçümler (tablo), sınırlar.
- **Tespit kataloğu** (`docs/tespit-katalogu.md`): dedektör | tespit ettiği saldırı | OSI katmanı | MITRE ATT&CK eşlemesi | bilinen sınırlar. ATT&CK kimliklerini (örn. T1110 Brute Force ve alt teknikleri, T1595 Active Scanning, T1190 Exploit Public-Facing Application, T1078 Valid Accounts, T1539 Steal Web Session Cookie) attack.mitre.org'dan DOĞRULAYARAK yaz.
- `docs/tehdit-modeli.md`: neyi koruyoruz, saldırgan kim, guard'ın kendi saldırı yüzeyi (panel, ayar dosyası, Telegram token'ı, log ayrıştırma).
- `SECURITY.md`, lisans önerisi (kullanıcıya sor).
- CV maddesi şablonu (SADECE ölçülmüş rakamlarla doldur):
  `Built portfoy-guard, an application-aware security monitoring service in Rust (log analysis, account-risk scoring, tamper-evident audit log). Designed a distributed low-and-slow credential-stuffing detector and an attack simulator; detected X% of simulated attacks that per-IP rules missed at Y% false positives and Z log lines/s.`
- `docs/gunluk.md`'deki kararlardan, kullanıcının mülakatta anlatabileceği kısa bir **"Tasarım kararları ve dersler"** bölümü derle (README'ye bağla).

---

## Faz raporu şablonu (her fazın sonunda)

1. Tamamlanan adımlar ve commit listesi
2. Kabul kriterleri: madde madde ✅/❌ (❌ varsa nedeni)
3. Önemli ölçüm sonuçları (tablo)
4. Planı etkileyen bulgular ve alınan kararlar
5. Bilinen sınırlar ve açık riskler
6. Kullanıcıdan gereken kararlar/onaylar (varsa)
7. Sıradaki faz önerisi
