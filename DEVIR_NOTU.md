# Devir notu: portfoy-guard

> **ŞU AN: Faz 8F bitti (2026-12-27).** Faz raporu `GOREVLER_FAZ8F.md`'de. Sırada canlıya hazırlık, sonra Faz 9 (SDK);
> ikisi de kullanıcıyla planlanmadan başlamaz. Aşağısı Faz 8'in tarihçesi, mimari özeti ve pratik kurallardır.

Tarih: 2026-12-17. Bu notu okuyan model/kişi, kaldığı yerden devam edebilsin diye yazıldı.

## 1. Durum

- **Depo:** `C:\Users\mehme\RUST proje\portfoy-guard`, dal `main`.
- **Push:**
  - Faz 8 sonu 2026-12-17'de push edildi; geçmiş aynı gün iki yan dosyayı çıkarmak için kullanıcı onayıyla yeniden yazıldı
    (yedek: repo dışında `yedek-portfoy-guard-20261217.bundle`). Güncel durum için `git status -sb` ve GitHub Actions; push yalnızca kullanıcı isteyince yapılır.
  - Push `scripts\gonder.ps1` ile tek adımda (2026-12-18): commit ve dosya listesini yazar; veri/sır dosyası, belgeleme
    dışı IP ya da token biçimi görürse push etmeden durur. Testleri yeniden çalıştırmaz, CI sonucuna sonra bakılır.
- **Son iş:** 8.22 "docs: pilot 1 demo ve belgeler".
- **Faz 8A (8.1-8.7) tamamlandı; 8.8 (JSON kaynağı ve eşleme), 8.9 (demo JSON güvenlik logu, portfoy-demo ccf55db), 8.10 (ikinci uygulama), 8.11 (hesap tabanlı tespit) , 8.12 (yeniden başlatma tutarlılığı) ve 8.13 (kaynak sağlığı) 2026-12-11 tamamlandı. Faz 8B bitti.**
- **Faz 8C (8.14 kullanıcılar ve roller, 8.15 eylem kaydı) 2026-12-17 tamamlandı.**
- **Faz 8D (8.16 modüler panel, 8.17 alarm kuyruğu, 8.18 vaka, 8.19 kaynak sağlığı, 8.19b olay araması) 2026-12-17 tamamlandı.**
- **Faz 8E (8.20 ölçüm, 8.21 `tests/kabul.rs`, 8.22 canlı demo ve belgeler) 2026-12-17 tamamlandı; Faz 8 bitti.** Sıradaki: Faz 9 (SDK) öncesi DUR, kullanıcıyla planlama. Kullanıcının gerçek `olaylar.db`'sinin göçü 2026-12-11'de çalışmış (`olaylar.goc-yedek-20261211-145306.db` var); sonucu `--dogrula` ile henüz doğrulanmadı.
- **Yarım iş yok.**

## 2. Okunacak belgeler (sırayla)

1. `CLAUDE.md` ve `YOL_HARITASI.md` bölüm 0: otonom protokol, güvenlik sınırları, "Kullanıcıya SORMADAN yapma" listesi.
2. `GOREVLER_FAZ8.md`: Pilot 1 görevleri, kararlar (K1, K1a, K1b, K2, K6), 11 maddelik kabul senaryosu. **Liste dondurulmuştur:** yeni fikir "Pilot 1 sonrası"na yazılır.
3. `docs/tasarim-olay-semasi.md`: 8A tasarımı (D1-D10). Özellikle şu kararlara dayanılmalı:
   - D3: olay kimliği
   - D5: alarm ve dayanak
   - D7: ham depo
   - D8: sır ayıklama
   - D9: kalıcılık sırası ve yeniden başlatma
4. `docs/olay-sozlugu.md`: kategori, eylem ve sonuç değerleri.
5. `docs/gunluk.md` son bölümleri ve `docs/olcumler.md` "Faz 8.2" ve "Faz 8.4" bölümleri.

## 3. 8B işleri (TAMAMLANDI, tarihçe; ayrıntı GOREVLER_FAZ8.md'de)

**8.8 JSON-lines kaynağı ve eşleme dosyası (başlatılmış):**
- Ayarlarda kaynak listesi, eşleme dosyası doğrulaması (alan ve değer eşleme, izinli alanlar), canlı takip.
- Canlı takip `takip.rs` + `satir.rs` ile yapılır; konum `Konum::dosya`.
- Tanınmayan alan depoya girmez (K1b).
- Eylem ve kategori değerleri sözlükten seçilir; `olay_kaydi.rs`'de `Kategori`'ye yetkilendirme ve oturum eklenir.
- Kimlik `OlayKimligi::hesapla(kaynak, konum, zaman)` ile.

**8.9 Demo sitenin JSON güvenlik logu (ayrı depo `../portfoy-demo`):**
- Parola ve parolanın özeti hiçbir loga yazılmaz.
- İlişki kimliği oturum çerezinden türetilmez.

**8.10 İkinci bağımsız uygulama:**
- PowerShell `HttpListener`, yalnızca `127.0.0.1`, betik `ornekler/ikinci-uygulama/`.
- Farklı alan adları (`ts`, `usr`, `src`, `evt`, `ok`).
- Otomatik testte sabit örnek dosya `test-data/` altında.

**8.11 Hesap tabanlı tespit:**
- Kural: aynı uygulama + aynı hesapta, N başarısızdan sonra başarılı giriş. T1110, seviye yüksek.
- Uyması ve uymaması gereken örneklerle: eşik altı, başka hesap, başka uygulama, pencere dışı, NAT.

**8.12 Yeniden başlatma tutarlılığı:**
- Açılışta ham depodan son pencere `ogren=true` ile işlenir.
- Okuma konumu ham depoda, olaylarla aynı işlemde saklanır.
- Kesinti testi: madde 6c.

**8.13 Kaynak sağlığı:**
- "Son olay" ve "son başarılı okuma" ayrı izlenir.
- Sessiz kaynak ile okunamayan kaynak ayrı uyarı verir.

**8B sonunda DUR ve faz raporu ver.**

**Karar (verildi, 2026-12-17: B; 8.19b olarak yapıldı):** panelde olay araması ekranı.
- **A:** Pilot 1'den sonra, Aşama 4'te.
- **B:** 8D'ye dar bir "olay araması v1" (8.19b) eklemek: zaman aralığı, IP, kullanıcı, eylem ve sonuç filtreleri; tablo; IP ya da kullanıcıya tıklayınca daralma.
- **Kurallar:** serbest SQL kutusu yok; yalnızca parametreli sorgu, zaman aralığı zorunlu, en çok 500 satır.

## 4. Mimari özeti (8A sonrası)

```
log satırı ─► satir.rs (satır başı baytı) ─► takip.rs (dosya parmak izi) ─► Konum
   ─► Isleyici::satir_isle_konumlu ─► OlayKaydi (olay_kaydi.rs; kimlik = zaman 48 bit + özet 80 bit)
   ─► Isleyici::kayit_isle ─► dedektörler (isle_kayit / isle_kimlikli: toplu olanlar penceredeki kimlikleri tutar)
   ─► zenginlestir (seviye, kural, teknik, hesap, tetikleyen ilk, parmak izi)
   ─► kanallar: olaylar.db (storage.rs, zincir sürüm 2, eşzamanlı) ─► SONRA ham tampon ─► olaylar-ham.db (ham_depo.rs)
kuyruk.rs (üstlenme), vaka.rs (vaka, kanıt kopyası) ─► olaylar.db; her değişiklik eylem zinciriyle (eylem.rs) aynı işlemde
panel /api/olaylar ─► HamDepo::ara (parametreli, süre sınırlı)
panel /api/alarmlar/{id} ve --acikla-alarm ─► alarm_ayrinti.rs (ham depo salt-okunur, gösterim maskeli)
```

- **Ham depo:** `olaylar-ham.db`.
  - Ayarlar: varsayılan açık, 30 gün, 2048 MB, `ham_depo.*`.
  - Yazma: WAL, `synchronous=NORMAL`.
  - Satırlar ekleme sırasıyla; tek ek indeks `ms`. IP ve hesap indeksi bilerek yok (ölçüldü).
- **Alarm zinciri:** `olaylar.db`.
  - Sürüm 1 kayıtlar eski formülle, sürüm 2 kayıtlar zengin alanlarla doğrulanır.
  - Sürüm düşüşü (v2'den sonra v1) bozuk sayılır.
  - Tekrar anahtarı `parmak_izi` (kısmi UNIQUE).
- **Gerçek kullanıcı veritabanı:** göç 2026-12-11'de çalıştı, yedeği duruyor; sonucu doğrulanmadı (`--dogrula`).

- **Panel arayüzü:** `static/js/` modülleri; yeni dosya `panel.rs`'deki `MODULLER`'e eklenir (test denetler). Ekran modülü `kur(ben)`, `ac(parametre)`, isteğe bağlı `yenile()` verir.
- **Analistin kullanabileceği yeni değiştiren uç** `gereken_rol`'e açıkça eklenir; varsayılan yalnızca yönetici.

## 5. Çalışma kuralları (pratik)

- **Döngü:** her görevde önce başarısız test, sonra uygulama, sonra `scripts\kontrol.ps1`. Kontrolün içinde fmt, clippy `-D warnings`, test, audit ve deny var.
- **Commit yalnızca kontrolün çıkış kodu 0 ise.** Kontrol ile commit koşulsuz zincirlenmez; bir kez kırmızıyken commit atıldı.
  Dosyalar ADIYLA eklenir, `git add -A` yok: bir kez gerçek veritabanının yan dosyaları herkese açık depoya gitti.
  ```powershell
  .\scripts\kontrol.ps1; if ($LASTEXITCODE -eq 0) { git add src/x.rs docs/gunluk.md; git commit -m "..." }
  ```
- **Kod yazan ikinci model (GPT/Codex):** kuralları `AGENTS.md`'de; Claude her işini inceler. İncelemede tam kontrol
  yalnızca Claude bir şey değiştirip commit atacaksa yeniden çalışır; yoksa yeni testler ve eski kodla deneme yeter.
- **Davranış değişikliğinde 5 tohum karşılaştırması:**
  ```powershell
  foreach ($t in 42,7,2026,11,99) { target\release\portfoy-guard.exe --degerlendir uretilen\f1-$t\access.log uretilen\f1-$t\etiketler.csv --ayarlar uretilen\yok.json > uretilen\f5\yeni-$t.md }
  ```
  Karşılaştırılacak dosya `uretilen\f5\s-kapali-<tohum>.md` (8A boyunca bayt bayt aynı kaldı).
- **Hız ölçümü:**
  ```powershell
  target\release\portfoy-guard.exe --benchmark uretilen\f1-42\access.log --ayarlar uretilen\yok.json
  ```
  Bugünkü değerler: kanalsız ~290 000, SQLite ~167 000, + ham depo ~85 000 satır/sn (2026-12-27).
- **Dosya düzenleme:** Edit ya da `sed` kullan.
  - PowerShell 5.1 `Set-Content`/`Get-Content -Raw` kullanma: Türkçe karakterleri bozar, BOM ekler.
  - `ayarlar.json` gibi dosyalar `[IO.File]::WriteAllText` ile (BOM'suz) yazılır.
  - Perl `s|...|` deseninde `\|` kullanma: ayırıcıyla çakışır.
- **Yasaklar:**
  - `.env`, `ayarlar.json`, `panel-sifre.hash`, `*.db` dosyalarının içeriği okunmaz.
  - Testler geçici dizin kullanır.
  - Saldırı simülasyonu yalnızca `127.0.0.1` ve `portfoy-demo`.
  - Test IP'leri belgeleme bloklarından.
- **Sormadan yapılmaz:** sistem kurulumu, dış bağlantı, kullanıcı verisini silme, otomatik engelleme, push.

## 6. Bilinen sınırlar ve açık riskler

- **Oturum alarmının dayanağı:** yalnızca tetikleyen istek. Önceki kullanım kanıt metninde.
- **Kısa sır:** sıradan adlı bir parametredeki kısa sır (`?ref=k9x2`) ham depoda kalabilir. Gösterimde maskeli; kabul edilmiş kalan risk.
- **Ham depo kapalıyken:** dayanak olay gösterilemez ve 8.12 toparlanması olmaz (henüz uygulanmadı).
- **Alarm ayrıntısındaki ilişkili kayıtlar:** zaman aralığı taranıp filtrelenerek bulunuyor. Çok yoğun sitede yavaşlayabilir; Aşama 4'te ölçülecek.
- **Vaka kanıtı ve üstlenme tablosu zincirde değil:** dosyaya yazabilen biri değiştirirse `--dogrula` görmez; kimin ne yaptığı, notlar ve gerekçeler eylem zincirinde.
- **BOM'lu `ayarlar.json` okunamıyor:** düzeltilmedi, günlükte not olarak duruyor.
- **`chrono` bakımsız (RUSTSEC-2026-0543):** `kontrol.ps1`'de gerekçeli istisna.
