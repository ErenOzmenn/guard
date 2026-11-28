# portfoy-guard

Portföy yönetimi sitesinin yanında ayrı süreç olarak çalışan, Rust ile yazılmış güvenlik izleme servisi.
Logları ve (salt-okunur) veritabanını izler, şüpheli davranışta alarm üretir. Önce sadece alarm; otomatik ban en sona.

> **Güncel durum:** Proje `YOL_HARITASI.md`'deki otonom çalışma protokolüyle ilerliyor (aşağıdaki "Çalışma şekli"
> bölümünün yerine geçer). Faz 0-4 ve 6 tamamlandı; kararlar `docs/gunluk.md`'de, ölçümler `docs/olcumler.md`'de,
> genel bakış `README.md`'de. Aşağıdaki "Aşamalar" listesi Faz 0 öncesinin tarihçesidir.

## Çalışma şekli (öğrenme projesi)
- Kullanıcı Rust öğreniyor. Her seferinde TEK küçük parça (bir dosya/fonksiyon) yaz, anlaşılmadan ilerleme.
- Her parçayı Türkçe açıkla: ownership, borrowing (`&`, `&mut`), `Result`/`Option`, lifetime, trait, async "neden böyle".
- Karmaşık macro/kütüphane kısa yollarından kaçın; okunabilir kod. Gerekirse alternatifi belirt.
- Her adımdan sonra `cargo run` / `cargo test` çalıştır, sonucu göster. Derleme hatasını NEDENİYLE açıkla.
- Parça bitince anlamlı bir `git commit` mesajı öner (kullanıcı kendisi commit'ler, `git diff` ile inceler).
- Ara sıra küçük bir parçayı alıştırma olarak kullanıcıya bırak.
- Bağımlılıklar `cargo add` ile eklenir, sürüm elle yazılmaz.

## Güvenlik kuralları
- Gerçek sırlar (.env, API anahtarı, şifre, token) projeye girmez, commit edilmez.
- Gerçek log verisi IP ve kullanıcı bilgisi maskelenmiş olmalı. Test verisinde belgeleme IP blokları kullan
  (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24).
- Veritabanı erişimi salt-okunur kullanıcıyla.
- Otomatik engelleme/silme/sistem komutu çalıştıran kod yazmadan önce kullanıcıya sor.
- Komut çalıştırmadan önce ne yapacağını söyle.
- Log satırları dahil tüm girdi güvenilmezdir: `panic!`/`unwrap` yerine `Result` dön.

## Aşamalar
1. ✅ access.log oku → `LogKaydi`; en çok 401/403 alan 10 IP
2. ✅ Brute force dedektörü, zaman penceresi
3. ✅ Injection kalıpları + `Dedektor`/`AlarmKanali` trait'leri
4. ✅ Canlı takip (`--takip`) + SQLite olay kaydı
5. ✅ Site DB'sinden (salt-okunur) hesap risk skoru
6. ✅ İzleme paneli: `--panel` → http://127.0.0.1:8080 (axum + static/ içindeki HTML/CSS/JS)
   - Ayarlar `ayarlar.json`'da; panelden değişince yeniden başlatmadan uygulanır (watch kanalı)
   - Canlı alarmlar SSE ile; panel sadece 127.0.0.1, Host kontrolü + X-Guard-Istegi başlığı (CSRF)
   - static/ dosyaları include_str! ile gömülü: değişince yeniden derle
7. ✅ Telegram alarm kanalı (token SADECE .env'de: TELEGRAM_BOT_TOKEN; tür filtresi, hız sınırı)
8. ✅ Hash zincirli audit log: olaylar.db'de onceki_hash/hash + silme/değiştirmeyi engelleyen
   tetikleyiciler; `--dogrula` ve panelde "Denetim kaydı". Sınır: sondan silme için dış çapa gerekir.
9. ✅ Tarama dedektörü: hassas yollar, saldırı aracı user-agent'ları, kısa sürede çok 404
10. ✅ Panel girişi: ilk açılışta rastgele şifre terminale yazılır, hash'i panel-sifre.hash'te;
    `--panel-sifresi-sifirla`. 5 dk'da 5 yanlış denemede kilit.

Sıradaki fikirler: son hash'i dışarıya (Telegram) çapalamak, panelde grafikler,
demo site için hazır saldırı senaryosu scripti, e-posta kanalı.

Guard bitmiş bir proje değil: kullanıcı zamanla yeni güvenlik prosedürleri ve fikirler ekleyecek.

## Test ortamı
Gerçek site henüz yok. Yanındaki `../portfoy-demo` (axum + SQLite) demo sitesi test hedefi:
- `logs/access.log` (combined format, `X-Forwarded-For` sadece 127.0.0.1'den kabul edilir)
- `site.db`: kullanicilar, oturumlar, islemler, giris_denemeleri, sifre_degisiklikleri
- Aşama 5'te guard bu veritabanını SALT-OKUNUR açacak.

## Bilinmeyenler
İşletim sistemi: Windows (ileride WSL2). Gerçek site henüz yok; arka uç dili, barındırma ve DB türü belli olunca sor.
