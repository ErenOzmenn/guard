# portfoy-guard

Portföy yönetimi sitesinin yanında ayrı süreç olarak çalışan, Rust ile yazılmış güvenlik izleme servisi.
Logları ve (salt-okunur) veritabanını izler, şüpheli davranışta alarm üretir. Önce sadece alarm; otomatik ban en sona.

> **Güncel durum:** Faz 0-4, 6, 7 (sağlamlaştırma, `GOREVLER_FAZ7.md`), 8 (SOC Pilot 1, `GOREVLER_FAZ8.md`) ve 8F (sağlamlaştırma, `GOREVLER_FAZ8F.md`) tamamlandı; Faz 5 isteğe bağlı (5.3 korelasyon ve 5.4 Sigma yapıldı; 5.1/5.2 sistem kurulumu ister). Kararlar
> `docs/gunluk.md`'de, ölçümler `docs/olcumler.md`'de, genel bakış `README.md`'de. Aşağıdaki "Aşamalar" listesi
> Faz 0 öncesinin tarihçesidir.

## Çalışma şekli (otonom protokol)
Ayrıntısı `YOL_HARITASI.md` bölüm 0'da; özeti:
- Faz bazlı ilerle: bir fazın adımlarını onay beklemeden sırayla yap, her faz sonunda DUR ve faz raporu ver.
- Her adım: kısa plan (`docs/gunluk.md`'ye tarihli not) → önce başarısız test → uygulama → `scripts/kontrol.ps1`
  yeşil → kabul kriterleri → yerel commit. Kontrol kırmızıyken commit yok.
- `git push` yalnızca kullanıcı isteyince; `reset --hard`, `clean -fd`, force işlemleri yok.
- Ölçüm dürüstlüğü: ölçmeden iddia yok; rakam düşerse README, kıyas ve özgeçmiş maddesi düzeltilir.
- Emin olunmayan crate API'si / platform davranışı doğrulanır ya da "doğrulanmadı" diye yazılır.
- Okunabilir Rust; girdiyle tetiklenen yerde `unwrap`/`panic!`/indeksleme yok. Bağımlılıklar `cargo add` ile.
- Kullanıcıya sormadan yapılmayacaklar (otomatik engelleme, yeni dış bağlantı/hesap, sır dosyalarının içeriği,
  sistem kurulumu, kullanıcı verisini silme) YOL_HARITASI'ndaki listede.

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
6. ✅ İzleme paneli: `--panel` → http://127.0.0.1:8080 (axum + static/ içindeki HTML/CSS/JS); betik `static/js/` altında ES modülleri (8.16)
   - Ayarlar `ayarlar.json`'da; panelden değişince yeniden başlatmadan uygulanır (watch kanalı)
   - Canlı alarmlar SSE ile; panel sadece 127.0.0.1, Host kontrolü + X-Guard-Istegi başlığı (CSRF)
   - static/ dosyaları include_str! ile gömülü: değişince yeniden derle
7. ✅ Telegram alarm kanalı (token SADECE .env'de: TELEGRAM_BOT_TOKEN; tür filtresi, hız sınırı)
8. ✅ Hash zincirli audit log: olaylar.db'de onceki_hash/hash + silme/değiştirmeyi engelleyen
   tetikleyiciler; `--dogrula` ve panelde "Denetim kaydı". Sondan silme için dış çapa Faz 4.3'te eklendi
   (`.capa` dosyası, isteğe bağlı Telegram'a son hash).
9. ✅ Tarama dedektörü: hassas yollar, saldırı aracı user-agent'ları, kısa sürede çok 404
10. ✅ Panel girişi: kullanıcı adı + şifre, roller `yonetici` ve `analist` (8.14); kullanıcılar `panel-kullanicilar.json`'da;
    `--kullanici-ekle AD --rol ROL`, `--kullanici-sifirla AD`. 5 dk'da aynı ada 5 (toplam 20) yanlış denemede kilit.

Faz 0 öncesi fikirlerden son hash'i dışarıya çapalamak (Faz 4.3) ve saldırı senaryosu aracı (`saldiri_sim`, Faz 1.1)
yapıldı. Açık kalanlar: panelde grafikler, e-posta kanalı (ve `YOL_HARITASI.md` Faz 5).

Guard bitmiş bir proje değil: kullanıcı zamanla yeni güvenlik prosedürleri ve fikirler ekleyecek.

## Test ortamı
Gerçek site henüz yok. Yanındaki `../portfoy-demo` (axum + SQLite) demo sitesi test hedefi:
- `logs/access.log` (combined format, `X-Forwarded-For` sadece 127.0.0.1'den kabul edilir)
- `site.db`: kullanicilar, oturumlar, islemler, giris_denemeleri, sifre_degisiklikleri
- Aşama 5'te guard bu veritabanını SALT-OKUNUR açacak.

## Bilinmeyenler
İşletim sistemi: Windows (ileride WSL2). Gerçek site henüz yok; arka uç dili, barındırma ve DB türü belli olunca sor.
