# Canlıya hazırlık: demo site + guard

> Kullanıcı kararı: yayında **demo site** olacak. Elde yalnızca alan adı var; sunucu kiralanmadı.
> Aşama 1 onaylandı (2026-12-28). Çalışma kuralları `YOL_HARITASI.md` bölüm 0 ve `AGENTS.md` ile aynı: günlüğe plan,
> önce düşen test, uygulama, kontrol yeşil, yerel commit. Sunucu, DNS ve ödeme adımlarını kullanıcı yapar.
> Belgeye alan adı, sunucu IP'si, kullanıcı adı ya da sır yazılmaz (depo herkese açık).

## Hedef

```
internet ─► nginx (443, TLS) ─► demo site (127.0.0.1:3000) ─► erişim logu, güvenlik logu, site.db
                                                                  │ (yalnızca okuma)
senin bilgisayarın ─► SSH tüneli ─► guard paneli (127.0.0.1:8080) ◄─ guard
```

İnternete açık portlar: 80 (yalnızca HTTPS'e yönlendirme), 443, SSH. Panel ve demo site portu açılmaz.

## Kararlar

| No | Soru | Öneri | Durum |
|---|---|---|---|
| C1 | Ziyaretçi nasıl girer? | Tek ortak hesap `demo`, şifresi giriş sayfasında yazar. Bu hesap şifre değiştiremez, verisi her gece sıfırlanır. `ali` ve `ayse` rastgele şifre alır | kesin (kullanıcı onayı, 2026-12-28) |
| C2 | Hız sınırı nerede? | nginx'te gevşek (sel koruması). Sıkı sınır saldırıyı guard görmeden keser, demonun amacı kaybolur | kesin (kullanıcı onayı, 2026-12-28) |
| C3 | IP ne kadar saklanır? | 30 gün: loglar, site.db ve ham depo. Alarm kaydı silinemez (hash zinciri), IP orada kalır; aydınlatma metni bunu yazar | kesin (kullanıcı onayı, 2026-12-28) |
| C4 | Telegram bildirimi? | İlk hafta kapalı; gerçek trafikte alarm sayısı görülünce karar | kesin (kullanıcı onayı, 2026-12-28) |

## Aşama 1: demo site (`../portfoy-demo`)

- [x] **C.1 Hesaplar.** Bugün üç hesabın şifresi README'de sabit (`src/main.rs`, `demo_verisi_ekle`); herkes şifreyi değiştirip
  ötekileri dışarıda bırakabilir. C1'e göre. Yerel geliştirmede bugünkü hesaplar kalır.
- [x] **C.2 HTTPS çerezi.** `src/auth.rs`, `oturum_cerezi`: canlı kipte `Secure`. Yerelde `http` ile giriş bozulmaz.
- [x] **C.3 Giriş yağmuru.** Argon2 her giriş isteğinde sınırsız sayıda ayrı iş olarak başlıyor (`src/sayfalar.rs`, `giris`,
  `sifre_degistir`); her biri onlarca MB bellek ister, küçük sunucuyu düşürebilir. Aynı anda çalışan doğrulama sayısı sınırlanır,
  fazlası 503 alır ve erişim loguna yine düşer. Ölçüldü: 100 eşzamanlı
  girişte tepe bellek 387 MB, düzeltmeden sonra 88 MB (600 denemede 100 MB, 274'ü 503).
- [x] **C.4 Büyüyen veri.** `giris_denemeleri`, `islemler` ve `sifre_degisiklikleri` hiç silinmiyor. C3 süresi ve gece sıfırlaması.
  Tuzak: guard bu tabloları kimlik sırasıyla izliyor; silme sonrası izlemenin sürdüğü testle gösterilir.
- [x] **C.5 Yanlış alana yazılan şifre.** Var olmayan kullanıcı adı olduğu gibi loglanıyor; ziyaretçi şifresini ad alanına yazarsa
  kayda girer. Bilinmeyen adlar için ne yazılacağı tasarlanır (guard'ın ada dayanan tespitleri bozulmadan).
- [x] **C.6 Sayfa.** "Bu bir demodur, gerçek bilgi girme" uyarısı, aydınlatma metni, güvenlik başlıkları (CSP, HSTS nginx'te).

## Aşama 2: Linux kurulum dosyaları (bu depoda `kurulum/`)

- [ ] **C.7 nginx.** TLS, 80 → 443, gövde sınırı, C2 sınırı. `X-Forwarded-For` ziyaretçiden gelen değere EKLENMEZ, üzerine yazılır
  (`$remote_addr`): demo site listenin İLK IP'sine güveniyor, eklenirse saldırgan istediği IP'yi gösterir.
- [ ] **C.8 systemd.** İki servis, iki ayrı yetkisiz kullanıcı; guard site dosyalarını yalnızca okur. Guard düzgün kapanmayı yalnızca
  Ctrl+C'de (SIGINT) yapıyor, systemd varsayılanı SIGTERM: `KillSignal=SIGINT`.
- [ ] **C.9 Log döndürme.** Demo site log dosyasını açık tutuyor. Döndürmede satır kaybı ve guard'ın kaldığı yerden sürmesi denenir.
- [ ] **C.10 Yedek ve geri dönüş.** `olaylar.db` ve çapa; geri yükleme bir kez denenir. Güncelleme ve eski sürüme dönüş adımları.
- [ ] **C.11 Prova.** Bütün kurulum önce internete kapalı bir Linux'ta (WSL2 ya da VM; sistem kurulumu gerektirir, kullanıcıya
  sorulur): sahte `X-Forwarded-For`, yeniden başlatma, log döndürme, saldırı simülatörü.

## Aşama 3: yayın (kullanıcıyla birlikte)

- [ ] **C.12 Sunucu.** Bellek ihtiyacı C.11'de ölçülür, sağlayıcı ve paket güncel fiyatla seçilir. Kiralamayı kullanıcı yapar.
- [ ] **C.13 Sertleştirme.** SSH yalnızca anahtarla, güvenlik duvarında üç port, otomatik güvenlik güncellemesi.
- [ ] **C.14 DNS ve sertifika.** Kullanıcı GoDaddy'de A kaydını ekler; sertifika Let's Encrypt.
- [ ] **C.15 Yayın denetimi.** Dışarıdan port taraması (kendi sunucumuz), panelin kapalı olduğu, gerçek IP'nin loga düştüğü.
- [ ] **C.16 İlk hafta.** Alarm sayısı ve yanlış alarmlar; ilk gerçek trafik ölçümü `docs/olcumler.md`'ye (IP'ler maskeli).

## Aşama 1'den kalanlar

- **Çift alarm: DÜZELTİLDİ (2026-12-28).** İki sebep vardı: `hesap_giris` aynı girişi iki kaynaktan ayrı sayıyordu; demo sitenin gece
  bakımı başlangıç işlemlerini yeniden ekleyip `hesap_riski` alarmı ürettiriyordu. **C.8'de** guard ayarına
  `kaynaklar.uygulama = "portfoy-demo"` yazılmalı (eşlemedeki adla aynı), yoksa kopya tanınmaz.
- **Ortak hesapta `hesap_riski` gürültüsü (C.16):** her ziyaretçi `demo` hesabına başka IP'den girer; "yeni IP" ve "farklı IP'lerden
  giriş" puanları kısa sürede birkaç ziyaretçiyle eşiği aşabilir. Puan hesabından çıkarıldı, denenmedi; yayında puanlar ayarlanmalı.
- **Log dosyaları 30 gün (C.9):** aydınlatma metni 30 gün diyor; site yalnızca veritabanını temizler. Döndürme süresi buna uymalı.
- **Bağımlılıklar: GÜNCELLENDİ (2026-12-28).** Geri çekilmiş beş paket yeni sürümde; kalan tek `cargo audit` uyarısı `chrono`
  (bakımı bırakılmış). Paketlerin neden geri çekildiği incelenmedi.
- **Gece bakımı saati** testle, açılıştaki bakım gerçek programla denendi; gece 04:00'ü bekleyerek denenmedi.
- **Aydınlatma metni** hukuki denetimden geçmedi; iletişim bilgisi yayında ortam değişkeniyle verilecek.

## Bilerek yok

Otomatik engelleme, panelin internete açılması, gerçek kullanıcı kaydı, Docker/Kubernetes.
