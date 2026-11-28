# portfoy-demo

[portfoy-guard](../portfoy-guard) güvenlik izleme servisini denemek için yazılmış küçük bir portföy sitesi (Rust + axum + SQLite).

Gerçek bir ürün değil; **sadece bu bilgisayarda** (`127.0.0.1:3000`) çalışır.

## Çalıştırma

```powershell
cargo run
```

Tarayıcıda: http://127.0.0.1:3000

Başka port (ör. saldırı simülasyonu için ayrı bir örnek): `PORTFOY_DEMO_PORT` ortam değişkeni.
`site.db` ve `logs/` çalışma klasörüne göre oluşturulur; başka bir klasörden çalıştırınca o klasörde
ayrı, boş bir demo veritabanı açılır. Adres her zaman `127.0.0.1`.

Başka bir terminalde guard'ı sitenin loguna bağla:

```powershell
cd ..\portfoy-guard
cargo run -- --takip ..\portfoy-demo\logs\access.log
```

## Erişim logu

Combined format + sonda oturum kimliğinin **özeti** (SHA-256'nın ilk 16 hex'i): `"oturum=<özet>"` ya da `"-"`.
Ham oturum kimliği loglanmaz. portfoy-guard bu alanı okuyan sürümle (Faz 3.2) birlikte kullanılmalı.

## Demo kullanıcılar

Bu şifreler sadece bu demo içindir, başka hiçbir yerde kullanma.

| Kullanıcı | Şifre |
|---|---|
| ali | ali-demo-2026 |
| ayse | ayse-demo-2026 |
| demo | demo-demo-2026 |

Sıfırlamak için siteyi durdurup `site.db` dosyasını sil; ilk açılışta yeniden oluşturulur.

## Sayfalar

| Adres | Açıklama |
|---|---|
| `GET /` | Giriş sayfası |
| `POST /api/login` | Giriş (başarısızsa 401) |
| `GET /portfoy` | Pozisyonlar, son işlemler, işlem ve şifre formları |
| `POST /islem` | Alım / satım |
| `GET /islemler?id=N` | Tek işlemin ayrıntısı (sadece kendi işlemin) |
| `POST /sifre-degistir` | Şifre değiştirme |
| `GET /ara?q=...` | Hisse arama |
| `GET /cikis` | Çıkış |

## Ürettiği veriler

- `logs/access.log`: nginx "combined" biçiminde erişim logu
- `site.db`: `kullanicilar`, `oturumlar`, `islemler`, `giris_denemeleri`, `sifre_degisiklikleri` tabloları

## Farklı IP'lerden geliyormuş gibi istek göndermek

Site, **sadece 127.0.0.1'den gelen** isteklerde `X-Forwarded-For` başlığına güvenir (önünde nginx varmış gibi):

```powershell
curl.exe -H "X-Forwarded-For: 203.0.113.66" -d "kullanici=ayse&sifre=yanlis" http://127.0.0.1:3000/api/login
```

Gerçek bir sitede bu başlığa yalnızca güvenilen proxy'den geliyorsa güvenilmeli.

## Güvenlik önlemleri

Site bilerek güvenli yazıldı; amaç saldırıların başarılı olması değil, guard'ın **denemeleri** görmesi.

- Argon2id şifre hash'i, var olmayan kullanıcıda da aynı süre (zamanlama saldırısına karşı)
- Parametreli SQL sorguları
- Kullanıcı verisi HTML'e kaçırılarak yazılır (XSS)
- `HttpOnly` + `SameSite=Strict` oturum çerezi
- Girdi doğrulama sunucuda; başkasının işlemine erişim yok (IDOR)
- Log satırlarında tırnak/kontrol karakterleri kaçırılır (log injection)
