# Olay sözlüğü (Faz 8.1)

`OlayKaydi`'nın `kategori`, `eylem` ve `sonuc` alanlarının izinli değerleri. Eylem adları OWASP Logging Vocabulary
Cheat Sheet'teki adlardan **uyarlanmıştır** (birebir kopya değil; kaynak:
https://cheatsheetseries.owasp.org/cheatsheets/Logging_Vocabulary_Cheat_Sheet.html). Yeni bir kaynak (JSON
eşlemesi) yalnızca bu değerleri üretebilir; bilinmeyen değer eşleme doğrulamasında reddedilir.

## Sonuç

| Değer | Anlamı |
|---|---|
| `basarili` | İşlem gerçekleşti (giriş kabul edildi, istek 2xx/3xx) |
| `basarisiz` | İşlem reddedildi (yanlış şifre, yetki reddi, 401/403) |
| `bilinmiyor` | Kaynak sonucu söylemiyor ya da anlamsız (404, 5xx) |

## Kategoriler ve eylemler

| Kategori | Eylem | Anlamı | Üreten kaynak (bugün) |
|---|---|---|---|
| `web` | `http_istek` | Bir HTTP isteği | Erişim logu |
| `kimlik_dogrulama` | `authn_login_success` | Başarılı giriş | Site DB (`giris_denemeleri`), JSON |
| `kimlik_dogrulama` | `authn_login_fail` | Başarısız giriş | Site DB, JSON |
| `kimlik_dogrulama` | `authn_login_lock` | Hesap kilitlendi | JSON |
| `hesap_yonetimi` | `authn_password_change` | Şifre değişti | Site DB (`sifre_degisiklikleri`), JSON |
| `hesap_yonetimi` | `authn_password_change_fail` | Şifre değiştirme reddedildi (mevcut şifre yanlış) | JSON (demo site) |
| `hesap_yonetimi` | `user_created` | Hesap oluşturuldu | JSON |
| `hesap_yonetimi` | `user_deleted` | Hesap silindi | JSON |
| `yetkilendirme` | `authz_fail` | Yetkisiz işlem denemesi | JSON |
| `oturum` | `session_created` | Oturum açıldı | JSON |
| `oturum` | `session_terminated` | Oturum kapandı (çıkış) | JSON |
| `oturum` | `session_expired` | Oturum süresi doldu | JSON |
| `islem` | `islem_olusturuldu` | Uygulamaya özgü iş işlemi (portföyde alım/satım) | Site DB (`islemler`) |
| `tls` | `tls_gozlem` | Sertifika/el sıkışma gözlemi (el sıkışma hatası → `basarisiz`, değilse `basarili`) | TLS denetçisi |

## Eşleme kuralı

- `kategori` ve `eylem` birlikte geçerli olmalı (tablodaki çiftler).
- `sonuc` verilmezse eylemden türetilir: `*_success` ve `*_created` → `basarili`, `*_fail` → `basarisiz`, diğer →
  `bilinmiyor`.
- Sözlüğe yeni değer eklemek kod değişikliğidir (bu belge + `olay.rs` sabitleri + test); eşleme dosyası yeni değer
  uyduramaz.
