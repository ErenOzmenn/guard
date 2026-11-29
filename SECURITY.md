# Güvenlik politikası

portfoy-guard kişisel bir öğrenme ve portföy projesidir; üretim desteği verilmez.

## Açık bildirme

Bir güvenlik açığı bulursan lütfen herkese açık bir issue açma. Depo sahibine GitHub üzerinden özel olarak
(Security → "Report a vulnerability", etkinse) ya da profilindeki iletişim yolundan ulaş. Mümkünse:

- etkilenen sürüm/commit,
- yeniden üretme adımları (gerçek kişisel veri ya da sır içermeden),
- etkisi.

## Kapsam

- Guard'ın kendisi: log ayrıştırma, dedektörler, panel (girişi, CSRF/Host denetimleri), denetim kaydı ve çapa,
  ayar ve kural dosyası doğrulaması, Telegram token'ının işlenmesi.
- `saldiri_sim` ve `--tls-denetle` araçları **yalnızca kendi sistemlerinde** kullanılmak içindir;
  simülatör yalnızca `http://127.0.0.1` hedefini kabul eder.

## Tasarım belgeleri

- Tehdit modeli: [docs/tehdit-modeli.md](docs/tehdit-modeli.md)
- Kendi kodumuzun güvenlik incelemesi ve düzeltmeler: [docs/guvenlik-inceleme.md](docs/guvenlik-inceleme.md)
- Kalite kapıları (`cargo audit`, `cargo deny`, clippy, testler): `scripts/kontrol.ps1`
- Harici inceleme bulguları ve düzeltmeleri (Faz 7): [GOREVLER_FAZ7.md](GOREVLER_FAZ7.md), ayrıntı `docs/gunluk.md`
