# Dağıtık giriş saldırıları: per-IP kurallar ve popülasyon dedektörü (Faz 1.6)

![Tespit oranı](kiyas.svg)

## Soru

Dağıtık credential stuffing (çok IP, IP başına 1-2 deneme) ve password spraying (az IP, uzun süreye
yayılmış) mevcut per-IP brute force kuralıyla yakalanıyor mu; popülasyon dedektörü (`dagitik_giris`,
tasarım: [tasarim-populasyon.md](tasarim-populasyon.md)) neyi değiştiriyor, kaç yanlış alarm pahasına?

## Sonuç (sentetik veri, 5 tohum)

| | Per-IP kurallar | + popülasyon dedektörü |
|---|---:|---:|
| Credential stuffing, yakalanan bölüm | 0 / 50 | **50 / 50** |
| Password spraying, yakalanan bölüm | 0 / 50 | **40 / 50** |
| Hiç bakılmamış tohumlar (11, 99): stuffing / spray | 0/20 · 0/20 | 20/20 · 16/20 |
| `dagitik_giris` yanlış pozitif, dağıtık saldırılı 5 M satır | - | **0** (precision 1.000, 405 alarm) |
| `dagitik_giris` yanlış pozitif, dağıtık saldırısız 5 M satır | - | **0** |
| İlk alarm gecikmesi, ortanca (tohum başına) | - | stuffing 137-181 sn · spray 1 047-1 591 sn |

Tohum başına ayrıntı: [kiyas.csv](kiyas.csv) (`scripts/kiyas-tablosu.ps1` ile değerlendirme çıktılarından üretilir).

## Veri

Her tohum: 1 000 000 satır, normal trafik (gündüz/gece dalgası, ~%0.3 normal 401) + 6 klasik saldırı türü
x 50 bölüm + 10 spray + 10 stuffing bölümü.

- **stuffing:** 150-400 IP (her biri ayrı IPv6 /64), IP başına 1-2 POST /giris 401, 30-120 dk, tek UA.
- **spray:** 3-6 IP, 40-180 deneme, 30-90 dk, IP'ler sırayla.

## Tekrarlama

```powershell
cargo build --release
foreach ($t in 42, 7, 2026, 11, 99) {
  target\release\loggen.exe --satir 1000000 --tohum $t --turler hepsi --cikti uretilen\f1-$t\access.log
  target\release\portfoy-guard.exe --degerlendir uretilen\f1-$t\access.log uretilen\f1-$t\etiketler.csv --ayarlar uretilen\yok.json > uretilen\kiyas\yeni-$t.md
  target\release\portfoy-guard.exe --degerlendir uretilen\f1-$t\access.log uretilen\f1-$t\etiketler.csv --ayarlar uretilen\populasyon-kapali.json > uretilen\kiyas\baz-$t.md
}
# Saldırısız yanlış pozitif kontrolü (Faz 0 verisi, aynı tohumlar): loggen --turler belirtmeden
powershell -ExecutionPolicy Bypass -File scripts\kiyas-tablosu.ps1
```

`uretilen\yok.json` var olmayan bir dosya (varsayılan ayarlar); `populasyon-kapali.json` içeriği
`{"populasyon":{"aktif":false}}`. Ortam: [olcumler.md](olcumler.md).

## Tanımlar

- Bölüm "yakalandı": bölümün zaman aralığında o bölüme ait en az bir alarm. Tek kaynağı olmayan dağıtık
  alarm (`ip = "dağıtık"`) zamana göre eşlenir: [bölümün ilk satırı, son satırı + 10 dk]. Aynı anda süren
  bölümlerin hepsi yakalanmış sayılır; precision'da alarm bir kez sayılır.
- Yanlış pozitif: hiçbir saldırı bölümünün zamanına düşmeyen dağıtık alarm, ya da normal satırın tetiklediği
  tek-IP alarmı.
- Gecikme: bölümün ilk satırından ilk alarmına kadar geçen log zamanı.

## Yorum ve sınırlar

- **Per-IP kuralların 0/100'ü beklenen ve asıl bulgu:** IP başına 1-2 deneme 60 sn'de 5 eşiğine hiç
  ulaşmaz; spraying'in IP başına hızı dakikada 1'in altında.
- **Spray 40/50, eksik 10 bölüm:** en düşük hızlı olanlar. Kullanıcı adı görünmeyen bir logda birkaç IP'den
  saatlere yayılmış birkaç düzine 401, gün içi normal 401 gürültüsünden ayırt edilemiyor. Tasarımda
  bilinçli kapsam dışı (kullanıcı adı sinyali, Faz 4.1). Spray yakalamaları çoğunlukla "yavaş tek-IP"
  kuralından ve IP başına birer alarm: alarm sayısı bölüm sayısının birkaç katı (alarm yorgunluğu riski).
- **Yanlış pozitif 0, ama sentetik normal trafikte dağıtık-benzeri zor durum yok.** Toplu şifre unutma,
  kampanya trafiği, tek IP brute force + normal hatalar birim testlerinde (`populasyon.rs`) ele alındı,
  10 M satırlık veride değil. Gerçek trafikte oran bilinmiyor.
- **Döngüsellik:** saldırı üreteci ve dedektör aynı kişiden. Kurallar/eşikler yalnızca tohum 42'ye bakarak
  değiştirildi; bir hata düzeltmesi (baz çizgi zehirlenmesi) kontrol seti tohum 7'de bulundu, bu yüzden
  hiç bakılmamış 11 ve 99 ayrıca raporlandı. Sonuçlar oradan da aynı yönde.
- **Gecikme:** stuffing'de ~2-3 dk (pencerede 20 deneme ve 10 IP birikmesi); spray'de 17-27 dk (yavaş kural
  10 deneme ve en az 10 dk yayılma bekler).
- Demo site üzerinde gerçek HTTP ile çalıştırılan simülasyonun sonucu: [olcumler.md](olcumler.md) "Faz 1".
