# Tasarım: alarm tekrar anahtarı ve güvenli göç (Faz 7.5)

## Sorun

`olaylar.db`'deki `alarmlar` tablosu `UNIQUE (tur, ip, zaman)` ve `INSERT OR IGNORE` kullanıyordu. Amaç, aynı
log yeniden tarandığında aynı alarmın ikinci kez yazılmamasıydı. Yan etki: aynı IP'den aynı saniyede aynı türde
iki FARKLI olay (ör. iki ayrı XSS yükü) gelirse ikincisi sessizce atılıyordu. Konsolda görülen alarm denetim
kaydında yoktu: delil kaybı (güvenlik incelemesinde D4).

## Karar

Tekrar anahtarı: **`UNIQUE (tur, ip, zaman, aciklama)`**.

- Aynı log yeniden taranınca dedektörler aynı durumdan aynı metni üretir: tekrar yine engellenir.
- Farklı olaylar farklı açıklama taşır (yol, kural, sayaçlar): ayrı kayıt olurlar.
- Düşünülen seçenek "kaynak olay kimliği" (ör. log satırının özeti): alarm yapısında yok, eklemek dedektör
  arayüzünü değiştirirdi; dağıtık alarmın tek bir kaynak satırı da yok. Açıklama zaten alarmın kalıcı özeti.
- **Hash zinciri biçimi değişmedi:** `hash = SHA-256([onceki_hash, tur, ip, zaman, aciklama])`. Anahtar yalnızca
  hangi kaydın yazılacağına karar verir; zincire giren alanlar aynı.

Bilinen sınırlar:

- Açıklama biçimi bir sürümde değişirse (7.3'te injection açıklamasına maskeleme ve "eşleşen" eklendi), eski bir
  log yeni sürümle yeniden taranınca aynı olaylar yeni metinle bir kez daha kaydedilir. Kayıp değil, çift kayıt;
  zincir sağlam kalır.
- Canlı takipte `--bastan` ile yeniden başlatmada dedektörlerin öğrendikleri (ör. popülasyon baz çizgisi) farklı
  olabilir; sayaç içeren metinler farklı çıkarsa çift kayıt mümkündür (aynı sınır).

## Göç (mevcut veritabanları)

SQLite bir tablonun UNIQUE kısıtını sonradan değiştirmez; tablo yeniden kurulmalı. `OlayDeposu::ac` (yazılabilir
açılış: servis, panel) eski anahtarı görürse bir kez göç eder. `--dogrula` ve `--capa-yaz` salt-okunur açar ve göç
ETMEZ; zincir biçimi aynı olduğu için eski anahtarlı dosyayı da doğrular.

Tespit: `pragma_index_list('alarmlar')` içinde sütunları tam olarak `tur, ip, zaman` olan UNIQUE kısıt.

Adımlar (`storage.rs` `tekrar_anahtari_gocu`):

1. **Yedek:** dosya veritabanıysa `VACUUM INTO '<ad>.goc-yedek-<zaman>.db'`. Tutarlı bir kopya (SQLite'ın kendi
   mekanizması); `*.db` olduğu için `.gitignore` kapsamında. Yedek silinmez; kullanıcı doğruladıktan sonra
   kendisi siler.
2. **`BEGIN IMMEDIATE`:** yazma kilidi alınır, kilit altında eski anahtar yeniden kontrol edilir (servis ve panel
   aynı anda açarsa ikincisi göçü tekrarlamaz).
3. Yeni tablo `alarmlar_goc` (aynı sütunlar, yeni anahtar); bütün satırlar `id`, `kaydedilme`, `durum`,
   `onceki_hash`, `hash` AYNEN korunarak `id` sırasıyla kopyalanır.
4. Eski tetikleyiciler ve tablo silinir, yeni tablo `alarmlar` olarak adlandırılır, `idx_alarmlar_ip` kurulur,
   AUTOINCREMENT sayacı (`sqlite_sequence`) eskisinden küçükse eski değere çekilir (silinmiş kimlik yeniden
   kullanılmaz).
5. Kayıt sayısı öncesiyle karşılaştırılır; farklıysa hata. Commit.
6. Tetikleyiciler (`alarmlar_silinemez`, `alarmlar_degistirilemez`) `hazirla`'nın normal akışında yeniden kurulur.

Yarıda kesilme: 2-5 tek işlemdir. Bir adım hata verirse ya da süreç ölürse SQLite işlemi geri alır; eski tablo,
tetikleyicileri ve kayıtları olduğu gibi kalır, sonraki açılış göçü baştan dener. Yedek, işlemin dışındaki son
güvencedir.

Tetikleyicilerin göç sırasında kısa süre yok olması: aynı işlemin içinde, yazma kilidi altında; başka bağlantı
o arada yazamaz ve geri almada tetikleyiciler de geri gelir.

## Testler (`storage.rs`)

- Aynı saniye/IP/tür, farklı açıklama → iki kayıt, zincir sağlam.
- Aynı alarm iki kez → tek kayıt.
- Eski anahtarlı, tetikleyicili, 3 kayıtlı dosya: göç sonrası bütün satırlar (id, hash'ler, durum, kaydedilme)
  birebir aynı, `son_kayit` aynı, tetikleyiciler çalışıyor, yeni anahtar etkin, `--dogrula` SAĞLAM, yedek
  eski satırları taşıyor; ikinci açılış yeniden göç etmiyor ve yeni yedek almıyor.
- Göç eski tablo silindikten sonra hatayla kesilince: satırlar ve şema (tablo, indeks, tetikleyiciler) göç
  öncesiyle aynı; sonraki açılış göçü tamamlıyor.
