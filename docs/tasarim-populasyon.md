# Popülasyon dedektörü tasarımı (Faz 1.3)

## Problem

Mevcut brute force dedektörü **IP başına** sayar (varsayılan 60 sn'de 5 başarısız). Dağıtık credential
stuffing her IP'den 1-2 deneme yapar; password spraying denemeleri birkaç IP'ye bölüp saatlere yayar.
1.2 baseline'ında (`docs/olcumler.md`) per-IP kurallar sentetik veride 10 stuffing ve 10 spray bölümünün
**hiçbirini** yakalamadı; demo sitedeki simülasyon sonucu da aynı tabloda.

Çözüm: tek tek IP'lere değil, giriş ucunun **toplam** davranışına bakmak.

## Veri kaynağı kararı

| Seçenek | Artı | Eksi |
|---|---|---|
| Erişim logu (POST giriş yolu + durum kodu) | Her sitede var, gerçek zamanlı, mevcut boru hattına (`Dedektor`) oturur | Kullanıcı adı yok |
| `giris_denemeleri` tablosu (site_db) | Kullanıcı adı var: bilinmeyen ad oranı, farklı hesap sayısı | Siteye özel şema; 5 sn'lik yoklama; hesap analizcisi ayrı yoldan çalışıyor |

**Karar: erişim logu.** Gerekçe: dedektör nginx loglu herhangi bir siteye taşınabilsin ve mevcut
`Dedektor` trait'ine dokunmadan eklensin. Kullanıcı adı sinyalleri (bilinmeyen ad oranı, hesap başına
deneme) güçlü ama siteye özel; Faz 4.1'deki ortak olay tipiyle (log + site_db aynı akışta) eklenecek.
**Bilinen sonuç:** kullanıcı adı olmadan düşük hızlı spraying ile "birkaç kullanıcının şifresini
unutması" logda neredeyse aynı görünür (aşağıda "Kapsam").

Giriş isteği: yöntem POST ve sorgusuz yol `giris_yollari` listesinde (varsayılan `/api/login`, `/giris`,
`/login`). Başarısız: 401/403. Başarılı: 200/302/303.

## Sinyaller

Kayan pencere `W` (varsayılan 10 dk, log zamanı). Pencere içindeki her başarısız giriş için (zaman, IP,
UA, IP yeni mi) tutulur; sayaçlar ekleme/çıkarmada artımlı güncellenir.

1. **Başarısız giriş sayısı `F`** (revizyon: her IP en fazla 2 deneme sayılır) ve **kayan baz çizgisi**:
   dakikalık başarısız sayısının üstel hareketli ortalaması `μ` ve varyansı `σ²` (revizyon: α = 0.01). Pencere beklentisi `μ_W = W·μ`,
   sapma `σ_W = √W·σ` (dakikalar bağımsız varsayımı; en az 1). **Zehirlenmeye karşı:** alarm durumundaki
   dakikalar baz çizgisine katılmaz. İlk 60 dk (ısınma) yalnızca mutlak eşikler geçerli.
2. **Farklı IP sayısı `D`**: pencerede başarısız girişi olan farklı IP.
3. **Yeni IP oranı**: başarısız denemesi sırasında, guard'ın o IP'yi **en az 10 dk önceden** tanımadığı
   IP'lerin oranı. Gerçek kullanıcı genelde siteyi gezerken giriş yapar; stuffing botu doğrudan POST atar.
   "10 dk önceden" şartı, saldırganın her IP'den bir GET atarak "tanınmış" görünmesini pahalılaştırır.
4. **Başarı oranı** (revizyon: yalnızca yeni IP'ler): pencerede yeni IP'lerin başarılı / (başarılı +
   başarısız) girişi. Stuffing'de ~0.
5. **User-Agent yoğunluğu** (kanıt, karar dışı): pencerede başarısız girişlerin en sık UA'sı ve payı.

## Karar kuralı

`dagitik_giris` alarmı, aşağıdakilerin HEPSİ sağlanınca:

- `F ≥ min_basarisiz` (varsayılan 20 / 10 dk)
- `D ≥ min_ip` (varsayılan 10): tek IP baskınsa bu brute force'un işi
- ısınma bittiyse `F > μ_W + k·σ_W` (varsayılan k = 4)
- yeni IP oranı `≥ min_yeni_ip_orani` (varsayılan 0.5)
- başarı oranı `≤ en_fazla_basari_orani` (varsayılan 0.2)

Ek kural, **yavaş tek-IP denemesi** (spraying'in görünür kısmı): bir IP `yavas_pencere` (30 dk) içinde
`yavas_esik` (10) ya da daha fazla başarısız deneme yaptıysa ve bu sürede o IP'den başarılı giriş yoksa,
aynı türde alarm (açıklamada "yavaş tek-IP"). Brute force'un 60 sn'lik penceresinin kaçırdığı
düşük hızlı, ısrarlı denemeyi yakalar.

**Tekrar bastırma:** dağıtık alarmdan sonra `tekrar_dk` (30) boyunca yeni alarm yok; ancak `D` son
alarmdakinin 2 katına çıkarsa "kampanya büyüyor" alarmı. Yavaş kural IP başına `tekrar_dk`.

**Alarm içeriği (kanıt):** `F`, beklenen üst sınır, `D`, yeni IP oranı, başarı oranı, en sık UA ve payı
(`guvenli_ozet`), ilk 5 IP. `ip` alanı dağıtık alarmda `"dağıtık"` (tek bir kaynak yok), yavaş kuralda IP.

## Bellek sınırları (saldırgan şişiremesin)

| Yapı | Sınır | Taşınca |
|---|---|---|
| Pencere olayları | `MAKS_PENCERE_OLAYI` = 20 000 | En eski düşer (F ve D alt tahmin edilir; zaten eşiklerin çok üstü) |
| Pencere IP / UA sayaçları | olaylarla birlikte silinir | - |
| Bilinen IP'ler (ilk görülme, son görülme) | `MAKS_BILINEN_IP` = 200 000 | 1 000 satırda bir son görülmesi 7 günden eski olanlar silinir; hâlâ doluysa yeni IP eklenmez (o IP "yeni" sayılır: alarm yönünde yanlılık, belgelendi) |
| Yavaş kural (IP -> 30 dk'lık başarısız zamanları) | IP başına 64, toplam 50 000 IP | Pencere dışı silinir; dolu ise yeni IP izlenmez |

Testte binlerce sahte IP ile yapıların sınırda kaldığı doğrulanacak.

## Yanlış pozitif senaryoları

| Senaryo | Neden ayrılır |
|---|---|
| Toplu şifre unutma (politika değişikliği sonrası birçok gerçek kullanıcı) | Kullanıcılar siteyi önceden gezmiş: yeni IP oranı düşük; çoğu sonunda başarılı: başarı oranı yüksek |
| Kampanya / yoğun trafik (birçok yeni ziyaretçi giriş yapıyor) | Yeni IP'ler ama başarı oranı yüksek; başarısız sayısı baz çizgiye oranla sınırlı |
| Mobil ağ / CGNAT (aynı IP'de çok kullanıcı) | Tek IP baskın: `D` düşük → dağıtık kural tetiklenmez (brute force'un alanı) |
| Arama motoru botu | Giriş ucuna POST atmaz |
| Normal gün içi dalga | Baz çizgi kayıyor; mutlak alt sınır (20/10 dk) gece-gündüz farkını tolere eder |

Kalan risk: yeni bir sitenin ilk saatleri (baz çizgi yok) ve gerçekten kötü bir gün (ör. giriş sayfası
bozuk, herkes 401 alıyor). İkincisinde alarm aslında yararlı bir uyarı.

## Kapsam

- **Stuffing:** hedef. Beklenen: yakalanır.
- **Spraying:** kısmi. Yüksek hızlı spraying hem toplam hızı hem yavaş tek-IP kuralını tetikler;
  çok düşük hızlı (ör. 6 IP'den 90 dk'ya yayılmış 40 deneme) logda gün içi normal 401 gürültüsünden ayırt
  edilemez. Bu bilinçli kapsam dışıdır; kullanıcı adı sinyali (Faz 4.1) gerektirir. Ölçüm (1.6) hangi
  bölümlerin kaçtığını gösterecek.

## Revizyonlar (uygulama sırasında ölçümle bulunan kusurlar)

İlk tasarım sentetik veride (tohum 42) ölçülünce dört kusur çıktı. Her biri önce kırmızı testle
yakalandı, sonra düzeltildi (`docs/gunluk.md` 1.4). Yukarıdaki metin ilk hali; geçerli kurallar şunlar:

| Kusur | Belirti | Düzeltme |
|---|---|---|
| Başarı oranı bütün girişler üzerinden | Gündüz bilinen kullanıcıların yüzlerce başarılı girişi oranı ~%58'e çıkarıyor, stuffing yalnızca gece yakalanıyordu (2/10) | Başarı oranı yalnızca **yeni IP'lerin** girişleri üzerinden |
| Tek IP'nin çok denemesi `F`'yi şişiriyor | Brute force (1 IP, 16 deneme) + 9 normal hata = "dağıtık" alarm | `F` = her IP **en fazla 2** deneme sayılarak toplam; yeni oranı **IP başına** |
| Baz çizgi zehirlenmesi | Süren kampanya alarmdan 10 dk sonra öğrenilmeye başlıyor; ortalama 2.0 → 3.2/dk, üst sınır 56 → 70, kampanya susuyor | Öğrenme yalnızca **sakin** dakikalarda: alarm penceresi dışı VE pencere bileşimi şüpheli değil (eşik, IP sayısı, yeni oranı, başarı oranı). Ek olarak α = 0.01 ve ısınmadan sonra `μ + 3σ` ile kırpma |
| "Kampanya büyüyor" alarm yağmuru | IP sayısı 10 → 20 → 40 iken her iki katında alarm | Tekrar penceresi başına **en fazla bir** "büyüyor" bildirimi; pencere dolunca kampanya sürüyorsa yeniden bildirim (kasıtlı) |

Ölçüm yöntemi de düzeltildi: tek kaynağı olmayan (`ip = "dağıtık"`) alarm, onu tetikleyen satıra göre değil
**zamana göre** bölümle eşlenir (alarm, kampanya sürerken gelen bir normal 401 ile tetiklenebilir).

## Arayüz

- `src/detectors/populasyon.rs`, `Dedektor` trait'i (değişiklik yok).
- Ayarlar `ayarlar.json` → `populasyon` bölümü (1.5); panel ve Telegram tür filtresine `dagitik_giris`.
