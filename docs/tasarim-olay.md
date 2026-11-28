# Ortak olay tipi ve kaynaklar (Faz 4.1)

## Problem

Bugün iki ayrı boru hattı var:

- **Log:** `takip`/dosya → `Isleyici::satir_isle` → `Dedektor::isle(&LogKaydi)` (6 dedektör) → kanallar.
- **Hesap:** `servis::HesapIzleyici` site DB'sini okur, **kendi içindeki** `HesapRiskAnalizcisi`'ne verir,
  alarmı `Isleyici::hesap_alarmi` ile kanallara iter.

Yeni bir kaynak (ör. TLS denetçisi, Faz 4.2) eklemek için üçüncü bir özel yol yazmak gerekirdi; beyaz liste,
sayaçlar, ayar uygulama her yolda ayrı ayrı tekrarlanırdı.

## Tasarım

```rust
/// Bir gözlem. Referans taşır: olay kopyalanmaz (log satırı başına ek maliyet yok).
pub enum Olay<'a> {
    Log(&'a LogKaydi),      // L7 (HTTP) erişim logu
    Hesap(&'a HesapOlayi),  // uygulama olayı: giriş, şifre değişikliği, işlem (site DB)
    Tls(&'a TlsGozlemi),    // L6: sertifika / protokol gözlemi (4.2'de eklenir)
}
impl Olay<'_> { fn katman(&self) -> Katman; fn zaman(&self) -> DateTime<FixedOffset>; fn tur_adi(&self) -> &str }

/// Olayları üreten her şey. Sahipli olay döner (kaynak kendi belleğinden verir).
pub trait Kaynak {
    fn ad(&self) -> &'static str;
    fn oku(&mut self) -> Result<Vec<SahipliOlay>, String>;
}

/// Olay işleyen dedektör.
pub trait OlayDedektoru {
    fn dedektor_adi(&self) -> &'static str;
    fn isle_olay(&mut self, olay: &Olay) -> Option<Alarm>;
    fn acikla_olay(&self, olay: &Olay) -> Vec<String> { Vec::new() }
}

/// Geriye dönük uyum: her eski log dedektörü otomatik olarak bir olay dedektörüdür.
impl<T: Dedektor> OlayDedektoru for T { /* Olay::Log(k) => self.isle(k), diğerleri => None */ }
```

`Dedektor` trait'i **değişmiyor**: 6 log dedektörünün kodu ve testleri olduğu gibi kalıyor. Adaptör
(blanket impl) onları olay dedektörüne çeviriyor. Metot adları farklı (`dedektor_adi`, `isle_olay`) ki iki
trait'i birden uygulayan tiplerde çağrı belirsizliği olmasın.

`Isleyici`:
- `olay_isle(&Olay, ogren: bool)`: tek giriş noktası. Beyaz liste (log satırı kuralları önce; diğer olaylarda
  alarmın IP'si), dedektörler, sayaçlar, kanallar. `ogren = true`: dedektörler durumunu günceller ama alarm
  gönderilmez (geçmişi sessiz öğrenme).
- `satir_isle(&str)` → parse → `olay_isle(&Olay::Log)`.
- `kaynaktan_isle(&mut dyn Kaynak, ogren)`: bir kaynağın bütün yeni olaylarını işler.
- Dedektör listesi ayar "anahtarıyla" tutulur (ilgili ayar bölümünün JSON'u). `ayarlari_uygula` yalnızca
  anahtarı **değişen** dedektörü yeniden kurar; diğerlerinin hafızası (brute force sayaçları, popülasyon baz
  çizgisi, hesap profilleri) korunur. Önceki davranış: her ayar değişikliğinde hepsi sıfırlanıyordu.

Hesap: `HesapRiskAnalizcisi` `OlayDedektoru`'nu doğrudan uygular (yalnızca `Olay::Hesap`), işleyicinin
listesine girer. `servis::HesapIzleyici` → `SiteDbKaynagi` (`Kaynak`): yalnızca okur, analiz etmez.
Hesap dedektörünün anahtarı `hesap` ayarları + site DB yolunu içerir: DB değişince profil sıfırlanır ve
servis geçmişi yeniden sessizce öğretir (önceki davranışla aynı).

## Katmanlar

`Katman { L4, L5, L6, L7 }`. Bugün: Log → L7, Hesap → L7 (uygulama), Tls → L6. Oturum dedektörü L5 sinyali
log içinden okur (olay L7 ama dedektörün katmanı L5; tespit kataloğunda dedektör bazında yazılacak).

## Geriye dönük uyum ve sınırlar

- Mevcut bütün testler değişmeden geçmeli (istisna: `hesap_alarmi`'ni doğrudan çağıran tek işleyici testi,
  aynı davranışı olay yoluyla test edecek şekilde yeniden yazılır).
- **Yeni bir kaynak** (var olan olay türünden) eklemek: yalnızca `Kaynak` yazmak yeter (test örneği:
  `olay::testler::yeni_kaynak_yalnizca_kaynak_yazarak_eklenir`).
- **Yeni bir olay türü** eklemek enum'a varyant eklemeyi gerektirir (bilinçli: derleyici bütün `match`'leri
  gösterir). 4.2'de `Tls` bu yolla eklenecek.
- Olaylar arası korelasyon (aynı IP'nin log + hesap olayları) bu adımın kapsamı dışında (Faz 5.3).
