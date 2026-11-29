# Tasarım: Sigma alt kümesi (Faz 5.4)

## Amaç

[Sigma](https://github.com/SigmaHQ/sigma-specification) kurallarının (YAML) web sunucusu loglarına uygulanabilen
küçük bir alt kümesini guard'ın içinde, derlemeden yorumlamak. Hedef "Sigma uyumlu ürün" değil: basit
`selection` + `condition` kurallarını doğru çalıştırmak ve desteklenmeyen her şeyi **sessizce yok saymak yerine
açıkça reddetmek**.

Başvuru: Sigma kural şartnamesi v2.1.0 ve taksonomi eki v2.1.0 (2026-11-29'da okundu; şartname kamu malı).

## Kararlar

| Karar | Seçim | Gerekçe |
|---|---|---|
| YAML okuyucu | `yaml-rust2` (saf Rust) | `serde_yaml` bakımsız (RUSTSEC-2024-0320); `cargo audit`/`cargo deny` temiz. Sigma'nın `detection` bölümü dinamik anahtarlar taşıdığı için serde şemasından çok YAML ağacı uygun. |
| Takma ad (alias, `*a`) | **Reddedilir**, ayrıştırmadan önce olay akışında | `yaml-rust2` takma adı kopyalayarak açar: iç içe takma adlarla küçük dosya dev ağaca dönüşebilir ("billion laughs"). Sigma kurallarında takma ad kullanılmaz. |
| Sınırlar | Dosya ≤ 256 KiB, dizinde ≤ 200 kural dosyası, iç içelik ≤ 16, koşul ≤ 2000 karakter ve ≤ 64 parantez derinliği, YAML olay sayısı ≤ 50 000 | Kural dosyası güvenilir kişiden gelir ama hata ya da ele geçirilmiş dizin servisi durdurmamalı. |
| Desteklenmeyen öğe | Kuralın tamamı **reddedilir**, nedeniyle | Yarım anlaşılan kural ya hiç eşleşmez (sahte güven) ya da fazla eşleşir. |
| Eşleşme yeri | Log'da yazıldığı haliyle (URL çözümü yok) | Sigma arka uçları da logdaki değeri karşılaştırır. Yerleşik `injection` dedektörü çözülmüş yola bakar; Sigma kuralı bakmaz (belgelenmiş fark). |
| Varsayılan | Kapalı (`sigma.aktif = false`, kural dizini boş) | Mevcut davranış ve ölçümler değişmez. |
| Alarm türü | `sigma`, açıklamada kural başlığı ve seviyesi | Kural başına ayrı tür üretmek alarm türü listesini kural dosyasına bağlardı. |
| Tekrar | Aynı (kural, kaynak) için `tekrar_sn` (varsayılan 600) içinde bir alarm; izlenen çift sayısı ≤ 100 000 | Kural her istekte eşleşebilir (ör. araç user-agent'ı). |

## Desteklenen alt küme

**Kural alanları:** `title` (zorunlu), `id`, `level`, `logsource` (zorunlu, `category: webserver`; `product` /
`service` yok sayılır), `detection` (zorunlu). Diğer üst düzey alanlar (`description`, `tags`, `references`,
`falsepositives`...) okunmaz, hata da vermez.

**Alanlar** (taksonomi `webserver` adları; guard'ın ayrıştırdığı combined log satırından):

| Sigma alanı | Guard'daki karşılığı |
|---|---|
| `c-ip` | İstemci IP'si |
| `cs-method` | HTTP metodu |
| `cs-uri-stem` | Yolun `?` öncesi |
| `cs-uri-query` | `?` sonrası (soru işareti hariç); yoksa boş |
| `c-uri` | Yol + sorgu (taksonomide `proxy` altında, ama Sigma belgelerindeki web örnekleri kullanıyor) |
| `sc-status` | Durum kodu (metin olarak karşılaştırılır: `404` ile `'404'` aynı) |
| `cs-user-agent`, `c-useragent` | User-agent (ikincisi `proxy` adı, kolaylık için) |

Taksonomideki diğer alanlar (`cs-referer`, `cs-host`, `cs-cookie`, `sc-bytes`, `cs-username`...) combined log
ayrıştırıcısında yok: bu alanları kullanan kural reddedilir.

**Arama (search identifier):** alan → değer haritası (alanlar VE), harita listesi (VEYA). Değer: metin, sayı ya da
bunların listesi (VEYA; `|all` ile VE). `null`, iç içe harita, alansız anahtar kelime listesi reddedilir.

**Değer eşleşmesi:** büyük/küçük harf duyarsız (şartname: "All values are treated as case-insensitive strings");
`*` ve `?` joker karakter, `\*` `\?` `\\` kaçışları şartnamedeki gibi.

**Değiştiriciler:** `contains`, `startswith`, `endswith`, `all`, `cased`, `re` (+ `re|i`, `re|m`, `re|s`; regex
şartnameye göre büyük/küçük harf duyarlı, `regex` crate'i doğrusal zamanlı ve boyut sınırlı). Diğerleri (`base64`,
`base64offset`, `utf16*`, `wide`, `windash`, `cidr`, `exists`, `expand`, `fieldref`, `gt/gte/lt/lte`) reddedilir.

**Koşul:** `and`, `or`, `not`, parantez; `1 of <desen>`, `all of <desen>`, `1 of them`, `all of them` (`them`, `_`
ile başlamayanlar); desende `*`. Öncelik şartnamedeki gibi: `or` < `and` < `not` < `x of` < parantez. Koşul listesi
VEYA ile bağlanır. Boru (`| count() ...`), `near`, korelasyon kuralları ve çok belgeli (`---`) dosyalar reddedilir.

## Arayüz

- `ayarlar.json`: `"sigma": { "aktif": true, "kural_dizini": "kurallar/sigma", "tekrar_sn": 600 }`. Geçersiz kural
  dizini ayar doğrulamasında hata verir (panelden kaydedilmez).
- `portfoy-guard --sigma-kontrol DIZIN`: her dosya için "yüklendi" ya da "reddedildi: neden"; hiçbir şeyi izlemez.
- Örnek kurallar `kurallar/sigma/` altında (bu proje için yazıldı; SigmaHQ kuralları kopyalanmadı, onların lisansı
  DRL 1.1).
- `--degerlendir` raporu Sigma alarmı varsa ayrı bir bölüm basar (kural başına alarm, saldırı satırı oranı).

## Bilinen farklar ve sınırlar

- Korelasyon (5.3) `sigma` alarmlarını bir aşamaya bağlamaz (kuralın ATT&CK etiketleri okunmuyor).
- Eşleşme yalnızca log alanlarında; istek gövdesi yok (nginx logunda yok).
- Joker eşleşme segment tabanlı (açgözlü, en soldaki eşleşme); `*` ile ayrılmış her parça sabit uzunluklu
  olduğundan sonuç tam joker eşleşmesiyle aynıdır ve süre satır uzunluğu × desen uzunluğuyla sınırlıdır.

## Ölçülen maliyet

4 örnek kural (≈ 30 değer), tohum 42 Faz 1 verisi, 1 M satır, release, iki ölçüm: uçtan uca (kanalsız)
~310 000 → ~214 000 satır/sn (≈ +1,4 µs/satır). Satır başına alan dönüşümlerini kurallar arasında paylaşan önbellek
yalnızca ~%3 kazandırdı; maliyet çoğunlukla desen sayısında. Ayrıntı: [olcumler.md](olcumler.md).
