# SOC aracına giden yol: ilerleme listesi

Tarih: 2026-11-30 (2. sürüm: harici görüşle birleştirildi). Durum: **taslak, birlikte planlanacak.**
Hedef: guard'ı profesyonel olmasa da ona yakın bir SOC aracına dönüştürmek. Kullanıcı: **1-3 kişilik, kendi
sitesini ve sunucusunu izleyen bir ekip.** Ne ve neden: [soc-yol-haritasi.md](soc-yol-haritasi.md). Bu belge
**hangi sırayla ve nasıl** sorusunu cevaplar.

## 2. sürümde ne değişti

| Değişiklik | Neden |
|---|---|
| Alarmdan dayanak olaylara geçiş ilk pilota alındı (önceden Aşama 6) | Analistin ilk sorusu "bu alarm neden çıktı?"; panelin ilk sürümü cevaplayabilmeli |
| Uygulamanın JSON logu ve ikinci site entegrasyonu SSH'tan önce | "Rust koduna dokunmadan yeni uygulama bağlanabiliyor mu?" ürünün ilk gerçek sınavı |
| Öncelik başta yalnızca seviye ve yaş | Önceki planda öncelik puanı Aşama 9'daki varlık kritikliğine bağlıydı (bağımlılık hatası) |
| Kaynak sağlığında "son olay" ve "son başarılı okuma" ayrı | Sessiz kaynak ile okunamayan kaynak farklı müdahale ister |
| Ortak IP bir ilişki **ipucu**, birleştirme sebebi değil | Ölçümde ayrı saldırıların aynı IP'yi paylaşması zinciri karıştırdı; NAT aynı etkiyi yapar |
| Vaka kanıtı ham kayıttan ayrı ve daha uzun saklanır; sırlar ilk yazımdan önce ayıklanır | Ham kayıt silinince açık vakanın dayanağı kaybolmasın; parola/token depoya hiç girmesin |
| Her yeni kural, uyması ve uymaması gereken örneklerle gelir | Kural kalitesi baştan ölçülebilir olsun |
| İlk pilot, tek bir uçtan uca senaryoyla bitmiş sayılır | Entegrasyon, tespit, ekip çalışması ve veri tutarlılığı tek seferde sınanır |

## A. Nasıl ilerleyeceğiz (ilkeler)

1. **Önce temel, sonra görünür.** Ortak veri modeli olmadan kurulan ekranlar sonra yeniden yazılır. Ama her adım
   çalışan, gösterilebilir bir şeyle biter.
2. **Dikey dilim.** Her adım uçtan uca: kaynak → tespit → alarm → panel → ölçüm. Yarım altyapı bırakılmaz.
3. **Analistin sorusu önce.** Bir ekran ancak analistin bir sorusunu cevaplıyorsa eklenir; menü öğeleri ilgili
   işlem çalışınca gelir.
4. **Mevcut disiplin aynen sürer.** Tasarım belgesi → önce başarısız test → uygulama → `kontrol.ps1` → ölçüm →
   commit. Ölçmeden iddia yok. "Sormadan yapma" listesi geçerli.
5. **Küçük ama doğru.** Dar ama sağlam sürüm, geniş ama kırık sürümden iyidir.
6. **Kararlar önce alınır.** Bir adımı bekleten karar, o adıma girmeden konuşulur.

## B. Pilot 1: uçtan uca ilk SOC senaryosu

### Pilotun bitti ölçütü (kabul senaryosu)

1. Bir site sahibi kendi uygulamasının giriş olaylarını (JSON log) **yalnızca ayarla** guard'a bağlar.
2. Aynı hesapta art arda başarısız girişlerden sonra başarılı bir giriş olur; guard alarm üretir.
3. Analist A alarmı panelde görür, **dayanak kayıtları** (alarmı üreten olaylar ve aynı hesabın son kayıtları)
   açar, vakayı üstlenir, not bırakır.
4. Analist B notu okur, incelemeyi devralır, sonucu **gerekçesiyle** kapatır.
5. Analist rolü kural/ayar değiştirmeye çalışırsa sunucu reddeder. Vakayı kimin açıp kapattığı denetim kaydında
   görünür.
6. Guard yeniden başlatılıp aynı kayıtları okuduğunda **ikinci alarm oluşmaz**.
7. Negatif örnek: aynı şirket ağından (aynı IP) gelen iki ayrı hesap tek kişi ya da tek vaka sayılmaz.
8. İkinci, bağımsız bir örnek uygulama **guard'ın Rust koduna dokunmadan** yalnızca alan eşleme dosyasıyla bağlanır.

### Adımlar

Büyüklük: **S** birkaç saat, **M** bir-iki oturum, **L** birkaç oturum.

**P1.0 Kararlar ve sözlük (S)**
- K1, K2, K6 kararları (aşağıda D bölümü); sır ayıklama listesi ve sınırı.
- Olay sözlüğü (`docs/olay-sozlugu.md`): kategori, eylem, sonuç değerleri; OWASP Logging Vocabulary'den
  uyarlanır (`authn_login_fail`, `authn_login_success`, `authz_fail`...).
- Teknik borç notu: `chrono`, panel.js, SQLite sınırları.

**P1.1 Ortak veri modeli ve kanıt (L)**
- Tasarım: ortak olay şeması (ECS alt kümesi mi OCSF mi, gerekçeli), alan adları, Sigma alan eşlemesi.
- `OlayKaydi`; web logu, site DB ve TLS bu tipe çevrilir, dedektörler davranış değiştirmez.
  Kabul: 5 tohum değerlendirme çıktısı bayt bayt aynı.
- Ham olay deposu: ayrı SQLite dosyası, gün bölümleri, "30 gün ya da 2 GB, hangisine önce ulaşılırsa", indeksli
  alanlar; **sırlar yazımdan önce ayıklanır**.
- Zengin alarm: seviye, varlıklar (IP, kullanıcı, makine), ATT&CK tekniği, kural kimliği, parmak izi ve
  **dayanak olay kimlikleri** (toplu alarmlarda sınırlı sayıda, ör. son 50; toplam sayı ayrıca).
- Denetim kaydında zincir sürümü: eski kayıtlar eski biçimle doğrulanır; gerçek `olaylar.db` için yedekli göç ve
  geri dönüş testi.
- **İlk kabul kriteri: mevcut bir alarmdan onu üreten olaylara ulaşılabiliyor.**

**P1.2 Uygulama entegrasyonu (M)**
- Genel JSON-lines kaynağı (canlı takip, sınırlı satır) + alan eşleme dosyası (JSON ya da YAML, doğrulanır).
- `portfoy-demo`'ya OWASP vocabulary ile JSON güvenlik logu (giriş başarılı/başarısız, yetki reddi, şifre
  değişikliği, oturum).
- İkinci bağımsız örnek uygulama (farklı alan adlarıyla JSON log üreten küçük bir test uygulaması ya da sabit
  örnek dosya); yalnızca eşleme dosyasıyla bağlanır. Kabul: Rust kodunda değişiklik yok.

**P1.3 Hesap tabanlı tespit (M)**
- JSON kaynağında "aynı hesapta başarısızlar sonrası başarılı giriş" kuralı (mevcut `hesap_riski` etkeniyle
  uyumlu). Kural, uyması ve uymaması gereken örnek olaylarla gelir.
- Korelasyon: kullanıcı/hesap üzerinden bağlama; ortak IP yalnızca "ilişkili olabilir" ipucu.
- Yeniden başlatma testi: aynı kayıtlar tekrar okununca alarm tekrar üretilmez (7.5 tekrar anahtarı genişletilir).
- NAT negatif testi.

**P1.4 Kaynak sağlığı (S-M)**
- Kaynak başına: son olay zamanı, son başarılı okuma zamanı, son hata (ör. izin), olay/sn, ayrıştırma hatası.
- Uyarılar ayrı: "beklenen sürede olay yok" ve "kaynak okunamıyor".
- Test: dosya silinip/yetkisi kaldırılıp geri geldiğinde okuma kaldığı yerden sürer.

**P1.5 Kullanıcılar ve roller (M)**
- Analist ve yönetici. İlk yönetici kurulumda yerelden (CLI komutu, şifre terminalde bir kez).
- Yetki denetimi sunucu tarafında: ayar/kural değişikliği yalnızca yönetici.
- Analist eylemleri denetim kaydında (kim, ne zaman, hangi alarm/vaka, ne yaptı).

**P1.6 Panel: ilk SOC ekranları (L)**
- panel.js modüllere bölünür (derleme adımı yok).
- Alarm kuyruğu: seviye ve yaşa göre sıralı, üstlenilmemiş olanlar önce.
- Alarm ayrıntısı: kural ve kanıt, dayanak olaylar, aynı hesabın/IP'nin son kayıtları (dar, ilgili sorgu; kapsamlı
  arama sonra).
- Vaka: oluştur/alarm ekle, üstlen, not, devret, gerekçeyle kapat (çözüldü / yanlış pozitif); durum geçmişi.
- Kaynak sağlığı ekranı; ham depoda gerçekte kaç günlük kayıt kaldığı.
- Menüde yalnızca çalışan ekranlar.

**P1.7 Pilot senaryosu ve ölçüm (S-M)**
- Kabul senaryosu (yukarıda 1-8) otomatik test olarak (uçtan uca, geçici dizinde) ve elle demo olarak.
- Ölçüm: hesap tabanlı kuralın 5 tohum değerlendirmesi (üreteçte uygulama JSON senaryoları), ham depo boyutu/gün,
  hız etkisi.

## C. Pilot 1'den sonra

Kullanıcı kararı (2026-12-11): Pilot 1'den hemen sonra **Faz 9 SDK** gelir (guard'ın başka projelere paket olarak gömülmesi; kapsam `YOL_HARITASI.md`'de). Aşağıdaki aşamalar ondan sonra gelir; faz numaraları bir kaydı (Faz 10-15).

| Sıra | Aşama | İçerik | Büyüklük |
|---|---|---|---|
| 2 | Linux `auth.log` | SSH kaba kuvvet, başarısızlar sonrası giriş, sudo, yeni kullanıcı; üreteç senaryoları | M |
| 3 | Triage geliştirme | Toplu işlem, süreli bastırma (gerekçeli, denetimli), MTTA/MTTR, kural başına yanlış pozitif oranı, genel bakış ekranı | M |
| 4 | Araştırma ve tehdit avı | Kapsamlı ham olay araması, zaman histogramı, pivot, varlık sayfası, kayıtlı aramalar | L |
| 5 | Tespit mühendisliği | Sigma'yı yeni kaynaklara genişletme, kurallar ekranı, ATT&CK kapsama haritası, tuzak hesap/uç nokta, SigmaHQ uyum ölçümü (K4) | M-L |
| 6 | Lab ve ağ | Linux VM, nginx, Suricata/Zeek çıktısı, gerçek araçlarla doğrulama (K3) | L |
| 7 | İstihbarat ve varlık | IoC listeleri, envanter ve kritiklik (önceliğe katkı burada), GeoIP ve KEV (K4) | M |
| 8 | Müdahale ve rapor | Playbook'lar, engelleme önerisi (çalıştırılmaz), raporlar, dışa iletme (K5) | M |
| 9 | Sonra | Windows olayları, syslog alıcısı (K5), dosya bütünlüğü, çok makineli toplayıcı, paket yakalama | |

## D. Karar noktaları

| No | Karar | Öneri | Bekleten adım |
|---|---|---|---|
| K1 | Ham olay saklama | **Kabul edildi:** Yalnızca yerelde, maskesiz IP; 30 gün ya da 2 GB (hangisine önce ulaşılırsa); panelde kalan gün sayısı; silme yalnızca süre/boyutla ya da yönetici | P1.1 |
| K1a | Vaka kanıtı | **Kabul edildi:** izin verilen alanlar ayrı tabloda, kapanıştan itibaren 1 yıl, ayarla değiştirilebilir; "ham kayıt silindikten sonra kanıt açılabilir" testiyle | P1.1 |
| K1b | Sır ayıklama | **Kabul edildi (iki katman):** gösterimde (alarm, liste, bildirim, CLI, alarm ayrıntısı, vaka) mevcut tam maskeleme korunur; ham depo ve kanıtta izin listesi + sır adlı parametre + token benzeri değer maskesi; parola ve özeti hiçbir loga yazılmaz. Kalan risk: sıradan adlı parametredeki kısa sır ham depoda kalabilir (belgelenir) | P1.1 |
| K2 | Panel teknolojisi | **Kabul edildi:** Mevcut JS modüllere bölünür; derleme adımı ve yeni bağımlılık yok | P1.6 |
| K3 | Lab ortamı | Tek Linux VM; kurulumu kullanıcı yapar, adımlar yazılır | Aşama 6 |
| K4 | Dış kaynak indirme (SigmaHQ, GeoIP, KEV) | Her biri ayrı onay; projeye kopyalanmaz | Aşama 5, 7 |
| K5 | Ağdan dinleme / dışa iletme | Sonraya; ilk sürüm yalnızca 127.0.0.1 | Aşama 8, 9 |
| K6 | Roller | **Kabul edildi:** Analist ve yönetici; ilk yönetici kurulumda yerelden | P1.5 |

## E. Riskler ve teknik borç

- **Denetim zinciri biçim değişikliği (P1.1):** en riskli adım; gerçek veritabanında göç. Yedek, sürümlü
  doğrulama ve geri dönüş testi şart.
- **Ham olay deposu büyümesi:** SQLite'ta arama yavaşlayabilir; ölçülerek ilerlenir.
- **Sır ayıklamanın eksik kalması:** bilinmeyen alan adında duran sır yakalanmaz; liste ayarla genişletilebilir
  olmalı, test edilmeli.
- **panel.js büyümesi:** P1.6'da modüllere bölünmezse bakım zorlaşır.
- **`chrono` bakımsız (RUSTSEC-2026-0543):** şema işiyle birlikte değerlendirilebilir, ayrı karar.
- **Pilotun büyüklüğü:** P1.0-P1.7 birkaç oturum sürer; her adım kendi testiyle ayrı commit, kapsam kayması
  sonraki aşamaya yazılır.
- **Sentetik ölçüm sınırı:** gerçek trafiğe en yakın doğrulama Aşama 6'daki lab.

## F. Sıradaki adım

P1.0 kararları alındı (2026-11-30). Pilot 1 görevleri [GOREVLER_FAZ8.md](../GOREVLER_FAZ8.md)'de: 8A-8E, 22 görev,
11 maddelik kabul senaryosu (hesap kimliği uygulamaya bağlı, yeniden başlatmada yarım kalan tespit, ikinci
uygulamanın canlı demosu, sahte sır testi, ham kayıt silindikten sonra vaka kanıtı eklendi). İlk teslim (8A sonu):
"mevcut bir alarmdan onu üreten olaylara ulaşılabiliyor." Olay sözlüğü 8.1'in parçası.
