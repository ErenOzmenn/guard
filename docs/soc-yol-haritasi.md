# SOC yol haritası: guard'ı bir blue team aracına dönüştürmek

Tarih: 2026-11-30. Durum: **plan** (onay bekliyor). Faz 0-7 ve 5.3/5.4 tamamlandıktan sonra yazıldı.

## 1. Amaç ve kapsam

Hedef: guard'ı, **küçük bir ekibin kendi sitesini, uygulamasını ve ağını** izleyip olaylara müdahale ettiği bir
"başlangıç SOC" aracına genişletmek. Ölçüt, büyük bir SIEM'in (Splunk, Elastic, Wazuh) kopyası olmak değil:

- SOC'un temel iş akışını uçtan uca, küçük ama **doğru** yapmak: topla → normalleştir → tespit et → önceliklendir
  → araştır → müdahale et → ölç.
- Her yeteneği bugüne kadarki disiplinle kurmak: test, ölçüm, kanıt, tehdit modeli, "sormadan yapma" listesi.
- SOC'un ortak dillerini konuşmak: Sigma, ATT&CK, ortak olay şeması (ECS/OCSF benzeri), syslog, STIX benzeri IoC.

Kapsam dışı (bilinçli): çekirdek düzeyi EDR ajanı, büyük ölçek (milyarlarca olay), başkasının sistemini tarama,
kullanıcı onayı olmadan otomatik engelleme.

## 2. SOC'ta ne yapılır

Kaynaklar: NIST SP 800-61 Rev. 3 (Nisan 2025, CSF 2.0 profili; müdahaleyi CSF'nin altı fonksiyonunun hepsine
bağlar: Govern, Identify, Protect, Detect, Respond, Recover), MITRE *11 Strategies of a World-Class Cybersecurity
Operations Center* (2022), CIS Controls v8.1 (Control 8 Audit Log Management, Control 13 Network Monitoring and
Defense), OWASP Logging ve Logging Vocabulary Cheat Sheet. Ayrıntılar ve bağlantılar en altta.

| SOC işlevi | Ne demek | Hangi soruya cevap |
|---|---|---|
| **Varlıkları bilmek** (Identify) | Neyi koruduğunu, neyin kritik olduğunu bilmek (MITRE'nin 1. stratejisi) | "Bu IP/sunucu/hesap kimin, ne kadar önemli?" |
| **Görünürlük / log yönetimi** (CIS 8) | Doğru kaynaklardan log toplamak, saklamak, bütünlüğünü korumak, düzenli gözden geçirmek | "Saldırı olsa görür müydük?" |
| **Normalleştirme** | Farklı biçimdeki logları ortak alanlara çevirmek (ECS, OCSF) | "Aynı kural her kaynakta çalışır mı?" |
| **Tespit ve tespit mühendisliği** | Kurallar (Sigma), eşikler, anomali, korelasyon; ATT&CK'e eşleme; kuralların test ve ölçümü | "Neyi yakalıyoruz, neyi kaçırıyoruz?" |
| **Triage (L1)** | Alarm kuyruğunu önceliklendirmek, yanlış pozitifi ayıklamak, gerçek olanı yükseltmek | "Bu alarm gerçek mi, acil mi?" |
| **Araştırma (L2) ve tehdit avı (L3)** | Olayın kapsamını çıkarmak, pivot (IP → kullanıcı → makine), hipotezle avlanmak | "Saldırgan başka ne yaptı?" |
| **Olay müdahalesi** (Respond/Recover) | Vaka açmak, sınırlamak, temizlemek, kurtarmak, ders çıkarmak; playbook'larla | "Ne yapıyoruz, kim yapıyor, bitti mi?" |
| **Tehdit istihbaratı** | Bilinen kötü IP/alan adı/dosya özetlerini (IoC) ve teknikleri tespite katmak | "Bu IP biliniyor mu?" |
| **Zafiyet ve maruziyet** | Envanterdeki yazılımları bilinen açıklarla (ör. CISA KEV) eşlemek | "Hangi açığımız sömürülüyor olabilir?" |
| **Ölçüm ve raporlama** | MTTD, MTTA, MTTR, yanlış pozitif oranı, kapsama; yönetime rapor | "SOC iyi çalışıyor mu?" |

Bir SOC'un en çok yaşadığı sorun **alarm yorgunluğu**: alarmların büyük kısmı yanlış pozitifse analist gerçek
olanı kaçırır. Bu yüzden önceliklendirme, bastırma (suppression), gruplama (vaka) ve kural başına yanlış pozitif
ölçümü, yeni dedektör yazmak kadar önemli.

## 3. Bir site, uygulama ya da ağ için hangi veriler gerekir

| Katman | Kaynak | Ne gösterir | guard bugün |
|---|---|---|---|
| Web | Erişim logu (nginx/Apache combined) | Tarama, enjeksiyon, kaba kuvvet, IDOR | **Var** |
| Uygulama | Uygulamanın güvenlik olayları (OWASP vocabulary: giriş başarılı/başarısız, yetki reddi, şifre değişikliği, oturum) | Hesap ele geçirme, yetki aşımı | **Kısmen** (site DB'den salt-okunur) |
| Uygulama | TLS / sertifika | Süre, ad uyumu | **Var** (yalnızca CLI) |
| Sunucu (Linux) | `auth.log` / journald: sshd, sudo, useradd | SSH kaba kuvvet, yetki yükseltme, yeni hesap | Yok |
| Sunucu (Windows) | Security log: 4624/4625 giriş, 4672 özel yetki, 4688 süreç, 4720 hesap oluşturma, 1102 log silme | Giriş saldırısı, kalıcılık, iz silme | Yok |
| Sunucu | Dosya bütünlüğü (FIM): web kökü, yapılandırma | Web shell, yapılandırma değişikliği | Yok |
| Ağ | Güvenlik duvarı logu | Engellenen/izin verilen bağlantılar, port tarama | Yok |
| Ağ | IDS (Suricata `eve.json`), Zeek (`conn.log`, `dns.log`) | Bilinen saldırı imzaları, bağlantı ve DNS özetleri | Yok |
| Ağ | DNS sorgu logu | C2 iletişimi, DGA, veri sızdırma | Yok |
| Kimlik | SSO / IdP denetim kaydı | Hesap ele geçirme, MFA yorgunluğu | Yok (örnek kaynak testte var) |

İlke: ağ katmanında IDS'i yeniden yazmak yerine Suricata ve Zeek'in **çıktısını okumak** (dosyadan). Paket yakalama
(Faz 5.2) gerekirse ayrıca ve onayla.

## 4. guard bugün nerede (boşluk analizi)

| Yetenek | Bugün | Eksik |
|---|---|---|
| Toplama | Web logu (canlı takip, sınırlı okuma), site DB, TLS | Sunucu, ağ, IDS kaynakları; syslog alıcısı; kaynak sağlığı ("log gelmiyor" alarmı) |
| Normalleştirme | `Olay` enum'u (Log/Hesap/Tls), kaynağa özel yapılar | Ortak alan şeması (kim/ne/nerede/sonuç) |
| Saklama | Alarmlar (hash zinciri + dış çapa), zincir dışı kanıt | Ham olay deposu, saklama süresi, arama |
| Tespit | 10 dedektör, JSON kurallar, Sigma alt kümesi (webserver), korelasyon (IP), ATT&CK eşlemesi katalogda | Sunucu/ağ kuralları; hesap/makine üzerinden korelasyon; kural testleri; kapsama haritası |
| Alarm | Tür, IP, zaman, açıklama, kanıt, durum (yeni/incelendi) | Seviye, varlık (kullanıcı/makine), ATT&CK tekniği, kural kimliği, parmak izi (tekrar birleştirme) |
| Triage | Panelde liste ve filtre | Öncelikli kuyruk, atama, toplu işlem, yanlış pozitif ve bastırma |
| Vaka | Yok (korelasyon zinciri bir başlangıç) | Vaka, durum akışı, not, zaman çizelgesi, playbook |
| Araştırma | `--acikla`, replay | Arama, pivot, varlık sayfası |
| İstihbarat | Yok | IoC listeleri, zenginleştirme (GeoIP/ASN) |
| Varlık/zafiyet | Yok | Envanter, kritiklik, KEV eşleme |
| Müdahale | Telegram bildirimi | Playbook, onaylı müdahale önerisi |
| Ölçüm | Tespit ölçümü (precision/recall/gecikme), hız | MTTA/MTTR, kural başına YP oranı, kaynak sağlığı |
| Erişim | Tek şifreli panel, yalnızca 127.0.0.1 | Çok kullanıcı, roller (analist / yönetici), analist eylemlerinin denetimi |

Güçlü yanlar (korunacak): tek işleme yolu (`Isleyici`) ve `Kaynak` arayüzü, kural olarak tespit, kanıtlı alarm,
değiştirilemez denetim kaydı, ölçüm altyapısı (etiketli üreteç, değerlendirme, replay, benchmark), CI.

## 5. Hedef mimari (arka plan)

```mermaid
flowchart LR
  subgraph Toplama
    A1[Web logu] --> P
    A2[auth.log / journald] --> P
    A3[Windows Security JSON] --> P
    A4[Suricata eve.json / Zeek] --> P
    A5[syslog alıcısı] --> P
    A6[Site DB / IdP] --> P
  end
  P[Ayrıştırıcılar] --> N[Normalleştirme: ortak olay şeması]
  N --> Z[Zenginleştirme: varlık, GeoIP/ASN, IoC]
  Z --> D[(Ham olay deposu, sınırlı saklama)]
  Z --> T[Tespit: dedektörler, Sigma, eşik/anomali]
  T --> AL[Alarm: seviye, varlık, teknik, kural]
  AL --> K[Korelasyon ve vaka]
  AL --> AU[(Denetim kaydı: hash zinciri)]
  K --> UI[Panel: kuyruk, vaka, arama]
  K --> B[Bildirim ve playbook]
  B -. onayla .-> M[Müdahale önerisi]
  S[Kaynak sağlığı ve metrikler] --> UI
```

Temel bileşenler:

1. **Ortak olay şeması** (`OlayKaydi`): `zaman`, `kaynak` (hangi toplayıcı), `kategori` (kimlik doğrulama, ağ,
   süreç, web, dosya), `eylem`, `sonuc` (başarılı/başarısız), `kaynak_ip`, `hedef_ip`/`port`, `kullanici`,
   `makine`, `url`/`yol`, `user_agent`, `ham` (sınırlı). ECS'nin küçük bir alt kümesi; alan adları belgelenir ki
   Sigma alan eşlemesi tek yerde yapılsın. ECS mi OCSF mi kararı Faz 8'in tasarım adımında gerekçelendirilir.
2. **Zengin alarm**: `seviye` (bilgi/düşük/orta/yüksek/kritik), `varliklar` (IP, kullanıcı, makine), `teknik`
   (ATT&CK kimliği), `kural_id`, `parmak_izi` (aynı olayı birleştirmek için). Hash zinciri biçimi değişeceği için
   zincir sürümlenir (eski kayıtlar eski biçimle doğrulanır) ya da yeni alanlar zincir dışı tabloda tutulur; karar
   tasarım adımında.
3. **Ham olay deposu**: ayrı SQLite dosyası, gün bazlı bölümleme, saklama süresi ve boyut sınırı, indeksli
   alanlar. Denetim kaydından ayrı (kişisel veri ve boyut farklı). Maskesiz IP saklama politikası kullanıcı kararı.
4. **Kaynak sağlığı**: her kaynak için son olay zamanı ve olay/sn; beklenen sürede olay gelmezse alarm (saldırgan
   önce logu kapatır).
5. **Vaka modeli**: vaka = bir ya da daha çok alarm (korelasyon zinciri otomatik önerir); durum akışı
   `yeni → triage → araştırılıyor → sınırlandı → çözüldü | yanlış pozitif`; not, atama, zaman damgaları (MTTA/MTTR
   bunlardan). Her analist eylemi denetim kaydına.
6. **Bastırma**: süreli, gerekçeli, kapsamlı (kural + varlık) bastırma kuralları; beyaz listeden farkı: olay yine
   işlenir ve sayılır, yalnızca alarm üretilmez; süresi dolunca kendiliğinden kalkar.

## 6. Arayüz (panel) ekranları

| Ekran | İçerik | Kim kullanır |
|---|---|---|
| **Genel bakış** | Açık vakalar (seviyeye göre), son 24 saat alarm eğilimi, MTTA/MTTR, kaynak sağlığı, olay/sn, en çok alarm veren kurallar | Herkes |
| **Alarm kuyruğu** | Öncelik sırası (seviye × varlık kritikliği × yaş), toplu işlem, atama, "yanlış pozitif" ve "bastır" (gerekçe zorunlu), vakaya ekle | L1 |
| **Vaka sayfası** | Zaman çizelgesi (alarmlar + ilgili ham olaylar), varlıklar, kanıt, notlar, playbook kontrol listesi, durum geçmişi | L1/L2 |
| **Arama ve tehdit avı** | Alan filtreli sorgu, zaman histogramı, tıkla-pivot (IP → kullanıcı → makine), kayıtlı aramalar, "aramayı kurala çevir" | L2/L3 |
| **Varlık sayfası** | Bir IP/kullanıcı/makine için her şey: olaylar, alarmlar, vakalar, ilk/son görülme, zenginleştirme | L2 |
| **Kaynaklar** | Her kaynağın durumu, son olay, olay/sn, ayrıştırma hataları | Mühendis |
| **Kurallar** | Kural listesi (yerleşik + Sigma), aç/kapa, kural başına alarm ve YP oranı, test sonuçları, ATT&CK kapsama ısı haritası | Tespit mühendisi |
| **İstihbarat** | IoC listeleri, son eşleşmeler | L2 |
| **Envanter** | Makineler, servisler, sahibi, kritiklik | Yönetici |
| **Raporlar** | Haftalık özet (vakalar, metrikler, en sık teknikler), dışa aktarma | Yönetici |
| **Denetim** | Hash zinciri ve çapa (var), analist eylemleri | Yönetici |
| **Ayarlar ve kullanıcılar** | Roller (analist / yönetici), oturumlar, kaynak ve kural yapılandırması | Yönetici |

Tasarım ilkeleri: analistin bir alarmdan **en çok iki tıkla** kanıta ve ilgili olaylara ulaşması; her listede
seviye ve yaş görünür; renk tek başına anlam taşımaz (ikon + metin); panel güvenlik kuralları korunur (yalnızca
`textContent`, CSP, CSRF başlığı, Host denetimi).

## 7. Fazlar

Her faz mevcut protokolle yürür: tasarım belgesi → başarısız test → uygulama → `kontrol.ps1` → ölçüm → commit.
"Sor" işaretli maddeler YOL_HARITASI'ndaki "Kullanıcıya SORMADAN yapma" listesine takılır.

### Faz 8: Temel (şema, alarm, depo)
Diğer her şey buna dayanır.
- 8.1 Tasarım: ortak olay şeması (ECS alt kümesi mi OCSF mi, gerekçeli), zengin alarm alanları, zincir sürümleme.
- 8.2 `OlayKaydi` ve mevcut kaynakların (web logu, site DB, TLS) ona çevrilmesi; dedektörler davranış değiştirmeden
  taşınır. Kabul: 5 tohum değerlendirme çıktısı bayt bayt aynı.
- 8.3 Zengin alarm: seviye, varlıklar, ATT&CK tekniği, kural kimliği, parmak izi; denetim kaydında zincir
  sürümü; eski kayıtlar doğrulanmaya devam eder.
- 8.4 Ham olay deposu: saklama süresi ve boyut sınırı ayarı, gün bölümleri, silme yalnızca süre dolunca
  (kullanıcı verisini silen işlem: politika ve varsayılanlar **sor**).
- 8.5 Kaynak sağlığı ve "sessiz kaynak" alarmı; panelde Kaynaklar ekranı.

### Faz 9: Görünürlük (yeni kaynaklar)
- 9.1 Linux `auth.log` / journald (dosyadan): SSH kaba kuvvet, başarısızlar sonrası başarılı giriş, sudo, yeni
  kullanıcı. Test verisi üreteçten, belgeleme IP'leri.
- 9.2 Windows Security olayları: önce dışa aktarılmış JSON/XML dosyasından (`wevtutil` çıktısı); canlı okuma
  sonra. 4624/4625/4672/4688/4720/1102.
- 9.3 Ağ: Suricata `eve.json` ve Zeek `conn.log`/`dns.log` okuyucu (IDS alarmını guard alarmına çevirme, port
  tarama özeti). Bunları üretmek için lab kurulumu gerekir: **sor** (5.1 Linux lab ile birleşir).
- 9.4 Genel JSON-lines kaynağı (alan eşleme dosyası ile): uygulamanın kendi güvenlik olayları (OWASP vocabulary).
- 9.5 syslog alıcısı (UDP/TCP, varsayılan yalnızca 127.0.0.1): ağdan dinleyen yeni yüzey, **sor**.

### Faz 10: Triage ve vaka yönetimi
- 10.1 Alarm kuyruğu: öncelik puanı, atama, toplu işlem.
- 10.2 Vaka modeli ve vaka sayfası; korelasyon zincirinden vaka önerisi; hesap ve makine üzerinden korelasyon.
- 10.3 Yanlış pozitif işareti ve süreli bastırma kuralları (gerekçe zorunlu, denetim kaydında).
- 10.4 Metrikler: MTTA, MTTR, kural başına YP oranı, kapanma oranı; Genel bakış ekranı.
- 10.5 Çok kullanıcı ve roller (analist / yönetici); her analist eylemi denetim kaydında.

### Faz 11: Araştırma ve tehdit avı
- 11.1 Ham olay araması (alan filtreleri, zaman aralığı, sınırlı sonuç), zaman histogramı.
- 11.2 Pivot ve varlık sayfası (IP / kullanıcı / makine).
- 11.3 Kayıtlı aramalar ve "aramayı Sigma kuralına çevir".
- 11.4 Vaka zaman çizelgesine ham olay ekleme.

### Faz 12: Tespit mühendisliği
- 12.1 Sigma alt kümesini yeni kaynaklara genişletme (`linux`/`auth`, `windows`/`security`, `network`); alan
  eşlemesi ortak şemadan.
- 12.2 Kural testleri: her kurala "uyması gereken" ve "uymaması gereken" örnek olaylar; CI'da çalışır.
- 12.3 ATT&CK kapsama haritası (hangi teknik hangi kuralla, ölçülmüş mü).
- 12.4 SigmaHQ web/linux kurallarıyla uyumluluk ölçümü (indirme **sor**; DRL 1.1 lisansı, projeye kopyalanmaz).
- 12.5 Aldatma (deception): sahte hesap, sahte uç nokta, sahte kimlik bilgisi (honeytoken); dokunulursa yüksek
  güvenli alarm. Ucuz ve yanlış pozitifi çok düşük.

### Faz 13: İstihbarat, varlık ve zafiyet
- 13.1 IoC listeleri (IP, CIDR, alan adı, UA, dosya özeti) dosyadan; eşleşme alarmı ve zenginleştirme.
- 13.2 Çevrimdışı GeoIP/ASN veritabanı (lisans ve hesap gerektirebilir: **sor**).
- 13.3 Varlık envanteri ve kritiklik; alarm önceliğine katkı.
- 13.4 Zafiyet: envanterdeki yazılım sürümlerini CISA KEV listesiyle eşleme (listeyi indirme: **sor**).

### Faz 14: Müdahale ve raporlama
- 14.1 Playbook şablonları (YAML kontrol listesi): kaba kuvvet, hesap ele geçirme, web shell şüphesi, IoC eşleşmesi;
  NIST SP 800-61r3 aşamalarına göre.
- 14.2 Müdahale **önerisi**: ör. engellenecek IP için güvenlik duvarı komutu metni üretilir, çalıştırılmaz.
  Uygulamak ayrı ve açık kullanıcı onayı ister (proje kuralı: otomatik engelleme yok).
- 14.3 Raporlar: haftalık özet (Markdown/HTML), vaka raporu, dışa aktarma.
- 14.4 Başka SIEM'e iletme: JSON / syslog çıktısı (yeni dış bağlantı: **sor**).

### Sonra (ihtimal)
Dosya bütünlüğü izleme (FIM), çok makineli hafif toplayıcı (ajan), Faz 5.2 paket yakalama, istatistiksel anomali
modelleri.

## 8. Ölçüm planı

- **Tespit**: her yeni kaynak için etiketli üreteç senaryoları ve 5 tohum değerlendirmesi (bugünkü yöntem).
  Senaryolar zincir halinde: keşif → ilk erişim → kimlik bilgisi → yetki yükseltme → kalıcılık.
- **SOC metrikleri**: simülasyonda MTTD (saldırı başlangıcı → alarm), triage süresi ölçülemez (insan); MTTA/MTTR
  panelden gerçek kullanımda.
- **Yanlış pozitif**: kural başına, saldırısız veride (zor normaller dahil).
- **Kapsama**: ATT&CK haritasında "kurallı" ve "ölçülmüş" ayrımı.
- **Performans**: kaynak başına olay/sn, ham depo boyutu/gün.
- Sınır: sentetik veri gerçek trafiğin yerini tutmaz; lab VM'de (5.1) gerçek araçlarla (ör. Hydra'ya karşı SSH,
  yalnızca kendi VM'inde) doğrulama yapılır.

## 9. Önerilen başlangıç

Faz 8 (şema, zengin alarm, ham olay deposu, kaynak sağlığı) ve hemen ardından 9.1 (Linux `auth.log`): ikisi
kurulum gerektirmez, SOC'un en temel ihtiyacını (birden çok kaynak, ortak dil, arama yapılabilir veri) karşılar
ve sonraki her fazın önünü açar. Faz 10 (triage ve vaka) panelde en görünür değişikliktir; Faz 8'den sonra gelir.

Kullanıcı kararı gereken konular:
1. Ham olaylarda maskesiz IP ve kullanıcı adı saklama, saklama süresi (varsayılan öneri: 30 gün, boyut sınırı).
2. Lab ortamı (5.1): Linux VM, nginx, isteğe bağlı Suricata/Zeek.
3. Dış kaynaklar: GeoIP veritabanı, CISA KEV, SigmaHQ kuralları (indirme ve lisans).
4. Ağdan dinleme (syslog alıcısı) ve başka SIEM'e iletme.

## Kaynaklar

- NIST SP 800-61 Rev. 3 (Nisan 2025): https://csrc.nist.gov/pubs/sp/800/61/r3/final
- NIST duyurusu: https://nist.gov/news-events/news/2025/04/nist-revises-sp-800-61-incident-response-recommendations-and-considerations
- MITRE, 11 Strategies of a World-Class Cybersecurity Operations Center: https://www.mitre.org/11strategies
- CIS Control 8 Audit Log Management: https://cas.docs.cisecurity.org/en/latest/source/Controls8/
- CIS Control 13 Network Monitoring and Defense: https://cas.docs.cisecurity.org/en/latest/source/Controls13/
- OWASP Logging Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html
- OWASP Logging Vocabulary Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Logging_Vocabulary_Cheat_Sheet.html
- OCSF ve ECS karşılaştırması (üretici kaynakları, tarafsız değil): https://www.datadoghq.com/knowledge-center/ocsf/
- SOC metrikleri (MTTD/MTTR; tanımlar kaynaklar arasında farklı): https://www.splunk.com/en_us/blog/learn/security-operations-metrics.html
- Sigma şartnamesi v2.1.0: https://github.com/SigmaHQ/sigma-specification

Doğrulanmadı (Faz 8 tasarımında kontrol edilecek): CIS 8 ve 13'ün güvenlik önlemlerinin (safeguard) tam listesi
(yalnızca 8.1, 8.3, 13.1 doğrulandı); Windows olay kimliklerinin ayrıntılı alan yapısı.
