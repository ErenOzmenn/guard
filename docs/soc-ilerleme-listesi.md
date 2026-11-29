# SOC aracına giden yol: ilerleme listesi (taslak)

Tarih: 2026-11-30. Durum: **taslak, birlikte planlanacak.** Hedef: guard'ı profesyonel olmasa da ona yakın bir
SOC aracına dönüştürmek. Ne ve neden: [soc-yol-haritasi.md](soc-yol-haritasi.md). Bu belge **hangi sırayla ve
nasıl** sorusunu cevaplar.

## A. Nasıl ilerleyeceğiz (ilkeler)

1. **Önce temel, sonra görünür.** Ortak veri modeli olmadan kurulan ekranlar sonra yeniden yazılır. Ama temel
   işler uzun sürmesin diye her aşama sonunda çalışan, gösterilebilir bir şey olur.
2. **Dikey dilim.** Her adım uçtan uca çalışır: kaynak → tespit → alarm → panel → ölçüm. "Yarım kalmış altyapı"
   bırakılmaz.
3. **Her aşamanın bir demo senaryosu var.** Aşama bitince o senaryo baştan sona oynatılır ve kaydedilir (vitrin).
4. **Mevcut disiplin aynen sürer.** Tasarım belgesi → önce başarısız test → uygulama → `kontrol.ps1` → ölçüm →
   commit. Ölçmeden iddia yok. "Sormadan yapma" listesi geçerli.
5. **Küçük ama doğru.** Bir özelliğin dar ama sağlam sürümü, geniş ama kırık sürümünden iyidir.
6. **Kararlar önce alınır.** Aşağıdaki "Karar noktaları" bir aşamayı bekletiyorsa o aşamaya girmeden konuşulur.

## B. Sıralı liste

Büyüklük: **S** birkaç saat, **M** bir-iki oturum, **L** birkaç oturum.

### Aşama 0: Hazırlık ve kararlar (S)
- 0.1 Amaç ve kullanıcı tanımı: "küçük ekip, kendi siteleri/sunucuları, 1-3 analist".
- 0.2 Ham olay saklama politikası: neyi, ne kadar süre, maskeli mi (karar noktası K1).
- 0.3 Panel mimarisi kararı: vanilla JS ile devam mı, küçük bir derleme adımlı çatı mı (K2).
- 0.4 Olay sözlüğü: kategori/eylem/sonuç değerleri (OWASP Logging Vocabulary'den uyarlanır).
- 0.5 Teknik borç notu: `chrono` bakımsız, panel.js büyüyor, SQLite sınırları. Hangisi ne zaman ele alınacak.
- Çıktı: kararlar `docs/gunluk.md`'de, sözlük `docs/olay-sozlugu.md`'de.

### Aşama 1: Ortak veri modeli (Faz 8) (L)
Neden ilk: bütün yeni kaynaklar, Sigma alan eşlemesi, arama ve vaka bunun üstüne kurulur.
- 1.1 Tasarım: ortak olay şeması (ECS alt kümesi mi OCSF mi, gerekçeli), alan adları, Sigma eşlemesi.
- 1.2 `OlayKaydi` tipi; web logu, site DB ve TLS bu tipe çevrilir. Dedektörler davranış değiştirmez.
  Kabul: 5 tohum değerlendirme çıktısı bayt bayt aynı.
- 1.3 Zengin alarm: seviye, varlıklar (IP/kullanıcı/makine), ATT&CK tekniği, kural kimliği, parmak izi.
  Mevcut dedektörlere seviye ve teknik atanır (tespit kataloğundan).
- 1.4 Denetim kaydında zincir sürümü: eski kayıtlar eski biçimle doğrulanır, yeni alanlar zincire girer.
  Kullanıcının gerçek `olaylar.db`'si için yedekli göç (önceki göçler gibi).
- 1.5 Ham olay deposu: ayrı SQLite dosyası, gün bölümleri, saklama süresi ve boyut sınırı, indeksli alanlar.
- 1.6 Kaynak sağlığı: kaynak başına son olay, olay/sn, ayrıştırma hatası; "sessiz kaynak" alarmı.
- Demo: mevcut web saldırısı → zengin alarm (seviye, teknik) → ham olaylar depoda → kaynak durumu görünür.

### Aşama 2: Panelin SOC düzenine geçişi (M)
Neden şimdi: sonraki her ekran bu iskelete eklenir; Aşama 1'in verisini göstermek için de gerekir.
- 2.1 Yeni iskelet: sol menü (Genel bakış, Alarmlar, Vakalar, Arama, Varlıklar, Kurallar, Kaynaklar, Raporlar,
  Ayarlar), üst çubukta arama kutusu ve kullanıcı.
- 2.2 Genel bakış v1: açık alarm sayısı (seviyeye göre), son 24 saat eğilimi, kaynak sağlığı, en çok alarm veren
  kurallar.
- 2.3 Kaynaklar ekranı.
- 2.4 Alarm listesi v2: seviye, teknik, varlık sütunları; filtreler.
- 2.5 Görsel tutarlılık: renk tokenları, karanlık/aydınlık mod, telefon genişliği; erişilebilirlik (renk tek
  başına anlam taşımaz).
- Demo: SOC düzenli panelde mevcut veriler.

### Aşama 3: İlk yeni kaynaklar (Faz 9.1 + 9.4) (M)
Neden şimdi: "çok kaynaklı" olmadan SOC değil; ikisi de kurulum gerektirmez.
- 3.1 Linux `auth.log` okuyucu (dosyadan, canlı takip): sshd, sudo, useradd/usermod.
- 3.2 Dedektörler: SSH kaba kuvvet, başarısızlar sonrası başarılı giriş, ilk kez görülen kaynaktan root/sudo,
  yeni kullanıcı.
- 3.3 Üreteçte `auth.log` senaryoları (etiketli); 5 tohum ölçümü.
- 3.4 Genel JSON-lines kaynağı + alan eşleme dosyası.
- 3.5 `portfoy-demo`'ya OWASP vocabulary ile JSON güvenlik logu eklemek (`authn_login_fail`, `authz_fail`...):
  uygulamanın kendisinin olay üretmesi.
- 3.6 Korelasyonda hesap/kullanıcı üzerinden bağlama (artık alarmda kullanıcı alanı var).
- Demo: aynı IP önce siteyi tarar, sonra SSH'a kaba kuvvet uygular → tek zincir.

### Aşama 4: Kullanıcılar ve roller (M)
Neden vakadan önce: vaka atamak ve "kim ne yaptı" denetimi için kullanıcı gerekir.
- 4.1 Çok kullanıcılı giriş (Argon2id korunur), roller: analist, yönetici.
- 4.2 Yetki denetimi: ayar ve kural değişikliği yalnızca yönetici.
- 4.3 Analist eylemleri denetim kaydında (kim, ne zaman, hangi alarm/vaka, ne yaptı).
- 4.4 Oturum yönetimi ekranı (açık oturumlar, kapatma).
- Demo: iki analist, farklı yetkiler, eylemler denetim kaydında.

### Aşama 5: Triage ve vaka yönetimi (Faz 10) (L)
Neden: SOC'un günlük işi burada; en görünür değişiklik.
- 5.1 Alarm kuyruğu: öncelik puanı (seviye × varlık kritikliği × yaş), atama, toplu işlem.
- 5.2 Vaka modeli: durum akışı (yeni → triage → araştırılıyor → sınırlandı → çözüldü | yanlış pozitif), not,
  atama, zaman damgaları.
- 5.3 Korelasyon zincirinden otomatik vaka önerisi; alarmları vakaya ekleme/çıkarma.
- 5.4 Yanlış pozitif işareti ve süreli bastırma kuralları (gerekçe zorunlu, denetimli, süresi dolunca kalkar).
- 5.5 Metrikler: MTTA, MTTR, kapanma oranı, kural başına yanlış pozitif oranı; Genel bakışa eklenir.
- 5.6 Bildirimler: vaka açıldı/atandı → Telegram (mevcut kanal).
- Demo: SSH kaba kuvvet → alarm → vaka → atama → not → çözüldü; MTTA/MTTR görünür.

### Aşama 6: Araştırma ve tehdit avı (Faz 11) (L)
- 6.1 Ham olay araması: alan filtreleri, zaman aralığı, sayfalama, sınırlı sonuç; zaman histogramı.
- 6.2 Pivot: herhangi bir IP/kullanıcı/makineye tıkla → o varlığın her şeyi.
- 6.3 Varlık sayfası: olaylar, alarmlar, vakalar, ilk/son görülme.
- 6.4 Vaka zaman çizelgesine ham olay ekleme (kanıt).
- 6.5 Kayıtlı aramalar; "aramayı Sigma kuralına çevir".
- Demo: alarmdan başla → IP'ye pivot → saldırganın diğer olaylarını bul → vakaya ekle.

### Aşama 7: Tespit mühendisliği (Faz 12) (M-L)
- 7.1 Sigma'yı `linux`/`auth` ve uygulama JSON kaynaklarına genişletme (alan eşlemesi ortak şemadan).
- 7.2 Kural testleri: her kurala uyması ve uymaması gereken örnek olaylar; CI'da çalışır.
- 7.3 Kurallar ekranı: liste, aç/kapa (yönetici), kural başına alarm ve YP oranı, test durumu.
- 7.4 ATT&CK kapsama haritası (kurallı / ölçülmüş ayrımı).
- 7.5 Aldatma: sahte hesap, sahte uç nokta, honeytoken; dokunulursa kritik alarm.
- 7.6 SigmaHQ kurallarıyla uyumluluk ölçümü (indirme: K4).
- Demo: yeni bir Sigma kuralı yaz → test et → aç → canlı alarm → kapsama haritası güncellenir.

### Aşama 8: Lab ve ağ görünürlüğü (Faz 5.1 + 9.3) (L, kurulum gerektirir: K3)
- 8.1 Linux VM, nginx, guard'ın Linux derlemesi; gerçek `auth.log`.
- 8.2 Suricata `eve.json` ve Zeek `conn.log`/`dns.log` okuyucu; IDS alarmlarının guard alarmına çevrilmesi.
- 8.3 Gerçek araçlarla, yalnızca kendi VM'inde doğrulama (ör. SSH'a Hydra, siteye nikto).
- 8.4 Ağ dedektörleri: port tarama özeti, olağandışı dış bağlantı, DNS anomalisi (basit).
- Demo: VM'de gerçek saldırı → Suricata + auth.log + web logu → tek vaka.

### Aşama 9: İstihbarat, varlık ve zafiyet (Faz 13) (M)
- 9.1 IoC listeleri dosyadan (IP, CIDR, alan adı, UA, özet); eşleşme alarmı ve zenginleştirme.
- 9.2 Varlık envanteri (makineler, servisler, sahibi, kritiklik); alarm önceliğine katkı.
- 9.3 Çevrimdışı GeoIP/ASN (K4).
- 9.4 CISA KEV ile envanter eşleme (K4).

### Aşama 10: Müdahale ve raporlama (Faz 14) (M)
- 10.1 Playbook şablonları (YAML kontrol listesi), vaka sayfasında adım adım.
- 10.2 Müdahale önerisi: engelleme komutu metni üretilir, çalıştırılmaz (proje kuralı).
- 10.3 Raporlar: haftalık özet, vaka raporu (Markdown/HTML), dışa aktarma.
- 10.4 Başka SIEM'e iletme (JSON/syslog) (K5).

### Aşama 11: Sonra
Windows Security olayları (dışa aktarılmış dosyadan, sonra canlı), syslog alıcısı (K5), dosya bütünlüğü izleme,
çok makineli hafif toplayıcı (ajan), Faz 5.2 paket yakalama.

## C. Bağımlılıklar

```
0 ─► 1 ─► 2 ─► 3 ─► 4 ─► 5 ─► 6 ─► 7
          │         └──────────► 7.1 (yeni kaynaklar için Sigma)
          └► 8 (lab; 1'den sonra her an, K3'e bağlı)
5 ─► 9 (öncelik puanı envanteri kullanır) ─► 10
```

Paralel gidebilecekler: Aşama 8 (lab kurulumu) senin tarafında Aşama 2-5 sürerken hazırlanabilir. 7.2 (kural
testleri) Aşama 3'ten itibaren her yeni kuralla birlikte yazılabilir.

## D. Karar noktaları

| No | Karar | Önerim | Hangi aşamayı bekletir |
|---|---|---|---|
| K1 | Ham olay saklama: maskeli mi, ne kadar süre, hepsi mi | Ham IP saklanır (yalnızca yerel), 30 gün, 2 GB sınırı, panelden silme yalnızca yönetici | 1.5 |
| K2 | Panel teknolojisi | Vanilla JS + modüllere bölme (derleme adımı yok, bağımlılık yok); ekran sayısı 10'u geçerse yeniden değerlendirilir | 2 |
| K3 | Lab ortamı (VM, Suricata/Zeek) | Hyper-V ya da VirtualBox'ta tek Linux VM; kurulumu sen yaparsın, ben adımları yazarım | 8 |
| K4 | Dış kaynak indirme (SigmaHQ, GeoIP, CISA KEV) | Her biri ayrı onay; hiçbiri projeye kopyalanmaz | 7.6, 9.3, 9.4 |
| K5 | Ağdan dinleme / dışa iletme (syslog) | Sonraya; ilk sürüm yalnızca 127.0.0.1 | 10.4, 11 |
| K6 | Analist sayısı ve roller | 2 rol (analist, yönetici); ilk kullanıcı yönetici | 4 |

## E. Riskler ve teknik borç

- **Hash zinciri biçim değişikliği (1.4):** en riskli adım; gerçek veritabanında göç. Yedek + sürümlü doğrulama +
  geri dönüş testi şart.
- **SQLite ölçeği:** ham olay deposu gün başına milyonlarca satıra çıkarsa arama yavaşlar. Ölçülecek; gerekirse
  özet tablolar, sonra başka depo düşünülür.
- **panel.js büyümesi:** 700+ satır; Aşama 2'de modüllere bölünmezse bakımı zorlaşır.
- **`chrono` bakımsız (RUSTSEC-2026-0543):** zaman alanları her yerde; Aşama 1 şema işiyle birlikte
  değerlendirilebilir (ör. `jiff` ya da `time`), ayrı karar.
- **Kapsam kayması:** her aşamanın "Demo" maddesi bitti ölçütüdür; ek fikirler sonraki aşamaya yazılır.
- **Sentetik ölçüm sınırı:** gerçek trafiğe en yakın doğrulama Aşama 8'deki lab.

## F. İlk adım önerisi

Aşama 0'ı birlikte kapatmak (K1, K2, K6 kararları + olay sözlüğü), ardından Aşama 1'i `GOREVLER_FAZ8.md` olarak
kabul kriterli görevlere bölmek.
