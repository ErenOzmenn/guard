# Tespit kataloğu

Her alarm türü: neyi yakalar, hangi katmanda, MITRE ATT&CK karşılığı, ölçülmüş sonuç ve bilinen sınırlar.

ATT&CK kimlikleri ve adları **2026-11-29'da attack.mitre.org'dan doğrulandı** (ATT&CK content v20.1;
14 sayfanın hepsi canlı, hiçbiri kullanımdan kaldırılmamış). Doğrudan karşılığı olmayan tespitlerde bu açıkça
yazılı; "en yakın" eşleme bir iddia değil, yön göstermedir.

Ölçümlerin kaynağı: [olcumler.md](olcumler.md), [kiyas.md](kiyas.md). Sentetik veri, gerçek trafikteki
başarımı göstermez.

| Alarm türü | Dedektör | Ne yakalar | Katman | ATT&CK | Ölçülen | Bilinen sınırlar |
|---|---|---|---|---|---|---|
| `brute_force` | `bruteforce.rs` | Aynı kaynaktan (IPv4 ya da IPv6 /64) 60 sn'de ≥ 5 adet 401/403 | L7 | T1110.001 Brute Force: Password Guessing | 3 tohumda 150/150 bölüm; YP 0-1 / 1 M satır | Dağıtık ve yavaş saldırıyı görmez (aşağıdaki iki satır bunun için var) |
| `dagitik_giris` (dağıtık) | `populasyon.rs` | Pencerede çok kaynaktan az sayıda başarısız giriş, çoğu yeni IP, yeni IP'lerin başarısı düşük, baz çizginin üstü | L7 | T1110.004 Brute Force: Credential Stuffing | 5 tohumda stuffing **50/50**, tür ve kampanya uyumlu, hepsi bu kuralla (per-IP kurallar 0/50); spray için yalnızca 5/50; YP 0 / 10 M satır; ilk alarm ortanca 137-181 sn | Sentetik normal trafikte dağıtık-benzeri zor durum yok (YP=0 gerçek trafik için iddia değil); kullanıcı adı sinyali yok |
| `dagitik_giris` (yavaş tek-IP) | `populasyon.rs` | Bir kaynak 30 dk'da ≥ 10 başarısız giriş, en az 10 dk'ya yayılmış, başarılı girişi yok | L7 | T1110.003 Brute Force: Password Spraying (kısmi) | Spray: bu kuralla **36/50** bölüm; iki kural birlikte **38/50** tür ve kampanya uyumlu (fark edildi 40/50; per-IP 0/50); ilk alarm ortanca 17-25 dk | Çok düşük hızlı spraying gün içi 401 gürültüsünden ayırt edilemez (kullanıcı adı gerekir); IP başına alarm (yorgunluk riski) |
| `sql_injection` | `injection.rs` | Yolda (iki kez URL-çözülmüş) 5 SQLi kalıbı | L7 | T1190 Exploit Public-Facing Application | Bölüm recall 1.000 (döngüsel); precision 0.82-0.85 | `sleep (` içeren masum aramalar yanlış pozitif (~9-10 / 100 k normal satır); yorumla gizlenmiş UNION gibi atlatmalar; tekrar bastırma yok (bölüm başına ~11 alarm); gövde (POST) görülmez |
| `xss` | `injection.rs` | Yolda 4 XSS kalıbı (`<script`, `javascript:`, `on*=`, `<iframe`) | L7 | T1190 (en yakın; XSS'in kendisi kullanıcıya yönelik) | Precision 1.000, recall 1.000 (döngüsel) | Kodlama/atlatma çeşitleri sınırlı; gövde görülmez |
| `tarama` | `tarama.rs` + `kurallar/varsayilan.json` | Hassas yol öneki (`/.env`, `/.git`...), yedek uzantısı, dizin atlama | L7 | T1595.003 Active Scanning: Wordlist Scanning | Her tohumda 50/50, precision 1.000 | Kural listesiyle sınırlı (dosyadan genişletilebilir); aynı kaynak için 600 sn'de bir alarm |
| `saldiri_araci` | `tarama.rs` | User-agent'ta bilinen araç adı (sqlmap, nikto, nuclei...) | L7 | T1595.002 Active Scanning: Vulnerability Scanning | Her tohumda 50/50, precision 1.000 | UA kolayca değiştirilir; yalnızca "dürüst" araçları yakalar |
| `cok_404` | `tarama.rs` | Aynı kaynaktan 60 sn'de ≥ 20 adet 404 | L7 | T1595.003 Active Scanning: Wordlist Scanning | Her tohumda 50/50, precision 1.000 | Yavaş dizin taraması kaçar; IDOR taramasıyla birlikte de tetiklenir |
| `oturum_ele_gecirme` | `oturum.rs` | Aynı oturum 30 dk içinde yeni kaynak + yeni UA ile; ya da çıkıştan sonra yeniden kullanım | L5 (sinyal L7 logundan) | T1550.004 Use Alternate Authentication Material: Web Session Cookie (çalınan çerezin **kullanımı**; çalınmanın kendisi T1539 Steal Web Session Cookie, guard'ın görüş alanı dışında) | Demo sitede senaryo: çalınan çerez ve çıkış sonrası kullanım yakalandı, meşru ağ geçişi alarm vermedi | Log'da oturum özeti alanı gerekir; UA kopyalanırsa varsayılan modda kaçar; aynı ağdan kullanım görünmez; YP oranı ölçülemedi (sentetik logda oturum yok) |
| `id_tarama` | `id_tarama.rs` | Aynı oturum/kaynak 300 sn'de ≥ 20 farklı ID ve (red oranı ≥ %50 ya da ardışık oran ≥ %80) | L7 | **Doğrudan karşılık yok** (OWASP A01 Broken Access Control, CWE-639). ATT&CK'te en yakın T1190 | Demo sitede 40 sıralı ID → 20. ID'de alarm; 5 tohumda ~50 000 rastgele ID isteğinde YP 0 | Sayısal sorgu parametreleriyle sınırlı (yol içindeki ID, UUID yok); yavaş tarama kaçar |
| `hesap_riski` | `hesap.rs` (site DB, salt-okunur) | Kullanıcı başına etken puanları: başarısızlar sonrası giriş, yeni IP, eşzamanlı IP, şifre değişikliği, olağan dışı işlem, şifre sonrası büyük işlem | L7 (uygulama) | T1078 Valid Accounts; şifre değişikliği etkeni T1098 Account Manipulation | Birim testleri ve demo; ölçüm yok | Siteye özel şema; eşikler el ile; IP'ler adres düzeyinde (/64 değil) |
| `hesap_giris` | `detectors/hesap_giris.rs` (uygulamaların JSON güvenlik logu) | Aynı uygulamada aynı hesapta 15 dk içinde ≥ 5 başarısız giriş, ardından başarılı giriş; IP'nin önemi yok. Yavaş kural (`guard:hesap_giris:yavas`): 6 saatte aralarında en az 2 dk olan ≥ 5 ayrı zamanda deneme, ardından hesaba son 7 günde alarmsız girmemiş bir IP'den giriş. Hesap = uygulama + kullanıcı | L7 (uygulama) | T1110 Brute Force | 5 tohumda 249/250 bölüm (tek ve dağıtık IP); iki uygulamada aynı ad 0/250 alarm; unutkan (3-4 hata) 0 alarm; yavaş 242/250, saatlere yayılan 750/750 | 6 saate 5 deneme sığmayan ya da tanıdık IP'den (aynı ağ) gelen tahmin kaçar; 5-9 kez yanılan gerçek kullanıcıda 244/250 alarm (log ikisini ayıramaz); hiç başarıya ulaşmayan tahmin bu kuralla görünmez |
| `kaynak_sagligi` | `saglik.rs` | Kaynak okunamıyor ya da ayarlanan sürede olay gelmedi | Guard'ın kendisi | Saldırı tekniği değil | Birim testleri ve demo; ölçüm yok | Sessizlik süresi elle ayarlanır (varsayılan kapalı); az trafikli kaynakta yanlış alarm verebilir |
| `tls_sertifika` | `tls.rs` (`--tls-denetle`) | Sertifika süresi dolmuş ya da dolmak üzere (14 gün), ad uyuşmuyor, el sıkışma başarısız | L6 | Saldırı tekniği değil: yapılandırma hijyeni | Yerel test sertifikalarıyla (geçerli, 5 gün, dolmuş, ad uyuşmazlığı) | Zayıf şifre takımı yalnızca dolaylı; zincirin güvenilir köke bağlanması denetlenmiyor; yalnızca CLI |
| `sigma` | `sigma.rs` + `detectors/sigma.rs` (varsayılan kapalı) | Kullanıcının Sigma kuralları (YAML, `category: webserver` alt kümesi; kapsam [tasarim-sigma.md](tasarim-sigma.md)) | L7 | Kurala bağlı (kuralın `tags` alanı) | Örnek 4 kural, 5 tohum: ilgili bölümler 50/50 (dizin atlama tarama bölümlerinin 33-41'i), YP 0 (döngüsel: kurallar ve üreteç aynı kişiden) | Değer log'daki haliyle karşılaştırılır (URL çözümü yok); desteklenmeyen değiştirici/alan kuralı reddeder; kural başına satır maliyeti ölçüldü (4 kural ≈ +1,4 µs/satır) |

## Korelasyon (Faz 5.3)

Alarmlar ayrıca kaynağa (IP, IPv6 /64) göre saldırı zincirlerine bağlanır (panel "Zincirler", `--korelasyon`).
Aşama eşlemesi ATT&CK taktiklerine **yaklaşık** karşılık gelir ve projenin kararıdır; ayrıntı ve gerekçe
[tasarim-korelasyon.md](tasarim-korelasyon.md).

| Aşama | Taktik (yaklaşık) | Alarm türleri |
|---|---|---|
| Keşif | TA0043 Reconnaissance | `tarama`, `saldiri_araci`, `cok_404` |
| İlk erişim | TA0001 Initial Access | `sql_injection`, `xss` |
| Kimlik bilgisi erişimi | TA0006 Credential Access | `brute_force`, `dagitik_giris`, `oturum_ele_gecirme` |
| Etki | TA0040 Impact | `hesap_riski`, `id_tarama` |

Ölçüm (5 tohum, sentetik çok aşamalı bölüm): 250/250 bölüm tek zincirde en az iki aşamayla görüldü; 252 zincirin
245'i tek bir saldırıya ait, 7'si iki saldırının aynı IP'yi paylaşmasından karışık; normal trafik alarmı içeren
zincir 0. Sınır: yalnızca IP ile bağlar (IP değiştiren saldırgan zinciri koparır, NAT farklı kişileri birleştirir).

## Guard'ın kendi bütünlüğü

| Mekanizma | Neye karşı | ATT&CK | Sınır |
|---|---|---|---|
| Hash zincirli denetim kaydı + silme/değiştirmeyi engelleyen SQLite tetikleyicileri | Alarm kayıtlarının silinmesi/değiştirilmesi | T1070 Indicator Removal (savunma) | Dosyaya yazabilen biri tetikleyicileri kaldırıp zinciri yeniden hesaplayabilir → çapa |
| Hash çapası (`--capa-yaz`, canlı modda periyodik, isteğe bağlı Telegram) | Sondan silme, zincirin yeniden yazılması | T1070 Indicator Removal (savunma) | Çapa dosyası saldırganın yazamadığı yerde olmalı; kapanışta yazılmaz |

## Kapsam dışı (bilinçli)

- Ağ katmanı (L3/L4: port tarama, SYN flood): log tabanlı bir izleyici görmez (yol haritası Faz 5.2).
- İstek gövdesi (POST verisi): nginx erişim logunda yok.
- Otomatik engelleme (ban): yalnızca alarm; engelleme kullanıcı onayı gerektirir (proje kuralı).
