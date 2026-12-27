# Tasarım: korelasyon motoru (Faz 5.3)

## Sorun

Dedektörler tek tek alarm üretir: aynı saldırgan önce hassas yolları tarar, sonra SQL enjeksiyonu dener, sonra
giriş formuna kaba kuvvet uygular; panelde bunlar birbirinden bağımsız üç satır olarak görünür. İnceleyen kişi
"bu bir saldırının aşamaları mı, yoksa ilgisiz gürültü mü" sorusunu kendisi cevaplamak zorunda.

## Karar özeti

| Karar | Seçim | Gerekçe |
|---|---|---|
| Ne bağlanır | **Kaydedilmiş alarmlar** (olay değil) | Alarm zaten "şüpheli" süzgecinden geçmiş; ham olayları bağlamak çok gürültülü olur ve tüm olayları saklamayı gerektirir. Dedektörlere dokunulmaz. |
| Ne zaman | **Sorgu anında** (panel `/api/zincirler`, CLI `--korelasyon`, `--degerlendir` raporu) | Zincir, alarmlardan her an yeniden hesaplanabilir türetilmiş bilgidir. Denetim kaydına (hash zinciri) yeni kayıt türü eklenmez; korelasyon kuralı değişince geçmiş yeniden yorumlanır. |
| Bağlama anahtarı | **Kaynak** (`ip_anahtari`: IPv4 olduğu gibi, IPv6 /64) ve 2026-12-28'den beri **hesap** (uygulama + kullanıcı). `hesap_giris` ayrıca başarısız denemelerin IP'lerine bağlanır. Bağ geçişlidir. | IP değiştiren saldırgan tek zincirde kalır. Hesabın tanıdığı IP (sahibin kendi yanlışı) bağ kurmaz. |
| Zincir sınırı | Aynı kaynağın ya da hesabın ardışık iki alarmı arasında en çok **60 dk** (`ZINCIR_BOSLUGU_DK`) | Daha uzun sessizlik yeni zincir başlatır. Sabittir (ayar değil): ölçüm bu değerle yapıldı. |
| Zincir sayılma şartı | En az **2 farklı aşama**; ya da hesabı bilinen bir alarm ve en az 2 farklı tür veya kaynak | Tek aşamalı tekrarlar (aynı taramanın 5 alarmı) zaten alarm listesinde; zincir "ilerleme" bilgisi taşımalı. |
| Sıralama | Aşama sayısı, sonra son alarm zamanı (yeni önce) | En ileri gitmiş saldırı en üstte. |

## Aşamalar

Yol haritasındaki dört aşama. MITRE ATT&CK taktik kimlikleri yalnızca **yaklaşık bir etiket** olarak verilir;
eşleme bu projenin kararıdır, ATT&CK'in resmî eşlemesi değildir.

| Aşama | ATT&CK taktiği (yaklaşık) | Alarm türleri |
|---|---|---|
| 1. Keşif | Reconnaissance (TA0043) | `tarama`, `saldiri_araci`, `cok_404` |
| 2. İlk erişim | Initial Access (TA0001), açık uygulamayı istismar | `sql_injection`, `xss` |
| 3. Kimlik bilgisi erişimi | Credential Access (TA0006) | `brute_force`, `dagitik_giris`, `hesap_giris`, `oturum_ele_gecirme` |
| 4. Etki | Impact (TA0040) / hedefe ulaşma | `hesap_riski`, `id_tarama` |

Tartışmalı yerleşimler:

- `oturum_ele_gecirme`: çalınan çerezin kullanımı; çerezi çalmak kimlik bilgisi erişimidir. Kimlik bilgisi
  aşamasına kondu.
- `id_tarama` (IDOR): başkasının kaydına erişim, yani veriye ulaşma. Dört aşamalı modelde en yakın yer "etki".
- `hesap_riski`: şifre değişikliği, olağandışı satım gibi ele geçirme sonrası davranış. "Etki" aşamasında.
- TLS alarmları (`tls_*`) saldırganın değil kendi sunucumuzun durumudur: zincire girmez.

## İlerleme

Zincirde aşamaların ilk görülme sırası artıyorsa (keşif, sonra ilk erişim, sonra ...) zincir **ilerleyen**
olarak işaretlenir. Sıra karışıksa zincir yine gösterilir ama "ilerleyen" değildir (ör. önce kaba kuvvet, sonra
tarama). Bu bir öncelik ipucudur, kesin hüküm değildir.

## Sınırlar (bilinçli)

- **Hesap yalnızca bazı alarmlarda bilinir** (`hesap_giris`, `hesap_riski`). Erişim logu alarmları (tarama, SQLi, kaba
  kuvvet) hesaba ancak IP üzerinden bağlanır: saldırgan taramayı hiçbir denemede kullanmadığı bir IP'den yaparsa zincir kopar.
- **Yavaş tahmin:** denemelerin IP'si giriş anında bağlanır; o IP'nin girişten 60 dk'dan önceki alarmı zincire girmez.
  Bir oturuşta birden çok IP varsa o oturuşun IP'leri taşınmaz.
- **2026-12-28 öncesi `hesap_giris` alarmlarında** deneme IP'leri yok; onlar yalnızca giriş IP'si ve hesapla bağlanır.
- **Ortak hesap** (ör. herkese açık demo hesabı) ilgisiz ziyaretçileri tek zincirde toplayabilir.
- **Dağıtık alarmlar** (`dagitik_giris` popülasyon kuralı, kaynak `dağıtık`) bir IP'ye ait değil: zincire
  girmez. Yavaş tek-IP kuralının `dagitik_giris` alarmı IP taşır ve girer.
- **Aynı NAT / paylaşılan IP**: farklı kişilerin alarmları aynı kaynağa düşerse sahte zincir oluşabilir. Mağdurun hiç
  girmediği bir ortak ağdan yaptığı tek yanlış da bağ kurar (ölçüldü: 100/100).
- Panel ve CLI en çok son **5000** alarmı (`ZINCIR_GIRDI_SINIRI`) değerlendirir; zincir başına en çok
  **50** adım listelenir (gerisi sayılır).
- Korelasyon yeni alarm üretmez ve Telegram'a bildirim göndermez (ilk sürüm yalnızca görüntüleme).

## Ölçüm

Üreteçte isteğe bağlı `zincir` bölüm türü (varsayılan üretimde yok; Faz 0/1 ölçüm çıktıları değişmez): tek IP
önce hassas yolları tarar, 5-30 dk sonra SQL enjeksiyonu dener, 5-30 dk sonra kaba kuvvet uygular.
`--degerlendir` raporuna "Korelasyon" bölümü eklendi:

- **Zincir bölümü yakalama:** `zincir` bölümlerinden, en az iki aşaması AYNI korelasyon zincirinde görünenlerin oranı.
- **Saf zincir oranı:** üretilen zincirlerden, bütün alarmları tek bir saldırı bölümünün satırlarından gelenlerin
  oranı. Normal satır alarmı ya da iki farklı bölümü karıştıran zincir "saf değil" sayılır.

Sonuçlar `docs/olcumler.md`'de.
