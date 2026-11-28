# Oturum ele geçirme dedektörü (Faz 3.2)

## Veri

Site, erişim logu satırının sonuna oturum kimliğinin **özetini** yazar: `"oturum=<SHA-256'nın ilk 16 hex'i>"`
(oturum yoksa `"-"`). Ham kimlik hiçbir yerde loglanmaz; log sızarsa oturum çalınamaz. 256 bit rastgele
anahtar özetten geri bulunamaz; 64 bitlik özet aynı oturumu tanımak için yeterli. nginx'te karşılığı özel
bir `log_format` alanıdır (özet `map`/njs ya da uygulamanın yazdığı bir başlıkla). Guard'ın parser'ı bu alanı
**isteğe bağlı** okur: alan yoksa satır yine düz combined olarak işlenir, dedektör yalnızca o satırlarda susar.

Demo site: `portfoy-demo/src/auth.rs::oturum_ozeti`, `erisim_logu.rs`.

## Kurallar

1. **Farklı kaynaktan kullanım:** aynı oturum `pencere_dk` (30) içinde daha önce görülmemiş bir **kaynaktan**
   (IPv4 adresi ya da IPv6 /64) **ve** daha önce görülmemiş bir **user-agent** ile.
2. **Çıkıştan sonra kullanım:** oturum bir çıkış yoluna (`/cikis`, `/logout`, `/api/logout`) gittikten sonra
   yeniden görülürse (24 saat içinde). Sunucu oturumu kapatmış olsa bile (demo 401 döner), birinin elinde
   eski çerez var demektir.

Her kural oturum başına `tekrar_dk` (30) içinde bir kez alarm verir.

## Yanlış pozitif riskleri ve kararlar

| Durum | Ne olur | Karar |
|---|---|---|
| Mobil ağ geçişi (Wi-Fi → hücresel), VPN aç/kapa | IP değişir, user-agent aynı | **Varsayılanda alarm yok** (`ua_degisimi_gerekli = true`). Bilinçli ödünleşim: saldırgan kurbanın user-agent'ını da kopyalarsa kural 1'i atlatır. Hassas mod (`false`) bunu yakalar ama mobil kullanıcılarda yanlış alarm üretir. |
| IPv6 gizlilik adresleri (aynı /64 içinde sık değişir) | Adres değişir | Kaynak /64 olduğu için aynı kaynak (Faz 3.1). |
| Kurumsal NAT / yük dengeleyici çıkış IP'si değişir | IP değişir, UA aynı | Varsayılanda alarm yok. |
| Tarayıcı güncellemesi oturum sırasında UA'yı değiştirir | UA değişir, IP aynı | Alarm yok (kaynak aynı). |
| Aynı anda iki cihaz aynı oturumla (ör. masaüstü + telefon) | Normalde olmaz: her cihaz kendi oturumunu alır | Olursa alarm: çerez kopyalanmış demektir. |
| Kullanıcı çıkış yaptıktan sonra eski sekmeyi yeniler | Çıkıştan sonra kullanım alarmı | **Bilinen yanlış pozitif.** Tarayıcı çıkıştan sonra çerezi siliyorsa (demo `Max-Age=0`) olmaz; silmeyen istemcilerde olabilir. Alarm açıklaması çıkış ile kullanım arasındaki süreyi ve kaynağı gösterir; aynı kaynak + kısa süre bu durumu düşündürür. |
| Çerezi taşıyan tarayıcı eklentisi / senkronizasyon | Farklı makinede aynı oturum | Gerçekten oturum taşınıyor: alarm doğru, risk kabul edilmiş bir kullanım olabilir. |

## Sınırlar

- Saldırgan kurbanın IP'sinden (aynı ağ, aynı /64) çerezi kullanırsa görünmez.
- UA kopyalanırsa kural 1 varsayılanda görünmez (bkz. yukarı).
- Yalnızca özet alanı olan loglarda çalışır.

## Bellek

En fazla 100 000 oturum (doluysa yeni oturumlar izlenmez, sayılır), oturum başına en fazla 8 (kaynak, UA)
çifti; 24 saat görülmeyen oturum silinir.
