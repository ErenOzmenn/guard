# Özgeçmiş maddesi

Yalnızca ölçülmüş rakamlar ([olcumler.md](olcumler.md), [kiyas.md](kiyas.md)). "Simulated" kelimesi bilerek
korunmalı: sonuçlar sentetik etiketli veriden.

## İngilizce

> Built **portfoy-guard**, an application-aware security monitoring service in Rust (log analysis,
> account-risk scoring, session-hijack and IDOR detection, tamper-evident hash-chained audit log with external
> anchoring). Designed a distributed-login detector (a population-level rule for low-and-slow credential
> stuffing plus a slow single-source rule for spraying) and an attack simulator; it raised a correctly typed
> alarm for **88 of 100 simulated distributed attack episodes** (50/50 stuffing, 38/50 spraying) that the
> per-IP brute-force rule missed entirely, with **0 false positives across 10M synthetic log lines**, at
> **~290k log lines/s**.

Kısa sürüm:

> Rust security monitor; new distributed-login detector caught 88/100 simulated credential-stuffing and
> spraying episodes (correct alarm type) that per-IP rules missed (0 false positives in 10M lines, ~290k lines/s).

## Türkçe

> Rust ile uygulama farkında bir güvenlik izleme servisi (**portfoy-guard**) geliştirdim: log analizi, hesap
> risk skoru, oturum ele geçirme ve IDOR tespiti, dış çapalı hash zincirli denetim kaydı. Dağıtık giriş
> saldırıları için bir dedektör (düşük hızlı credential stuffing için popülasyon düzeyinde kural, spraying için
> yavaş tek kaynak kuralı) ve saldırı simülatörü tasarladım; IP başına brute force kuralının hiç yakalamadığı
> simüle edilmiş 100 dağıtık saldırı bölümünün **88'inde doğru türde alarm** üretti (stuffing 50/50, spray
> 38/50), **10 M sentetik log satırında 0 yanlış pozitif**, saniyede **~290 bin satır**.

## SOC yönü (Faz 8, ayrı madde olarak)

> Extended it into a small SOC workflow: onboarding applications through a JSON field-mapping file only (shown with
> two independent apps), raw event store with secret redaction, alerts linked to their supporting events, role-based
> analyst cases with hand-over, and a hash-chained record of analyst actions. An end-to-end acceptance test runs the
> compiled binary through restarts, process kills and quota deletion; the account-takeover rule caught 249 of 250
> **simulated** guessing episodes inside its 15-minute window and, by design, misses slower ones (1 of 250).

> Guard'ı küçük bir SOC iş akışına genişlettim: uygulamalar yalnızca bir JSON alan eşlemesiyle bağlanıyor (iki bağımsız
> uygulamayla gösterildi), sırları ayıklanmış ham olay deposu, dayanak olaylarıyla birlikte açılan alarm, rol tabanlı
> vaka ve devir, hash zincirli analist eylem kaydı. Uçtan uca kabul testi derlenmiş programı yeniden başlatma, süreç
> öldürme ve kotayla silme altında çalıştırıyor. Hesap kuralı, 15 dakikalık penceresine sığan **simüle edilmiş** 250
> tahmin saldırısının 249'unu yakaladı; dakikalarca bekleyen yavaş tahminlerde 250'de 242.

## Rakamların kaynağı

| Rakam | Nereden |
|---|---|
| 88/100 | 5 tohum × (10 stuffing + 10 spray), "tür ve kampanya uyumlu" ölçü (Faz 7.4): stuffing 50/50 (popülasyon kuralı) + spray 38/50 (36 bölüm yavaş tek-IP, 5 bölüm popülasyon kuralıyla); per-IP brute force 0/100 |
| 0 yanlış pozitif / 10 M | `dagitik_giris`: 5 M satır dağıtık saldırılı + 5 M satır saldırısız veri |
| ~290 k satır/sn | `--benchmark`, uçtan uca, kanalsız, 3 çalıştırma (290-293 k), Ryzen 5 7500F (Faz 8F.8, 2026-12-27) |
| 249/250 ve 242/250 | `hesap_giris`, 5 tohum × 50 bölüm: tek ve dağıtık IP (Faz 8.11 ve 8.20), yavaş saldırı (aralar 4-10 dk; yavaş kural 2026-12-28, öncesinde 1/250). Sentetik veri |

Önceki sürümde "90/100" yazıyordu: o, herhangi bir alarmın ve zamanı örtüşen her bölümün sayıldığı daha gevşek
"fark edildi" ölçüsüydü (spray 40/50). Faz 7.4'te iki ölçü ayrıldı; özgeçmişte sıkı olan kullanılır.

2026-12-27'ye kadar hız "~315 k" yazıyordu: Faz 2'nin tek ölçümüydü. Kalıcı olay kimliği (Faz 8.3) hızı düşürdü, rakam
yeniden ölçülüp düzeltildi.

Mülakatta sorulursa söylenmesi gerekenler: veri sentetik ve üreteç aynı kişiden (döngüsellik; eşikler tek tohumda
ayarlandı, görülmemiş tohumlar ayrı raporlandı); YP=0 gerçek trafik iddiası değil; spray'i asıl yakalayan
popülasyon kuralı değil, kaynak başına çalışan yavaş tek-IP kuralı (popülasyon kuralının kanıtlanmış katkısı
stuffing'de); spray'in düşük hızlı kısmı kullanıcı adı olmadan ayırt edilemiyor.
