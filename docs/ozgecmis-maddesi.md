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
> **~315k log lines/s**.

Kısa sürüm:

> Rust security monitor; new distributed-login detector caught 88/100 simulated credential-stuffing and
> spraying episodes (correct alarm type) that per-IP rules missed (0 false positives in 10M lines, ~315k lines/s).

## Türkçe

> Rust ile uygulama farkında bir güvenlik izleme servisi (**portfoy-guard**) geliştirdim: log analizi, hesap
> risk skoru, oturum ele geçirme ve IDOR tespiti, dış çapalı hash zincirli denetim kaydı. Dağıtık giriş
> saldırıları için bir dedektör (düşük hızlı credential stuffing için popülasyon düzeyinde kural, spraying için
> yavaş tek kaynak kuralı) ve saldırı simülatörü tasarladım; IP başına brute force kuralının hiç yakalamadığı
> simüle edilmiş 100 dağıtık saldırı bölümünün **88'inde doğru türde alarm** üretti (stuffing 50/50, spray
> 38/50), **10 M sentetik log satırında 0 yanlış pozitif**, saniyede **~315 bin satır**.

## Rakamların kaynağı

| Rakam | Nereden |
|---|---|
| 88/100 | 5 tohum × (10 stuffing + 10 spray), "tür ve kampanya uyumlu" ölçü (Faz 7.4): stuffing 50/50 (popülasyon kuralı) + spray 38/50 (36 bölüm yavaş tek-IP, 5 bölüm popülasyon kuralıyla); per-IP brute force 0/100 |
| 0 yanlış pozitif / 10 M | `dagitik_giris`: 5 M satır dağıtık saldırılı + 5 M satır saldırısız veri |
| ~315 k satır/sn | `--benchmark`, uçtan uca, 7 dedektör, kanalsız, tek ölçüm, Ryzen 5 7500F (2026-11-29) |

Önceki sürümde "90/100" yazıyordu: o, herhangi bir alarmın ve zamanı örtüşen her bölümün sayıldığı daha gevşek
"fark edildi" ölçüsüydü (spray 40/50). Faz 7.4'te iki ölçü ayrıldı; özgeçmişte sıkı olan kullanılır.

Mülakatta sorulursa söylenmesi gerekenler: veri sentetik ve üreteç aynı kişiden (döngüsellik; eşikler tek tohumda
ayarlandı, görülmemiş tohumlar ayrı raporlandı); YP=0 gerçek trafik iddiası değil; spray'i asıl yakalayan
popülasyon kuralı değil, kaynak başına çalışan yavaş tek-IP kuralı (popülasyon kuralının kanıtlanmış katkısı
stuffing'de); spray'in düşük hızlı kısmı kullanıcı adı olmadan ayırt edilemiyor.
