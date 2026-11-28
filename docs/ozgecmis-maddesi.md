# Özgeçmiş maddesi

Yalnızca ölçülmüş rakamlar ([olcumler.md](olcumler.md), [kiyas.md](kiyas.md)). "Simulated" kelimesi bilerek
korunmalı: sonuçlar sentetik etiketli veriden.

## İngilizce

> Built **portfoy-guard**, an application-aware security monitoring service in Rust (log analysis,
> account-risk scoring, session-hijack and IDOR detection, tamper-evident hash-chained audit log with external
> anchoring). Designed a population-level detector for distributed low-and-slow credential stuffing and an
> attack simulator; it detected **90% of simulated distributed attacks (90/100 episodes) that per-IP rules
> missed entirely**, with **0 false positives across 10M synthetic log lines**, at **~315k log lines/s**.

Kısa sürüm:

> Rust security monitor; population-level detector caught 90/100 simulated distributed credential-stuffing and
> spraying attacks that per-IP rules missed (0 false positives in 10M lines, ~315k lines/s).

## Türkçe

> Rust ile uygulama farkında bir güvenlik izleme servisi (**portfoy-guard**) geliştirdim: log analizi, hesap
> risk skoru, oturum ele geçirme ve IDOR tespiti, dış çapalı hash zincirli denetim kaydı. Dağıtık, düşük hızlı
> credential stuffing için popülasyon düzeyinde bir dedektör ve saldırı simülatörü tasarladım; IP başına
> kuralların hiç yakalamadığı simüle edilmiş dağıtık saldırıların **%90'ını (100 bölümde 90)** yakaladı,
> **10 M sentetik log satırında 0 yanlış pozitif**, saniyede **~315 bin satır**.

## Rakamların kaynağı

| Rakam | Nereden |
|---|---|
| 90/100 | 5 tohum × (10 stuffing + 10 spray): stuffing 50/50 + spray 40/50; per-IP kurallar 0/100 |
| 0 yanlış pozitif / 10 M | `dagitik_giris`: 5 M satır dağıtık saldırılı + 5 M satır saldırısız veri |
| ~315 k satır/sn | `--benchmark`, uçtan uca, 7 dedektör, kanalsız, tek ölçüm, Ryzen 5 7500F (2026-11-29) |

Mülakatta sorulursa söylenmesi gerekenler: veri sentetik ve üreteç aynı kişiden (döngüsellik; eşikler tek tohumda
ayarlandı, görülmemiş tohumlar ayrı raporlandı); YP=0 gerçek trafik iddiası değil; spray'in düşük hızlı kısmı
kullanıcı adı olmadan ayırt edilemiyor.
