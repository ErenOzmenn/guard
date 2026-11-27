# portfoy-guard

Portföy yönetimi sitesinin yanında ayrı süreç olarak çalışan, Rust ile yazılmış güvenlik izleme servisi.
Logları ve (salt-okunur) veritabanını izler, şüpheli davranışta alarm üretir. Önce sadece alarm; otomatik ban en sona.

## Çalışma şekli (öğrenme projesi)
- Kullanıcı Rust öğreniyor. Her seferinde TEK küçük parça (bir dosya/fonksiyon) yaz, anlaşılmadan ilerleme.
- Her parçayı Türkçe açıkla: ownership, borrowing (`&`, `&mut`), `Result`/`Option`, lifetime, trait, async "neden böyle".
- Karmaşık macro/kütüphane kısa yollarından kaçın; okunabilir kod. Gerekirse alternatifi belirt.
- Her adımdan sonra `cargo run` / `cargo test` çalıştır, sonucu göster. Derleme hatasını NEDENİYLE açıkla.
- Parça bitince anlamlı bir `git commit` mesajı öner (kullanıcı kendisi commit'ler, `git diff` ile inceler).
- Ara sıra küçük bir parçayı alıştırma olarak kullanıcıya bırak.
- Bağımlılıklar `cargo add` ile eklenir, sürüm elle yazılmaz.

## Güvenlik kuralları
- Gerçek sırlar (.env, API anahtarı, şifre, token) projeye girmez, commit edilmez.
- Gerçek log verisi IP ve kullanıcı bilgisi maskelenmiş olmalı. Test verisinde belgeleme IP blokları kullan
  (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24).
- Veritabanı erişimi salt-okunur kullanıcıyla.
- Otomatik engelleme/silme/sistem komutu çalıştıran kod yazmadan önce kullanıcıya sor.
- Komut çalıştırmadan önce ne yapacağını söyle.
- Log satırları dahil tüm girdi güvenilmezdir: `panic!`/`unwrap` yerine `Result` dön.

## Aşamalar
1. access.log oku → `LogKaydi`; en çok 401/403 alan 10 IP (dosya I/O, regex, Result, HashMap)  ← ŞU AN
2. Brute force dedektörü, zaman penceresi (struct, ownership, chrono)
3. Injection kalıpları + alarm (trait, modüller)
4. Canlı takip + SQLite olay kaydı (tokio, async)
5. DB'den işlem anomalisi, risk skoru
6. Hash zincirli audit log, dashboard (axum)

## Bilinmeyenler (kullanıcıya sor, varsayma)
Arka uç dili, barındırma yeri, gerçek log formatı, veritabanı türü. İşletim sistemi: Windows (ileride WSL2).
