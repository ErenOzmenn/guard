# Çalışma günlüğü

Kararlar, planlar ve plandan sapmalar. En yeni en altta.

## 2026-11-28

### 0.1 Güvenlik kod incelemesi
Plan: listelenen dosyaları saldırgan gözüyle oku; YOL_HARITASI'ndaki kontrol listesinin her maddesine
"sorun yok (neden)" ya da "bulgu" yaz; iddiaları bağımlılık kaynağından ve geçici DB ile doğrula. Kod değişmez.

Sonuç: `docs/guvenlik-inceleme.md`. 1 Yüksek, 6 Orta, 8 Düşük bulgu.
- Argon2 varsayılan parametreleri ve sabit zamanlı karşılaştırma crate kaynağından doğrulandı
  (argon2 0.6.0, phc 0.6.1).
- O6 (dış çapa yok) bilerek 4.3'e bırakıldı: planda zaten o adımın konusu.
- Makinede Python ve sqlite3 CLI yok; `--dogrula` kurcalama denemesi birim testlerine dayanıyor,
  binary yalnızca sağlam DB üzerinde denendi.
- `cargo install --locked cargo-audit cargo-deny` 0.2 için kuruldu.
