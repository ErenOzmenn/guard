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

### 0.1b Bulguları düzelt
Plan: her Yüksek/Orta bulgu için önce kırmızı test, sonra düzeltme, ayrı commit.
- Y1: kırmızı 4 test (20 000 uydurma ad, sert sınır, tek kullanıcıya 10 000 deneme, IP kümesi).
  Karar: sınır dolunca yalnızca başarısız giriş olayları atlanır; başarılı giriş/işlem gibi profil
  kuran olaylar profili olmayan bir girdiyi çıkarıp yer açar. Uydurma ad gerçek hesabı itemez.
  Sınır dolu IP kümesinde yeni IP eklenmez (sonraki her farklı IP "yeni" sayılmaya devam eder: bilinçli).
- O1+O5: kırmızı testte 20 paralel yanlış denemenin 20'si de doğrulamaya ulaştı. Deneme artık doğrulamadan
  önce aynı kilit altında kaydediliyor, eşzamanlı Argon2 en fazla 2. Şifre değiştirme aynı sayacı kullanır.
- O2: kontrol karakterleri konsolda `\u{1b}` biçiminde kaçırılıyor (tek nokta: `KonsolKanali`).
- O3: kırmızı testte okuma hatası sonrası 3 yerine 1 olay geldi (olay kaybı doğrulandı). Satır düzeyi
  hata atlanır, sorgu düzeyi hatada id'ler ilerlemez.
- O4: kırmızı testte NULL'lanan hash'ler yeniden mühürlenip zincir "sağlam" çıktı. Mühürleme artık
  yalnızca şema göçüyle aynı işlemde. Kullanıcının mevcut olaylar.db'si zaten göç görmüş, etkilenmez.
- Ertelenen: O6 → 4.3 (plan adımı). D1–D8 Düşük: `docs/guvenlik-inceleme.md`'de gerekçeleriyle.

### 0.2 Kalite kapıları
Plan: `scripts/kontrol.ps1` (fmt, clippy -D warnings, test, audit, deny), `deny.toml`, `forbid(unsafe_code)`,
CI dosyası.
- Kod daha önce hiç rustfmt'ten geçmemişti. `rustfmt.toml` ile `max_width = 120` seçildi (Türkçe uzun
  tanımlayıcılar; 100'de çok fazla satır bölünüyordu) ve tek seferde biçimlendirildi (16 dosya, yalnızca biçim).
- Clippy: 4 `manual_is_multiple_of`, 2 test içi `field_reassign_with_default` düzeltildi. `--all-targets` ile
  testler de kapsamda.
- `cargo audit`: 226 crate, bilinen açık yok. Tek uyarı RUSTSEC-2026-0543 (chrono bakımsız, düzeltilmiş
  sürüm yok). **Karar:** `--deny warnings` KULLANILIYOR ama bu kimlik `--ignore` ile ve deny.toml'da gerekçeyle
  istisna. Böylece yeni bir bakımsız/yanked uyarısı kapıyı kırmızıya çevirir; bilinen tek uyarı görünür kalır.
  chrono'nun yerine geçecek crate (ör. jiff) ayrı bir iş olarak değerlendirilmeli; şimdilik açık sayılmaz.
- `cargo deny`: proje crate'i lisanssız olduğu için hata verdi. `publish = false` eklendi (yayımlanmayacak),
  lisans kararı Faz 6'da kullanıcıya sorulacak. Kullanılmayan `BSD-2-Clause` izni çıkarıldı.
  Kalan uyarılar: `core-foundation` ve `syn` iki sürüm (reqwest/rustls ve derive zinciri); `multiple-versions = "warn"`.
- Kodda `unsafe` yok → `#![forbid(unsafe_code)]`.
- `.github/workflows/ci.yml` hazır (Linux + Windows; push yapılmadı).
- Not: Windows PowerShell 5.1 BOM'suz UTF-8 betikteki Türkçe karakterleri bozuyor; `kontrol.ps1` BOM'lu.
- Araç: cargo-audit ve cargo-deny 0.22.2 `cargo install --locked` ile kuruldu.
