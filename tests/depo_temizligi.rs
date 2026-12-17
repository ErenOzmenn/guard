//! Git'e girmemesi gereken dosyayı commit'ten ÖNCE yakalar (2026-12-17: gerçek ham deponun `-wal` dosyası commit'lendi).
//! Yalnızca takip edilenlere değil, eklenmemiş ama yok sayılmayan dosyalara da bakılır: `kontrol.ps1` `git add`'den
//! önce çalışır. Sınırı: izinli türdeki bir dosyanın içine elle yazılmış sıradan bir şifreyi tanıyamaz.

use regex::bytes::Regex;
use std::path::Path;
use std::process::Command;

/// Bu yol depoda durabilir mi: izin listesi, tanınmayan her şey hayır. Yeni bir dosya türü bilerek buraya eklenir.
fn yol_izinli(yol: &str) -> bool {
    let (dizin, ad) = yol.rsplit_once('/').unwrap_or(("", yol));
    // Çalışan kurulumun dosyaları: hangi dizinde olursa olsun girmez.
    if ["ayarlar.json", "panel-kullanicilar.json", "guard.json"].contains(&ad) {
        return false;
    }
    if [".gitignore", ".env.example", "LICENSE"].contains(&ad) {
        return true;
    }
    let altinda = |kok: &str| dizin == kok || dizin.starts_with(&format!("{kok}/"));
    match ad.rsplit_once('.').map(|(_, uzanti)| uzanti) {
        Some("rs" | "md" | "js" | "css" | "html" | "toml" | "lock" | "yml" | "ps1") => true,
        Some("png" | "svg" | "csv") => altinda("docs"),
        Some("json") => altinda("kaynaklar") || altinda("kurallar"),
        Some("log" | "jsonl") => altinda("test-data"),
        _ => false,
    }
}

/// Adı ne olursa olsun içeriğinden tanınan sır ya da veri.
fn icerik_sorunu(veri: &[u8]) -> Option<&'static str> {
    if veri.starts_with(b"SQLite format 3\0") {
        return Some("SQLite veritabanı");
    }
    if veri.starts_with(&[0x37, 0x7f, 0x06, 0x82]) || veri.starts_with(&[0x37, 0x7f, 0x06, 0x83]) {
        return Some("SQLite WAL dosyası");
    }
    let var = |kalip: &str| Regex::new(kalip).unwrap().is_match(veri);
    if var(r"-----BEGIN [A-Z ]*PRIVATE KEY-----") {
        return Some("özel anahtar");
    }
    if var(r"\b[0-9]{8,10}:[A-Za-z0-9_-]{35}\b") {
        return Some("Telegram token'ına benzeyen metin");
    }
    None
}

/// `kok` deposunda takip edilen ve eklenmemiş (yok sayılmayan) dosyalardaki sorunlar. İçerik yazılmaz, yalnızca ad.
fn sorunlar(kok: &Path) -> Vec<String> {
    let c = Command::new("git")
        .args(["ls-files", "-z", "--cached", "--others", "--exclude-standard"])
        .current_dir(kok)
        .output()
        .unwrap();
    assert!(c.status.success(), "git ls-files çalışmadı");
    let mut sonuc = Vec::new();
    for ad in String::from_utf8_lossy(&c.stdout).split('\0').filter(|a| !a.is_empty()) {
        if !yol_izinli(ad) {
            sonuc.push(format!("{ad}: bu tür ya da yer izin listesinde yok"));
        }
        // Takip edilip diskten silinmiş dosya okunamaz; adı yine denetlendi.
        if let Some(s) = std::fs::read(kok.join(ad)).ok().and_then(|v| icerik_sorunu(&v)) {
            sonuc.push(format!("{ad}: {s}"));
        }
    }
    sonuc
}

#[test]
fn depoda_sir_ya_da_veri_dosyasi_yok() {
    let kok = Path::new(env!("CARGO_MANIFEST_DIR"));
    if !kok.join(".git").exists() {
        return; // Kaynak arşivinden derleniyor: denetlenecek depo yok.
    }
    let s = sorunlar(kok);
    assert!(s.is_empty(), "Git'e girmemesi gereken dosyalar:\n{}", s.join("\n"));
}

#[test]
fn yol_kurallari() {
    for yol in [
        "olaylar-ham.db-wal",
        "olaylar-ham.db-shm",
        "olaylar.db",
        "olaylar.goc-yedek-1.db",
        ".env",
        ".env.yerel",
        "ayarlar.json",
        "panel-kullanicilar.json",
        "panel-sifre.hash",
        "olaylar.capa",
        "logs/access.log",
        "kok.log",
        "test-data/olaylar.db",
        "docs/olaylar.csv.bak",
        "yedek.bundle",
        "sunucu.pem",
        "uzantisiz",
        "kaynaklar/panel-kullanicilar.json",
        "kurallar/ayarlar.json",
    ] {
        assert!(!yol_izinli(yol), "{yol} izinli sayıldı");
    }
    for yol in [
        "src/main.rs",
        "README.md",
        ".env.example",
        ".gitignore",
        "Cargo.lock",
        "LICENSE",
        "kurallar/sigma/sqli-sorgu.yml",
        "test-data/sample.log",
        "docs/ekran/1-alarm-ayrintisi.png",
    ] {
        assert!(yol_izinli(yol), "{yol} reddedildi");
    }
}

#[test]
fn icerik_kurallari() {
    let anahtar = format!("-----BEGIN {} KEY-----\nMII", "PRIVATE");
    let token = format!("TOKEN=123456789:{}", "A".repeat(35));
    for v in [
        &b"SQLite format 3\0...."[..],
        &[0x37, 0x7f, 0x06, 0x82, 0, 0],
        &[0x37, 0x7f, 0x06, 0x83, 0, 0],
        anahtar.as_bytes(),
        token.as_bytes(),
    ] {
        assert!(icerik_sorunu(v).is_some(), "{:?} yakalanmadı", &v[..4]);
    }
    assert_eq!(icerik_sorunu("sıradan metin 12:34".as_bytes()), None);
}

/// Yaşanan olay: yok sayılmayan bir veri dosyası henüz `git add` edilmemişken de yakalanır.
#[test]
fn eklenmemis_ve_zorla_eklenmis_dosya_yakalanir() {
    let d = std::env::temp_dir().join(format!("pg-depo-temiz-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let git = |args: &[&str]| {
        assert!(Command::new("git")
            .args(args)
            .current_dir(&d)
            .status()
            .unwrap()
            .success())
    };
    git(&["init", "-q"]);
    std::fs::write(d.join(".gitignore"), "*.db\n").unwrap();
    std::fs::write(d.join("a.rs"), "fn main() {}\n").unwrap();
    std::fs::write(d.join("olaylar.db"), "x").unwrap();
    assert!(sorunlar(&d).is_empty(), "yok sayılan dosya sorun sayıldı");
    std::fs::write(d.join("olaylar.db-wal"), "x").unwrap();
    assert_eq!(sorunlar(&d).len(), 1, "eklenmemiş dosya kaçtı");
    git(&["add", "-f", "olaylar.db"]);
    assert_eq!(sorunlar(&d).len(), 2, "zorla eklenen dosya kaçtı");
    // Tanıdık adla gizlenmiş veritabanı içeriğinden yakalanır.
    std::fs::write(d.join("not.md"), b"SQLite format 3\0").unwrap();
    assert_eq!(sorunlar(&d).len(), 3);
    let _ = std::fs::remove_dir_all(&d);
}
