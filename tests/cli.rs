//! Derlenmiş ikiliyle komut satırı davranışı (Faz 7.15). Her test kendi geçici dizininde çalışır:
//! projenin `olaylar.db` / `ayarlar.json` / `panel-sifre.hash` dosyalarına dokunulmaz.

use std::path::PathBuf;
use std::process::{Command, Output};

fn dizin(ad: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("pg-cli-{}-{ad}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn calistir(dizin: &PathBuf, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_portfoy-guard"))
        .args(args)
        .current_dir(dizin)
        .output()
        .unwrap()
}

#[test]
fn uyumsuz_secenekler_cikis_kodu_2_ve_dosya_olusmaz() {
    let d = dizin("uyumsuz");
    for args in [
        &["--dogrula", "--panel"][..],
        &["--benchmark", "a.log", "--tekrar-oynat", "b.log"],
        &["--acikla", "x", "--db", "x.db"],
    ] {
        let c = calistir(&d, args);
        assert_eq!(c.status.code(), Some(2), "{args:?}");
        let hata = String::from_utf8_lossy(&c.stderr);
        assert!(hata.contains("Hata:"), "{hata}");
    }
    let hata = String::from_utf8_lossy(&calistir(&d, &["--dogrula", "--panel"]).stderr).into_owned();
    assert!(hata.contains("--dogrula") && hata.contains("--panel"), "{hata}");
    assert_eq!(std::fs::read_dir(&d).unwrap().count(), 0, "hata durumunda dosya oluştu");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn sifre_sifirlama_olay_veritabani_acmaz() {
    let d = dizin("sifre");
    let c = calistir(&d, &["--panel-sifresi-sifirla", "--ayarlar", "ayarlar.json"]);
    assert_eq!(c.status.code(), Some(0), "{}", String::from_utf8_lossy(&c.stderr));
    assert!(d.join("panel-sifre.hash").is_file());
    assert!(
        !d.join("olaylar.db").exists(),
        "şifre sıfırlama olay veritabanı oluşturdu"
    );
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn dogrula_olmayan_veritabaninda_1() {
    let d = dizin("dogrula");
    let c = calistir(&d, &["--dogrula", "--db", "yok.db", "--ayarlar", "yok.json"]);
    assert_eq!(c.status.code(), Some(1));
    assert!(!d.join("yok.db").exists());
    let _ = std::fs::remove_dir_all(&d);
}
