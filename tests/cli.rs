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

/// Tek seferlik tarama alarmları geçici veritabanına yazar; `--korelasyon` onları tek saldırı zincirine bağlar
/// ve veritabanını değiştirmez (salt-okunur).
#[test]
fn korelasyon_taramadan_kaba_kuvvete_zinciri_gosterir() {
    let d = dizin("korelasyon");
    let ip = "203.0.113.44";
    let satir = |dk: u32, sn: u32, metot: &str, yol: &str, durum: u16| {
        format!("{ip} - - [29/Nov/2026:10:{dk:02}:{sn:02} +0300] \"{metot} {yol} HTTP/1.1\" {durum} 10 \"-\" \"curl/8.10.1\"\n")
    };
    let mut log = String::new();
    log += &satir(0, 1, "GET", "/.env", 404);
    log += &satir(0, 2, "GET", "/.git/config", 404);
    log += &satir(10, 0, "GET", "/islemler?id=1%27%20OR%20%271%27%3D%271", 200);
    for sn in 0..40 {
        log += &satir(30, sn, "POST", "/giris", 401);
    }
    // Ayrı bir kaynak yalnızca tarar: zincir değil.
    log += "198.51.100.9 - - [29/Nov/2026:10:05:00 +0300] \"GET /.env HTTP/1.1\" 404 10 \"-\" \"curl/8.10.1\"\n";
    std::fs::write(d.join("access.log"), log).unwrap();

    let c = calistir(&d, &["access.log", "--db", "olaylar.db", "--ayarlar", "yok.json"]);
    assert_eq!(c.status.code(), Some(0), "{}", String::from_utf8_lossy(&c.stderr));
    let once = std::fs::read(d.join("olaylar.db")).unwrap();

    let c = calistir(&d, &["--korelasyon", "--db", "olaylar.db", "--ayarlar", "yok.json"]);
    let cikti = String::from_utf8_lossy(&c.stdout).into_owned();
    assert_eq!(
        c.status.code(),
        Some(0),
        "{cikti}{}",
        String::from_utf8_lossy(&c.stderr)
    );
    assert!(cikti.contains("1 zincir"), "{cikti}");
    assert!(cikti.contains(ip), "{cikti}");
    assert!(
        cikti.contains("keşif → ilk erişim → kimlik bilgisi erişimi (ilerleyen)"),
        "{cikti}"
    );
    assert!(!cikti.contains("198.51.100.9"), "{cikti}");
    assert_eq!(
        std::fs::read(d.join("olaylar.db")).unwrap(),
        once,
        "korelasyon veritabanını değiştirdi"
    );

    let c = calistir(&d, &["--korelasyon", "--db", "yok.db", "--ayarlar", "yok.json"]);
    assert_eq!(c.status.code(), Some(1));
    assert!(!d.join("yok.db").exists());
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn sigma_kontrol_reddedileni_nedeniyle_yazar_cikis_1() {
    let d = dizin("sigma");
    let bas = "title: T\nlogsource:\n  category: webserver\ndetection:\n";
    std::fs::write(
        d.join("iyi.yml"),
        format!("{bas}  s:\n    cs-method: POST\n  condition: s\n"),
    )
    .unwrap();
    std::fs::write(
        d.join("kotu.yaml"),
        format!("{bas}  s:\n    c-uri|base64: x\n  condition: s\n"),
    )
    .unwrap();
    std::fs::write(d.join("yok-sayilir.txt"), "x").unwrap();
    let c = calistir(&d, &["--sigma-kontrol", "."]);
    let cikti = String::from_utf8_lossy(&c.stdout).into_owned();
    assert_eq!(c.status.code(), Some(1), "{cikti}");
    assert!(cikti.contains("yüklendi    iyi.yml: T"), "{cikti}");
    assert!(
        cikti.contains("reddedildi  kotu.yaml") && cikti.contains("base64"),
        "{cikti}"
    );
    assert!(cikti.contains("1 kural yüklendi, 1 reddedildi"), "{cikti}");
    std::fs::remove_file(d.join("kotu.yaml")).unwrap();
    assert_eq!(calistir(&d, &["--sigma-kontrol", "."]).status.code(), Some(0));
    let _ = std::fs::remove_dir_all(&d);
}

/// 8.7: tek seferlik tarama ham depoyu ve zengin alarmı yazar; `--acikla-alarm` dayanak olayları gösterir,
/// veritabanını değiştirmez; olmayan alarmda çıkış 1.
#[test]
fn acikla_alarm_dayanak_olaylari_gosterir() {
    let d = dizin("acikla-alarm");
    let mut log = String::new();
    for sn in 0..6 {
        log +=
            &format!("203.0.113.61 - - [30/Nov/2026:10:00:0{sn} +0300] \"POST /giris HTTP/1.1\" 401 10 \"-\" \"x\"\n");
    }
    std::fs::write(d.join("access.log"), log).unwrap();
    let c = calistir(&d, &["access.log", "--db", "olaylar.db", "--ayarlar", "yok.json"]);
    assert_eq!(c.status.code(), Some(0), "{}", String::from_utf8_lossy(&c.stderr));
    assert!(d.join("olaylar-ham.db").is_file(), "ham depo oluşmadı");
    let once = std::fs::read(d.join("olaylar.db")).unwrap();
    let c = calistir(
        &d,
        &["--acikla-alarm", "1", "--db", "olaylar.db", "--ayarlar", "yok.json"],
    );
    let cikti = String::from_utf8_lossy(&c.stdout).into_owned();
    assert_eq!(c.status.code(), Some(0), "{cikti}");
    assert!(cikti.contains("brute_force") && cikti.contains("T1110.001"), "{cikti}");
    assert!(
        cikti.contains("Dayanak olaylar (5 gösteriliyor, toplam 5; ham depo acik)"),
        "{cikti}"
    );
    assert_eq!(std::fs::read(d.join("olaylar.db")).unwrap(), once);
    let c = calistir(
        &d,
        &["--acikla-alarm", "99", "--db", "olaylar.db", "--ayarlar", "yok.json"],
    );
    assert_eq!(c.status.code(), Some(1));
    let _ = std::fs::remove_dir_all(&d);
}
#[test]
fn json_kaynaklari_eslemeyle_okunur() {
    let d = dizin("json-kaynaklari");
    std::fs::write(d.join("web.log"), "").unwrap();
    let zaman = chrono::Utc::now().to_rfc3339();
    let mut kaynaklar = Vec::new();
    for (app, alan) in [("bir", "account"), ("iki", "usr")] {
        let log = format!("{app}.jsonl");
        let esleme = format!("{app}.json");
        let es = serde_json::json!({"uygulama":app, "zaman":"ts", "eylem":"event",
            "kullanici":alan, "degerler":{"ok":"authn_login_success"}});
        std::fs::write(d.join(&esleme), es.to_string()).unwrap();
        let olay = serde_json::json!({"ts":zaman, "event":"ok", alan:"admin", "gizli":"saklanmaz"});
        std::fs::write(d.join(&log), format!("{{bozuk\n{olay}\n")).unwrap();
        kaynaklar.push(serde_json::json!({"dosya":log, "esleme":esleme}));
    }
    let ayar = serde_json::json!({"kaynaklar":{"log_yolu":"web.log","json":kaynaklar}});
    std::fs::write(d.join("test.json"), ayar.to_string()).unwrap();
    let c = calistir(&d, &["--ayarlar", "test.json", "--db", "test.db"]);
    assert!(c.status.success(), "{}", String::from_utf8_lossy(&c.stderr));
    let db = rusqlite::Connection::open(d.join("test-ham.db")).unwrap();
    let adet:i64 = db.query_row("SELECT COUNT(DISTINCT uygulama) FROM olaylar WHERE kullanici='admin' AND eylem='authn_login_success' AND ayrinti NOT LIKE '%saklanmaz%'",[],|s|s.get(0)).unwrap();
    assert_eq!(adet, 2);
    assert!(String::from_utf8_lossy(&c.stdout).contains("2 bozuk"));
    drop(db);
    std::fs::remove_dir_all(d).unwrap();
}
