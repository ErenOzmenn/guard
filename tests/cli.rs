//! Derlenmiş ikiliyle komut satırı davranışı (Faz 7.15). Her test kendi geçici dizininde çalışır:
//! projenin `olaylar.db` / `ayarlar.json` / `panel-kullanicilar.json` dosyalarına dokunulmaz.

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
fn kullanici_ekleme_ve_sifirlama() {
    let d = dizin("kullanici");
    // İlk kullanıcı yönetici olmalı.
    let c = calistir(&d, &["--kullanici-ekle", "ali", "--rol", "analist"]);
    assert_eq!(c.status.code(), Some(1));
    assert!(!d.join("panel-kullanicilar.json").exists());
    assert!(!d.join("olaylar.db").exists(), "reddedilen komut veritabanı açtı");

    let sifre = |c: &Output| {
        assert_eq!(c.status.code(), Some(0), "{}", String::from_utf8_lossy(&c.stderr));
        let cikti = String::from_utf8_lossy(&c.stdout).into_owned();
        let s = cikti.lines().find_map(|s| s.strip_prefix("Şifre: ")).unwrap();
        s.to_string()
    };
    let ilk = sifre(&calistir(&d, &["--kullanici-ekle", "ayse", "--rol", "yonetici"]));
    let yeni = sifre(&calistir(&d, &["--kullanici-sifirla", "ayse"]));
    assert_ne!(ilk, yeni);
    let dosya = std::fs::read_to_string(d.join("panel-kullanicilar.json")).unwrap();
    assert!(
        !dosya.contains(&ilk) && !dosya.contains(&yeni),
        "şifre düz metin yazıldı"
    );
    assert_eq!(calistir(&d, &["--kullanici-sifirla", "yok"]).status.code(), Some(1));
    // Dosya yazılamazsa kayıtta "basarili" görünmez.
    let gecici = d.join("panel-kullanicilar.json.tmp");
    std::fs::create_dir(&gecici).unwrap();
    assert_eq!(calistir(&d, &["--kullanici-sifirla", "ayse"]).status.code(), Some(1));
    let db = rusqlite::Connection::open(d.join("olaylar.db")).unwrap();
    let kayitlar: String = db
        .query_row(
            "SELECT GROUP_CONCAT(sonuc, ' ') FROM (SELECT sonuc FROM eylemler ORDER BY id)",
            [],
            |s| s.get(0),
        )
        .unwrap();
    drop(db);
    assert_eq!(kayitlar, "istendi basarili istendi basarili istendi basarisiz");
    // Hepsi denetim zincirinde (8.15).
    let c = calistir(&d, &["--dogrula"]);
    let cikti = String::from_utf8_lossy(&c.stdout).into_owned();
    assert_eq!(c.status.code(), Some(0), "{cikti}");
    assert!(cikti.contains("Eylem zinciri SAĞLAM: 6 kayıt"), "{cikti}");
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

/// Aynı IP'den birer saniye arayla 6 başarısız giriş; ilki `once` kadar önce.
fn basarisiz_girisler(once: chrono::TimeDelta) -> String {
    (0..6)
        .map(|sn| {
            let z = (chrono::Utc::now() - once + chrono::TimeDelta::seconds(sn)).format("%d/%b/%Y:%H:%M:%S %z");
            format!("203.0.113.61 - - [{z}] \"POST /giris HTTP/1.1\" 401 10 \"-\" \"x\"\n")
        })
        .collect()
}

/// `--acikla-alarm` çıktısının "Dayanak olaylar" bölümündeki satırlar.
fn dayanak_satirlari(cikti: &str) -> Vec<&str> {
    cikti
        .lines()
        .skip_while(|s| !s.starts_with("Dayanak olaylar"))
        .skip(1)
        .take_while(|s| s.starts_with("  "))
        .collect()
}

/// Saklama süresinden eski log taranınca alarm kalır, dayanakları taramanın sonunda silinir (8F.6). Komut satırı
/// bunu panel gibi açıkça söyler, boş alanlı satır basmaz.
#[test]
fn acikla_alarm_silinmis_dayanagi_soyler() {
    let d = dizin("acikla-eski");
    std::fs::write(d.join("access.log"), basarisiz_girisler(chrono::TimeDelta::days(42))).unwrap();
    let c = calistir(&d, &["access.log", "--db", "olaylar.db", "--ayarlar", "yok.json"]);
    assert_eq!(c.status.code(), Some(0), "{}", String::from_utf8_lossy(&c.stderr));
    let c = calistir(
        &d,
        &["--acikla-alarm", "1", "--db", "olaylar.db", "--ayarlar", "yok.json"],
    );
    let cikti = String::from_utf8_lossy(&c.stdout).into_owned();
    assert_eq!(c.status.code(), Some(0), "{cikti}");
    let dayanak = dayanak_satirlari(&cikti);
    assert_eq!(dayanak.len(), 5, "{cikti}");
    assert!(
        dayanak
            .iter()
            .all(|s| s.ends_with(": ham depoda yok (silinmiş ya da yazılamamış)") && !s.contains("ip=-")),
        "{cikti}"
    );
    let _ = std::fs::remove_dir_all(&d);
}

/// 8.7: tek seferlik tarama ham depoyu ve zengin alarmı yazar; `--acikla-alarm` dayanak olayları gösterir,
/// veritabanını değiştirmez; olmayan alarmda çıkış 1.
#[test]
fn acikla_alarm_dayanak_olaylari_gosterir() {
    let d = dizin("acikla-alarm");
    // Tarih bugüne göre: sabit tarih saklama süresini (30 gün) geçince dayanaklar taramanın sonunda silinir.
    std::fs::write(d.join("access.log"), basarisiz_girisler(chrono::TimeDelta::minutes(5))).unwrap();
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
    let dayanak = dayanak_satirlari(&cikti);
    assert_eq!(dayanak.len(), 5, "{cikti}");
    assert!(
        dayanak
            .iter()
            .all(|s| s.contains("http_istek basarisiz") && s.contains("ip=203.0.113.61") && s.contains("/giris")),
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

/// 8.10: ikinci bağımsız uygulama (ornekler/ikinci-uygulama, PowerShell) guard'a yalnızca eşleme dosyasıyla
/// bağlanır. Gerçek eşleme dosyaları ve uygulamadan alınmış sabit örnek kullanılır; zaman damgaları saklama
/// süresine takılmasın diye "şimdi"ye kaydırılır. İki uygulamanın `admin` hesabı ayrı varlıktır.
#[test]
fn ikinci_uygulama_yalnizca_eslemeyle_baglanir() {
    let kok = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let d = dizin("ikinci-uygulama");
    std::fs::write(d.join("web.log"), "").unwrap();
    std::fs::copy(kok.join("kaynaklar/ornek-uygulama.json"), d.join("ornek.json")).unwrap();
    std::fs::copy(kok.join("kaynaklar/portfoy-demo.json"), d.join("demo.json")).unwrap();
    let simdi = chrono::Utc::now().timestamp_millis();
    let ornek = std::fs::read_to_string(kok.join("test-data/ornek-uygulama.jsonl")).unwrap();
    let mut kaydirilmis = String::new();
    for (i, satir) in ornek.lines().enumerate() {
        let mut v: serde_json::Value = serde_json::from_str(satir).unwrap();
        v["@timestamp"] = serde_json::json!(simdi - 60_000 + i as i64);
        kaydirilmis.push_str(&format!("{v}\n"));
    }
    std::fs::write(d.join("ornek.jsonl"), kaydirilmis).unwrap();
    let demo = serde_json::json!({"ts": chrono::Utc::now().to_rfc3339(), "event": "authn_login_fail",
        "user": "admin", "ip": "203.0.113.40"});
    std::fs::write(d.join("demo.jsonl"), format!("{demo}\n")).unwrap();
    let ayar = serde_json::json!({"kaynaklar": {"log_yolu": "web.log", "json": [
        {"dosya": "ornek.jsonl", "esleme": "ornek.json"},
        {"dosya": "demo.jsonl", "esleme": "demo.json"}]}});
    std::fs::write(d.join("test.json"), ayar.to_string()).unwrap();

    let c = calistir(&d, &["--ayarlar", "test.json", "--db", "test.db"]);
    assert!(c.status.success(), "{}", String::from_utf8_lossy(&c.stderr));
    let cikti = String::from_utf8_lossy(&c.stdout);
    assert!(
        cikti.contains("(ornek-uygulama): 5 olay, 1 eşlenmeyen, 0 bozuk satır"),
        "{cikti}"
    );

    let db = rusqlite::Connection::open(d.join("test-ham.db")).unwrap();
    let mut s = db
        .prepare(
            "SELECT kaynak, eylem, sonuc, kullanici, kaynak_ip, makine FROM olaylar
             WHERE uygulama = 'ornek-uygulama' ORDER BY ms",
        )
        .unwrap();
    let satirlar: Vec<[String; 6]> = s
        .query_map([], |r| {
            Ok([r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?])
        })
        .unwrap()
        .map(|r| r.unwrap())
        .collect();
    let eylemler: Vec<&str> = satirlar.iter().map(|r| r[1].as_str()).collect();
    assert_eq!(
        eylemler,
        [
            "authn_login_fail",
            "authn_login_fail",
            "authn_login_success",
            "session_terminated",
            "authn_login_fail"
        ]
    );
    assert_eq!(satirlar[0][0], "json:ornek-uygulama");
    assert_eq!(
        satirlar[2][3..],
        ["admin".to_string(), "203.0.113.40".into(), "ornek-uygulama".into()]
    );
    assert_eq!(satirlar[4][3], "operator");
    // Aynı ad, aynı IP; ama iki uygulamanın admin'i iki ayrı (uygulama, kullanıcı) varlığı.
    let varlik: i64 = db
        .query_row(
            "SELECT COUNT(DISTINCT uygulama) FROM olaylar WHERE kullanici = 'admin'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(varlik, 2);
    drop(s);
    drop(db);
    std::fs::remove_dir_all(d).unwrap();
}

/// 8.10 kabulü: guard'ın kaynak kodunda ikinci uygulamaya özel bir şey yok. Bağlantı yalnızca
/// kaynaklar/ornek-uygulama.json'da; src/ altında uygulamanın adı ve alan adları geçmez.
#[test]
fn kaynak_kodda_ikinci_uygulamaya_ozel_kod_yok() {
    fn tara(yol: &std::path::Path, bulunan: &mut Vec<String>) {
        for g in std::fs::read_dir(yol).unwrap() {
            let p = g.unwrap().path();
            if p.is_dir() {
                tara(&p, bulunan);
            } else if let Ok(metin) = std::fs::read_to_string(&p) {
                for iz in ["ornek-uygulama", "actor.name", "client.address", "user.login"] {
                    if metin.contains(iz) {
                        bulunan.push(format!("{}: {iz}", p.display()));
                    }
                }
            }
        }
    }
    let mut bulunan = Vec::new();
    tara(
        &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut bulunan,
    );
    assert!(bulunan.is_empty(), "uygulamaya özel iz: {bulunan:?}");
}

/// 8.11 kabul 2, 7, 8 uçtan uca (iki JSON kaynağı, gerçek eşleme dosyaları, tek seferlik tarama):
/// - ornek-uygulama/root: 5 başarısız (dağıtık IP) + başarılı → TAM BİR alarm;
/// - portfoy-demo/admin 5 başarısız + ornek-uygulama/admin 4 başarısız + başarılı → alarm YOK (hesap uygulamaya bağlı);
/// - aynı IP'den 5 farklı hesap başarısız + biri başarılı → alarm YOK (NAT).
#[test]
fn hesap_tabanli_giris_tespiti_uctan_uca() {
    let kok = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let d = dizin("hesap-giris");
    std::fs::write(d.join("web.log"), "").unwrap();
    std::fs::copy(kok.join("kaynaklar/ornek-uygulama.json"), d.join("ornek.json")).unwrap();
    std::fs::copy(kok.join("kaynaklar/portfoy-demo.json"), d.join("demo.json")).unwrap();
    let bas = chrono::Utc::now() - chrono::TimeDelta::minutes(5);
    let ms = |s: i64| (bas + chrono::TimeDelta::seconds(s)).timestamp_millis();
    let ornek_satir = |s: i64, eylem: &str, ad: &str, ip: &str| {
        format!(
            "{}\n",
            serde_json::json!({"@timestamp": ms(s), "action": eylem, "actor": {"name": ad},
                "client": {"address": ip}, "host": {"name": "ornek-uygulama"}})
        )
    };
    let mut demo = String::new();
    for i in 0..5 {
        let ts = (bas + chrono::TimeDelta::seconds(i)).to_rfc3339();
        demo.push_str(&format!(
            "{}\n",
            serde_json::json!({"ts": ts, "event": "authn_login_fail", "user": "admin", "ip": "203.0.113.40"})
        ));
    }
    let mut ornek = String::new();
    let ipler = [
        "203.0.113.10",
        "198.51.100.11",
        "192.0.2.12",
        "203.0.113.13",
        "198.51.100.14",
    ];
    for (i, ip) in ipler.iter().enumerate() {
        ornek.push_str(&ornek_satir(10 + i as i64, "user.login.failure", "root", ip));
    }
    ornek.push_str(&ornek_satir(20, "user.login.success", "root", "203.0.113.99"));
    for i in 0..4 {
        ornek.push_str(&ornek_satir(30 + i, "user.login.failure", "admin", "203.0.113.40"));
    }
    ornek.push_str(&ornek_satir(40, "user.login.success", "admin", "203.0.113.40"));
    for (i, ad) in ["u1", "u2", "u3", "u4", "u5"].iter().enumerate() {
        ornek.push_str(&ornek_satir(50 + i as i64, "user.login.failure", ad, "203.0.113.50"));
    }
    ornek.push_str(&ornek_satir(60, "user.login.success", "u1", "203.0.113.50"));
    std::fs::write(d.join("demo.jsonl"), demo).unwrap();
    std::fs::write(d.join("ornek.jsonl"), ornek).unwrap();
    let ayar = serde_json::json!({"kaynaklar": {"log_yolu": "web.log", "json": [
        {"dosya": "demo.jsonl", "esleme": "demo.json"},
        {"dosya": "ornek.jsonl", "esleme": "ornek.json"}]}});
    std::fs::write(d.join("test.json"), ayar.to_string()).unwrap();

    let c = calistir(&d, &["--ayarlar", "test.json", "--db", "test.db"]);
    assert!(c.status.success(), "{}", String::from_utf8_lossy(&c.stderr));
    let db = rusqlite::Connection::open(d.join("test.db")).unwrap();
    let mut s = db
        .prepare("SELECT ip, aciklama FROM alarmlar WHERE tur = 'hesap_giris'")
        .unwrap();
    let alarmlar: Vec<(String, String)> = s
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(|r| r.unwrap())
        .collect();
    assert_eq!(alarmlar.len(), 1, "{alarmlar:?}");
    assert_eq!(alarmlar[0].0, "203.0.113.99");
    assert!(
        alarmlar[0].1.starts_with("ornek-uygulama/root: 5 başarısız"),
        "{alarmlar:?}"
    );
    drop(s);
    drop(db);
    std::fs::remove_dir_all(d).unwrap();
}

/// 8F.6: Her test kendi dizininde gerçek CLI'yi bir kez çalıştırır.
fn tarama(d: &std::path::PathBuf, kaynaklar: serde_json::Value) -> Output {
    let ayar = serde_json::json!({
        "kaynaklar": kaynaklar,
        "ham_depo": {"yol":"ham.sqlite", "saklama_gun":30, "kota_mb":10}
    });
    std::fs::write(d.join("tarama.json"), ayar.to_string()).unwrap();
    calistir(d, &["--ayarlar", "tarama.json", "--db", "alarm.sqlite"])
}

fn ham_okuyucu(d: &std::path::Path) -> rusqlite::Connection {
    rusqlite::Connection::open_with_flags(d.join("ham.sqlite"), rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap()
}

fn web_satiri(zaman: chrono::DateTime<chrono::Utc>, yol: &str, ajan: &str) -> String {
    let tarih = zaman.format("%d/%b/%Y:%H:%M:%S %z");
    format!("192.0.2.1 - - [{tarih}] \"GET {yol} HTTP/1.1\" 200 10 \"-\" \"{ajan}\"\n")
}

#[test]
fn tarama_8f6_ilk_komutta_sure_ve_bos_site_db() {
    let d = dizin("8f6-sure");
    let simdi = chrono::Utc::now();
    let log = web_satiri(simdi - chrono::TimeDelta::days(42), "/eski", "test") + &web_satiri(simdi, "/yeni", "test");
    std::fs::write(d.join("web.log"), log).unwrap();
    let c = tarama(&d, serde_json::json!({"log_yolu":"web.log", "site_db":""}));
    assert_eq!(c.status.code(), Some(0));
    let (adet, yol): (i64, String) = ham_okuyucu(&d)
        .query_row(
            "SELECT COUNT(*), json_extract(ayrinti, '$.yol') FROM olaylar",
            [],
            |s| Ok((s.get(0)?, s.get(1)?)),
        )
        .unwrap();
    assert_eq!(adet, 1, "42 günlük olay ilk taramada silinmeli");
    assert_eq!(yol, "/yeni");
    assert!(String::from_utf8_lossy(&c.stdout).contains("ham depo     1 olay"));
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn tarama_8f6_ilk_komutta_kota() {
    let d = dizin("8f6-kota");
    let simdi = chrono::Utc::now();
    let satir = web_satiri(simdi - chrono::TimeDelta::hours(1), "/urun", &"d".repeat(700));
    let log = satir.repeat(16_000) + &web_satiri(simdi, "/son", "test");
    std::fs::write(d.join("web.log"), log).unwrap();
    let c = tarama(&d, serde_json::json!({"log_yolu":"web.log"}));
    assert_eq!(c.status.code(), Some(0));
    let db = ham_okuyucu(&d);
    let bayt: i64 = db.query_row(
        "SELECT (page_count - freelist_count) * page_size FROM pragma_page_count(), pragma_freelist_count(), pragma_page_size()",
        [], |s| s.get(0)).unwrap();
    assert!(bayt <= 10 * 1024 * 1024, "ilk tarama sonunda {bayt} bayt");
    let son: i64 = db
        .query_row(
            "SELECT COUNT(*) FROM olaylar WHERE json_extract(ayrinti, '$.yol') = '/son'",
            [],
            |s| s.get(0),
        )
        .unwrap();
    assert_eq!(son, 1, "en yeni kayıt korunmalı");
    drop(db);
    std::fs::remove_dir_all(d).unwrap();
}

fn json_ayari(d: &std::path::Path) -> serde_json::Value {
    let kok = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("kaynaklar");
    std::fs::copy(kok.join("portfoy-demo.json"), d.join("demo.json")).unwrap();
    let olay =
        serde_json::json!({"ts":chrono::Utc::now().to_rfc3339(), "event":"authn_login_success", "user":"deneme"});
    std::fs::write(d.join("demo.jsonl"), format!("{olay}\n")).unwrap();
    serde_json::json!({"dosya":"demo.jsonl","esleme":"demo.json"})
}

#[test]
fn tarama_8f6_eksik_json_sonraki_kaynagi_engellemez() {
    let d = dizin("8f6-json");
    std::fs::write(d.join("web.log"), "").unwrap();
    let esleme = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("kaynaklar/ornek-uygulama.json");
    let eksik = serde_json::json!({"dosya":"eksik.jsonl", "esleme":esleme});
    let c = tarama(
        &d,
        serde_json::json!({"log_yolu":"web.log","json":[eksik, json_ayari(&d)]}),
    );
    assert_eq!(c.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&c.stdout).contains("eksik.jsonl"));
    let adet: i64 = ham_okuyucu(&d)
        .query_row(
            "SELECT COUNT(*) FROM olaylar WHERE kaynak='json:portfoy-demo' AND kullanici='deneme'",
            [],
            |s| s.get(0),
        )
        .unwrap();
    assert_eq!(adet, 1);
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn tarama_8f6_eksik_site_db() {
    let d = dizin("8f6-site-yok");
    std::fs::write(d.join("web.log"), "").unwrap();
    let c = tarama(&d, serde_json::json!({"log_yolu":"web.log","site_db":"eksik.sqlite"}));
    assert_eq!(c.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&c.stdout).contains("eksik.sqlite"));
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn tarama_8f6_site_sorgusu_basarisiz() {
    let d = dizin("8f6-site-sema");
    std::fs::write(d.join("web.log"), "").unwrap();
    rusqlite::Connection::open(d.join("semasiz.sqlite")).unwrap();
    let c = tarama(&d, serde_json::json!({"log_yolu":"web.log","site_db":"semasiz.sqlite"}));
    assert_eq!(c.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&c.stdout).contains("semasiz.sqlite"));
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn tarama_8f6_erisim_logu_hatasi_oncelikli() {
    let d = dizin("8f6-web-yok");
    let c = tarama(
        &d,
        serde_json::json!({"log_yolu":"yok.log","site_db":"eksik.sqlite","json":[json_ayari(&d)]}),
    );
    assert_eq!(c.status.code(), Some(1));
    let cikti = String::from_utf8_lossy(&c.stdout);
    assert!(cikti.contains("yok.log") && cikti.contains("eksik.sqlite"), "{cikti}");
    let adet: i64 = ham_okuyucu(&d)
        .query_row("SELECT COUNT(*) FROM olaylar", [], |s| s.get(0))
        .unwrap();
    assert_eq!(adet, 1);
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn tarama_8f6_tum_kaynaklar_okundu() {
    let d = dizin("8f6-tam");
    std::fs::write(d.join("web.log"), web_satiri(chrono::Utc::now(), "/test", "test")).unwrap();
    let site = rusqlite::Connection::open(d.join("site.sqlite")).unwrap();
    site.execute_batch(
        "CREATE TABLE kullanicilar (id, kullanici_adi);
         CREATE TABLE giris_denemeleri (id, kullanici_adi, ip, basarili, zaman);
         CREATE TABLE sifre_degisiklikleri (id, kullanici_id, ip, zaman);
         CREATE TABLE islemler (id, kullanici_id, sembol, tur, adet, fiyat, zaman);",
    )
    .unwrap();
    site.execute(
        "INSERT INTO giris_denemeleri VALUES (1, 'deneme', '192.0.2.1', 1, ?1)",
        [chrono::Utc::now().to_rfc3339()],
    )
    .unwrap();
    drop(site);
    let c = tarama(
        &d,
        serde_json::json!({"log_yolu":"web.log","site_db":"site.sqlite","json":[json_ayari(&d)]}),
    );
    assert_eq!(c.status.code(), Some(0), "{}", String::from_utf8_lossy(&c.stderr));
    let adet: i64 = ham_okuyucu(&d)
        .query_row("SELECT COUNT(DISTINCT kaynak) FROM olaylar", [], |s| s.get(0))
        .unwrap();
    assert_eq!(adet, 3);
    std::fs::remove_dir_all(d).unwrap();
}
