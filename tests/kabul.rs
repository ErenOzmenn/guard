//! Pilot 1 kabul senaryosu (Faz 8.21): GOREVLER_FAZ8.md'deki 1-11. maddeler, derlenmiş ikiliyle uçtan uca.
//! Her test kendi geçici dizininde, boş bir yerel portta çalışır; projenin veritabanına ve ayarlarına dokunmaz.
//!
//! - `ekip_vakayi_birlikte_kapatir`: 1, 2, 3, 4, 5, 8, 10, 11
//! - `yeniden_baslatmada_tam_bir_alarm`: 6a, 6b, 6c (alarm kalıcı, konum değil)
//! - `rastgele_anlarda_kesinti`: 6c (her iki sıra için değişmez: konum ilerlediyse alarm yazılmıştır)
//! - `hesap_uygulamaya_bagli_ikinci_uygulama_eslemeyle`: 7, 9 (9 yalnızca alan eşlemesi, sabit dosya)

use serde_json::{json, Value};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

const PROGRAM: &str = env!("CARGO_BIN_EXE_portfoy-guard");
/// Sahte sırlar (hiçbiri gerçek değil).
const TOKEN: &str = "eyJhbGciOiJIUzI1NiJ9.c2FodGUtc2lyLWthYnVs.Zx81KqPvT7mWn3RbYc5LdHgJ";
const KISA_SIR: &str = "mavikedi77";
const UYGULAMA_PAROLASI: &str = "deneme-parolasi-4417";

struct Ortam {
    dizin: PathBuf,
    port: u16,
    sunucu: Option<Child>,
}

impl Drop for Ortam {
    fn drop(&mut self) {
        self.kes();
        if !std::thread::panicking() {
            let _ = std::fs::remove_dir_all(&self.dizin);
        }
    }
}

impl Ortam {
    /// İki uygulama (gerçek eşleme dosyalarıyla) ve erişim logu; hepsi boş başlar.
    fn yeni(ad: &str) -> Self {
        let dizin = std::env::temp_dir().join(format!("pg-kabul-{}-{ad}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dizin);
        std::fs::create_dir_all(&dizin).unwrap();
        let kok = Path::new(env!("CARGO_MANIFEST_DIR")).join("kaynaklar");
        for e in ["portfoy-demo.json", "ornek-uygulama.json"] {
            std::fs::copy(kok.join(e), dizin.join(e)).unwrap();
        }
        for log in ["web.log", "demo.jsonl", "ornek.jsonl"] {
            std::fs::write(dizin.join(log), "").unwrap();
        }
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|d| d.local_addr())
            .unwrap()
            .port();
        let o = Ortam {
            dizin,
            port,
            sunucu: None,
        };
        o.ayar_yaz(json!({}));
        o
    }

    fn ayar_yaz(&self, ham_depo: Value) {
        let ayar = json!({
            "panel": {"port": self.port},
            "ham_depo": ham_depo,
            "kaynaklar": {"log_yolu": "web.log", "json": [
                {"dosya": "demo.jsonl", "esleme": "portfoy-demo.json"},
                {"dosya": "ornek.jsonl", "esleme": "ornek-uygulama.json"}]}
        });
        std::fs::write(self.dizin.join("guard.json"), ayar.to_string()).unwrap();
    }

    fn komut(&self, args: &[&str]) -> Command {
        let mut k = Command::new(PROGRAM);
        k.args(args)
            .args(["--ayarlar", "guard.json", "--db", "olaylar.db"])
            .env_remove("TELEGRAM_BOT_TOKEN")
            .current_dir(&self.dizin);
        k
    }

    fn calistir(&self, args: &[&str]) -> Output {
        self.komut(args).output().unwrap()
    }

    /// Servisi başlatır; çıktısı `cikti.txt` ve `hata.txt` sonuna eklenir (sır taraması bunlara da bakar).
    /// İlk açılış `--bastan` ile yapılmalı: kayıtlı konumu olmayan kaynak, dosyanın AÇILDIĞI andaki sonundan izlenir;
    /// yavaş makinede testin yazdığı ilk satırlar açılıştan önceye denk gelip atlanır (tek çekirdekte üretildi).
    fn baslat(&mut self, args: &[&str]) {
        let ac = |ad: &str| {
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(self.dizin.join(ad))
                .unwrap()
        };
        let once = self.oku("cikti.txt").matches("Takip ediliyor").count();
        let cocuk = self
            .komut(args)
            .stdin(Stdio::null())
            .stdout(ac("cikti.txt"))
            .stderr(ac("hata.txt"))
            .spawn()
            .unwrap();
        self.sunucu = Some(cocuk);
        self.bekle("servis açılmadı", || {
            (self.oku("cikti.txt").matches("Takip ediliyor").count() > once).then_some(())
        });
    }

    /// Süreci düzgün kapatmadan sonlandırır (tampon boşaltılmaz): kesinti ve yeniden başlatma için aynı yol.
    fn kes(&mut self) {
        if let Some(mut c) = self.sunucu.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }

    fn oku(&self, ad: &str) -> String {
        String::from_utf8_lossy(&std::fs::read(self.dizin.join(ad)).unwrap_or_default()).into_owned()
    }

    fn ekle(&self, log: &str, satirlar: &[String]) {
        let mut metin = satirlar.join("\n");
        metin.push('\n');
        let mut d = std::fs::OpenOptions::new()
            .append(true)
            .open(self.dizin.join(log))
            .unwrap();
        d.write_all(metin.as_bytes()).unwrap();
    }

    /// Koşul sağlanana kadar bekler (en çok 60 sn; CI makineleri yavaş olabilir).
    fn bekle<T>(&self, ne: &str, mut kosul: impl FnMut() -> Option<T>) -> T {
        let bas = Instant::now();
        loop {
            if let Some(t) = kosul() {
                return t;
            }
            assert!(
                bas.elapsed() < Duration::from_secs(60),
                "{ne}\n{}\n{}",
                self.oku("cikti.txt"),
                self.oku("hata.txt")
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn db(&self, ad: &str) -> rusqlite::Connection {
        let b = rusqlite::Connection::open(self.dizin.join(ad)).unwrap();
        b.busy_timeout(Duration::from_secs(10)).unwrap();
        b
    }

    /// `hesap_giris` alarmları: (açıklama, dayanak olay kimlikleri).
    fn alarmlar(&self) -> Vec<(String, Vec<String>)> {
        let db = self.db("olaylar.db");
        let mut s = db
            .prepare("SELECT aciklama, dayanak FROM alarmlar WHERE tur = 'hesap_giris' ORDER BY id")
            .unwrap();
        s.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
            .unwrap()
            .map(|r| r.map(|(a, d)| (a, serde_json::from_str(&d).unwrap())).unwrap())
            .collect()
    }

    /// Dayanak kimliklerinin ham depodaki karşılığı: (eylem, kullanıcı).
    fn dayanak_olaylari(&self, kimlikler: &[String]) -> Vec<(String, String)> {
        let db = self.db("olaylar-ham.db");
        let hepsi: Vec<(String, String, String)> = db
            .prepare("SELECT kimlik, eylem, kullanici FROM olaylar WHERE kullanici IS NOT NULL")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .map(|r| r.unwrap())
            .collect();
        kimlikler
            .iter()
            .map(|k| {
                let o = hepsi.iter().find(|o| &o.0 == k);
                let o = o.unwrap_or_else(|| panic!("dayanak ham depoda yok: {k}"));
                (o.1.clone(), o.2.clone())
            })
            .collect()
    }

    /// Kaynağın kalıcı okuma konumu (bayt); hiç yazılmadıysa None.
    fn konum(&self, kaynak: &str) -> Option<u64> {
        let k: Option<String> = self
            .db("olaylar-ham.db")
            .query_row("SELECT konum FROM kaynak_konumlari WHERE kaynak = ?1", [kaynak], |r| {
                r.get(0)
            })
            .ok();
        k.and_then(|k| k.rsplit(':').next()?.parse().ok())
    }

    /// Dosyanın son satırının başladığı bayt.
    fn son_satir(&self, log: &str) -> u64 {
        let b = std::fs::read(self.dizin.join(log)).unwrap();
        let govde = &b[..b.len() - 1];
        govde.iter().rposition(|&c| c == b'\n').map_or(0, |i| i as u64 + 1)
    }

    /// Kaynağın son satırına kadar her şey kalıcı olana kadar bekler.
    fn yetis(&self, kaynak: &str, log: &str) {
        let son = self.son_satir(log);
        self.bekle(&format!("{kaynak} okunmadı"), || {
            self.konum(kaynak).filter(|&k| k >= son).map(|_| ())
        });
    }

    fn kullanici_ekle(&self, ad: &str, rol: &str) -> String {
        let c = self.calistir(&["--kullanici-ekle", ad, "--rol", rol]);
        assert!(c.status.success(), "{}", String::from_utf8_lossy(&c.stderr));
        let cikti = String::from_utf8_lossy(&c.stdout).into_owned();
        let s = cikti.lines().find_map(|s| s.strip_prefix("Şifre: ")).unwrap();
        s.to_string()
    }
}

/// Panele girmiş bir kullanıcı (kendi çereziyle).
struct Oturum {
    http: reqwest::Client,
    adres: String,
    cerez: String,
}

impl Oturum {
    async fn ac(o: &Ortam, ad: &str, sifre: &str) -> Self {
        let http = reqwest::Client::builder().no_proxy().build().unwrap();
        let adres = format!("http://127.0.0.1:{}", o.port);
        let bas = Instant::now();
        let cevap = loop {
            let c = http
                .post(format!("{adres}/api/giris"))
                .header("X-Guard-Istegi", "1")
                .json(&json!({"kullanici": ad, "sifre": sifre}))
                .send()
                .await;
            match c {
                Ok(c) => break c,
                Err(h) if bas.elapsed() > Duration::from_secs(30) => panic!("panel açılmadı: {h}"),
                Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
            }
        };
        assert_eq!(cevap.status(), 200, "{ad} giremedi");
        let cerez = cevap.headers()["set-cookie"].to_str().unwrap();
        let cerez = cerez.split(';').next().unwrap().to_string();
        Oturum { http, adres, cerez }
    }

    async fn istek(&self, metot: &str, yol: &str, govde: Value) -> (u16, Value) {
        let c = self
            .http
            .request(metot.parse().unwrap(), format!("{}{yol}", self.adres))
            .header("X-Guard-Istegi", "1")
            .header("Cookie", &self.cerez)
            .json(&govde)
            .send()
            .await
            .unwrap();
        (c.status().as_u16(), c.json().await.unwrap_or_default())
    }

    async fn al(&self, yol: &str) -> Value {
        let (kod, v) = self.istek("GET", yol, json!({})).await;
        assert_eq!(kod, 200, "{yol}: {v}");
        v
    }
}

/// Şu andan `sn` saniye öncesi.
fn once(sn: i64) -> chrono::DateTime<chrono::Utc> {
    chrono::Utc::now() - chrono::TimeDelta::seconds(sn)
}

fn web(yol: &str, ip: &str, ua: &str) -> String {
    let z = chrono::Local::now().format("%d/%b/%Y:%H:%M:%S %z");
    format!("{ip} - - [{z}] \"GET {yol} HTTP/1.1\" 200 10 \"-\" \"{ua}\"")
}

/// Birinci uygulamanın (portfoy-demo biçimi) giriş olayı.
fn demo(sn: i64, basarili: bool, hesap: &str, ip: &str) -> String {
    let olay = if basarili {
        "authn_login_success"
    } else {
        "authn_login_fail"
    };
    json!({"ts": once(sn).to_rfc3339(), "event": olay, "user": hesap, "ip": ip}).to_string()
}

/// İkinci uygulamanın (ornek-uygulama biçimi) giriş olayı: başka alan adları, unix milisaniye.
fn ornek(sn: i64, basarili: bool, hesap: &str, ip: &str) -> String {
    let olay = if basarili {
        "user.login.success"
    } else {
        "user.login.failure"
    };
    json!({"@timestamp": once(sn).timestamp_millis(), "action": olay, "actor": {"name": hesap},
        "client": {"address": ip}, "host": {"name": "ornek-uygulama"}})
    .to_string()
}

/// Beş başarısız giriş (eşik), `bas` saniye önceden başlayarak.
fn basarisizlar(bas: i64, hesap: &str, ip: &str) -> Vec<String> {
    (0..5).map(|i| demo(bas - i, false, hesap, ip)).collect()
}

/// Dizindeki hangi dosyalar bu metni içeriyor (girdi logları hariç)?
fn iceren_dosyalar(dizin: &Path, aranan: &str) -> Vec<String> {
    let girdi = ["web.log", "demo.jsonl", "ornek.jsonl"];
    let mut bulunan = Vec::new();
    let mut okunan = 0;
    for g in std::fs::read_dir(dizin).unwrap() {
        let g = g.unwrap();
        let ad = g.file_name().to_string_lossy().into_owned();
        if girdi.contains(&ad.as_str()) {
            continue;
        }
        let b = std::fs::read(g.path()).unwrap();
        okunan += 1;
        if b.windows(aranan.len()).any(|p| p == aranan.as_bytes()) {
            bulunan.push(ad);
        }
    }
    assert!(okunan >= 5, "taranacak dosyalar yok");
    bulunan
}

fn dizi(v: &Value) -> &Vec<Value> {
    v.as_array().unwrap_or_else(|| panic!("dizi değil: {v}"))
}

#[tokio::test]
async fn ekip_vakayi_birlikte_kapatir() {
    let mut o = Ortam::yeni("ekip");
    let yonetici = o.kullanici_ekle("yonetici", "yonetici");
    let (ayse, ali) = (o.kullanici_ekle("ayse", "analist"), o.kullanici_ekle("ali", "analist"));
    o.baslat(&["--panel", "--bastan"]);

    // Madde 1, 2, 8, 10: hedef hesap; aynı IP'den (NAT) başka bir hesap; tanınmayan alanda sahte sır.
    let ip = "203.0.113.20";
    let mut satirlar = basarisizlar(120, "hedef", ip);
    satirlar.push(demo(114, true, "hedef", ip));
    satirlar.push(demo(112, false, "komsu", ip));
    satirlar.push(demo(111, true, "komsu", ip));
    // Madde 8: aynı IP'den iki hesabın hataları (4 + 4) tek kişinin hatası sayılmaz.
    for i in 0..4 {
        satirlar.push(demo(100 - i, false, "ofis-a", "198.51.100.9"));
        satirlar.push(demo(100 - i, false, "ofis-b", "198.51.100.9"));
    }
    satirlar.push(demo(90, true, "ofis-a", "198.51.100.9"));
    satirlar.push(demo(89, true, "ofis-b", "198.51.100.9"));
    for s in &mut satirlar {
        let mut v: Value = serde_json::from_str(s).unwrap();
        v["debug_token"] = json!(TOKEN);
        v["parola"] = json!(UYGULAMA_PAROLASI);
        *s = v.to_string();
    }
    satirlar.push(format!("{{bozuk satır {TOKEN} {UYGULAMA_PAROLASI}"));
    satirlar.push(demo(80, true, "son", "192.0.2.5"));
    o.ekle("demo.jsonl", &satirlar);
    // Madde 10: URL sorgusunda token ve sıradan adlı parametrede kısa sır; satır SQL injection alarmı üretir.
    let saldiri = format!("/ara?q=%27%20UNION%20SELECT%20a,b--&renk={KISA_SIR}&oturum_izi={TOKEN}");
    o.ekle("web.log", &[web(&saldiri, "203.0.113.30", "x")]);
    o.yetis("json:portfoy-demo", "demo.jsonl");
    o.yetis("erisim_logu", "web.log");

    let alarmlar = o.alarmlar();
    assert_eq!(alarmlar.len(), 1, "tam bir alarm: {alarmlar:?}");

    // Madde 3: A kuralı, dayanak olayları ve hesabın son kayıtlarını görür; vakayı açar, not bırakır.
    let a = Oturum::ac(&o, "ayse", &ayse).await;
    let liste = a.al("/api/alarmlar").await;
    let alarm = dizi(&liste).iter().find(|x| x["tur"] == "hesap_giris").unwrap();
    let sqli = dizi(&liste).iter().find(|x| x["tur"] == "sql_injection").unwrap();
    let (id, sqli_id) = (alarm["id"].as_i64().unwrap(), sqli["id"].as_i64().unwrap());
    let ayrinti = a.al(&format!("/api/alarmlar/{id}")).await;
    assert_eq!(ayrinti["alarm"]["kural"], "guard:hesap_giris", "{ayrinti}");
    let eylemler = |v: &Value| -> Vec<(String, String)> {
        let m = |o: &Value, a: &str| o[a].as_str().unwrap_or("-").to_string();
        dizi(v).iter().map(|o| (m(o, "eylem"), m(o, "kullanici"))).collect()
    };
    let mut beklenen = vec![(String::from("authn_login_fail"), String::from("hedef")); 5];
    beklenen.push((String::from("authn_login_success"), String::from("hedef")));
    let mut dayanak = eylemler(&ayrinti["dayanak"]);
    dayanak.sort();
    assert_eq!(dayanak, beklenen);
    // Madde 8: komşu hesap "aynı hesap" değil, yalnızca "ilişkili olabilir" (aynı IP) bölümünde.
    assert!(eylemler(&ayrinti["ayni_hesap"]).iter().all(|e| e.1 == "hedef"));
    assert_eq!(dizi(&ayrinti["ayni_hesap"]).len(), 6);
    assert!(eylemler(&ayrinti["ayni_ip_iliskili_olabilir"])
        .iter()
        .any(|e| e.1 == "komsu"));

    let govde = json!({"baslik": "hedef hesabı", "alarmlar": [id, sqli_id]});
    let (kod, v) = a.istek("POST", "/api/vakalar", govde).await;
    assert_eq!(kod, 200, "{v}");
    let vaka = format!("/api/vakalar/{}", v["id"]);
    let govde = json!({"kime": "ayse", "beklenen": null});
    let (kod, v) = a.istek("POST", &format!("{vaka}/ata"), govde).await;
    assert_eq!(kod, 200, "{v}");
    let notu = "Kullanıcı arandı, giriş onun değil";
    let (kod, v) = a.istek("POST", &format!("{vaka}/not"), json!({"metin": notu})).await;
    assert_eq!(kod, 200, "{v}");

    // Madde 5: analist ayar değiştiremez (sunucu reddeder); geçerli gövdeyle.
    let y = Oturum::ac(&o, "yonetici", &yonetici).await;
    let mut ayar = y.al("/api/ayarlar").await;
    if let Some(ic) = ayar.get("ayarlar").cloned() {
        ayar = ic;
    }
    let once_ayar = o.oku("guard.json");
    ayar["hesap_giris"]["esik"] = json!(50);
    let (kod, v) = a.istek("PUT", "/api/ayarlar", ayar.clone()).await;
    assert_eq!(kod, 403, "{v}");
    assert_eq!(o.oku("guard.json"), once_ayar);

    // Madde 4: B notu okur, devralır, gerekçeyle kapatır (gerekçesiz kapatma reddedilir).
    let b = Oturum::ac(&o, "ali", &ali).await;
    let v = b.al(&vaka).await;
    assert_eq!(v["vaka"]["atanan"], "ayse");
    assert!(dizi(&v["gecmis"])
        .iter()
        .any(|g| g["not"] == notu && g["kullanici"] == "ayse"));
    assert_eq!(dizi(&v["alarmlar"]).len(), 2);
    let (kod, v) = b
        .istek(
            "POST",
            &format!("{vaka}/ata"),
            json!({"kime": "ali", "beklenen": "ayse"}),
        )
        .await;
    assert_eq!(kod, 200, "{v}");
    let kapat = format!("{vaka}/kapat");
    assert_eq!(b.istek("POST", &kapat, json!({"sonuc": "cozuldu"})).await.0, 400);
    let gerekce = "Şifre sıfırlandı, oturumlar kapatıldı";
    let (kod, v) = b
        .istek("POST", &kapat, json!({"sonuc": "cozuldu", "gerekce": gerekce}))
        .await;
    assert_eq!(kod, 200, "{v}");

    // Madde 5: vakayı kimin açıp kapattığı denetim kaydında (yalnızca yönetici okur); reddedilen istek de orada.
    assert_eq!(a.istek("GET", "/api/eylemler", json!({})).await.0, 403);
    let kayit = y.al("/api/eylemler").await;
    let kayit = kayit.get("eylemler").cloned().unwrap_or(kayit);
    let kim = |eylem: &str| -> Vec<String> {
        let e = dizi(&kayit).iter().filter(|k| k["eylem"] == eylem);
        e.map(|k| k["kullanici"].as_str().unwrap().to_string()).collect()
    };
    assert_eq!(
        (kim("vaka_ac"), kim("vaka_kapat")),
        (vec!["ayse".into()], vec!["ali".into()])
    );

    // Madde 10: sırlar. Token ve parola hiçbir dosyada (veritabanları, konsol çıktısı, hata çıktısı) yok.
    let cli = o.calistir(&["--acikla-alarm", &sqli_id.to_string()]);
    assert!(cli.status.success());
    let mut gosterim = vec![
        String::from_utf8_lossy(&cli.stdout).into_owned(),
        o.oku("cikti.txt"),
        o.oku("hata.txt"),
    ];
    let bas = once(3600).format("%Y-%m-%dT%H:%M:%SZ");
    let bitis = once(-60).format("%Y-%m-%dT%H:%M:%SZ");
    for yol in [
        String::from("/api/alarmlar"),
        String::from("/api/durum"),
        format!("/api/alarmlar/{sqli_id}"),
        vaka.clone(),
        format!("/api/olaylar?bas={bas}&bitis={bitis}&ip=203.0.113.30"),
    ] {
        gosterim.push(a.al(&yol).await.to_string());
    }
    for (i, g) in gosterim.iter().enumerate() {
        for sir in [TOKEN, KISA_SIR, UYGULAMA_PAROLASI] {
            assert!(!g.contains(sir), "gösterim {i} sırrı içeriyor: {sir}");
        }
    }
    assert!(
        gosterim[5].contains("renk=***"),
        "kısa sır maskeli görünmeli: {}",
        gosterim[5]
    );
    assert!(o.oku("cikti.txt").contains("sql_injection"), "konsol alarmı yazılmamış");
    for sir in [TOKEN, UYGULAMA_PAROLASI] {
        assert_eq!(iceren_dosyalar(&o.dizin, sir), Vec::<String>::new(), "{sir}");
    }

    // Madde 11: kota (en az 10 MB) dolar; en eski ham kayıtlar silinir, vaka kanıtı açılmaya devam eder.
    let dolgu = "d".repeat(700);
    let satirlar: Vec<String> = (0..16_000)
        .map(|i| web(&format!("/urun/{i}"), &format!("192.0.2.{}", i % 250 + 1), &dolgu))
        .collect();
    o.ekle("web.log", &satirlar);
    o.yetis("erisim_logu", "web.log");
    o.kes();
    o.ayar_yaz(json!({"kota_mb": 10}));
    o.baslat(&["--panel"]);
    o.bekle("kota silmedi", || {
        let n: i64 = o
            .db("olaylar-ham.db")
            .query_row("SELECT COUNT(*) FROM olaylar WHERE kullanici = 'hedef'", [], |r| {
                r.get(0)
            })
            .unwrap();
        (n == 0).then_some(())
    });
    let b = Oturum::ac(&o, "ali", &ali).await;
    let ayrinti = b.al(&format!("/api/alarmlar/{id}")).await;
    assert!(dizi(&ayrinti["dayanak"])
        .iter()
        .all(|d| d["durum"] == "ham depoda yok (silinmiş ya da yazılamamış)"));
    let v = b.al(&vaka).await;
    assert_eq!(
        (&v["vaka"]["durum"], &v["vaka"]["atanan"]),
        (&json!("cozuldu"), &json!("ali"))
    );
    let kanit = dizi(&v["kanit"]);
    let hedef: Vec<&Value> = kanit.iter().filter(|k| k["kullanici"] == "hedef").collect();
    assert_eq!(hedef.len(), 6, "{kanit:?}");
    assert!(v.to_string().contains(gerekce));
    let c = o.calistir(&["--dogrula"]);
    assert!(c.status.success(), "{}", String::from_utf8_lossy(&c.stdout));
}

#[test]
fn yeniden_baslatmada_tam_bir_alarm() {
    let mut o = Ortam::yeni("yeniden");
    let ip = "203.0.113.7";
    let kaynak = "json:portfoy-demo";
    let hatali = String::from("authn_login_fail");
    let dogru_dayanak = |o: &Ortam, alarm: &(String, Vec<String>), hesap: &str| {
        assert!(alarm.0.contains(&format!("portfoy-demo/{hesap}:")), "{alarm:?}");
        let mut d = o.dayanak_olaylari(&alarm.1);
        d.sort();
        let mut beklenen = vec![(hatali.clone(), hesap.to_string()); 5];
        beklenen.push((String::from("authn_login_success"), hesap.to_string()));
        assert_eq!(d, beklenen);
    };

    // 6b: başarısızlar, yeniden başlatma, sonra başarılı giriş → tam bir alarm.
    o.baslat(&["--takip", "--bastan"]);
    o.ekle("demo.jsonl", &basarisizlar(300, "bir", ip));
    o.yetis(kaynak, "demo.jsonl");
    assert!(o.alarmlar().is_empty());
    o.kes();
    o.ekle("demo.jsonl", &[demo(290, true, "bir", ip)]); // guard kapalıyken yazıldı
    o.baslat(&["--takip"]);
    o.yetis(kaynak, "demo.jsonl");
    assert_eq!(o.alarmlar().len(), 1);
    dogru_dayanak(&o, &o.alarmlar()[0], "bir");

    // 6a: aynı kayıtlar yeniden okunur (kayıtlı konumdan, baştan ve tek seferlik tarama) → ikinci alarm yok.
    o.kes();
    for args in [&["--takip"][..], &["--takip", "--bastan"]] {
        o.baslat(args);
        o.ekle("demo.jsonl", &[demo(200, true, "isaret", "192.0.2.9")]);
        o.yetis(kaynak, "demo.jsonl");
        // --bastan: konum hemen geçmişi geride bıraktığından, yeniden okumanın bittiği işaretle anlaşılır.
        std::thread::sleep(Duration::from_millis(2500));
        o.kes();
        assert_eq!(o.alarmlar().len(), 1, "{args:?}");
    }
    assert!(o.calistir(&[]).status.success());
    assert_eq!(o.alarmlar().len(), 1, "tek seferlik tarama");

    // 6c, alarm kalıcı ama konum ve ham olaylar değil: ham depo, alarmdan önceki haline döndürülür (ikisi tek
    // işlemde yazıldığı için kesintinin bıraktığı durum tam olarak budur).
    o.baslat(&["--takip"]);
    o.ekle("demo.jsonl", &basarisizlar(150, "iki", ip));
    o.yetis(kaynak, "demo.jsonl");
    o.kes();
    let ham = ["olaylar-ham.db", "olaylar-ham.db-wal", "olaylar-ham.db-shm"];
    let onceki: Vec<_> = ham.iter().map(|h| std::fs::read(o.dizin.join(h)).ok()).collect();
    o.baslat(&["--takip"]);
    o.ekle("demo.jsonl", &[demo(140, true, "iki", ip)]);
    o.bekle("ikinci alarm gelmedi", || (o.alarmlar().len() == 2).then_some(()));
    o.kes();
    let alarmlar = o.alarmlar();
    for (h, b) in ham.iter().zip(onceki) {
        match b {
            Some(b) => std::fs::write(o.dizin.join(h), b).unwrap(),
            None => drop(std::fs::remove_file(o.dizin.join(h))),
        }
    }
    assert!(
        o.konum(kaynak).unwrap() < o.son_satir("demo.jsonl"),
        "konum geride olmalı"
    );
    o.baslat(&["--takip"]);
    o.yetis(kaynak, "demo.jsonl");
    assert_eq!(o.alarmlar(), alarmlar, "tam bir alarm, aynı dayanak");
    dogru_dayanak(&o, &alarmlar[1], "iki");
}

/// 6c, iki sıra birden: süreç tetikleyen satırdan sonra değişik anlarda öldürülür. Her kesintide şu değişmez
/// aranır: kalıcı konum tetikleyen satırı geçtiyse alarm yazılmıştır ("konum var, alarm yok" hiç görülmez).
/// Sonunda her hesap için tam bir alarm ve altı dayanak olay.
#[test]
fn rastgele_anlarda_kesinti() {
    let mut o = Ortam::yeni("kesinti");
    let kaynak = "json:portfoy-demo";
    o.baslat(&["--takip", "--bastan"]);
    o.ekle("demo.jsonl", &[demo(600, true, "ilk", "192.0.2.1")]);
    o.yetis(kaynak, "demo.jsonl");
    let gecikmeler = [0u64, 100, 250, 400, 550, 700, 1200, 1900, 2100, 2600];
    let mut alarmsiz = 0;
    let mut konumsuz = 0;
    for (i, ms) in gecikmeler.iter().enumerate() {
        let hesap = format!("hesap{i}");
        let mut satirlar = basarisizlar(400 - i as i64 * 10, &hesap, "203.0.113.7");
        satirlar.push(demo(394 - i as i64 * 10, true, &hesap, "203.0.113.7"));
        o.ekle("demo.jsonl", &satirlar);
        std::thread::sleep(Duration::from_millis(*ms));
        o.kes();
        let alarm = o.alarmlar().iter().any(|a| a.0.contains(&format!("/{hesap}:")));
        let konum = o.konum(kaynak).unwrap() >= o.son_satir("demo.jsonl");
        assert!(alarm || !konum, "{ms} ms: konum ilerlemiş, alarm yok");
        alarmsiz += usize::from(!alarm);
        konumsuz += usize::from(alarm && !konum);
        o.baslat(&["--takip"]);
    }
    println!("kesinti: {alarmsiz} alarmdan önce, {konumsuz} alarm ile konum arasında, kalanı ikisinden sonra");
    o.yetis(kaynak, "demo.jsonl");
    let alarmlar = o.alarmlar();
    assert_eq!(alarmlar.len(), gecikmeler.len(), "{alarmlar:?}");
    for i in 0..gecikmeler.len() {
        let hesap = format!("hesap{i}");
        let a = alarmlar.iter().find(|a| a.0.contains(&format!("/{hesap}:"))).unwrap();
        let d = o.dayanak_olaylari(&a.1);
        assert!(d.len() == 6 && d.iter().all(|d| d.1 == hesap), "{d:?}");
    }
}

#[test]
fn hesap_uygulamaya_bagli_ikinci_uygulama_eslemeyle() {
    let mut o = Ortam::yeni("iki-uygulama");
    let ip = "203.0.113.40";
    o.baslat(&["--takip", "--bastan"]);
    // Madde 7: birinci uygulamada admin'e 5 başarısız, ikincide admin başarılı → alarm yok.
    o.ekle("demo.jsonl", &basarisizlar(100, "admin", ip));
    o.yetis("json:portfoy-demo", "demo.jsonl");
    o.ekle("ornek.jsonl", &[ornek(90, true, "admin", ip)]);
    o.yetis("json:ornek-uygulama", "ornek.jsonl");
    assert!(o.alarmlar().is_empty(), "{:?}", o.alarmlar());
    // Madde 9: farklı alan adlı ikinci uygulama yalnızca eşleme dosyasıyla bağlı ve kural onda da çalışıyor.
    let mut satirlar: Vec<String> = (0..5).map(|i| ornek(80 - i, false, "operator", ip)).collect();
    satirlar.push(ornek(70, true, "operator", ip));
    o.ekle("ornek.jsonl", &satirlar);
    o.yetis("json:ornek-uygulama", "ornek.jsonl");
    let a = o.alarmlar();
    assert_eq!(a.len(), 1);
    assert!(a[0].0.starts_with("ornek-uygulama/operator: 5 başarısız"), "{a:?}");
    assert_eq!(o.dayanak_olaylari(&a[0].1).len(), 6);
}

// --- 8F.4: ilk açılışta erişilemeyen kaynaklar ---

impl Oturum {
    // Dosyayı ancak takipçi ilk açmayı denedikten sonra değiştir. "Sağlıklı" ilk okumadan önce de görünebilir.
    async fn kaynak_bekle(&self, ad: &str, durum: &str) {
        let bas = Instant::now();
        loop {
            let ozet = self.al("/api/durum").await;
            if dizi(&ozet["kaynak_sagligi"])
                .iter()
                .any(|k| k["ad"] == ad && k["durum"] == durum && (durum == "okunamıyor" || k["son_okuma"].is_string()))
            {
                return;
            }
            assert!(
                bas.elapsed() < Duration::from_secs(15),
                "{ad} {durum} olmadı: {}",
                ozet["kaynak_sagligi"]
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

async fn paneli_ac(o: &mut Ortam) -> Oturum {
    let sifre = o.kullanici_ekle("ayse", "yonetici");
    o.baslat(&["--panel"]);
    Oturum::ac(o, "ayse", &sifre).await
}

#[tokio::test]
async fn gec_kaynak_json_yedi_olay_tek_alarm() {
    let mut o = Ortam::yeni("gec-json");
    let dosya = o.dizin.join("demo.jsonl");
    std::fs::remove_file(&dosya).unwrap();
    let a = paneli_ac(&mut o).await;
    let kaynak = "json:portfoy-demo";
    a.kaynak_bekle(kaynak, "okunamıyor").await;
    let ip = "203.0.113.7";
    let mut seri = basarisizlar(100, "gec", ip);
    seri.push(demo(90, true, "gec", ip));
    std::fs::write(dosya, format!("{}\n", seri.join("\n"))).unwrap();
    a.kaynak_bekle(kaynak, "sağlıklı").await;
    o.ekle("demo.jsonl", &[demo(80, true, "son", ip)]);
    o.yetis(kaynak, "demo.jsonl");
    let adet: i64 = o
        .db("olaylar-ham.db")
        .query_row("SELECT COUNT(*) FROM olaylar WHERE kaynak=?1", [kaynak], |s| s.get(0))
        .unwrap();
    assert_eq!(adet, 7);
    let alarmlar = o.alarmlar();
    assert_eq!(alarmlar.len(), 1);
    let dayanak = o.dayanak_olaylari(&alarmlar[0].1);
    assert_eq!(dayanak.len(), 6);
    assert!(dayanak.iter().all(|(_, ad)| ad == "gec"));
}

#[tokio::test]
async fn gec_kaynak_erisim_logu_panelde_duzelir() {
    let mut o = Ortam::yeni("gec-web");
    let dosya = o.dizin.join("web.log");
    std::fs::remove_file(&dosya).unwrap();
    let a = paneli_ac(&mut o).await;
    a.kaynak_bekle("erisim_logu", "okunamıyor").await;
    assert_eq!(
        a.al("/api/durum").await["kaynaklar"]["log_durumu"],
        "hata: kaynak okunamıyor"
    );
    std::fs::write(dosya, format!("{}\n", web("/ilk", "192.0.2.5", "test"))).unwrap();
    a.kaynak_bekle("erisim_logu", "sağlıklı").await;
    assert_eq!(a.al("/api/durum").await["kaynaklar"]["log_durumu"], "izleniyor");
    o.yetis("erisim_logu", "web.log");
    let yol: String = o
        .db("olaylar-ham.db")
        .query_row(
            "SELECT json_extract(ayrinti, '$.yol') FROM olaylar WHERE kaynak='erisim_logu'",
            [],
            |s| s.get(0),
        )
        .unwrap();
    assert_eq!(yol, "/ilk");
}

#[test]
fn gec_kaynak_erisim_logu_panelsiz_suruyor() {
    let mut o = Ortam::yeni("gec-panelsiz");
    let dosya = o.dizin.join("web.log");
    std::fs::remove_file(&dosya).unwrap();
    o.baslat(&["--takip"]);
    o.bekle("ilk açma hatası bildirilmedi", || {
        o.oku("hata.txt").contains("web.log").then_some(())
    });
    let satir = format!("{}\n", web("/yeni", "192.0.2.6", "test"));
    std::fs::write(dosya, satir.repeat(2)).unwrap();
    let bas = Instant::now();
    while o.konum("erisim_logu") != Some(o.son_satir("web.log")) {
        assert!(
            o.sunucu.as_mut().unwrap().try_wait().unwrap().is_none(),
            "takip kapandı"
        );
        assert!(bas.elapsed() < Duration::from_secs(15), "geç gelen satırlar okunmadı");
        std::thread::sleep(Duration::from_millis(100));
    }
    let adet: i64 = o
        .db("olaylar-ham.db")
        .query_row("SELECT COUNT(*) FROM olaylar WHERE kaynak_ip='192.0.2.6'", [], |s| {
            s.get(0)
        })
        .unwrap();
    assert_eq!(adet, 2);
}

#[tokio::test]
async fn gec_kaynak_mevcut_dosya_sondan_baslar() {
    let mut o = Ortam::yeni("eski-json");
    let ip = "198.51.100.2";
    o.ekle("demo.jsonl", &basarisizlar(100, "eski", ip));
    let a = paneli_ac(&mut o).await;
    a.kaynak_bekle("json:portfoy-demo", "sağlıklı").await;
    o.ekle("demo.jsonl", &[demo(90, true, "eski", ip)]);
    o.yetis("json:portfoy-demo", "demo.jsonl");
    assert!(o.alarmlar().is_empty());
    let adet: i64 = o
        .db("olaylar-ham.db")
        .query_row("SELECT COUNT(*) FROM olaylar", [], |s| s.get(0))
        .unwrap();
    assert_eq!(adet, 1);
}

#[tokio::test]
async fn gec_kaynak_kayitli_konumu_korur() {
    let mut o = Ortam::yeni("gec-konum");
    let ip = "192.0.2.7";
    o.ekle("demo.jsonl", &basarisizlar(120, "devam", ip));
    assert!(o.calistir(&[]).status.success());
    let dosya = o.dizin.join("demo.jsonl");
    let bekleyen = o.dizin.join("bekleyen");
    std::fs::rename(&dosya, &bekleyen).unwrap();
    o.ekle("bekleyen", &[demo(100, true, "devam", ip)]);
    let a = paneli_ac(&mut o).await;
    a.kaynak_bekle("json:portfoy-demo", "okunamıyor").await;
    std::fs::rename(bekleyen, dosya).unwrap();
    a.kaynak_bekle("json:portfoy-demo", "sağlıklı").await;
    o.yetis("json:portfoy-demo", "demo.jsonl");
    let alarmlar = o.alarmlar();
    assert_eq!(alarmlar.len(), 1);
    assert!(alarmlar[0].0.contains("devam: 5 başarısız"), "{alarmlar:?}");
    assert_eq!(alarmlar[0].1.len(), 6);
}

#[tokio::test]
async fn gec_kaynak_site_gecmisi_sessiz_yeni_giris_alarm() {
    let mut o = Ortam::yeni("gec-site");
    let sifre = o.kullanici_ekle("ayse", "yonetici");
    o.baslat(&["--panel", "--site-db", "site.sqlite"]);
    let a = Oturum::ac(&o, "ayse", &sifre).await;
    a.kaynak_bekle("site_db", "okunamıyor").await;
    // Sonraki deneme de başarısız olsun. Aynı kesinti için uyarı yinelenmemeli.
    tokio::time::sleep(Duration::from_millis(5200)).await;
    assert_eq!(o.oku("hata.txt").matches("Uyarı:").count(), 1, "{}", o.oku("hata.txt"));
    let site = o.db("hazir.sqlite");
    site.execute_batch(
        "CREATE TABLE kullanicilar (id, kullanici_adi);
         CREATE TABLE giris_denemeleri (id INTEGER PRIMARY KEY, kullanici_adi, ip, basarili, zaman);
         CREATE TABLE sifre_degisiklikleri (id, kullanici_id, ip, zaman);
         CREATE TABLE islemler (id, kullanici_id, sembol, tur, adet, fiyat, zaman);",
    )
    .unwrap();
    let seri = |db: &rusqlite::Connection, ad: &str, sn: i64| {
        for i in 0..6 {
            db.execute(
                "INSERT INTO giris_denemeleri (kullanici_adi, ip, basarili, zaman) VALUES (?1, '192.0.2.8', ?2, ?3)",
                rusqlite::params![ad, i == 5, once(sn - i).to_rfc3339()],
            )
            .unwrap();
        }
    };
    seri(&site, "eski", 100);
    drop(site);
    std::fs::rename(o.dizin.join("hazir.sqlite"), o.dizin.join("site.sqlite")).unwrap();
    a.kaynak_bekle("site_db", "sağlıklı").await;
    seri(&o.db("site.sqlite"), "yeni", 80);
    o.bekle("yeni site girişleri işlenmedi", || {
        let adet: i64 = o
            .db("olaylar-ham.db")
            .query_row("SELECT COUNT(*) FROM olaylar WHERE kaynak='site_db'", [], |s| s.get(0))
            .unwrap();
        (adet == 12).then_some(())
    });
    let alarmlar = o.alarmlar();
    assert_eq!(alarmlar.len(), 1);
    assert!(alarmlar[0].0.contains("/yeni:"), "{alarmlar:?}");
}

/// Windows'ta bir dizini normal dosya gibi açmak PermissionDenied verir. Gerçek dosya izinleri değişmez.
/// Geç gelen dosya geçmişiyle gelebilir (geç bağlanan disk, geri yüklenen log): izleme başlamadan önceki
/// olaylar depoya yazılır ama alarm üretmez; aynı dosyadaki yeni seri alarm üretir.
#[tokio::test]
async fn gec_kaynak_gecmisi_alarm_uretmez() {
    let mut o = Ortam::yeni("gec-gecmis");
    for ad in ["demo.jsonl", "web.log"] {
        std::fs::remove_file(o.dizin.join(ad)).unwrap();
    }
    let a = paneli_ac(&mut o).await;
    a.kaynak_bekle("json:portfoy-demo", "okunamıyor").await;
    a.kaynak_bekle("erisim_logu", "okunamıyor").await;
    // İki saat önceki iki saldırı (hesap serisi, web brute force) ve şimdiki bir hesap serisi.
    let mut json = basarisizlar(7200, "eski", "203.0.113.8");
    json.push(demo(7190, true, "eski", "203.0.113.8"));
    json.extend(basarisizlar(60, "yeni", "203.0.113.9"));
    json.push(demo(50, true, "yeni", "203.0.113.9"));
    std::fs::write(o.dizin.join("demo.jsonl"), format!("{}\n", json.join("\n"))).unwrap();
    let z = (chrono::Local::now() - chrono::TimeDelta::hours(2)).format("%d/%b/%Y:%H:%M:%S %z");
    let web: Vec<String> = (0..8)
        .map(|_| format!("203.0.113.10 - - [{z}] \"POST /api/login HTTP/1.1\" 401 10 \"-\" \"x\""))
        .collect();
    std::fs::write(o.dizin.join("web.log"), format!("{}\n", web.join("\n"))).unwrap();
    o.yetis("json:portfoy-demo", "demo.jsonl");
    o.yetis("erisim_logu", "web.log");

    let say = |sql: &str| -> i64 { o.db("olaylar-ham.db").query_row(sql, [], |s| s.get(0)).unwrap() };
    assert_eq!(
        say("SELECT COUNT(*) FROM olaylar"),
        20,
        "geçmiş olaylar da depoda olmalı"
    );
    let alarmlar = o.alarmlar();
    assert_eq!(alarmlar.len(), 1, "{alarmlar:?}");
    assert!(alarmlar[0].0.contains("/yeni"), "{alarmlar:?}");
    let diger: i64 = o
        .db("olaylar.db")
        .query_row(
            "SELECT COUNT(*) FROM alarmlar WHERE tur <> 'hesap_giris' AND tur <> 'kaynak_sagligi'",
            [],
            |s| s.get(0),
        )
        .unwrap();
    assert_eq!(diger, 0, "geçmiş web satırları alarm üretmemeli");
}

#[cfg(windows)]
#[tokio::test]
async fn gec_kaynak_izin_hatasi_dosya_yok_sayilmaz() {
    let mut o = Ortam::yeni("izin-json");
    let ip = "192.0.2.3";
    o.ekle("demo.jsonl", &basarisizlar(100, "eski", ip));
    let dosya = o.dizin.join("demo.jsonl");
    let bekleyen = o.dizin.join("bekleyen");
    std::fs::rename(&dosya, &bekleyen).unwrap();
    std::fs::create_dir(&dosya).unwrap();
    assert_eq!(
        std::fs::File::open(&dosya).unwrap_err().kind(),
        std::io::ErrorKind::PermissionDenied
    );
    let a = paneli_ac(&mut o).await;
    a.kaynak_bekle("json:portfoy-demo", "okunamıyor").await;
    std::fs::remove_dir(&dosya).unwrap();
    std::fs::rename(bekleyen, dosya).unwrap();
    a.kaynak_bekle("json:portfoy-demo", "sağlıklı").await;
    o.ekle("demo.jsonl", &[demo(90, true, "eski", ip)]);
    o.yetis("json:portfoy-demo", "demo.jsonl");
    assert!(o.alarmlar().is_empty());
    let adet: i64 = o
        .db("olaylar-ham.db")
        .query_row("SELECT COUNT(*) FROM olaylar", [], |s| s.get(0))
        .unwrap();
    assert_eq!(adet, 1);
}

// --- 8F.5: kaydedilen ayarla çalışan kaynaklar yeniden başlatmaya kadar farklı olabilir ---

impl Oturum {
    async fn ayari_kaydet(&self, ayar: &Value) -> Value {
        let (kod, cevap) = self.istek("PUT", "/api/ayarlar", ayar.clone()).await;
        assert_eq!(kod, 200, "{cevap}");
        assert_eq!(self.al("/api/ayarlar").await, *ayar);
        cevap["uyarilar"].clone()
    }

    async fn bekleyen_degisim(&self) -> Value {
        self.al("/api/durum").await["kaynaklar"]["yeniden_baslatma"].clone()
    }

    async fn uyariyi_dogrula(&self, uyarilar: &Value, alan: &str) {
        assert_eq!(dizi(uyarilar).len(), 1, "{uyarilar}");
        assert!(uyarilar[0].as_str().unwrap().contains(alan), "{uyarilar}");
        assert!(uyarilar[0].as_str().unwrap().contains("yeniden başlat"), "{uyarilar}");
        assert_eq!(self.bekleyen_degisim().await, *uyarilar);
    }
}

async fn paneli_baslat_ve_bekle(o: &mut Ortam, sifre: &str, kaynak: &str) -> Oturum {
    o.baslat(&["--panel"]);
    let a = Oturum::ac(o, "ayse", sifre).await;
    a.kaynak_bekle(kaynak, "sağlıklı").await;
    a
}

fn giris_alarmi_uret(o: &Ortam, hesap: &str, toplam: usize) {
    let ip = "192.0.2.55";
    let mut satirlar = basarisizlar(110, hesap, ip);
    satirlar.push(demo(102, true, hesap, ip));
    o.ekle("demo.jsonl", &satirlar);
    o.bekle("giriş alarmı gelmedi", || {
        (o.alarmlar().len() == toplam).then_some(())
    });
}

async fn depo_ac_kapat(aktif: bool) {
    let mut o = Ortam::yeni(if aktif { "kapat" } else { "ac" });
    o.ayar_yaz(json!({"aktif": aktif}));
    let sifre = o.kullanici_ekle("ayse", "yonetici");
    let a = paneli_baslat_ve_bekle(&mut o, &sifre, "json:portfoy-demo").await;
    let mut ayar = a.al("/api/ayarlar").await;
    ayar["ham_depo"]["aktif"] = json!(!aktif);
    let uyarilar = a.ayari_kaydet(&ayar).await;
    giris_alarmi_uret(&o, "ilk", 1);
    let yol = o.dizin.join("olaylar-ham.db");
    if aktif {
        o.yetis("json:portfoy-demo", "demo.jsonl");
        assert_eq!(a.al("/api/ham-depo").await["depo"]["kayit"], 6);
    } else {
        assert!(!yol.exists());
        assert_eq!(a.al("/api/ham-depo").await["durum"], "kapali");
    }
    a.uyariyi_dogrula(&uyarilar, "Ham depo").await;
    o.kes();
    let a = paneli_baslat_ve_bekle(&mut o, &sifre, "json:portfoy-demo").await;
    assert_eq!(a.bekleyen_degisim().await, json!([]));
    giris_alarmi_uret(&o, "ikinci", 2);
    if aktif {
        assert_eq!(a.al("/api/ham-depo").await["durum"], "kapali");
    } else {
        o.yetis("json:portfoy-demo", "demo.jsonl");
        assert_eq!(a.al("/api/ham-depo").await["depo"]["kayit"], 6);
    }
    // İki alarm üretildi ama yalnızca açık olduğu oturumun altı olayı yazılmalı.
    let (adet, hesap): (i64, String) = o
        .db("olaylar-ham.db")
        .query_row("SELECT COUNT(*), MIN(kullanici) FROM olaylar", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .unwrap();
    assert_eq!(adet, 6);
    assert_eq!(hesap, if aktif { "ilk" } else { "ikinci" });
}

#[tokio::test]
async fn etkin_depo_yeniden_baslatinca_kapanir() {
    depo_ac_kapat(true).await;
}

#[tokio::test]
async fn etkin_depo_yeniden_baslatinca_acilir() {
    depo_ac_kapat(false).await;
}

#[tokio::test]
async fn etkin_yoldan_ayrinti_arama_ve_vaka_kaniti_okunur() {
    let mut o = Ortam::yeni("etkin-yol");
    let sifre = o.kullanici_ekle("ayse", "yonetici");
    let a = paneli_baslat_ve_bekle(&mut o, &sifre, "json:portfoy-demo").await;
    let mut ayar = a.al("/api/ayarlar").await;
    ayar["ham_depo"]["saklama_gun"] = json!(14);
    assert_eq!(a.ayari_kaydet(&ayar).await, json!([]));
    ayar["ham_depo"]["yol"] = json!("yeni.db");
    let uyarilar = a.ayari_kaydet(&ayar).await;
    giris_alarmi_uret(&o, "hedef", 1);
    o.yetis("json:portfoy-demo", "demo.jsonl");
    let liste = a.al("/api/alarmlar").await;
    let id = &dizi(&liste).iter().find(|x| x["tur"] == "hesap_giris").unwrap()["id"];
    let ayrinti = a.al(&format!("/api/alarmlar/{id}")).await;
    assert_eq!(ayrinti["ham_depo"], "acik");
    assert_eq!(dizi(&ayrinti["dayanak"]).len(), 6);
    let bas = once(3600).format("%Y-%m-%dT%H:%M:%SZ");
    let bitis = once(-60).format("%Y-%m-%dT%H:%M:%SZ");
    let sonuc = a.al(&format!("/api/olaylar?bas={bas}&bitis={bitis}")).await;
    assert_eq!(dizi(&sonuc["olaylar"]).len(), 6);
    let govde = json!({"baslik": "hedef hesabı", "alarmlar": [id]});
    let (kod, v) = a.istek("POST", "/api/vakalar", govde).await;
    assert_eq!(kod, 200, "{v}");
    let vaka = a.al(&format!("/api/vakalar/{}", v["id"])).await;
    assert_eq!(
        dizi(&vaka["kanit"])
            .iter()
            .filter(|k| k["kullanici"] == "hedef")
            .count(),
        6
    );
    let depo = a.al("/api/ham-depo").await;
    assert_eq!(depo["depo"]["kayit"], 6);
    assert_eq!(depo["saklama_gun"], 14);
    assert!(!o.dizin.join("yeni.db").exists());
    a.uyariyi_dogrula(&uyarilar, "Ham depo").await;
    o.kes();
    let a = paneli_baslat_ve_bekle(&mut o, &sifre, "json:portfoy-demo").await;
    assert_eq!(a.bekleyen_degisim().await, json!([]));
    assert_eq!(a.al("/api/ham-depo").await["depo"]["kayit"], 0);
    giris_alarmi_uret(&o, "ikinci", 2);
    o.bekle("yeni depoya yazılmadı", || {
        let adet: i64 = o
            .db("yeni.db")
            .query_row("SELECT COUNT(*) FROM olaylar WHERE kullanici='ikinci'", [], |r| {
                r.get(0)
            })
            .unwrap();
        (adet == 6).then_some(())
    });
    assert_eq!(a.al("/api/ham-depo").await["depo"]["kayit"], 6);
}

#[tokio::test]
async fn etkin_json_listesi_yeniden_baslatinca_degisir() {
    let mut o = Ortam::yeni("etkin-json");
    let sifre = o.kullanici_ekle("ayse", "yonetici");
    let a = paneli_baslat_ve_bekle(&mut o, &sifre, "json:portfoy-demo").await;
    let eski = a.al("/api/ayarlar").await;
    let mut yeni = eski.clone();
    yeni["kaynaklar"]["json"].as_array_mut().unwrap().remove(0);
    let uyarilar = a.ayari_kaydet(&yeni).await;
    giris_alarmi_uret(&o, "hedef", 1);
    o.yetis("json:portfoy-demo", "demo.jsonl");
    a.uyariyi_dogrula(&uyarilar, "JSON").await;
    assert_eq!(a.ayari_kaydet(&yeni).await, uyarilar);
    assert_eq!(a.ayari_kaydet(&eski).await, json!([]));
    assert_eq!(a.bekleyen_degisim().await, json!([]));
    assert_eq!(a.ayari_kaydet(&yeni).await, uyarilar);
    o.kes();
    let a = paneli_baslat_ve_bekle(&mut o, &sifre, "json:ornek-uygulama").await;
    assert_eq!(a.bekleyen_degisim().await, json!([]));
    let durum = a.al("/api/durum").await;
    assert!(!dizi(&durum["kaynak_sagligi"])
        .iter()
        .any(|k| k["ad"] == "json:portfoy-demo"));
    o.ekle("demo.jsonl", &[demo(50, true, "silinen", "192.0.2.4")]);
    o.ekle("ornek.jsonl", &[ornek(50, true, "kalan", "192.0.2.5")]);
    o.yetis("json:ornek-uygulama", "ornek.jsonl");
    assert_eq!(a.al("/api/ham-depo").await["depo"]["kayit"], 7);
}

#[tokio::test]
async fn etkin_depo_acilamadiysa_kapali_sayilmaz() {
    let mut o = Ortam::yeni("acilamadi");
    o.ayar_yaz(json!({"yol": "eksik/ham.db"}));
    let a = paneli_ac(&mut o).await;
    assert_eq!(a.al("/api/ham-depo").await["durum"], "acilamadi");
    assert_eq!(a.bekleyen_degisim().await, json!([]));
    // Dosya erişilebilir hale gelse bile yazıcı bağlanmadı.
    std::fs::create_dir(o.dizin.join("eksik")).unwrap();
    drop(o.db("eksik/ham.db"));
    a.kaynak_bekle("json:portfoy-demo", "sağlıklı").await;
    giris_alarmi_uret(&o, "hedef", 1);
    assert_eq!(a.al("/api/ham-depo").await["durum"], "acilamadi");
    let liste = a.al("/api/alarmlar").await;
    let id = &dizi(&liste).iter().find(|x| x["tur"] == "hesap_giris").unwrap()["id"];
    let ayrinti = a.al(&format!("/api/alarmlar/{id}")).await;
    assert_eq!(ayrinti["ham_depo"], "acilamadi");
    assert_eq!(ayrinti["dayanak"], json!([]));
    let bas = once(3600).format("%Y-%m-%dT%H:%M:%SZ");
    let bitis = once(-60).format("%Y-%m-%dT%H:%M:%SZ");
    let yol = format!("/api/olaylar?bas={bas}&bitis={bitis}");
    assert_eq!(a.istek("GET", &yol, json!({})).await.0, 503);
}

// --- 8F.1: alarm, dayanak olayları ve konum birlikte kalıcı ---

const KAYNAK: &str = "json:portfoy-demo";

impl Ortam {
    /// Tabloya yazmayı hemen başarısız kılar (dolu disk gibi); `engeli_kaldir` düzeltir.
    fn yazmayi_engelle(&self, db: &str, tablo: &str) {
        let sql = format!("CREATE TRIGGER engel BEFORE INSERT ON {tablo} BEGIN SELECT RAISE(ABORT, 'disk dolu'); END;");
        self.db(db).execute_batch(&sql).unwrap();
    }

    fn engeli_kaldir(&self, db: &str) {
        self.db(db).execute_batch("DROP TRIGGER engel").unwrap();
    }

    fn ham_say(&self, kosul: &str) -> i64 {
        self.db("olaylar-ham.db")
            .query_row(&format!("SELECT COUNT(*) FROM olaylar WHERE {kosul}"), [], |s| s.get(0))
            .unwrap()
    }

    /// Servisi açar ve iki kaynağın birer işaret olayının kalıcı olmasını bekler: bundan sonrası canlı okunur.
    fn canli_baslat(&mut self) {
        self.baslat(&["--takip", "--bastan"]);
        self.ekle("demo.jsonl", &[demo(500, true, "isaret", "192.0.2.9")]);
        self.ekle("ornek.jsonl", &[ornek(500, true, "isaret", "192.0.2.9")]);
        self.yetis(KAYNAK, "demo.jsonl");
        self.yetis("json:ornek-uygulama", "ornek.jsonl");
    }

    /// Tam bir alarm var ve altı dayanağı da ham depoda.
    fn tek_alarm_alti_dayanak(&self) {
        let alarmlar = self.alarmlar();
        assert_eq!(alarmlar.len(), 1, "{alarmlar:?}");
        assert!(alarmlar[0].0.contains("/bir:"), "{alarmlar:?}");
        assert_eq!(self.dayanak_olaylari(&alarmlar[0].1).len(), 6);
    }
}

/// Beş başarısız ve bir başarılı giriş: tek `hesap_giris` alarmı.
fn alarm_serisi() -> Vec<String> {
    let mut seri = basarisizlar(100, "bir", "203.0.113.7");
    seri.push(demo(90, true, "bir", "203.0.113.7"));
    seri
}

#[tokio::test]
async fn kalici_alarm_yazilamazsa_okuma_bekler() {
    let mut o = Ortam::yeni("kalici-bekle");
    let a = paneli_ac(&mut o).await;
    a.kaynak_bekle(KAYNAK, "sağlıklı").await;
    a.kaynak_bekle("json:ornek-uygulama", "sağlıklı").await;
    o.yazmayi_engelle("olaylar.db", "alarmlar");
    o.ekle("demo.jsonl", &alarm_serisi());
    o.bekle("yazma hatası görülmedi", || {
        o.oku("hata.txt").contains("disk dolu").then_some(())
    });
    o.ekle("demo.jsonl", &[demo(80, true, "sonra", "192.0.2.4")]);
    o.ekle("ornek.jsonl", &[ornek(80, true, "baska", "192.0.2.5")]);
    tokio::time::sleep(Duration::from_millis(3000)).await;
    assert!(o.alarmlar().is_empty());
    assert_eq!(
        o.ham_say("eylem = 'authn_login_success'"),
        0,
        "olaylar alarmdan önce kalıcı oldu"
    );
    assert_eq!(o.konum("json:ornek-uygulama"), None, "alarm beklerken okuma sürdü");
    let k = a.al("/api/durum").await["kayit"].clone();
    assert_eq!(k["alarm"], 1, "{k}");
    // Sonradan yazılan iki satır okunmadı: bekleyen yalnızca alarm serisi.
    assert!(k["olay"].as_i64().unwrap() <= 6, "alarm beklerken okuma sürdü: {k}");
    assert!(k["bekleme_sn"].as_i64().unwrap() >= 2, "{k}");
    assert!(k["son_hata"].as_str().unwrap().contains("disk dolu"), "{k}");

    o.engeli_kaldir("olaylar.db");
    o.yetis(KAYNAK, "demo.jsonl");
    o.yetis("json:ornek-uygulama", "ornek.jsonl");
    o.tek_alarm_alti_dayanak();
    assert_eq!(o.ham_say("1"), 8);
    assert_eq!(
        o.oku("cikti.txt").matches("/bir: 5 başarısız").count(),
        1,
        "ikinci bildirim"
    );
    let k = a.al("/api/durum").await["kayit"].clone();
    assert_eq!((&k["alarm"], &k["son_hata"]), (&json!(0), &Value::Null), "{k}");
}

/// Alarm beklerken süreç öldürülür. Seriden önceki 3 başarısız giriş iki kez sayılırsa (depodan öğrenme + yeniden
/// okuma) 6 olur ve sonraki başarılı giriş yanlış alarm üretir.
#[test]
fn kalici_alarm_beklerken_kesinti() {
    let mut o = Ortam::yeni("kalici-kes");
    o.canli_baslat();
    o.yazmayi_engelle("olaylar.db", "alarmlar");
    let mut satirlar = basarisizlar(120, "cift", "203.0.113.8")[..3].to_vec();
    satirlar.extend(alarm_serisi());
    o.ekle("demo.jsonl", &satirlar);
    o.bekle("yazma hatası görülmedi", || {
        o.oku("hata.txt").contains("disk dolu").then_some(())
    });
    std::thread::sleep(Duration::from_millis(2500));
    o.kes();
    o.engeli_kaldir("olaylar.db");
    o.baslat(&["--takip"]);
    o.ekle("demo.jsonl", &[demo(80, true, "cift", "203.0.113.8")]);
    o.yetis(KAYNAK, "demo.jsonl");
    o.tek_alarm_alti_dayanak();
    assert_eq!(o.ham_say("1"), 12);
}

/// Gerçek kilit: `olaylar.db` guard'ın kilit bekleme süresinden (15 sn) uzun kilitli kalır.
#[test]
fn kalici_alarm_deposu_uzun_kilit() {
    let mut o = Ortam::yeni("kalici-kilit");
    o.canli_baslat();
    let kilit = o.db("olaylar.db");
    kilit.execute_batch("BEGIN IMMEDIATE").unwrap();
    o.ekle("demo.jsonl", &alarm_serisi());
    o.bekle("kilit hatası görülmedi", || {
        o.oku("hata.txt").contains("locked").then_some(())
    });
    drop(kilit);
    o.yetis(KAYNAK, "demo.jsonl");
    o.tek_alarm_alti_dayanak();
}

/// Yalnızca ham depo kilitli: alarm hemen yazılır (F1), olaylar kilit açılınca eksiksiz gelir.
fn ham_depo_kilitliyken(ad: &str, kesinti: bool) {
    let mut o = Ortam::yeni(ad);
    o.canli_baslat();
    let kilit = o.db("olaylar-ham.db");
    kilit.execute_batch("BEGIN IMMEDIATE").unwrap();
    o.ekle("demo.jsonl", &alarm_serisi());
    o.bekle("tespit sürmedi", || (o.alarmlar().len() == 1).then_some(()));
    o.ekle("ornek.jsonl", &[ornek(80, true, "baska", "192.0.2.5")]);
    std::thread::sleep(Duration::from_millis(5000));
    if kesinti {
        o.kes();
    }
    drop(kilit);
    if kesinti {
        o.baslat(&["--takip"]);
    }
    o.yetis(KAYNAK, "demo.jsonl");
    o.yetis("json:ornek-uygulama", "ornek.jsonl");
    o.tek_alarm_alti_dayanak();
    assert_eq!(o.ham_say("1"), 9);
}

#[test]
fn kalici_ham_depo_kilitli() {
    ham_depo_kilitliyken("ham-kilit", false);
}

#[test]
fn kalici_ham_depo_kilitliyken_kesinti() {
    ham_depo_kilitliyken("ham-kilit-kes", true);
}

/// Tek seferlik tarama: kayıt yazılamadıysa 3 ile biter; düzelince yeniden taramak eksiği tamamlar.
#[test]
fn kalici_tek_seferlik_tarama_eksik_kaydi_bildirir() {
    for (db, tablo) in [("olaylar.db", "alarmlar"), ("olaylar-ham.db", "olaylar")] {
        let o = Ortam::yeni(&format!("tara-{tablo}"));
        assert_eq!(o.calistir(&[]).status.code(), Some(0));
        o.ekle("demo.jsonl", &alarm_serisi());
        o.ekle("demo.jsonl", &[demo(80, true, "sonra", "192.0.2.4")]);
        o.yazmayi_engelle(db, tablo);
        let c = o.calistir(&[]);
        assert_eq!(c.status.code(), Some(3), "{tablo}");
        let cikti = String::from_utf8_lossy(&c.stdout).into_owned();
        assert!(cikti.contains("Kaydedilemeyen"), "{cikti}");
        // Alarm yazılamıyorsa okuma alarmın satırında durur; yalnızca ham depo yazılamıyorsa sürer.
        let okunan = if tablo == "alarmlar" { ": 6 olay" } else { ": 7 olay" };
        assert!(cikti.contains(okunan), "{cikti}");
        assert_eq!(o.ham_say("1"), 0, "{tablo}");
        o.engeli_kaldir(db);
        assert_eq!(o.calistir(&[]).status.code(), Some(0));
        o.tek_alarm_alti_dayanak();
        assert_eq!(o.ham_say("1"), 7);
    }
}

/// 8F.2: aynı hesaba, aynı zaman damgalarıyla iki ayrı seri: iki alarm. Yeniden tarama tekrar yazmaz.
#[test]
fn ayni_saniyede_iki_seri_iki_alarm() {
    let o = Ortam::yeni("iki-seri");
    let seri = alarm_serisi();
    o.ekle("demo.jsonl", &seri);
    o.ekle("demo.jsonl", &seri);
    for _ in 0..2 {
        assert_eq!(o.calistir(&[]).status.code(), Some(0));
        let alarmlar = o.alarmlar();
        assert_eq!(alarmlar.len(), 2, "{alarmlar:?}");
        assert_eq!(alarmlar[0].0, alarmlar[1].0);
        assert_ne!(alarmlar[0].1, alarmlar[1].1, "dayanaklar ayrı olmalı");
    }
}

impl Ortam {
    /// Yalnızca erişim logu ve site veritabanı, verilen uygulama adıyla.
    fn uygulama_ayari(&self, uygulama: &str, site_db: &str) {
        let ayar = json!({
            "panel": {"port": self.port},
            "kaynaklar": {"uygulama": uygulama, "log_yolu": "web.log", "site_db": site_db, "json": []}
        });
        std::fs::write(self.dizin.join("guard.json"), ayar.to_string()).unwrap();
    }
}

fn web_durumlu(durum: u16, ip: &str) -> String {
    web("/giris", ip, "test").replace(" 200 ", &format!(" {durum} "))
}

/// 8F.3: aynı depoya yazan iki uygulama. İçerikleri birebir aynı olsa da (en zor durum: kaynak, konum, zaman eşit)
/// olaylar, alarmlar ve okuma konumları ayrı; yeniden tarama hiçbirini çoğaltmaz.
#[test]
fn iki_uygulama_ayni_depoda_ayri_kalir() {
    let o = Ortam::yeni("ayni-depo");
    let mut satirlar: Vec<String> = (0..5).map(|_| web_durumlu(401, "203.0.113.7")).collect();
    satirlar.extend((0..7).map(|_| web_durumlu(200, "192.0.2.8")));
    o.ekle("web.log", &satirlar);
    let site = o.db("site.sqlite");
    site.execute_batch(
        "CREATE TABLE kullanicilar (id, kullanici_adi);
         CREATE TABLE giris_denemeleri (id, kullanici_adi, ip, basarili, zaman);
         CREATE TABLE sifre_degisiklikleri (id, kullanici_id, ip, zaman);
         CREATE TABLE islemler (id, kullanici_id, sembol, tur, adet, fiyat, zaman);",
    )
    .unwrap();
    for i in 0..6 {
        site.execute(
            "INSERT INTO giris_denemeleri VALUES (?1, 'bir', '203.0.113.9', ?2, ?3)",
            rusqlite::params![i + 1, i == 5, once(100 - i).to_rfc3339()],
        )
        .unwrap();
    }
    drop(site);
    for tur in 0..2 {
        for uygulama in ["site", "blog"] {
            o.uygulama_ayari(uygulama, "site.sqlite");
            assert_eq!(o.calistir(&[]).status.code(), Some(0), "{}", o.oku("hata.txt"));
        }
        for uygulama in ["site", "blog"] {
            let say = |kaynak: &str| o.ham_say(&format!("uygulama = '{uygulama}' AND kaynak = '{kaynak}'"));
            assert_eq!((say("erisim_logu"), say("site_db")), (12, 6), "{uygulama}, tur {tur}");
        }
        let db = o.db("olaylar.db");
        let alarm = |t: &str| -> i64 {
            db.query_row("SELECT COUNT(*) FROM alarmlar WHERE tur = ?1", [t], |s| s.get(0))
                .unwrap()
        };
        assert_eq!((alarm("brute_force"), alarm("hesap_giris")), (2, 2), "tur {tur}");
        let son = Some(o.son_satir("web.log"));
        assert_eq!((o.konum("erisim_logu"), o.konum("erisim_logu:blog")), (son, son));
    }
}

/// 8F.3: uygulama adı servis kapalıyken değişirse erişim logu yine kaldığı yerden okunur: arada yazılan satırlar
/// kaçmaz, eskiler ikinci kez okunmaz.
#[test]
fn uygulama_adi_degisince_kaldigi_yerden_devam() {
    let mut o = Ortam::yeni("ad-degisti");
    o.uygulama_ayari("site", "");
    let satirlar = |n: usize| -> Vec<String> { (0..n).map(|_| web_durumlu(200, "192.0.2.8")).collect() };
    o.ekle("web.log", &satirlar(3));
    assert_eq!(o.calistir(&[]).status.code(), Some(0));
    o.ekle("web.log", &satirlar(2));
    o.uygulama_ayari("blog", "");
    o.baslat(&["--takip"]);
    o.yetis("erisim_logu:blog", "web.log");
    o.kes();
    assert_eq!((o.ham_say("uygulama = 'site'"), o.ham_say("uygulama = 'blog'")), (3, 2));
}
