//! Hesap üzerinden zincirleme ölçümü: derlenmiş program, web logu + JSON güvenlik logu, IP değiştiren saldırılar ve
//! masumlar. Rakamlar için: `cargo test --test korelasyon -- --nocapture`. Projenin veritabanına dokunmaz.

use chrono::{DateTime, TimeDelta};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;
use std::process::Command;

const PROGRAM: &str = env!("CARGO_BIN_EXE_portfoy-guard");
/// Tür başına bölüm; bölümler 24 saate rastgele dağılır (birbiriyle örtüşür).
const TUR_BASINA: usize = 20;
const SALDIRILAR: [&str; 3] = ["tarama_sonra_giris", "giris_sonra_sql", "iki_ip_ayni_hesap"];

struct Rastgele(u64);

impl Rastgele {
    /// splitmix64: tohumla tekrarlanabilir, ek bağımlılık yok.
    fn sayi(&mut self, ust: u64) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        (z ^ (z >> 31)) % ust
    }
}

#[derive(Default)]
struct Veri {
    web: Vec<(i64, String)>,
    json: Vec<(i64, String)>,
    /// IP ve hesap → bölüm (alarmın hangi bölümden geldiği).
    ip: HashMap<String, usize>,
    hesap: HashMap<String, usize>,
    turler: Vec<&'static str>,
    ip_no: usize,
}

impl Veri {
    /// Belgeleme bloklarından sıradaki kullanılmamış adres.
    fn yeni_ip(&mut self, bolum: usize) -> String {
        let blok = ["192.0.2", "198.51.100", "203.0.113"][self.ip_no / 254];
        let ip = format!("{blok}.{}", self.ip_no % 254 + 1);
        self.ip_no += 1;
        self.ip.insert(ip.clone(), bolum);
        ip
    }

    fn web(&mut self, sn: i64, ip: &str, yol: &str) {
        let z = zaman(sn).format("%d/%b/%Y:%H:%M:%S %z");
        let satir = format!("{ip} - - [{z}] \"GET {yol} HTTP/1.1\" 200 10 \"-\" \"Mozilla/5.0\"");
        self.web.push((sn, satir));
    }

    /// `n` yanlış şifre (10 sn arayla), 60 sn sonra doğru şifre.
    fn tahmin(&mut self, sn: i64, hesap: &str, deneyen: &str, n: i64, giren: &str) {
        for i in 0..n {
            self.giris(sn + i * 10, false, hesap, deneyen);
        }
        self.giris(sn + n * 10 + 60, true, hesap, giren);
    }

    fn giris(&mut self, sn: i64, basarili: bool, hesap: &str, ip: &str) {
        let olay = if basarili {
            "authn_login_success"
        } else {
            "authn_login_fail"
        };
        let satir = json!({"ts": zaman(sn).to_rfc3339(), "event": olay, "user": hesap, "ip": ip});
        self.json.push((sn, satir.to_string()));
    }

    fn bolum(&mut self, tur: &'static str, r: &mut Rastgele) {
        let no = self.turler.len();
        self.turler.push(tur);
        let hesap = format!("k{no}");
        self.hesap.insert(hesap.clone(), no);
        let t = r.sayi(86_400) as i64;
        let ara = |r: &mut Rastgele| 60 + r.sayi(1_500) as i64;
        let a = self.yeni_ip(no);
        match tur {
            "tarama_sonra_giris" => {
                let b = self.yeni_ip(no);
                self.web(t, &a, "/.env");
                let sn = t + ara(r);
                self.tahmin(sn, &hesap, &a, 6, &b);
            }
            "giris_sonra_sql" => {
                let b = self.yeni_ip(no);
                self.tahmin(t, &hesap, &a, 6, &b);
                let sn = t + 200 + ara(r);
                self.web(sn, &b, "/ara?q=1%27%20UNION%20SELECT%201--");
            }
            "iki_ip_ayni_hesap" => {
                let b = self.yeni_ip(no);
                self.tahmin(t, &hesap, &a, 6, &a);
                let sn = t + 200 + ara(r);
                self.tahmin(sn, &hesap, &b, 6, &b);
            }
            // Masum: şifresini çok yanlış yazan kişi.
            "masum_israrci" => self.tahmin(t, &hesap, &a, 6, &a),
            // Masum: aynı ofisten (tek IP) iki ayrı kişi şifresini çok yanlış yazıyor.
            "masum_ofis" => {
                let diger = format!("{hesap}b");
                self.hesap.insert(diger.clone(), no);
                self.tahmin(t, &hesap, &a, 6, &a);
                let sn = t + ara(r);
                self.tahmin(sn, &diger, &a, 6, &a);
            }
            // Zor durum: saldırıya uğrayan kişi ofisten bir kez yanılıyor, aynı ofisten bir masum da ısrarcı. İki ayrı
            // olay. Kişi o gün ofisten girmişse IP hesabın tanıdığıdır ve bağ kurmaz; girmemişse birleşir (bilinen sınır).
            _ => {
                let (b, c) = (self.yeni_ip(no), self.yeni_ip(no));
                if tur == "ofis_tanidik" {
                    self.giris(t - 1_800, true, &hesap, &a);
                }
                self.giris(t, false, &hesap, &a);
                self.tahmin(t + 20, &hesap, &b, 6, &c);
                let diger = format!("{hesap}b");
                self.hesap.insert(diger.clone(), no);
                let sn = t + ara(r);
                self.tahmin(sn, &diger, &a, 6, &a);
            }
        }
    }
}

fn zaman(sn: i64) -> DateTime<chrono::FixedOffset> {
    DateTime::parse_from_rfc3339("2026-12-01T00:00:00+03:00").unwrap() + TimeDelta::seconds(sn)
}

fn yaz(yol: &Path, mut satirlar: Vec<(i64, String)>) {
    satirlar.sort();
    let metin: String = satirlar.into_iter().map(|(_, s)| s + "\n").collect();
    std::fs::write(yol, metin).unwrap();
}

/// Tür → (tek zincirde görülen bölüm, toplam bölüm); ayrıca birden fazla bölümü karıştıran zincir sayısı.
fn olc(tohum: u64) -> (BTreeMap<&'static str, (usize, usize)>, usize) {
    let mut v = Veri::default();
    let mut r = Rastgele(tohum);
    for tur in SALDIRILAR
        .iter()
        .chain(&["masum_israrci", "masum_ofis", "ofis_tanidik", "ofis_yeni"])
    {
        for _ in 0..TUR_BASINA {
            v.bolum(tur, &mut r);
        }
    }
    let dizin = std::env::temp_dir().join(format!("pg-korelasyon-{}-{tohum}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dizin);
    std::fs::create_dir_all(&dizin).unwrap();
    let esleme = Path::new(env!("CARGO_MANIFEST_DIR")).join("kaynaklar/portfoy-demo.json");
    std::fs::copy(esleme, dizin.join("esleme.json")).unwrap();
    yaz(&dizin.join("web.log"), std::mem::take(&mut v.web));
    yaz(&dizin.join("demo.jsonl"), std::mem::take(&mut v.json));
    let ayar = json!({"ham_depo": {"aktif": false}, "kaynaklar": {"log_yolu": "web.log", "uygulama": "portfoy-demo",
        "json": [{"dosya": "demo.jsonl", "esleme": "esleme.json"}]}});
    std::fs::write(dizin.join("guard.json"), ayar.to_string()).unwrap();
    let calistir = |arg: &[&str]| {
        let c = Command::new(PROGRAM)
            .args(arg)
            .args(["--ayarlar", "guard.json", "--db", "olaylar.db"])
            .env_remove("TELEGRAM_BOT_TOKEN")
            .current_dir(&dizin)
            .output()
            .unwrap();
        assert!(c.status.success(), "{}", String::from_utf8_lossy(&c.stderr));
        String::from_utf8_lossy(&c.stdout).into_owned()
    };
    calistir(&[]);
    let cikti = calistir(&["--korelasyon"]);

    // Alarm → bölüm: hesabı varsa hesaptan, yoksa IP'den.
    let db = rusqlite::Connection::open(dizin.join("olaylar.db")).unwrap();
    let mut s = db.prepare("SELECT id, ip, varliklar FROM alarmlar").unwrap();
    let mut alarm_bolumu: HashMap<i64, usize> = HashMap::new();
    let mut alarmlar: BTreeMap<usize, usize> = BTreeMap::new();
    let mut satirlar = s.query([]).unwrap();
    while let Some(s) = satirlar.next().unwrap() {
        let (ip, varlik): (String, String) = (s.get(1).unwrap(), s.get(2).unwrap());
        let varlik: serde_json::Value = serde_json::from_str(&varlik).unwrap();
        let b = match varlik["hesap"][1].as_str() {
            Some(h) => v.hesap[h],
            None => v.ip[&ip],
        };
        alarm_bolumu.insert(s.get(0).unwrap(), b);
        *alarmlar.entry(b).or_default() += 1;
    }
    drop(satirlar);
    drop(s);
    drop(db);
    let _ = std::fs::remove_dir_all(&dizin);

    // Zincir başlığı girintisiz, adım satırı "   #id ..." biçiminde.
    let mut zincirler: Vec<BTreeMap<usize, usize>> = Vec::new();
    for satir in cikti.lines() {
        if let Some(id) = satir.strip_prefix("   #") {
            let id: i64 = id.split(' ').next().unwrap().parse().unwrap();
            *zincirler.last_mut().unwrap().entry(alarm_bolumu[&id]).or_default() += 1;
        } else if satir.contains(" alarm | ") {
            zincirler.push(BTreeMap::new());
        }
    }
    let mut sonuc: BTreeMap<&'static str, (usize, usize)> = BTreeMap::new();
    for (b, tur) in v.turler.iter().enumerate() {
        let n = alarmlar.get(&b).copied().unwrap_or(0);
        assert!(n >= 1, "{tur}: alarm yok (senaryo bozuk)");
        // Bölümün BÜTÜN alarmları aynı zincirde mi?
        let tam = n >= 2 && zincirler.iter().any(|z| z.get(&b) == Some(&n));
        let t = sonuc.entry(tur).or_default();
        t.0 += usize::from(tam);
        t.1 += 1;
    }
    let karisik = zincirler
        .iter()
        .filter(|z| z.keys().collect::<BTreeSet<_>>().len() > 1)
        .count();
    (sonuc, karisik)
}

#[test]
fn ip_degistiren_saldirilar_tek_zincirde() {
    let tohumlar = [42, 7, 2026, 11, 99];
    let sonuclar: Vec<_> = std::thread::scope(|s| {
        let isler: Vec<_> = tohumlar.iter().map(|t| s.spawn(move || olc(*t))).collect();
        isler.into_iter().map(|i| i.join().unwrap()).collect()
    });
    let mut toplam: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
    let mut karisik = 0;
    for (sonuc, k) in sonuclar {
        karisik += k;
        for (tur, (a, b)) in sonuc {
            let t = toplam.entry(tur).or_default();
            t.0 += a;
            t.1 += b;
        }
    }
    println!("bölümün bütün alarmları tek zincirde: {toplam:?}; bölümleri karıştıran zincir: {karisik}");
    let hepsi = tohumlar.len() * TUR_BASINA;
    for tur in SALDIRILAR {
        assert_eq!(toplam[tur], (hepsi, hepsi), "{tur}");
    }
    assert_eq!(toplam["masum_israrci"].0, 0);
    assert_eq!(toplam["masum_ofis"].0, 0, "ortak IP'deki iki ayrı kişi birleşmemeli");
    assert_eq!(toplam["ofis_tanidik"].0, 0, "hesabın tanıdığı IP bağ kurmamalı");
    assert_eq!(
        toplam["ofis_yeni"].0, hepsi,
        "bilinen sınır: değiştiyse belgeleri de güncelle"
    );
    assert_eq!(karisik, 0);
}
