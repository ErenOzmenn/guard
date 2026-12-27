//! Etiketli sahte nginx erişim logu üreteci (Faz 0.3).
//!
//! Gerçekçi normal trafik (gündüz/gece dalgası, çoğu 200) ve üstüne zamana yayılmış saldırı
//! bölümleri (episode) üretir. Her satır için bir etiket döner: normal mi, saldırıysa hangi tür ve
//! hangi bölüm. Ölçüm (`--degerlendir`) bu etiketleri "gerçek cevap" (ground truth) olarak kullanır.
//!
//! - Tekrarlanabilir: aynı tohum (seed) ve ayarlar aynı logu üretir. Kendi küçük PRNG'miz
//!   (SplitMix64) var; kütüphane sürümü değişince çıktı değişmesin diye.
//! - Bütün IP'ler belgeleme bloklarından: normal trafik 192.0.2.0/24 ve 198.51.100.0/24,
//!   saldırganlar 203.0.113.0/24.
//! - Bellekte yalnızca saldırı satırları tutulur; normal trafik akış halinde üretilir
//!   (1 milyon satır için de bellek küçük kalır).

use chrono::{DateTime, FixedOffset, TimeDelta, Timelike};

/// Bir satırın etiketi.
#[derive(Debug, Clone, PartialEq)]
pub struct Etiket {
    /// "normal" ya da saldırı türü (SALDIRI_TURLERI).
    pub tur: &'static str,
    /// Saldırı bölümü numarası (1'den başlar); normal satırda 0.
    pub bolum: u32,
    pub ip: String,
    /// Normal ama dedektörü zorlayabilecek satırlar için kısa not ("zor:unutkan" gibi); yoksa boş.
    pub not: &'static str,
}

impl Etiket {
    pub fn saldiri_mi(&self) -> bool {
        self.bolum > 0
    }
}

/// Üretilen bir log satırı ve etiketi.
#[derive(Debug, Clone, PartialEq)]
pub struct Satir {
    pub metin: String,
    pub etiket: Etiket,
}

/// Üretilebilen saldırı türleri. Adlar guard'ın alarm türleriyle aynı.
pub const SALDIRI_TURLERI: [&str; 6] = [
    "brute_force",
    "sql_injection",
    "xss",
    "tarama",
    "cok_404",
    "saldiri_araci",
];

/// Çok IP'ye yayılmış, uzun süren giriş saldırıları (Faz 1). Varsayılan üretime dahil DEĞİL
/// (Faz 0 ölçüm komutları aynı çıktıyı üretmeye devam etsin); `--turler` ile açılır.
/// - spray: 3-6 IP, 20-60 hesap x 2-3 şifre, 30-90 dk (log'da hesap adı görünmez; yalnızca 401'ler)
/// - stuffing: 150-400 IP, IP başına 1-2 deneme, 30-120 dk, hepsi aynı tarayıcı user-agent'ı
pub const DAGITIK_TURLER: [&str; 2] = ["spray", "stuffing"];

/// Çok aşamalı saldırı (Faz 5.3 korelasyon ölçümü): tek IP önce hassas yolları tarar, 5-30 dk sonra SQL
/// enjeksiyonu dener, 5-30 dk sonra giriş formuna kaba kuvvet uygular. Varsayılan üretimde ve "hepsi"de YOK
/// (önceki ölçüm komutlarının çıktısı değişmesin); `--turler zincir` ile açılır.
pub const ZINCIR_TURU: &str = "zincir";

#[derive(Debug, Clone)]
pub struct UretecAyari {
    /// Üretilecek saldırı türleri (SALDIRI_TURLERI ve DAGITIK_TURLER'den).
    pub turler: Vec<&'static str>,
    /// Dağıtık türler için 100 000 satırda bölüm sayısı (uzun sürdükleri için ayrı ve düşük).
    pub dagitik_yogunluk: f64,
    /// Toplam satır sayısı (normal + saldırı).
    pub satir: u64,
    pub tohum: u64,
    pub baslangic: DateTime<FixedOffset>,
    /// Ortalama normal trafik hızı (satır/sn). Gündüz daha yüksek, gece daha düşük.
    pub ortalama_hiz: f64,
    /// Her saldırı türü için 100 000 satırda kaç bölüm (en az 1).
    pub yogunluk: f64,
}

impl Default for UretecAyari {
    fn default() -> Self {
        UretecAyari {
            turler: SALDIRI_TURLERI.to_vec(),
            dagitik_yogunluk: 1.0,
            satir: 100_000,
            tohum: 42,
            baslangic: DateTime::parse_from_rfc3339("2026-11-01T00:00:00+03:00").unwrap_or_default(),
            ortalama_hiz: 2.0,
            yogunluk: 5.0,
        }
    }
}

/// Üretim özeti (raporlama için).
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Ozet {
    pub toplam: u64,
    pub normal: u64,
    pub zor_normal: u64,
    /// (tür, bölüm sayısı, satır sayısı), SALDIRI_TURLERI sırasıyla.
    pub saldirilar: Vec<(&'static str, u32, u64)>,
}

/// Logu üretir; her satır zaman sırasıyla `yaz`a verilir.
pub fn uret(ayar: &UretecAyari, mut yaz: impl FnMut(&Satir)) -> Ozet {
    let mut r = Rastgele::new(ayar.tohum);
    let hiz = if ayar.ortalama_hiz.is_finite() && ayar.ortalama_hiz > 0.0 {
        ayar.ortalama_hiz
    } else {
        2.0
    };
    let beklenen_sure_ms = (ayar.satir as f64 / hiz * 1000.0) as u64;

    // 1) Saldırı bölümleri (az sayıda satır): önceden üretilip zamana göre sıralanır.
    let mut saldirilar = Vec::new();
    let mut ozet = Ozet::default();
    let mut bolum = 0u32;
    for &tur in &ayar.turler {
        let yogunluk = if DAGITIK_TURLER.contains(&tur) {
            ayar.dagitik_yogunluk
        } else {
            ayar.yogunluk
        };
        let adet = ((ayar.satir as f64 / 100_000.0) * yogunluk).round().max(1.0) as u32;
        let mut satir_sayisi = 0;
        for _ in 0..adet {
            bolum += 1;
            let baslangic = r.aralik(0, beklenen_sure_ms.max(1));
            let onceki = saldirilar.len();
            saldiri_bolumu(&mut r, tur, bolum, baslangic, &mut saldirilar);
            satir_sayisi += (saldirilar.len() - onceki) as u64;
        }
        ozet.saldirilar.push((tur, adet, satir_sayisi));
    }
    // Kararlı sıralama: aynı milisaniyedeki satırlar üretildikleri sırada kalır.
    saldirilar.sort_by_key(|o: &Olay| o.ms);
    let saldiri_satiri = saldirilar.len() as u64;

    // 2) Normal trafik akış halinde; araya zamanı gelen saldırı satırları karıştırılır.
    let normal_hedef = ayar.satir.saturating_sub(saldiri_satiri);
    let kullanicilar = kullanicilari_olustur(&mut r);
    let mut sirada = saldirilar.into_iter().peekable();
    let mut ms: u64 = 0;
    let mut bekleyen: Vec<Olay> = Vec::new();
    let mut uretilen_normal = 0u64;

    while uretilen_normal < normal_hedef {
        if bekleyen.is_empty() {
            ms += sonraki_aralik_ms(&mut r, ayar.baslangic, ms, hiz);
            normal_olay(&mut r, &kullanicilar, ms, &mut bekleyen);
            // Çok satırlı olaylarda (bot, unutkan kullanıcı) zaman dizinin sonuna ilerler.
            if let Some(son) = bekleyen.last() {
                ms = ms.max(son.ms);
            }
            bekleyen.reverse(); // pop() ile baştan almak için
        }
        let Some(olay) = bekleyen.pop() else { break };
        while let Some(s) = sirada.next_if(|s| s.ms <= olay.ms) {
            satiri_ver(ayar.baslangic, &s, &mut ozet, &mut yaz);
        }
        satiri_ver(ayar.baslangic, &olay, &mut ozet, &mut yaz);
        uretilen_normal += 1;
    }
    for s in sirada {
        satiri_ver(ayar.baslangic, &s, &mut ozet, &mut yaz);
    }
    ozet
}

/// Henüz metne çevrilmemiş tek bir istek.
struct Olay {
    /// Başlangıçtan itibaren milisaniye.
    ms: u64,
    ip: String,
    metot: &'static str,
    yol: String,
    durum: u16,
    boyut: u32,
    ua: &'static str,
    tur: &'static str,
    bolum: u32,
    not: &'static str,
}

fn satiri_ver(baslangic: DateTime<FixedOffset>, o: &Olay, ozet: &mut Ozet, yaz: &mut impl FnMut(&Satir)) {
    let zaman = baslangic + TimeDelta::milliseconds(o.ms as i64);
    let metin = format!(
        "{} - - [{}] \"{} {} HTTP/1.1\" {} {} \"-\" \"{}\"",
        o.ip,
        zaman.format("%d/%b/%Y:%H:%M:%S %z"),
        o.metot,
        o.yol,
        o.durum,
        o.boyut,
        o.ua
    );
    ozet.toplam += 1;
    if o.bolum == 0 {
        ozet.normal += 1;
        if !o.not.is_empty() {
            ozet.zor_normal += 1;
        }
    }
    yaz(&Satir {
        metin,
        etiket: Etiket {
            tur: o.tur,
            bolum: o.bolum,
            ip: o.ip.clone(),
            not: o.not,
        },
    });
}

// ---------------------------------------------------------------------------------------------
// Normal trafik

const TARAYICILAR: [&str; 6] = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148",
    "Mozilla/5.0 (Linux; Android 15; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Mobile Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
];
const ARAMA_BOTU: &str = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)";
const SEMBOLLER: [&str; 8] = ["THYAO", "ASELS", "GARAN", "AKBNK", "BIMAS", "EREGL", "KCHOL", "SISE"];
/// Normal kullanıcıların arama sorguları; bir kısmı SQL/XSS kurallarına benzeyen masum metinler.
const ARAMALAR: [&str; 6] = ["banka", "enerji+fonu", "temettu", "altin", "teknoloji", "katilim"];
const ZOR_ARAMALAR: [&str; 4] = [
    "l%27oreal",
    "ali%27s+portfoy",
    "sleep+(uyku)+fonu",
    "union+yatirim+select+fonu",
];

struct Kullanici {
    ip: String,
    ua: &'static str,
}

fn kullanicilari_olustur(r: &mut Rastgele) -> Vec<Kullanici> {
    (0..400)
        .map(|i| {
            let ip = if i % 2 == 0 {
                format!("192.0.2.{}", 1 + (i / 2) % 254)
            } else {
                format!("198.51.100.{}", 1 + (i / 2) % 199)
            };
            Kullanici {
                ip,
                ua: r.sec(&TARAYICILAR),
            }
        })
        .collect()
}

/// Gündüz/gece dalgası: saat 04:00'te en düşük (0.2), 16:00'da en yüksek (1.0); ortalama ~0.6.
fn gun_carpani(saat: f64) -> f64 {
    0.2 + 0.8 * (0.5 - 0.5 * (2.0 * std::f64::consts::PI * (saat - 4.0) / 24.0).cos())
}

/// Bir sonraki normal isteğe kadar geçen süre (üstel dağılım, hız günün saatine göre).
fn sonraki_aralik_ms(r: &mut Rastgele, baslangic: DateTime<FixedOffset>, ms: u64, hiz: f64) -> u64 {
    let zaman = baslangic + TimeDelta::milliseconds(ms as i64);
    let saat = zaman.hour() as f64 + zaman.minute() as f64 / 60.0;
    let anlik_hiz = hiz * gun_carpani(saat) / 0.6;
    let sn = -(1.0 - r.ondalik()).ln() / anlik_hiz;
    (sn * 1000.0).max(1.0) as u64
}

/// Bir normal olay üretir. Çoğu tek istek; ara sıra kısa bir dizi (bot taraması, unutkan kullanıcı).
fn normal_olay(r: &mut Rastgele, kullanicilar: &[Kullanici], ms: u64, cikti: &mut Vec<Olay>) {
    // Kullanıcı seçimi hafif çarpık: küçük sıradakiler daha aktif.
    let sira = (r.ondalik() * r.ondalik() * kullanicilar.len() as f64) as usize;
    let Some(k) = kullanicilar.get(sira).or(kullanicilar.first()) else {
        return;
    };
    let normal = |yol: String, metot: &'static str, durum: u16, boyut: u32, not: &'static str| Olay {
        ms,
        ip: k.ip.clone(),
        metot,
        yol,
        durum,
        boyut,
        ua: k.ua,
        tur: "normal",
        bolum: 0,
        not,
    };

    let zar = r.ondalik();
    // Zor normal 1: şifresini unutan kullanıcı, 1 dakika içinde 3-4 yanlış deneme sonra başarı.
    if zar < 0.0004 {
        let yanlis = r.aralik(3, 4);
        let mut t = ms;
        for _ in 0..yanlis {
            cikti.push(Olay {
                ms: t,
                ..normal("/giris".into(), "POST", 401, 512, "zor:unutkan")
            });
            t += r.aralik(4_000, 12_000);
        }
        cikti.push(Olay {
            ms: t,
            ..normal("/giris".into(), "POST", 302, 0, "zor:unutkan")
        });
        return;
    }
    // Zor normal 2: arama motoru botu, kısa sürede 10-15 sayfa, birkaçı 404.
    if zar < 0.0008 {
        let mut t = ms;
        for _ in 0..r.aralik(10, 15) {
            let (yol, durum) = if r.olasilik(0.3) {
                (format!("/hisse/ESKI{}", r.aralik(1, 99)), 404)
            } else {
                (format!("/hisse/{}", r.sec(&SEMBOLLER)), 200)
            };
            cikti.push(Olay {
                ms: t,
                ip: String::from("198.51.100.250"),
                ua: ARAMA_BOTU,
                ..normal(yol, "GET", durum, r.aralik(2_000, 9_000) as u32, "zor:bot")
            });
            t += r.aralik(500, 3_000);
        }
        return;
    }
    // Zor normal 3: saldırı kalıbına benzeyen masum arama.
    if zar < 0.0012 {
        let yol = format!("/arama?q={}", r.sec(&ZOR_ARAMALAR));
        cikti.push(normal(yol, "GET", 200, r.aralik(3_000, 8_000) as u32, "zor:arama"));
        return;
    }

    let secim = r.aralik(0, 99);
    let (metot, yol, durum) = match secim {
        0..=9 => ("GET", String::from("/"), 200),
        10..=29 => ("GET", String::from("/portfoy"), 200),
        30..=39 => ("GET", String::from("/islemler"), 200),
        40..=44 => ("GET", format!("/islemler?id={}", r.aralik(1, 5_000)), 200),
        45..=59 => ("GET", format!("/hisse/{}", r.sec(&SEMBOLLER)), 200),
        60..=74 => ("GET", String::from(*r.sec(&["/static/app.css", "/static/app.js"])), 200),
        75..=77 => ("GET", String::from("/favicon.ico"), 404),
        78..=81 => ("GET", String::from("/giris"), 200),
        82..=85 => {
            // Ara sıra tek bir yanlış şifre (yazım hatası).
            let durum = if r.olasilik(0.08) { 401 } else { 302 };
            ("POST", String::from("/giris"), durum)
        }
        86..=88 => ("POST", String::from("/islem"), 302),
        89..=91 => ("GET", format!("/arama?q={}", r.sec(&ARAMALAR)), 200),
        92..=94 => ("GET", String::from("/hesabim"), 200),
        _ => ("POST", String::from("/cikis"), 302),
    };
    let boyut = if durum == 200 {
        r.aralik(800, 25_000) as u32
    } else {
        r.aralik(0, 600) as u32
    };
    cikti.push(normal(yol, metot, durum, boyut, ""));
}

// ---------------------------------------------------------------------------------------------
// Saldırı bölümleri

const SALDIRGAN_UA: [&str; 3] = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36",
    "python-requests/2.32.3",
    "curl/8.10.1",
];
const ARAC_UA: [&str; 6] = [
    "Mozilla/5.00 (Nikto/2.5.0) (Evasions:None) (Test:000001)",
    "Mozilla/5.0 (compatible; Nuclei - Open-source project (github.com/projectdiscovery/nuclei))",
    "sqlmap/1.8.11#stable (https://sqlmap.org)",
    "gobuster/3.6",
    "WPScan v3.8.27 (https://wpscan.com/wordpress-security-scanner)",
    "Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)",
];
/// SQLi yükleri (URL kodlu). Son ikisi bilinçli olarak kurallarımızı atlatan biçimler:
/// yorumla gizlenmiş UNION ve boolean körü; ölçümde kaçırılması beklenir.
const SQLI: [&str; 9] = [
    "/islemler?id=1%27%20OR%20%271%27%3D%271",
    "/islemler?id=1+UNION+SELECT+kullanici_adi,sifre_hash+FROM+kullanicilar--",
    "/islemler?id=1%3B%20DROP%20TABLE%20islemler--%20",
    "/hisse?sembol=THYAO%27%20AND%20SLEEP(5)--",
    "/islemler?id=1%20union%20all%20select%20table_name%20from%20information_schema.tables",
    "/arama?q=%2527%2520or%25201%253D1--",
    "/islemler?id=-1%27%20or%20%27x%27%3D%27x",
    "/islemler?id=1/**/UNION/**/SELECT/**/1,2,3",
    "/islemler?id=1%20AND%201%3D1",
];
const XSS: [&str; 6] = [
    "/arama?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E",
    "/arama?q=%3Cimg%20src%3Dx%20onerror%3Dalert(document.cookie)%3E",
    "/arama?q=%3Csvg%2Fonload%3Dalert(1)%3E",
    "/yonlendir?url=javascript:alert(1)",
    "/arama?q=%253Ciframe%2520src%253D%2F%2Fkotu.example%253E",
    "/arama?q=%22%3E%3Cscript%3Efetch(%27%2F%2Fkotu.example%27)%3C%2Fscript%3E",
];
const HASSAS: [&str; 14] = [
    "/.env",
    "/.git/config",
    "/wp-admin/",
    "/wp-login.php",
    "/phpmyadmin/",
    "/admin",
    "/backup.sql",
    "/db.bak",
    "/www.zip",
    "/.aws/credentials",
    "/server-status",
    "/config.php",
    "/..%2F..%2Fetc%2Fpasswd",
    "/actuator/env",
];
const SOZLUK: [&str; 12] = [
    "api", "eski", "test", "dev", "yedek", "dosyalar", "uploads", "img", "private", "rapor", "v1", "panel2",
];

fn saldirgan_ip(bolum: u32) -> String {
    format!("203.0.113.{}", 1 + (bolum - 1) % 254)
}

/// Dağıtık bölümlerde k'ıncı IP: her biri ayrı /64 olan IPv6 belgeleme adresi (RFC 3849, 2001:db8::/32).
fn dagitik_ip(bolum: u32, k: u64) -> String {
    format!("2001:db8:{bolum:x}:{k:x}::1")
}

fn saldiri_bolumu(r: &mut Rastgele, tur: &'static str, bolum: u32, baslangic: u64, cikti: &mut Vec<Olay>) {
    let ip = saldirgan_ip(bolum);
    let ua = *r.sec(&SALDIRGAN_UA);
    let mut t = baslangic;
    let mut ekle = |r: &mut Rastgele, t: u64, metot: &'static str, yol: String, durum: u16, ua: &'static str| {
        cikti.push(Olay {
            ms: t,
            ip: ip.clone(),
            metot,
            yol,
            durum,
            boyut: r.aralik(0, 2_000) as u32,
            ua,
            tur,
            bolum,
            not: "",
        });
    };
    match tur {
        "brute_force" => {
            for _ in 0..r.aralik(15, 60) {
                ekle(r, t, "POST", String::from("/giris"), 401, ua);
                t += r.aralik(500, 3_000);
            }
        }
        "sql_injection" => {
            for _ in 0..r.aralik(5, 20) {
                let durum = if r.olasilik(0.3) { 500 } else { 200 };
                let yol = String::from(*r.sec(&SQLI));
                ekle(r, t, "GET", yol, durum, ua);
                t += r.aralik(1_000, 10_000);
            }
        }
        "xss" => {
            for _ in 0..r.aralik(3, 10) {
                let yol = String::from(*r.sec(&XSS));
                ekle(r, t, "GET", yol, 200, ua);
                t += r.aralik(1_000, 10_000);
            }
        }
        "tarama" => {
            for _ in 0..r.aralik(8, 30) {
                let yol = String::from(*r.sec(&HASSAS));
                ekle(r, t, "GET", yol, 404, ua);
                t += r.aralik(200, 2_000);
            }
        }
        "cok_404" => {
            for _ in 0..r.aralik(30, 120) {
                let yol = format!("/{}{}", r.sec(&SOZLUK), r.aralik(0, 999));
                ekle(r, t, "GET", yol, 404, ua);
                t += r.aralik(100, 1_000);
            }
        }
        "zincir" => {
            // Keşif: hassas yollar (404).
            for _ in 0..r.aralik(8, 15) {
                let yol = String::from(*r.sec(&HASSAS));
                ekle(r, t, "GET", yol, 404, ua);
                t += r.aralik(200, 2_000);
            }
            // İlk erişim denemesi: SQL enjeksiyonu (yalnızca kurallarımızın tanıdığı ilk beş yük).
            t += r.aralik(5, 30) * 60_000;
            for _ in 0..r.aralik(4, 10) {
                let durum = if r.olasilik(0.3) { 500 } else { 200 };
                let yol = String::from(*r.sec(&SQLI[..5]));
                ekle(r, t, "GET", yol, durum, ua);
                t += r.aralik(1_000, 10_000);
            }
            // Kimlik bilgisi: kaba kuvvet.
            t += r.aralik(5, 30) * 60_000;
            for _ in 0..r.aralik(15, 40) {
                ekle(r, t, "POST", String::from("/giris"), 401, ua);
                t += r.aralik(500, 3_000);
            }
        }
        "spray" => {
            // Az şifre x çok hesap; birkaç IP'ye sırayla bölünmüş, uzun süreye eşit yayılmış.
            let ip_sayisi = r.aralik(3, 6);
            let deneme = r.aralik(20, 60) * r.aralik(2, 3);
            let sure = r.aralik(30, 90) * 60_000;
            let ipler: Vec<String> = (0..ip_sayisi).map(|k| dagitik_ip(bolum, k)).collect();
            for i in 0..deneme {
                let ip = ipler.get((i % ip_sayisi) as usize).cloned().unwrap_or_default();
                cikti.push(Olay {
                    ms: baslangic + i * sure / deneme + r.aralik(0, 2_000),
                    ip,
                    metot: "POST",
                    yol: String::from("/giris"),
                    durum: 401,
                    boyut: r.aralik(400, 600) as u32,
                    ua: SALDIRGAN_UA[0],
                    tur,
                    bolum,
                    not: "",
                });
            }
        }
        "stuffing" => {
            // Çok IP, IP başına 1-2 deneme, uzun süreye rastgele dağılmış, aynı user-agent.
            let sure = r.aralik(30, 120) * 60_000;
            for k in 0..r.aralik(150, 400) {
                let ip = dagitik_ip(bolum, k);
                for _ in 0..r.aralik(1, 2) {
                    cikti.push(Olay {
                        ms: baslangic + r.aralik(0, sure),
                        ip: ip.clone(),
                        metot: "POST",
                        yol: String::from("/giris"),
                        durum: 401,
                        boyut: r.aralik(400, 600) as u32,
                        ua: SALDIRGAN_UA[0],
                        tur,
                        bolum,
                        not: "",
                    });
                }
            }
        }
        _ => {
            // saldiri_araci: bilinen araç user-agent'ı ile sıradan sayfalar.
            let arac = *r.sec(&ARAC_UA);
            for _ in 0..r.aralik(5, 30) {
                let (yol, durum) = if r.olasilik(0.5) {
                    (String::from("/"), 200)
                } else {
                    (format!("/hisse/{}", r.sec(&SEMBOLLER)), 200)
                };
                ekle(r, t, "GET", yol, durum, arac);
                t += r.aralik(300, 3_000);
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Tekrarlanabilir rastgele sayı üreteci

/// SplitMix64: küçük, hızlı, sürümden bağımsız. Kriptografik DEĞİL; yalnızca test verisi için.
pub struct Rastgele(u64);

impl Rastgele {
    pub fn new(tohum: u64) -> Self {
        Rastgele(tohum)
    }

    pub fn sonraki(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// [0, 1) aralığında ondalık sayı.
    pub fn ondalik(&mut self) -> f64 {
        (self.sonraki() >> 11) as f64 / (1u64 << 53) as f64
    }

    /// [alt, ust] (ikisi dahil). `ust < alt` ise `alt` döner.
    pub fn aralik(&mut self, alt: u64, ust: u64) -> u64 {
        if ust <= alt {
            return alt;
        }
        alt + self.sonraki() % (ust - alt + 1)
    }

    pub fn olasilik(&mut self, p: f64) -> bool {
        self.ondalik() < p
    }

    /// Boş olmayan sabit listeden bir eleman. (Liste boşsa programcı hatası.)
    fn sec<'a, T>(&mut self, liste: &'a [T]) -> &'a T {
        let i = self.aralik(0, liste.len().saturating_sub(1) as u64) as usize;
        &liste[i.min(liste.len() - 1)]
    }
}

// ---------------------------------------------------------------------------------------------
// Uygulama güvenlik logu senaryoları (Faz 8.11)
//
// Erişim logundan BAĞIMSIZ bir JSON-lines güvenlik logu (demo sitenin biçimi: ts, event, user, ip; guard bunu
// kaynaklar/portfoy-demo.json eşlemesiyle okur). Kendi rastgele akışı var: erişim logu ve onun etiketleri bu
// bölüm eklenmeden önceki çıktıyla bayt bayt aynı kalır.
//
// - normal: gün boyu başarılı girişler; bir kısmı 1-2 yanlış şifreden sonra ("zor:yanlis_sifre").
// - zor:unutkan: 3-4 yanlış şifre, ardından başarılı giriş (varsayılan eşik 5'in altı).
// - zor:nat: tek ofis IP'sinden 8-15 FARKLI hesap 1-2 yanlış şifreden sonra giriyor (IP başına çok hata,
//   hesap başına az: hesap tabanlı kural alarm vermemeli).
// - hesap_giris: hedef hesaba 6-15 başarısız giriş (tek IP ya da dağıtık), ardından başarılı giriş.
//
// `zor` istenirse (8.20) bunlara EK olarak, ayrı rastgele akışla (temel olaylar değişmez):
// - zor:israrci: gerçek kullanıcı kendi IP'sinden 5-9 yanlış şifreden sonra giriyor (eşiğin ÜSTÜNDE).
// - zor:ayni_ad: birinci uygulamada `admin`e 6-15 başarısız giriş, hemen ardından İKİNCİ uygulamada `admin` başarılı.
// - hesap_giris/yavas: 6-15 deneme, araları 4-10 dk (varsayılan pencere 15 dk).

//
// `yavas` istenirse `zor`a EK olarak, ayrı rastgele akış ve yalnızca bu bölümlerde geçen hesaplarla (öncekilerin
// sonucu değişmez):
// - hesap_giris/cok_yavas (aralar 15-45 dk), yavas_dagitik (4-30 dk, her deneme başka IP), yavas_sahipli (10-30 dk,
//   hesabın sahibi arada kendi IP'sinden giriyor).
// - zor:eski_istemci: kayıtlı eski şifreyi 5-30 dk arayla 6-20 kez deneyen istemci, sonra kullanıcı giriyor.
// - zor:birakan: 2-3 ayrı oturuşta 2-4 hata, aralar 1-3 saat, sonra giriş.
//   İkisinde de her beş kullanıcıdan biri yeni bir IP'den girer (".../yeni_ip"); hepsinin önceki bir girişi var.

/// JSON senaryosundaki saldırı türü (guard'ın alarm türüyle aynı).
pub const HESAP_GIRIS_TURU: &str = "hesap_giris";
/// Saldırıların hedeflediği hesaplar (normal kullanıcılardan ayrı adlar).
const HEDEF_HESAPLAR: [&str; 5] = ["admin", "root", "destek", "muhasebe", "yonetici"];
/// Yavaş saldırıların hedefleri: temel senaryonun hedefleriyle çakışıp onun sonucunu değiştirmesin.
const YAVAS_HEDEFLER: [&str; 4] = ["finans", "depo", "satis", "arsiv"];
/// `zor:ayni_ad` senaryosunun ikinci uygulaması (satırda `app` alanı).
pub const IKINCI_UYGULAMA: &str = "ikinci";
const OFIS_IP: &str = "198.51.100.200";

/// JSON satırının etiketi.
#[derive(Debug, Clone, PartialEq)]
pub struct JsonEtiket {
    /// "normal" ya da `HESAP_GIRIS_TURU`.
    pub tur: &'static str,
    /// Saldırı bölümü (1'den); normal satırda 0.
    pub bolum: u32,
    pub hesap: String,
    pub not: &'static str,
}

#[derive(Debug, Clone, PartialEq)]
pub struct JsonSatir {
    pub metin: String,
    pub etiket: JsonEtiket,
}

struct GirisOlayi {
    ms: u64,
    hesap: String,
    ip: String,
    basarili: bool,
    etiket: JsonEtiket,
    ikinci_uygulama: bool,
}

/// Güvenlik logunu üretir (zaman sıralı). Süre ve bölüm sayısı erişim loguyla aynı ayarlardan türer.
/// `yavas`, `zor`u da açar.
pub fn uret_json(ayar: &UretecAyari, zor: bool, yavas: bool) -> Vec<JsonSatir> {
    let zor = zor || yavas;
    let mut r = Rastgele::new(ayar.tohum ^ 0x4A53_4F4E_0811_0811);
    let hiz = if ayar.ortalama_hiz.is_finite() && ayar.ortalama_hiz > 0.0 {
        ayar.ortalama_hiz
    } else {
        2.0
    };
    let sure_ms = ((ayar.satir as f64 / hiz * 1000.0) as u64).max(3_600_000);
    let kullanicilar: Vec<(String, String)> = (1..=150u32)
        .map(|i| {
            let ip = if i % 2 == 0 {
                format!("192.0.2.{}", i % 200 + 1)
            } else {
                format!("198.51.100.{}", i % 180 + 1)
            };
            (format!("k{i:03}"), ip)
        })
        .collect();
    let normal = |hesap: &str, not: &'static str| JsonEtiket {
        tur: "normal",
        bolum: 0,
        hesap: hesap.to_string(),
        not,
    };
    let mut olaylar: Vec<GirisOlayi> = Vec::new();
    let mut ekle = |ms: u64, hesap: &str, ip: &str, basarili: bool, etiket: JsonEtiket| {
        olaylar.push(GirisOlayi {
            ms,
            hesap: hesap.to_string(),
            ip: ip.to_string(),
            basarili,
            etiket,
            ikinci_uygulama: false,
        })
    };

    // Normal girişler: saatte ortalama 25.
    let giris_sayisi = (sure_ms / 3_600_000).max(1) * 25;
    for _ in 0..giris_sayisi {
        let (hesap, ip) = r.sec(&kullanicilar).clone();
        let mut ms = r.aralik(0, sure_ms);
        let (hata, not) = if r.olasilik(0.02) {
            (r.aralik(3, 4), "zor:unutkan")
        } else if r.olasilik(0.06) {
            (r.aralik(1, 2), "zor:yanlis_sifre")
        } else {
            (0, "")
        };
        for _ in 0..hata {
            ekle(ms, &hesap, &ip, false, normal(&hesap, not));
            ms += r.aralik(5_000, 60_000);
        }
        ekle(ms, &hesap, &ip, true, normal(&hesap, not));
    }

    let adet = ((ayar.satir as f64 / 100_000.0) * ayar.yogunluk).round().max(1.0) as u32;
    // NAT: tek IP, çok hesap, hesap başına 1-2 hata.
    for _ in 0..adet {
        let mut ms = r.aralik(0, sure_ms);
        let kisi = r.aralik(8, 15) as usize;
        let bas = r.aralik(0, (kullanicilar.len() - kisi) as u64) as usize;
        for (hesap, _) in &kullanicilar[bas..bas + kisi] {
            for _ in 0..r.aralik(1, 2) {
                ekle(ms, hesap, OFIS_IP, false, normal(hesap, "zor:nat"));
                ms += r.aralik(2_000, 20_000);
            }
            ekle(ms, hesap, OFIS_IP, true, normal(hesap, "zor:nat"));
            ms += r.aralik(2_000, 20_000);
        }
    }
    // Saldırı bölümleri.
    for bolum in 1..=adet {
        let hedef = *r.sec(&HEDEF_HESAPLAR);
        let dagitik = r.olasilik(0.5);
        let saldirgan = format!("203.0.113.{}", bolum % 250 + 1);
        let etiket = JsonEtiket {
            tur: HESAP_GIRIS_TURU,
            bolum,
            hesap: hedef.to_string(),
            not: if dagitik { "dagitik" } else { "" },
        };
        let mut ms = r.aralik(0, sure_ms);
        for k in 0..r.aralik(6, 15) {
            let ip = if dagitik {
                format!("203.0.113.{}", (bolum as u64 * 7 + k * 13) % 250 + 1)
            } else {
                saldirgan.clone()
            };
            ekle(ms, hedef, &ip, false, etiket.clone());
            ms += r.aralik(5_000, 40_000);
        }
        ekle(ms, hedef, &saldirgan, true, etiket);
    }

    let mut ikinci = Vec::new();
    if zor {
        let mut r = Rastgele::new(ayar.tohum ^ 0x5A4F_5200_0820_0820);
        for _ in 0..adet {
            let (hesap, ip) = r.sec(&kullanicilar).clone();
            let mut ms = r.aralik(0, sure_ms);
            for _ in 0..r.aralik(5, 9) {
                ekle(ms, &hesap, &ip, false, normal(&hesap, "zor:israrci"));
                ms += r.aralik(5_000, 60_000);
            }
            ekle(ms, &hesap, &ip, true, normal(&hesap, "zor:israrci"));
        }
        for bolum in adet + 1..=adet * 2 {
            let hedef = *r.sec(&YAVAS_HEDEFLER);
            let saldirgan = format!("203.0.113.{}", bolum % 250 + 1);
            let etiket = JsonEtiket {
                tur: HESAP_GIRIS_TURU,
                bolum,
                hesap: hedef.to_string(),
                not: "yavas",
            };
            let mut ms = r.aralik(0, sure_ms);
            for _ in 0..r.aralik(6, 15) {
                ekle(ms, hedef, &saldirgan, false, etiket.clone());
                ms += r.aralik(240_000, 600_000);
            }
            ekle(ms, hedef, &saldirgan, true, etiket);
        }
        for _ in 0..adet {
            let mut ms = r.aralik(0, sure_ms);
            // Hedef ad temel saldırılarınkinden ayrı: birinci uygulamadaki serisi yalnızca buradan gelsin.
            for _ in 0..r.aralik(6, 15) {
                ekle(
                    ms,
                    "ortak-admin",
                    "203.0.113.251",
                    false,
                    normal("ortak-admin", "zor:ayni_ad"),
                );
                ms += r.aralik(5_000, 40_000);
            }
            ikinci.push(GirisOlayi {
                ms,
                hesap: String::from("ortak-admin"),
                ip: String::from("192.0.2.250"),
                basarili: true,
                etiket: normal("ortak-admin", "zor:ayni_ad"),
                ikinci_uygulama: true,
            });
        }
    }

    if yavas {
        let mut r = Rastgele::new(ayar.tohum ^ 0x5941_5641_5301_2028);
        const DK: u64 = 60_000;
        let turler = [
            ("cok_yavas", 15, 45),
            ("yavas_dagitik", 4, 30),
            ("yavas_sahipli", 10, 30),
        ];
        for (t, (not, en_az, en_cok)) in turler.into_iter().enumerate() {
            for k in 0..adet {
                let bolum = adet * (2 + t as u32) + k + 1;
                let hesap = format!("hedef-{bolum}");
                let sahip_ip = format!("192.0.2.{}", k % 250 + 1);
                let etiket = JsonEtiket {
                    tur: HESAP_GIRIS_TURU,
                    bolum,
                    hesap: hesap.clone(),
                    not,
                };
                let mut ms = r.aralik(0, sure_ms);
                ekle(
                    ms.saturating_sub(r.aralik(60, 3 * 1440) * DK),
                    &hesap,
                    &sahip_ip,
                    true,
                    normal(&hesap, "zor:onceki"),
                );
                let deneme = r.aralik(6, 15);
                for d in 0..deneme {
                    let ip = if not == "yavas_dagitik" {
                        format!("203.0.113.{}", (u64::from(bolum) * 7 + d * 13) % 250 + 1)
                    } else {
                        format!("203.0.113.{}", bolum % 250 + 1)
                    };
                    ekle(ms, &hesap, &ip, false, etiket.clone());
                    let ara = r.aralik(en_az * DK, en_cok * DK);
                    if not == "yavas_sahipli" && d == deneme / 2 {
                        ekle(ms + ara / 2, &hesap, &sahip_ip, true, normal(&hesap, "zor:sahip"));
                    }
                    ms += ara;
                }
                ekle(ms, &hesap, &format!("203.0.113.{}", bolum % 250 + 1), true, etiket);
            }
        }
        for k in 0..adet * 2 {
            let istemci = k < adet;
            let yeni = k % 5 == 0;
            let not = match (istemci, yeni) {
                (true, false) => "zor:eski_istemci",
                (true, true) => "zor:eski_istemci/yeni_ip",
                (false, false) => "zor:birakan",
                (false, true) => "zor:birakan/yeni_ip",
            };
            let hesap = format!("yavas-k{k:03}");
            let ip = format!("198.51.100.{}", k % 250 + 1);
            let mut ms = r.aralik(0, sure_ms);
            ekle(
                ms.saturating_sub(r.aralik(60, 3 * 1440) * DK),
                &hesap,
                &ip,
                true,
                normal(&hesap, "zor:onceki"),
            );
            if istemci {
                for _ in 0..r.aralik(6, 20) {
                    ekle(ms, &hesap, &ip, false, normal(&hesap, not));
                    ms += r.aralik(5 * DK, 30 * DK);
                }
            } else {
                let oturus = r.aralik(2, 3);
                for o in 0..oturus {
                    for _ in 0..r.aralik(2, 4) {
                        ekle(ms, &hesap, &ip, false, normal(&hesap, not));
                        ms += r.aralik(5_000, 60_000);
                    }
                    if o + 1 < oturus {
                        ms += r.aralik(60 * DK, 180 * DK);
                    }
                }
            }
            let son_ip = if yeni { format!("192.0.2.{}", k % 250 + 1) } else { ip };
            ekle(ms, &hesap, &son_ip, true, normal(&hesap, not));
        }
    }

    olaylar.extend(ikinci);
    olaylar.sort_by_key(|o| o.ms);
    olaylar
        .into_iter()
        .map(|o| {
            let zaman = ayar.baslangic + TimeDelta::milliseconds(o.ms as i64);
            let ad = if o.basarili {
                "authn_login_success"
            } else {
                "authn_login_fail"
            };
            let mut olay = serde_json::json!({
                "ts": zaman.format("%Y-%m-%dT%H:%M:%S%.3f%:z").to_string(),
                "event": ad,
                "user": o.hesap,
                "ip": o.ip,
            });
            if o.ikinci_uygulama {
                olay["app"] = IKINCI_UYGULAMA.into();
            }
            JsonSatir {
                metin: olay.to_string(),
                etiket: o.etiket,
            }
        })
        .collect()
}
