//! Yerel saldırı simülatörü: portfoy-demo'nun giriş ucuna (POST /api/login) senaryolu denemeler.
//!
//! GÜVENLİK
//! - Hedef YALNIZCA `http://127.0.0.1[:port]`. Başka bir adres (localhost, ::1, alan adı, https)
//!   verilirse çalışmaz. Yönlendirmeler izlenmez, sistem proxy ayarı kullanılmaz.
//! - IP'ler `X-Forwarded-For` ile taklit edilir (demo site bu başlığa yalnızca 127.0.0.1'den güvenir);
//!   hepsi belgeleme bloklarından: 203.0.113.0/24, gerekirse IPv6 2001:db8::/32.
//! - Hız sınırı (`--hiz`) ve toplam deneme üst sınırı (`--en-fazla`) var; plan sınırı aşarsa çalışmaz.
//! - Demo kullanıcıların gerçek şifreleri listede YOK: başarılı giriş, oturum ya da hesap değişikliği olmaz.
//!
//! Senaryolar:
//!   brute     tek IP, tek hesap, kısa sürede çok deneme
//!   spray     az şifre x çok hesap, birkaç IP'ye bölünmüş, yavaş (password spraying)
//!   stuffing  çok IP, IP başına 1-2 deneme, çok hesap, uzun süreye yayılmış (dağıtık credential stuffing)
//!
//! Kullanım:
//!   saldiri_sim <senaryo> [--hedef URL] [--sure SN] [--ip-sayisi N] [--hesap-sayisi N] [--sifre-sayisi N]
//!               [--deneme N] [--ip-basina N] [--hiz ISTEK_SN] [--en-fazla N] [--tohum N]
//!               [--ozet DOSYA] [--kuru]
//!   --kuru: istek göndermez, planı özetler.

#![forbid(unsafe_code)]

#[path = "../uretec.rs"]
#[allow(dead_code)]
mod uretec;

use chrono::{DateTime, Local};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::process;
use std::time::{Duration, Instant};
use uretec::Rastgele;

const DEMO_HESAPLARI: [&str; 3] = ["ali", "ayse", "demo"];
const ADLAR: [&str; 12] = [
    "ahmet", "mehmet", "zeynep", "elif", "can", "deniz", "ece", "emre", "selin", "burak", "ayca", "kerem",
];
/// Sık kullanılan şifreler (sızıntı listelerinde başta gelenler). Demo şifreleri BİLEREK yok.
const SIFRELER: [&str; 8] = [
    "123456",
    "sifre123",
    "Qwerty123!",
    "Portfoy2026",
    "password1",
    "ankara06",
    "galatasaray1905",
    "11111111",
];
const TARAYICI_UA: &str =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36";

#[derive(Debug, Clone, Copy, PartialEq)]
enum Senaryo {
    Brute,
    Spray,
    Stuffing,
}

impl Senaryo {
    fn ad(self) -> &'static str {
        match self {
            Senaryo::Brute => "brute",
            Senaryo::Spray => "spray",
            Senaryo::Stuffing => "stuffing",
        }
    }
}

#[derive(Debug, Clone)]
struct Ayar {
    senaryo: Senaryo,
    hedef: String,
    sure_sn: u64,
    ip_sayisi: usize,
    hesap_sayisi: usize,
    sifre_sayisi: usize,
    /// brute: toplam deneme
    deneme: usize,
    /// stuffing: IP başına en fazla deneme
    ip_basina: usize,
    hiz: f64,
    en_fazla: usize,
    tohum: u64,
    ozet: Option<PathBuf>,
    kuru: bool,
}

impl Ayar {
    fn varsayilan(senaryo: Senaryo) -> Ayar {
        let (sure_sn, ip_sayisi, hesap_sayisi, sifre_sayisi) = match senaryo {
            Senaryo::Brute => (60, 1, 1, 8),
            Senaryo::Spray => (900, 5, 30, 2),
            Senaryo::Stuffing => (1800, 300, 200, 1),
        };
        Ayar {
            senaryo,
            hedef: String::from("http://127.0.0.1:3000"),
            sure_sn,
            ip_sayisi,
            hesap_sayisi,
            sifre_sayisi,
            deneme: 30,
            ip_basina: 2,
            hiz: 20.0,
            en_fazla: 2_000,
            tohum: 1,
            ozet: None,
            kuru: false,
        }
    }
}

/// Planlanmış tek bir giriş denemesi.
#[derive(Debug, Clone, PartialEq)]
struct Deneme {
    /// Başlangıçtan itibaren milisaniye.
    ms: u64,
    ip: String,
    kullanici: String,
    sifre: &'static str,
    ua: &'static str,
}

/// Hedef adresi doğrular: yalnızca http://127.0.0.1[:port], yol yok ya da "/".
fn hedef_dogrula(hedef: &str) -> Result<reqwest::Url, String> {
    let url = reqwest::Url::parse(hedef).map_err(|h| format!("hedef adres çözülemedi ({hedef}): {h}"))?;
    if url.scheme() != "http" {
        return Err(format!("hedef yalnızca http olabilir: {hedef}"));
    }
    // Ayrıştırıcı "http://2130706433" gibi biçimleri de 127.0.0.1'e çevirir; yazılı hali de açık olsun.
    let yazili_host = hedef
        .strip_prefix("http://127.0.0.1")
        .is_some_and(|kalan| kalan.is_empty() || kalan.starts_with(':') || kalan.starts_with('/'));
    if url.host_str() != Some("127.0.0.1") || !yazili_host {
        return Err(format!("hedef yalnızca 127.0.0.1 olabilir (verilen: {hedef})"));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(String::from("hedefte kullanıcı bilgisi olamaz"));
    }
    if !matches!(url.path(), "" | "/") || url.query().is_some() || url.fragment().is_some() {
        return Err(format!(
            "hedef yalnızca kök adres olabilir (ör. http://127.0.0.1:3000): {hedef}"
        ));
    }
    Ok(url)
}

/// i'nci saldırgan IP'si: önce 203.0.113.1-254, sonra her biri ayrı /64 olan 2001:db8::/32 adresleri.
fn saldirgan_ip(r: &mut Rastgele, i: usize) -> String {
    if i < 254 {
        format!("203.0.113.{}", i + 1)
    } else {
        format!("2001:db8:{:x}:{:x}::{:x}", i, r.aralik(0, 0xffff), r.aralik(1, 0xffff))
    }
}

/// Hesap listesi: gerçek demo hesapları + uydurma adlar (sızıntı listesinden gelmiş gibi).
fn hesaplar(r: &mut Rastgele, adet: usize) -> Vec<String> {
    let mut liste: Vec<String> = DEMO_HESAPLARI.iter().take(adet).map(|s| s.to_string()).collect();
    let mut gorulen: BTreeSet<String> = liste.iter().cloned().collect();
    while liste.len() < adet {
        let ad = ADLAR[r.aralik(0, ADLAR.len() as u64 - 1) as usize];
        let aday = format!("{ad}{}", r.aralik(1, 9_999));
        if gorulen.insert(aday.clone()) {
            liste.push(aday);
        }
    }
    liste
}

/// Senaryonun deneme planı (zamana göre sıralı). Aynı ayar + tohum her zaman aynı planı verir.
fn plan(a: &Ayar) -> Vec<Deneme> {
    let mut r = Rastgele::new(a.tohum);
    let sure_ms = a.sure_sn.max(1) * 1000;
    let sifreler = &SIFRELER[..a.sifre_sayisi.clamp(1, SIFRELER.len())];
    let mut p = Vec::new();
    match a.senaryo {
        Senaryo::Brute => {
            let ip = saldirgan_ip(&mut r, 9);
            for i in 0..a.deneme {
                p.push(Deneme {
                    ms: (i as u64 * sure_ms) / a.deneme.max(1) as u64,
                    ip: ip.clone(),
                    kullanici: String::from("ali"),
                    sifre: sifreler[i % sifreler.len()],
                    ua: "python-requests/2.32.3",
                });
            }
        }
        Senaryo::Spray => {
            // Her şifre için bütün hesaplar bir tur; turlar süreye eşit yayılır, IP'ler sırayla döner.
            let ipler: Vec<String> = (0..a.ip_sayisi.max(1)).map(|i| saldirgan_ip(&mut r, 20 + i)).collect();
            let hesap = hesaplar(&mut r, a.hesap_sayisi.max(1));
            let toplam = (sifreler.len() * hesap.len()) as u64;
            let mut sira = 0u64;
            for sifre in sifreler {
                for kullanici in &hesap {
                    p.push(Deneme {
                        ms: sira * sure_ms / toplam + r.aralik(0, 500),
                        ip: ipler[(sira as usize) % ipler.len()].clone(),
                        kullanici: kullanici.clone(),
                        sifre,
                        ua: TARAYICI_UA,
                    });
                    sira += 1;
                }
            }
        }
        Senaryo::Stuffing => {
            // Her IP 1..=ip_basina deneme, rastgele hesap+şifre, bütün süreye rastgele dağılmış.
            let hesap = hesaplar(&mut r, a.hesap_sayisi.max(1));
            for i in 0..a.ip_sayisi.max(1) {
                let ip = saldirgan_ip(&mut r, 100 + i);
                for _ in 0..r.aralik(1, a.ip_basina.max(1) as u64) {
                    let k = &hesap[r.aralik(0, hesap.len() as u64 - 1) as usize];
                    let s = sifreler[r.aralik(0, sifreler.len() as u64 - 1) as usize];
                    p.push(Deneme {
                        ms: r.aralik(0, sure_ms),
                        ip: ip.clone(),
                        kullanici: k.clone(),
                        sifre: s,
                        ua: TARAYICI_UA,
                    });
                }
            }
        }
    }
    p.sort_by_key(|d| d.ms);
    p
}

/// application/x-www-form-urlencoded için basit kodlama (harf, rakam ve -._~ dışındakiler %HH).
fn form_kodla(metin: &str) -> String {
    let mut c = String::with_capacity(metin.len());
    for b in metin.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            c.push(b as char);
        } else {
            c.push_str(&format!("%{b:02X}"));
        }
    }
    c
}

fn main() {
    // Oturumlu senaryolar (gerçek giriş gerektirir) ayrı yoldan.
    if let Some(ad) = std::env::args().nth(1).filter(|a| a == "oturum" || a == "idor") {
        let sonuc = oturumlu::argumanlari_oku(&ad).and_then(|a| {
            let rt = tokio::runtime::Runtime::new().map_err(|h| h.to_string())?;
            rt.block_on(oturumlu::calistir(a))
        });
        if let Err(h) = sonuc {
            eprintln!("Hata: {h}");
            process::exit(1);
        }
        return;
    }
    let sonuc = argumanlari_oku().and_then(|a| {
        let rt = tokio::runtime::Runtime::new().map_err(|h| h.to_string())?;
        rt.block_on(calistir(a))
    });
    if let Err(h) = sonuc {
        eprintln!("Hata: {h}");
        process::exit(1);
    }
}

fn argumanlari_oku() -> Result<Ayar, String> {
    let mut args = std::env::args().skip(1);
    let senaryo = match args.next().as_deref() {
        Some("brute") => Senaryo::Brute,
        Some("spray") => Senaryo::Spray,
        Some("stuffing") => Senaryo::Stuffing,
        diger => {
            return Err(format!(
                "senaryo gerekli: brute | spray | stuffing (verilen: {diger:?})"
            ))
        }
    };
    let mut a = Ayar::varsayilan(senaryo);
    while let Some(s) = args.next() {
        let mut deger = || args.next().ok_or_else(|| format!("{s} için değer gerekli"));
        let sayi = |m: String| m.parse::<u64>().map_err(|_| format!("sayı bekleniyordu: {m}"));
        match s.as_str() {
            "--hedef" => a.hedef = deger()?,
            "--sure" => a.sure_sn = sayi(deger()?)?,
            "--ip-sayisi" => a.ip_sayisi = sayi(deger()?)? as usize,
            "--hesap-sayisi" => a.hesap_sayisi = sayi(deger()?)? as usize,
            "--sifre-sayisi" => a.sifre_sayisi = sayi(deger()?)? as usize,
            "--deneme" => a.deneme = sayi(deger()?)? as usize,
            "--ip-basina" => a.ip_basina = sayi(deger()?)? as usize,
            "--en-fazla" => a.en_fazla = sayi(deger()?)? as usize,
            "--tohum" => a.tohum = sayi(deger()?)?,
            "--hiz" => {
                let m = deger()?;
                a.hiz = m
                    .parse::<f64>()
                    .ok()
                    .filter(|h| h.is_finite() && *h > 0.0 && *h <= 100.0)
                    .ok_or_else(|| format!("--hiz 0-100 istek/sn arası olmalı: {m}"))?
            }
            "--ozet" => a.ozet = Some(PathBuf::from(deger()?)),
            "--kuru" => a.kuru = true,
            diger => return Err(format!("bilinmeyen seçenek: {diger}")),
        }
    }
    Ok(a)
}

async fn calistir(a: Ayar) -> Result<(), String> {
    let url = hedef_dogrula(&a.hedef)?;
    let giris = url.join("/api/login").map_err(|h| h.to_string())?;
    let p = plan(&a);
    if p.len() > a.en_fazla {
        return Err(format!(
            "plan {} deneme, üst sınır {} (--en-fazla)",
            p.len(),
            a.en_fazla
        ));
    }
    let ipler: BTreeSet<&str> = p.iter().map(|d| d.ip.as_str()).collect();
    let hesap: BTreeSet<&str> = p.iter().map(|d| d.kullanici.as_str()).collect();
    let en_cok_ip = ipler
        .iter()
        .map(|ip| p.iter().filter(|d| d.ip == *ip).count())
        .max()
        .unwrap_or(0);
    println!(
        "Senaryo {}: {} deneme, {} IP (IP başına en çok {en_cok_ip}), {} hesap, ~{} sn, hedef {giris}",
        a.senaryo.ad(),
        p.len(),
        ipler.len(),
        hesap.len(),
        a.sure_sn
    );
    if a.kuru {
        println!("--kuru: istek gönderilmedi.");
        return Ok(());
    }

    let istemci = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|h| h.to_string())?;

    let baslangic: DateTime<Local> = Local::now();
    let saat = Instant::now();
    let en_az_aralik = Duration::from_secs_f64(1.0 / a.hiz);
    let mut son_gonderim: Option<Instant> = None;
    let mut durumlar: BTreeMap<String, u64> = BTreeMap::new();
    let mut ardisik_hata = 0;
    let mut gonderilen = 0u64;

    for (i, d) in p.iter().enumerate() {
        let hedef_an = saat + Duration::from_millis(d.ms);
        let hiz_an = son_gonderim.map_or(saat, |s| s + en_az_aralik);
        let bekle = hedef_an.max(hiz_an);
        tokio::time::sleep_until(bekle.into()).await;
        son_gonderim = Some(Instant::now());

        let govde = format!("kullanici={}&sifre={}", form_kodla(&d.kullanici), form_kodla(d.sifre));
        let sonuc = istemci
            .post(giris.clone())
            .header("X-Forwarded-For", &d.ip)
            .header("User-Agent", d.ua)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(govde)
            .send()
            .await;
        gonderilen += 1;
        let anahtar = match sonuc {
            Ok(c) => {
                ardisik_hata = 0;
                c.status().as_u16().to_string()
            }
            Err(h) => {
                ardisik_hata += 1;
                if ardisik_hata >= 10 {
                    return Err(format!(
                        "art arda 10 istek başarısız, hedef çalışıyor mu? ({})",
                        h.without_url()
                    ));
                }
                String::from("hata")
            }
        };
        *durumlar.entry(anahtar).or_insert(0) += 1;
        if (i + 1) % 50 == 0 {
            println!("  {}/{} gönderildi", i + 1, p.len());
        }
    }
    let bitis: DateTime<Local> = Local::now();
    if durumlar.keys().any(|k| k == "302") {
        eprintln!("Uyarı: başarılı giriş (302) oldu; şifre listesi demo şifresi içermemeliydi.");
    }

    let ozet = json!({
        "senaryo": a.senaryo.ad(),
        "hedef": giris.as_str(),
        "tohum": a.tohum,
        "parametreler": {
            "sure_sn": a.sure_sn, "ip_sayisi": a.ip_sayisi, "hesap_sayisi": a.hesap_sayisi,
            "sifre_sayisi": a.sifre_sayisi, "deneme": a.deneme, "ip_basina": a.ip_basina, "hiz": a.hiz,
        },
        "baslangic": baslangic.to_rfc3339(),
        "bitis": bitis.to_rfc3339(),
        "plan_deneme": p.len(),
        "gonderilen": gonderilen,
        "durumlar": durumlar,
        "ip_sayisi": ipler.len(),
        "ip_basina_en_cok": en_cok_ip,
        "hesap_sayisi": hesap.len(),
        "gercek_demo_hesabi": hesap.iter().filter(|h| DEMO_HESAPLARI.contains(h)).count(),
        "user_agentlar": p.iter().map(|d| d.ua).collect::<BTreeSet<_>>(),
        "ipler": ipler,
    });
    let yol = a
        .ozet
        .clone()
        .unwrap_or_else(|| PathBuf::from(format!("senaryo-{}.json", a.senaryo.ad())));
    let metin = serde_json::to_string_pretty(&ozet).map_err(|h| h.to_string())?;
    std::fs::write(&yol, metin).map_err(|h| format!("{}: {h}", yol.display()))?;
    println!(
        "Bitti: {gonderilen} istek, durumlar {durumlar:?}. Özet: {}",
        yol.display()
    );
    Ok(())
}

/// Gerçek giriş gerektiren senaryolar: `oturum` (çalınan çerez) ve `idor` (sıralı ID taraması).
///
/// - Kullanıcı `--kullanici` (varsayılan `demo`), şifre YALNIZCA `SIM_SIFRE` ortam değişkeninden okunur
///   (komut satırına, ekrana ve özete yazılmaz). Demo sitenin kendi demo hesabı kullanılır (README).
/// - Oturum çerezinin değeri hiçbir yere yazılmaz; özette yalnızca adımlar ve durum kodları var.
/// - Hedef kuralları aynı: yalnızca http://127.0.0.1, yönlendirme izlenmez, proxy yok.
mod oturumlu {
    use super::{form_kodla, hedef_dogrula};
    use serde_json::{json, Value};
    use std::path::PathBuf;
    use std::time::Duration;

    const MASAUSTU: &str =
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36";

    pub struct Ayar {
        senaryo: String,
        hedef: String,
        kullanici: String,
        id_sayisi: u32,
        ozet: Option<PathBuf>,
    }

    pub fn argumanlari_oku(senaryo: &str) -> Result<Ayar, String> {
        let mut a = Ayar {
            senaryo: senaryo.to_string(),
            hedef: String::from("http://127.0.0.1:3000"),
            kullanici: String::from("demo"),
            id_sayisi: 40,
            ozet: None,
        };
        let mut args = std::env::args().skip(2);
        while let Some(s) = args.next() {
            let mut deger = || args.next().ok_or_else(|| format!("{s} için değer gerekli"));
            match s.as_str() {
                "--hedef" => a.hedef = deger()?,
                "--kullanici" => a.kullanici = deger()?,
                "--id-sayisi" => {
                    let m = deger()?;
                    a.id_sayisi = m
                        .parse()
                        .ok()
                        .filter(|n| (1..=500).contains(n))
                        .ok_or_else(|| format!("--id-sayisi 1-500: {m}"))?
                }
                "--ozet" => a.ozet = Some(PathBuf::from(deger()?)),
                diger => return Err(format!("bilinmeyen seçenek: {diger}")),
            }
        }
        Ok(a)
    }

    struct Istemci {
        http: reqwest::Client,
        kok: reqwest::Url,
        adimlar: Vec<Value>,
    }

    impl Istemci {
        /// Tek istek. `cerez`: oturum çerezinin değeri (yalnızca başlığa konur, kaydedilmez).
        /// Çağrı yerlerinde her adımın bütün alanları yan yana görünsün diye ayrı parametreler.
        #[allow(clippy::too_many_arguments)]
        async fn istek(
            &mut self,
            adim: &str,
            metot: reqwest::Method,
            yol: &str,
            ip: &str,
            ua: &str,
            cerez: Option<&str>,
            govde: Option<String>,
            beklenen: &str,
        ) -> Result<reqwest::Response, String> {
            let url = self.kok.join(yol).map_err(|h| h.to_string())?;
            let mut r = self
                .http
                .request(metot.clone(), url)
                .header("X-Forwarded-For", ip)
                .header("User-Agent", ua);
            if let Some(c) = cerez {
                r = r.header("Cookie", format!("oturum={c}"));
            }
            if let Some(g) = govde {
                r = r.header("Content-Type", "application/x-www-form-urlencoded").body(g);
            }
            let cevap = r.send().await.map_err(|h| format!("{adim}: {}", h.without_url()))?;
            self.adimlar.push(json!({
                "adim": adim, "metot": metot.as_str(), "yol": yol, "ip": ip, "ua": ua,
                "durum": cevap.status().as_u16(), "beklenen": beklenen,
            }));
            println!(
                "  {adim:<38} {} {yol:<22} {ip:<15} -> {}",
                metot.as_str(),
                cevap.status().as_u16()
            );
            tokio::time::sleep(Duration::from_millis(300)).await;
            Ok(cevap)
        }

        /// Giriş yapar, oturum çerezinin değerini döner (64 hex).
        async fn giris(
            &mut self,
            adim: &str,
            kullanici: &str,
            sifre: &str,
            ip: &str,
            ua: &str,
        ) -> Result<String, String> {
            let govde = format!("kullanici={}&sifre={}", form_kodla(kullanici), form_kodla(sifre));
            let cevap = self
                .istek(
                    adim,
                    reqwest::Method::POST,
                    "/api/login",
                    ip,
                    ua,
                    None,
                    Some(govde),
                    "başarılı giriş (302)",
                )
                .await?;
            if cevap.status().as_u16() != 302 {
                return Err(format!(
                    "giriş başarısız ({}): SIM_SIFRE doğru mu?",
                    cevap.status().as_u16()
                ));
            }
            cevap
                .headers()
                .get_all("set-cookie")
                .iter()
                .filter_map(|v| v.to_str().ok())
                .find_map(|v| {
                    let deger = v.strip_prefix("oturum=")?.split(';').next()?;
                    (deger.len() == 64 && deger.chars().all(|c| c.is_ascii_hexdigit())).then(|| deger.to_string())
                })
                .ok_or_else(|| String::from("girişten oturum çerezi gelmedi"))
        }
    }

    pub async fn calistir(a: Ayar) -> Result<(), String> {
        let kok = hedef_dogrula(&a.hedef)?;
        let sifre = std::env::var("SIM_SIFRE")
            .map_err(|_| String::from("SIM_SIFRE ortam değişkeni gerekli (demo hesabının şifresi, README)"))?;
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|h| h.to_string())?;
        let mut i = Istemci {
            http,
            kok,
            adimlar: Vec::new(),
        };
        let get = reqwest::Method::GET;
        println!("Senaryo {} (hedef {}, kullanıcı {}):", a.senaryo, a.hedef, a.kullanici);

        if a.senaryo == "oturum" {
            let kurban_ip = "192.0.2.10";
            let cerez = i
                .giris("kurban giriş yapar", &a.kullanici, &sifre, kurban_ip, MASAUSTU)
                .await?;
            for _ in 0..3 {
                i.istek(
                    "kurban geziniyor",
                    get.clone(),
                    "/portfoy",
                    kurban_ip,
                    MASAUSTU,
                    Some(&cerez),
                    None,
                    "alarm yok",
                )
                .await?;
            }
            i.istek(
                "kurban ağ değiştirir (aynı tarayıcı)",
                get.clone(),
                "/portfoy",
                "198.51.100.77",
                MASAUSTU,
                Some(&cerez),
                None,
                "alarm yok (meşru ağ geçişi)",
            )
            .await?;
            i.istek(
                "saldırgan çalınan çerezi kullanır",
                get.clone(),
                "/portfoy",
                "203.0.113.66",
                "curl/8.10.1",
                Some(&cerez),
                None,
                "oturum_ele_gecirme (farklı kaynak)",
            )
            .await?;
            i.istek(
                "kurban çıkış yapar",
                get.clone(),
                "/cikis",
                kurban_ip,
                MASAUSTU,
                Some(&cerez),
                None,
                "alarm yok",
            )
            .await?;
            i.istek(
                "saldırgan çıkıştan sonra dener",
                get.clone(),
                "/portfoy",
                "203.0.113.66",
                "curl/8.10.1",
                Some(&cerez),
                None,
                "oturum_ele_gecirme (çıkış sonrası)",
            )
            .await?;
        } else {
            // idor: saldırganın kendi hesabı var; sıralı ID'lerle başkalarının işlemlerini dener.
            let ip = "203.0.113.70";
            let ua = "python-requests/2.32.3";
            let cerez = i
                .giris("saldırgan kendi hesabıyla giriş yapar", &a.kullanici, &sifre, ip, ua)
                .await?;
            i.istek(
                "normal gezinme",
                get.clone(),
                "/portfoy",
                ip,
                ua,
                Some(&cerez),
                None,
                "alarm yok",
            )
            .await?;
            for id in 1..=a.id_sayisi {
                let yol = format!("/islemler?id={id}");
                i.istek(
                    &format!("ID taraması {id}/{}", a.id_sayisi),
                    get.clone(),
                    &yol,
                    ip,
                    ua,
                    Some(&cerez),
                    None,
                    "id_tarama (eşik aşılınca)",
                )
                .await?;
            }
        }

        let ozet = json!({ "senaryo": a.senaryo, "hedef": a.hedef, "kullanici": a.kullanici, "adimlar": i.adimlar,
                           "not": "şifre ve oturum çerezi bu dosyaya yazılmadı" });
        let yol = a
            .ozet
            .unwrap_or_else(|| PathBuf::from(format!("senaryo-{}.json", a.senaryo)));
        std::fs::write(&yol, serde_json::to_string_pretty(&ozet).map_err(|h| h.to_string())?)
            .map_err(|h| format!("{}: {h}", yol.display()))?;
        println!("Özet: {}", yol.display());
        Ok(())
    }
}

#[cfg(test)]
mod testler {
    use super::*;

    #[test]
    fn yalnizca_yerel_hedef_kabul_edilir() {
        assert!(hedef_dogrula("http://127.0.0.1:3000").is_ok());
        assert!(hedef_dogrula("http://127.0.0.1:3100/").is_ok());
        for kotu in [
            "http://example.com",
            "http://localhost:3000",
            "http://[::1]:3000",
            "http://127.0.0.1.example.com",
            "https://127.0.0.1:3000",
            "http://127.0.0.2:3000",
            "http://kullanici@127.0.0.1:3000",
            "http://127.0.0.1:3000/baska/yol",
            "http://2130706433",
            "127.0.0.1:3000",
            "",
        ] {
            assert!(hedef_dogrula(kotu).is_err(), "{kotu} reddedilmeliydi");
        }
    }

    #[test]
    fn plan_tekrarlanabilir() {
        let a = Ayar::varsayilan(Senaryo::Stuffing);
        assert_eq!(plan(&a), plan(&a));
        let mut b = a.clone();
        b.tohum = 2;
        assert_ne!(plan(&a), plan(&b));
    }

    #[test]
    fn stuffing_ip_basina_az_deneme_ve_belgeleme_ipleri() {
        let a = Ayar::varsayilan(Senaryo::Stuffing);
        let p = plan(&a);
        let mut sayac: BTreeMap<&str, usize> = BTreeMap::new();
        for d in &p {
            *sayac.entry(&d.ip).or_insert(0) += 1;
            assert!(
                d.ip.starts_with("203.0.113.") || d.ip.starts_with("2001:db8:"),
                "{}",
                d.ip
            );
            assert!(d.ms <= a.sure_sn * 1000);
        }
        assert_eq!(sayac.len(), 300);
        assert!(sayac.values().all(|n| *n <= 2));
    }

    #[test]
    fn spray_az_sifre_cok_hesap() {
        let a = Ayar::varsayilan(Senaryo::Spray);
        let p = plan(&a);
        assert_eq!(p.len(), 60);
        let hesap: BTreeSet<_> = p.iter().map(|d| &d.kullanici).collect();
        let sifre: BTreeSet<_> = p.iter().map(|d| d.sifre).collect();
        assert_eq!((hesap.len(), sifre.len()), (30, 2));
        // IP başına deneme brute force eşiğinin (60 sn'de 5) çok altında yayılmış olmalı.
        let ip_basina = p.iter().filter(|d| d.ip == p[0].ip).count();
        assert_eq!(ip_basina, 12);
    }

    #[test]
    fn demo_sifreleri_listede_yok() {
        for s in SIFRELER {
            assert!(!s.ends_with("-demo-2026"));
        }
    }

    #[test]
    fn form_kodlama() {
        assert_eq!(form_kodla("ali"), "ali");
        assert_eq!(form_kodla("Qwerty123!"), "Qwerty123%21");
        assert_eq!(form_kodla("a b&c=d"), "a%20b%26c%3Dd");
    }
}
