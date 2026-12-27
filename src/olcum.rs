//! Ölçüm modları (Faz 0.4).
//!
//! - `--benchmark LOG`: okuma, parse, dedektör başına ve uçtan uca hız; `olcum` özelliğiyle
//!   derlenmişse aşama başına ek tepe heap belleği.
//! - `--degerlendir LOG ETIKETLER`: üretecin etiketlerine göre alarm türü başına doğruluk
//!   (precision), bölüm düzeyinde tespit oranı (recall), yanlış pozitif ve tespit gecikmesi.
//!
//! Çıktılar Markdown tablosu olarak yazılır; `docs/olcumler.md`'ye doğrudan alınabilir.

use crate::alert::AlarmToplayici;
use crate::ayarlar::Ayarlar;
use crate::isleyici::{dedektorleri_kur, Isleyici};
use crate::olay::Olay;
use crate::parser::{LogKaydi, Parser};
use crate::storage::OlayDeposu;
use chrono::{DateTime, FixedOffset};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io::BufReader;
use std::path::Path;
use std::time::{Duration, Instant};

#[cfg(feature = "olcum")]
#[global_allocator]
static BELLEK: peak_alloc::PeakAlloc = peak_alloc::PeakAlloc;

/// Dağıtık dedektörün tek kaynağı olmayan alarmlarındaki `ip` değeri.
const DAGITIK_IP: &str = "dağıtık";
/// Dağıtık alarm, bölümün son satırından bu kadar sonrasına kadar o bölüme sayılır (pencere boyu).
const ZAMAN_TOLERANSI: chrono::TimeDelta = chrono::TimeDelta::minutes(10);

/// Hız ölçümlerinde tekrar sayısı; ortanca (medyan) raporlanır.
const TEKRAR: usize = 3;

/// Log alarmı üretebilen türler (hesap_riski site veritabanından gelir, logdan değil).
const LOG_ALARM_TURLERI: [&str; 9] = [
    "brute_force",
    "sql_injection",
    "xss",
    "tarama",
    "cok_404",
    "saldiri_araci",
    "dagitik_giris",
    "oturum_ele_gecirme",
    "id_tarama",
];

// ---------------------------------------------------------------------------------------------
// Bellek (yalnızca `--features olcum` ile)

fn bellek_simdi() -> Option<usize> {
    #[cfg(feature = "olcum")]
    {
        Some(BELLEK.current_usage())
    }
    #[cfg(not(feature = "olcum"))]
    {
        None
    }
}

fn bellek_tepe_sifirla() {
    #[cfg(feature = "olcum")]
    BELLEK.reset_peak_usage();
}

fn bellek_tepe() -> Option<usize> {
    #[cfg(feature = "olcum")]
    {
        Some(BELLEK.peak_usage())
    }
    #[cfg(not(feature = "olcum"))]
    {
        None
    }
}

/// Bir aşamanın ölçüm sonucu.
struct Olcum {
    sure: Duration,
    /// Aşama başındaki kullanıma göre ek tepe heap (bayt).
    ek_bellek: Option<usize>,
}

/// `f`'i TEKRAR kez çalıştırır; ortanca süreyi ve en büyük ek tepe belleği döner.
/// `hazirla` her tekrardan önce süre dışında çalışır (ör. dedektörü sıfırdan kurmak).
fn olc<H, F, T>(mut hazirla: H, mut f: F) -> Olcum
where
    H: FnMut() -> T,
    F: FnMut(T),
{
    let mut sureler = Vec::with_capacity(TEKRAR);
    let mut ek: Option<usize> = None;
    for _ in 0..TEKRAR {
        let girdi = hazirla();
        let taban = bellek_simdi();
        bellek_tepe_sifirla();
        let baslama = Instant::now();
        f(girdi);
        sureler.push(baslama.elapsed());
        if let (Some(taban), Some(tepe)) = (taban, bellek_tepe()) {
            let fark = tepe.saturating_sub(taban);
            ek = Some(ek.map_or(fark, |e| e.max(fark)));
        }
    }
    sureler.sort();
    Olcum {
        sure: sureler.get(TEKRAR / 2).copied().unwrap_or_default(),
        ek_bellek: ek,
    }
}

/// Dosyanın satırları (geçersiz UTF-8 bozuk karakterle değiştirilir, satır sonları atılır).
fn satirlari_oku(yol: &Path) -> std::io::Result<Vec<String>> {
    let mut okuyucu = BufReader::new(File::open(yol)?);
    let mut satir = crate::satir::SatirOkuyucu::default();
    let mut satirlar = Vec::new();
    // Sınırı aşan satır boş satır olur (parse edilemez, "bozuk" sayılır): etiket satır numaraları kaymasın.
    while let Some(o) = satir.sonraki(&mut okuyucu)? {
        satirlar.push(match o {
            crate::satir::Okunan::Satir(s) => s,
            crate::satir::Okunan::Uzun => String::new(),
        });
    }
    Ok(satirlar)
}

fn hiz_satiri(ad: &str, satir: usize, o: &Olcum, alarm: Option<usize>) {
    let sn = o.sure.as_secs_f64();
    let satir_sn = if sn > 0.0 { satir as f64 / sn } else { 0.0 };
    let ns = if satir > 0 {
        o.sure.as_nanos() as f64 / satir as f64
    } else {
        0.0
    };
    let bellek = o
        .ek_bellek
        .map(|b| format!("{:.1}", b as f64 / (1024.0 * 1024.0)))
        .unwrap_or_else(|| String::from("-"));
    let alarm = alarm.map(|a| a.to_string()).unwrap_or_else(|| String::from("-"));
    println!("| {ad} | {sn:.3} | {satir_sn:.0} | {ns:.0} | {bellek} | {alarm} |");
}

// ---------------------------------------------------------------------------------------------
// --benchmark

/// `--benchmark LOG`: hız ve bellek ölçümü. Kanallara (konsol, Telegram) hiçbir şey gönderilmez.
pub fn benchmark(log: &Path, ayarlar: &Ayarlar, ayar_kaynagi: &str) -> Result<(), String> {
    let hata = |h: std::io::Error| format!("{}: {h}", log.display());
    let boyut = fs::metadata(log).map_err(hata)?.len();

    let baslama = Instant::now();
    let satirlar = satirlari_oku(log).map_err(hata)?;
    let okuma = baslama.elapsed();

    println!("## Benchmark: {}", log.display());
    println!();
    println!(
        "- Satır: {}, boyut: {:.1} MB",
        satirlar.len(),
        boyut as f64 / (1024.0 * 1024.0)
    );
    println!("- Ayarlar: {ayar_kaynagi}");
    println!(
        "- Derleme: {}",
        if cfg!(debug_assertions) {
            "debug (ölçüm için --release kullanın)"
        } else {
            "release"
        }
    );
    println!(
        "- Bellek ölçümü: {}",
        if cfg!(feature = "olcum") {
            "açık (aşama başına ek tepe heap)"
        } else {
            "kapalı (--features olcum)"
        }
    );
    println!("- Her satır {TEKRAR} tekrarın ortancası; SQLite satırı tek çalıştırma.");
    println!(
        "- Dosyadan okuma (bir kez, işletim sistemi önbelleği etkiler): {:.3} sn",
        okuma.as_secs_f64()
    );
    println!();
    println!("| Aşama | Süre (sn) | Satır/sn | ns/satır | Ek tepe heap (MB) | Alarm |");
    println!("|---|---:|---:|---:|---:|---:|");

    let n = satirlar.len();
    let parser = Parser::new();
    let o = olc(
        || (),
        |_| {
            let mut gecerli = 0usize;
            for s in &satirlar {
                if parser.parse(s).is_ok() {
                    gecerli += 1;
                }
            }
            std::hint::black_box(gecerli);
        },
    );
    hiz_satiri("parse", n, &o, None);

    // Dedektörler parse edilmiş kayıtlar üzerinde tek tek. BİLEREK Isleyici dışı: amaç yalnızca her
    // dedektörün kendi maliyetini ayırmak (beyaz liste, kanal yok). Tespit sonucu için kullanılmaz;
    // doğruluk ölçümü (`degerlendir_hesapla`) ve aşağıdaki uçtan uca satırlar Isleyici yolundan geçer.
    let kayitlar: Vec<LogKaydi> = satirlar.iter().filter_map(|s| parser.parse(s).ok()).collect();
    let dedektor_sayisi = dedektorleri_kur(ayarlar).len();
    for i in 0..dedektor_sayisi {
        let ad = dedektorleri_kur(ayarlar)
            .get(i)
            .map(|d| d.dedektor_adi())
            .unwrap_or("?");
        let mut alarm = 0usize;
        let o = olc(
            || dedektorleri_kur(ayarlar).into_iter().nth(i),
            |dedektor| {
                alarm = 0;
                if let Some(mut d) = dedektor {
                    for k in &kayitlar {
                        if d.isle_olay(&Olay::Log(k)).is_some() {
                            alarm += 1;
                        }
                    }
                }
            },
        );
        hiz_satiri(&format!("dedektör: {ad}"), kayitlar.len(), &o, Some(alarm));
    }
    drop(kayitlar);

    // Uçtan uca: satır -> parse -> bütün dedektörler (kanalsız).
    let mut alarm = 0usize;
    let o = olc(
        || Isleyici::new(ayarlar, Vec::new()),
        |mut isleyici| {
            for s in &satirlar {
                isleyici.satir_isle(s);
            }
            alarm = isleyici
                .durum
                .alarm_sayilari
                .lock()
                .map(|m| m.values().sum::<u64>() as usize)
                .unwrap_or(0);
        },
    );
    hiz_satiri("uçtan uca (kanalsız)", n, &o, Some(alarm));

    // Uçtan uca + alarmları SQLite denetim kaydına yazma (geçici dosya).
    let db = std::env::temp_dir().join(format!("pg-benchmark-{}.db", std::process::id()));
    let _ = fs::remove_file(&db);
    let depo = OlayDeposu::ac(&db).map_err(|h| format!("geçici veritabanı: {h}"))?;
    let mut isleyici = Isleyici::new(ayarlar, vec![Box::new(depo)]);
    let taban = bellek_simdi();
    bellek_tepe_sifirla();
    let baslama = Instant::now();
    for s in &satirlar {
        isleyici.satir_isle(s);
    }
    let sure = baslama.elapsed();
    let ek_bellek = taban.zip(bellek_tepe()).map(|(t, p)| p.saturating_sub(t));
    let kayitli = OlayDeposu::ac(&db).and_then(|d| d.alarm_sayisi()).unwrap_or(-1);
    drop(isleyici);
    let _ = fs::remove_file(&db);
    hiz_satiri(
        "uçtan uca + SQLite kayıt",
        n,
        &Olcum { sure, ek_bellek },
        usize::try_from(kayitli).ok(),
    );

    // + ham olay deposu (8.4): her olay ayıklanıp ayrı dosyaya toplu yazılır.
    let ham = std::env::temp_dir().join(format!("pg-benchmark-{}-ham.db", std::process::id()));
    let _ = fs::remove_file(&db);
    let _ = fs::remove_file(&ham);
    let depo = OlayDeposu::ac(&db).map_err(|h| format!("geçici veritabanı: {h}"))?;
    let mut isleyici = Isleyici::new(ayarlar, vec![Box::new(depo)]);
    let ham_depo = crate::ham_depo::HamDepo::ac(&ham).map_err(|h| format!("geçici ham depo: {h}"))?;
    isleyici.ham_depo_bagla(ham_depo, &ayarlar.ham_depo);
    let taban = bellek_simdi();
    bellek_tepe_sifirla();
    let baslama = Instant::now();
    for s in &satirlar {
        isleyici.satir_isle(s);
    }
    isleyici.ham_bosalt();
    let sure = baslama.elapsed();
    let ek_bellek = taban.zip(bellek_tepe()).map(|(t, p)| p.saturating_sub(t));
    let ham_kayit = isleyici.ham_durumu().map(|d| d.kayit).unwrap_or(-1);
    drop(isleyici);
    let ham_boyut = fs::metadata(&ham).map(|m| m.len()).unwrap_or(0);
    let _ = fs::remove_file(&db);
    let _ = fs::remove_file(&ham);
    hiz_satiri("uçtan uca + SQLite + ham depo", n, &Olcum { sure, ek_bellek }, None);
    println!();
    println!(
        "Ham depo: {ham_kayit} olay, dosya {:.1} MB ({:.0} bayt/olay).",
        ham_boyut as f64 / (1024.0 * 1024.0),
        ham_boyut as f64 / ham_kayit.max(1) as f64
    );
    println!();
    println!("Not: SQLite satırındaki alarm sayısı veritabanına yazılan (tekrarları atılmış) kayıt sayısıdır.");
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// --degerlendir

/// etiketler.csv'den bir satır.
#[derive(Debug, Clone, PartialEq)]
pub struct EtiketSatiri {
    pub saldiri: bool,
    pub tur: String,
    pub bolum: u32,
    pub not: String,
}

/// etiketler.csv'yi okur. Biçim: `satir,etiket,tur,bolum,ip,not` (ilk satır başlık).
/// Satır numaraları 1'den başlayıp sırayla artmalı.
pub fn etiketleri_oku(metin: &str) -> Result<Vec<EtiketSatiri>, String> {
    let mut sonuc = Vec::new();
    for (i, satir) in metin.lines().enumerate().skip(1) {
        if satir.trim().is_empty() {
            continue;
        }
        let alanlar: Vec<&str> = satir.split(',').collect();
        let [no, etiket, tur, bolum, _ip, not] = alanlar.as_slice() else {
            return Err(format!("etiket satırı {}: 6 alan bekleniyordu", i + 1));
        };
        let no: usize = no
            .parse()
            .map_err(|_| format!("etiket satırı {}: geçersiz satır no", i + 1))?;
        if no != sonuc.len() + 1 {
            return Err(format!(
                "etiket satırı {}: satır no {} beklenirken {no}",
                i + 1,
                sonuc.len() + 1
            ));
        }
        let saldiri = match *etiket {
            "saldiri" => true,
            "normal" => false,
            diger => return Err(format!("etiket satırı {}: bilinmeyen etiket {diger:?}", i + 1)),
        };
        let bolum: u32 = bolum
            .parse()
            .map_err(|_| format!("etiket satırı {}: geçersiz bölüm", i + 1))?;
        if saldiri != (bolum > 0) {
            return Err(format!("etiket satırı {}: etiket ile bölüm uyuşmuyor", i + 1));
        }
        sonuc.push(EtiketSatiri {
            saldiri,
            tur: tur.to_string(),
            bolum,
            not: not.to_string(),
        });
    }
    Ok(sonuc)
}

/// Bir saldırı bölümünün değerlendirmesi.
#[derive(Debug, Default)]
struct Bolum {
    tur: String,
    ilk_zaman: Option<DateTime<FixedOffset>>,
    son_zaman: Option<DateTime<FixedOffset>>,
    /// Alarm türü -> o türden ilk alarmın zamanı ("fark edildi" ölçüsü; dağıtık alarm örtüşen her bölüme).
    ilk_alarmlar: BTreeMap<&'static str, DateTime<FixedOffset>>,
    /// Tür uyumlu ve kampanya eşleşmeli alarmlar: kural etiketi -> ilk alarm zamanı.
    uyumlu_alarmlar: BTreeMap<&'static str, DateTime<FixedOffset>>,
}

/// Üretecin çok aşamalı bölüm türü (`uretec::ZINCIR_TURU`; üreteç ana ikilide yalnızca testte derlenir).
const ZINCIR_BOLUMU: &str = "zincir";

/// Alarm türü bölüm türüyle uyumlu mu: aynı ad, dağıtık giriş senaryolarında `dagitik_giris`, çok aşamalı
/// `zincir` bölümünde bölümün içerdiği aşamaların türleri.
fn tur_uyumlu(alarm_turu: &str, bolum_turu: &str) -> bool {
    alarm_turu == bolum_turu
        || (alarm_turu == "dagitik_giris" && matches!(bolum_turu, "stuffing" | "spray"))
        || (bolum_turu == ZINCIR_BOLUMU && matches!(alarm_turu, "tarama" | "cok_404" | "sql_injection" | "brute_force"))
}

/// Alarmı üreten kuralın rapordaki etiketi: `dagitik_giris` iki ayrı kuraldan gelir.
fn kural_etiketi(alarm_turu: &'static str, dagitik: bool) -> &'static str {
    match (alarm_turu, dagitik) {
        ("dagitik_giris", true) => "dagitik_giris (popülasyon)",
        ("dagitik_giris", false) => "dagitik_giris (yavaş tek-IP)",
        (t, _) => t,
    }
}

/// Bölüm türü başına "fark edildi" ve "tür/kampanya uyumlu" yakalama.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct KampanyaSonucu {
    pub bolum: u64,
    /// Herhangi bir alarmla fark edilen bölüm (dağıtık alarm örtüşen her bölüme yazılır).
    pub fark_edildi: u64,
    /// Tür uyumlu alarmla yakalanan bölüm (dağıtık alarm en çok bir bölüme yazılır).
    pub uyumlu_yakalanan: u64,
    /// Kural etiketi -> o kuralın tür uyumlu alarmıyla yakalanan bölüm sayısı.
    pub kurala_gore: BTreeMap<&'static str, u64>,
    /// Tür uyumlu yakalanan bölümlerde başlangıçtan ilk uyumlu alarma kadar geçen süreler, sıralı.
    pub gecikmeler_sn: Vec<i64>,
}

impl KampanyaSonucu {
    pub fn gecikme_ortanca(&self) -> Option<i64> {
        self.gecikmeler_sn.get(self.gecikmeler_sn.len() / 2).copied()
    }
}

/// Bir alarm türünün sayaçları.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct TurSonucu {
    pub alarm: u64,
    /// "Fark edildi": saldırı satırının tetiklediği alarmlar (tür fark etmeksizin); dağıtık alarmda
    /// zamanı herhangi bir bölüme düşenler.
    pub dogru_kaynak: u64,
    /// Tür uyumlu: alarm türü bölüm türüyle eşleşiyor; dağıtık alarmda kampanya eşleşmesi bulundu.
    pub tur_uyumlu: u64,
    /// Normal satırın tetiklediği alarmlar.
    pub yanlis_pozitif: u64,
    pub yp_ipler: usize,
    /// Bu türden saldırı bölümü sayısı ve bu türden alarmla yakalananlar.
    pub bolum: u64,
    pub yakalanan: u64,
    /// Herhangi bir türden alarmla yakalananlar.
    pub herhangi_alarmla: u64,
    /// Bölüm başlangıcından ilk doğru tür alarma kadar geçen sürelerin ortancası (sn).
    pub gecikme_ortanca_sn: Option<i64>,
}

/// Değerlendirme sonucu (test edilebilir olsun diye yazdırmadan ayrı).
#[derive(Debug, Default)]
pub struct Degerlendirme {
    pub satir: u64,
    pub bozuk: u64,
    pub normal_satir: u64,
    pub turler: BTreeMap<&'static str, TurSonucu>,
    /// Yanlış pozitiflerin normal satır notuna göre dağılımı ("" = sıradan normal).
    pub yp_notlar: BTreeMap<String, u64>,
    /// Bölüm türü -> o türden bölüm sayısı ve her alarm türünün yakaladığı bölüm sayısı.
    /// Alarm türüyle aynı adı taşımayan senaryolar (spray, stuffing) için "kim neyi yakaladı" tablosu.
    pub matris: BTreeMap<String, BolumMatrisi>,
    /// Bölüm türü -> fark edildi / tür ve kampanya uyumlu yakalama (7.4).
    pub kampanya: BTreeMap<String, KampanyaSonucu>,
    /// Üretilen bütün alarmlar, üretim sırasıyla (replay ile karşılaştırma ve inceleme için).
    pub alarmlar: Vec<crate::detectors::Alarm>,
    /// Korelasyon (5.3) ölçüsü.
    pub korelasyon: KorelasyonSonucu,
    /// Sigma (5.4): kural başlığı -> sonuç. Sigma kapalıysa boş.
    pub sigma: BTreeMap<String, SigmaKuralSonucu>,
}

/// Bir Sigma kuralının değerlendirmesi (5.4).
#[derive(Debug, Default, Clone, PartialEq)]
pub struct SigmaKuralSonucu {
    pub alarm: u64,
    /// Saldırı satırının tetiklediği alarm.
    pub saldiri_satiri: u64,
    /// Bölüm türü -> bu kuralın alarm verdiği o türden farklı bölüm sayısı.
    pub bolum_turleri: BTreeMap<String, u64>,
}

/// Korelasyon motorunun üretilen alarmlar üzerindeki sonucu (5.3).
#[derive(Debug, Default, Clone, PartialEq)]
pub struct KorelasyonSonucu {
    /// `zincir` türünden saldırı bölümü.
    pub zincir_bolumu: u64,
    /// En az iki aşaması AYNI korelasyon zincirinde görünen zincir bölümü.
    pub yakalanan_zincir_bolumu: u64,
    /// Üretilen korelasyon zinciri.
    pub zincir: u64,
    /// Bütün alarmları tek bir saldırı bölümünün satırlarından gelen zincir.
    pub saf_zincir: u64,
    pub ilerleyen: u64,
    /// Saf olmayanların nedeni: normal satırın (ya da dağıtık) alarmını içeren zincir.
    pub normal_alarmli: u64,
    /// Saf olmayanların nedeni: iki ya da daha çok saldırı bölümünü karıştıran zincir (ör. paylaşılan IP).
    pub karisik_bolumlu: u64,
}

/// Alarmlar (ve her alarmı tetikleyen satırın bölümü; normal satır ve dağıtık alarm 0) üzerinde korelasyon.
fn korelasyon_olc(
    alarmlar: &[crate::detectors::Alarm],
    alarm_bolumleri: &[u32],
    bolum_turleri: &HashMap<u32, String>,
) -> KorelasyonSonucu {
    use crate::korelasyon::{zincirle, ZincirGirdisi, ZINCIR_BOSLUGU_DK};
    let girdiler: Vec<ZincirGirdisi> = alarmlar
        .iter()
        .map(|a| ZincirGirdisi {
            id: None,
            tur: a.tur.to_string(),
            ip: a.ip.clone(),
            zaman: a.zaman,
            hesap: a.ek.hesap.clone(),
            ipler: a.ek.ipler.clone(),
        })
        .collect();
    let zincirler = zincirle(&girdiler, chrono::TimeDelta::minutes(ZINCIR_BOSLUGU_DK));
    let mut k = KorelasyonSonucu {
        zincir_bolumu: bolum_turleri.values().filter(|t| t.as_str() == ZINCIR_BOLUMU).count() as u64,
        zincir: zincirler.len() as u64,
        ..Default::default()
    };
    let mut yakalanan: HashSet<u32> = HashSet::new();
    for z in &zincirler {
        if z.ilerleyen {
            k.ilerleyen += 1;
        }
        let bolumler: Vec<u32> = z
            .girdi_sirasi
            .iter()
            .map(|i| alarm_bolumleri.get(*i).copied().unwrap_or(0))
            .collect();
        if bolumler.first().is_some_and(|b| *b > 0) && bolumler.windows(2).all(|w| w[0] == w[1]) {
            k.saf_zincir += 1;
        }
        if bolumler.contains(&0) {
            k.normal_alarmli += 1;
        }
        let farkli: HashSet<u32> = bolumler.iter().copied().filter(|b| *b > 0).collect();
        if farkli.len() >= 2 {
            k.karisik_bolumlu += 1;
        }
        // Bölüm başına bu zincirde görülen aşamalar.
        let mut asamalar: HashMap<u32, HashSet<crate::korelasyon::Asama>> = HashMap::new();
        for (i, b) in z.girdi_sirasi.iter().zip(&bolumler) {
            if let Some(a) = girdiler.get(*i).and_then(|g| crate::korelasyon::asama(&g.tur)) {
                asamalar.entry(*b).or_default().insert(a);
            }
        }
        for (b, a) in asamalar {
            if a.len() >= 2 && bolum_turleri.get(&b).is_some_and(|t| t == ZINCIR_BOLUMU) {
                yakalanan.insert(b);
            }
        }
    }
    k.yakalanan_zincir_bolumu = yakalanan.len() as u64;
    k
}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct BolumMatrisi {
    pub bolum: u64,
    pub alarm_turune_gore: BTreeMap<&'static str, u64>,
    pub herhangi: u64,
    /// Yakalanan bölümlerde başlangıçtan ilk alarma (herhangi tür) kadar geçen süreler, sıralı.
    pub gecikmeler_sn: Vec<i64>,
}

impl BolumMatrisi {
    pub fn gecikme_ortanca(&self) -> Option<i64> {
        self.gecikmeler_sn.get(self.gecikmeler_sn.len() / 2).copied()
    }
}

/// Logu dedektörlerden geçirip etiketlerle karşılaştırır.
pub fn degerlendir_hesapla(
    satirlar: &[String],
    etiketler: &[EtiketSatiri],
    ayarlar: &Ayarlar,
) -> Result<Degerlendirme, String> {
    if satirlar.len() != etiketler.len() {
        return Err(format!(
            "log {} satır, etiket dosyası {} satır: uyuşmuyor",
            satirlar.len(),
            etiketler.len()
        ));
    }
    let parser = Parser::new();
    // Servis ve replay ile AYNI tespit yolu: Isleyici (beyaz liste ve her ön işlem dahil). Tek kanal,
    // alarmları bellekte toplayan kanal; her satırdan sonra boşaltılıp o satırın etiketiyle eşlenir.
    let toplayici = AlarmToplayici::default();
    let mut isleyici = Isleyici::new(ayarlar, vec![Box::new(toplayici.clone())]);
    let mut d = Degerlendirme::default();
    let mut bolumler: HashMap<u32, Bolum> = HashMap::new();
    let mut yp_ipler: HashMap<&'static str, HashSet<String>> = HashMap::new();
    let mut ertelenen: Vec<(&'static str, DateTime<FixedOffset>)> = Vec::new();
    // Her alarmı tetikleyen satırın bölümü (normal satır ve dağıtık alarm 0): korelasyon ölçüsü için.
    let mut alarm_bolumleri: Vec<u32> = Vec::new();
    // (Sigma kural başlığı, bölüm): bölüm türü sayımında her bölüm bir kez.
    let mut sigma_bolumleri: HashSet<(String, u32)> = HashSet::new();

    for (satir, etiket) in satirlar.iter().zip(etiketler) {
        d.satir += 1;
        if !etiket.saldiri {
            d.normal_satir += 1;
        }
        let kayit = match parser.parse(satir) {
            Ok(k) => k,
            Err(_) => {
                d.bozuk += 1;
                continue;
            }
        };
        if etiket.saldiri {
            let b = bolumler.entry(etiket.bolum).or_default();
            b.tur.clone_from(&etiket.tur);
            b.ilk_zaman = Some(b.ilk_zaman.map_or(kayit.zaman, |z| z.min(kayit.zaman)));
            b.son_zaman = Some(b.son_zaman.map_or(kayit.zaman, |z| z.max(kayit.zaman)));
        }
        isleyici.olay_isle(&Olay::Log(&kayit), false);
        for alarm in toplayici.bosalt() {
            let t = d.turler.entry(alarm.tur).or_default();
            t.alarm += 1;
            // Tek kaynağı olmayan (dağıtık) alarmı tetikleyen satır kampanyanın değil, o an gelen
            // herhangi bir satır olabilir: bu alarmlar döngüden sonra zamana göre eşlenir.
            if alarm.ip == DAGITIK_IP {
                ertelenen.push((alarm.tur, alarm.zaman));
            } else if etiket.saldiri {
                t.dogru_kaynak += 1;
                if let Some(b) = bolumler.get_mut(&etiket.bolum) {
                    b.ilk_alarmlar.entry(alarm.tur).or_insert(alarm.zaman);
                    if tur_uyumlu(alarm.tur, &b.tur) {
                        t.tur_uyumlu += 1;
                        b.uyumlu_alarmlar
                            .entry(kural_etiketi(alarm.tur, false))
                            .or_insert(alarm.zaman);
                    }
                }
            } else {
                t.yanlis_pozitif += 1;
                yp_ipler.entry(alarm.tur).or_default().insert(alarm.ip.clone());
                *d.yp_notlar.entry(etiket.not.clone()).or_insert(0) += 1;
            }
            if alarm.tur == "sigma" {
                // Başlık açıklamanın başında: "Sigma: <başlık> [<seviye>]: ...".
                let baslik = alarm
                    .aciklama
                    .strip_prefix("Sigma: ")
                    .and_then(|a| a.split(" [").next())
                    .unwrap_or("?")
                    .to_string();
                let s = d.sigma.entry(baslik.clone()).or_default();
                s.alarm += 1;
                if etiket.saldiri {
                    s.saldiri_satiri += 1;
                    if sigma_bolumleri.insert((baslik, etiket.bolum)) {
                        *s.bolum_turleri.entry(etiket.tur.clone()).or_insert(0) += 1;
                    }
                }
            }
            alarm_bolumleri.push(if etiket.saldiri && alarm.ip != DAGITIK_IP {
                etiket.bolum
            } else {
                0
            });
            d.alarmlar.push(alarm);
        }
    }

    // Dağıtık alarmlar: zamanı bir saldırı bölümünün [ilk, son + ZAMAN_TOLERANSI] aralığındaysa doğru.
    // "Fark edildi" ölçüsü: aynı anda süren birden çok bölüm varsa alarm hepsini kapsar (o an süren
    // saldırıyı bildirir); precision için alarm yine bir kez sayılır.
    // "Kampanya eşleşmesi": alarm en çok BİR bölüme yazılır: zamanı örtüşen, tür uyumlu bölümlerden
    // başlangıcı alarma en yakın olan (en son başlayan). Eşitlikte küçük bölüm numarası (tekrarlanabilir).
    for (tur, zaman) in ertelenen {
        let mut eslesti = false;
        let mut kampanya: Option<(DateTime<FixedOffset>, u32)> = None;
        for (no, b) in bolumler.iter_mut().filter(|(_, b)| {
            b.ilk_zaman.is_some_and(|ilk| ilk <= zaman) && b.son_zaman.is_some_and(|son| zaman <= son + ZAMAN_TOLERANSI)
        }) {
            b.ilk_alarmlar.entry(tur).or_insert(zaman);
            eslesti = true;
            if let Some(ilk) = b.ilk_zaman.filter(|_| tur_uyumlu(tur, &b.tur)) {
                let daha_yakin = match kampanya {
                    None => true,
                    Some((en_iyi, en_iyi_no)) => ilk > en_iyi || (ilk == en_iyi && *no < en_iyi_no),
                };
                if daha_yakin {
                    kampanya = Some((ilk, *no));
                }
            }
        }
        let t = d.turler.entry(tur).or_default();
        if let Some(b) = kampanya.and_then(|(_, no)| bolumler.get_mut(&no)) {
            t.tur_uyumlu += 1;
            b.uyumlu_alarmlar.entry(kural_etiketi(tur, true)).or_insert(zaman);
        }
        match eslesti {
            true => t.dogru_kaynak += 1,
            false => {
                t.yanlis_pozitif += 1;
                yp_ipler.entry(tur).or_default().insert(String::from(DAGITIK_IP));
                // Tetikleyen satırın notu burada anlamsız: alarm, hiçbir bölümün zamanına düşmediği için yanlış.
                *d.yp_notlar
                    .entry(String::from("(dağıtık alarm, bölüm dışı)"))
                    .or_insert(0) += 1;
            }
        }
    }

    for b in bolumler.values() {
        let m = d.matris.entry(b.tur.clone()).or_default();
        m.bolum += 1;
        if !b.ilk_alarmlar.is_empty() {
            m.herhangi += 1;
        }
        for alarm_turu in b.ilk_alarmlar.keys() {
            *m.alarm_turune_gore.entry(alarm_turu).or_insert(0) += 1;
        }
        if let (Some(ilk), Some(alarm)) = (b.ilk_zaman, b.ilk_alarmlar.values().min()) {
            m.gecikmeler_sn.push((*alarm - ilk).num_seconds());
        }
    }
    for m in d.matris.values_mut() {
        m.gecikmeler_sn.sort();
    }

    for b in bolumler.values() {
        let k = d.kampanya.entry(b.tur.clone()).or_default();
        k.bolum += 1;
        if !b.ilk_alarmlar.is_empty() {
            k.fark_edildi += 1;
        }
        for kural in b.uyumlu_alarmlar.keys() {
            *k.kurala_gore.entry(kural).or_insert(0) += 1;
        }
        if let (Some(ilk), Some(alarm)) = (b.ilk_zaman, b.uyumlu_alarmlar.values().min()) {
            k.uyumlu_yakalanan += 1;
            k.gecikmeler_sn.push((*alarm - ilk).num_seconds());
        }
    }
    for k in d.kampanya.values_mut() {
        k.gecikmeler_sn.sort();
    }

    for tur in LOG_ALARM_TURLERI {
        let t = d.turler.entry(tur).or_default();
        t.yp_ipler = yp_ipler.get(tur).map_or(0, |s| s.len());
        let mut gecikmeler = Vec::new();
        for b in bolumler.values().filter(|b| b.tur == tur) {
            t.bolum += 1;
            if !b.ilk_alarmlar.is_empty() {
                t.herhangi_alarmla += 1;
            }
            if let (Some(ilk), Some(alarm)) = (b.ilk_zaman, b.ilk_alarmlar.get(tur)) {
                t.yakalanan += 1;
                gecikmeler.push((*alarm - ilk).num_seconds());
            }
        }
        gecikmeler.sort();
        t.gecikme_ortanca_sn = gecikmeler.get(gecikmeler.len() / 2).copied();
    }
    let bolum_turleri: HashMap<u32, String> = bolumler.iter().map(|(no, b)| (*no, b.tur.clone())).collect();
    d.korelasyon = korelasyon_olc(&d.alarmlar, &alarm_bolumleri, &bolum_turleri);
    Ok(d)
}

fn oran(pay: u64, payda: u64) -> String {
    if payda == 0 {
        String::from("-")
    } else {
        format!("{:.3}", pay as f64 / payda as f64)
    }
}

/// `--degerlendir LOG ETIKETLER`: sonucu Markdown tablosu olarak yazar.
pub fn degerlendir(log: &Path, etiket_yolu: &Path, ayarlar: &Ayarlar, ayar_kaynagi: &str) -> Result<(), String> {
    let satirlar = satirlari_oku(log).map_err(|h| format!("{}: {h}", log.display()))?;
    let metin = fs::read_to_string(etiket_yolu).map_err(|h| format!("{}: {h}", etiket_yolu.display()))?;
    let etiketler = etiketleri_oku(&metin)?;
    let d = degerlendir_hesapla(&satirlar, &etiketler, ayarlar)?;

    println!("## Değerlendirme: {}", log.display());
    println!();
    println!("- Satır: {} (normal {}, bozuk {})", d.satir, d.normal_satir, d.bozuk);
    println!("- Ayarlar: {ayar_kaynagi}");
    println!("- Precision (fark edildi): alarmı tetikleyen satırın saldırı satırı olma oranı (tür fark etmeksizin;");
    println!("  dağıtık alarmda zamanı herhangi bir bölüme düşme). \"Şüpheli trafik fark edildi mi?\" ölçüsü.");
    println!(
        "- Precision (tür uyumlu): alarm türünün bölüm türüyle eşleşme oranı (dağıtık alarmda kampanya eşleşmesi)."
    );
    println!("- Recall: o türden bölümlerin, o türden en az bir alarm alan oranı. \"Herhangi\": her tür alarm.");
    println!("- YP/100k: 100 000 normal satır başına yanlış pozitif alarm.");
    println!();
    println!("| Alarm türü | Alarm | Precision (fark edildi) | YP | YP/100k | YP IP | Bölüm | Recall | Recall (herhangi) | Gecikme ortanca (sn) | Precision (tür uyumlu) |");
    println!("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|");
    for tur in LOG_ALARM_TURLERI {
        let Some(t) = d.turler.get(tur) else { continue };
        let yp_100k = if d.normal_satir > 0 {
            format!("{:.2}", t.yanlis_pozitif as f64 * 100_000.0 / d.normal_satir as f64)
        } else {
            String::from("-")
        };
        println!(
            "| {tur} | {} | {} | {} | {yp_100k} | {} | {} | {} | {} | {} | {} |",
            t.alarm,
            oran(t.dogru_kaynak, t.alarm),
            t.yanlis_pozitif,
            t.yp_ipler,
            t.bolum,
            oran(t.yakalanan, t.bolum),
            oran(t.herhangi_alarmla, t.bolum),
            t.gecikme_ortanca_sn
                .map(|g| g.to_string())
                .unwrap_or_else(|| String::from("-")),
            oran(t.tur_uyumlu, t.alarm),
        );
    }
    println!();
    println!("Bölüm türü x alarm türü (o alarm türünden en az bir alarm alan bölüm sayısı):");
    println!();
    println!(
        "| Bölüm türü | Bölüm | {} | Herhangi | İlk alarm gecikmesi ortanca (sn) |",
        LOG_ALARM_TURLERI.join(" | ")
    );
    println!("|---|---:|{}---:|---:|", "---:|".repeat(LOG_ALARM_TURLERI.len()));
    for (tur, m) in &d.matris {
        let hucreler: Vec<String> = LOG_ALARM_TURLERI
            .iter()
            .map(|a| m.alarm_turune_gore.get(a).copied().unwrap_or(0).to_string())
            .collect();
        let gecikme = m
            .gecikme_ortanca()
            .map(|g| g.to_string())
            .unwrap_or_else(|| String::from("-"));
        println!(
            "| {tur} | {} | {} | {} | {gecikme} |",
            m.bolum,
            hucreler.join(" | "),
            m.herhangi
        );
    }
    println!();
    println!("Fark edildi ve tür/kampanya uyumlu yakalama (bölüm türü başına):");
    println!();
    println!("- Fark edildi: bölüm herhangi bir alarm aldı (yukarıdaki \"Herhangi\"; dağıtık alarm zamanı örtüşen");
    println!("  her bölüme yazılır).");
    println!("- Tür uyumlu: alarm türü bölüm türüyle aynı (stuffing/spray için dagitik_giris); dağıtık alarm en çok");
    println!(
        "  BİR bölüme yazılır: zamanı örtüşen tür uyumlu bölümlerden başlangıcı en yakın olana (kampanya eşleşmesi)."
    );
    println!("- Kural sütunları: o kuralın tür uyumlu alarmıyla yakalanan bölüm sayısı (bir bölüm iki kuralla da yakalanabilir).");
    println!();
    let kurallar: BTreeSet<&'static str> = d
        .kampanya
        .values()
        .flat_map(|k| k.kurala_gore.keys().copied())
        .collect();
    let kurallar: Vec<&'static str> = kurallar.into_iter().collect();
    println!(
        "| Bölüm türü | Bölüm | Fark edildi | Tür uyumlu | {} | Tür uyumlu gecikme ortanca (sn) |",
        kurallar.join(" | ")
    );
    println!("|---|---:|---:|---:|{}---:|", "---:|".repeat(kurallar.len()));
    for (tur, k) in &d.kampanya {
        let hucreler: Vec<String> = kurallar
            .iter()
            .map(|r| k.kurala_gore.get(r).copied().unwrap_or(0).to_string())
            .collect();
        let gecikme = k
            .gecikme_ortanca()
            .map(|g| g.to_string())
            .unwrap_or_else(|| String::from("-"));
        println!(
            "| {tur} | {} | {} | {} | {} | {gecikme} |",
            k.bolum,
            k.fark_edildi,
            k.uyumlu_yakalanan,
            hucreler.join(" | ")
        );
    }
    if !d.yp_notlar.is_empty() {
        println!();
        println!("Yanlış pozitiflerin kaynağı (normal satır notu):");
        println!();
        println!("| Not | YP alarm |");
        println!("|---|---:|");
        for (not, adet) in &d.yp_notlar {
            let ad = if not.is_empty() {
                "(sıradan normal)"
            } else {
                not.as_str()
            };
            println!("| {ad} | {adet} |");
        }
    }
    let k = &d.korelasyon;
    println!();
    println!(
        "Korelasyon (Faz 5.3; aynı kaynak, en az iki aşama, ardışık alarmlar arası en çok {} dk):",
        crate::korelasyon::ZINCIR_BOSLUGU_DK
    );
    println!();
    println!(
        "- Zincir bölümü yakalama: `zincir` bölümlerinden en az iki aşaması aynı korelasyon zincirinde görünenler."
    );
    println!("- Saf zincir: bütün alarmları tek bir saldırı bölümünün satırlarından gelen zincir.");
    println!();
    println!("| Zincir bölümü | Yakalanan | Oran | Zincir | Saf zincir | Saf oranı | İlerleyen | Normal satır alarmlı | İki+ bölümlü |");
    println!("|---:|---:|---:|---:|---:|---:|---:|---:|---:|");
    println!(
        "| {} | {} | {} | {} | {} | {} | {} | {} | {} |",
        k.zincir_bolumu,
        k.yakalanan_zincir_bolumu,
        oran(k.yakalanan_zincir_bolumu, k.zincir_bolumu),
        k.zincir,
        k.saf_zincir,
        oran(k.saf_zincir, k.zincir),
        k.ilerleyen,
        k.normal_alarmli,
        k.karisik_bolumlu
    );
    if !d.sigma.is_empty() {
        println!();
        println!("Sigma kuralları (Faz 5.4; yalnızca Sigma açıkken):");
        println!();
        println!("- Saldırı satırı: alarmı tetikleyen satırın bir saldırı bölümüne ait olma oranı.");
        println!("- Bölüm türleri: kuralın alarm verdiği bölümlerin türü ve sayısı.");
        println!();
        println!("| Kural | Alarm | Saldırı satırı | YP/100k | Bölüm türleri |");
        println!("|---|---:|---:|---:|---|");
        for (baslik, s) in &d.sigma {
            let yp = s.alarm - s.saldiri_satiri;
            let yp_100k = if d.normal_satir > 0 {
                format!("{:.2}", yp as f64 * 100_000.0 / d.normal_satir as f64)
            } else {
                String::from("-")
            };
            let turler: Vec<String> = s.bolum_turleri.iter().map(|(t, n)| format!("{t} {n}")).collect();
            println!(
                "| {baslik} | {} | {} | {yp_100k} | {} |",
                s.alarm,
                oran(s.saldiri_satiri, s.alarm),
                if turler.is_empty() {
                    String::from("-")
                } else {
                    turler.join(", ")
                }
            );
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// JSON uygulama senaryoları (Faz 8.11): hesap tabanlı giriş kuralının bölüm bazında ölçümü.

/// `--degerlendir-json` sonucu.
#[derive(Debug, Default, PartialEq)]
pub struct JsonDegerlendirme {
    pub satir: usize,
    pub eslenmeyen: usize,
    /// Etiketlerdeki saldırı bölümü sayısı ve alarmla yakalananlar.
    pub bolum: u32,
    pub yakalanan: u32,
    pub alarm: usize,
    /// Normal satırda tetiklenen alarmlar, etiket notuna göre ("" = not yok).
    pub yanlis: BTreeMap<String, usize>,
    /// Normal başarılı girişler, nota göre: yanlış pozitif oranının paydası (kural yalnızca başarılı girişte tetiklenir).
    pub normal_giris: BTreeMap<String, usize>,
    /// Saldırı bölümleri nota göre: (bölüm, yakalanan).
    pub saldiri: BTreeMap<String, (u32, u32)>,
}

/// Satırlar demo sitenin eşlemesiyle (kaynaklar/portfoy-demo.json) çevrilir ve yalnızca hesap tabanlı giriş
/// kuralından geçirilir. Alarmı tetikleyen satırın etiketi bölümü belirler.
pub fn degerlendir_json_hesapla(
    satirlar: &[String],
    etiketler: &[EtiketSatiri],
    ayar: &crate::ayarlar::HesapGirisAyarlari,
) -> Result<JsonDegerlendirme, String> {
    use crate::json_kaynak::{Ceviri, Esleme};
    use crate::olay::OlayDedektoru;
    if satirlar.len() != etiketler.len() {
        return Err(format!("{} satır ama {} etiket", satirlar.len(), etiketler.len()));
    }
    let metin = include_str!("../kaynaklar/portfoy-demo.json");
    let esleme = Esleme::metinden(metin)?;
    // Zor senaryonun ikinci uygulaması: aynı alanlar, başka uygulama adı (satırda `app` alanı, 8.20).
    let mut ikinci: serde_json::Value = serde_json::from_str(metin).map_err(|h| h.to_string())?;
    ikinci["uygulama"] = "ikinci".into();
    let ikinci = Esleme::metinden(&ikinci.to_string())?;
    let ikinci_mi = |satir: &str| {
        serde_json::from_str::<serde_json::Value>(satir).is_ok_and(|v| v.get("app").is_some_and(|a| a == "ikinci"))
    };
    let mut dedektor = crate::detectors::hesap_giris::HesapGirisDedektoru::new(ayar.clone());
    let bolumler: BTreeMap<u32, &str> = etiketler
        .iter()
        .filter(|e| e.bolum > 0)
        .map(|e| (e.bolum, e.not.as_str()))
        .collect();
    let mut yakalanan = BTreeSet::new();
    let mut d = JsonDegerlendirme {
        satir: satirlar.len(),
        bolum: bolumler.len() as u32,
        ..Default::default()
    };
    for (i, (satir, etiket)) in satirlar.iter().zip(etiketler).enumerate() {
        let esleme = if ikinci_mi(satir) { &ikinci } else { &esleme };
        let kayit = match esleme.cevir(satir, &crate::olay_kaydi::Konum::satir(i as u64 + 1)) {
            Ok(Ceviri::Olay(k)) => k,
            Ok(Ceviri::Eslenmeyen) | Err(_) => {
                d.eslenmeyen += 1;
                continue;
            }
        };
        if etiket.bolum == 0 && kayit.eylem == "authn_login_success" {
            *d.normal_giris.entry(etiket.not.clone()).or_default() += 1;
        }
        if dedektor.isle_kayit(&kayit).is_some() {
            d.alarm += 1;
            if etiket.bolum > 0 {
                yakalanan.insert(etiket.bolum);
            } else {
                *d.yanlis.entry(etiket.not.clone()).or_default() += 1;
            }
        }
    }
    d.yakalanan = yakalanan.len() as u32;
    for (bolum, not) in bolumler {
        let s = d.saldiri.entry(not.to_string()).or_default();
        s.0 += 1;
        s.1 += u32::from(yakalanan.contains(&bolum));
    }
    Ok(d)
}

/// `--degerlendir-json JSONL CSV`: `loggen --json-cikti` ile üretilen güvenlik logunda hesap tabanlı giriş
/// kuralının bölüm bazında ölçümü (Markdown).
pub fn degerlendir_json(log: &Path, etiket_yolu: &Path, ayarlar: &Ayarlar, ayar_kaynagi: &str) -> Result<(), String> {
    let satirlar = satirlari_oku(log).map_err(|h| format!("{}: {h}", log.display()))?;
    let metin = fs::read_to_string(etiket_yolu).map_err(|h| format!("{}: {h}", etiket_yolu.display()))?;
    let etiketler = etiketleri_oku(&metin)?;
    let a = &ayarlar.hesap_giris;
    let d = degerlendir_json_hesapla(&satirlar, &etiketler, a)?;
    println!("## JSON uygulama senaryosu: {}", log.display());
    println!();
    println!("- Satır: {} (eşlenmeyen {})", d.satir, d.eslenmeyen);
    println!(
        "- Ayarlar: {ayar_kaynagi}; hesap_giris eşik {}, pencere {} dk; yavaş eşik {}, pencere {} dk",
        a.esik, a.pencere_dk, a.yavas_esik, a.yavas_pencere_dk
    );
    println!();
    println!("| Kural | Alarm | Bölüm | Yakalanan | Recall | YP | YP (zor:unutkan) | YP (zor:nat) |");
    println!("|---|---:|---:|---:|---:|---:|---:|---:|");
    let yp: usize = d.yanlis.values().sum();
    let not = |n: &str| d.yanlis.get(n).copied().unwrap_or(0);
    println!(
        "| hesap_giris | {} | {} | {} | {} | {yp} | {} | {} |",
        d.alarm,
        d.bolum,
        d.yakalanan,
        oran(u64::from(d.yakalanan), u64::from(d.bolum)),
        not("zor:unutkan"),
        not("zor:nat"),
    );
    println!();
    println!("| Saldırı | Bölüm | Yakalanan | Recall |");
    println!("|---|---:|---:|---:|");
    let ad = |n: &str, bos: &str| if n.is_empty() { bos.to_string() } else { n.to_string() };
    for (n, (bolum, yakalanan)) in &d.saldiri {
        let r = oran(u64::from(*yakalanan), u64::from(*bolum));
        println!("| {} | {bolum} | {yakalanan} | {r} |", ad(n, "tek_ip"));
    }
    println!();
    println!("| Normal giriş | Başarılı giriş | Yanlış alarm | Oran |");
    println!("|---|---:|---:|---:|");
    for (n, giris) in &d.normal_giris {
        println!(
            "| {} | {giris} | {} | {} |",
            ad(n, "hatasız"),
            not(n),
            oran(not(n) as u64, *giris as u64)
        );
    }
    Ok(())
}

#[cfg(test)]
mod testler {
    use super::*;

    fn satir(ip: &str, saniye: u32, yol: &str, durum: u16) -> String {
        format!("{ip} - - [27/Nov/2026:10:00:{saniye:02} +0300] \"GET {yol} HTTP/1.1\" {durum} 10 \"-\" \"x\"")
    }

    fn etiket(saldiri: bool, tur: &str, bolum: u32, not: &str) -> EtiketSatiri {
        EtiketSatiri {
            saldiri,
            tur: tur.into(),
            bolum,
            not: not.into(),
        }
    }

    #[test]
    fn etiket_dosyasi_okunur_ve_dogrulanir() {
        let e = etiketleri_oku(
            "satir,etiket,tur,bolum,ip,not\n1,normal,normal,0,192.0.2.1,\n2,saldiri,xss,3,203.0.113.1,\n",
        )
        .unwrap();
        assert_eq!(e, vec![etiket(false, "normal", 0, ""), etiket(true, "xss", 3, "")]);
        assert!(
            etiketleri_oku("b\n2,normal,normal,0,ip,\n").is_err(),
            "satır no 1'den başlamalı"
        );
        assert!(etiketleri_oku("b\n1,normal,normal,0\n").is_err(), "eksik alan");
        assert!(
            etiketleri_oku("b\n1,belki,normal,0,ip,\n").is_err(),
            "bilinmeyen etiket"
        );
        assert!(
            etiketleri_oku("b\n1,saldiri,xss,0,ip,\n").is_err(),
            "saldırı ama bölüm 0"
        );
    }

    #[test]
    fn metrikler_hesaplanir() {
        // Bölüm 1: XSS (yakalanır). Bölüm 2: SQLi atlatma yükü (yakalanmaz).
        // Normal: masum arama "sleep (uyku)" SQLi kuralına takılır (yanlış pozitif).
        let satirlar = vec![
            satir("192.0.2.1", 0, "/portfoy", 200),
            satir("203.0.113.1", 1, "/arama?q=%3Cscript%3E", 200),
            satir("203.0.113.1", 5, "/arama?q=%3Cscript%3E", 200),
            satir("203.0.113.2", 6, "/islemler?id=1/**/UNION/**/SELECT/**/1", 200),
            satir("192.0.2.2", 7, "/arama?q=sleep+(uyku)", 200),
            String::from("bozuk satir"),
        ];
        let etiketler = vec![
            etiket(false, "normal", 0, ""),
            etiket(true, "xss", 1, ""),
            etiket(true, "xss", 1, ""),
            etiket(true, "sql_injection", 2, ""),
            etiket(false, "normal", 0, "zor:arama"),
            etiket(false, "normal", 0, ""),
        ];
        let d = degerlendir_hesapla(&satirlar, &etiketler, &Ayarlar::default()).unwrap();
        assert_eq!(d.satir, 6);
        assert_eq!(d.bozuk, 1);
        assert_eq!(d.normal_satir, 3);

        let xss = &d.turler["xss"];
        assert_eq!((xss.alarm, xss.dogru_kaynak, xss.yanlis_pozitif), (2, 2, 0));
        assert_eq!((xss.bolum, xss.yakalanan), (1, 1));
        assert_eq!(xss.gecikme_ortanca_sn, Some(0));

        let sql = &d.turler["sql_injection"];
        assert_eq!((sql.alarm, sql.yanlis_pozitif, sql.yp_ipler), (1, 1, 1));
        assert_eq!((sql.bolum, sql.yakalanan, sql.herhangi_alarmla), (1, 0, 0));
        assert_eq!(d.yp_notlar.get("zor:arama"), Some(&1));

        assert_eq!(d.matris["xss"].bolum, 1);
        assert_eq!(d.matris["xss"].alarm_turune_gore.get("xss"), Some(&1));
        assert_eq!(d.matris["sql_injection"].herhangi, 0);
    }

    #[test]
    fn dagitik_alarm_zamana_gore_eslenir() {
        // Kampanyanın 3 satırından sonra gelen normal bir 401 eşiği aşıp alarmı tetikliyor:
        // alarm kampanyaya ait sayılmalı, yanlış pozitif değil.
        let mut ayarlar = Ayarlar::default();
        ayarlar.populasyon.min_basarisiz = 4;
        ayarlar.populasyon.min_ip = 4;
        let giris = |ip: &str, sn: u32| {
            format!("{ip} - - [27/Nov/2026:10:00:{sn:02} +0300] \"POST /api/login HTTP/1.1\" 401 10 \"-\" \"x\"")
        };
        let satirlar = vec![
            giris("2001:db8:1:1::1", 1),
            giris("2001:db8:1:2::1", 2),
            giris("2001:db8:1:3::1", 3),
            giris("192.0.2.9", 4),
        ];
        let s = etiket(true, "stuffing", 7, "");
        let etiketler = vec![s.clone(), s.clone(), s, etiket(false, "normal", 0, "")];
        let d = degerlendir_hesapla(&satirlar, &etiketler, &ayarlar).unwrap();
        let t = &d.turler["dagitik_giris"];
        assert_eq!((t.alarm, t.dogru_kaynak, t.yanlis_pozitif), (1, 1, 0));
        assert_eq!(d.matris["stuffing"].herhangi, 1);
        assert_eq!(d.matris["stuffing"].gecikme_ortanca(), Some(3));
    }

    /// Aynı girdi + ayar (+ beyaz liste) ile `--tekrar-oynat` ve `--degerlendir` aynı alarmları üretmeli.
    fn tekrar_ve_degerlendirme_karsilastir(ayarlar: &Ayarlar) -> usize {
        let mut satirlar: Vec<String> = (0..6)
            .map(|i| {
                format!(
                    "203.0.113.5 - - [27/Nov/2026:10:00:{i:02} +0300] \"POST /api/login HTTP/1.1\" 401 10 \"-\" \"x\""
                )
            })
            .collect();
        satirlar.push(satir("198.51.100.7", 10, "/arama?q=%3Cscript%3E", 200));
        satirlar.push(satir("192.0.2.3", 11, "/.env", 404));
        let etiketler: Vec<EtiketSatiri> = satirlar.iter().map(|_| etiket(false, "normal", 0, "")).collect();
        let log = satirlar.join("\n") + "\n";

        let tekrar = crate::tekrar::tekrar_oynat(log.as_bytes(), ayarlar).unwrap();
        let d = degerlendir_hesapla(&satirlar, &etiketler, ayarlar).unwrap();
        let ozet = |a: &crate::detectors::Alarm| (a.tur, a.ip.clone(), a.zaman, a.aciklama.clone());
        let t: Vec<_> = tekrar.alarmlar.iter().map(ozet).collect();
        let g: Vec<_> = d.alarmlar.iter().map(ozet).collect();
        assert_eq!(t, g);
        t.len()
    }

    #[test]
    fn tekrar_ve_degerlendirme_ayni_alarmlar_beyaz_listesiz() {
        assert_eq!(tekrar_ve_degerlendirme_karsilastir(&Ayarlar::default()), 3);
    }

    #[test]
    fn tekrar_ve_degerlendirme_ayni_alarmlar_beyaz_listeli() {
        let mut ayarlar = Ayarlar::default();
        ayarlar.beyaz_liste.ipler = vec![String::from("203.0.113.0/24")];
        assert_eq!(tekrar_ve_degerlendirme_karsilastir(&ayarlar), 2);
    }

    /// Eşzamanlı bölümler: bir dağıtık alarm "fark edildi" ölçüsünde zamanı örtüşen her bölüme yazılır,
    /// kampanya eşleşmesinde yalnızca BİR bölüme (tür uyumlu ve başlangıcı en yakın olana).
    #[test]
    fn dagitik_alarm_kampanya_eslesmesinde_tek_bolume_yazilir() {
        let mut ayarlar = Ayarlar::default();
        ayarlar.populasyon.min_basarisiz = 4;
        ayarlar.populasyon.min_ip = 4;
        let giris = |ip: &str, sn: u32| {
            format!("{ip} - - [27/Nov/2026:10:00:{sn:02} +0300] \"POST /api/login HTTP/1.1\" 401 10 \"-\" \"x\"")
        };
        // Bölüm 1 brute force (sn 0), bölüm 2 stuffing (sn 1-2), bölüm 3 spray (sn 3-4): üçü de alarm anında sürüyor.
        let satirlar = vec![
            giris("198.51.100.1", 0),
            giris("2001:db8:1:1::1", 1),
            giris("2001:db8:1:2::1", 2),
            giris("2001:db8:1:3::1", 3),
            giris("2001:db8:1:4::1", 4),
        ];
        let etiketler = vec![
            etiket(true, "brute_force", 1, ""),
            etiket(true, "stuffing", 2, ""),
            etiket(true, "stuffing", 2, ""),
            etiket(true, "spray", 3, ""),
            etiket(true, "spray", 3, ""),
        ];
        let d = degerlendir_hesapla(&satirlar, &etiketler, &ayarlar).unwrap();
        let t = &d.turler["dagitik_giris"];
        assert_eq!((t.alarm, t.dogru_kaynak, t.tur_uyumlu), (1, 1, 1));
        // Eski ölçü: üç bölüm de "fark edildi".
        assert_eq!(d.matris["brute_force"].herhangi, 1);
        assert_eq!(d.matris["stuffing"].herhangi, 1);
        assert_eq!(d.matris["spray"].herhangi, 1);
        // Yeni ölçü: yalnızca başlangıcı en yakın tür uyumlu bölüm (spray); brute force tür uyumsuz.
        assert_eq!(d.kampanya["spray"].uyumlu_yakalanan, 1);
        assert_eq!(
            d.kampanya["spray"].kurala_gore.get("dagitik_giris (popülasyon)"),
            Some(&1)
        );
        assert_eq!(d.kampanya["stuffing"].uyumlu_yakalanan, 0);
        assert_eq!(d.kampanya["brute_force"].uyumlu_yakalanan, 0);
        assert_eq!(d.kampanya["stuffing"].fark_edildi, 1);
    }

    #[test]
    fn tek_kaynakli_alarm_tur_uyumsuzsa_yalnizca_fark_edildi_sayilir() {
        // Tarama bölümündeki 404'ler (25 > eşik 20) cok_404 alarmı üretir: fark edildi ama tür farklı.
        let mut satirlar = Vec::new();
        for i in 0..25 {
            satirlar.push(satir("203.0.113.4", i, &format!("/yok-{i}"), 404));
        }
        let etiketler: Vec<EtiketSatiri> = satirlar.iter().map(|_| etiket(true, "tarama", 1, "")).collect();
        let d = degerlendir_hesapla(&satirlar, &etiketler, &Ayarlar::default()).unwrap();
        let t = &d.turler["cok_404"];
        assert!(t.alarm >= 1);
        assert_eq!(t.dogru_kaynak, t.alarm);
        assert_eq!(t.tur_uyumlu, 0);
        assert_eq!(d.kampanya["tarama"].fark_edildi, 1);
        assert_eq!(d.kampanya["tarama"].uyumlu_yakalanan, 0);
    }

    #[test]
    fn satir_sayisi_uyusmazsa_hata() {
        let sonuc = degerlendir_hesapla(&[String::from("x")], &[], &Ayarlar::default());
        assert!(sonuc.is_err());
    }

    /// Saat:dakika:saniye verilen satır (korelasyon testleri dakikalara yayılır).
    fn satir_hms(ip: &str, sa: u32, dk: u32, sn: u32, metot: &str, yol: &str, durum: u16) -> String {
        format!(
            "{ip} - - [27/Nov/2026:{sa:02}:{dk:02}:{sn:02} +0300] \"{metot} {yol} HTTP/1.1\" {durum} 10 \"-\" \"x\""
        )
    }

    /// Zincir bölümü: tarama, 10 dk sonra SQLi, 10 dk sonra kaba kuvvet; tek kaynak.
    fn zincir_bolumu(ip: &str, sa: u32, bolum: u32, satirlar: &mut Vec<String>, etiketler: &mut Vec<EtiketSatiri>) {
        let mut ekle = |s: String| {
            satirlar.push(s);
            etiketler.push(etiket(true, "zincir", bolum, ""));
        };
        ekle(satir_hms(ip, sa, 0, 1, "GET", "/.env", 404));
        ekle(satir_hms(ip, sa, 0, 2, "GET", "/.git/config", 404));
        ekle(satir_hms(
            ip,
            sa,
            10,
            0,
            "GET",
            "/islemler?id=1%27%20OR%20%271%27%3D%271",
            200,
        ));
        for sn in 0..30 {
            ekle(satir_hms(ip, sa, 20, sn, "POST", "/giris", 401));
        }
    }

    #[test]
    fn korelasyon_zincir_bolumunu_yakalar_saf_zinciri_sayar() {
        let mut satirlar = Vec::new();
        let mut etiketler = Vec::new();
        zincir_bolumu("203.0.113.1", 10, 1, &mut satirlar, &mut etiketler);
        // Bölüm 2: zincir ama yalnızca tarama aşaması alarm alır (SQLi/kaba kuvvet yok): yakalanmaz.
        satirlar.push(satir_hms("203.0.113.2", 12, 0, 0, "GET", "/.env", 404));
        etiketler.push(etiket(true, "zincir", 2, ""));
        let d = degerlendir_hesapla(&satirlar, &etiketler, &Ayarlar::default()).unwrap();
        let k = &d.korelasyon;
        assert_eq!(k.zincir_bolumu, 2);
        assert_eq!(k.yakalanan_zincir_bolumu, 1);
        assert_eq!(k.zincir, 1);
        assert_eq!(k.saf_zincir, 1);
        assert_eq!(k.ilerleyen, 1);
        // Zincir bölümündeki tarama/SQLi/kaba kuvvet alarmları tür uyumlu sayılır.
        assert_eq!(d.turler["tarama"].tur_uyumlu, d.turler["tarama"].alarm);
        assert_eq!(d.turler["brute_force"].tur_uyumlu, d.turler["brute_force"].alarm);
    }

    #[test]
    fn korelasyon_normal_satir_alarmi_iceren_zincir_saf_degil() {
        // Aynı IP'den önce normal etiketli (ör. paylaşılan NAT) bir tarama, sonra ayrı bir saldırı bölümü.
        let ip = "203.0.113.3";
        let satirlar = vec![
            satir_hms(ip, 10, 0, 0, "GET", "/.env", 404),
            satir_hms(ip, 10, 5, 0, "GET", "/islemler?id=1%27%20OR%20%271%27%3D%271", 200),
        ];
        let etiketler = vec![etiket(false, "normal", 0, ""), etiket(true, "sql_injection", 1, "")];
        let d = degerlendir_hesapla(&satirlar, &etiketler, &Ayarlar::default()).unwrap();
        assert_eq!(d.korelasyon.zincir, 1);
        assert_eq!(d.korelasyon.saf_zincir, 0);
        assert_eq!(d.korelasyon.normal_alarmli, 1);
        assert_eq!(d.korelasyon.karisik_bolumlu, 0);
        assert_eq!(d.korelasyon.zincir_bolumu, 0);
    }

    #[test]
    fn zincir_bolum_adi_uretecle_ayni() {
        assert_eq!(ZINCIR_BOLUMU, crate::uretec::ZINCIR_TURU);
    }

    #[test]
    fn sigma_alarmlari_kural_basina_sayilir() {
        let dizin = std::env::temp_dir().join(format!("pg-olcum-sigma-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dizin);
        std::fs::create_dir_all(&dizin).unwrap();
        std::fs::write(
            dizin.join("env.yml"),
            "title: Env\nlevel: high\nlogsource:\n  category: webserver\ndetection:\n  s:\n    cs-uri-stem|startswith: '/.env'\n  condition: s\n",
        )
        .unwrap();
        let mut ayarlar = Ayarlar::default();
        ayarlar.sigma.aktif = true;
        ayarlar.sigma.kural_dizini = dizin.to_string_lossy().into_owned();
        let satirlar = vec![
            satir("203.0.113.1", 1, "/.env", 404),
            satir("192.0.2.5", 2, "/.env", 404),
            satir("192.0.2.6", 3, "/", 200),
        ];
        let etiketler = vec![
            etiket(true, "tarama", 1, ""),
            etiket(false, "normal", 0, ""),
            etiket(false, "normal", 0, ""),
        ];
        let d = degerlendir_hesapla(&satirlar, &etiketler, &ayarlar).unwrap();
        let s = d
            .sigma
            .get("Env")
            .unwrap_or_else(|| panic!("{:?} / {:?}", d.sigma, d.alarmlar));
        assert_eq!((s.alarm, s.saldiri_satiri), (2, 1));
        assert_eq!(s.bolum_turleri.get("tarama"), Some(&1));
        // Varsayılan ayarda Sigma kapalı: bölüm yok.
        let d = degerlendir_hesapla(&satirlar, &etiketler, &Ayarlar::default()).unwrap();
        assert!(d.sigma.is_empty());
        let _ = std::fs::remove_dir_all(&dizin);
    }

    /// 8.11: üretecin JSON senaryosunda hesap tabanlı kural her bölümü yakalar; unutkan ve NAT senaryoları
    /// yanlış pozitif vermez. Eşik bölümlerin en büyüğünün üstüne çıkınca hiçbiri yakalanmaz (ölçüm gerçek).
    #[test]
    fn json_senaryosu_hesap_giris_olcumu() {
        let ayar = crate::uretec::UretecAyari {
            satir: 200_000,
            tohum: 11,
            ..Default::default()
        };
        let uret = |zor: bool, yavas: bool| {
            let uretilen = crate::uretec::uret_json(&ayar, zor, yavas);
            let satirlar: Vec<String> = uretilen.iter().map(|s| s.metin.clone()).collect();
            let mut csv = String::from("satir,etiket,tur,bolum,hesap,not\n");
            for (i, s) in uretilen.iter().enumerate() {
                let e = &s.etiket;
                let etiket = if e.bolum > 0 { "saldiri" } else { "normal" };
                csv.push_str(&format!(
                    "{},{etiket},{},{},{},{}\n",
                    i + 1,
                    e.tur,
                    e.bolum,
                    e.hesap,
                    e.not
                ));
            }
            (satirlar, etiketleri_oku(&csv).unwrap())
        };
        let (satirlar, etiketler) = uret(false, false);
        let varsayilan = crate::ayarlar::HesapGirisAyarlari::default();
        let d = degerlendir_json_hesapla(&satirlar, &etiketler, &varsayilan).unwrap();
        assert_eq!(d.satir, satirlar.len());
        assert_eq!(d.eslenmeyen, 0);
        assert_eq!(d.bolum, 10, "200 000 satır, yoğunluk 5");
        assert_eq!(d.yakalanan, d.bolum, "{d:?}");
        assert!(d.yanlis.is_empty(), "{d:?}");
        let yuksek = crate::ayarlar::HesapGirisAyarlari { esik: 16, ..varsayilan };
        let d = degerlendir_json_hesapla(&satirlar, &etiketler, &yuksek).unwrap();
        assert_eq!((d.yakalanan, d.alarm), (0, 0));
        assert!(
            degerlendir_json_hesapla(&satirlar[1..], &etiketler, &yuksek).is_err(),
            "satır/etiket sayısı"
        );
        // 8.20 zor senaryo: eşiğin üstünde yanılan gerçek kullanıcı alarm verir (kabul edilmiş sınır); iki
        // uygulamadaki aynı ad birleşmez; temel saldırılar yine yakalanır.
        let (satirlar, etiketler) = uret(true, false);
        let varsayilan = crate::ayarlar::HesapGirisAyarlari::default();
        let d = degerlendir_json_hesapla(&satirlar, &etiketler, &varsayilan).unwrap();
        assert_eq!(d.normal_giris["zor:ayni_ad"], 10);
        assert_eq!(d.yanlis.keys().collect::<Vec<_>>(), ["zor:israrci"], "{d:?}");
        assert_eq!(d.yanlis["zor:israrci"], d.normal_giris["zor:israrci"]);
        assert_eq!(d.saldiri["yavas"], (10, 10), "{d:?}");
        // Saatlere yayılan saldırılar yakalanır; masumlardan yalnızca eski istemciden sonra YENİ IP'den giren alarm
        // verir (kabul edilmiş sınır). Yavaş kural kapalıyken aynı saldırılar görünmez.
        let (satirlar, etiketler) = uret(false, true);
        let yavaslar = ["cok_yavas", "yavas_dagitik", "yavas_sahipli"];
        let d = degerlendir_json_hesapla(&satirlar, &etiketler, &varsayilan).unwrap();
        for not in yavaslar {
            assert_eq!(d.saldiri[not], (10, 10), "{not}: {d:?}");
        }
        let yanlis: Vec<_> = d.yanlis.keys().map(String::as_str).collect();
        assert_eq!(yanlis, ["zor:eski_istemci/yeni_ip", "zor:israrci"], "{d:?}");
        let kapali = crate::ayarlar::HesapGirisAyarlari {
            yavas_pencere_dk: 0,
            ..varsayilan
        };
        let d = degerlendir_json_hesapla(&satirlar, &etiketler, &kapali).unwrap();
        for not in yavaslar {
            assert_eq!(d.saldiri[not], (10, 0), "{not}: {d:?}");
        }
    }
}
