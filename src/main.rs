// portfoy-guard: nginx loglarını ve sitenin veritabanını izleyip şüpheli davranışta alarm üretir.
// Kullanım için config.rs'nin başına bak.

mod alert;
mod analiz;
mod config;
mod detectors;
mod isleyici;
mod parser;
mod site_db;
mod storage;
mod takip;

use alert::{AlarmKanali, KonsolKanali};
use chrono::TimeDelta;
use config::Ayarlar;
use detectors::bruteforce::BruteForceDedektoru;
use detectors::hesap::HesapRiskAnalizcisi;
use detectors::injection::InjectionDedektoru;
use detectors::Dedektor;
use isleyici::Isleyici;
use site_db::SiteVeritabani;
use std::fs::File;
use std::io::{self, BufRead, BufReader};
use std::path::Path;
use std::process;
use std::time::Duration;
use storage::OlayDeposu;
use tokio::sync::mpsc;

/// Site veritabanını okuyan ve okuduklarını risk analizcisinden geçiren ikili.
struct HesapIzleyici {
    site: SiteVeritabani,
    analizci: HesapRiskAnalizcisi,
}

impl HesapIzleyici {
    /// Yeni olayları okur, alarm çıkanları işleyicinin kanallarına gönderir.
    fn kontrol_et(&mut self, isleyici: &mut Isleyici) {
        match self.site.yeni_olaylar() {
            Ok(olaylar) => {
                for olay in &olaylar {
                    if let Some(alarm) = self.analizci.isle(olay) {
                        isleyici.hesap_alarmi(&alarm);
                    }
                }
            }
            // Site o an veritabanını kilitlemiş olabilir: bir sonraki turda yeniden denenir.
            Err(hata) => eprintln!("Uyarı: site veritabanı okunamadı: {hata}"),
        }
    }
}

/// `#[tokio::main]`: async main'i çalıştıracak tokio çalışma zamanını (runtime) kurar.
#[tokio::main]
async fn main() {
    let ayarlar = match Ayarlar::argumanlardan(std::env::args().skip(1)) {
        Ok(a) => a,
        Err(hata) => {
            eprintln!("Hata: {hata}");
            eprintln!(
                "Kullanım: portfoy-guard [--takip] [--bastan] [--db YOL] [--site-db YOL] [LOG_DOSYASI]"
            );
            process::exit(2);
        }
    };

    let depo = match OlayDeposu::ac(&ayarlar.db_yolu) {
        Ok(d) => d,
        Err(hata) => {
            eprintln!("Hata: veritabanı açılamadı ({}): {hata}", ayarlar.db_yolu.display());
            process::exit(1);
        }
    };

    let mut hesap = match &ayarlar.site_db {
        None => None,
        Some(yol) => match SiteVeritabani::ac(yol) {
            Ok(site) => Some(HesapIzleyici {
                site,
                analizci: HesapRiskAnalizcisi::new(),
            }),
            Err(hata) => {
                eprintln!("Hata: site veritabanı açılamadı ({}): {hata}", yol.display());
                process::exit(1);
            }
        },
    };

    let dedektorler: Vec<Box<dyn Dedektor>> = vec![
        Box::new(BruteForceDedektoru::new(
            config::BRUTE_FORCE_ESIK,
            TimeDelta::seconds(config::BRUTE_FORCE_PENCERE_SN),
        )),
        Box::new(InjectionDedektoru::new()),
    ];
    let kanallar: Vec<Box<dyn AlarmKanali>> = vec![Box::new(KonsolKanali), Box::new(depo)];
    let mut isleyici = Isleyici::new(dedektorler, kanallar);

    let sonuc = if ayarlar.takip {
        canli_takip(&ayarlar, &mut isleyici, hesap).await
    } else {
        let sonuc = tek_seferlik_tara(&ayarlar.log_yolu, &mut isleyici);
        if let Some(h) = hesap.as_mut() {
            println!("\nHesap alarmları (site veritabanı):");
            h.kontrol_et(&mut isleyici);
        }
        sonuc
    };

    if let Err(hata) = sonuc {
        eprintln!("Hata: '{}' okunamadı: {hata}", ayarlar.log_yolu.display());
        process::exit(1);
    }

    isleyici.ozet_yazdir();
    // Depo kanallar listesine taşındı (ownership); toplamı okumak için ayrı bağlantı açıyoruz.
    if let Ok(toplam) = OlayDeposu::ac(&ayarlar.db_yolu).and_then(|d| d.alarm_sayisi()) {
        println!("  veritabanı   toplam {toplam} alarm ({})", ayarlar.db_yolu.display());
    }
}

/// Dosyayı baştan sona bir kez okur, sonunda en çok 401/403 alan IP'leri yazdırır.
fn tek_seferlik_tara(yol: &Path, isleyici: &mut Isleyici) -> io::Result<()> {
    let mut okuyucu = BufReader::new(File::open(yol)?);
    let mut tampon: Vec<u8> = Vec::new();
    let mut kayitlar = Vec::new();

    println!("Alarmlar:");
    // `lines()` yerine bayt bayt okuma: geçersiz UTF-8 içeren satır taramayı durdurmasın.
    while okuyucu.read_until(b'\n', &mut tampon)? > 0 {
        let satir = String::from_utf8_lossy(&tampon);
        if let Some(kayit) = isleyici.satir_isle(satir.trim_end_matches(['\r', '\n'])) {
            kayitlar.push(kayit);
        }
        tampon.clear();
    }

    println!("\nEn çok 401/403 alan IP'ler:");
    for (sira, (ip, adet)) in analiz::en_cok_reddedilen_ipler(&kayitlar, 10).iter().enumerate() {
        println!("{:>2}. {:<16} {}", sira + 1, ip, adet);
    }
    Ok(())
}

/// Log dosyasını canlı takip eder, site veritabanını da (verildiyse) düzenli aralıklarla kontrol eder.
/// Ctrl+C gelince düzgünce durur.
async fn canli_takip(
    ayarlar: &Ayarlar,
    isleyici: &mut Isleyici,
    mut hesap: Option<HesapIzleyici>,
) -> io::Result<()> {
    println!("Takip ediliyor: {} (durdurmak için Ctrl+C)", ayarlar.log_yolu.display());
    if let Some(yol) = &ayarlar.site_db {
        println!(
            "Site veritabanı: {} (salt-okunur, {} sn'de bir)",
            yol.display(),
            config::SITE_DB_KONTROL_SN
        );
    }

    // Log takibi ayrı bir görevde (task) çalışır ve satırları bir kanal (channel) ile gönderir.
    // Böylece bu döngü aynı anda üç şeyi bekleyebilir: yeni satır, DB zamanlayıcısı, Ctrl+C.
    // Not: sınırsız kanal; işleyici yetişemezse satırlar bellekte birikir.
    let (gonderici, mut alici) = mpsc::unbounded_channel::<String>();
    let yol = ayarlar.log_yolu.clone();
    let bastan = ayarlar.bastan;
    let log_gorevi = tokio::spawn(async move {
        takip::takip_et(&yol, bastan, |satir| {
            let _ = gonderici.send(satir.to_string());
        })
        .await
    });

    let mut zamanlayici = tokio::time::interval(Duration::from_secs(config::SITE_DB_KONTROL_SN));
    let ctrl_c = tokio::signal::ctrl_c();
    tokio::pin!(ctrl_c);

    loop {
        tokio::select! {
            satir = alici.recv() => match satir {
                Some(satir) => {
                    isleyici.satir_isle(&satir);
                }
                // Gönderen taraf kapandı: log görevi bitti, yani bir hata oluştu.
                None => {
                    return match log_gorevi.await {
                        Ok(sonuc) => sonuc,
                        Err(hata) => Err(io::Error::other(hata)),
                    };
                }
            },
            // `if hesap.is_some()`: site veritabanı verilmediyse bu dal hiç beklenmez.
            _ = zamanlayici.tick(), if hesap.is_some() => {
                if let Some(h) = hesap.as_mut() {
                    h.kontrol_et(isleyici);
                }
            }
            _ = &mut ctrl_c => {
                println!("\nDurduruluyor...");
                log_gorevi.abort();
                return Ok(());
            }
        }
    }
}
