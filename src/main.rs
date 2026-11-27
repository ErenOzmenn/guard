// portfoy-guard: nginx loglarını izleyip şüpheli davranışta alarm üretir.
// Kullanım için config.rs'nin başına bak.

mod alert;
mod analiz;
mod config;
mod detectors;
mod isleyici;
mod parser;
mod storage;
mod takip;

use alert::{AlarmKanali, KonsolKanali};
use chrono::TimeDelta;
use config::Ayarlar;
use detectors::bruteforce::BruteForceDedektoru;
use detectors::injection::InjectionDedektoru;
use detectors::Dedektor;
use isleyici::Isleyici;
use std::fs::File;
use std::io::{self, BufRead, BufReader};
use std::path::Path;
use std::process;
use storage::OlayDeposu;

/// `#[tokio::main]`: async main'i çalıştıracak tokio çalışma zamanını (runtime) kurar.
#[tokio::main]
async fn main() {
    let ayarlar = match Ayarlar::argumanlardan(std::env::args().skip(1)) {
        Ok(a) => a,
        Err(hata) => {
            eprintln!("Hata: {hata}");
            eprintln!("Kullanım: portfoy-guard [--takip] [--bastan] [--db YOL] [LOG_DOSYASI]");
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
        canli_takip(&ayarlar, &mut isleyici).await
    } else {
        tek_seferlik_tara(&ayarlar.log_yolu, &mut isleyici)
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

/// Dosyayı canlı takip eder; Ctrl+C gelince düzgünce durur.
async fn canli_takip(ayarlar: &Ayarlar, isleyici: &mut Isleyici) -> io::Result<()> {
    println!(
        "Takip ediliyor: {} (durdurmak için Ctrl+C)",
        ayarlar.log_yolu.display()
    );

    let takip = takip::takip_et(&ayarlar.log_yolu, ayarlar.bastan, |satir| {
        isleyici.satir_isle(satir);
    });

    // İki işten hangisi önce biterse: takip hata verirse ya da kullanıcı Ctrl+C'ye basarsa.
    tokio::select! {
        sonuc = takip => sonuc,
        _ = tokio::signal::ctrl_c() => {
            println!("\nDurduruluyor...");
            Ok(())
        }
    }
}
