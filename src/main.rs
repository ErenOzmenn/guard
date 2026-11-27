// Log dosyasını oku, satırları parse et, istatistik ve alarmları yazdır.

mod alert;
mod analiz;
mod detectors;
mod parser;

use alert::{AlarmKanali, KonsolKanali};
use chrono::TimeDelta;
use detectors::bruteforce::BruteForceDedektoru;
use detectors::injection::InjectionDedektoru;
use detectors::Dedektor;
use parser::{LogKaydi, Parser};
use std::fs::File;
use std::io::{self, BufRead, BufReader};
use std::process;

fn main() {
    let yol = "test-data/sample.log";

    let (kayitlar, bozuk) = match dosyayi_oku(yol) {
        Ok(sonuc) => sonuc,
        Err(hata) => {
            eprintln!("Hata: '{yol}' okunamadı: {hata}");
            process::exit(1);
        }
    };

    println!("{yol}: {} geçerli kayıt, {bozuk} bozuk satır\n", kayitlar.len());

    println!("En çok 401/403 alan IP'ler:");
    let ilk_on = analiz::en_cok_reddedilen_ipler(&kayitlar, 10);
    for (sira, (ip, adet)) in ilk_on.iter().enumerate() {
        println!("{:>2}. {:<16} {}", sira + 1, ip, adet);
    }

    // Farklı dedektör tipleri, ortak `Dedektor` trait'i sayesinde tek listede.
    // Eşik ve pencere şimdilik sabit; ileride config.rs'ye taşınacak.
    let mut dedektorler: Vec<Box<dyn Dedektor>> = vec![
        Box::new(BruteForceDedektoru::new(5, TimeDelta::seconds(60))),
        Box::new(InjectionDedektoru::new()),
    ];
    let mut kanallar: Vec<Box<dyn AlarmKanali>> = vec![Box::new(KonsolKanali)];

    // Her dedektörün kaç alarm ürettiği (dedektorler ile aynı sırada).
    let mut alarm_sayilari: Vec<usize> = vec![0; dedektorler.len()];

    println!("\nAlarmlar:");
    for kayit in &kayitlar {
        for (sira, dedektor) in dedektorler.iter_mut().enumerate() {
            if let Some(alarm) = dedektor.isle(kayit) {
                alarm_sayilari[sira] += 1;
                for kanal in kanallar.iter_mut() {
                    // Bir kanal başarısız olursa diğerleri yine denensin; program durmasın.
                    if let Err(hata) = kanal.gonder(&alarm) {
                        eprintln!("Uyarı: alarm gönderilemedi: {hata}");
                    }
                }
            }
        }
    }

    println!("\nÖzet:");
    for (dedektor, adet) in dedektorler.iter().zip(&alarm_sayilari) {
        println!("  {:<12} {} alarm", dedektor.ad(), adet);
    }
}

/// Dosyadaki geçerli kayıtları ve bozuk satır sayısını döner.
fn dosyayi_oku(yol: &str) -> io::Result<(Vec<LogKaydi>, usize)> {
    let dosya = File::open(yol)?;
    let okuyucu = BufReader::new(dosya);
    let parser = Parser::new();

    let mut kayitlar: Vec<LogKaydi> = Vec::new();
    let mut bozuk: usize = 0;

    for (index, satir) in okuyucu.lines().enumerate() {
        let satir = satir?;
        match parser.parse(&satir) {
            Ok(kayit) => kayitlar.push(kayit),
            Err(hata) => {
                bozuk += 1;
                eprintln!("Uyarı: satır {} atlandı: {hata}", index + 1);
            }
        }
    }

    Ok((kayitlar, bozuk))
}
