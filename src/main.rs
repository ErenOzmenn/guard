// Log dosyasını oku, satırları parse et, istatistik ve alarmları yazdır.

mod analiz;
mod detectors;
mod parser;

use chrono::TimeDelta;
use detectors::bruteforce::BruteForceDedektoru;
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

    // Eşik ve pencere şimdilik sabit; ileride config.rs'ye taşınacak.
    let mut brute_force = BruteForceDedektoru::new(5, TimeDelta::seconds(60));

    println!("\nAlarmlar:");
    let mut alarm_sayisi = 0;
    for kayit in &kayitlar {
        if let Some(alarm) = brute_force.isle(kayit) {
            alarm_sayisi += 1;
            println!(
                "[{}] {} {:<16} {}",
                alarm.zaman.format("%Y-%m-%d %H:%M:%S"),
                alarm.tur,
                alarm.ip,
                alarm.aciklama
            );
        }
    }
    if alarm_sayisi == 0 {
        println!("(yok)");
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
