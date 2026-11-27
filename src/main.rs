// Log dosyasını oku, satırları parse et, en çok 401/403 alan 10 IP'yi yazdır.

mod analiz;
mod parser;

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
