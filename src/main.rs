// Parça 1: Log dosyasını satır satır oku ve kaç satır olduğunu say.
// Henüz parse yok; sadece dosya I/O ve hata yönetimi (Result) öğreniyoruz.

use std::fs::File;
use std::io::{self, BufRead, BufReader};
use std::process;

fn main() {
    let yol = "test-data/sample.log";

    match satir_say(yol) {
        Ok(adet) => println!("{yol}: {adet} satır okundu"),
        Err(hata) => {
            eprintln!("Hata: '{yol}' okunamadı: {hata}");
            process::exit(1);
        }
    }
}

/// Dosyayı açar, satırları tek tek okur ve sayısını döner.
/// Herhangi bir I/O hatasında panik yerine `Err` döner.
fn satir_say(yol: &str) -> io::Result<usize> {
    let dosya = File::open(yol)?;
    let okuyucu = BufReader::new(dosya);

    let mut sayac: usize = 0;
    for satir in okuyucu.lines() {
        let _satir: String = satir?;
        sayac += 1;
    }

    Ok(sayac)
}
