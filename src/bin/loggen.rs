//! Etiketli sahte log üreteci.
//!
//! Kullanım:
//!   loggen [--satir N] [--tohum N] [--hiz SATIR_SN] [--yogunluk N] [--cikti LOG] [--etiketler CSV]
//!
//!   --satir      toplam satır (varsayılan 100000)
//!   --tohum      rastgelelik tohumu; aynı tohum aynı log (varsayılan 42)
//!   --hiz        ortalama normal trafik, satır/sn (varsayılan 2)
//!   --yogunluk   her saldırı türü için 100 000 satırda bölüm sayısı (varsayılan 5)
//!   --cikti      log dosyası (varsayılan uretilen/access.log)
//!   --etiketler  etiket dosyası (varsayılan: log dosyasının yanında etiketler.csv)
//!   --turler     saldırı türleri: virgüllü liste, "varsayilan" (6 tür) ya da "hepsi" (+ spray, stuffing)
//!                "zincir" (Faz 5.3, çok aşamalı tek IP) yalnızca adıyla seçilir, "hepsi"ye dahil değil
//!   --dagitik-yogunluk  spray/stuffing için 100 000 satırda bölüm sayısı (varsayılan 1)
//!
//! etiketler.csv sütunları: satir,etiket,tur,bolum,ip,not
//!   satir: 1'den başlayan satır numarası; etiket: normal|saldiri; tur: normal ya da saldırı türü;
//!   bolum: saldırı bölümü (normalde 0); not: dedektörü zorlayan normal satırlar için "zor:..."

#![forbid(unsafe_code)]

// Üretecin çekirdeği ana programla paylaşılır (ana programın testleri parser'la doğrular).
#[path = "../uretec.rs"]
#[allow(dead_code)]
mod uretec;
// uretec.rs testleri parser'a ihtiyaç duyar; bu binary'de testler derlenmez.

use std::fs::{self, File};
use std::io::{self, BufWriter, Write};
use std::path::PathBuf;
use std::process;
use std::time::Instant;
use uretec::{uret, UretecAyari, DAGITIK_TURLER, SALDIRI_TURLERI, ZINCIR_TURU};

fn main() {
    if let Err(hata) = calistir() {
        eprintln!("Hata: {hata}");
        process::exit(1);
    }
}

fn calistir() -> Result<(), String> {
    let mut ayar = UretecAyari::default();
    let mut cikti = PathBuf::from("uretilen/access.log");
    let mut etiket_yolu: Option<PathBuf> = None;

    let mut argumanlar = std::env::args().skip(1);
    while let Some(a) = argumanlar.next() {
        let mut deger = || argumanlar.next().ok_or_else(|| format!("{a} için değer gerekli"));
        match a.as_str() {
            "--satir" => ayar.satir = sayi(&deger()?, &a)?,
            "--tohum" => ayar.tohum = sayi(&deger()?, &a)?,
            "--hiz" => ayar.ortalama_hiz = ondalik(&deger()?, &a)?,
            "--yogunluk" => ayar.yogunluk = ondalik(&deger()?, &a)?,
            "--cikti" => cikti = PathBuf::from(deger()?),
            "--etiketler" => etiket_yolu = Some(PathBuf::from(deger()?)),
            "--dagitik-yogunluk" => ayar.dagitik_yogunluk = ondalik(&deger()?, &a)?,
            "--turler" => ayar.turler = turleri_oku(&deger()?)?,
            diger => return Err(format!("bilinmeyen seçenek: {diger}")),
        }
    }
    if ayar.satir == 0 {
        return Err(String::from("--satir en az 1 olmalı"));
    }
    let etiket_yolu = etiket_yolu.unwrap_or_else(|| cikti.with_file_name("etiketler.csv"));
    if let Some(klasor) = cikti.parent().filter(|k| !k.as_os_str().is_empty()) {
        fs::create_dir_all(klasor).map_err(|h| format!("{}: {h}", klasor.display()))?;
    }

    let baslama = Instant::now();
    let mut log = BufWriter::new(File::create(&cikti).map_err(|h| format!("{}: {h}", cikti.display()))?);
    let mut etiketler =
        BufWriter::new(File::create(&etiket_yolu).map_err(|h| format!("{}: {h}", etiket_yolu.display()))?);
    let mut yazma_hatasi: Option<io::Error> = None;
    let mut no = 0u64;
    writeln!(etiketler, "satir,etiket,tur,bolum,ip,not").map_err(|h| h.to_string())?;

    let ozet = uret(&ayar, |s| {
        if yazma_hatasi.is_some() {
            return;
        }
        no += 1;
        let e = &s.etiket;
        let sonuc = writeln!(log, "{}", s.metin).and_then(|_| {
            writeln!(
                etiketler,
                "{no},{},{},{},{},{}",
                if e.saldiri_mi() { "saldiri" } else { "normal" },
                e.tur,
                e.bolum,
                e.ip,
                e.not
            )
        });
        if let Err(h) = sonuc {
            yazma_hatasi = Some(h);
        }
    });
    if let Some(h) = yazma_hatasi {
        return Err(format!("yazılamadı: {h}"));
    }
    log.flush().map_err(|h| h.to_string())?;
    etiketler.flush().map_err(|h| h.to_string())?;

    println!(
        "Log:       {} ({} satır, {:.1} sn)",
        cikti.display(),
        ozet.toplam,
        baslama.elapsed().as_secs_f64()
    );
    println!("Etiketler: {}", etiket_yolu.display());
    println!(
        "Tohum: {}  hız: {} satır/sn  yoğunluk: {}",
        ayar.tohum, ayar.ortalama_hiz, ayar.yogunluk
    );
    println!("\n{:<15} {:>8} {:>10}", "tür", "bölüm", "satır");
    println!("{:<15} {:>8} {:>10}", "normal", "-", ozet.normal);
    println!("{:<15} {:>8} {:>10}", "  (zor normal)", "-", ozet.zor_normal);
    for (tur, bolum, satir) in &ozet.saldirilar {
        println!("{tur:<15} {bolum:>8} {satir:>10}");
    }
    Ok(())
}

/// "hepsi", "varsayilan" ya da virgülle ayrılmış tür listesi.
fn turleri_oku(metin: &str) -> Result<Vec<&'static str>, String> {
    let bilinen: Vec<&'static str> = SALDIRI_TURLERI.iter().chain(DAGITIK_TURLER.iter()).copied().collect();
    match metin {
        "hepsi" => return Ok(bilinen),
        "varsayilan" => return Ok(SALDIRI_TURLERI.to_vec()),
        _ => {}
    }
    let mut secilen = Vec::new();
    for ad in metin.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let tur = bilinen
            .iter()
            .copied()
            .chain(std::iter::once(ZINCIR_TURU))
            .find(|t| *t == ad)
            .ok_or_else(|| {
                format!(
                    "bilinmeyen tür: {ad} (bilinenler: {}, {ZINCIR_TURU})",
                    bilinen.join(", ")
                )
            })?;
        if !secilen.contains(&tur) {
            secilen.push(tur);
        }
    }
    if secilen.is_empty() {
        return Err(String::from("--turler boş olamaz"));
    }
    Ok(secilen)
}

fn sayi(metin: &str, secenek: &str) -> Result<u64, String> {
    metin
        .parse()
        .map_err(|_| format!("{secenek}: sayı bekleniyordu: {metin}"))
}

fn ondalik(metin: &str, secenek: &str) -> Result<f64, String> {
    match metin.parse::<f64>() {
        Ok(d) if d.is_finite() && d > 0.0 => Ok(d),
        _ => Err(format!("{secenek}: pozitif sayı bekleniyordu: {metin}")),
    }
}
