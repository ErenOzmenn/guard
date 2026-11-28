//! Replay (`--tekrar-oynat LOG`): eski bir logu dedektörlerden geçirip alarmları gösterir.
//!
//! Amaç: bir ayar değişikliğinin ya da yeni bir dedektörün geçmiş veride ne üreteceğini görmek,
//! bir olayı sonradan incelemek. **Hiçbir gerçek kanala dokunmaz:** Telegram'a mesaj gitmez, olay
//! veritabanına (denetim kaydı) yazılmaz, panele yayın yapılmaz. Alarmlar yalnızca bellekte toplanır,
//! ekrana ve istenirse bir özet dosyasına (JSON) yazılır. Aynı log + aynı ayarlar her zaman aynı
//! özeti üretir (çalıştırma zamanı gibi değişken alanlar yok).

use crate::alert::{konsol_satiri, kontrol_kacir, AlarmKanali};
use crate::ayarlar::Ayarlar;
use crate::detectors::Alarm;
use crate::isleyici::Isleyici;
use serde_json::json;
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, BufRead, BufReader};
use std::path::Path;
use std::sync::{Arc, Mutex};

/// Alarmları yalnızca bellekte toplayan kanal.
struct Toplayici(Arc<Mutex<Vec<Alarm>>>);

impl AlarmKanali for Toplayici {
    fn ad(&self) -> &'static str {
        "toplayici"
    }

    fn gonder(&mut self, alarm: &Alarm) -> io::Result<()> {
        self.0
            .lock()
            .map_err(|_| io::Error::other("toplayıcı kilidi bozuk"))?
            .push(alarm.clone());
        Ok(())
    }
}

/// Replay için kanal listesi: YALNIZCA bellekte toplayıcı. Testte bu listenin içeriği doğrulanır.
fn tekrar_kanallari(hedef: &Arc<Mutex<Vec<Alarm>>>) -> Vec<Box<dyn AlarmKanali>> {
    vec![Box::new(Toplayici(hedef.clone()))]
}

#[derive(Debug, Default)]
pub struct TekrarSonucu {
    pub satir: u64,
    pub gecerli: u64,
    pub bozuk: u64,
    pub alarmlar: Vec<Alarm>,
    /// Beyaz liste kuralı -> dedektörlere gönderilmeyen satır sayısı.
    pub beyaz_liste: BTreeMap<String, u64>,
}

impl TekrarSonucu {
    pub fn tur_sayilari(&self) -> BTreeMap<&'static str, u64> {
        let mut m = BTreeMap::new();
        for a in &self.alarmlar {
            *m.entry(a.tur).or_insert(0) += 1;
        }
        m
    }

    /// Tekrarlanabilir JSON özeti (aynı girdi, aynı çıktı).
    pub fn ozet_json(&self, kaynak: &str) -> String {
        let alarmlar: Vec<_> = self
            .alarmlar
            .iter()
            .map(|a| {
                json!({ "tur": a.tur, "ip": a.ip, "zaman": a.zaman.to_rfc3339(), "aciklama": a.aciklama, "kanit": a.kanit })
            })
            .collect();
        let ozet = json!({
            "kaynak": kaynak,
            "mod": "tekrar-oynat (Telegram ve denetim kaydına yazılmadı)",
            "satir": self.satir,
            "gecerli": self.gecerli,
            "bozuk": self.bozuk,
            "alarm_sayilari": self.tur_sayilari(),
            "beyaz_liste": self.beyaz_liste,
            "alarmlar": alarmlar,
        });
        serde_json::to_string_pretty(&ozet).unwrap_or_default()
    }
}

/// Satırları dedektörlerden geçirir; alarmları toplar.
pub fn tekrar_oynat(okuyucu: impl BufRead, ayarlar: &Ayarlar) -> io::Result<TekrarSonucu> {
    let toplanan = Arc::new(Mutex::new(Vec::new()));
    let mut isleyici = Isleyici::new(ayarlar, tekrar_kanallari(&toplanan));
    debug_assert_eq!(isleyici.kanal_adlari(), vec!["toplayici"]);
    let mut sonuc = TekrarSonucu::default();
    let mut okuyucu = okuyucu;
    let mut tampon = Vec::new();
    while okuyucu.read_until(b'\n', &mut tampon)? > 0 {
        let satir = String::from_utf8_lossy(&tampon);
        let satir = satir.trim_end_matches(['\r', '\n']);
        if !satir.is_empty() {
            sonuc.satir += 1;
            match isleyici.satir_isle(satir) {
                Some(_) => sonuc.gecerli += 1,
                None => sonuc.bozuk += 1,
            }
        }
        tampon.clear();
    }
    sonuc.beyaz_liste = isleyici.durum.beyaz_liste.lock().map(|m| m.clone()).unwrap_or_default();
    drop(isleyici);
    sonuc.alarmlar = Arc::try_unwrap(toplanan)
        .ok()
        .and_then(|m| m.into_inner().ok())
        .unwrap_or_default();
    Ok(sonuc)
}

/// `--tekrar-oynat LOG [--ozet DOSYA]`: alarmları ve özeti ekrana, istenirse JSON dosyasına yazar.
pub fn calistir(log: &Path, ozet_yolu: Option<&Path>, ayarlar: &Ayarlar, ayar_kaynagi: &str) -> Result<(), String> {
    let dosya = File::open(log).map_err(|h| format!("{}: {h}", log.display()))?;
    let sonuc = tekrar_oynat(BufReader::new(dosya), ayarlar).map_err(|h| format!("{}: {h}", log.display()))?;
    println!("Tekrar oynatma: {} (ayarlar: {ayar_kaynagi})", log.display());
    println!("Telegram'a gönderilmedi, denetim kaydına yazılmadı.\n");
    for a in &sonuc.alarmlar {
        println!("{}", konsol_satiri(a));
        for k in &a.kanit {
            println!("      kanıt: {}", kontrol_kacir(k));
        }
    }
    println!(
        "\n{} satır ({} geçerli, {} bozuk), {} alarm",
        sonuc.satir,
        sonuc.gecerli,
        sonuc.bozuk,
        sonuc.alarmlar.len()
    );
    for (tur, adet) in sonuc.tur_sayilari() {
        println!("  {tur:<14} {adet}");
    }
    for (kural, adet) in &sonuc.beyaz_liste {
        println!("  beyaz liste    {adet} satır atlandı ({})", kontrol_kacir(kural));
    }
    if let Some(yol) = ozet_yolu {
        std::fs::write(yol, sonuc.ozet_json(&log.display().to_string()))
            .map_err(|h| format!("{}: {h}", yol.display()))?;
        println!("Özet: {}", yol.display());
    }
    Ok(())
}

#[cfg(test)]
mod testler {
    use super::*;

    fn ornek_log() -> String {
        let mut s = String::new();
        for i in 0..6 {
            s.push_str(&format!(
                "203.0.113.5 - - [28/Nov/2026:10:00:{i:02} +0300] \"POST /api/login HTTP/1.1\" 401 10 \"-\" \"x\"\n"
            ));
        }
        s.push_str("bozuk satir\n");
        s.push_str(
            "198.51.100.7 - - [28/Nov/2026:10:01:00 +0300] \"GET /arama?q=%3Cscript%3E HTTP/1.1\" 200 10 \"-\" \"x\"\n",
        );
        s
    }

    #[test]
    fn yalnizca_bellek_kanali_kurulur() {
        // Telegram, olay deposu, konsol, panel: hiçbiri yok.
        let hedef = Arc::new(Mutex::new(Vec::new()));
        let adlar: Vec<_> = tekrar_kanallari(&hedef).iter().map(|k| k.ad()).collect();
        assert_eq!(adlar, vec!["toplayici"]);
    }

    #[test]
    fn telegram_acik_ayarlarla_bile_disari_bir_sey_gitmez() {
        // Ayarlarda Telegram açık olsa da replay Telegram kanalı kurmaz; alarmlar yalnızca sonuçta.
        let mut ayarlar = Ayarlar::default();
        ayarlar.telegram.aktif = true;
        ayarlar.telegram.chat_id = "123".into();
        let sonuc = tekrar_oynat(ornek_log().as_bytes(), &ayarlar).unwrap();
        assert_eq!((sonuc.satir, sonuc.gecerli, sonuc.bozuk), (8, 7, 1));
        let turler = sonuc.tur_sayilari();
        assert_eq!(turler.get("brute_force"), Some(&1));
        assert_eq!(turler.get("xss"), Some(&1));
    }

    #[test]
    fn ozet_tekrarlanabilir() {
        let a = tekrar_oynat(ornek_log().as_bytes(), &Ayarlar::default())
            .unwrap()
            .ozet_json("x.log");
        let b = tekrar_oynat(ornek_log().as_bytes(), &Ayarlar::default())
            .unwrap()
            .ozet_json("x.log");
        assert_eq!(a, b);
        assert!(a.contains("\"brute_force\": 1"));
    }
}
