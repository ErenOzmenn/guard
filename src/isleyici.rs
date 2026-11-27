// Bir log satırının baştan sona yolculuğu:
// satır -> parser -> her dedektör -> (alarm varsa) her kanal.
// Hem tek seferlik taramada hem canlı takipte aynı işleyici kullanılır.
// Site veritabanından gelen hesap alarmları da aynı kanallardan geçer.

use crate::alert::AlarmKanali;
use crate::detectors::{Alarm, Dedektor};
use crate::parser::{LogKaydi, Parser};

pub struct Isleyici {
    parser: Parser,
    dedektorler: Vec<Box<dyn Dedektor>>,
    kanallar: Vec<Box<dyn AlarmKanali>>,
    /// Her dedektörün ürettiği alarm sayısı (dedektorler ile aynı sırada).
    alarm_sayilari: Vec<usize>,
    hesap_alarm_sayisi: usize,
    pub gecerli: usize,
    pub bozuk: usize,
}

impl Isleyici {
    pub fn new(dedektorler: Vec<Box<dyn Dedektor>>, kanallar: Vec<Box<dyn AlarmKanali>>) -> Self {
        let alarm_sayilari = vec![0; dedektorler.len()];
        Isleyici {
            parser: Parser::new(),
            dedektorler,
            kanallar,
            alarm_sayilari,
            hesap_alarm_sayisi: 0,
            gecerli: 0,
            bozuk: 0,
        }
    }

    /// Satırı parse edip dedektörlerden geçirir.
    /// Geçerliyse kaydı geri verir (çağıran istatistik için saklamak isteyebilir).
    pub fn satir_isle(&mut self, satir: &str) -> Option<LogKaydi> {
        if satir.is_empty() {
            return None;
        }

        let kayit = match self.parser.parse(satir) {
            Ok(kayit) => kayit,
            Err(hata) => {
                self.bozuk += 1;
                eprintln!("Uyarı: satır atlandı: {hata}");
                return None;
            }
        };
        self.gecerli += 1;

        for (sira, dedektor) in self.dedektorler.iter_mut().enumerate() {
            if let Some(alarm) = dedektor.isle(&kayit) {
                self.alarm_sayilari[sira] += 1;
                kanallara_gonder(&mut self.kanallar, &alarm);
            }
        }

        Some(kayit)
    }

    /// Hesap risk analizcisinden gelen alarmı kanallara gönderir.
    pub fn hesap_alarmi(&mut self, alarm: &Alarm) {
        self.hesap_alarm_sayisi += 1;
        kanallara_gonder(&mut self.kanallar, alarm);
    }

    pub fn ozet_yazdir(&self) {
        println!("\nÖzet: {} geçerli kayıt, {} bozuk satır", self.gecerli, self.bozuk);
        for (dedektor, adet) in self.dedektorler.iter().zip(&self.alarm_sayilari) {
            println!("  {:<12} {} alarm", dedektor.ad(), adet);
        }
        println!("  {:<12} {} alarm", "hesap_riski", self.hesap_alarm_sayisi);
    }
}

/// Ayrı fonksiyon (metot değil): `satir_isle` içinde `self.dedektorler` ödünç alınmışken
/// `self.kanallar`'ı ayrıca ödünç verebilmek için. Rust iki farklı alanı aynı anda ödünç
/// vermeye izin verir, ama `&mut self` alan bir metodu çağırmaya izin vermez.
fn kanallara_gonder(kanallar: &mut [Box<dyn AlarmKanali>], alarm: &Alarm) {
    for kanal in kanallar.iter_mut() {
        // Bir kanal başarısız olursa diğerleri yine denensin; program durmasın.
        if let Err(hata) = kanal.gonder(alarm) {
            eprintln!("Uyarı: alarm gönderilemedi: {hata}");
        }
    }
}
