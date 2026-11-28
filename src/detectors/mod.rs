// Dedektörlerin ortak tipleri ve arayüzü.

pub mod bruteforce;
pub mod hesap;
pub mod injection;
pub mod populasyon;
pub mod tarama;

use crate::parser::LogKaydi;
use chrono::{DateTime, FixedOffset};

/// Bir dedektörün ürettiği alarm.
#[derive(Debug, Clone, PartialEq)]
pub struct Alarm {
    pub tur: &'static str,
    pub ip: String,
    pub zaman: DateTime<FixedOffset>,
    pub aciklama: String,
    /// "Neden bu alarm": eşleşen kural, sayılar, eşikler, zamanlar. Ekranda (replay, --acikla) ve
    /// panelin canlı akışında gösterilir. Denetim kaydına YAZILMAZ: hash zincirinin kayıt biçimi
    /// değişmesin; kalıcı özet `aciklama`dadır.
    pub kanit: Vec<String>,
}

/// Kanıt için zaman listesi: "10:00:01, 10:00:03, ..." (en fazla son 10).
pub(crate) fn zaman_listesi<'a>(zamanlar: impl DoubleEndedIterator<Item = &'a DateTime<FixedOffset>>) -> String {
    let mut son: Vec<String> = zamanlar
        .rev()
        .take(10)
        .map(|z| z.format("%H:%M:%S").to_string())
        .collect();
    son.reverse();
    son.join(", ")
}

/// Her dedektörün uyması gereken sözleşme.
/// main.rs farklı dedektörleri tek bir listede tutup aynı şekilde çağırabilsin diye.
pub trait Dedektor {
    /// Kayıtları ve logları okurken kullanılacak kısa ad.
    fn ad(&self) -> &'static str;

    /// Bir kaydı işler; şüpheli bir durum varsa alarm döner.
    /// `&mut self`: dedektör kendi iç durumunu (sayaçlar vb.) güncelleyebilir.
    fn isle(&mut self, kayit: &LogKaydi) -> Option<Alarm>;

    /// `--acikla` için: bu kayıt işlenmeden ÖNCE dedektörün onu nasıl değerlendireceği
    /// (hangi kural, şu anki sayaç, eşik). Durumu değiştirmez.
    fn acikla(&self, _kayit: &LogKaydi) -> Vec<String> {
        Vec::new()
    }
}
