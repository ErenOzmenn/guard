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
}

/// Her dedektörün uyması gereken sözleşme.
/// main.rs farklı dedektörleri tek bir listede tutup aynı şekilde çağırabilsin diye.
pub trait Dedektor {
    /// Kayıtları ve logları okurken kullanılacak kısa ad.
    fn ad(&self) -> &'static str;

    /// Bir kaydı işler; şüpheli bir durum varsa alarm döner.
    /// `&mut self`: dedektör kendi iç durumunu (sayaçlar vb.) güncelleyebilir.
    fn isle(&mut self, kayit: &LogKaydi) -> Option<Alarm>;
}
