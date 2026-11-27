// Dedektörlerin ortak tipleri.

pub mod bruteforce;

use chrono::{DateTime, FixedOffset};

/// Bir dedektörün ürettiği alarm.
#[derive(Debug, Clone, PartialEq)]
pub struct Alarm {
    pub tur: &'static str,
    pub ip: String,
    pub zaman: DateTime<FixedOffset>,
    pub aciklama: String,
}
