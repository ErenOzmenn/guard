// Dedektörlerin ortak tipleri ve arayüzü.

pub mod bruteforce;
pub mod hesap;
pub mod id_tarama;
pub mod injection;
pub mod oturum;
pub mod populasyon;
pub mod sigma;
pub mod tarama;

use crate::parser::LogKaydi;
use chrono::{DateTime, FixedOffset};
use std::net::{IpAddr, Ipv6Addr};

/// Bir dedektörün ürettiği alarm.
#[derive(Debug, Clone, PartialEq)]
pub struct Alarm {
    pub tur: &'static str,
    pub ip: String,
    pub zaman: DateTime<FixedOffset>,
    pub aciklama: String,
    /// "Neden bu alarm": eşleşen kural, sayılar, eşikler, zamanlar. Ekranda (replay, --acikla) ve
    /// panelin canlı akışında gösterilir. Olay veritabanında zincir DIŞI `alarm_kanitlari` tablosuna da
    /// yazılır (7.9): hash zincirinin kayıt biçimi değişmez, kanıt zincirle korunmaz (yalnızca tetikleyici).
    pub kanit: Vec<String>,
}

/// Sayaçlarda kullanılan kaynak anahtarı.
///
/// - IPv4: olduğu gibi.
/// - IPv6: /64 öneki ("2001:db8:1:2::/64"). Bir ev/abone genelde tek /64 alır ve içinde istediği kadar
///   adres üretebilir (gizlilik adresleri, saldırgan rotasyonu); tek tek adres saymak bu yüzden anlamsız.
/// - IPv4-mapped IPv6 (::ffff:192.0.2.1): IPv4'e çevrilir.
/// - IP olarak çözülemeyen değer (bozuk log, "-"): olduğu gibi döner; panik yok.
pub fn ip_anahtari(ip: &str) -> String {
    match ip.trim().parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => v4.to_string(),
        Ok(IpAddr::V6(v6)) => match v6.to_ipv4_mapped() {
            Some(v4) => v4.to_string(),
            None => format!("{}/64", Ipv6Addr::from(u128::from(v6) & !(u128::MAX >> 64))),
        },
        Err(_) => ip.to_string(),
    }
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

    /// Tespit edilen katman (varsayılan L7: HTTP/uygulama).
    fn katman(&self) -> crate::olay::Katman {
        crate::olay::Katman::L7
    }
}

#[cfg(test)]
mod testler {
    use super::*;

    #[test]
    fn ip_anahtari_gruplama() {
        assert_eq!(ip_anahtari("192.0.2.7"), "192.0.2.7");
        // Aynı /64'teki farklı adresler tek kaynak.
        assert_eq!(ip_anahtari("2001:db8:1:2::1"), "2001:db8:1:2::/64");
        assert_eq!(ip_anahtari("2001:db8:1:2:aaaa:bbbb:cccc:dddd"), "2001:db8:1:2::/64");
        // Farklı /64 ayrı.
        assert_eq!(ip_anahtari("2001:db8:1:3::1"), "2001:db8:1:3::/64");
        // Yazım farkı aynı anahtar (büyük harf, sıfırlar).
        assert_eq!(
            ip_anahtari("2001:0DB8:0001:0002:0000:0000:0000:0001"),
            "2001:db8:1:2::/64"
        );
        assert_eq!(ip_anahtari("::ffff:198.51.100.4"), "198.51.100.4");
        // Geçersiz değerler panik yapmaz.
        for kotu in ["-", "", "2001:db8::g", "999.1.1.1", "203.0.113.5\u{1b}[2J"] {
            assert_eq!(ip_anahtari(kotu), kotu.trim());
        }
    }
}
