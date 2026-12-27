// Dedektörlerin ortak tipleri ve arayüzü.

pub mod bruteforce;
pub mod hesap;
pub mod hesap_giris;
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
    /// Zengin alarm alanları (8.5). Dedektör yalnızca bildiklerini doldurur (çoğunlukla toplu alarmlarda
    /// dayanak listesi); seviye, kural, teknik, varlıklar ve tetikleyen olay işleyicide tamamlanır.
    pub ek: AlarmEki,
}

/// Alarm seviyesi.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Seviye {
    Bilgi,
    Dusuk,
    Orta,
    Yuksek,
    Kritik,
}

impl Seviye {
    pub fn ad(&self) -> &'static str {
        match self {
            Seviye::Bilgi => "bilgi",
            Seviye::Dusuk => "dusuk",
            Seviye::Orta => "orta",
            Seviye::Yuksek => "yuksek",
            Seviye::Kritik => "kritik",
        }
    }

    /// Sigma `level` alanından (informational, low, medium, high, critical).
    pub fn sigmadan(level: &str) -> Option<Seviye> {
        Some(match level.to_ascii_lowercase().as_str() {
            "informational" => Seviye::Bilgi,
            "low" => Seviye::Dusuk,
            "medium" => Seviye::Orta,
            "high" => Seviye::Yuksek,
            "critical" => Seviye::Kritik,
            _ => return None,
        })
    }
}

/// Toplu alarmda saklanan en çok dayanak olay (tetikleyen dahil; toplam ayrıca sayılır).
pub const MAKS_DAYANAK: usize = 50;
/// Alarmda saklanan en çok ilgili IP (en yeniler).
pub const MAKS_ILGILI_IP: usize = 20;

/// Zengin alarm alanları (tasarım: docs/tasarim-olay-semasi.md D5).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct AlarmEki {
    /// `None`: işleyici tür tablosundan atar.
    pub seviye: Option<Seviye>,
    /// Kural kimliği; `None`: `guard:<tür>`.
    pub kural: Option<String>,
    /// ATT&CK teknik kimliği; `None`: işleyici tür tablosundan atar (karşılığı yoksa boş kalır).
    pub teknik: Option<String>,
    /// Hesap varlığı (uygulama, kullanıcı); `None`: tetikleyen olaydan.
    pub hesap: Option<(String, String)>,
    pub makine: Option<String>,
    /// Alarmın kendi IP'si dışında ilgili IP'ler (ör. başarısız denemelerin geldiği); korelasyon kullanır.
    pub ipler: Vec<String>,
    /// Dayanak olaylar. İşleyici tetikleyen olayı başa ekler; en çok `MAKS_DAYANAK`.
    pub dayanak: Vec<crate::olay_kaydi::OlayKimligi>,
    /// Penceredeki toplam olay (toplu alarmda dayanak listesinden büyük olabilir).
    pub dayanak_toplam: u64,
    /// `SHA-256(kural ‖ tetikleyen olay)` ilk 16 bayt (tekrar anahtarı); tetikleyen olay yoksa `None`.
    pub parmak_izi: Option<u128>,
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

/// Penceredeki olay kimliklerinden dayanak listesi (8.5): kimliği bilinenlerin en yeni `MAKS_DAYANAK` tanesi,
/// eskiden yeniye. Kimliksiz girişler (konumsuz yol: testler, `--acikla`) atlanır.
pub(crate) fn son_kimlikler(
    kimlikler: impl DoubleEndedIterator<Item = Option<crate::olay_kaydi::OlayKimligi>>,
) -> Vec<crate::olay_kaydi::OlayKimligi> {
    let mut v: Vec<_> = kimlikler.rev().flatten().take(MAKS_DAYANAK).collect();
    v.reverse();
    v
}

/// En yeni `MAKS_ILGILI_IP` farklı IP. IP alanı log'dan gelir: IP olarak çözülemeyen değer alınmaz.
pub(crate) fn ilgili_ipler<'a>(ipler: impl DoubleEndedIterator<Item = &'a str>) -> Vec<String> {
    let mut v: Vec<String> = Vec::new();
    for ip in ipler.rev().filter(|ip| ip.trim().parse::<IpAddr>().is_ok()) {
        if v.len() < MAKS_ILGILI_IP && !v.iter().any(|x| x == ip) {
            v.push(ip.to_string());
        }
    }
    v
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

    /// Kalıcı olay kimliğiyle (8.5): toplu dedektörler penceredeki olayların kimliklerini tutup alarma dayanak
    /// olarak ekler. Varsayılan: kimliği kullanmaz (tek olaylık alarmda tetikleyeni işleyici ekler).
    fn isle_kimlikli(&mut self, kayit: &LogKaydi, _kimlik: crate::olay_kaydi::OlayKimligi) -> Option<Alarm> {
        self.isle(kayit)
    }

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
