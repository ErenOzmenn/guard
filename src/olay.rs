//! Ortak olay tipi, olay kaynakları ve olay dedektörleri (Faz 4.1; tasarım: docs/tasarim-olay.md).
//!
//! Log satırı, site veritabanı olayı ve (4.2) TLS gözlemi aynı işleyiciden geçer: beyaz liste, sayaçlar,
//! ayar uygulama ve kanallar tek yerde. Eski log dedektörleri (`Dedektor`) adaptörle olduğu gibi çalışır.

use crate::detectors::{Alarm, Dedektor};
use crate::parser::LogKaydi;
use crate::site_db::HesapOlayi;
use crate::tls::TlsGozlemi;
use chrono::{DateTime, FixedOffset};

/// Olayın geldiği OSI katmanı (raporlama ve tespit kataloğu için).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Katman {
    /// Oturum (ör. oturum ele geçirme; sinyal HTTP logundan okunur).
    L5,
    /// Sunum (TLS, sertifikalar).
    L6,
    /// Uygulama (HTTP, site olayları).
    L7,
}

impl Katman {
    pub fn ad(&self) -> &'static str {
        match self {
            Katman::L5 => "L5",
            Katman::L6 => "L6",
            Katman::L7 => "L7",
        }
    }
}

/// Bir gözlem. Referans taşır: olay kopyalanmadan bütün dedektörlere verilir.
#[derive(Debug, Clone, Copy)]
pub enum Olay<'a> {
    /// HTTP erişim logu satırı.
    Log(&'a LogKaydi),
    /// Site veritabanından uygulama olayı (giriş, şifre değişikliği, işlem).
    Hesap(&'a HesapOlayi),
    /// TLS el sıkışması ve sertifika gözlemi (Faz 4.2).
    Tls(&'a TlsGozlemi),
    /// JSON-lines uygulama olayı (8.8). Mevcut dedektörler görmezden gelir; ortak alanlar `isle_kayit` ile gelir.
    Json(&'a crate::olay_kaydi::JsonGovde),
}

impl Olay<'_> {
    pub fn katman(&self) -> Katman {
        match self {
            Olay::Log(_) | Olay::Hesap(_) | Olay::Json(_) => Katman::L7,
            Olay::Tls(_) => Katman::L6,
        }
    }

    pub fn zaman(&self) -> DateTime<FixedOffset> {
        match self {
            Olay::Log(k) => k.zaman,
            Olay::Hesap(h) => h.zaman(),
            Olay::Tls(g) => g.zaman,
            Olay::Json(j) => j.zaman,
        }
    }

    pub fn tur_adi(&self) -> &'static str {
        match self {
            Olay::Log(_) => "log",
            Olay::Hesap(_) => "hesap",
            Olay::Tls(_) => "tls",
            Olay::Json(_) => "json",
        }
    }
}

/// Bir kaynağın ürettiği sahipli olay (kaynak kendi belleğinden verir; işlerken `olay()` ile ödünç alınır).
/// Log satırları kaynak üzerinden değil `Isleyici::satir_isle` yolundan gelir (parse ve satır sayaçları orada).
#[derive(Debug, Clone, PartialEq)]
pub enum SahipliOlay {
    Hesap(HesapOlayi),
    Tls(TlsGozlemi),
}

impl SahipliOlay {
    #[cfg(test)]
    pub fn olay(&self) -> Olay<'_> {
        match self {
            SahipliOlay::Hesap(h) => Olay::Hesap(h),
            SahipliOlay::Tls(g) => Olay::Tls(g),
        }
    }
}

/// Olay üreten her şey (site veritabanı, TLS denetçisi; ileride dosya bütünlüğü...).
/// Yeni bir kaynak eklemek için yalnızca bunu uygulamak yeter; işleyici gerisini yapar.
pub trait Kaynak {
    fn ad(&self) -> &'static str;
    /// Son okumadan beri oluşan olaylar. Hata kaynağı durdurmaz; çağıran bir sonraki turda yeniden dener.
    /// Her olay kaynak içindeki konumuyla (kalıcı olay kimliği bundan türetilir, 8.2).
    fn oku(&mut self) -> Result<Vec<crate::olay_kaydi::KaynakOlayi>, String>;
}

/// Olay işleyen dedektör. Metot adları `Dedektor`'dan farklı: iki trait'i birden uygulayan tiplerde
/// çağrı belirsizliği olmasın.
pub trait OlayDedektoru {
    fn dedektor_adi(&self) -> &'static str;
    /// Dedektörün tespit ettiği katman (olayın katmanından farklı olabilir: oturum ele geçirme L5'tir ama
    /// sinyali L7 logundan okur).
    fn katman(&self) -> Katman {
        Katman::L7
    }
    fn isle_olay(&mut self, olay: &Olay) -> Option<Alarm>;
    /// Ortak olay kaydıyla (kalıcı kimlik dahil, 8.5). Varsayılan: `isle_olay`.
    fn isle_kayit(&mut self, kayit: &crate::olay_kaydi::OlayKaydi) -> Option<Alarm> {
        self.isle_olay(&kayit.olay())
    }
    /// `--acikla` için; olay işlenmeden önceki değerlendirme.
    fn acikla_olay(&self, _olay: &Olay) -> Vec<String> {
        Vec::new()
    }
}

/// Geriye dönük uyum: her log dedektörü yalnızca log olaylarını işleyen bir olay dedektörüdür.
impl<T: Dedektor> OlayDedektoru for T {
    fn dedektor_adi(&self) -> &'static str {
        self.ad()
    }

    fn katman(&self) -> Katman {
        Dedektor::katman(self)
    }

    fn isle_olay(&mut self, olay: &Olay) -> Option<Alarm> {
        match olay {
            Olay::Log(k) => self.isle(k),
            _ => None,
        }
    }

    fn isle_kayit(&mut self, kayit: &crate::olay_kaydi::OlayKaydi) -> Option<Alarm> {
        match kayit.log() {
            Some(k) => self.isle_kimlikli(k, kayit.kimlik),
            None => None,
        }
    }

    fn acikla_olay(&self, olay: &Olay) -> Vec<String> {
        match olay {
            Olay::Log(k) => self.acikla(k),
            _ => Vec::new(),
        }
    }
}

#[cfg(test)]
mod testler {
    use super::*;
    use crate::ayarlar::Ayarlar;
    use crate::isleyici::Isleyici;
    use chrono::TimeDelta;

    fn z(dk: i64) -> DateTime<FixedOffset> {
        DateTime::parse_from_rfc3339("2026-11-29T10:00:00+03:00").unwrap() + TimeDelta::minutes(dk)
    }

    /// Örnek: başka bir sistemden (ör. bir SSO sağlayıcısının denetim kaydı) gelen giriş olaylarını
    /// okuyan yeni bir kaynak. Eklemek için YALNIZCA bu impl yazıldı: işleyici, hesap dedektörü,
    /// beyaz liste ve kanallar olduğu gibi kullanılıyor.
    struct SsoDenetimKaydi {
        bekleyen: Vec<HesapOlayi>,
    }

    impl Kaynak for SsoDenetimKaydi {
        fn ad(&self) -> &'static str {
            "sso_denetim"
        }
        fn oku(&mut self) -> Result<Vec<crate::olay_kaydi::KaynakOlayi>, String> {
            Ok(self
                .bekleyen
                .drain(..)
                .enumerate()
                .map(|(i, h)| crate::olay_kaydi::KaynakOlayi {
                    olay: SahipliOlay::Hesap(h),
                    konum: crate::olay_kaydi::Konum::satir(i as u64 + 1),
                })
                .collect())
        }
    }

    fn giris(ip: &str, basarili: bool, dk: i64) -> HesapOlayi {
        HesapOlayi::Giris {
            kullanici: "ayse".into(),
            ip: ip.into(),
            basarili,
            zaman: z(dk),
        }
    }

    fn islem(tutar: f64, dk: i64) -> HesapOlayi {
        HesapOlayi::Islem {
            kullanici: "ayse".into(),
            sembol: "THYAO".into(),
            tur: "satim".into(),
            tutar,
            zaman: z(dk),
        }
    }

    /// Hesap ele geçirme dizisi (hesap dedektörünün testindekiyle aynı).
    fn ele_gecirme(saldirgan: &str) -> Vec<HesapOlayi> {
        let mut v = vec![
            giris("192.0.2.60", true, 0),
            islem(1_000.0, 1),
            islem(1_200.0, 2),
            islem(900.0, 3),
        ];
        for dk in 100..103 {
            v.push(giris(saldirgan, false, dk));
        }
        v.push(giris(saldirgan, true, 103));
        v.push(HesapOlayi::SifreDegisikligi {
            kullanici: "ayse".into(),
            ip: saldirgan.into(),
            zaman: z(104),
        });
        v.push(islem(50_000.0, 106));
        v
    }

    fn hesap_alarmi(i: &Isleyici) -> u64 {
        i.durum
            .alarm_sayilari
            .lock()
            .map(|m| m.get("hesap_riski").copied().unwrap_or(0))
            .unwrap_or(0)
    }

    #[test]
    fn yeni_kaynak_yalnizca_kaynak_yazarak_eklenir() {
        let mut i = Isleyici::new(&Ayarlar::default(), Vec::new());
        let mut kaynak = SsoDenetimKaydi {
            bekleyen: ele_gecirme("203.0.113.77"),
        };
        let islenen = i.kaynaktan_isle(&mut kaynak, false).unwrap();
        assert_eq!(islenen, 10);
        assert_eq!(hesap_alarmi(&i), 1, "hesap dedektörü yeni kaynağın olaylarını işledi");
    }

    #[test]
    fn sessiz_ogrenme_alarm_gondermez() {
        let mut i = Isleyici::new(&Ayarlar::default(), Vec::new());
        let mut kaynak = SsoDenetimKaydi {
            bekleyen: ele_gecirme("203.0.113.77"),
        };
        i.kaynaktan_isle(&mut kaynak, true).unwrap();
        assert_eq!(hesap_alarmi(&i), 0);
    }

    #[test]
    fn beyaz_listedeki_ip_icin_hesap_alarmi_gonderilmez_ama_sayilir() {
        let mut ayarlar = Ayarlar::default();
        ayarlar.beyaz_liste.ipler = vec![String::from("192.0.2.50")];
        let mut i = Isleyici::new(&ayarlar, Vec::new());
        i.kaynaktan_isle(
            &mut SsoDenetimKaydi {
                bekleyen: ele_gecirme("192.0.2.50"),
            },
            false,
        )
        .unwrap();
        assert_eq!(hesap_alarmi(&i), 0);
        assert_eq!(
            i.durum.beyaz_liste.lock().unwrap().get("ip 192.0.2.50 (hesap_riski)"),
            Some(&1)
        );
    }

    #[test]
    fn olay_ozellikleri() {
        let h = giris("192.0.2.1", true, 5);
        let o = SahipliOlay::Hesap(h);
        assert_eq!(o.olay().tur_adi(), "hesap");
        assert_eq!(o.olay().katman(), Katman::L7);
        assert_eq!(o.olay().zaman(), z(5));
    }
}
