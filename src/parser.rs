// Parça 2: Tek bir nginx "combined" log satırını `LogKaydi` struct'ına çevirir.
//
// Combined format:
// IP - kullanici [zaman] "METOT YOL PROTOKOL" durum boyut "referer" "user-agent"

use chrono::{DateTime, FixedOffset};
use regex::Regex;
use std::fmt;

/// nginx zaman biçimi: 27/Nov/2026:03:14:01 +0300
const ZAMAN_BICIMI: &str = "%d/%b/%Y:%H:%M:%S %z";

/// Bir log satırından çıkardığımız alanlar.
#[derive(Debug, Clone, PartialEq)]
pub struct LogKaydi {
    pub ip: String,
    pub zaman: DateTime<FixedOffset>, // saat dilimi bilgisini koruyan tarih
    pub metot: String,
    pub yol: String,
    pub durum: u16,
    pub user_agent: String,
}

/// Bir satır parse edilemediğinde dönen hata türleri.
#[derive(Debug, PartialEq)]
pub enum ParseHatasi {
    /// Satır combined formatına hiç uymuyor.
    FormatUyusmuyor,
    /// Durum kodu sayıya çevrilemedi (içinde ham değeri taşır).
    GecersizDurumKodu(String),
    /// Zaman alanı tarihe çevrilemedi.
    GecersizZaman(String),
}

impl fmt::Display for ParseHatasi {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            ParseHatasi::FormatUyusmuyor => write!(f, "satır combined log formatına uymuyor"),
            ParseHatasi::GecersizDurumKodu(deger) => write!(f, "geçersiz durum kodu: {deger}"),
            ParseHatasi::GecersizZaman(deger) => write!(f, "geçersiz zaman: {deger}"),
        }
    }
}

/// Regex'i bir kez derleyip saklayan ayrıştırıcı.
pub struct Parser {
    desen: Regex,
}

impl Parser {
    pub fn new() -> Parser {
        let desen = Regex::new(
            r#"^(?P<ip>\S+) \S+ \S+ \[(?P<zaman>[^\]]+)\] "(?P<metot>\S+) (?P<yol>\S+) [^"]*" (?P<durum>\d{3}) \S+ "[^"]*" "(?P<ua>[^"]*)"$"#,
        )
        // Desen bizim yazdığımız sabit bir metin, kullanıcı girdisi değil.
        // Hatalıysa bu bir programcı hatasıdır; program başlarken hemen fark edilmeli.
        .expect("log regex deseni geçersiz");

        Parser { desen }
    }

    /// Tek bir satırı ayrıştırır. Güvenilmez girdi: hata durumunda panik yok, `Err` döner.
    pub fn parse(&self, satir: &str) -> Result<LogKaydi, ParseHatasi> {
        let yakalanan = match self.desen.captures(satir) {
            Some(y) => y,
            None => return Err(ParseHatasi::FormatUyusmuyor),
        };

        let durum_metni = &yakalanan["durum"];
        let durum: u16 = durum_metni
            .parse()
            .map_err(|_| ParseHatasi::GecersizDurumKodu(durum_metni.to_string()))?;

        let zaman_metni = &yakalanan["zaman"];
        let zaman = DateTime::parse_from_str(zaman_metni, ZAMAN_BICIMI)
            .map_err(|_| ParseHatasi::GecersizZaman(zaman_metni.to_string()))?;

        Ok(LogKaydi {
            ip: yakalanan["ip"].to_string(),
            zaman,
            metot: yakalanan["metot"].to_string(),
            yol: yakalanan["yol"].to_string(),
            durum,
            user_agent: yakalanan["ua"].to_string(),
        })
    }
}

#[cfg(test)]
mod testler {
    use super::*;

    #[test]
    fn gecerli_satir_parse_edilir() {
        let parser = Parser::new();
        let satir = r#"203.0.113.45 - - [27/Nov/2026:03:14:01 +0300] "POST /api/login HTTP/1.1" 401 52 "-" "python-requests/2.31.0""#;

        let kayit = parser.parse(satir).expect("geçerli satır parse edilmeliydi");

        assert_eq!(kayit.ip, "203.0.113.45");
        assert_eq!(kayit.zaman.to_rfc3339(), "2026-11-27T03:14:01+03:00");
        assert_eq!(kayit.metot, "POST");
        assert_eq!(kayit.yol, "/api/login");
        assert_eq!(kayit.durum, 401);
        assert_eq!(kayit.user_agent, "python-requests/2.31.0");
    }

    #[test]
    fn bozuk_satir_hata_doner() {
        let parser = Parser::new();
        let sonuc = parser.parse("bu satir bozuk, nginx formatina uymuyor");
        assert_eq!(sonuc, Err(ParseHatasi::FormatUyusmuyor));
    }

    #[test]
    fn gecersiz_zaman_hata_doner() {
        let parser = Parser::new();
        let satir = r#"203.0.113.45 - - [99/Xyz/2026:03:14:01 +0300] "GET / HTTP/1.1" 200 52 "-" "test""#;
        assert_eq!(
            parser.parse(satir),
            Err(ParseHatasi::GecersizZaman(String::from("99/Xyz/2026:03:14:01 +0300")))
        );
    }

    #[test]
    fn bos_satir_hata_doner() {
        let parser = Parser::new();
        assert_eq!(parser.parse(""), Err(ParseHatasi::FormatUyusmuyor));
    }
}
