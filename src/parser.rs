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
    /// Oturum kimliğinin özeti (16 hex), log satırında `"oturum=<özet>"` ek alanı varsa.
    /// Ham oturum kimliği hiçbir zaman logda olmamalı; guard yalnızca özeti görür.
    pub oturum: Option<String>,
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
            // Sondaki isteğe bağlı alan: `"oturum=<16 hex>"` ya da `"-"` (nginx özel log_format).
            r#"^(?P<ip>\S+) \S+ \S+ \[(?P<zaman>[^\]]+)\] "(?P<metot>\S+) (?P<yol>\S+) [^"]*" (?P<durum>\d{3}) \S+ "[^"]*" "(?P<ua>[^"]*)"(?: "(?P<ek>[^"]*)")?$"#,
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
            oturum: yakalanan.name("ek").and_then(|ek| oturum_ozeti(ek.as_str())),
        })
    }
}

/// `oturum=<tam 16 küçük/büyük hex>` → özet (küçük harf). Başka her şey yok sayılır.
fn oturum_ozeti(ek: &str) -> Option<String> {
    let ozet = ek.strip_prefix("oturum=")?;
    (ozet.len() == 16 && ozet.chars().all(|c| c.is_ascii_hexdigit())).then(|| ozet.to_ascii_lowercase())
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
    fn oturum_ozeti_alani_istege_bagli() {
        let parser = Parser::new();
        let temel = r#"198.51.100.7 - - [28/Nov/2026:10:00:00 +0300] "GET /portfoy HTTP/1.1" 200 10 "-" "Mozilla/5.0""#;
        assert_eq!(parser.parse(temel).unwrap().oturum, None);
        let ozetli = format!("{temel} \"oturum=0123456789abcdef\"");
        assert_eq!(
            parser.parse(&ozetli).unwrap().oturum.as_deref(),
            Some("0123456789abcdef")
        );
        let yok = format!("{temel} \"-\"");
        assert_eq!(parser.parse(&yok).unwrap().oturum, None);
        // Beklenmeyen biçim satırı bozmaz, yalnızca oturum bilgisi yok sayılır.
        for garip in ["oturum=XYZ", "oturum=0123", "baska=deger", "oturum=0123456789abcdef0"] {
            let s = format!("{temel} \"{garip}\"");
            assert_eq!(parser.parse(&s).unwrap().oturum, None, "{garip}");
        }
    }

    #[test]
    fn bos_satir_hata_doner() {
        let parser = Parser::new();
        assert_eq!(parser.parse(""), Err(ParseHatasi::FormatUyusmuyor));
    }
}
