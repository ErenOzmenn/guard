// Injection dedektörü: istek yolunda SQL injection ve XSS kalıpları arar.
//
// Saldırganlar kalıpları URL kodlamasıyla gizler (' -> %27, < -> %3C).
// Bu yüzden önce yolu çözer, küçük harfe çevirir, sonra kuralları uygularız.

use super::{Alarm, Dedektor};
use crate::maske::{parca_maskele, yol_ozeti};
use crate::parser::LogKaydi;
use regex::Regex;

/// Alarm açıklamasında gösterilecek en fazla karakter sayısı.
const OZET_UZUNLUGU: usize = 120;

/// Tek bir tespit kuralı.
struct Kural {
    tur: &'static str,
    ad: &'static str,
    desen: Regex,
}

pub struct InjectionDedektoru {
    kurallar: Vec<Kural>,
}

impl InjectionDedektoru {
    /// `sql` / `xss`: hangi kural gruplarının açık olacağı (panel ayarlarından).
    pub fn new(sql: bool, xss: bool) -> Self {
        // (tür, kural adı, desen). Desenler küçük harfe çevrilmiş metne uygulanır.
        let tanimlar: [(&'static str, &'static str, &str); 9] = [
            ("sql_injection", "tirnak + OR karsilastirmasi", r"'\s*or\s*'?\w*'?\s*="),
            ("sql_injection", "UNION SELECT", r"union(\s+all)?\s+select"),
            (
                "sql_injection",
                "zincirleme komut",
                r";\s*(drop|delete|insert|update|truncate)\s",
            ),
            (
                "sql_injection",
                "zaman tabanli (sleep/benchmark)",
                r"(sleep|benchmark|pg_sleep)\s*\(",
            ),
            ("sql_injection", "sema kesfi", r"information_schema"),
            ("xss", "script etiketi", r"<\s*script"),
            ("xss", "javascript: adresi", r"javascript\s*:"),
            (
                "xss",
                "olay ozelligi (onerror vb.)",
                r"\bon(error|load|click|mouseover|focus)\s*=",
            ),
            ("xss", "iframe etiketi", r"<\s*iframe"),
        ];

        let kurallar = tanimlar
            .iter()
            .filter(|(tur, _, _)| (*tur == "sql_injection" && sql) || (*tur == "xss" && xss))
            .map(|(tur, ad, desen)| Kural {
                tur,
                ad,
                // Sabit desenler: hatalıysa programcı hatası, başlangıçta çöksün.
                desen: Regex::new(desen).expect("injection deseni geçersiz"),
            })
            .collect();

        InjectionDedektoru { kurallar }
    }
}

impl Dedektor for InjectionDedektoru {
    fn ad(&self) -> &'static str {
        "injection"
    }

    fn isle(&mut self, kayit: &LogKaydi) -> Option<Alarm> {
        // İki kez çöz: %2527 gibi çift kodlanmış saldırıları da yakalamak için.
        let cozulmus = url_coz(&url_coz(&kayit.yol)).to_lowercase();

        for kural in &self.kurallar {
            if let Some(eslesen) = kural.desen.find(&cozulmus) {
                // Tespit özgün (çözülmüş) yolda; metne yalnızca maskelenmiş yol ve kısa eşleşen parça girer.
                // Sorgu değerleri maskelendiği için saldırı kalıbı açıklamada eşleşen parçayla görünür.
                let parca = guvenli_ozet(&parca_maskele(eslesen.as_str()));
                return Some(Alarm {
                    tur: kural.tur,
                    ip: kayit.ip.clone(),
                    zaman: kayit.zaman,
                    aciklama: format!(
                        "{} | {} {} | eşleşen: \"{parca}\"",
                        kural.ad,
                        kayit.metot,
                        yol_ozeti(&cozulmus)
                    ),
                    ek: crate::detectors::AlarmEki::default(),
                    kanit: vec![
                        format!("kural: {} (desen `{}`)", kural.ad, kural.desen.as_str()),
                        format!("eşleşen parça: \"{parca}\""),
                        format!(
                            "yol iki kez URL-çözülüp küçük harfe çevrildi (değerler maskeli): {}",
                            yol_ozeti(&cozulmus)
                        ),
                    ],
                });
            }
        }
        None
    }

    fn acikla(&self, kayit: &LogKaydi) -> Vec<String> {
        let cozulmus = url_coz(&url_coz(&kayit.yol)).to_lowercase();
        let mut v = vec![format!("çözülmüş yol: {}", yol_ozeti(&cozulmus))];
        let eslesenler: Vec<&str> = self
            .kurallar
            .iter()
            .filter(|k| k.desen.is_match(&cozulmus))
            .map(|k| k.ad)
            .collect();
        if eslesenler.is_empty() {
            v.push(format!("{} kuralın hiçbiri eşleşmedi", self.kurallar.len()));
        } else {
            v.push(format!("eşleşen kurallar: {} (ilki alarm olur)", eslesenler.join(", ")));
        }
        v
    }
}

/// Yüzde kodlamasını (%27 gibi) çözer, `+` işaretini boşluğa çevirir.
/// Geçersiz kodlamaları (%ZZ) olduğu gibi bırakır; asla panik yapmaz.
pub(crate) fn url_coz(girdi: &str) -> String {
    let baytlar = girdi.as_bytes();
    let mut cikti: Vec<u8> = Vec::with_capacity(baytlar.len());
    let mut i = 0;

    while i < baytlar.len() {
        match baytlar[i] {
            b'%' => {
                let yuksek = baytlar.get(i + 1).and_then(|b| hex_deger(*b));
                let dusuk = baytlar.get(i + 2).and_then(|b| hex_deger(*b));
                if let (Some(y), Some(d)) = (yuksek, dusuk) {
                    cikti.push(y * 16 + d);
                    i += 3;
                    continue;
                }
                cikti.push(b'%');
            }
            b'+' => cikti.push(b' '),
            diger => cikti.push(diger),
        }
        i += 1;
    }

    // Çözülen baytlar geçerli UTF-8 olmayabilir; bozuk kısımlar � ile değiştirilir.
    String::from_utf8_lossy(&cikti).into_owned()
}

/// Tek bir onaltılık (hex) karakteri sayıya çevirir: b'a' -> 10.
fn hex_deger(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Saldırganın kontrol ettiği metni alarmda göstermeden önce zararsızlaştırır:
/// kontrol karakterlerini (terminal kaçış kodları dahil) görünür hale getirir ve kısaltır.
pub(crate) fn guvenli_ozet(metin: &str) -> String {
    let mut ozet = String::new();
    for (sayac, karakter) in metin.chars().enumerate() {
        if sayac >= OZET_UZUNLUGU {
            ozet.push_str("...");
            break;
        }
        if karakter.is_control() {
            ozet.push_str(&karakter.escape_default().to_string());
        } else {
            ozet.push(karakter);
        }
    }
    ozet
}

#[cfg(test)]
mod testler {
    use super::*;
    use chrono::DateTime;

    fn kayit(yol: &str) -> LogKaydi {
        LogKaydi {
            ip: String::from("198.51.100.77"),
            zaman: DateTime::parse_from_rfc3339("2026-11-27T06:11:40+03:00").unwrap(),
            metot: String::from("GET"),
            yol: yol.to_string(),
            durum: 200,
            user_agent: String::from("test"),
            oturum: None,
        }
    }

    fn tur(yol: &str) -> Option<&'static str> {
        InjectionDedektoru::new(true, true).isle(&kayit(yol)).map(|a| a.tur)
    }

    #[test]
    fn kapali_kural_grubu_alarm_vermez() {
        let mut sadece_xss = InjectionDedektoru::new(false, true);
        assert!(sadece_xss.isle(&kayit("/islemler?id=1+UNION+SELECT+1")).is_none());
        assert!(sadece_xss.isle(&kayit("/ara?q=%3Cscript%3E")).is_some());
    }

    #[test]
    fn url_kodlu_or_saldirisi_yakalanir() {
        assert_eq!(tur("/islemler?id=1%27%20OR%20%271%27=%271"), Some("sql_injection"));
    }

    #[test]
    fn union_select_yakalanir() {
        assert_eq!(
            tur("/islemler?id=1+UNION+SELECT+password+FROM+users"),
            Some("sql_injection")
        );
    }

    #[test]
    fn cift_kodlanmis_saldiri_yakalanir() {
        // %2527 -> %27 -> '
        assert_eq!(tur("/islemler?id=1%2527%2520or%25201=1"), Some("sql_injection"));
    }

    #[test]
    fn script_etiketi_yakalanir() {
        assert_eq!(tur("/ara?q=%3Cscript%3Ealert(1)%3C/script%3E"), Some("xss"));
    }

    #[test]
    fn onerror_yakalanir() {
        assert_eq!(tur("/ara?q=%3Cimg%20src=x%20onerror=alert(1)%3E"), Some("xss"));
    }

    #[test]
    fn normal_istekler_temiz() {
        assert_eq!(tur("/"), None);
        assert_eq!(tur("/islemler?sayfa=2"), None);
        assert_eq!(tur("/analiz/hisse/THYAO"), None);
        // "union" ve "select" tek başına zararsız kelimelerdir.
        assert_eq!(tur("/ara?q=european+union"), None);
        assert_eq!(tur("/ayarlar?select=tema"), None);
    }

    #[test]
    fn url_coz_gecersiz_kodlamada_panik_yapmaz() {
        assert_eq!(url_coz("%"), "%");
        assert_eq!(url_coz("%Z"), "%Z");
        assert_eq!(url_coz("abc%2"), "abc%2");
        assert_eq!(url_coz("%41%42"), "AB");
    }

    #[test]
    fn guvenli_ozet_kontrol_karakterlerini_kacar_ve_kisaltir() {
        assert_eq!(guvenli_ozet("a\u{1b}[31mb"), "a\\u{1b}[31mb");
        let uzun = "x".repeat(200);
        assert_eq!(guvenli_ozet(&uzun).len(), OZET_UZUNLUGU + 3);
    }
}
