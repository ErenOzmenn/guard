//! JSON-lines uygulama olayı kaynağı (Faz 8.8; tasarım: docs/tasarim-olay-semasi.md D2, D8).
//!
//! Bir uygulamanın kendi güvenlik logunu (her satır bir JSON nesnesi) guard'ın KODUNA dokunmadan bağlamak için:
//! eşleme dosyası alan adlarını ve değerleri ortak olay sözlüğüne çevirir. Örnek:
//!
//! ```json
//! { "uygulama": "ornek", "zaman": "ts", "eylem": "evt", "kullanici": "usr", "kaynak_ip": "src",
//!   "degerler": { "LOGIN_FAILED": "authn_login_fail", "LOGIN_OK": "authn_login_success" },
//!   "izinli": ["yontem"] }
//! ```
//!
//! - `zaman`, `eylem`, `kullanici`, `kaynak_ip`, `makine`: satırdaki alan adları (iç içe alan `a.b`).
//! - `degerler`: eylem alanının ham değeri → sözlükteki eylem. Eşlenmeyen değerli satır olay sayılmaz (sayılır).
//! - `izinli`: depoya girmesine izin verilen ek alanlar. Listede olmayan alan hiç alınmaz (K1b); sır adlı alan
//!   (password, token...) izinli yapılamaz.
//! - `zaman_bicimi`: `rfc3339` (varsayılan), `unix_s`, `unix_ms`.
//!
//! Hatalı satır programı durdurmaz: sayılır, uyarıda satırın içeriği BASILMAZ (yalnızca konum ve hata türü).

use crate::isleyici::Isleyici;
use crate::olay_kaydi::{
    eylemden_sonuc, sozluk_eylemi, DosyaParmakIzi, JsonGovde, Konum, OlayGovdesi, OlayKaydi, OlayKimligi,
};
use crate::satir::{Okunan, SatirOkuyucu};
use chrono::{DateTime, FixedOffset, TimeZone, Utc};
use serde::Deserialize;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::{self, BufReader};
use std::path::Path;

/// Eşleme dosyası en çok bu kadar bayt.
const MAKS_ESLEME_DOSYASI: u64 = 64 * 1024;
const MAKS_DEGER: usize = 200;
const MAKS_IZINLI: usize = 50;
/// Bir alan değerinden alınan en çok karakter (taşan kısım atılır).
const MAKS_ALAN: usize = 1024;

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
struct EslemeDosyasi {
    uygulama: String,
    zaman: String,
    #[serde(default)]
    zaman_bicimi: Option<String>,
    eylem: String,
    #[serde(default)]
    kullanici: Option<String>,
    #[serde(default)]
    kaynak_ip: Option<String>,
    #[serde(default)]
    makine: Option<String>,
    degerler: HashMap<String, String>,
    #[serde(default)]
    izinli: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum ZamanBicimi {
    Rfc3339,
    UnixSn,
    UnixMs,
}

/// Doğrulanmış eşleme.
#[derive(Debug, Clone, PartialEq)]
pub struct Esleme {
    pub uygulama: String,
    zaman: String,
    zaman_bicimi: ZamanBicimi,
    eylem: String,
    kullanici: Option<String>,
    kaynak_ip: Option<String>,
    makine: Option<String>,
    degerler: HashMap<String, &'static str>,
    izinli: Vec<String>,
}

/// Bir satırın çevrilmesi.
#[derive(Debug, Clone, PartialEq)]
pub enum Ceviri {
    Olay(Box<OlayKaydi>),
    /// Eylem değeri eşlemede yok: olay sayılmaz.
    Eslenmeyen,
}

/// Uygulama adı kuralı (ayarlardaki `kaynaklar.uygulama` ile aynı): olay kimliğine ve hesap varlığına girer.
pub fn uygulama_adi_gecerli(ad: &str) -> bool {
    (1..=64).contains(&ad.len())
        && ad
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '_' | '.'))
}

fn alan_adi_gecerli(ad: &str) -> bool {
    (1..=128).contains(&ad.len())
        && ad
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '@'))
}

impl Esleme {
    /// Eşleme dosyasını okur ve doğrular. Hata, dosya adı ve alanla açıklanır.
    pub fn yukle(yol: &Path) -> Result<Self, String> {
        let ad = yol.display();
        let boyut = std::fs::metadata(yol)
            .map_err(|h| format!("eşleme dosyası {ad}: {h}"))?
            .len();
        if boyut > MAKS_ESLEME_DOSYASI {
            return Err(format!("eşleme dosyası {ad}: en çok {MAKS_ESLEME_DOSYASI} bayt"));
        }
        let metin = std::fs::read_to_string(yol).map_err(|h| format!("eşleme dosyası {ad}: {h}"))?;
        Self::metinden(&metin).map_err(|h| format!("eşleme dosyası {ad}: {h}"))
    }

    pub fn metinden(metin: &str) -> Result<Self, String> {
        let d: EslemeDosyasi = serde_json::from_str(metin).map_err(|h| format!("JSON okunamadı: {h}"))?;
        if !uygulama_adi_gecerli(&d.uygulama) {
            return Err(String::from("uygulama 1-64 karakter olmalı (küçük harf, rakam, - _ .)"));
        }
        let alanlar = [
            ("zaman", Some(&d.zaman)),
            ("eylem", Some(&d.eylem)),
            ("kullanici", d.kullanici.as_ref()),
            ("kaynak_ip", d.kaynak_ip.as_ref()),
            ("makine", d.makine.as_ref()),
        ];
        for (ad, alan) in alanlar {
            if alan.is_some_and(|a| !alan_adi_gecerli(a)) {
                return Err(format!(
                    "{ad}: geçersiz alan adı (1-128 karakter; harf, rakam, _ - . @)"
                ));
            }
        }
        let zaman_bicimi = match d.zaman_bicimi.as_deref() {
            None | Some("rfc3339") => ZamanBicimi::Rfc3339,
            Some("unix_s") => ZamanBicimi::UnixSn,
            Some("unix_ms") => ZamanBicimi::UnixMs,
            Some(b) => return Err(format!("zaman_bicimi {b:?} bilinmiyor (rfc3339, unix_s, unix_ms)")),
        };
        if d.degerler.is_empty() || d.degerler.len() > MAKS_DEGER {
            return Err(format!("degerler 1-{MAKS_DEGER} eşleme içermeli"));
        }
        let mut degerler = HashMap::new();
        for (ham, eylem) in &d.degerler {
            let Some((e, _)) = sozluk_eylemi(eylem) else {
                return Err(format!(
                    "degerler[{ham:?}] = {eylem:?} sözlükte yok (docs/olay-sozlugu.md)"
                ));
            };
            degerler.insert(ham.clone(), e);
        }
        if d.izinli.len() > MAKS_IZINLI {
            return Err(format!("izinli en çok {MAKS_IZINLI} alan"));
        }
        for a in &d.izinli {
            if !alan_adi_gecerli(a) {
                return Err(format!("izinli: geçersiz alan adı {a:?}"));
            }
            // Sır alanı depoya izinli yapılamaz (K1b): parola, token, oturum...
            if crate::maske::sir_adi_mi(a, &[]) {
                return Err(format!("izinli: {a:?} sır alanı; depoya alınamaz"));
            }
        }
        Ok(Esleme {
            uygulama: d.uygulama,
            zaman: d.zaman,
            zaman_bicimi,
            eylem: d.eylem,
            kullanici: d.kullanici,
            kaynak_ip: d.kaynak_ip,
            makine: d.makine,
            degerler,
            izinli: d.izinli,
        })
    }

    /// Olay kaydındaki toplayıcı adı.
    pub fn kaynak_adi(&self) -> String {
        format!("json:{}", self.uygulama)
    }

    /// Satırı çevirir. Hata mesajı satırın içeriğini içermez.
    pub fn cevir(&self, satir: &str, konum: &Konum) -> Result<Ceviri, &'static str> {
        let v: Value = serde_json::from_str(satir).map_err(|_| "JSON değil")?;
        if !v.is_object() {
            return Err("JSON nesnesi değil");
        }
        let ham_eylem = metin_al(&v, &self.eylem).ok_or("eylem alanı yok")?;
        let Some(eylem) = self.degerler.get(&ham_eylem).copied() else {
            return Ok(Ceviri::Eslenmeyen);
        };
        let zaman = self.zaman_coz(&v).ok_or("zaman okunamadı")?;
        let kategori = sozluk_eylemi(eylem).map(|(_, k)| k).ok_or("sözlük dışı eylem")?;
        let alan = |ad: &Option<String>| ad.as_ref().and_then(|a| metin_al(&v, a));
        let alanlar: BTreeMap<String, String> = self
            .izinli
            .iter()
            .filter_map(|a| metin_al(&v, a).map(|d| (a.clone(), d)))
            .collect();
        let kaynak = self.kaynak_adi();
        Ok(Ceviri::Olay(Box::new(OlayKaydi {
            kimlik: OlayKimligi::hesapla(&kaynak, konum, &zaman),
            kaynak,
            uygulama: self.uygulama.clone(),
            zaman,
            kategori,
            eylem,
            sonuc: eylemden_sonuc(eylem),
            kaynak_ip: alan(&self.kaynak_ip),
            kullanici: alan(&self.kullanici),
            makine: alan(&self.makine),
            govde: OlayGovdesi::Json(JsonGovde { zaman, alanlar }),
        })))
    }

    fn zaman_coz(&self, v: &Value) -> Option<DateTime<FixedOffset>> {
        let d = alan_bul(v, &self.zaman)?;
        match self.zaman_bicimi {
            ZamanBicimi::Rfc3339 => DateTime::parse_from_rfc3339(d.as_str()?).ok(),
            ZamanBicimi::UnixSn => Utc.timestamp_opt(sayi(d)?, 0).single().map(|z| z.fixed_offset()),
            ZamanBicimi::UnixMs => Utc.timestamp_millis_opt(sayi(d)?).single().map(|z| z.fixed_offset()),
        }
    }
}

/// Sayı ya da sayı içeren metin.
fn sayi(d: &Value) -> Option<i64> {
    d.as_i64().or_else(|| d.as_str()?.trim().parse().ok())
}

/// `a.b` biçimli yolla alan.
fn alan_bul<'a>(v: &'a Value, yol: &str) -> Option<&'a Value> {
    yol.split('.').try_fold(v, |o, parca| o.get(parca))
}

/// Alanın metin hali (metin, sayı ya da mantıksal; nesne/dizi değil), en çok `MAKS_ALAN` karakter, boşsa yok.
fn metin_al(v: &Value, yol: &str) -> Option<String> {
    let s = match alan_bul(v, yol)? {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        _ => return None,
    };
    let s: String = s.trim().chars().take(MAKS_ALAN).collect();
    (!s.is_empty()).then_some(s)
}

/// Tek seferlik tarama sayaçları.
#[derive(Debug, Default, Clone, Copy, PartialEq)]
pub struct JsonSayac {
    pub olay: u64,
    pub eslenmeyen: u64,
    pub bozuk: u64,
}

/// Dosyayı baştan sona işler (tek seferlik tarama). Konum: dosya parmak izi + satır başı baytı (canlı takiple aynı).
pub fn dosyayi_tara(yol: &Path, esleme: &Esleme, isleyici: &mut Isleyici) -> io::Result<JsonSayac> {
    let parmak = DosyaParmakIzi::dosyadan(yol)?;
    let mut okuyucu = BufReader::new(File::open(yol)?);
    let mut okuma = SatirOkuyucu::default();
    let mut sayac = JsonSayac::default();
    while let Some(o) = okuma.sonraki(&mut okuyucu)? {
        match o {
            Okunan::Satir(s) if s.trim().is_empty() => {}
            Okunan::Satir(s) => {
                let konum = Konum::dosya(parmak, okuma.son_satir_basi());
                satir_isle(esleme, &s, &konum, isleyici, &mut sayac, yol);
                if !isleyici.okuma_surebilir() {
                    break;
                }
            }
            Okunan::Uzun => sayac.bozuk += 1,
        }
    }
    Ok(sayac)
}

/// Bir satırı çevirip işleyiciye verir; sayaçları günceller. Ortak yol (tek seferlik ve canlı takip).
pub fn satir_isle(
    esleme: &Esleme,
    satir: &str,
    konum: &Konum,
    isleyici: &mut Isleyici,
    sayac: &mut JsonSayac,
    yol: &Path,
) {
    // Konum her satırda ilerler (bozuk ve eşlenmeyen dahil; yeniden başlatmada tekrar okunmasın, 8.12).
    isleyici.konum_kaydet(&esleme.kaynak_adi(), konum);
    match esleme.cevir(satir, konum) {
        Ok(Ceviri::Olay(k)) => {
            sayac.olay += 1;
            isleyici.kayit_isle(&k, false);
        }
        Ok(Ceviri::Eslenmeyen) => sayac.eslenmeyen += 1,
        Err(neden) => {
            sayac.bozuk += 1;
            // Satır içeriği basılmaz (sır içerebilir): yalnızca dosya, konum ve hata türü.
            eprintln!("Uyarı: {} ({}) atlandı: {neden}", yol.display(), konum.metin());
        }
    }
}

#[cfg(test)]
mod testler {
    use super::*;

    const ESLEME: &str = r#"{ "uygulama": "ornek", "zaman": "ts", "eylem": "evt", "kullanici": "usr",
        "kaynak_ip": "ag.src", "degerler": { "LOGIN_FAILED": "authn_login_fail", "LOGIN_OK": "authn_login_success" },
        "izinli": ["yontem"] }"#;

    fn olay(c: Result<Ceviri, &'static str>) -> OlayKaydi {
        match c.unwrap() {
            Ceviri::Olay(k) => *k,
            Ceviri::Eslenmeyen => panic!("eşlenmeyen"),
        }
    }

    #[test]
    fn satir_ortak_olaya_cevrilir_izinsiz_alan_alinmaz() {
        let e = Esleme::metinden(ESLEME).unwrap();
        let satir = r#"{"ts":"2026-12-11T10:00:00+03:00","evt":"LOGIN_FAILED","usr":"admin","ag":{"src":"203.0.113.5"},
            "yontem":"parola","password":"Gizli123","gizli":"saklanmaz"}"#;
        let k = olay(e.cevir(satir, &Konum::satir(1)));
        assert_eq!(k.uygulama, "ornek");
        assert_eq!(k.kaynak, "json:ornek");
        assert_eq!(
            (k.eylem, k.sonuc),
            ("authn_login_fail", crate::olay_kaydi::Sonuc::Basarisiz)
        );
        assert_eq!(k.kategori, crate::olay_kaydi::Kategori::KimlikDogrulama);
        assert_eq!(k.kullanici.as_deref(), Some("admin"));
        assert_eq!(k.kaynak_ip.as_deref(), Some("203.0.113.5"));
        let s = serde_json::to_string(&k.saklanacak(&[])).unwrap();
        assert!(s.contains("parola"), "{s}");
        assert!(!s.contains("Gizli123") && !s.contains("saklanmaz"), "{s}");
        // Aynı satır aynı konumda aynı kimlik.
        assert_eq!(k.kimlik, olay(e.cevir(satir, &Konum::satir(1))).kimlik);
    }

    #[test]
    fn eslenmeyen_ve_bozuk_satirlar() {
        let e = Esleme::metinden(ESLEME).unwrap();
        let k = Konum::satir(1);
        assert_eq!(
            e.cevir(r#"{"ts":"2026-12-11T10:00:00Z","evt":"PAGE_VIEW"}"#, &k),
            Ok(Ceviri::Eslenmeyen)
        );
        assert_eq!(e.cevir("{bozuk", &k), Err("JSON değil"));
        assert_eq!(e.cevir("[1,2]", &k), Err("JSON nesnesi değil"));
        assert_eq!(e.cevir(r#"{"ts":"2026-12-11T10:00:00Z"}"#, &k), Err("eylem alanı yok"));
        assert_eq!(e.cevir(r#"{"ts":"dün","evt":"LOGIN_OK"}"#, &k), Err("zaman okunamadı"));
        // Kullanıcı alanı olmayan olay da geçerli.
        assert_eq!(
            olay(e.cevir(r#"{"ts":"2026-12-11T10:00:00Z","evt":"LOGIN_OK"}"#, &k)).kullanici,
            None
        );
    }

    #[test]
    fn unix_zaman_bicimleri() {
        let e = Esleme::metinden(
            r#"{"uygulama":"a","zaman":"t","zaman_bicimi":"unix_ms","eylem":"e","degerler":{"x":"authz_fail"}}"#,
        )
        .unwrap();
        let k = olay(e.cevir(r#"{"t":1796025600000,"e":"x"}"#, &Konum::satir(1)));
        assert_eq!(k.zaman.timestamp(), 1_796_025_600);
        assert_eq!(k.kategori, crate::olay_kaydi::Kategori::Yetkilendirme);
        let e = Esleme::metinden(
            r#"{"uygulama":"a","zaman":"t","zaman_bicimi":"unix_s","eylem":"e","degerler":{"x":"session_created"}}"#,
        )
        .unwrap();
        assert_eq!(
            olay(e.cevir(r#"{"t":"1796025600","e":"x"}"#, &Konum::satir(1)))
                .zaman
                .timestamp(),
            1_796_025_600
        );
    }

    #[test]
    fn gecersiz_eslemeler_aciklamayla_reddedilir() {
        let red = |m: &str, parca: &str| {
            let h = Esleme::metinden(m).unwrap_err();
            assert!(h.contains(parca), "{h} / beklenen {parca}");
        };
        red(
            r#"{"uygulama":"A B","zaman":"t","eylem":"e","degerler":{"x":"authz_fail"}}"#,
            "uygulama",
        );
        red(r#"{"uygulama":"a","zaman":"t","eylem":"e","degerler":{}}"#, "degerler");
        red(
            r#"{"uygulama":"a","zaman":"t","eylem":"e","degerler":{"x":"uydurma"}}"#,
            "sözlükte yok",
        );
        red(
            r#"{"uygulama":"a","zaman":"t","eylem":"e","degerler":{"x":"authz_fail"},"izinli":["password"]}"#,
            "sır alanı",
        );
        red(
            r#"{"uygulama":"a","zaman":"t z","eylem":"e","degerler":{"x":"authz_fail"}}"#,
            "zaman",
        );
        red(
            r#"{"uygulama":"a","zaman":"t","eylem":"e","degerler":{"x":"authz_fail"},"fazla":1}"#,
            "fazla",
        );
        red(
            r#"{"uygulama":"a","zaman":"t","zaman_bicimi":"yerel","eylem":"e","degerler":{"x":"authz_fail"}}"#,
            "zaman_bicimi",
        );
    }

    /// RUSTSEC-2026-0650 (serde_json < 1.0.157: güvenilmeyen girdide `Value` ayrıştırma yığını taşırabilir). Satır
    /// sınırının (64 KiB) içinde kalan derin iç içe satır çökertmez, bozuk sayılır.
    #[test]
    fn derin_ic_ice_satir_cokertmez() {
        let e = Esleme::metinden(ESLEME).unwrap();
        let derin = format!("{}{}", "[".repeat(30_000), "]".repeat(30_000));
        assert!(derin.len() < crate::satir::MAKS_SATIR);
        assert_eq!(e.cevir(&derin, &Konum::satir(1)), Err("JSON değil"));
        let derin_nesne = format!("{}1{}", "{\"a\":".repeat(10_000), "}".repeat(10_000));
        assert!(e.cevir(&derin_nesne, &Konum::satir(1)).is_err());
    }

    /// 8.9: demo sitenin eşleme dosyası yüklenir ve demonun yazdığı biçimdeki satırları çevirir.
    #[test]
    fn demo_site_eslemesi() {
        let yol = Path::new(env!("CARGO_MANIFEST_DIR")).join("kaynaklar/portfoy-demo.json");
        let e = Esleme::yukle(&yol).unwrap();
        assert_eq!(e.kaynak_adi(), "json:portfoy-demo");
        let k = olay(e.cevir(
            r#"{"ts":"2026-12-11T10:00:00+03:00","event":"authz_fail","user":"ayse","ip":"203.0.113.5","kaynak":"islem"}"#,
            &Konum::satir(1),
        ));
        assert_eq!(
            (k.eylem, k.kategori),
            ("authz_fail", crate::olay_kaydi::Kategori::Yetkilendirme)
        );
        assert_eq!(k.kullanici.as_deref(), Some("ayse"));
        assert!(serde_json::to_string(&k.saklanacak(&[])).unwrap().contains("islem"));
        let k = olay(e.cevir(
            r#"{"ts":"2026-12-11T10:00:01+03:00","event":"authn_password_change_fail","user":"ayse","ip":"203.0.113.5"}"#,
            &Konum::satir(2),
        ));
        assert_eq!(k.sonuc, crate::olay_kaydi::Sonuc::Basarisiz);
    }
}
