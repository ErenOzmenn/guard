//! Ortak olay kaydı (Faz 8.2; tasarım: docs/tasarim-olay-semasi.md D2-D4).
//!
//! Her kaynağın olayı, ortak alanlar (kimlik, uygulama, kategori, eylem, sonuç, IP, kullanıcı) + kaynağa özel
//! gövdeyle tek tipe çevrilir. Dedektörler bugünkü `Olay` görünümünü gövdeden alır; davranış değişmez.

use crate::olay::{Olay, SahipliOlay};
use crate::parser::LogKaydi;
use crate::site_db::HesapOlayi;
use crate::tls::TlsGozlemi;
use chrono::{DateTime, FixedOffset};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::fmt;
use std::io::{self, Read};
use std::path::Path;

/// Dosya parmak izi için okunan baş kısım (bayt).
pub const PARMAK_IZI_BAYT: usize = 1024;

/// Kalıcı, deterministik olay kimliği (D3): üst 48 bit olay zamanı (UTC milisaniye), alt 80 bit
/// `SHA-256(kaynak ‖ 0x00 ‖ konum)`'un ilk 10 baytı. Zaman önde olduğu için kimlikler zamana göre sıralanır:
/// ham depoda kimlik indeksine eklemeler sona yapılır (rastgele özet indeksi yazmayı ~20 kat yavaşlatıyordu,
/// 8.4 ölçümü). Aynı olay yeniden okunduğunda zamanı da konumu da aynıdır: kimlik değişmez.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct OlayKimligi(pub u128);

/// `kaynaklar.uygulama` varsayılanı.
pub const VARSAYILAN_UYGULAMA: &str = "site";

/// Erişim logu ve site veritabanının uygulamaya ayrılmış anahtarı (8F.3): aynı depoya yazan iki uygulamanın kimlikleri
/// ve okuma konumları karışmasın. Varsayılan adda kaynak adının kendisi: önceki sürümlerin kimlikleri değişmez.
pub fn kaynak_anahtari<'a>(kaynak: &'a str, uygulama: &str) -> Cow<'a, str> {
    if uygulama == VARSAYILAN_UYGULAMA {
        Cow::Borrowed(kaynak)
    } else {
        Cow::Owned(format!("{kaynak}:{uygulama}"))
    }
}

impl OlayKimligi {
    /// `kaynak`: birden çok uygulamada aynı adı taşıyan kaynakta `kaynak_anahtari`.
    pub fn hesapla(kaynak: &str, konum: &Konum, zaman: &DateTime<FixedOffset>) -> Self {
        let mut h = Sha256::new();
        h.update(kaynak.as_bytes());
        h.update([0u8]);
        h.update(konum.0.as_bytes());
        let ozet = u128::from_be_bytes(ilk_16(&h.finalize())) >> 48;
        // 48 bit milisaniye: 1970'ten önce 0, ~10889 yılından sonra doygun.
        let ms = u128::try_from(zaman.timestamp_millis().max(0))
            .unwrap_or(0)
            .min((1 << 48) - 1);
        OlayKimligi((ms << 80) | ozet)
    }
}

/// Özetin ilk 16 baytı (SHA-256 her zaman 32 bayt verir).
fn ilk_16(ozet: &[u8]) -> [u8; 16] {
    let mut b = [0u8; 16];
    for (hedef, kaynak) in b.iter_mut().zip(ozet) {
        *hedef = *kaynak;
    }
    b
}

impl OlayKimligi {
    /// 32 haneli onaltılık metinden (ham depodaki biçim).
    pub fn metinden(metin: &str) -> Option<Self> {
        if metin.len() != 32 {
            return None;
        }
        u128::from_str_radix(metin, 16).ok().map(OlayKimligi)
    }
}

impl fmt::Display for OlayKimligi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:032x}", self.0)
    }
}

/// Dosyanın kalıcı kimliği: ilk satırın (en çok 1 KiB) özeti. Platformdan bağımsız; yeniden başlatmada aynı.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DosyaParmakIzi(pub [u8; 16]);

impl fmt::Display for DosyaParmakIzi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

impl DosyaParmakIzi {
    /// Dosyanın baş kısmından parmak izi. İlk satır henüz tamamlanmamışsa (yeni satır yok ve 1 KiB'tan kısa)
    /// `None`: dosya büyüdükçe değişecek bir kimlik verilmez.
    pub fn bastan(bas: &[u8]) -> Option<Self> {
        let bas = bas.get(..PARMAK_IZI_BAYT).unwrap_or(bas);
        let satir = match bas.iter().position(|b| *b == b'\n') {
            Some(i) => bas.get(..i).unwrap_or(bas),
            None if bas.len() >= PARMAK_IZI_BAYT => bas,
            None => return None,
        };
        let satir = satir.strip_suffix(b"\r").unwrap_or(satir);
        Some(DosyaParmakIzi(ilk_16(&Sha256::digest(satir))))
    }

    /// Yoldaki dosyanın parmak izi (en çok 1 KiB okur).
    pub fn dosyadan(yol: &Path) -> io::Result<Option<Self>> {
        let mut tampon = Vec::with_capacity(PARMAK_IZI_BAYT);
        std::fs::File::open(yol)?
            .take(PARMAK_IZI_BAYT as u64)
            .read_to_end(&mut tampon)?;
        Ok(Self::bastan(&tampon))
    }
}

/// Olayın kaynağı içindeki yeri; olay kimliğinin girdisi (D3 tablosu).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Konum(String);

impl Konum {
    /// Dosyada satır başının bayt konumu. Parmak izi bilinmiyorsa (ilk satır yarım) `-` yazılır.
    pub fn dosya(parmak_izi: Option<DosyaParmakIzi>, bayt: u64) -> Self {
        match parmak_izi {
            Some(p) => Konum(format!("dosya:{p}:{bayt}")),
            None => Konum(format!("dosya:-:{bayt}")),
        }
    }

    /// Bellekteki satırlar (değerlendirme, testler): 1'den başlayan satır numarası.
    pub fn satir(no: u64) -> Self {
        Konum(format!("satir:{no}"))
    }

    pub fn db(tablo: &str, id: i64) -> Self {
        Konum(format!("db:{tablo}:{id}"))
    }

    pub fn tls(hedef: &str, zaman: &DateTime<FixedOffset>) -> Self {
        Konum(format!("tls:{hedef}:{}", zaman.to_rfc3339()))
    }

    pub fn metin(&self) -> &str {
        &self.0
    }
}

/// Olay kategorisi (docs/olay-sozlugu.md).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kategori {
    Web,
    KimlikDogrulama,
    Yetkilendirme,
    Oturum,
    HesapYonetimi,
    Islem,
    Tls,
}

impl Kategori {
    /// `ad()` metninden (ham depodan geri kurma, 8.12).
    pub fn addan(ad: &str) -> Option<Self> {
        [
            Kategori::Web,
            Kategori::KimlikDogrulama,
            Kategori::Yetkilendirme,
            Kategori::Oturum,
            Kategori::HesapYonetimi,
            Kategori::Islem,
            Kategori::Tls,
        ]
        .into_iter()
        .find(|k| k.ad() == ad)
    }

    pub fn ad(&self) -> &'static str {
        match self {
            Kategori::Web => "web",
            Kategori::KimlikDogrulama => "kimlik_dogrulama",
            Kategori::Yetkilendirme => "yetkilendirme",
            Kategori::Oturum => "oturum",
            Kategori::HesapYonetimi => "hesap_yonetimi",
            Kategori::Islem => "islem",
            Kategori::Tls => "tls",
        }
    }
}

/// Olayın sonucu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sonuc {
    Basarili,
    Basarisiz,
    Bilinmiyor,
}

impl Sonuc {
    pub fn addan(ad: &str) -> Option<Self> {
        [Sonuc::Basarili, Sonuc::Basarisiz, Sonuc::Bilinmiyor]
            .into_iter()
            .find(|s| s.ad() == ad)
    }

    pub fn ad(&self) -> &'static str {
        match self {
            Sonuc::Basarili => "basarili",
            Sonuc::Basarisiz => "basarisiz",
            Sonuc::Bilinmiyor => "bilinmiyor",
        }
    }
}

/// Kaynağa özel, ayrıştırılmış alanlar (ham satır değil).
#[derive(Debug, Clone, PartialEq)]
pub enum OlayGovdesi {
    Log(LogKaydi),
    Hesap(HesapOlayi),
    Tls(TlsGozlemi),
    /// JSON-lines uygulama olayı (8.8): eşlemenin izin verdiği ek alanlar.
    Json(JsonGovde),
}

/// JSON kaynağından gelen olayın gövdesi. Ortak alanlar (kullanıcı, IP, eylem) `OlayKaydi`'nda; burada yalnızca
/// eşlemenin `izinli` listesindeki alanlar (metin olarak). Tanınmayan alan hiç alınmaz (K1b).
#[derive(Debug, Clone, PartialEq)]
pub struct JsonGovde {
    pub zaman: DateTime<FixedOffset>,
    pub alanlar: std::collections::BTreeMap<String, String>,
}

/// Olay sözlüğü (docs/olay-sozlugu.md): izinli eylemler ve kategorileri. JSON eşlemesi yalnızca bunları üretebilir.
pub const SOZLUK: [(&str, Kategori); 14] = [
    ("http_istek", Kategori::Web),
    ("authn_login_success", Kategori::KimlikDogrulama),
    ("authn_login_fail", Kategori::KimlikDogrulama),
    ("authn_login_lock", Kategori::KimlikDogrulama),
    ("authn_password_change", Kategori::HesapYonetimi),
    ("authn_password_change_fail", Kategori::HesapYonetimi),
    ("user_created", Kategori::HesapYonetimi),
    ("user_deleted", Kategori::HesapYonetimi),
    ("authz_fail", Kategori::Yetkilendirme),
    ("session_created", Kategori::Oturum),
    ("session_terminated", Kategori::Oturum),
    ("session_expired", Kategori::Oturum),
    ("islem_olusturuldu", Kategori::Islem),
    ("tls_gozlem", Kategori::Tls),
];

/// Sözlükteki eylem: kendi `'static` adı ve kategorisi (bilinmeyen eylem `None`).
pub fn sozluk_eylemi(eylem: &str) -> Option<(&'static str, Kategori)> {
    SOZLUK.iter().copied().find(|(e, _)| *e == eylem)
}

/// Sonuç verilmemişse eylemden (sözlük kuralı): `*_success`, `*_created` başarılı; `*_fail` başarısız.
pub fn eylemden_sonuc(eylem: &str) -> Sonuc {
    if eylem.ends_with("_success") || eylem.ends_with("_created") {
        Sonuc::Basarili
    } else if eylem.ends_with("_fail") {
        Sonuc::Basarisiz
    } else {
        Sonuc::Bilinmiyor
    }
}

/// Ortak olay kaydı.
#[derive(Debug, Clone, PartialEq)]
pub struct OlayKaydi {
    pub kimlik: OlayKimligi,
    /// Toplayıcı adı: `erisim_logu`, `site_db`, `tls`.
    pub kaynak: String,
    /// İzlenen uygulama (hesap varlığı = uygulama + kullanıcı).
    pub uygulama: String,
    pub zaman: DateTime<FixedOffset>,
    pub kategori: Kategori,
    /// Sözlükteki eylem adı.
    pub eylem: &'static str,
    pub sonuc: Sonuc,
    pub kaynak_ip: Option<String>,
    pub kullanici: Option<String>,
    pub makine: Option<String>,
    pub govde: OlayGovdesi,
}

/// Bir kaynağın verdiği olay ve kaynak içindeki konumu (işleyici `OlayKaydi`'ya çevirir).
#[derive(Debug, Clone, PartialEq)]
pub struct KaynakOlayi {
    pub olay: SahipliOlay,
    pub konum: Konum,
}

impl OlayKaydi {
    /// Erişim logu satırıysa ayrıştırılmış kayıt.
    pub fn log(&self) -> Option<&LogKaydi> {
        match &self.govde {
            OlayGovdesi::Log(k) => Some(k),
            _ => None,
        }
    }

    /// Dedektörlerin gördüğü görünüm (Faz 4.1 `Olay`).
    pub fn olay(&self) -> Olay<'_> {
        match &self.govde {
            OlayGovdesi::Log(k) => Olay::Log(k),
            OlayGovdesi::Hesap(h) => Olay::Hesap(h),
            OlayGovdesi::Tls(g) => Olay::Tls(g),
            OlayGovdesi::Json(j) => Olay::Json(j),
        }
    }

    /// Ham depodaki satırdan geri kurar (8.12 durum kurma). Erişim logu ve JSON kaynakları kurulur. Site DB
    /// olayları `None`: site DB kaynağı açılışta kendi tarihçesinden öğrenir, ikinci kez öğrenilmesin. TLS
    /// gözlemi durumsuz. Saklanan metinler ayıklanmış (maskeli) haldedir; dedektörler için yeterli.
    pub fn depodan(s: &crate::ham_depo::DepoSatiri) -> Option<OlayKaydi> {
        let zaman = DateTime::parse_from_rfc3339(&s.zaman).ok()?;
        let ayrinti: serde_json::Value = serde_json::from_str(&s.ayrinti).ok()?;
        let metin = |a: &str| ayrinti.get(a).and_then(|d| d.as_str()).map(String::from);
        let (eylem, govde) = if s.kaynak.starts_with("json:") {
            let alanlar = ayrinti
                .as_object()?
                .iter()
                .filter_map(|(a, d)| d.as_str().map(|d| (a.clone(), d.to_string())))
                .collect();
            (
                sozluk_eylemi(&s.eylem)?.0,
                OlayGovdesi::Json(JsonGovde { zaman, alanlar }),
            )
        } else if s.eylem == "http_istek" {
            let durum = u16::try_from(ayrinti.get("durum")?.as_u64()?).ok()?;
            let kayit = LogKaydi {
                ip: s.kaynak_ip.clone().unwrap_or_else(|| String::from("-")),
                zaman,
                metot: metin("metot")?,
                yol: metin("yol")?,
                durum,
                user_agent: metin("user_agent").unwrap_or_default(),
                oturum: metin("oturum"),
            };
            ("http_istek", OlayGovdesi::Log(kayit))
        } else {
            return None;
        };
        Some(OlayKaydi {
            kimlik: OlayKimligi::metinden(&s.kimlik)?,
            kaynak: s.kaynak.clone(),
            uygulama: s.uygulama.clone(),
            zaman,
            kategori: Kategori::addan(&s.kategori)?,
            eylem,
            sonuc: Sonuc::addan(&s.sonuc)?,
            kaynak_ip: s.kaynak_ip.clone(),
            kullanici: s.kullanici.clone(),
            makine: s.makine.clone(),
            govde,
        })
    }

    /// Erişim logu satırından.
    pub fn logdan(kayit: LogKaydi, kaynak: &str, uygulama: &str, konum: &Konum) -> Self {
        let sonuc = match kayit.durum {
            401 | 403 => Sonuc::Basarisiz,
            d if d < 400 => Sonuc::Basarili,
            _ => Sonuc::Bilinmiyor,
        };
        OlayKaydi {
            kimlik: OlayKimligi::hesapla(&kaynak_anahtari(kaynak, uygulama), konum, &kayit.zaman),
            kaynak: kaynak.to_string(),
            uygulama: uygulama.to_string(),
            zaman: kayit.zaman,
            kategori: Kategori::Web,
            eylem: "http_istek",
            sonuc,
            kaynak_ip: Some(kayit.ip.clone()),
            kullanici: None,
            makine: None,
            govde: OlayGovdesi::Log(kayit),
        }
    }

    /// Kaynak arayüzünden gelen olaydan (site DB, TLS).
    pub fn kaynaktan(o: KaynakOlayi, kaynak: &str, uygulama: &str) -> Self {
        let konum = o.konum;
        // TLS konumu hedefi zaten taşıyor.
        let anahtar = match &o.olay {
            SahipliOlay::Hesap(_) => kaynak_anahtari(kaynak, uygulama),
            SahipliOlay::Tls(_) => Cow::Borrowed(kaynak),
        };
        let (zaman, kategori, eylem, sonuc, kaynak_ip, kullanici, makine, uygulama, govde) = match o.olay {
            SahipliOlay::Hesap(h) => {
                let (kategori, eylem, sonuc, ip, kullanici) = match &h {
                    HesapOlayi::Giris {
                        kullanici,
                        ip,
                        basarili,
                        ..
                    } => (
                        Kategori::KimlikDogrulama,
                        if *basarili {
                            "authn_login_success"
                        } else {
                            "authn_login_fail"
                        },
                        if *basarili { Sonuc::Basarili } else { Sonuc::Basarisiz },
                        Some(ip.clone()),
                        kullanici.clone(),
                    ),
                    HesapOlayi::SifreDegisikligi { kullanici, ip, .. } => (
                        Kategori::HesapYonetimi,
                        "authn_password_change",
                        Sonuc::Basarili,
                        Some(ip.clone()),
                        kullanici.clone(),
                    ),
                    HesapOlayi::Islem { kullanici, .. } => (
                        Kategori::Islem,
                        "islem_olusturuldu",
                        Sonuc::Basarili,
                        None,
                        kullanici.clone(),
                    ),
                };
                let zaman = h.zaman();
                let uygulama = uygulama.to_string();
                (
                    zaman,
                    kategori,
                    eylem,
                    sonuc,
                    ip,
                    Some(kullanici),
                    None,
                    uygulama,
                    OlayGovdesi::Hesap(h),
                )
            }
            SahipliOlay::Tls(g) => {
                let sonuc = if g.hata.is_some() {
                    Sonuc::Basarisiz
                } else {
                    Sonuc::Basarili
                };
                // TLS'te izlenen "uygulama" hedefin kendisi (D2 tablosu).
                let hedef = g.hedef.clone();
                (
                    g.zaman,
                    Kategori::Tls,
                    "tls_gozlem",
                    sonuc,
                    None,
                    None,
                    Some(hedef.clone()),
                    hedef,
                    OlayGovdesi::Tls(g),
                )
            }
        };
        OlayKaydi {
            kimlik: OlayKimligi::hesapla(&anahtar, &konum, &zaman),
            kaynak: kaynak.to_string(),
            uygulama,
            zaman,
            kategori,
            eylem,
            sonuc,
            kaynak_ip,
            kullanici,
            makine,
            govde,
        }
    }
}

/// Ham depoya ve vaka kanıtına yazılacak hali (K1b, 8.3): yalnızca izinli, ayıklanmış alanlar. Ham satır yok;
/// `LogKaydi`'nda olmayan alanlar (ör. referer) zaten yok. Dedektörler bunu değil `OlayKaydi`'yı görür.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct SaklananOlay {
    pub kimlik: String,
    pub zaman: String,
    pub kaynak: String,
    pub uygulama: String,
    pub kategori: &'static str,
    pub eylem: &'static str,
    pub sonuc: &'static str,
    pub kaynak_ip: Option<String>,
    pub kullanici: Option<String>,
    pub makine: Option<String>,
    /// Kaynağa özel alanlar (ayıklanmış), JSON nesnesi.
    pub ayrinti: serde_json::Value,
}

impl OlayKaydi {
    /// Saklanacak hali. `ek_sir_adlari`: ayarla eklenen sır parametre adları.
    pub fn saklanacak(&self, ek_sir_adlari: &[String]) -> SaklananOlay {
        use crate::maske::{depo_metni, depo_yolu};
        use serde_json::json;
        let ayrinti = match &self.govde {
            OlayGovdesi::Log(k) => json!({
                "metot": depo_metni(&k.metot),
                "yol": depo_yolu(&k.yol, ek_sir_adlari),
                "durum": k.durum,
                "user_agent": depo_metni(&k.user_agent),
                // Oturum kimliğinin özeti (ham kimlik loga hiç girmez); oturumla giriş yapılamaz.
                "oturum": k.oturum,
            }),
            OlayGovdesi::Hesap(HesapOlayi::Giris { basarili, .. }) => json!({ "basarili": basarili }),
            OlayGovdesi::Hesap(HesapOlayi::SifreDegisikligi { .. }) => json!({}),
            OlayGovdesi::Hesap(HesapOlayi::Islem { sembol, tur, tutar, .. }) => {
                json!({ "sembol": sembol, "tur": tur, "tutar": tutar })
            }
            // İzinli alanlar; değerlerdeki token benzeri parçalar yine maskelenir.
            OlayGovdesi::Json(j) => serde_json::Value::Object(
                j.alanlar
                    .iter()
                    .map(|(a, d)| (a.clone(), serde_json::Value::String(depo_metni(d))))
                    .collect(),
            ),
            OlayGovdesi::Tls(g) => json!({
                "hedef": g.hedef,
                "hata": g.hata,
                "protokol": g.protokol,
                "sifre_takimi": g.sifre_takimi,
                "bitis": g.bitis.map(|b| b.to_rfc3339()),
                "konu": g.konu,
                "yayinci": g.yayinci,
                "adlar": g.adlar,
                "ad_uyuyor": g.ad_uyuyor,
            }),
        };
        SaklananOlay {
            kimlik: self.kimlik.to_string(),
            zaman: self.zaman.to_rfc3339(),
            kaynak: self.kaynak.clone(),
            uygulama: self.uygulama.clone(),
            kategori: self.kategori.ad(),
            eylem: self.eylem,
            sonuc: self.sonuc.ad(),
            kaynak_ip: self.kaynak_ip.clone(),
            kullanici: self.kullanici.clone(),
            makine: self.makine.clone(),
            ayrinti,
        }
    }
}

#[cfg(test)]
mod testler {
    use super::*;

    fn z() -> DateTime<FixedOffset> {
        DateTime::parse_from_rfc3339("2026-11-30T10:00:00+03:00").unwrap()
    }

    fn log(ip: &str, durum: u16) -> LogKaydi {
        LogKaydi {
            ip: ip.to_string(),
            zaman: z(),
            metot: String::from("POST"),
            yol: String::from("/giris"),
            durum,
            user_agent: String::from("x"),
            oturum: None,
        }
    }

    #[test]
    fn kimlik_deterministik_ve_konuma_bagli() {
        let a = OlayKimligi::hesapla("erisim_logu", &Konum::satir(1), &z());
        assert_eq!(a, OlayKimligi::hesapla("erisim_logu", &Konum::satir(1), &z()));
        assert_ne!(a, OlayKimligi::hesapla("erisim_logu", &Konum::satir(2), &z()));
        assert_ne!(a, OlayKimligi::hesapla("site_db", &Konum::satir(1), &z()));
        // Zaman önde: daha geç olay daha büyük kimlik (ham depoda sona ekleme).
        let sonra = OlayKimligi::hesapla(
            "erisim_logu",
            &Konum::satir(1),
            &(z() + chrono::TimeDelta::milliseconds(1)),
        );
        assert!(sonra > a);
        assert!(sonra.to_string() > a.to_string(), "onaltılık gösterim de sıralı");
        // Ayırıcı: ("ab", "c") ile ("a", "bc") karışmaz.
        assert_ne!(
            OlayKimligi::hesapla("ab", &Konum(String::from("c")), &z()),
            OlayKimligi::hesapla("a", &Konum(String::from("bc")), &z())
        );
        assert_eq!(a.to_string().len(), 32);
    }

    /// 8F.3: varsayılan adda kimlikler 8F.3 öncesiyle birebir (değerler Rust dışında, D3 tanımından hesaplandı); başka
    /// uygulama adında ayrı.
    #[test]
    fn kimlik_uygulamaya_bagli_varsayilan_adda_degismez() {
        let t = DateTime::parse_from_rfc3339("2026-12-01T10:00:00+03:00").unwrap();
        let web = |uygulama: &str| {
            let mut l = log("203.0.113.1", 401);
            l.zaman = t;
            OlayKaydi::logdan(l, "erisim_logu", uygulama, &Konum::satir(3))
        };
        let giris = |uygulama: &str| {
            let olay = HesapOlayi::Giris {
                kullanici: String::from("ayse"),
                ip: String::from("198.51.100.4"),
                basarili: false,
                zaman: t,
            };
            let o = KaynakOlayi {
                olay: SahipliOlay::Hesap(olay),
                konum: Konum::db("giris_denemeleri", 7),
            };
            OlayKaydi::kaynaktan(o, "site_db", uygulama)
        };
        assert_eq!(web("site").kimlik.to_string(), "01a2306735807abdf558d9af6804aa0c");
        assert_eq!(giris("site").kimlik.to_string(), "01a2306735800785f119eeb67cfec223");
        for uret in [&web as &dyn Fn(&str) -> OlayKaydi, &giris] {
            assert_ne!(uret("site").kimlik, uret("blog").kimlik);
            assert_ne!(uret("dukkan").kimlik, uret("blog").kimlik);
            assert_eq!(uret("blog").kimlik, uret("blog").kimlik);
            assert_eq!(uret("site").kaynak, uret("blog").kaynak, "kaynak adı değişmez");
        }
    }

    #[test]
    fn parmak_izi_ilk_tam_satirdan() {
        let p = DosyaParmakIzi::bastan(b"ilk satir\nikinci").unwrap();
        // Dosya büyüyünce değişmez; \r\n ile \n aynı.
        assert_eq!(
            Some(p),
            DosyaParmakIzi::bastan(b"ilk satir\nikinci satir uzadi\nucuncu")
        );
        assert_eq!(Some(p), DosyaParmakIzi::bastan(b"ilk satir\r\nikinci"));
        assert_ne!(Some(p), DosyaParmakIzi::bastan(b"baska ilk\nikinci"));
        // İlk satır yarım: kimlik yok.
        assert_eq!(DosyaParmakIzi::bastan(b"yarim satir"), None);
        assert_eq!(DosyaParmakIzi::bastan(b""), None);
        // 1 KiB'tan uzun ilk satır: ilk 1 KiB.
        let uzun = vec![b'a'; 3000];
        assert!(DosyaParmakIzi::bastan(&uzun[..PARMAK_IZI_BAYT]).is_some());
        assert_eq!(
            DosyaParmakIzi::bastan(&uzun[..PARMAK_IZI_BAYT]),
            DosyaParmakIzi::bastan(&uzun[..PARMAK_IZI_BAYT])
        );
    }

    #[test]
    fn ayni_icerikli_iki_satir_farkli_olay() {
        let p = DosyaParmakIzi::bastan(b"x\n");
        let a = OlayKaydi::logdan(log("203.0.113.1", 401), "erisim_logu", "site", &Konum::dosya(p, 0));
        let b = OlayKaydi::logdan(log("203.0.113.1", 401), "erisim_logu", "site", &Konum::dosya(p, 80));
        assert_ne!(a.kimlik, b.kimlik);
        assert_eq!(a.govde, b.govde);
    }

    #[test]
    fn log_alanlari() {
        let k = OlayKaydi::logdan(log("203.0.113.1", 401), "erisim_logu", "site", &Konum::satir(3));
        assert_eq!(k.kimlik, OlayKimligi::hesapla("erisim_logu", &Konum::satir(3), &z()));
        assert_eq!((k.kaynak.as_str(), k.uygulama.as_str()), ("erisim_logu", "site"));
        assert_eq!(
            (k.kategori, k.eylem, k.sonuc),
            (Kategori::Web, "http_istek", Sonuc::Basarisiz)
        );
        assert_eq!(k.kaynak_ip.as_deref(), Some("203.0.113.1"));
        assert_eq!(k.kullanici, None);
        assert!(matches!(k.olay(), Olay::Log(_)));
        let sonuc = |d| OlayKaydi::logdan(log("192.0.2.1", d), "e", "s", &Konum::satir(1)).sonuc;
        assert_eq!(sonuc(200), Sonuc::Basarili);
        assert_eq!(sonuc(302), Sonuc::Basarili);
        assert_eq!(sonuc(403), Sonuc::Basarisiz);
        assert_eq!(sonuc(404), Sonuc::Bilinmiyor);
        assert_eq!(sonuc(500), Sonuc::Bilinmiyor);
    }

    #[test]
    fn hesap_ve_tls_alanlari() {
        let ko = |olay| KaynakOlayi {
            olay,
            konum: Konum::db("giris_denemeleri", 7),
        };
        let k = OlayKaydi::kaynaktan(
            ko(SahipliOlay::Hesap(HesapOlayi::Giris {
                kullanici: String::from("ayse"),
                ip: String::from("198.51.100.4"),
                basarili: false,
                zaman: z(),
            })),
            "site_db",
            "site",
        );
        assert_eq!(
            k.kimlik,
            OlayKimligi::hesapla("site_db", &Konum::db("giris_denemeleri", 7), &z())
        );
        assert_eq!(
            (k.kategori, k.eylem, k.sonuc),
            (Kategori::KimlikDogrulama, "authn_login_fail", Sonuc::Basarisiz)
        );
        assert_eq!(k.kullanici.as_deref(), Some("ayse"));
        assert_eq!(k.kaynak_ip.as_deref(), Some("198.51.100.4"));

        let k = OlayKaydi::kaynaktan(
            ko(SahipliOlay::Hesap(HesapOlayi::SifreDegisikligi {
                kullanici: String::from("ayse"),
                ip: String::from("198.51.100.4"),
                zaman: z(),
            })),
            "site_db",
            "site",
        );
        assert_eq!(
            (k.kategori, k.eylem),
            (Kategori::HesapYonetimi, "authn_password_change")
        );

        let k = OlayKaydi::kaynaktan(
            ko(SahipliOlay::Hesap(HesapOlayi::Islem {
                kullanici: String::from("ayse"),
                sembol: String::from("THYAO"),
                tur: String::from("satim"),
                tutar: 10.0,
                zaman: z(),
            })),
            "site_db",
            "site",
        );
        assert_eq!(
            (k.kategori, k.eylem, k.kaynak_ip),
            (Kategori::Islem, "islem_olusturuldu", None)
        );

        let tls = TlsGozlemi {
            hedef: String::from("ornek.test:443"),
            zaman: z(),
            hata: Some(String::from("bağlantı reddedildi")),
            protokol: None,
            sifre_takimi: None,
            bitis: None,
            konu: None,
            yayinci: None,
            adlar: Vec::new(),
            ad_uyuyor: false,
        };
        let k = OlayKaydi::kaynaktan(ko(SahipliOlay::Tls(tls)), "tls", "site");
        assert_eq!(
            (k.kategori, k.eylem, k.sonuc),
            (Kategori::Tls, "tls_gozlem", Sonuc::Basarisiz)
        );
        assert_eq!(k.makine.as_deref(), Some("ornek.test:443"));
    }

    #[test]
    fn saklanacak_hal_ayiklanmis_ve_izinli_alanlar() {
        let sir = "tok3nGizli0123456789abcd";
        let mut l = log("203.0.113.1", 200);
        l.yol = format!("/ara?q=1%27%20OR%20%271%27%3D%271&token={sir}&x={sir}");
        l.user_agent = format!("Mozilla/5.0 {sir}");
        l.oturum = Some(String::from("0123456789abcdef"));
        let k = OlayKaydi::logdan(l, "erisim_logu", "site", &Konum::satir(1));
        let s = k.saklanacak(&[]);
        let json = serde_json::to_string(&s).unwrap();
        assert!(!json.contains(sir), "{json}");
        assert!(
            json.contains("1%27%20OR%20%271%27%3D%271"),
            "saldırı yükü kalmalı: {json}"
        );
        assert_eq!(s.kimlik, k.kimlik.to_string());
        assert_eq!((s.kategori, s.eylem, s.sonuc), ("web", "http_istek", "basarili"));
        assert_eq!(s.ayrinti["metot"], "POST");
        assert_eq!(s.ayrinti["durum"], 200);
        assert_eq!(s.ayrinti["oturum"], "0123456789abcdef");
        // İzin listesi: ayrıntıda yalnızca bilinen alanlar.
        let mut anahtarlar: Vec<&String> = s.ayrinti.as_object().unwrap().keys().collect();
        anahtarlar.sort();
        assert_eq!(anahtarlar, ["durum", "metot", "oturum", "user_agent", "yol"]);
        // Dedektörlerin gördüğü özgün değer değişmedi.
        assert!(k.log().unwrap().yol.contains(sir));
    }
}
