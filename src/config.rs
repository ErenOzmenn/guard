// Komut satırı argümanları.
//
// Kullanım:
//   portfoy-guard [--panel] [--takip] [--bastan] [--ayarlar YOL] [--db YOL] [--site-db YOL] [LOG_DOSYASI]
//
//   (seçenek yok)  Log dosyasını bir kez baştan sona tara, özet yazdır.
//   --panel        Servis modu: canlı takip + izleme paneli (http://127.0.0.1:8080).
//   --takip        Panelsiz canlı takip (Ctrl+C ile durur).
//   --bastan       Canlı takipte mevcut satırları da işle (varsayılan: sadece yeniler).
//   --ayarlar YOL  Ayarlar dosyası (varsayılan: ayarlar.json). Eşikler, puanlar, kaynaklar.
//   --db YOL       Alarm veritabanı (varsayılan: olaylar.db).
//   --site-db YOL  Sitenin veritabanı (ayarlar dosyasındakinin yerine geçer).
//   --dogrula      Alarm veritabanının hash zincirini ve çapalarını doğrula ve çık (bozuksa çıkış kodu 1).
//   --capa-yaz     Zincirin şu anki halini çapa dosyasına ekle ve çık.
//   --korelasyon   Olay veritabanındaki alarmlardan saldırı zincirlerini yaz (salt-okunur) ve çık.
//   --acikla-alarm ID         Alarmın kuralı, kanıtı ve dayanak olayları (ham depodan, maskeli; salt-okunur).
//   --sigma-kontrol DIZIN     Sigma kurallarını yükle, kabul edilen ve reddedilenleri (nedeniyle) yaz.
//   --kullanici-ekle AD --rol yonetici|analist  Panel kullanıcısı oluştur; şifresi terminale bir kez yazılır.
//   --kullanici-sifirla AD    Panel kullanıcısına yeni rastgele şifre ver, terminale bir kez yaz.
//   --benchmark LOG           Hız (ve `--features olcum` ile bellek) ölçümü; alarm gönderilmez.
//   --degerlendir LOG CSV     loggen etiketlerine göre precision/recall/yanlış pozitif.
//   --degerlendir-json JSONL CSV  loggen --json-cikti senaryosunda hesap tabanlı giriş kuralının ölçümü (8.11).
//   --tekrar-oynat LOG        Eski logu dedektörlerden geçir; Telegram'a ve denetim kaydına YAZMAZ.
//   --ozet DOSYA              --tekrar-oynat sonucunu JSON olarak da yaz.
//   --acikla SATIR|DOSYA:N    Bir log satırının neden alarm verdiğini/vermediğini açıkla.
//   --hesap-acikla KULLANICI  Site DB'sinden kullanıcının risk etkenlerini ve skorunu göster.
//   --tls-denetle H:P[,H:P]   Kendi sunucularının sertifika bitişi, adı, protokolü (yalnızca kendi hedeflerin).
//   LOG_DOSYASI    İzlenecek log (ayarlar dosyasındakinin yerine geçer).
//
// Her çağrı TEK bir komut çalıştırır (`Komut`, 7.15). Birden fazla komut ya da komutun kullanmadığı bir seçenek
// verilirse açıklayıcı hata (çıkış kodu 2); önceden bazı birleşimlerde önce gelen dal sessizce kazanıyordu.

use crate::giris::Rol;
use std::path::PathBuf;

/// Çalıştırılacak komut.
#[derive(Debug, PartialEq)]
pub enum Komut {
    /// Seçenek yok: log dosyasını bir kez tara.
    TekSeferlik,
    /// `--takip` / `--panel`: canlı takip (panelli ya da panelsiz).
    Servis {
        panel: bool,
        bastan: bool,
    },
    Dogrula,
    CapaYaz,
    /// `--kullanici-ekle AD --rol ROL` (8.14).
    KullaniciEkle {
        ad: String,
        rol: Rol,
    },
    /// `--kullanici-sifirla AD` (8.14).
    KullaniciSifirla(String),
    Benchmark(PathBuf),
    /// (log, etiketler.csv)
    Degerlendir(PathBuf, PathBuf),
    /// (JSON güvenlik logu, etiketler.csv): `--degerlendir-json` (8.11).
    DegerlendirJson(PathBuf, PathBuf),
    TekrarOynat {
        log: PathBuf,
        ozet: Option<PathBuf>,
    },
    Acikla(String),
    HesapAcikla(String),
    TlsDenetle(String),
    /// `--korelasyon`: olay veritabanındaki alarmlardan saldırı zincirleri (5.3), salt-okunur.
    Korelasyon,
    /// `--sigma-kontrol DIZIN`: Sigma kurallarını yükler, kabul/ret nedenlerini yazar (5.4).
    SigmaKontrol(PathBuf),
    /// `--acikla-alarm ID`: alarmın kuralı, kanıtı ve dayanak olayları (8.7), salt-okunur.
    AciklaAlarm(i64),
}

impl Komut {
    /// Hata mesajlarında komutun adı.
    fn ad(&self) -> &'static str {
        match self {
            Komut::TekSeferlik => "tek seferlik tarama",
            Komut::Servis { panel: true, .. } => "--panel",
            Komut::Servis { panel: false, .. } => "--takip",
            Komut::Dogrula => "--dogrula",
            Komut::CapaYaz => "--capa-yaz",
            Komut::KullaniciEkle { .. } => "--kullanici-ekle",
            Komut::KullaniciSifirla(_) => "--kullanici-sifirla",
            Komut::Benchmark(_) => "--benchmark",
            Komut::Degerlendir(..) => "--degerlendir",
            Komut::DegerlendirJson(..) => "--degerlendir-json",
            Komut::TekrarOynat { .. } => "--tekrar-oynat",
            Komut::Acikla(_) => "--acikla",
            Komut::HesapAcikla(_) => "--hesap-acikla",
            Komut::TlsDenetle(_) => "--tls-denetle",
            Komut::Korelasyon => "--korelasyon",
            Komut::SigmaKontrol(_) => "--sigma-kontrol",
            Komut::AciklaAlarm(_) => "--acikla-alarm",
        }
    }

    /// Olay veritabanını ve alarm kanallarını hiç açmayan ölçüm/inceleme komutu mu?
    pub fn cevrimdisi(&self) -> bool {
        matches!(
            self,
            Komut::Benchmark(_)
                | Komut::Degerlendir(..)
                | Komut::DegerlendirJson(..)
                | Komut::TekrarOynat { .. }
                | Komut::Acikla(_)
                | Komut::HesapAcikla(_)
                | Komut::TlsDenetle(_)
                | Komut::SigmaKontrol(_)
        )
    }

    /// Komutun kullandığı ortak seçenekler: (LOG_DOSYASI, --db, --site-db). `--ayarlar` hepsinde geçerli.
    fn izinli(&self) -> (bool, bool, bool) {
        match self {
            Komut::TekSeferlik | Komut::Servis { .. } => (true, true, true),
            Komut::Dogrula | Komut::CapaYaz | Komut::Korelasyon | Komut::AciklaAlarm(_) => (false, true, false),
            Komut::HesapAcikla(_) => (false, false, true),
            // Kullanıcı işlemleri denetim kaydına yazılır (8.15).
            Komut::KullaniciEkle { .. } | Komut::KullaniciSifirla(_) => (false, true, false),
            Komut::Benchmark(_)
            | Komut::Degerlendir(..)
            | Komut::DegerlendirJson(..)
            | Komut::TekrarOynat { .. }
            | Komut::Acikla(_)
            | Komut::TlsDenetle(_)
            | Komut::SigmaKontrol(_) => (false, false, false),
        }
    }
}

#[derive(Debug, PartialEq)]
pub struct Argumanlar {
    pub komut: Komut,
    pub log_yolu: Option<PathBuf>,
    pub db_yolu: PathBuf,
    pub site_db: Option<PathBuf>,
    pub ayarlar_yolu: PathBuf,
}

impl Argumanlar {
    /// Argümanları okur. Program adı (ilk argüman) dahil EDİLMEMELİ.
    /// `impl Iterator`: Vec, env::args() ya da testteki dizi; hepsini kabul eder.
    pub fn oku(argumanlar: impl Iterator<Item = String>) -> Result<Argumanlar, String> {
        let mut log_yolu = None;
        let mut db_yolu = None;
        let mut site_db = None;
        let mut ayarlar_yolu = None;
        let (mut takip, mut panel, mut bastan, mut ozet) = (false, false, false, None);
        let mut rol = None;
        // Komut seçenekleri, verildikleri sırayla (birden fazlası hata).
        let mut komutlar: Vec<Komut> = Vec::new();

        let mut argumanlar = argumanlar;
        while let Some(arguman) = argumanlar.next() {
            let mut d = |ad: &str| deger(&mut argumanlar, ad);
            match arguman.as_str() {
                "--panel" => panel = true,
                "--takip" => takip = true,
                "--bastan" => bastan = true,
                "--dogrula" => komutlar.push(Komut::Dogrula),
                "--capa-yaz" => komutlar.push(Komut::CapaYaz),
                "--korelasyon" => komutlar.push(Komut::Korelasyon),
                "--acikla-alarm" => {
                    let id = d("--acikla-alarm")?;
                    let id = id
                        .parse::<i64>()
                        .map_err(|_| format!("--acikla-alarm için alarm numarası gerekli (verilen: {id:?})"))?;
                    komutlar.push(Komut::AciklaAlarm(id));
                }
                "--sigma-kontrol" => komutlar.push(Komut::SigmaKontrol(PathBuf::from(d("--sigma-kontrol")?))),
                // Rol aşağıda `--rol`dan konur; verilmezse hata (sessiz varsayılan rol yok).
                "--kullanici-ekle" => komutlar.push(Komut::KullaniciEkle {
                    ad: d("--kullanici-ekle")?,
                    rol: Rol::Analist,
                }),
                "--rol" => {
                    let r = d("--rol")?;
                    rol = Some(Rol::addan(&r).ok_or_else(|| format!("--rol yonetici ya da analist olmalı (verilen: {r:?})"))?);
                }
                "--kullanici-sifirla" => komutlar.push(Komut::KullaniciSifirla(d("--kullanici-sifirla")?)),
                "--panel-sifresi-sifirla" => {
                    return Err(String::from(
                        "--panel-sifresi-sifirla kaldırıldı: --kullanici-sifirla AD kullanın (eski tek şifrenin adı: yonetici)",
                    ))
                }
                "--db" => db_yolu = Some(PathBuf::from(d("--db")?)),
                "--site-db" => site_db = Some(PathBuf::from(d("--site-db")?)),
                "--ayarlar" => ayarlar_yolu = Some(PathBuf::from(d("--ayarlar")?)),
                "--benchmark" => komutlar.push(Komut::Benchmark(PathBuf::from(d("--benchmark")?))),
                "--degerlendir" => {
                    let log = PathBuf::from(d("--degerlendir")?);
                    let etiketler = PathBuf::from(d("--degerlendir")?);
                    komutlar.push(Komut::Degerlendir(log, etiketler));
                }
                "--degerlendir-json" => {
                    let log = PathBuf::from(d("--degerlendir-json")?);
                    let etiketler = PathBuf::from(d("--degerlendir-json")?);
                    komutlar.push(Komut::DegerlendirJson(log, etiketler));
                }
                "--tekrar-oynat" => komutlar.push(Komut::TekrarOynat {
                    log: PathBuf::from(d("--tekrar-oynat")?),
                    ozet: None,
                }),
                "--ozet" => ozet = Some(PathBuf::from(d("--ozet")?)),
                "--acikla" => komutlar.push(Komut::Acikla(d("--acikla")?)),
                "--hesap-acikla" => komutlar.push(Komut::HesapAcikla(d("--hesap-acikla")?)),
                "--tls-denetle" => komutlar.push(Komut::TlsDenetle(d("--tls-denetle")?)),
                diger if diger.starts_with("--") => {
                    return Err(format!("bilinmeyen seçenek: {diger}"));
                }
                yol => {
                    if log_yolu.is_some() {
                        return Err(format!("birden fazla log dosyası verildi: {yol}"));
                    }
                    log_yolu = Some(PathBuf::from(yol));
                }
            }
        }

        // `--panel` ile `--takip` birlikte geçerli (panel zaten canlı takip yapar).
        if takip || panel {
            komutlar.push(Komut::Servis { panel, bastan });
        }
        let mut komut = match komutlar.len() {
            0 => Komut::TekSeferlik,
            1 => komutlar.remove(0),
            _ => {
                let adlar: Vec<&str> = komutlar.iter().map(Komut::ad).collect();
                return Err(format!(
                    "{} birlikte kullanılamaz: her çağrı tek komut",
                    adlar.join(" ile ")
                ));
            }
        };

        if bastan && !matches!(komut, Komut::Servis { .. }) {
            return Err(String::from("--bastan sadece --takip ya da --panel ile kullanılabilir"));
        }
        match (&mut komut, ozet) {
            (Komut::TekrarOynat { ozet: hedef, .. }, Some(o)) => *hedef = Some(o),
            (_, Some(_)) => return Err(String::from("--ozet yalnızca --tekrar-oynat ile kullanılır")),
            (_, None) => {}
        }
        match (&mut komut, rol) {
            (Komut::KullaniciEkle { rol: hedef, .. }, Some(r)) => *hedef = r,
            (Komut::KullaniciEkle { .. }, None) => {
                return Err(String::from("--kullanici-ekle için --rol yonetici|analist gerekli"))
            }
            (_, Some(_)) => return Err(String::from("--rol yalnızca --kullanici-ekle ile kullanılır")),
            (_, None) => {}
        }
        let (log_izinli, db_izinli, site_izinli) = komut.izinli();
        let reddet = |secenek: &str| Err(format!("{secenek} {} ile kullanılmaz", komut.ad()));
        if log_yolu.is_some() && !log_izinli {
            return reddet("LOG_DOSYASI (log yolunu seçeneğin kendisine verin)");
        }
        if db_yolu.is_some() && !db_izinli {
            return reddet("--db");
        }
        if site_db.is_some() && !site_izinli {
            return reddet("--site-db");
        }

        Ok(Argumanlar {
            komut,
            log_yolu,
            db_yolu: db_yolu.unwrap_or_else(|| PathBuf::from("olaylar.db")),
            site_db,
            ayarlar_yolu: ayarlar_yolu.unwrap_or_else(|| PathBuf::from("ayarlar.json")),
        })
    }

    /// Panel kullanıcıları (8.14): ayarlar dosyasının yanında.
    pub fn kullanici_yolu(&self) -> PathBuf {
        self.ayarlar_yolu.with_file_name("panel-kullanicilar.json")
    }

    /// 8.14 öncesinin tek panel şifresi; kullanıcı dosyası yoksa buradan taşınır.
    pub fn eski_sifre_yolu(&self) -> PathBuf {
        self.ayarlar_yolu.with_file_name("panel-sifre.hash")
    }
}

/// `--db YOL` gibi değer alan bir seçeneğin değerini okur.
fn deger(argumanlar: &mut impl Iterator<Item = String>, secenek: &str) -> Result<String, String> {
    argumanlar
        .next()
        .ok_or_else(|| format!("{secenek} için bir değer gerekli"))
}

#[cfg(test)]
mod testler {
    use super::*;

    fn oku(argumanlar: &[&str]) -> Result<Argumanlar, String> {
        Argumanlar::oku(argumanlar.iter().map(|a| a.to_string()))
    }

    fn p(s: &str) -> PathBuf {
        PathBuf::from(s)
    }

    #[test]
    fn varsayilanlar() {
        let a = oku(&[]).unwrap();
        assert_eq!(a.komut, Komut::TekSeferlik);
        assert_eq!(a.log_yolu, None);
        assert_eq!(a.db_yolu, p("olaylar.db"));
        assert_eq!(a.ayarlar_yolu, p("ayarlar.json"));
        assert_eq!(a.site_db, None);
    }

    #[test]
    fn tum_secenekler() {
        let a = oku(&[
            "--panel",
            "--bastan",
            "--db",
            "x.db",
            "--site-db",
            "site.db",
            "--ayarlar",
            "a.json",
            "access.log",
        ])
        .unwrap();
        assert_eq!(
            a.komut,
            Komut::Servis {
                panel: true,
                bastan: true
            }
        );
        assert_eq!(a.log_yolu, Some(p("access.log")));
        assert_eq!(a.db_yolu, p("x.db"));
        assert_eq!(a.site_db, Some(p("site.db")));
        assert_eq!(a.ayarlar_yolu, p("a.json"));
    }

    /// 7.15 öncesinde geçerli olan (ve anlamlı) her kullanım aynı komuta çözülür.
    #[test]
    fn eski_gecerli_kullanimlar_ayni() {
        let durumlar: Vec<(&[&str], Komut)> = vec![
            (&["a.log"], Komut::TekSeferlik),
            (&["--db", "x.db", "--site-db", "s.db", "a.log"], Komut::TekSeferlik),
            (
                &["--takip"],
                Komut::Servis {
                    panel: false,
                    bastan: false,
                },
            ),
            (
                &["--takip", "--bastan", "a.log"],
                Komut::Servis {
                    panel: false,
                    bastan: true,
                },
            ),
            (
                &["--panel", "--takip"],
                Komut::Servis {
                    panel: true,
                    bastan: false,
                },
            ),
            (&["--dogrula", "--db", "x.db", "--ayarlar", "a.json"], Komut::Dogrula),
            (&["--capa-yaz", "--db", "x.db"], Komut::CapaYaz),
            (&["--korelasyon", "--db", "x.db"], Komut::Korelasyon),
            (&["--acikla-alarm", "7", "--db", "x.db"], Komut::AciklaAlarm(7)),
            (&["--sigma-kontrol", "k"], Komut::SigmaKontrol(p("k"))),
            (
                &["--kullanici-ekle", "ayse", "--rol", "yonetici", "--ayarlar", "a.json"],
                Komut::KullaniciEkle {
                    ad: String::from("ayse"),
                    rol: Rol::Yonetici,
                },
            ),
            (
                &["--kullanici-sifirla", "ayse"],
                Komut::KullaniciSifirla(String::from("ayse")),
            ),
            (
                &["--benchmark", "a.log", "--ayarlar", "a.json"],
                Komut::Benchmark(p("a.log")),
            ),
            (
                &["--degerlendir", "a.log", "e.csv", "--ayarlar", "y.json"],
                Komut::Degerlendir(p("a.log"), p("e.csv")),
            ),
            (
                &["--tekrar-oynat", "a.log", "--ozet", "o.json"],
                Komut::TekrarOynat {
                    log: p("a.log"),
                    ozet: Some(p("o.json")),
                },
            ),
            (
                &["--ozet", "o.json", "--tekrar-oynat", "a.log"],
                Komut::TekrarOynat {
                    log: p("a.log"),
                    ozet: Some(p("o.json")),
                },
            ),
            (&["--acikla", "a.log:3"], Komut::Acikla(String::from("a.log:3"))),
            (
                &["--hesap-acikla", "ayse", "--site-db", "site.db"],
                Komut::HesapAcikla(String::from("ayse")),
            ),
            (
                &["--tls-denetle", "127.0.0.1:8443"],
                Komut::TlsDenetle(String::from("127.0.0.1:8443")),
            ),
        ];
        for (args, beklenen) in durumlar {
            assert_eq!(oku(args).map(|a| a.komut), Ok(beklenen), "{args:?}");
        }
    }

    #[test]
    fn hatali_kullanimlar() {
        assert!(oku(&["--db"]).is_err());
        assert!(oku(&["--site-db"]).is_err());
        assert!(oku(&["--ayarlar"]).is_err());
        assert!(oku(&["--bilinmeyen"]).is_err());
        assert!(oku(&["a.log", "b.log"]).is_err());
        assert!(oku(&["--bastan"]).is_err());
        assert!(oku(&["--degerlendir", "a.log"]).is_err(), "etiket dosyası eksik");
        assert!(oku(&["--benchmark", "a.log", "--panel"]).is_err());
        assert!(oku(&["--tekrar-oynat", "a.log", "--takip"]).is_err());
        assert!(oku(&["--tekrar-oynat", "a.log", "--benchmark", "b.log"]).is_err());
        assert!(oku(&["--ozet", "o.json"]).is_err(), "--ozet tek başına anlamsız");
        assert!(oku(&["--kullanici-ekle", "ayse"]).is_err(), "rol açıkça verilmeli");
        assert!(oku(&["--kullanici-ekle", "ayse", "--rol", "admin"]).is_err());
        assert!(oku(&["--panel", "--rol", "analist"]).is_err());
        // Kaldırılan seçenek yerine geçeni söyler.
        let h = oku(&["--panel-sifresi-sifirla"]).unwrap_err();
        assert!(h.contains("--kullanici-sifirla"), "{h}");
    }

    /// Uyumsuz birleşimler hata vermeli (önceden bazılarında önce gelen dal kazanıyordu).
    #[test]
    fn uyumsuz_birlesimler_hata() {
        for args in [
            &["--dogrula", "--panel"][..],
            &["--dogrula", "--takip"],
            &["--dogrula", "--capa-yaz"],
            &["--capa-yaz", "--panel"],
            &["--korelasyon", "--dogrula"],
            &["--korelasyon", "--site-db", "s.db"],
            &["--sigma-kontrol", "k", "--db", "x.db"],
            &["--kullanici-sifirla", "ayse", "--takip"],
            &["--kullanici-ekle", "ayse", "--rol", "analist", "--dogrula"],
            &["--dogrula", "a.log"],
            &["--dogrula", "--site-db", "s.db"],
            &["--acikla", "satir", "--db", "x.db"],
            &["--benchmark", "a.log", "--db", "x.db"],
            &["--tls-denetle", "127.0.0.1:443", "--site-db", "s.db"],
            &["--dogrula", "--bastan"],
        ] {
            assert!(oku(args).is_err(), "{args:?} kabul edildi");
        }
        // Hata hangi seçeneklerin çakıştığını söyler.
        let h = oku(&["--dogrula", "--panel"]).unwrap_err();
        assert!(h.contains("--dogrula") && h.contains("--panel"), "{h}");
        let h = oku(&["--acikla", "x", "--db", "x.db"]).unwrap_err();
        assert!(h.contains("--db") && h.contains("--acikla"), "{h}");
    }
}
