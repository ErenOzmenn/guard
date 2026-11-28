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
//   --panel-sifresi-sifirla  Panel için yeni rastgele şifre üret, ekrana yaz ve çık.
//   --benchmark LOG           Hız (ve `--features olcum` ile bellek) ölçümü; alarm gönderilmez.
//   --degerlendir LOG CSV     loggen etiketlerine göre precision/recall/yanlış pozitif.
//   --tekrar-oynat LOG        Eski logu dedektörlerden geçir; Telegram'a ve denetim kaydına YAZMAZ.
//   --ozet DOSYA              --tekrar-oynat sonucunu JSON olarak da yaz.
//   --acikla SATIR|DOSYA:N    Bir log satırının neden alarm verdiğini/vermediğini açıkla.
//   --hesap-acikla KULLANICI  Site DB'sinden kullanıcının risk etkenlerini ve skorunu göster.
//   --tls-denetle H:P[,H:P]   Kendi sunucularının sertifika bitişi, adı, protokolü (yalnızca kendi hedeflerin).
//   LOG_DOSYASI    İzlenecek log (ayarlar dosyasındakinin yerine geçer).

use std::path::PathBuf;

#[derive(Debug, PartialEq)]
pub struct Argumanlar {
    pub log_yolu: Option<PathBuf>,
    pub db_yolu: PathBuf,
    pub site_db: Option<PathBuf>,
    pub ayarlar_yolu: PathBuf,
    pub takip: bool,
    pub bastan: bool,
    pub panel: bool,
    pub dogrula: bool,
    pub capa_yaz: bool,
    pub sifre_sifirla: bool,
    pub benchmark: Option<PathBuf>,
    /// (log, etiketler.csv)
    pub degerlendir: Option<(PathBuf, PathBuf)>,
    pub tekrar_oynat: Option<PathBuf>,
    pub ozet: Option<PathBuf>,
    pub acikla: Option<String>,
    pub hesap_acikla: Option<String>,
    pub tls_denetle: Option<String>,
}

impl Argumanlar {
    /// Argümanları okur. Program adı (ilk argüman) dahil EDİLMEMELİ.
    /// `impl Iterator`: Vec, env::args() ya da testteki dizi; hepsini kabul eder.
    pub fn oku(argumanlar: impl Iterator<Item = String>) -> Result<Argumanlar, String> {
        let mut a = Argumanlar {
            log_yolu: None,
            db_yolu: PathBuf::from("olaylar.db"),
            site_db: None,
            ayarlar_yolu: PathBuf::from("ayarlar.json"),
            takip: false,
            bastan: false,
            panel: false,
            dogrula: false,
            capa_yaz: false,
            sifre_sifirla: false,
            benchmark: None,
            degerlendir: None,
            tekrar_oynat: None,
            ozet: None,
            acikla: None,
            hesap_acikla: None,
            tls_denetle: None,
        };

        let mut argumanlar = argumanlar;
        while let Some(arguman) = argumanlar.next() {
            match arguman.as_str() {
                "--panel" => a.panel = true,
                "--takip" => a.takip = true,
                "--bastan" => a.bastan = true,
                "--dogrula" => a.dogrula = true,
                "--capa-yaz" => a.capa_yaz = true,
                "--panel-sifresi-sifirla" => a.sifre_sifirla = true,
                "--db" => a.db_yolu = PathBuf::from(deger(&mut argumanlar, "--db")?),
                "--site-db" => a.site_db = Some(PathBuf::from(deger(&mut argumanlar, "--site-db")?)),
                "--ayarlar" => a.ayarlar_yolu = PathBuf::from(deger(&mut argumanlar, "--ayarlar")?),
                "--benchmark" => a.benchmark = Some(PathBuf::from(deger(&mut argumanlar, "--benchmark")?)),
                "--degerlendir" => {
                    let log = PathBuf::from(deger(&mut argumanlar, "--degerlendir")?);
                    let etiketler = PathBuf::from(deger(&mut argumanlar, "--degerlendir")?);
                    a.degerlendir = Some((log, etiketler));
                }
                "--tekrar-oynat" => a.tekrar_oynat = Some(PathBuf::from(deger(&mut argumanlar, "--tekrar-oynat")?)),
                "--ozet" => a.ozet = Some(PathBuf::from(deger(&mut argumanlar, "--ozet")?)),
                "--acikla" => a.acikla = Some(deger(&mut argumanlar, "--acikla")?),
                "--hesap-acikla" => a.hesap_acikla = Some(deger(&mut argumanlar, "--hesap-acikla")?),
                "--tls-denetle" => a.tls_denetle = Some(deger(&mut argumanlar, "--tls-denetle")?),
                diger if diger.starts_with("--") => {
                    return Err(format!("bilinmeyen seçenek: {diger}"));
                }
                yol => {
                    if a.log_yolu.is_some() {
                        return Err(format!("birden fazla log dosyası verildi: {yol}"));
                    }
                    a.log_yolu = Some(PathBuf::from(yol));
                }
            }
        }

        if a.bastan && !(a.takip || a.panel) {
            return Err(String::from("--bastan sadece --takip ya da --panel ile kullanılabilir"));
        }
        let cevrimdisi = [
            a.benchmark.is_some(),
            a.degerlendir.is_some(),
            a.tekrar_oynat.is_some(),
            a.acikla.is_some(),
            a.hesap_acikla.is_some(),
            a.tls_denetle.is_some(),
        ];
        if cevrimdisi.iter().filter(|x| **x).count() > 1 {
            return Err(String::from(
                "--benchmark, --degerlendir ve --tekrar-oynat aynı anda kullanılamaz",
            ));
        }
        if a.cevrimdisi_mod() && (a.canli() || a.log_yolu.is_some() || a.dogrula) {
            return Err(String::from(
                "--benchmark / --degerlendir / --tekrar-oynat tek başına kullanılır (log yolunu seçeneğin kendisine verin)",
            ));
        }
        if a.ozet.is_some() && a.tekrar_oynat.is_none() {
            return Err(String::from("--ozet yalnızca --tekrar-oynat ile kullanılır"));
        }
        Ok(a)
    }

    /// Olay veritabanını ve alarm kanallarını hiç açmayan modlardan biri mi?
    pub fn cevrimdisi_mod(&self) -> bool {
        self.benchmark.is_some()
            || self.degerlendir.is_some()
            || self.tekrar_oynat.is_some()
            || self.acikla.is_some()
            || self.hesap_acikla.is_some()
            || self.tls_denetle.is_some()
    }

    /// Panel şifresinin hash'inin tutulduğu dosya: ayarlar dosyasının yanında.
    pub fn sifre_yolu(&self) -> PathBuf {
        self.ayarlar_yolu.with_file_name("panel-sifre.hash")
    }

    /// Canlı mod mu (panelli ya da panelsiz)?
    pub fn canli(&self) -> bool {
        self.takip || self.panel
    }
}

/// `--db YOL` gibi değer alan bir seçeneğin değerini okur.
fn deger(argumanlar: &mut impl Iterator<Item = String>, secenek: &str) -> Result<String, String> {
    argumanlar
        .next()
        .ok_or_else(|| format!("{secenek} için bir dosya yolu gerekli"))
}

#[cfg(test)]
mod testler {
    use super::*;

    fn oku(argumanlar: &[&str]) -> Result<Argumanlar, String> {
        Argumanlar::oku(argumanlar.iter().map(|a| a.to_string()))
    }

    #[test]
    fn varsayilanlar() {
        let a = oku(&[]).unwrap();
        assert_eq!(a.log_yolu, None);
        assert_eq!(a.db_yolu, PathBuf::from("olaylar.db"));
        assert_eq!(a.ayarlar_yolu, PathBuf::from("ayarlar.json"));
        assert_eq!(a.site_db, None);
        assert!(!a.takip && !a.bastan && !a.panel && !a.canli());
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
        assert_eq!(a.log_yolu, Some(PathBuf::from("access.log")));
        assert_eq!(a.db_yolu, PathBuf::from("x.db"));
        assert_eq!(a.site_db, Some(PathBuf::from("site.db")));
        assert_eq!(a.ayarlar_yolu, PathBuf::from("a.json"));
        assert!(a.panel && a.bastan && a.canli());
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
    }

    #[test]
    fn olcum_secenekleri() {
        let a = oku(&["--benchmark", "a.log"]).unwrap();
        assert_eq!(a.benchmark, Some(PathBuf::from("a.log")));
        let a = oku(&["--degerlendir", "a.log", "e.csv"]).unwrap();
        assert_eq!(a.degerlendir, Some((PathBuf::from("a.log"), PathBuf::from("e.csv"))));
    }
}
