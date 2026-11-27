// Komut satırı ayarları ve dedektör eşikleri.
//
// Kullanım:
//   portfoy-guard [--takip] [--bastan] [--db YOL] [--site-db YOL] [LOG_DOSYASI]
//
//   (seçenek yok)  Dosyayı bir kez baştan sona tara, özet yazdır.
//   --takip        Dosyayı canlı takip et (Ctrl+C ile durur).
//   --bastan       --takip ile: mevcut satırları da işle (varsayılan: sadece yeniler).
//   --db YOL       Alarm veritabanı (varsayılan: olaylar.db).
//   --site-db YOL  Sitenin veritabanı: SALT-OKUNUR açılır, hesap riski analiz edilir.

use std::path::PathBuf;

/// Brute force: bu kadar başarısız deneme...
pub const BRUTE_FORCE_ESIK: usize = 5;
/// ...bu kadar saniye içinde olursa alarm.
pub const BRUTE_FORCE_PENCERE_SN: i64 = 60;
/// Canlı takipte site veritabanının kaç saniyede bir kontrol edileceği.
pub const SITE_DB_KONTROL_SN: u64 = 5;

#[derive(Debug, PartialEq)]
pub struct Ayarlar {
    pub log_yolu: PathBuf,
    pub db_yolu: PathBuf,
    pub site_db: Option<PathBuf>,
    pub takip: bool,
    pub bastan: bool,
}

impl Ayarlar {
    /// Argümanları okur. Program adı (ilk argüman) dahil EDİLMEMELİ.
    /// `impl Iterator`: Vec, env::args() ya da testteki dizi; hepsini kabul eder.
    pub fn argumanlardan(argumanlar: impl Iterator<Item = String>) -> Result<Ayarlar, String> {
        let mut ayarlar = Ayarlar {
            log_yolu: PathBuf::from("test-data/sample.log"),
            db_yolu: PathBuf::from("olaylar.db"),
            site_db: None,
            takip: false,
            bastan: false,
        };
        let mut log_verildi = false;

        let mut argumanlar = argumanlar;
        while let Some(arguman) = argumanlar.next() {
            match arguman.as_str() {
                "--takip" => ayarlar.takip = true,
                "--bastan" => ayarlar.bastan = true,
                "--db" => match argumanlar.next() {
                    Some(yol) => ayarlar.db_yolu = PathBuf::from(yol),
                    None => return Err(String::from("--db için bir dosya yolu gerekli")),
                },
                "--site-db" => match argumanlar.next() {
                    Some(yol) => ayarlar.site_db = Some(PathBuf::from(yol)),
                    None => return Err(String::from("--site-db için bir dosya yolu gerekli")),
                },
                diger if diger.starts_with("--") => {
                    return Err(format!("bilinmeyen seçenek: {diger}"));
                }
                yol => {
                    if log_verildi {
                        return Err(format!("birden fazla log dosyası verildi: {yol}"));
                    }
                    ayarlar.log_yolu = PathBuf::from(yol);
                    log_verildi = true;
                }
            }
        }

        if ayarlar.bastan && !ayarlar.takip {
            return Err(String::from("--bastan sadece --takip ile kullanılabilir"));
        }
        Ok(ayarlar)
    }
}

#[cfg(test)]
mod testler {
    use super::*;

    fn oku(argumanlar: &[&str]) -> Result<Ayarlar, String> {
        Ayarlar::argumanlardan(argumanlar.iter().map(|a| a.to_string()))
    }

    #[test]
    fn varsayilanlar() {
        let a = oku(&[]).unwrap();
        assert_eq!(a.log_yolu, PathBuf::from("test-data/sample.log"));
        assert_eq!(a.db_yolu, PathBuf::from("olaylar.db"));
        assert_eq!(a.site_db, None);
        assert!(!a.takip && !a.bastan);
    }

    #[test]
    fn tum_secenekler() {
        let a = oku(&["--takip", "--bastan", "--db", "x.db", "--site-db", "site.db", "access.log"]).unwrap();
        assert_eq!(a.log_yolu, PathBuf::from("access.log"));
        assert_eq!(a.db_yolu, PathBuf::from("x.db"));
        assert_eq!(a.site_db, Some(PathBuf::from("site.db")));
        assert!(a.takip && a.bastan);
    }

    #[test]
    fn hatali_kullanimlar() {
        assert!(oku(&["--db"]).is_err());
        assert!(oku(&["--site-db"]).is_err());
        assert!(oku(&["--bilinmeyen"]).is_err());
        assert!(oku(&["a.log", "b.log"]).is_err());
        assert!(oku(&["--bastan"]).is_err());
    }
}
