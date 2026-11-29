//! Denetim komutları (`--dogrula`, `--capa-yaz`): olay veritabanını SALT-OKUNUR açar.
//!
//! İkisi de veritabanını değiştirmemeli: yanlış yol verilince boş bir veritabanı oluşturup "SAĞLAM: 0 kayıt"
//! demek, "denetim geçti" izlenimi verir. Bu yüzden dosya yoksa ya da şeması güncel değilse (göç gerekiyorsa)
//! hata verilir; şema göçü yalnızca servisin kendisi açınca yapılır (bkz. docs/gunluk.md, 7.1).

use crate::capa;
use crate::storage::OlayDeposu;
use std::io::Write;
use std::path::Path;

/// `--dogrula`: zinciri ve çapaları doğrular, sonucu `cikti`ya yazar. Çıkış kodu: 0 sağlam, 1 bozuk/hata.
pub fn dogrula_komutu(db: &Path, capa_dosyasi: &Path, cikti: &mut dyn Write) -> i32 {
    let depo = match OlayDeposu::salt_okunur_ac(db) {
        Ok(d) => d,
        Err(h) => {
            let _ = writeln!(cikti, "Hata: {h}");
            return 1;
        }
    };
    let zincir = zinciri_dogrula(&depo, db, cikti);
    let capa = capa_dogrula(&depo, capa_dosyasi, cikti);
    zincir.max(capa)
}

/// `--capa-yaz`: zincirin şu anki halini çapa dosyasına ekler (veritabanına yazmaz). 0 başarı, 1 hata.
pub fn capa_yaz_komutu(db: &Path, capa_dosyasi: &Path, cikti: &mut dyn Write) -> i32 {
    let depo = match OlayDeposu::salt_okunur_ac(db) {
        Ok(d) => d,
        Err(h) => {
            let _ = writeln!(cikti, "Hata: {h}");
            return 1;
        }
    };
    match capa::gerekirse_capa_ekle(&depo, capa_dosyasi) {
        Ok(Some(c)) => {
            let _ = writeln!(
                cikti,
                "Çapa eklendi ({}): kayıt #{} {}",
                capa_dosyasi.display(),
                c.son_id,
                c.son_hash
            );
            0
        }
        Ok(None) => {
            let _ = writeln!(cikti, "Çapa güncel ya da zincir boş ({})", capa_dosyasi.display());
            0
        }
        Err(h) => {
            let _ = writeln!(cikti, "Hata: {h}");
            1
        }
    }
}

fn zinciri_dogrula(depo: &OlayDeposu, db: &Path, cikti: &mut dyn Write) -> i32 {
    match depo.zinciri_dogrula() {
        Ok(r) if r.saglam && r.kayit_sayisi == 0 => {
            // Hata değil (yeni kurulum), ama "sağlam" kelimesinin bir şey kanıtlamadığı açıkça söylensin.
            let _ = writeln!(
                cikti,
                "Denetim zinciri SAĞLAM ama BOŞ: 0 kayıt ({}); doğrulanacak alarm yok",
                db.display()
            );
            0
        }
        Ok(r) if r.saglam => {
            let _ = writeln!(
                cikti,
                "Denetim zinciri SAĞLAM: {} kayıt ({})",
                r.kayit_sayisi,
                db.display()
            );
            let _ = writeln!(cikti, "Son hash: {}", r.son_hash);
            0
        }
        Ok(r) => {
            let _ = writeln!(
                cikti,
                "Denetim zinciri BOZUK: kayıt #{} -> {}",
                r.ilk_bozuk_id.unwrap_or(0),
                r.neden.unwrap_or_default()
            );
            1
        }
        Err(h) => {
            let _ = writeln!(cikti, "Hata: zincir okunamadı: {h}");
            1
        }
    }
}

/// Çapa kısmı: her çapadaki kayıt veritabanında aynı hash'le duruyor mu (0 sağlam ya da çapa yok, 1 bozuk).
fn capa_dogrula(depo: &OlayDeposu, yol: &Path, cikti: &mut dyn Write) -> i32 {
    let capalar = match capa::capalari_oku(yol) {
        Ok(c) => c,
        Err(h) => {
            let _ = writeln!(cikti, "Hata: çapa dosyası: {h}");
            return 1;
        }
    };
    if capalar.is_empty() {
        let _ = writeln!(
            cikti,
            "Çapa yok ({}): sondan silme denetlenemedi (--capa-yaz)",
            yol.display()
        );
        return 0;
    }
    match capa::capa_dogrula(depo, &capalar) {
        Ok(r) if r.saglam => {
            let _ = writeln!(cikti, "Çapalar SAĞLAM: {} çapa ({})", r.capa_sayisi, yol.display());
            0
        }
        Ok(r) => {
            let _ = writeln!(cikti, "Çapa FARKI: {}", r.sorun.unwrap_or_default());
            1
        }
        Err(h) => {
            let _ = writeln!(cikti, "Hata: çapa doğrulanamadı: {h}");
            1
        }
    }
}

#[cfg(test)]
mod testler {
    use super::*;
    use crate::detectors::Alarm;
    use chrono::DateTime;
    use rusqlite::Connection;
    use std::fs;
    use std::path::PathBuf;

    fn gecici(ad: &str) -> PathBuf {
        let yol = std::env::temp_dir().join(format!("pg-denetim-{}-{ad}", std::process::id()));
        let _ = fs::remove_file(&yol);
        yol
    }

    fn alarm(sn: u32) -> Alarm {
        Alarm {
            tur: "brute_force",
            ip: String::from("203.0.113.9"),
            zaman: DateTime::parse_from_rfc3339(&format!("2026-11-29T10:00:{sn:02}+03:00")).unwrap(),
            aciklama: format!("kayıt {sn}"),
            kanit: Vec::new(),
        }
    }

    fn calistir(f: fn(&Path, &Path, &mut dyn Write) -> i32, db: &Path, capa: &Path) -> (i32, String) {
        let mut cikti = Vec::new();
        let kod = f(db, capa, &mut cikti);
        (kod, String::from_utf8_lossy(&cikti).into_owned())
    }

    #[test]
    fn olmayan_yol_hata_verir_ve_dosya_olusmaz() {
        let db = gecici("yok.db");
        let capa = gecici("yok.capa");
        let (kod, metin) = calistir(dogrula_komutu, &db, &capa);
        assert_ne!(kod, 0, "{metin}");
        assert!(metin.contains("yok"), "{metin}");
        assert!(!db.exists(), "--dogrula veritabanı oluşturdu");

        let (kod, metin) = calistir(capa_yaz_komutu, &db, &capa);
        assert_ne!(kod, 0, "{metin}");
        assert!(!db.exists(), "--capa-yaz veritabanı oluşturdu");
        assert!(!capa.exists());
    }

    #[test]
    fn dogrulama_dosyayi_degistirmez() {
        let db = gecici("degismez.db");
        let capa = gecici("degismez.capa");
        {
            let depo = OlayDeposu::ac(&db).unwrap();
            for sn in 1..=3 {
                depo.kaydet(&alarm(sn)).unwrap();
            }
        }
        assert_eq!(calistir(capa_yaz_komutu, &db, &capa).0, 0);
        let once = fs::read(&db).unwrap();
        let once_zaman = fs::metadata(&db).unwrap().modified().unwrap();
        let (kod, metin) = calistir(dogrula_komutu, &db, &capa);
        assert_eq!(kod, 0, "{metin}");
        assert!(metin.contains("SAĞLAM: 3 kayıt"), "{metin}");
        assert!(metin.contains("Çapalar SAĞLAM"), "{metin}");
        assert_eq!(fs::read(&db).unwrap(), once);
        assert_eq!(fs::metadata(&db).unwrap().modified().unwrap(), once_zaman);
        let _ = fs::remove_file(&db);
        let _ = fs::remove_file(&capa);
    }

    #[test]
    fn kurcalanmis_kayit_salt_okunur_acilista_da_yakalanir() {
        let db = gecici("kurcalanmis.db");
        let capa = gecici("kurcalanmis.capa");
        {
            let depo = OlayDeposu::ac(&db).unwrap();
            for sn in 1..=3 {
                depo.kaydet(&alarm(sn)).unwrap();
            }
        }
        {
            let saldirgan = Connection::open(&db).unwrap();
            saldirgan
                .execute_batch(
                    "DROP TRIGGER alarmlar_degistirilemez;
                     UPDATE alarmlar SET ip = '192.0.2.200' WHERE id = 2;",
                )
                .unwrap();
        }
        let (kod, metin) = calistir(dogrula_komutu, &db, &capa);
        assert_eq!(kod, 1, "{metin}");
        assert!(metin.contains("BOZUK: kayıt #2"), "{metin}");
        let _ = fs::remove_file(&db);
    }

    #[test]
    fn bos_gecerli_sema_acikca_bos_der() {
        let db = gecici("bos.db");
        let capa = gecici("bos.capa");
        drop(OlayDeposu::ac(&db).unwrap());
        let (kod, metin) = calistir(dogrula_komutu, &db, &capa);
        assert_eq!(kod, 0, "{metin}");
        assert!(metin.contains("BOŞ: 0 kayıt"), "{metin}");
        let _ = fs::remove_file(&db);
    }

    #[test]
    fn eski_sema_goc_gerekli_der() {
        let db = gecici("eski.db");
        let capa = gecici("eski.capa");
        {
            let b = Connection::open(&db).unwrap();
            b.execute_batch(
                "CREATE TABLE alarmlar (id INTEGER PRIMARY KEY AUTOINCREMENT, tur TEXT NOT NULL,
                   ip TEXT NOT NULL, zaman TEXT NOT NULL, aciklama TEXT NOT NULL,
                   kaydedilme TEXT NOT NULL DEFAULT (datetime('now')), UNIQUE (tur, ip, zaman));",
            )
            .unwrap();
        }
        let once = fs::read(&db).unwrap();
        let (kod, metin) = calistir(dogrula_komutu, &db, &capa);
        assert_eq!(kod, 1, "{metin}");
        assert!(metin.contains("göç gerekli"), "{metin}");
        assert_eq!(fs::read(&db).unwrap(), once, "salt-okunur açılış şemayı göç ettirdi");
        let _ = fs::remove_file(&db);
    }
}
