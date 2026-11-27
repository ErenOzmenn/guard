// Sitenin veritabanını SALT-OKUNUR okur ve yeni hesap olaylarını çıkarır.
//
// Üç katmanlı koruma: dosya salt-okunur bayrakla açılır, bağlantıda `query_only` açılır,
// ve burada sadece SELECT sorguları vardır. Gerçek sitede buna ek olarak
// veritabanı kullanıcısının kendisi de sadece SELECT yetkili olmalı.

use chrono::{DateTime, FixedOffset, Local};
use rusqlite::{params, Connection, OpenFlags};
use std::path::Path;
use std::time::Duration;

/// Sitede olan ve hesap güvenliğini ilgilendiren bir olay.
#[derive(Debug, Clone, PartialEq)]
pub enum HesapOlayi {
    Giris {
        kullanici: String,
        ip: String,
        basarili: bool,
        zaman: DateTime<FixedOffset>,
    },
    SifreDegisikligi {
        kullanici: String,
        ip: String,
        zaman: DateTime<FixedOffset>,
    },
    Islem {
        kullanici: String,
        sembol: String,
        tur: String,
        /// adet * fiyat
        tutar: f64,
        zaman: DateTime<FixedOffset>,
    },
}

impl HesapOlayi {
    pub fn zaman(&self) -> DateTime<FixedOffset> {
        match self {
            HesapOlayi::Giris { zaman, .. }
            | HesapOlayi::SifreDegisikligi { zaman, .. }
            | HesapOlayi::Islem { zaman, .. } => *zaman,
        }
    }

    pub fn kullanici(&self) -> &str {
        match self {
            HesapOlayi::Giris { kullanici, .. }
            | HesapOlayi::SifreDegisikligi { kullanici, .. }
            | HesapOlayi::Islem { kullanici, .. } => kullanici,
        }
    }
}

pub struct SiteVeritabani {
    baglanti: Connection,
    // Her tablodan en son okunan satırın id'si: bir sonraki okumada sadece yeniler gelir.
    son_giris_id: i64,
    son_sifre_id: i64,
    son_islem_id: i64,
}

impl SiteVeritabani {
    pub fn ac(yol: &Path) -> rusqlite::Result<Self> {
        let baglanti = Connection::open_with_flags(
            yol,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        // Site o an yazıyorsa hemen hata verme, en fazla 2 sn bekle.
        baglanti.busy_timeout(Duration::from_secs(2))?;
        baglanti.pragma_update(None, "query_only", true)?;
        Ok(SiteVeritabani {
            baglanti,
            son_giris_id: 0,
            son_sifre_id: 0,
            son_islem_id: 0,
        })
    }

    /// Son çağrıdan beri eklenen olaylar, zamana göre sıralı.
    /// İlk çağrı bütün geçmişi döner (analizci kullanıcıların "normal"ini buradan öğrenir).
    pub fn yeni_olaylar(&mut self) -> rusqlite::Result<Vec<HesapOlayi>> {
        let mut olaylar = Vec::new();

        let mut sorgu = self.baglanti.prepare(
            "SELECT id, kullanici_adi, ip, basarili, zaman
               FROM giris_denemeleri WHERE id > ?1 ORDER BY id",
        )?;
        let satirlar = sorgu.query_map(params![self.son_giris_id], |s| {
            Ok((s.get::<_, i64>(0)?, s.get(1)?, s.get(2)?, s.get(3)?, s.get::<_, String>(4)?))
        })?;
        for satir in satirlar {
            let (id, kullanici, ip, basarili, zaman) = satir?;
            self.son_giris_id = id;
            if let Some(zaman) = zaman_coz(&zaman) {
                olaylar.push(HesapOlayi::Giris { kullanici, ip, basarili, zaman });
            }
        }

        let mut sorgu = self.baglanti.prepare(
            "SELECT s.id, k.kullanici_adi, s.ip, s.zaman
               FROM sifre_degisiklikleri s JOIN kullanicilar k ON k.id = s.kullanici_id
              WHERE s.id > ?1 ORDER BY s.id",
        )?;
        let satirlar = sorgu.query_map(params![self.son_sifre_id], |s| {
            Ok((s.get::<_, i64>(0)?, s.get(1)?, s.get(2)?, s.get::<_, String>(3)?))
        })?;
        for satir in satirlar {
            let (id, kullanici, ip, zaman) = satir?;
            self.son_sifre_id = id;
            if let Some(zaman) = zaman_coz(&zaman) {
                olaylar.push(HesapOlayi::SifreDegisikligi { kullanici, ip, zaman });
            }
        }

        let mut sorgu = self.baglanti.prepare(
            "SELECT i.id, k.kullanici_adi, i.sembol, i.tur, i.adet * i.fiyat, i.zaman
               FROM islemler i JOIN kullanicilar k ON k.id = i.kullanici_id
              WHERE i.id > ?1 ORDER BY i.id",
        )?;
        let satirlar = sorgu.query_map(params![self.son_islem_id], |s| {
            Ok((
                s.get::<_, i64>(0)?,
                s.get(1)?,
                s.get(2)?,
                s.get(3)?,
                s.get(4)?,
                s.get::<_, String>(5)?,
            ))
        })?;
        for satir in satirlar {
            let (id, kullanici, sembol, tur, tutar, zaman) = satir?;
            self.son_islem_id = id;
            if let Some(zaman) = zaman_coz(&zaman) {
                olaylar.push(HesapOlayi::Islem { kullanici, sembol, tur, tutar, zaman });
            }
        }

        // Kararlı sıralama: aynı saniyedeki olaylar giriş -> şifre -> işlem sırasında kalır.
        olaylar.sort_by_key(|o| o.zaman());
        Ok(olaylar)
    }
}

/// "2026-11-27T12:00:00Z" -> yerel saatte tarih. Site UTC kaydediyor, loglar yerel saatte;
/// alarmlar karışık görünmesin diye hepsini yerel saate çeviriyoruz.
/// Bozuk değer programı durdurmaz, olay atlanır.
fn zaman_coz(metin: &str) -> Option<DateTime<FixedOffset>> {
    match DateTime::parse_from_rfc3339(metin) {
        Ok(z) => Some(z.with_timezone(&Local).fixed_offset()),
        Err(_) => {
            eprintln!("Uyarı: site veritabanında geçersiz zaman atlandı: {metin:?}");
            None
        }
    }
}

#[cfg(test)]
mod testler {
    use super::*;
    use std::path::PathBuf;

    /// Demo sitenin şemasının sade bir kopyasıyla geçici veritabanı oluşturur.
    fn ornek_db(ad: &str) -> PathBuf {
        let yol = std::env::temp_dir().join(format!("pg-site-{}-{ad}.db", std::process::id()));
        let _ = std::fs::remove_file(&yol);
        let b = Connection::open(&yol).unwrap();
        b.execute_batch(
            "CREATE TABLE kullanicilar (id INTEGER PRIMARY KEY, kullanici_adi TEXT);
             CREATE TABLE giris_denemeleri (id INTEGER PRIMARY KEY, kullanici_adi TEXT, ip TEXT, basarili INTEGER, zaman TEXT);
             CREATE TABLE sifre_degisiklikleri (id INTEGER PRIMARY KEY, kullanici_id INTEGER, ip TEXT, zaman TEXT);
             CREATE TABLE islemler (id INTEGER PRIMARY KEY, kullanici_id INTEGER, sembol TEXT, tur TEXT, adet INTEGER, fiyat REAL, zaman TEXT);
             INSERT INTO kullanicilar VALUES (1, 'ali');
             INSERT INTO giris_denemeleri VALUES (1, 'ali', '192.0.2.1', 1, '2026-11-27T10:00:00Z');
             INSERT INTO islemler VALUES (1, 1, 'THYAO', 'alim', 10, 100.0, '2026-11-27T10:05:00Z');
             INSERT INTO sifre_degisiklikleri VALUES (1, 1, '192.0.2.1', '2026-11-27T10:02:00Z');",
        )
        .unwrap();
        yol
    }

    #[test]
    fn olaylar_zamana_gore_sirali_ve_sadece_yeniler_gelir() {
        let yol = ornek_db("sira");
        let mut site = SiteVeritabani::ac(&yol).unwrap();

        let olaylar = site.yeni_olaylar().unwrap();
        assert_eq!(olaylar.len(), 3);
        assert!(matches!(olaylar[0], HesapOlayi::Giris { .. }));
        assert!(matches!(olaylar[1], HesapOlayi::SifreDegisikligi { .. }));
        assert!(matches!(olaylar[2], HesapOlayi::Islem { tutar, .. } if tutar == 1000.0));

        // Yeni satır yoksa boş; yeni satır eklenince sadece o gelir.
        assert!(site.yeni_olaylar().unwrap().is_empty());
        Connection::open(&yol)
            .unwrap()
            .execute("INSERT INTO islemler VALUES (2, 1, 'ASELS', 'satim', 5, 50.0, '2026-11-27T10:10:00Z')", [])
            .unwrap();
        assert_eq!(site.yeni_olaylar().unwrap().len(), 1);

        drop(site);
        let _ = std::fs::remove_file(&yol);
    }

    #[test]
    fn veritabanina_yazilamaz() {
        let yol = ornek_db("yazma");
        let site = SiteVeritabani::ac(&yol).unwrap();
        let sonuc = site.baglanti.execute("DELETE FROM islemler", []);
        assert!(sonuc.is_err(), "salt-okunur bağlantı yazabilmemeli");

        drop(site);
        let _ = std::fs::remove_file(&yol);
    }
}
