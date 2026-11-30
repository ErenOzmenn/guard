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

/// Site veritabanından okunan olay ve kaynağı (tablo + satır id): kalıcı olay kimliğinin girdisi (8.2).
#[derive(Debug, Clone, PartialEq)]
pub struct SiteOlayi {
    pub tablo: &'static str,
    pub id: i64,
    pub olay: HesapOlayi,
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
        let baglanti =
            Connection::open_with_flags(yol, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX)?;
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
    ///
    /// Hata davranışı (olay kaybı olmasın, tek kötü satır izlemeyi durdurmasın):
    /// - Değeri okunamayan satır (NULL, yanlış tür, bozuk zaman) uyarıyla ATLANIR, id ilerler.
    /// - Sorgu düzeyinde hata (kilit, tablo yok) olursa `Err` döner ve HİÇBİR id ilerlemez;
    ///   bir sonraki turda aynı satırlar yeniden okunur.
    pub fn yeni_olaylar(&mut self) -> rusqlite::Result<Vec<SiteOlayi>> {
        let mut olaylar = Vec::new();

        let son_giris = tablo_oku(
            &self.baglanti,
            "giris_denemeleri",
            "SELECT id, kullanici_adi, ip, basarili, zaman
               FROM giris_denemeleri WHERE id > ?1 ORDER BY id",
            self.son_giris_id,
            &mut olaylar,
            |s| {
                let kullanici: String = s.get(1)?;
                let ip: String = s.get(2)?;
                let basarili: bool = s.get(3)?;
                Ok(zaman_coz(&s.get::<_, String>(4)?).map(|zaman| HesapOlayi::Giris {
                    kullanici,
                    ip,
                    basarili,
                    zaman,
                }))
            },
        )?;

        let son_sifre = tablo_oku(
            &self.baglanti,
            "sifre_degisiklikleri",
            "SELECT s.id, k.kullanici_adi, s.ip, s.zaman
               FROM sifre_degisiklikleri s JOIN kullanicilar k ON k.id = s.kullanici_id
              WHERE s.id > ?1 ORDER BY s.id",
            self.son_sifre_id,
            &mut olaylar,
            |s| {
                let kullanici: String = s.get(1)?;
                let ip: String = s.get(2)?;
                Ok(
                    zaman_coz(&s.get::<_, String>(3)?).map(|zaman| HesapOlayi::SifreDegisikligi {
                        kullanici,
                        ip,
                        zaman,
                    }),
                )
            },
        )?;

        let son_islem = tablo_oku(
            &self.baglanti,
            "islemler",
            "SELECT i.id, k.kullanici_adi, i.sembol, i.tur, i.adet * i.fiyat, i.zaman
               FROM islemler i JOIN kullanicilar k ON k.id = i.kullanici_id
              WHERE i.id > ?1 ORDER BY i.id",
            self.son_islem_id,
            &mut olaylar,
            |s| {
                let kullanici: String = s.get(1)?;
                let sembol: String = s.get(2)?;
                let tur: String = s.get(3)?;
                let tutar: f64 = s.get(4)?;
                Ok(zaman_coz(&s.get::<_, String>(5)?).map(|zaman| HesapOlayi::Islem {
                    kullanici,
                    sembol,
                    tur,
                    tutar,
                    zaman,
                }))
            },
        )?;

        // Üç tablo da başarıyla okunduysa ilerle.
        self.son_giris_id = son_giris;
        self.son_sifre_id = son_sifre;
        self.son_islem_id = son_islem;

        // Kararlı sıralama: aynı saniyedeki olaylar giriş -> şifre -> işlem sırasında kalır.
        olaylar.sort_by_key(|o| o.olay.zaman());
        Ok(olaylar)
    }
}

/// Bir tablonun `son_id`'den sonraki satırlarını okur, olaya çevrilenleri listeye ekler.
/// Dönüş: okunan son id. `donustur` hata verirse satır uyarıyla atlanır; `Ok(None)` da atlanır.
/// Sorgunun ilk sütunu `id` olmalı.
fn tablo_oku<F>(
    baglanti: &Connection,
    tablo: &'static str,
    sql: &str,
    son_id: i64,
    olaylar: &mut Vec<SiteOlayi>,
    donustur: F,
) -> rusqlite::Result<i64>
where
    F: Fn(&rusqlite::Row) -> rusqlite::Result<Option<HesapOlayi>>,
{
    let mut sorgu = baglanti.prepare(sql)?;
    let mut satirlar = sorgu.query(params![son_id])?;
    let mut en_son = son_id;
    while let Some(satir) = satirlar.next()? {
        let id: i64 = satir.get(0)?;
        en_son = id;
        match donustur(satir) {
            Ok(Some(olay)) => olaylar.push(SiteOlayi { tablo, id, olay }),
            Ok(None) => {}
            Err(hata) => eprintln!("Uyarı: site veritabanında okunamayan satır atlandı ({tablo} id={id}): {hata}"),
        }
    }
    Ok(en_son)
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
        assert!(matches!(olaylar[0].olay, HesapOlayi::Giris { .. }));
        assert_eq!((olaylar[0].tablo, olaylar[0].id), ("giris_denemeleri", 1));
        assert!(matches!(olaylar[1].olay, HesapOlayi::SifreDegisikligi { .. }));
        assert!(matches!(olaylar[2].olay, HesapOlayi::Islem { tutar, .. } if tutar == 1000.0));
        assert_eq!(olaylar[2].tablo, "islemler");

        // Yeni satır yoksa boş; yeni satır eklenince sadece o gelir.
        assert!(site.yeni_olaylar().unwrap().is_empty());
        Connection::open(&yol)
            .unwrap()
            .execute(
                "INSERT INTO islemler VALUES (2, 1, 'ASELS', 'satim', 5, 50.0, '2026-11-27T10:10:00Z')",
                [],
            )
            .unwrap();
        assert_eq!(site.yeni_olaylar().unwrap().len(), 1);

        drop(site);
        let _ = std::fs::remove_file(&yol);
    }

    #[test]
    fn bozuk_satir_atlanir_digerleri_kaybolmaz() {
        let yol = ornek_db("bozuk");
        Connection::open(&yol)
            .unwrap()
            .execute_batch(
                "INSERT INTO giris_denemeleri VALUES (2, 'ali', NULL, 0, '2026-11-27T10:06:00Z');
                 INSERT INTO giris_denemeleri VALUES (3, 'ali', '192.0.2.1', 1, '2026-11-27T10:07:00Z');
                 INSERT INTO islemler VALUES (2, 1, NULL, 'alim', 1, 1.0, '2026-11-27T10:08:00Z');",
            )
            .unwrap();
        let mut site = SiteVeritabani::ac(&yol).unwrap();

        // NULL ip / NULL sembol içeren satırlar atlanır, geri kalan 4 olay gelir.
        let olaylar = site.yeni_olaylar().expect("bozuk satır bütün okumayı düşürmemeli");
        assert_eq!(olaylar.len(), 4);
        // Bozuk satır bir sonraki turda yeniden hata vermez.
        assert!(site.yeni_olaylar().unwrap().is_empty());

        drop(site);
        let _ = std::fs::remove_file(&yol);
    }

    #[test]
    fn okuma_hatasinda_olay_kaybolmaz() {
        let yol = ornek_db("kayip");
        let mut site = SiteVeritabani::ac(&yol).unwrap();
        // islemler tablosunu geçici olarak okunamaz yap: giriş/şifre olayları okunmuş olsa da
        // hata dönerse, bir sonraki başarılı okumada yine gelmeliler.
        let yazici = Connection::open(&yol).unwrap();
        yazici
            .execute_batch("ALTER TABLE islemler RENAME TO islemler_x;")
            .unwrap();
        assert!(site.yeni_olaylar().is_err());
        yazici
            .execute_batch("ALTER TABLE islemler_x RENAME TO islemler;")
            .unwrap();
        assert_eq!(site.yeni_olaylar().unwrap().len(), 3);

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
