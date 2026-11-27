// Alarmları kalıcı olarak SQLite veritabanına kaydeder.
//
// Bu bizim KENDİ olay veritabanımız (olaylar.db), sitenin veritabanı değil.
// Sitenin veritabanına ileride sadece salt-okunur kullanıcıyla bağlanacağız.

use crate::alert::AlarmKanali;
use crate::detectors::Alarm;
use rusqlite::{params, Connection};
use serde::Serialize;
use std::io;
use std::path::Path;
use std::time::Duration;

/// Bir alarmın inceleme durumu.
pub const DURUMLAR: [&str; 2] = ["yeni", "incelendi"];

pub struct OlayDeposu {
    baglanti: Connection,
}

/// Veritabanından okunan alarm (panelde listelenir).
#[derive(Debug, Serialize)]
pub struct KayitliAlarm {
    pub id: i64,
    pub tur: String,
    pub ip: String,
    pub zaman: String,
    pub aciklama: String,
    pub durum: String,
}

/// Alarm listesi filtresi. `None` olan alan filtrelenmez.
#[derive(Debug, Default)]
pub struct AlarmFiltresi {
    pub tur: Option<String>,
    pub ip: Option<String>,
    pub durum: Option<String>,
    pub limit: i64,
}

impl OlayDeposu {
    /// Verilen dosyadaki veritabanını açar (yoksa oluşturur) ve tabloyu hazırlar.
    pub fn ac(yol: &Path) -> rusqlite::Result<Self> {
        Self::hazirla(Connection::open(yol)?)
    }

    /// Testler için: diske yazmayan, bellekte geçici veritabanı.
    #[cfg(test)]
    fn bellekte() -> rusqlite::Result<Self> {
        Self::hazirla(Connection::open_in_memory()?)
    }

    fn hazirla(baglanti: Connection) -> rusqlite::Result<Self> {
        // Servis yazarken panel de okuyup yazabilir: kilit varsa hemen hata verme, biraz bekle.
        baglanti.busy_timeout(Duration::from_secs(2))?;
        baglanti.execute_batch(
            "CREATE TABLE IF NOT EXISTS alarmlar (
                 id          INTEGER PRIMARY KEY AUTOINCREMENT,
                 tur         TEXT NOT NULL,
                 ip          TEXT NOT NULL,
                 zaman       TEXT NOT NULL,
                 aciklama    TEXT NOT NULL,
                 kaydedilme  TEXT NOT NULL DEFAULT (datetime('now')),
                 -- Aynı log yeniden taranırsa aynı alarm ikinci kez kaydedilmesin.
                 UNIQUE (tur, ip, zaman)
             );
             CREATE INDEX IF NOT EXISTS idx_alarmlar_ip ON alarmlar(ip);",
        )?;

        // Şema göçü (migration): eski olaylar.db dosyalarında `durum` sütunu yok, ekle.
        let durum_var: bool = baglanti.query_row(
            "SELECT COUNT(*) > 0 FROM pragma_table_info('alarmlar') WHERE name = 'durum'",
            [],
            |s| s.get(0),
        )?;
        if !durum_var {
            baglanti.execute_batch(
                "ALTER TABLE alarmlar ADD COLUMN durum TEXT NOT NULL DEFAULT 'yeni';",
            )?;
        }
        Ok(OlayDeposu { baglanti })
    }

    /// Filtreye uyan alarmlar, en yeniden eskiye.
    pub fn alarmlari_listele(&self, f: &AlarmFiltresi) -> rusqlite::Result<Vec<KayitliAlarm>> {
        // Boş filtre "hepsi" demek: `?1 IS NULL OR tur = ?1`. Metin yine parametre olarak gider.
        let mut sorgu = self.baglanti.prepare(
            "SELECT id, tur, ip, zaman, aciklama, durum FROM alarmlar
              WHERE (?1 IS NULL OR tur = ?1)
                AND (?2 IS NULL OR ip = ?2)
                AND (?3 IS NULL OR durum = ?3)
              ORDER BY id DESC LIMIT ?4",
        )?;
        let satirlar = sorgu.query_map(params![f.tur, f.ip, f.durum, f.limit], |s| {
            Ok(KayitliAlarm {
                id: s.get(0)?,
                tur: s.get(1)?,
                ip: s.get(2)?,
                zaman: s.get(3)?,
                aciklama: s.get(4)?,
                durum: s.get(5)?,
            })
        })?;
        satirlar.collect()
    }

    /// Alarmın durumunu değiştirir. Alarm bulunduysa true.
    pub fn durum_guncelle(&self, id: i64, durum: &str) -> rusqlite::Result<bool> {
        let degisen = self.baglanti.execute(
            "UPDATE alarmlar SET durum = ?1 WHERE id = ?2",
            params![durum, id],
        )?;
        Ok(degisen > 0)
    }

    /// Son 24 saatte kaydedilen alarmların türe göre sayısı.
    pub fn son_24_saat_ozeti(&self) -> rusqlite::Result<Vec<(String, i64)>> {
        let mut sorgu = self.baglanti.prepare(
            "SELECT tur, COUNT(*) FROM alarmlar
              WHERE kaydedilme >= datetime('now', '-1 day')
              GROUP BY tur ORDER BY COUNT(*) DESC",
        )?;
        let satirlar = sorgu.query_map([], |s| Ok((s.get(0)?, s.get(1)?)))?;
        satirlar.collect()
    }

    /// İncelenmeyi bekleyen alarm sayısı.
    pub fn yeni_alarm_sayisi(&self) -> rusqlite::Result<i64> {
        self.baglanti
            .query_row("SELECT COUNT(*) FROM alarmlar WHERE durum = 'yeni'", [], |s| s.get(0))
    }

    /// Bir alarmı kaydeder. Aynısı zaten varsa sessizce atlar.
    /// Değerler SQL metnine EKLENMEZ, `?1..?4` parametreleriyle ayrı gönderilir.
    /// Böylece saldırganın kontrol ettiği metin (aciklama) SQL komutu olarak çalışamaz.
    pub fn kaydet(&self, alarm: &Alarm) -> rusqlite::Result<()> {
        self.baglanti.execute(
            "INSERT OR IGNORE INTO alarmlar (tur, ip, zaman, aciklama) VALUES (?1, ?2, ?3, ?4)",
            params![alarm.tur, alarm.ip, alarm.zaman.to_rfc3339(), alarm.aciklama],
        )?;
        Ok(())
    }

    /// Veritabanındaki toplam alarm sayısı.
    pub fn alarm_sayisi(&self) -> rusqlite::Result<i64> {
        self.baglanti
            .query_row("SELECT COUNT(*) FROM alarmlar", [], |satir| satir.get(0))
    }
}

/// Depo aynı zamanda bir alarm kanalı: alarmlar konsola yazılırken buraya da kaydedilir.
impl AlarmKanali for OlayDeposu {
    fn gonder(&mut self, alarm: &Alarm) -> io::Result<()> {
        self.kaydet(alarm).map_err(io::Error::other)
    }
}

#[cfg(test)]
mod testler {
    use super::*;
    use chrono::DateTime;

    fn alarm(aciklama: &str) -> Alarm {
        alarm_zamanli(aciklama, "2026-11-27T06:11:40+03:00")
    }

    fn alarm_zamanli(aciklama: &str, zaman: &str) -> Alarm {
        Alarm {
            tur: "sql_injection",
            ip: String::from("198.51.100.77"),
            zaman: DateTime::parse_from_rfc3339(zaman).unwrap(),
            aciklama: aciklama.to_string(),
        }
    }

    #[test]
    fn alarm_kaydedilir_ve_sayilir() {
        let depo = OlayDeposu::bellekte().unwrap();
        depo.kaydet(&alarm_zamanli("test 1", "2026-11-27T06:11:40+03:00")).unwrap();
        depo.kaydet(&alarm_zamanli("test 2", "2026-11-27T06:11:41+03:00")).unwrap();
        assert_eq!(depo.alarm_sayisi().unwrap(), 2);
    }

    #[test]
    fn ayni_alarm_iki_kez_kaydedilmez() {
        let depo = OlayDeposu::bellekte().unwrap();
        depo.kaydet(&alarm("ilk tarama")).unwrap();
        depo.kaydet(&alarm("ikinci tarama")).unwrap();
        assert_eq!(depo.alarm_sayisi().unwrap(), 1);
    }

    #[test]
    fn saldirgan_metni_sql_olarak_calismaz() {
        let depo = OlayDeposu::bellekte().unwrap();
        let kotu = "x'); DROP TABLE alarmlar; --";
        depo.kaydet(&alarm(kotu)).unwrap();

        // Tablo hâlâ duruyor ve metin olduğu gibi saklandı.
        assert_eq!(depo.alarm_sayisi().unwrap(), 1);
        let saklanan: String = depo
            .baglanti
            .query_row("SELECT aciklama FROM alarmlar", [], |s| s.get(0))
            .unwrap();
        assert_eq!(saklanan, kotu);
    }

    #[test]
    fn listeleme_filtre_ve_durum() {
        let depo = OlayDeposu::bellekte().unwrap();
        depo.kaydet(&alarm_zamanli("a", "2026-11-27T06:11:40+03:00")).unwrap();
        depo.kaydet(&alarm_zamanli("b", "2026-11-27T06:11:41+03:00")).unwrap();

        let hepsi = AlarmFiltresi { limit: 10, ..Default::default() };
        let liste = depo.alarmlari_listele(&hepsi).unwrap();
        assert_eq!(liste.len(), 2);
        assert_eq!(liste[0].aciklama, "b"); // en yeni önce
        assert_eq!(depo.yeni_alarm_sayisi().unwrap(), 2);

        assert!(depo.durum_guncelle(liste[0].id, "incelendi").unwrap());
        assert!(!depo.durum_guncelle(9999, "incelendi").unwrap());
        assert_eq!(depo.yeni_alarm_sayisi().unwrap(), 1);

        let sadece_yeni = AlarmFiltresi { durum: Some("yeni".into()), limit: 10, ..Default::default() };
        assert_eq!(depo.alarmlari_listele(&sadece_yeni).unwrap().len(), 1);
        let baska_ip = AlarmFiltresi { ip: Some("192.0.2.1".into()), limit: 10, ..Default::default() };
        assert!(depo.alarmlari_listele(&baska_ip).unwrap().is_empty());

        assert_eq!(depo.son_24_saat_ozeti().unwrap(), vec![("sql_injection".to_string(), 2)]);
    }

    #[test]
    fn eski_semaya_durum_sutunu_eklenir() {
        let b = Connection::open_in_memory().unwrap();
        b.execute_batch(
            "CREATE TABLE alarmlar (id INTEGER PRIMARY KEY AUTOINCREMENT, tur TEXT NOT NULL,
               ip TEXT NOT NULL, zaman TEXT NOT NULL, aciklama TEXT NOT NULL,
               kaydedilme TEXT NOT NULL DEFAULT (datetime('now')), UNIQUE (tur, ip, zaman));
             INSERT INTO alarmlar (tur, ip, zaman, aciklama) VALUES ('xss', '192.0.2.4', 'z', 'eski');",
        )
        .unwrap();
        let depo = OlayDeposu::hazirla(b).unwrap();
        let liste = depo.alarmlari_listele(&AlarmFiltresi { limit: 10, ..Default::default() }).unwrap();
        assert_eq!(liste[0].durum, "yeni");
    }
}
