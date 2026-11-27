// Alarmları kalıcı olarak SQLite veritabanına kaydeder.
//
// Bu bizim KENDİ olay veritabanımız (olaylar.db), sitenin veritabanı değil.
// Sitenin veritabanına ileride sadece salt-okunur kullanıcıyla bağlanacağız.

use crate::alert::AlarmKanali;
use crate::detectors::Alarm;
use rusqlite::{params, Connection};
use std::io;
use std::path::Path;

pub struct OlayDeposu {
    baglanti: Connection,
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
        Ok(OlayDeposu { baglanti })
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
}
