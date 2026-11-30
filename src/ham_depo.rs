//! Ham olay deposu (Faz 8.4; tasarım: docs/tasarim-olay-semasi.md D7).
//!
//! Ayıklanmış olaylar (`SaklananOlay`, 8.3) ayrı bir SQLite dosyasında tutulur: alarmın dayanak olayları ve
//! (8.12) yeniden başlatmada durum kurma buradan okunur. Denetim kaydından ayrıdır: kişisel veri içerir, boyutu
//! büyür ve süre/kota ile silinir. Silme YALNIZCA `temizle` ile (süre ya da kota) yapılır.

use crate::olay_kaydi::SaklananOlay;
use chrono::{DateTime, FixedOffset};
use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Kota silmesinde bir adımda silinen en çok kayıt.
const SILME_ADIMI: i64 = 5_000;
const GUN_MS: i64 = 86_400_000;

/// Alarm ayrıntısında son kayıtları aranan varlık.
#[derive(Debug, Clone, PartialEq)]
pub enum Varlik {
    Ip(String),
    /// (uygulama, kullanıcı)
    Hesap(String, String),
}

pub struct HamDepo {
    baglanti: Connection,
}

/// Depo durumu (panel ve CLI özeti).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct HamDepoDurumu {
    pub kayit: i64,
    /// Dosyanın kullanılan kısmı (boş sayfalar hariç), bayt.
    pub boyut_bayt: u64,
    pub en_eski: Option<String>,
    pub en_yeni: Option<String>,
    /// Gerçekte tutulan gün sayısı (en eski ile en yeni kayıt arası, tam gün, en az 1; boşsa 0).
    pub kalan_gun: i64,
}

/// Ayar boşsa olay veritabanının yanında `<ad>-ham.db`.
pub fn varsayilan_yol(olay_db: &Path, ayar: &str) -> PathBuf {
    if !ayar.trim().is_empty() {
        return PathBuf::from(ayar.trim());
    }
    let ad = olay_db
        .file_stem()
        .map(|a| a.to_string_lossy().into_owned())
        .unwrap_or_else(|| String::from("olaylar"));
    olay_db.with_file_name(format!("{ad}-ham.db"))
}

impl HamDepo {
    pub fn ac(yol: &Path) -> rusqlite::Result<Self> {
        Self::hazirla(Connection::open(yol)?)
    }

    /// Salt-okunur açılış (panel, `--acikla-alarm`): dosya yoksa oluşturmaz; şema ve pragma değiştirmez.
    pub fn salt_okunur_ac(yol: &Path) -> rusqlite::Result<Self> {
        let baglanti = Connection::open_with_flags(
            yol,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        baglanti.busy_timeout(Duration::from_secs(2))?;
        Ok(HamDepo { baglanti })
    }

    #[cfg(test)]
    pub fn bellekte() -> rusqlite::Result<Self> {
        Self::hazirla(Connection::open_in_memory()?)
    }

    fn hazirla(baglanti: Connection) -> rusqlite::Result<Self> {
        baglanti.busy_timeout(Duration::from_secs(2))?;
        // Ham depo denetim kaydı DEĞİL: WAL + synchronous=NORMAL (her işlemde fsync yok). Elektrik kesintisinde
        // son işlem kaybolabilir; okuma konumu aynı işlemde yazıldığı için (8.12) o kısım yeniden işlenir.
        // Önbellek 64 MB. auto_vacuum, WAL'a geçmeden ve tablolar oluşturulmadan ÖNCE ayarlanmalı (sonra
        // etkisiz kalır; testle görüldü).
        baglanti.execute_batch("PRAGMA auto_vacuum = INCREMENTAL;")?;
        baglanti.pragma_update(None, "journal_mode", "WAL")?;
        baglanti.pragma_update(None, "synchronous", "NORMAL")?;
        baglanti.pragma_update(None, "cache_size", -65_536)?;
        baglanti.execute_batch(
            "
             -- Satırlar ekleme sırasıyla (rowid) tutulur: en eskiyi silmek bitişik sayfaları boşaltır (kota
             -- silmesinin boyutu gerçekten düşürmesi testle doğrulandı). Kimlik zaman önekli (8.4): UNIQUE
             -- indeksine eklemeler de sona yapılır.
             CREATE TABLE IF NOT EXISTS olaylar (
                 id        INTEGER PRIMARY KEY,
                 kimlik    TEXT NOT NULL UNIQUE,
                 ms        INTEGER NOT NULL,   -- UTC milisaniye (sıralama ve süre)
                 zaman     TEXT NOT NULL,      -- özgün saat dilimiyle (gösterim)
                 kaynak    TEXT NOT NULL,
                 uygulama  TEXT NOT NULL,
                 kategori  TEXT NOT NULL,
                 eylem     TEXT NOT NULL,
                 sonuc     TEXT NOT NULL,
                 kaynak_ip TEXT,
                 kullanici TEXT,
                 makine    TEXT,
                 ayrinti   TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_ham_ms ON olaylar(ms);
             -- IP ve hesap indeksi YOK (8.4 ölçümü: rastgele sıralı indeksler yazmayı yavaşlatıyor). Bir
             -- varlığın son kayıtları zaman aralığıyla (idx_ham_ms) daraltılarak aranır; kapsamlı arama ayrı aşama.
             ",
        )?;
        Ok(HamDepo { baglanti })
    }

    /// Olayları tek işlemle yazar. Aynı kimlik ikinci kez yazılmaz (yeniden işleme idempotent, D9).
    /// Dönüş: yeni yazılan kayıt sayısı.
    pub fn yaz(&mut self, olaylar: &[SaklananOlay]) -> rusqlite::Result<usize> {
        let islem = self.baglanti.transaction()?;
        let mut yeni = 0;
        {
            let mut ekle = islem.prepare_cached(
                "INSERT OR IGNORE INTO olaylar
                   (kimlik, ms, zaman, kaynak, uygulama, kategori, eylem, sonuc, kaynak_ip, kullanici, makine, ayrinti)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            )?;
            for o in olaylar {
                let ms = DateTime::parse_from_rfc3339(&o.zaman)
                    .map(|z| z.timestamp_millis())
                    .unwrap_or(0);
                yeni += ekle.execute(params![
                    o.kimlik,
                    ms,
                    o.zaman,
                    o.kaynak,
                    o.uygulama,
                    o.kategori,
                    o.eylem,
                    o.sonuc,
                    o.kaynak_ip,
                    o.kullanici,
                    o.makine,
                    o.ayrinti.to_string()
                ])?;
            }
        }
        islem.commit()?;
        Ok(yeni)
    }

    /// Kimliğiyle bir olay (alarm ayrıntısı, 8.7). Yoksa (süresi dolup silinmiş olabilir) `None`.
    pub fn oku(&self, kimlik: &str) -> rusqlite::Result<Option<serde_json::Value>> {
        self.baglanti
            .query_row(
                "SELECT kimlik, zaman, kaynak, uygulama, kategori, eylem, sonuc, kaynak_ip, kullanici, makine, ayrinti
                   FROM olaylar WHERE kimlik = ?1",
                params![kimlik],
                |s| {
                    let ayrinti: String = s.get(10)?;
                    Ok(serde_json::json!({
                        "kimlik": s.get::<_, String>(0)?,
                        "zaman": s.get::<_, String>(1)?,
                        "kaynak": s.get::<_, String>(2)?,
                        "uygulama": s.get::<_, String>(3)?,
                        "kategori": s.get::<_, String>(4)?,
                        "eylem": s.get::<_, String>(5)?,
                        "sonuc": s.get::<_, String>(6)?,
                        "kaynak_ip": s.get::<_, Option<String>>(7)?,
                        "kullanici": s.get::<_, Option<String>>(8)?,
                        "makine": s.get::<_, Option<String>>(9)?,
                        "ayrinti": serde_json::from_str::<serde_json::Value>(&ayrinti).unwrap_or_default(),
                    }))
                },
            )
            .optional()
    }

    /// Bir varlığın zaman aralığındaki son olayları (en yeniden eskiye, en çok `limit`). IP ya da hesap indeksi
    /// yok (8.4 ölçümü): `ms` indeksiyle aralık daraltılıp filtrelenir; aralık dar tutulmalı.
    pub fn varlik_olaylari(
        &self,
        varlik: &Varlik,
        bas_ms: i64,
        bitis_ms: i64,
        limit: i64,
    ) -> rusqlite::Result<Vec<serde_json::Value>> {
        let (kosul, a, b): (&str, Option<&str>, Option<&str>) = match varlik {
            Varlik::Ip(ip) => ("kaynak_ip = ?3", Some(ip.as_str()), None),
            Varlik::Hesap(u, k) => ("uygulama = ?3 AND kullanici = ?4", Some(u.as_str()), Some(k.as_str())),
        };
        let sql =
            format!("SELECT kimlik FROM olaylar WHERE ms BETWEEN ?1 AND ?2 AND {kosul} ORDER BY ms DESC LIMIT ?5");
        let mut sorgu = self.baglanti.prepare(&sql)?;
        let kimlikler: Vec<String> = sorgu
            .query_map(params![bas_ms, bitis_ms, a, b, limit], |s| s.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        let mut sonuc = Vec::new();
        for k in kimlikler {
            if let Some(o) = self.oku(&k)? {
                sonuc.push(o);
            }
        }
        Ok(sonuc)
    }

    /// Kullanılan boyut: (sayfa - boş sayfa) × sayfa boyutu.
    fn kullanilan_bayt(&self) -> rusqlite::Result<u64> {
        let (sayfa, bos, boyut): (i64, i64, i64) = self.baglanti.query_row(
            "SELECT (SELECT page_count FROM pragma_page_count()),
                    (SELECT freelist_count FROM pragma_freelist_count()),
                    (SELECT page_size FROM pragma_page_size())",
            [],
            |s| Ok((s.get(0)?, s.get(1)?, s.get(2)?)),
        )?;
        Ok(u64::try_from((sayfa - bos).max(0) * boyut).unwrap_or(0))
    }

    /// Saklama: `saklama_gun`'den eski kayıtlar silinir; ardından kullanılan boyut `kota_bayt`'ı aşıyorsa en
    /// eski kayıtlardan başlanarak silinir ("hangisine önce ulaşılırsa"). Boş sayfalar dosyadan geri verilir.
    /// Dönüş: silinen kayıt sayısı.
    pub fn temizle(&mut self, simdi: DateTime<FixedOffset>, saklama_gun: i64, kota_bayt: u64) -> rusqlite::Result<u64> {
        let sinir = simdi.timestamp_millis() - saklama_gun * GUN_MS;
        let mut silinen = self
            .baglanti
            .execute("DELETE FROM olaylar WHERE ms < ?1", params![sinir])? as u64;
        loop {
            let kullanilan = self.kullanilan_bayt()?;
            if kullanilan <= kota_bayt {
                break;
            }
            // Adım taşmayla orantılı (kayıt × taşma oranı, en az 1, en çok SILME_ADIMI): kotanın çok altına
            // inip gereğinden fazla kayıt silinmesin.
            let kayit: i64 = self
                .baglanti
                .query_row("SELECT COUNT(*) FROM olaylar", [], |s| s.get(0))?;
            let tasma = (kullanilan - kota_bayt) as f64 / kullanilan as f64;
            let adim = ((kayit as f64 * tasma).ceil() as i64).clamp(1, SILME_ADIMI);
            let n = self.baglanti.execute(
                "DELETE FROM olaylar WHERE id IN (SELECT id FROM olaylar ORDER BY ms LIMIT ?1)",
                params![adim],
            )?;
            if n == 0 {
                break;
            }
            silinen += n as u64;
        }
        if silinen > 0 {
            // Boş sayfaları dosyadan geri ver; WAL'daki değişiklikleri ana dosyaya aktarıp WAL'ı kırp (diskte
            // gerçekten yer açılsın).
            self.baglanti.execute_batch("PRAGMA incremental_vacuum;")?;
            self.baglanti
                .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))?;
        }
        Ok(silinen)
    }

    /// Testler için: WAL'daki her şeyi ana dosyaya aktarır (dosya boyutunu ölçmeden önce).
    #[cfg(test)]
    fn dosyaya_aktar(&self) {
        self.baglanti
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
            .unwrap();
    }

    pub fn durum(&self) -> rusqlite::Result<HamDepoDurumu> {
        let (kayit, en_eski_ms, en_yeni_ms): (i64, Option<i64>, Option<i64>) =
            self.baglanti
                .query_row("SELECT COUNT(*), MIN(ms), MAX(ms) FROM olaylar", [], |s| {
                    Ok((s.get(0)?, s.get(1)?, s.get(2)?))
                })?;
        let zaman = |ms: Option<i64>| -> rusqlite::Result<Option<String>> {
            match ms {
                None => Ok(None),
                Some(ms) => self
                    .baglanti
                    .query_row("SELECT zaman FROM olaylar WHERE ms = ?1 LIMIT 1", params![ms], |s| {
                        s.get(0)
                    })
                    .optional(),
            }
        };
        let kalan_gun = match (en_eski_ms, en_yeni_ms) {
            (Some(a), Some(b)) => (b - a) / GUN_MS + 1,
            _ => 0,
        };
        Ok(HamDepoDurumu {
            kayit,
            boyut_bayt: self.kullanilan_bayt()?,
            en_eski: zaman(en_eski_ms)?,
            en_yeni: zaman(en_yeni_ms)?,
            kalan_gun,
        })
    }
}

#[cfg(test)]
mod testler {
    use super::*;
    use crate::olay_kaydi::{Konum, OlayKaydi};
    use crate::parser::LogKaydi;
    use chrono::TimeDelta;

    fn z(gun: i64) -> DateTime<FixedOffset> {
        DateTime::parse_from_rfc3339("2026-11-30T10:00:00+03:00").unwrap() + TimeDelta::days(gun)
    }

    fn olay(no: u64, zaman: DateTime<FixedOffset>, yol: &str) -> SaklananOlay {
        let l = LogKaydi {
            ip: String::from("203.0.113.1"),
            zaman,
            metot: String::from("GET"),
            yol: yol.to_string(),
            durum: 200,
            user_agent: String::from("x"),
            oturum: None,
        };
        OlayKaydi::logdan(l, "erisim_logu", "site", &Konum::satir(no)).saklanacak(&[])
    }

    #[test]
    fn yazar_okur_ve_tekrari_yazmaz() {
        let mut d = HamDepo::bellekte().unwrap();
        let o = olay(1, z(0), "/a");
        assert_eq!(d.yaz(&[o.clone(), olay(2, z(0), "/b")]).unwrap(), 2);
        assert_eq!(
            d.yaz(std::slice::from_ref(&o)).unwrap(),
            0,
            "aynı kimlik ikinci kez yazılmamalı"
        );
        let okunan = d.oku(&o.kimlik).unwrap().unwrap();
        assert_eq!(okunan["ayrinti"]["yol"], "/a");
        assert_eq!(okunan["kategori"], "web");
        assert!(d.oku("yok").unwrap().is_none());
        assert_eq!(d.durum().unwrap().kayit, 2);
    }

    #[test]
    fn sure_siniri_eski_kayitlari_siler() {
        let mut d = HamDepo::bellekte().unwrap();
        d.yaz(&[
            olay(1, z(-40), "/eski"),
            olay(2, z(-29), "/orta"),
            olay(3, z(0), "/yeni"),
        ])
        .unwrap();
        assert_eq!(d.durum().unwrap().kalan_gun, 41);
        assert_eq!(d.temizle(z(0), 30, u64::MAX).unwrap(), 1);
        let durum = d.durum().unwrap();
        assert_eq!(durum.kayit, 2);
        assert_eq!(durum.kalan_gun, 30);
        assert_eq!(durum.en_eski.as_deref(), Some(z(-29).to_rfc3339().as_str()));
    }

    /// Kota: süre dolmamış olsa da boyut sınırını aşınca en eskiden başlanarak silinir; dosya küçülür.
    #[test]
    fn kota_en_eskiden_siler_ve_dosyayi_kucultur() {
        let yol = std::env::temp_dir().join(format!("pg-ham-kota-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&yol);
        let mut d = HamDepo::ac(&yol).unwrap();
        let dolgu = "x".repeat(400);
        let olaylar: Vec<SaklananOlay> = (0..3_000)
            .map(|i| olay(i + 1, z(-2) + TimeDelta::seconds(i as i64), &format!("/{i}/{dolgu}")))
            .collect();
        d.yaz(&olaylar).unwrap();
        let once = d.durum().unwrap();
        d.dosyaya_aktar();
        let dosya_once = std::fs::metadata(&yol).unwrap().len();
        let kota = once.boyut_bayt / 3;
        let silinen = d.temizle(z(0), 30, kota).unwrap();
        let sonra = d.durum().unwrap();
        assert!(silinen > 0 && sonra.boyut_bayt <= kota, "{once:?} -> {sonra:?}");
        // En eskiler gitti, en yeni kaldı.
        assert!(d.oku(&olaylar[0].kimlik).unwrap().is_none());
        assert!(d.oku(&olaylar[2_999].kimlik).unwrap().is_some());
        drop(d);
        let dosya_sonra = std::fs::metadata(&yol).unwrap().len();
        assert!(
            dosya_sonra < dosya_once,
            "dosya küçülmedi: {dosya_once} -> {dosya_sonra}"
        );
        let _ = std::fs::remove_file(&yol);
    }

    /// K1b dosya düzeyinde: token benzeri sır ve sır adlı parametre değeri dosyanın baytlarında yok.
    #[test]
    fn sir_dosyaya_yazilmaz() {
        let yol = std::env::temp_dir().join(format!("pg-ham-sir-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&yol);
        let sir = "tok3nGizli0123456789abcd";
        let mut d = HamDepo::ac(&yol).unwrap();
        d.yaz(&[
            olay(1, z(0), &format!("/a?token={sir}&q=1%27%20or%201%3D1")),
            olay(2, z(0), &format!("/a?x={sir}")),
            olay(3, z(0), "/a?password=Parola123"),
        ])
        .unwrap();
        drop(d);
        let baytlar = std::fs::read(&yol).unwrap();
        let icinde = |s: &str| baytlar.windows(s.len()).any(|w| w == s.as_bytes());
        assert!(!icinde(sir) && !icinde("Parola123"));
        assert!(icinde("1%27%20or%201%3D1"), "saldırı yükü kalmalı");
        let _ = std::fs::remove_file(&yol);
    }

    #[test]
    fn varsayilan_yol_olay_db_yaninda() {
        assert_eq!(
            varsayilan_yol(Path::new("veri/olaylar.db"), ""),
            PathBuf::from("veri/olaylar-ham.db")
        );
        assert_eq!(
            varsayilan_yol(Path::new("olaylar.db"), " ozel.db "),
            PathBuf::from("ozel.db")
        );
    }
}
