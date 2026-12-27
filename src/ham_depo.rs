//! Ham olay deposu (Faz 8.4; tasarım: docs/tasarim-olay-semasi.md D7).
//!
//! Ayıklanmış olaylar (`SaklananOlay`, 8.3) ayrı bir SQLite dosyasında tutulur: alarmın dayanak olayları ve
//! (8.12) yeniden başlatmada durum kurma buradan okunur. Denetim kaydından ayrıdır: kişisel veri içerir, boyutu
//! büyür ve süre/kota ile silinir. Silme YALNIZCA `temizle` ile (süre ya da kota) yapılır.

use crate::olay_kaydi::{DosyaParmakIzi, SaklananOlay};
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

/// Ham depodan okunan bir olay satırı (durum kurma için `OlayKaydi::depodan` ile geri çevrilir).
#[derive(Debug, Clone, PartialEq)]
pub struct DepoSatiri {
    pub kimlik: String,
    pub zaman: String,
    pub kaynak: String,
    pub uygulama: String,
    pub kategori: String,
    pub eylem: String,
    pub sonuc: String,
    pub kaynak_ip: Option<String>,
    pub kullanici: Option<String>,
    pub makine: Option<String>,
    pub ayrinti: String,
}

/// Ham depo uzun süre yazılamadığı için bellekten bırakılan olaylar (8F.1, F1): zaman aralığı (UTC ms) ve sayı.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Bosluk {
    pub ilk_ms: i64,
    pub son_ms: i64,
    pub adet: u64,
}

impl Bosluk {
    /// Bırakılan olayı boşluğa ekler.
    pub fn ekle(bosluk: &mut Option<Bosluk>, zaman: &str) {
        let ms = zaman_ms(zaman);
        let b = bosluk.get_or_insert(Bosluk {
            ilk_ms: ms,
            son_ms: ms,
            adet: 0,
        });
        b.ilk_ms = b.ilk_ms.min(ms);
        b.son_ms = b.son_ms.max(ms);
        b.adet += 1;
    }
}

fn zaman_ms(zaman: &str) -> i64 {
    DateTime::parse_from_rfc3339(zaman).map_or(0, |z| z.timestamp_millis())
}

pub struct HamDepo {
    baglanti: Connection,
}

/// Olay araması filtreleri (8.19b): zaman aralığı zorunlu, diğerleri isteğe bağlı tam eşleşme.
#[derive(Debug, Clone, Default)]
pub struct OlayFiltresi {
    pub bas_ms: i64,
    pub bitis_ms: i64,
    pub ip: Option<String>,
    pub uygulama: Option<String>,
    pub kullanici: Option<String>,
    pub eylem: Option<String>,
    pub sonuc: Option<String>,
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
             -- Kaynakların son kalıcı satırının konumu (8.12, D9): olaylarla AYNI işlemde yazılır.
             CREATE TABLE IF NOT EXISTS kaynak_konumlari (
                 kaynak TEXT PRIMARY KEY,
                 konum  TEXT NOT NULL
             );
             -- Küçük anahtar-değer tablosu: silinen_son_ms (temizliğin sildiği en yeni olay, durum kurma uyarısı).
             CREATE TABLE IF NOT EXISTS bilgi (
                 anahtar TEXT PRIMARY KEY,
                 deger   INTEGER NOT NULL
             );
             -- Yazılamadığı için hiç saklanmayan olayların aralıkları (8F.1): eksik dayanağın nedeni bilinsin.
             CREATE TABLE IF NOT EXISTS bosluklar (
                 id     INTEGER PRIMARY KEY,
                 ilk_ms INTEGER NOT NULL,
                 son_ms INTEGER NOT NULL,
                 adet   INTEGER NOT NULL
             );
             -- IP ve hesap indeksi YOK (8.4 ölçümü: rastgele sıralı indeksler yazmayı yavaşlatıyor). Bir
             -- varlığın son kayıtları zaman aralığıyla (idx_ham_ms) daraltılarak aranır; kapsamlı arama ayrı aşama.
             ",
        )?;
        Ok(HamDepo { baglanti })
    }

    /// Olayları tek işlemle yazar. Aynı kimlik ikinci kez yazılmaz (yeniden işleme idempotent, D9).
    /// Dönüş: yeni yazılan kayıt sayısı.
    #[cfg(test)]
    pub fn yaz(&mut self, olaylar: &[SaklananOlay]) -> rusqlite::Result<usize> {
        self.yaz_konumlu(olaylar, &[])
    }

    #[cfg(test)]
    pub fn yaz_konumlu(&mut self, olaylar: &[SaklananOlay], konumlar: &[(String, String)]) -> rusqlite::Result<usize> {
        self.yaz_toplu(olaylar, konumlar.iter().map(|(a, k)| (a.as_str(), k.as_str())), None)
    }

    /// Olayları ve kaynakların yeni konumlarını (kaynak, `Konum` metni) TEK işlemle yazar (8.12, D9): konum ancak
    /// o konuma kadarki olaylarla birlikte kalıcı olur. Alarmlar bundan önce `olaylar.db`'ye yazılmış olmalı.
    /// `bosluk`: bu yazmadan önce bellekten bırakılan olaylar, aynı işlemde kaydedilir (8F.1).
    pub fn yaz_toplu<'a>(
        &mut self,
        olaylar: &[SaklananOlay],
        konumlar: impl Iterator<Item = (&'a str, &'a str)>,
        bosluk: Option<Bosluk>,
    ) -> rusqlite::Result<usize> {
        let islem = self.baglanti.transaction()?;
        let mut yeni = 0;
        {
            let mut ekle = islem.prepare_cached(
                "INSERT OR IGNORE INTO olaylar
                   (kimlik, ms, zaman, kaynak, uygulama, kategori, eylem, sonuc, kaynak_ip, kullanici, makine, ayrinti)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            )?;
            for o in olaylar {
                let ms = zaman_ms(&o.zaman);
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
            let mut konum = islem.prepare_cached(
                "INSERT INTO kaynak_konumlari (kaynak, konum) VALUES (?1, ?2)
                 ON CONFLICT(kaynak) DO UPDATE SET konum = excluded.konum",
            )?;
            for (kaynak, k) in konumlar {
                konum.execute(params![kaynak, k])?;
            }
        }
        if let Some(b) = bosluk {
            islem.execute(
                "INSERT INTO bosluklar (ilk_ms, son_ms, adet) VALUES (?1, ?2, ?3)",
                params![b.ilk_ms, b.son_ms, i64::try_from(b.adet).unwrap_or(i64::MAX)],
            )?;
        }
        islem.commit()?;
        Ok(yeni)
    }

    /// Kaynağın son kalıcı satırının konumu (`Konum` metni; 8.12).
    pub fn konum(&self, kaynak: &str) -> rusqlite::Result<Option<String>> {
        self.baglanti
            .query_row(
                "SELECT konum FROM kaynak_konumlari WHERE kaynak = ?1",
                params![kaynak],
                |s| s.get(0),
            )
            .optional()
    }

    /// Dosyanın, kaynağın herhangi bir uygulama adıyla (`<kaynak>` ya da `<kaynak>:<uygulama>`) yazılmış en ileri konumu.
    pub fn dosya_konumu(&self, kaynak: &str, parmak: DosyaParmakIzi) -> rusqlite::Result<Option<String>> {
        self.baglanti
            .query_row(
                "SELECT konum FROM kaynak_konumlari
                  WHERE (kaynak = ?1 OR substr(kaynak, 1, length(?1) + 1) = ?1 || ':')
                    AND substr(konum, 1, length(?2)) = ?2
                  ORDER BY CAST(substr(konum, length(?2) + 1) AS INTEGER) DESC LIMIT 1",
                params![kaynak, format!("dosya:{parmak}:")],
                |s| s.get(0),
            )
            .optional()
    }

    /// `[bas_ms, bitis_ms]` aralığına değen boşluklarda yazılamamış olay sayısı (8F.1).
    pub fn bosluk_olaylari(&self, bas_ms: i64, bitis_ms: i64) -> rusqlite::Result<i64> {
        self.baglanti.query_row(
            "SELECT COALESCE(SUM(adet), 0) FROM bosluklar WHERE son_ms >= ?1 AND ilk_ms <= ?2",
            params![bas_ms, bitis_ms],
            |s| s.get(0),
        )
    }

    /// Temizliğin (süre ya da kota) sildiği en yeni olayın zamanı (UTC ms). Hiç silinmediyse `None`.
    pub fn silinen_son_ms(&self) -> rusqlite::Result<Option<i64>> {
        self.baglanti
            .query_row("SELECT deger FROM bilgi WHERE anahtar = 'silinen_son_ms'", [], |s| {
                s.get(0)
            })
            .optional()
    }

    fn silinen_kaydet(&self, ms: Option<i64>) -> rusqlite::Result<()> {
        if let Some(ms) = ms {
            self.baglanti.execute(
                "INSERT INTO bilgi (anahtar, deger) VALUES ('silinen_son_ms', ?1)
                 ON CONFLICT(anahtar) DO UPDATE SET deger = MAX(deger, excluded.deger)",
                params![ms],
            )?;
        }
        Ok(())
    }

    /// `bas_ms` (UTC ms) ve sonrasındaki olaylar, zaman sırasıyla (durum kurma, 8.12). `limit` aşılırsa en yeni
    /// `limit` olay: dedektör durumunu son olaylar belirler. Olaylar belleğe toplanmaz.
    pub fn pencere_olaylari(
        &self,
        bas_ms: i64,
        limit: usize,
        mut her: impl FnMut(DepoSatiri),
    ) -> rusqlite::Result<usize> {
        if limit == 0 {
            return Ok(0);
        }
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        // En yeniden geriye sayıp `limit`inci olayın yeri (yalnızca indeks gezilir). Yoksa hepsi sığıyor.
        let (ilk_ms, ilk_id) = self
            .baglanti
            .query_row(
                "SELECT ms, id FROM olaylar WHERE ms >= ?1 ORDER BY ms DESC, id DESC LIMIT 1 OFFSET ?2",
                params![bas_ms, limit - 1],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
            .unwrap_or((bas_ms, i64::MIN));
        let mut s = self.baglanti.prepare(
            "SELECT kimlik, zaman, kaynak, uygulama, kategori, eylem, sonuc, kaynak_ip, kullanici, makine, ayrinti
               FROM olaylar WHERE ms >= ?1 AND (ms > ?1 OR id >= ?2) ORDER BY ms, id LIMIT ?3",
        )?;
        let mut satirlar = s.query(params![ilk_ms, ilk_id, limit])?;
        let mut adet = 0;
        while let Some(r) = satirlar.next()? {
            her(DepoSatiri {
                kimlik: r.get(0)?,
                zaman: r.get(1)?,
                kaynak: r.get(2)?,
                uygulama: r.get(3)?,
                kategori: r.get(4)?,
                eylem: r.get(5)?,
                sonuc: r.get(6)?,
                kaynak_ip: r.get(7)?,
                kullanici: r.get(8)?,
                makine: r.get(9)?,
                ayrinti: r.get(10)?,
            });
            adet += 1;
        }
        Ok(adet)
    }

    /// Kimliğiyle bir olay (alarm ayrıntısı, 8.7). Yoksa (süresi dolup silinmiş olabilir) `None`.
    pub fn oku(&self, kimlik: &str) -> rusqlite::Result<Option<serde_json::Value>> {
        self.baglanti
            .query_row(
                "SELECT kimlik, zaman, kaynak, uygulama, kategori, eylem, sonuc, kaynak_ip, kullanici, makine, ayrinti
                   FROM olaylar WHERE kimlik = ?1",
                params![kimlik],
                olay_json,
            )
            .optional()
    }

    /// Filtreye uyan olaylar, en yeniden eskiye, en çok `limit`; ikinci değer daha fazlası olduğunu söyler. IP ve
    /// hesap indeksi olmadığı için (8.4 ölçümü) aralıktaki satırlar gezilir: süreyi çağıran sınırlar (`durdurucu`).
    pub fn ara(&self, f: &OlayFiltresi, limit: usize) -> rusqlite::Result<(Vec<serde_json::Value>, bool)> {
        let mut sorgu = self.baglanti.prepare(
            "SELECT kimlik, zaman, kaynak, uygulama, kategori, eylem, sonuc, kaynak_ip, kullanici, makine, ayrinti
               FROM olaylar
              WHERE ms BETWEEN ?1 AND ?2
                AND (?3 IS NULL OR kaynak_ip = ?3)
                AND (?4 IS NULL OR uygulama = ?4)
                AND (?5 IS NULL OR kullanici = ?5)
                AND (?6 IS NULL OR eylem = ?6)
                AND (?7 IS NULL OR sonuc = ?7)
              ORDER BY ms DESC, id DESC LIMIT ?8",
        )?;
        let sinir = i64::try_from(limit).unwrap_or(i64::MAX).saturating_add(1);
        let mut olaylar = sorgu
            .query_map(
                params![
                    f.bas_ms,
                    f.bitis_ms,
                    f.ip,
                    f.uygulama,
                    f.kullanici,
                    f.eylem,
                    f.sonuc,
                    sinir
                ],
                olay_json,
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let kesildi = olaylar.len() > limit;
        olaylar.truncate(limit);
        Ok((olaylar, kesildi))
    }

    /// Başka bir iş parçacığından süren sorguyu kesmek için.
    pub fn durdurucu(&self) -> rusqlite::InterruptHandle {
        self.baglanti.get_interrupt_handle()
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
        let en_yeni: Option<i64> =
            self.baglanti
                .query_row("SELECT MAX(ms) FROM olaylar WHERE ms < ?1", params![sinir], |s| {
                    s.get(0)
                })?;
        self.silinen_kaydet(en_yeni)?;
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
            let en_yeni: Option<i64> = self.baglanti.query_row(
                "SELECT MAX(ms) FROM (SELECT ms FROM olaylar ORDER BY ms LIMIT ?1)",
                params![adim],
                |s| s.get(0),
            )?;
            self.silinen_kaydet(en_yeni)?;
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

/// `kimlik, zaman, kaynak, uygulama, kategori, eylem, sonuc, kaynak_ip, kullanici, makine, ayrinti` satırı.
fn olay_json(s: &rusqlite::Row) -> rusqlite::Result<serde_json::Value> {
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

    /// 8.19b: filtreler birlikte (VE), aralık uçları dahil, en yeni önce; sınır aşılınca söylenir. Filtre değeri
    /// SQL olarak yorumlanmaz.
    #[test]
    fn arama_filtreleri_birlikte_calisir() {
        let mut d = HamDepo::bellekte().unwrap();
        let kayit = |no: u64, ip: &str, uygulama: &str, kullanici: &str, eylem: &'static str, sonuc: &'static str| {
            let mut o = olay(no, z(0) + TimeDelta::minutes(no as i64), "/");
            o.kaynak_ip = Some(ip.to_string());
            o.uygulama = uygulama.to_string();
            o.kullanici = Some(kullanici.to_string());
            (o.eylem, o.sonuc) = (eylem, sonuc);
            o
        };
        let (bir, iki) = ("203.0.113.1", "203.0.113.2");
        let o = [
            kayit(1, bir, "dukkan", "ali", "giris", "basarisiz"),
            kayit(2, bir, "dukkan", "ali", "giris", "basarili"),
            kayit(3, iki, "dukkan", "ali", "giris", "basarisiz"),
            kayit(4, bir, "blog", "ali", "giris", "basarisiz"),
            kayit(5, bir, "dukkan", "veli", "cikis", "basarisiz"),
        ];
        d.yaz(&o).unwrap();
        let ms = |dk: i64| (z(0) + TimeDelta::minutes(dk)).timestamp_millis();
        let hepsi = OlayFiltresi {
            bas_ms: ms(1),
            bitis_ms: ms(5),
            ..OlayFiltresi::default()
        };
        let bul = |f: &OlayFiltresi, limit| {
            let (bulunan, kesildi) = d.ara(f, limit).unwrap();
            let sira: Vec<usize> = bulunan
                .iter()
                .map(|b| o.iter().position(|x| b["kimlik"] == x.kimlik.as_str()).unwrap() + 1)
                .collect();
            (sira, kesildi)
        };
        let m = |s: &str| Some(s.to_string());
        assert_eq!(bul(&hepsi, 5), (vec![5, 4, 3, 2, 1], false));
        assert_eq!(bul(&hepsi, 4), (vec![5, 4, 3, 2], true));
        assert_eq!(
            bul(
                &OlayFiltresi {
                    bas_ms: ms(2),
                    bitis_ms: ms(4),
                    ..hepsi.clone()
                },
                9
            )
            .0,
            [4, 3, 2]
        );
        assert_eq!(
            bul(
                &OlayFiltresi {
                    ip: m(iki),
                    ..hepsi.clone()
                },
                9
            )
            .0,
            [3]
        );
        assert_eq!(
            bul(
                &OlayFiltresi {
                    uygulama: m("blog"),
                    ..hepsi.clone()
                },
                9
            )
            .0,
            [4]
        );
        assert_eq!(
            bul(
                &OlayFiltresi {
                    kullanici: m("veli"),
                    ..hepsi.clone()
                },
                9
            )
            .0,
            [5]
        );
        assert_eq!(
            bul(
                &OlayFiltresi {
                    eylem: m("giris"),
                    ..hepsi.clone()
                },
                9
            )
            .0,
            [4, 3, 2, 1]
        );
        assert_eq!(
            bul(
                &OlayFiltresi {
                    sonuc: m("basarili"),
                    ..hepsi.clone()
                },
                9
            )
            .0,
            [2]
        );
        let dar = OlayFiltresi {
            ip: m(bir),
            uygulama: m("dukkan"),
            kullanici: m("ali"),
            sonuc: m("basarisiz"),
            ..hepsi.clone()
        };
        assert_eq!(bul(&dar, 9).0, [1]);
        let enjeksiyon = OlayFiltresi {
            kullanici: m("x' OR '1'='1"),
            ..hepsi
        };
        assert_eq!(bul(&enjeksiyon, 9), (vec![], false));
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

    /// 8.12: konum olaylarla aynı işlemde yazılır ve güncellenir; olaylar yeniden yazılınca çoğalmaz.
    #[test]
    fn konum_olaylarla_birlikte_yazilir() {
        let mut d = HamDepo::ac(Path::new(":memory:")).unwrap();
        assert_eq!(d.konum("erisim_logu").unwrap(), None);
        let olaylar = [olay(1, z(0), "/a"), olay(2, z(0), "/b")];
        let k = |s: &str| vec![(String::from("erisim_logu"), s.to_string())];
        assert_eq!(d.yaz_konumlu(&olaylar, &k("dosya:ab:10")).unwrap(), 2);
        assert_eq!(d.konum("erisim_logu").unwrap().as_deref(), Some("dosya:ab:10"));
        assert_eq!(
            d.yaz_konumlu(&olaylar, &k("dosya:ab:20")).unwrap(),
            0,
            "aynı kimlik ikinci kez yazılmaz"
        );
        assert_eq!(d.konum("erisim_logu").unwrap().as_deref(), Some("dosya:ab:20"));
        // 8F.3: aynı dosyanın başka uygulama adıyla yazılmış konumu; en ileri bayt (sayı olarak), yalnızca o dosya ve kaynak.
        let (bu, baska) = (DosyaParmakIzi([1; 16]), DosyaParmakIzi([2; 16]));
        let yaz = [
            ("erisim_logu:a", bu, 9),
            ("erisim_logu:b", bu, 100),
            ("json:c", bu, 500),
            ("erisim_logu:d", baska, 700),
        ]
        .map(|(k, p, b)| (String::from(k), format!("dosya:{p}:{b}")));
        d.yaz_konumlu(&[], &yaz).unwrap();
        assert_eq!(
            d.dosya_konumu("erisim_logu", bu).unwrap(),
            Some(format!("dosya:{bu}:100"))
        );
        assert_eq!(d.dosya_konumu("erisim_logu", DosyaParmakIzi([3; 16])).unwrap(), None);
        // Konum yazılamazsa olaylar da yazılmaz (tek işlem): tablo kaldırılınca hata ve olay sayısı aynı.
        d.baglanti.execute_batch("DROP TABLE kaynak_konumlari").unwrap();
        assert!(d.yaz_konumlu(&[olay(3, z(0), "/c")], &k("dosya:ab:30")).is_err());
        assert_eq!(d.durum().unwrap().kayit, 2);
    }

    /// 8.12: temizlik sildiği en yeni olayın zamanını kaydeder (durum kurma uyarısı); pencere okuması sıralı.
    #[test]
    fn silinen_son_zaman_ve_pencere_olaylari() {
        let mut d = HamDepo::ac(Path::new(":memory:")).unwrap();
        d.yaz(&[olay(1, z(-40), "/eski"), olay(3, z(0), "/c"), olay(2, z(-1), "/b")])
            .unwrap();
        assert_eq!(d.silinen_son_ms().unwrap(), None);
        d.temizle(z(0), 30, u64::MAX).unwrap();
        assert_eq!(d.silinen_son_ms().unwrap(), Some(z(-40).timestamp_millis()));
        let mut yollar = Vec::new();
        let adet = d
            .pencere_olaylari(z(-2).timestamp_millis(), 10, |s| {
                yollar.push(serde_json::from_str::<serde_json::Value>(&s.ayrinti).unwrap()["yol"].to_string())
            })
            .unwrap();
        assert_eq!(adet, 2);
        assert_eq!(yollar, ["\"/b\"", "\"/c\""]);
        assert_eq!(d.pencere_olaylari(0, 1, |_| {}).unwrap(), 1, "limit");
    }

    /// 8F.7: sınır aşılınca en YENİ olaylar gelir, yine zaman sırasıyla; aynı andaki olaylarda da sınır tam uygulanır.
    #[test]
    fn pencere_siniri_en_yenileri_verir() {
        let mut d = HamDepo::ac(Path::new(":memory:")).unwrap();
        d.yaz(&[
            olay(4, z(0), "/d"),
            olay(1, z(-3), "/a"),
            olay(2, z(-1), "/b"),
            olay(3, z(-1), "/c"),
        ])
        .unwrap();
        let yollar = |bas: i64, limit: usize| {
            let mut y = Vec::new();
            let adet = d
                .pencere_olaylari(bas, limit, |s| {
                    let a: serde_json::Value = serde_json::from_str(&s.ayrinti).unwrap();
                    y.push(a["yol"].as_str().unwrap().to_string());
                })
                .unwrap();
            assert_eq!(adet, y.len());
            y
        };
        assert_eq!(yollar(0, 2), ["/c", "/d"]);
        assert_eq!(yollar(0, 3), ["/b", "/c", "/d"]);
        assert_eq!(yollar(0, 4), ["/a", "/b", "/c", "/d"]);
        assert_eq!(yollar(z(-1).timestamp_millis(), 10), ["/b", "/c", "/d"]);
        assert!(yollar(0, 0).is_empty());
    }

    /// 8.12: erişim logu ve JSON olayı depodan aynı kimlik ve alanlarla geri kurulur; site DB olayı kurulmaz.
    #[test]
    fn depodan_geri_kurma() {
        use crate::olay_kaydi::{JsonGovde, Kategori, OlayGovdesi, OlayKimligi, Sonuc};
        let l = LogKaydi {
            ip: String::from("203.0.113.1"),
            zaman: z(0),
            metot: String::from("POST"),
            yol: String::from("/api/login?token=abcdef0123456789abcdef"),
            durum: 401,
            user_agent: String::from("curl/8"),
            oturum: Some(String::from("0123456789abcdef")),
        };
        let log = OlayKaydi::logdan(l, "erisim_logu", "site", &Konum::satir(1));
        let json = OlayKaydi {
            kimlik: OlayKimligi::hesapla("json:app", &Konum::satir(2), &z(0)),
            kaynak: String::from("json:app"),
            uygulama: String::from("app"),
            zaman: z(0),
            kategori: Kategori::KimlikDogrulama,
            eylem: "authn_login_fail",
            sonuc: Sonuc::Basarisiz,
            kaynak_ip: Some(String::from("198.51.100.2")),
            kullanici: Some(String::from("admin")),
            makine: Some(String::from("m1")),
            govde: OlayGovdesi::Json(JsonGovde {
                zaman: z(0),
                alanlar: [(String::from("kaynak"), String::from("islem"))].into(),
            }),
        };
        let mut site = json.clone();
        site.kaynak = String::from("site_db");
        site.kimlik = OlayKimligi::hesapla("site_db", &Konum::db("giris_denemeleri", 1), &z(0));
        site.govde = OlayGovdesi::Hesap(crate::site_db::HesapOlayi::Giris {
            kullanici: String::from("admin"),
            ip: String::from("198.51.100.2"),
            basarili: false,
            zaman: z(0),
        });
        let mut d = HamDepo::ac(Path::new(":memory:")).unwrap();
        d.yaz(&[log.saklanacak(&[]), json.saklanacak(&[]), site.saklanacak(&[])])
            .unwrap();
        let mut geri = Vec::new();
        d.pencere_olaylari(0, 10, |s| geri.push(OlayKaydi::depodan(&s)))
            .unwrap();
        assert_eq!(geri.len(), 3);
        let g = geri[0].as_ref().expect("erişim logu kurulmalı");
        assert_eq!(
            (g.kimlik, g.eylem, g.sonuc),
            (log.kimlik, "http_istek", Sonuc::Basarisiz)
        );
        let k = g.log().unwrap();
        assert_eq!((k.ip.as_str(), k.metot.as_str(), k.durum), ("203.0.113.1", "POST", 401));
        assert!(
            k.yol.starts_with("/api/login?token=") && !k.yol.contains("abcdef0123"),
            "maskeli: {}",
            k.yol
        );
        assert_eq!(k.oturum.as_deref(), Some("0123456789abcdef"));
        assert_eq!(geri[1].as_ref(), Some(&json));
        assert!(geri[2].is_none(), "site DB olayı kurulmaz");
    }
}
