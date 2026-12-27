// Alarmları kalıcı olarak SQLite veritabanına kaydeder: değiştirilemez denetim kaydı (audit log).
//
// Bu bizim KENDİ olay veritabanımız (olaylar.db), sitenin veritabanı değil.
//
// HASH ZİNCİRİ
// Her alarm, bir önceki alarmın hash'ini (onceki_hash) ve kendi içeriğiyle birlikte
// hesaplanan hash'ini (hash) taşır:  hash = SHA-256([onceki_hash, tur, ip, zaman, aciklama])
// Aradaki bir kayıt silinirse ya da içeriği değiştirilirse zincir o noktada kopar ve
// `zinciri_dogrula` bunu bulur. Ek olarak SQLite tetikleyicileri (trigger) silmeyi ve içerik
// değiştirmeyi doğrudan engeller. `durum` (yeni/incelendi) bilerek zincirin dışındadır.
//
// TEKRAR ANAHTARI: alarmın parmak izi (kural + tetikleyen olay). Parmak izi olmayan alarmda (kaynak sağlığı, 8.6 öncesi
// kayıtlar) tur, ip, zaman ve aciklama birlikte (8F.2; eski dosyalar bir kez, yedekli göç eder,
// bkz. docs/tasarim-olay-kimligi.md).
//
// SINIR: Sondaki kayıtları silen biri zinciri kırmaz (geriye kalan zincir hâlâ tutarlıdır).
// Bunu dış çapa yakalar (capa.rs: son hash veritabanı dışına ve isteğe bağlı Telegram'a; `--dogrula`).

use crate::alert::AlarmKanali;
use crate::detectors::{Alarm, MAKS_ILGILI_IP};
use crate::korelasyon::ZincirGirdisi;
use chrono::DateTime;
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::io;
use std::path::Path;
use std::time::Duration;

/// Bir alarmın inceleme durumu.
pub const DURUMLAR: [&str; 2] = ["yeni", "incelendi"];

/// Zincirin ilk kaydının "önceki hash"i.
fn baslangic_hash() -> String {
    "0".repeat(64)
}

/// Bir kaydın hash'i. JSON dizisi olarak seri hale getiriyoruz: alanların içinde ne olursa
/// olsun (tırnak, virgül, yeni satır) iki farklı kayıt aynı metne dönüşemez.
fn kayit_hash(onceki: &str, tur: &str, ip: &str, zaman: &str, aciklama: &str) -> String {
    let veri = serde_json::json!([onceki, tur, ip, zaman, aciklama]).to_string();
    onaltilik_ozet(&veri)
}

pub(crate) fn onaltilik_ozet(veri: &str) -> String {
    Sha256::digest(veri.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Zengin alarm alanlarının (8.5) kayıttaki metin hali. Hash'e ve tabloya aynı metinler girer.
#[derive(Debug, Clone, PartialEq, Default)]
struct EkAlanlar {
    seviye: Option<String>,
    kural: Option<String>,
    teknik: Option<String>,
    /// JSON: `{"ip": .., "hesap": [uygulama, kullanıcı] | null, "makine": .. | null}`, varsa `"ipler": [..]`
    varliklar: String,
    /// JSON: olay kimlikleri (onaltılık) dizisi.
    dayanak: String,
    dayanak_toplam: i64,
    parmak_izi: Option<String>,
}

impl EkAlanlar {
    fn alarmdan(alarm: &Alarm) -> Self {
        let ek = &alarm.ek;
        let mut varliklar = serde_json::json!({
            "ip": alarm.ip,
            "hesap": ek.hesap.as_ref().map(|(u, k)| [u, k]),
            "makine": ek.makine,
        });
        // Yalnızca varsa: diğer alarmların metni (ve hash girdisi) önceki sürümle aynı kalır.
        if !ek.ipler.is_empty() {
            varliklar["ipler"] = serde_json::json!(ek.ipler);
        }
        EkAlanlar {
            seviye: ek.seviye.map(|s| s.ad().to_string()),
            kural: ek.kural.clone(),
            teknik: ek.teknik.clone(),
            varliklar: varliklar.to_string(),
            dayanak: serde_json::Value::from(ek.dayanak.iter().map(|k| k.to_string()).collect::<Vec<_>>()).to_string(),
            dayanak_toplam: i64::try_from(ek.dayanak_toplam).unwrap_or(i64::MAX),
            parmak_izi: ek.parmak_izi.map(|p| format!("{p:032x}")),
        }
    }
}

/// Sürüm 2 kaydın hash'i (8.6, tasarım D6): v1 alanları + zengin alanlar; `"v2"` etiketi v1 ile karışmayı önler.
fn kayit_hash_v2(onceki: &str, tur: &str, ip: &str, zaman: &str, aciklama: &str, ek: &EkAlanlar) -> String {
    let veri = serde_json::json!([
        onceki,
        "v2",
        tur,
        ip,
        zaman,
        aciklama,
        ek.seviye,
        ek.kural,
        ek.teknik,
        ek.varliklar,
        ek.dayanak,
        ek.dayanak_toplam,
        ek.parmak_izi
    ])
    .to_string();
    onaltilik_ozet(&veri)
}

/// Zincir doğrulama sonucu.
#[derive(Debug, Serialize, PartialEq)]
pub struct ZincirRaporu {
    pub kayit_sayisi: i64,
    pub saglam: bool,
    pub ilk_bozuk_id: Option<i64>,
    pub neden: Option<String>,
    /// Zincirin son hash'i: bir yere not edilirse sondan silme de fark edilebilir.
    pub son_hash: String,
}

pub struct OlayDeposu {
    pub(crate) baglanti: Connection,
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
    /// "Neden bu alarm" (maskelenmiş, zincir dışı; 7.9). None: kanıtsız ya da 7.9 öncesi kayıt.
    pub kanit: Option<Vec<String>>,
    /// Zengin alanlar (8.5/8.6). Sürüm 1 kayıtlarda boş.
    pub surum: i64,
    pub seviye: Option<String>,
    pub kural: Option<String>,
    pub teknik: Option<String>,
    pub varliklar: Option<serde_json::Value>,
    /// Dayanak olay kimlikleri (ilk: tetikleyen).
    pub dayanak: Vec<String>,
    pub dayanak_toplam: i64,
}

/// Alarm satırı için SELECT sütunları (sabit sıra; `kayitli_alarm` bu sırayla okur). Sürüm 2 sütunları yoksa
/// (göç etmemiş dosya, salt-okunur açılış) yerlerine sabitler.
pub(crate) fn alarm_sutunlari(surum2: bool) -> &'static str {
    if surum2 {
        "a.id, a.tur, a.ip, a.zaman, a.aciklama, a.durum, k.metin, a.surum, a.seviye, a.kural, a.teknik,
         a.varliklar, a.dayanak, a.dayanak_toplam"
    } else {
        "a.id, a.tur, a.ip, a.zaman, a.aciklama, a.durum, k.metin, 1, NULL, NULL, NULL, NULL, NULL, 0"
    }
}

pub(crate) fn kayitli_alarm(s: &rusqlite::Row) -> rusqlite::Result<KayitliAlarm> {
    let kanit: Option<String> = s.get(6)?;
    let varliklar: Option<String> = s.get(11)?;
    let dayanak: Option<String> = s.get(12)?;
    Ok(KayitliAlarm {
        id: s.get(0)?,
        tur: s.get(1)?,
        ip: s.get(2)?,
        zaman: s.get(3)?,
        aciklama: s.get(4)?,
        durum: s.get(5)?,
        // Bozuk JSON (elle kurcalanmış) okunabilir bir uyarıya dönüşür, liste düşmez.
        kanit: kanit.map(|m| serde_json::from_str(&m).unwrap_or_else(|_| vec![String::from("(kanıt okunamadı)")])),
        surum: s.get(7)?,
        seviye: s.get(8)?,
        kural: s.get(9)?,
        teknik: s.get(10)?,
        varliklar: varliklar.and_then(|v| serde_json::from_str(&v).ok()),
        dayanak: dayanak.and_then(|d| serde_json::from_str(&d).ok()).unwrap_or_default(),
        dayanak_toplam: s.get::<_, Option<i64>>(13)?.unwrap_or_default(),
    })
}

/// Alarm listesi filtresi. `None` olan alan filtrelenmez.
#[derive(Debug, Default)]
pub struct AlarmFiltresi {
    pub tur: Option<String>,
    pub ip: Option<String>,
    pub durum: Option<String>,
    pub limit: i64,
}

/// Veritabanı kilitliyken en çok bu kadar beklenir. Servis yazarken panel de yazar; süre aşılırsa alarm sırada bekler ve
/// okuma durur (8F.1). 2 sn yavaş diskte yetmedi (Windows CI, 2026-12-17).
const KILIT_BEKLEME: Duration = Duration::from_secs(15);

/// Tekrar kararı (8F.2). Parmak izli alarmda yalnızca parmak izi: aynı kural aynı olaydan ikinci alarm üretemez
/// (yeniden işleme, D9), aynı saniyedeki iki ayrı seri ise ayrı kalır. Parmak izsiz kayıtta eski dört alan.
const TEKRAR_INDEKSLERI: &str = "
    CREATE INDEX IF NOT EXISTS idx_alarmlar_ip ON alarmlar(ip);
    CREATE UNIQUE INDEX IF NOT EXISTS idx_alarmlar_parmak_izi ON alarmlar(parmak_izi) WHERE parmak_izi IS NOT NULL;
    CREATE UNIQUE INDEX IF NOT EXISTS idx_alarmlar_parmak_izsiz ON alarmlar(tur, ip, zaman, aciklama)
      WHERE parmak_izi IS NULL;";

const ALARM_TETIKLEYICILERI: &str = "
    CREATE TRIGGER IF NOT EXISTS alarmlar_silinemez
    BEFORE DELETE ON alarmlar
    BEGIN SELECT RAISE(ABORT, 'denetim kaydı: alarmlar silinemez'); END;

    CREATE TRIGGER IF NOT EXISTS alarmlar_degistirilemez
    BEFORE UPDATE OF tur, ip, zaman, aciklama, kaydedilme, onceki_hash, hash, surum, seviye, kural, teknik,
                     varliklar, dayanak, dayanak_toplam, parmak_izi ON alarmlar
    WHEN OLD.hash IS NOT NULL
    BEGIN SELECT RAISE(ABORT, 'denetim kaydı: alarm içeriği değiştirilemez'); END;";

impl OlayDeposu {
    /// Verilen dosyadaki veritabanını açar (yoksa oluşturur) ve tabloyu hazırlar.
    pub fn ac(yol: &Path) -> rusqlite::Result<Self> {
        Self::hazirla(Connection::open(yol)?)
    }

    /// Veritabanını SALT-OKUNUR açar (`--dogrula`, `--capa-yaz` için): dosya yoksa oluşturmaz, şema
    /// göçü ve tetikleyici kurmaz. Şema güncel değilse (göç gerekiyorsa) açık hata döner.
    pub fn salt_okunur_ac(yol: &Path) -> Result<Self, String> {
        if !yol.is_file() {
            return Err(format!("olay veritabanı yok: {}", yol.display()));
        }
        let baglanti =
            Connection::open_with_flags(yol, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX)
                .map_err(|h| format!("{} açılamadı: {h}", yol.display()))?;
        baglanti
            .busy_timeout(Duration::from_secs(2))
            .map_err(|h| h.to_string())?;
        let eksik: i64 = baglanti
            .query_row(
                "SELECT 3 - COUNT(*) FROM pragma_table_info('alarmlar')
                  WHERE name IN ('durum', 'onceki_hash', 'hash')",
                [],
                |s| s.get(0),
            )
            .map_err(|h| format!("{} okunamadı: {h}", yol.display()))?;
        if eksik != 0 {
            return Err(format!(
                "{} şeması güncel değil (göç gerekli ya da olay veritabanı değil); \
                 önce servisi bu veritabanıyla bir kez çalıştırın",
                yol.display()
            ));
        }
        Ok(OlayDeposu { baglanti })
    }

    /// Testler için: diske yazmayan, bellekte geçici veritabanı.
    #[cfg(test)]
    fn bellekte() -> rusqlite::Result<Self> {
        Self::hazirla(Connection::open_in_memory()?)
    }

    fn hazirla(baglanti: Connection) -> rusqlite::Result<Self> {
        baglanti.busy_timeout(KILIT_BEKLEME)?;
        baglanti.execute_batch(
            "CREATE TABLE IF NOT EXISTS alarmlar (
                 id          INTEGER PRIMARY KEY AUTOINCREMENT,
                 tur         TEXT NOT NULL,
                 ip          TEXT NOT NULL,
                 zaman       TEXT NOT NULL,
                 aciklama    TEXT NOT NULL,
                 kaydedilme  TEXT NOT NULL DEFAULT (datetime('now'))
             );",
        )?;

        // Şema göçü (migration): eski olaylar.db dosyalarında `durum` sütunu yok, ekle.
        let durum_var: bool = baglanti.query_row(
            "SELECT COUNT(*) > 0 FROM pragma_table_info('alarmlar') WHERE name = 'durum'",
            [],
            |s| s.get(0),
        )?;
        if !durum_var {
            baglanti.execute_batch("ALTER TABLE alarmlar ADD COLUMN durum TEXT NOT NULL DEFAULT 'yeni';")?;
        }

        // Şema göçü: hash zinciri sütunları. Eski kayıtlar bir kereye mahsus mühürlenir.
        let hash_var: bool = baglanti.query_row(
            "SELECT COUNT(*) > 0 FROM pragma_table_info('alarmlar') WHERE name = 'hash'",
            [],
            |s| s.get(0),
        )?;
        // Mühürleme YALNIZCA bu göçle aynı işlemde yapılır. Sonradan hash'i NULL görülen kayıt
        // bozulma sayılır (`zinciri_dogrula` "hash bilgisi eksik" der); her açılışta mühürleseydik
        // kayıtları değiştirip hash'lerini silen biri guard'a zinciri yeniden onaylatabilirdi.
        if !hash_var {
            let islem = baglanti.unchecked_transaction()?;
            islem.execute_batch(
                "ALTER TABLE alarmlar ADD COLUMN onceki_hash TEXT;
                 ALTER TABLE alarmlar ADD COLUMN hash TEXT;",
            )?;
            eski_kayitlari_muhurle(&islem)?;
            islem.commit()?;
        }
        // Şema göçü (8.6): zincir sürüm 2 sütunları.
        let yedeklendi = surum2_gocu(&baglanti, false, &|_| Ok(()))?;
        // Şema göçü (7.5, 8F.2): tablo kısıtı olan eski tekrar anahtarı kalkar; aynı açılışta ikinci yedek alınmaz.
        tekrar_anahtari_gocu(&baglanti, yedeklendi, &|_| Ok(()))?;
        baglanti.execute_batch(TEKRAR_INDEKSLERI)?;
        // Alarm kanıtı (7.9): zincir DIŞI tablo (hash'e girmez; zincir biçimi ve eski kayıtlar değişmez).
        // Bütünlüğü yalnızca tetikleyicilerle korunur: dosyaya yazabilen biri değiştirirse `--dogrula` görmez.
        baglanti.execute_batch(
            "CREATE TABLE IF NOT EXISTS alarm_kanitlari (
                 alarm_id INTEGER PRIMARY KEY,
                 metin    TEXT NOT NULL
             );",
        )?;
        // Analist eylemleri (8.15): ayrı tablo, ayrı hash zinciri.
        crate::eylem::tablolari_kur(&baglanti)?;
        crate::kuyruk::tabloyu_kur(&baglanti)?;
        crate::vaka::tablolari_kur(&baglanti)?;
        let depo = OlayDeposu { baglanti };

        // Tetikleyiciler: silme ve içerik değiştirme veritabanı seviyesinde reddedilir.
        // (Mühürlenmemiş bir kaydın hash'ini ilk kez yazmaya izin var: OLD.hash IS NOT NULL.)
        depo.baglanti.execute_batch(ALARM_TETIKLEYICILERI)?;
        depo.baglanti.execute_batch(
            "CREATE TRIGGER IF NOT EXISTS alarm_kanitlari_silinemez
             BEFORE DELETE ON alarm_kanitlari
             BEGIN SELECT RAISE(ABORT, 'denetim kaydı: alarm kanıtı silinemez'); END;

             CREATE TRIGGER IF NOT EXISTS alarm_kanitlari_degistirilemez
             BEFORE UPDATE ON alarm_kanitlari
             BEGIN SELECT RAISE(ABORT, 'denetim kaydı: alarm kanıtı değiştirilemez'); END;",
        )?;
        Ok(depo)
    }

    /// Bütün zinciri baştan sona doğrular.
    pub fn zinciri_dogrula(&self) -> rusqlite::Result<ZincirRaporu> {
        // Göç etmemiş (salt-okunur açılmış) dosyada sürüm 2 sütunları yok: hepsi sürüm 1 sayılır.
        let sql = if surum_sutunu_var(&self.baglanti)? {
            "SELECT id, tur, ip, zaman, aciklama, onceki_hash, hash, surum, seviye, kural, teknik, varliklar,
                    dayanak, dayanak_toplam, parmak_izi FROM alarmlar ORDER BY id"
        } else {
            "SELECT id, tur, ip, zaman, aciklama, onceki_hash, hash, 1, NULL, NULL, NULL, NULL, NULL, NULL, NULL
               FROM alarmlar ORDER BY id"
        };
        let mut sorgu = self.baglanti.prepare(sql)?;
        let mut satirlar = sorgu.query([])?;
        let mut beklenen_onceki = baslangic_hash();
        let mut sayi = 0;
        let mut en_yuksek_surum = 1;

        while let Some(s) = satirlar.next()? {
            sayi += 1;
            let id: i64 = s.get(0)?;
            let (tur, ip, zaman, aciklama): (String, String, String, String) =
                (s.get(1)?, s.get(2)?, s.get(3)?, s.get(4)?);
            let onceki: Option<String> = s.get(5)?;
            let hash: Option<String> = s.get(6)?;

            let bozuk = |neden: &str| ZincirRaporu {
                kayit_sayisi: sayi,
                saglam: false,
                ilk_bozuk_id: Some(id),
                neden: Some(neden.to_string()),
                son_hash: String::new(),
            };
            let (Some(onceki), Some(hash)) = (onceki, hash) else {
                return Ok(bozuk("hash bilgisi eksik"));
            };
            if onceki != beklenen_onceki {
                return Ok(bozuk(
                    "zincir kopuk: bu kayıttan önceki kayıt silinmiş ya da değiştirilmiş",
                ));
            }
            let surum: i64 = s.get(7)?;
            // Sürüm düşüşü (v2'den sonra v1) olamaz: aksi halde dosyaya yazabilen biri v2 kaydı v1'e çevirip
            // zengin alanları (dayanak) zincir dışına itebilirdi.
            if surum < en_yuksek_surum {
                return Ok(bozuk("kayıt sürümü geriye gitmiş (sürüm 2'den sonra sürüm 1)"));
            }
            en_yuksek_surum = surum;
            let hesaplanan = match surum {
                1 => kayit_hash(&onceki, &tur, &ip, &zaman, &aciklama),
                2 => {
                    let ek = EkAlanlar {
                        seviye: s.get(8)?,
                        kural: s.get(9)?,
                        teknik: s.get(10)?,
                        varliklar: s.get::<_, Option<String>>(11)?.unwrap_or_default(),
                        dayanak: s.get::<_, Option<String>>(12)?.unwrap_or_default(),
                        dayanak_toplam: s.get::<_, Option<i64>>(13)?.unwrap_or_default(),
                        parmak_izi: s.get(14)?,
                    };
                    kayit_hash_v2(&onceki, &tur, &ip, &zaman, &aciklama, &ek)
                }
                _ => return Ok(bozuk("bilinmeyen kayıt sürümü")),
            };
            if hesaplanan != hash {
                return Ok(bozuk("kayıt içeriği değiştirilmiş (hash uyuşmuyor)"));
            }
            beklenen_onceki = hash;
        }

        Ok(ZincirRaporu {
            kayit_sayisi: sayi,
            saglam: true,
            ilk_bozuk_id: None,
            neden: None,
            son_hash: beklenen_onceki,
        })
    }

    /// Filtreye uyan alarmlar, en yeniden eskiye (panel `kuyruk`u kullanır).
    #[cfg(test)]
    pub fn alarmlari_listele(&self, f: &AlarmFiltresi) -> rusqlite::Result<Vec<KayitliAlarm>> {
        // Boş filtre "hepsi" demek: `?1 IS NULL OR tur = ?1`. Metin yine parametre olarak gider.
        let sql = format!(
            "SELECT {} FROM alarmlar a LEFT JOIN alarm_kanitlari k ON k.alarm_id = a.id
              WHERE (?1 IS NULL OR a.tur = ?1)
                AND (?2 IS NULL OR a.ip = ?2)
                AND (?3 IS NULL OR a.durum = ?3)
              ORDER BY a.id DESC LIMIT ?4",
            alarm_sutunlari(surum_sutunu_var(&self.baglanti)?)
        );
        let mut sorgu = self.baglanti.prepare(&sql)?;
        let satirlar = sorgu.query_map(params![f.tur, f.ip, f.durum, f.limit], kayitli_alarm)?;
        satirlar.collect()
    }

    /// Tek alarm (8.7 alarm ayrıntısı). Yoksa `None`.
    pub fn alarm_getir(&self, id: i64) -> rusqlite::Result<Option<KayitliAlarm>> {
        let sql = format!(
            "SELECT {} FROM alarmlar a LEFT JOIN alarm_kanitlari k ON k.alarm_id = a.id WHERE a.id = ?1",
            alarm_sutunlari(surum_sutunu_var(&self.baglanti)?)
        );
        self.baglanti.query_row(&sql, [id], kayitli_alarm).optional()
    }

    /// Alarmın durumunu değiştirir. Alarm bulunduysa true.
    #[cfg(test)]
    pub fn durum_guncelle(&self, id: i64, durum: &str) -> rusqlite::Result<bool> {
        let degisen = self
            .baglanti
            .execute("UPDATE alarmlar SET durum = ?1 WHERE id = ?2", params![durum, id])?;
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
        // İşlem (transaction): "son hash'i oku + yeni kaydı ekle" bölünmeden yapılsın;
        // aynı anda iki yazıcı olsa bile ikisi aynı önceki hash'e bağlanamaz. IMMEDIATE: yazma kilidi baştan
        // alınır; önce okuyup sonra yazmaya geçen işlem, panel o an eylem yazıyorsa beklemeden hata alırdı (8.15).
        let islem = self.yazma_islemi()?;
        let onceki: String = islem
            .query_row(
                "SELECT hash FROM alarmlar WHERE hash IS NOT NULL ORDER BY id DESC LIMIT 1",
                [],
                |s| s.get(0),
            )
            .optional()?
            .unwrap_or_else(baslangic_hash);
        let zaman = alarm.zaman.to_rfc3339();
        // Yeni kayıtlar sürüm 2 (8.6): zengin alanlar da zincire girer.
        let ek = EkAlanlar::alarmdan(alarm);
        let hash = kayit_hash_v2(&onceki, alarm.tur, &alarm.ip, &zaman, &alarm.aciklama, &ek);
        let eklenen = islem.execute(
            "INSERT OR IGNORE INTO alarmlar
               (tur, ip, zaman, aciklama, onceki_hash, hash, surum, seviye, kural, teknik, varliklar, dayanak,
                dayanak_toplam, parmak_izi)
             SELECT ?1, ?2, ?3, ?4, ?5, ?6, 2, ?7, ?8, ?9, ?10, ?11, ?12, ?13
              -- Eski sürümün parmak izsiz yazdığı alarm, log yeniden taranınca parmak iziyle gelir: indeksler bu
              -- ikisini karşılaştırmaz.
              WHERE NOT EXISTS (SELECT 1 FROM alarmlar WHERE parmak_izi IS NULL
                                   AND tur = ?1 AND ip = ?2 AND zaman = ?3 AND aciklama = ?4)",
            params![
                alarm.tur,
                alarm.ip,
                zaman,
                alarm.aciklama,
                onceki,
                hash,
                ek.seviye,
                ek.kural,
                ek.teknik,
                ek.varliklar,
                ek.dayanak,
                ek.dayanak_toplam,
                ek.parmak_izi
            ],
        )?;
        // Kanıt (7.9): zincir DIŞI tabloya, aynı işlemde. Dedektörler kanıtı zaten maskelenmiş üretir (7.3).
        // Tekrar eden (yok sayılan) alarmın kanıtı yazılmaz.
        if eklenen == 1 && !alarm.kanit.is_empty() {
            let metin =
                serde_json::to_string(&alarm.kanit).map_err(|h| rusqlite::Error::ToSqlConversionFailure(h.into()))?;
            islem.execute(
                "INSERT INTO alarm_kanitlari (alarm_id, metin) VALUES (?1, ?2)",
                params![islem.last_insert_rowid(), metin],
            )?;
        }
        islem.commit()
    }

    /// Zincirin son kaydı: (id, hash). Boşsa None.
    pub fn son_kayit(&self) -> rusqlite::Result<Option<(i64, String)>> {
        self.baglanti
            .query_row(
                "SELECT id, hash FROM alarmlar WHERE hash IS NOT NULL ORDER BY id DESC LIMIT 1",
                [],
                |s| Ok((s.get(0)?, s.get(1)?)),
            )
            .optional()
    }

    /// Verilen kaydın saklanan hash'i (kayıt yoksa None).
    pub fn kayit_hash(&self, id: i64) -> rusqlite::Result<Option<String>> {
        self.baglanti
            .query_row("SELECT hash FROM alarmlar WHERE id = ?1", params![id], |s| {
                s.get::<_, Option<String>>(0)
            })
            .optional()
            .map(Option::flatten)
    }

    /// Veritabanındaki toplam alarm sayısı.
    pub fn alarm_sayisi(&self) -> rusqlite::Result<i64> {
        self.baglanti
            .query_row("SELECT COUNT(*) FROM alarmlar", [], |satir| satir.get(0))
    }

    /// Korelasyon girdisi (5.3): en yeni `limit` alarm, eskiden yeniye. Zamanı okunamayan (elle
    /// kurcalanmış) kayıt atlanır ve ikinci değerde sayılır; liste düşmez.
    pub fn zincir_girdileri(&self, limit: i64) -> rusqlite::Result<(Vec<ZincirGirdisi>, usize)> {
        let mut sorgu = self.baglanti.prepare(
            "SELECT id, tur, ip, zaman, varliklar FROM
               (SELECT id, tur, ip, zaman, varliklar FROM alarmlar ORDER BY id DESC LIMIT ?1)
              ORDER BY id",
        )?;
        let satirlar = sorgu.query_map(params![limit], |s| {
            Ok((
                s.get::<_, i64>(0)?,
                s.get::<_, String>(1)?,
                s.get::<_, String>(2)?,
                s.get::<_, String>(3)?,
                s.get::<_, Option<String>>(4)?,
            ))
        })?;
        let mut girdiler = Vec::new();
        let mut okunamayan = 0;
        for satir in satirlar {
            let (id, tur, ip, zaman, varliklar) = satir?;
            let (hesap, ipler) = varliklar.as_deref().map(hesap_ve_ipler).unwrap_or_default();
            match DateTime::parse_from_rfc3339(&zaman) {
                Ok(zaman) => girdiler.push(ZincirGirdisi {
                    id: Some(id),
                    tur,
                    ip,
                    zaman,
                    hesap,
                    ipler,
                }),
                Err(_) => okunamayan += 1,
            }
        }
        Ok((girdiler, okunamayan))
    }
}

/// `varliklar` metninden korelasyon alanları; okunamayan (elle kurcalanmış) alan boş sayılır.
fn hesap_ve_ipler(metin: &str) -> (Option<(String, String)>, Vec<String>) {
    let v: serde_json::Value = serde_json::from_str(metin).unwrap_or_default();
    let hesap = serde_json::from_value(v["hesap"].clone()).ok();
    let ipler: Vec<String> = serde_json::from_value(v["ipler"].clone()).unwrap_or_default();
    (hesap, ipler.into_iter().take(MAKS_ILGILI_IP).collect())
}

/// Hash'i olmayan (zincirden önceki sürümde yazılmış) kayıtları sırayla zincire ekler.
/// Yalnızca hash sütunlarını ekleyen şema göçünün işlemi içinde çağrılır.
fn eski_kayitlari_muhurle(baglanti: &Connection) -> rusqlite::Result<()> {
    let mut sorgu =
        baglanti.prepare("SELECT id, tur, ip, zaman, aciklama FROM alarmlar WHERE hash IS NULL ORDER BY id")?;
    let eskiler: Vec<(i64, String, String, String, String)> = sorgu
        .query_map([], |s| Ok((s.get(0)?, s.get(1)?, s.get(2)?, s.get(3)?, s.get(4)?)))?
        .collect::<rusqlite::Result<_>>()?;

    let mut onceki = baslangic_hash();
    for (id, tur, ip, zaman, aciklama) in eskiler {
        let hash = kayit_hash(&onceki, &tur, &ip, &zaman, &aciklama);
        baglanti.execute(
            "UPDATE alarmlar SET onceki_hash = ?1, hash = ?2 WHERE id = ?3",
            params![onceki, hash, id],
        )?;
        onceki = hash;
    }
    Ok(())
}

/// Tekrar anahtarı tablo kısıtı mı (8F.2 öncesi: `tur, ip, zaman, aciklama`; 7.5 öncesi: `tur, ip, zaman`)?
fn eski_tekrar_anahtari_var(b: &Connection) -> rusqlite::Result<bool> {
    b.query_row(
        "SELECT COUNT(*) > 0 FROM pragma_index_list('alarmlar') WHERE origin = 'u'",
        [],
        |s| s.get(0),
    )
}

/// Göç öncesi yedeğin yolu: `<ad>.goc-yedek-<zaman>.db` (`*.db` olarak .gitignore kapsamında).
fn yedek_yolu(db: &Path) -> std::path::PathBuf {
    let ad = db
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let damga = chrono::Local::now().format("%Y%m%d-%H%M%S");
    let mut yol = db.with_file_name(format!("{ad}.goc-yedek-{damga}.db"));
    let mut sira = 2;
    while yol.exists() {
        yol = db.with_file_name(format!("{ad}.goc-yedek-{damga}-{sira}.db"));
        sira += 1;
    }
    yol
}

/// Dosya veritabanıysa göç öncesi tutarlı kopyasını yanına yazar.
fn yedekle(b: &Connection) -> rusqlite::Result<()> {
    if let Some(yol) = b.path().filter(|p| !p.is_empty()) {
        let yedek = yedek_yolu(Path::new(yol));
        b.execute("VACUUM INTO ?1", [yedek.to_string_lossy()])?;
    }
    Ok(())
}

/// Tekrar anahtarı göçü (7.5, 8F.2): SQLite tablo kısıtını sonradan kaldıramadığı için tablo yeniden kurulur. Sürüm 2
/// sütunları eklenmiş olmalı.
/// Sıra: (1) aynı açılışta alınmadıysa yedek, (2) `BEGIN IMMEDIATE` (yazma kilidi; kilit altında yeniden kontrol,
/// başka süreç göçü bitirmiş olabilir), (3) bütün sütunlar AYNEN kopyalanır (kimlikler ve hash'ler dahil), (4) eski
/// tablo silinir, yenisi yeniden adlandırılır, AUTOINCREMENT sayacı korunur, indeksler ve tetikleyiciler aynı işlemde
/// kurulur (korumasız bir an olmasın), (5) kayıt sayısı karşılaştırılır, commit. Herhangi bir adım hata verirse işlem
/// geri alınır (eski tablo olduğu gibi kalır).
/// `ara`: adımlar arasında çağrılır (testte göçü yarıda kesmek için; üretimde hep `Ok`).
fn tekrar_anahtari_gocu(
    b: &Connection,
    yedek_alindi: bool,
    ara: &dyn Fn(&str) -> rusqlite::Result<()>,
) -> rusqlite::Result<()> {
    if !eski_tekrar_anahtari_var(b)? {
        return Ok(());
    }
    let kayit_say = |b: &Connection| b.query_row("SELECT COUNT(*) FROM alarmlar", [], |s| s.get::<_, i64>(0));
    if !yedek_alindi && kayit_say(b)? > 0 {
        yedekle(b)?;
    }
    ara("yedek_alindi")?;
    let islem = rusqlite::Transaction::new_unchecked(b, rusqlite::TransactionBehavior::Immediate)?;
    if !eski_tekrar_anahtari_var(&islem)? {
        return islem.commit();
    }
    let sayac: Option<i64> = islem
        .query_row("SELECT seq FROM sqlite_sequence WHERE name = 'alarmlar'", [], |s| {
            s.get(0)
        })
        .optional()?;
    let once = kayit_say(&islem)?;
    let surum2: String = SURUM2_SUTUNLARI.map(|(ad, tip)| format!(", {ad} {tip}")).concat();
    let surum2_adlari: String = SURUM2_SUTUNLARI.map(|(ad, _)| format!(", {ad}")).concat();
    let sutunlar = format!("id, tur, ip, zaman, aciklama, kaydedilme, durum, onceki_hash, hash{surum2_adlari}");
    islem.execute_batch(&format!(
        "CREATE TABLE alarmlar_goc (
             id          INTEGER PRIMARY KEY AUTOINCREMENT,
             tur         TEXT NOT NULL,
             ip          TEXT NOT NULL,
             zaman       TEXT NOT NULL,
             aciklama    TEXT NOT NULL,
             kaydedilme  TEXT NOT NULL DEFAULT (datetime('now')),
             durum       TEXT NOT NULL DEFAULT 'yeni',
             onceki_hash TEXT,
             hash        TEXT{surum2}
         );
         INSERT INTO alarmlar_goc ({sutunlar}) SELECT {sutunlar} FROM alarmlar ORDER BY id;"
    ))?;
    ara("kopyalandi")?;
    // Tablonun indeksleri ve tetikleyicileri de onunla silinir.
    islem.execute_batch("DROP TRIGGER IF EXISTS alarmlar_silinemez; DROP TABLE alarmlar;")?;
    ara("eski_tablo_silindi")?;
    islem.execute_batch("ALTER TABLE alarmlar_goc RENAME TO alarmlar;")?;
    islem.execute_batch(TEKRAR_INDEKSLERI)?;
    islem.execute_batch(ALARM_TETIKLEYICILERI)?;
    if let Some(sayac) = sayac {
        islem.execute(
            "UPDATE sqlite_sequence SET seq = max(seq, ?1) WHERE name = 'alarmlar'",
            [sayac],
        )?;
    }
    ara("yeniden_kuruldu")?;
    if kayit_say(&islem)? != once {
        // Olmaması gerekir (aynı satırlar kopyalandı); olursa işlem geri alınır.
        return Err(rusqlite::Error::InvalidQuery);
    }
    islem.commit()
}

/// Sürüm 2 sütunları (8.6). Tablo yeniden kurulmaz: `ALTER TABLE ADD COLUMN` mevcut satırlara dokunmaz.
const SURUM2_SUTUNLARI: [(&str, &str); 8] = [
    ("surum", "INTEGER NOT NULL DEFAULT 1"),
    ("seviye", "TEXT"),
    ("kural", "TEXT"),
    ("teknik", "TEXT"),
    ("varliklar", "TEXT"),
    ("dayanak", "TEXT"),
    ("dayanak_toplam", "INTEGER"),
    ("parmak_izi", "TEXT"),
];

fn surum_sutunu_var(b: &Connection) -> rusqlite::Result<bool> {
    b.query_row(
        "SELECT COUNT(*) > 0 FROM pragma_table_info('alarmlar') WHERE name = 'surum'",
        [],
        |s| s.get(0),
    )
}

/// Zincir sürüm 2 göçü (8.6, tasarım D6). 7.5 göçünün kalıbı: yedek (dosya veritabanıysa ve içinde kayıt varsa,
/// aynı açılışta başka göç yedek almadıysa) → `BEGIN IMMEDIATE` → kilit altında yeniden kontrol → sütunlar,
/// tekrar anahtarı indeksi (parmak izi), tetikleyici yeniden kurulumu → kayıt sayısı kontrolü → commit. Yarıda
/// kesilirse işlem geri alınır; eski kayıtlar (sürüm 1) eski formülle doğrulanmaya devam eder.
/// Dönüş: yedek alındı mı.
fn surum2_gocu(
    b: &Connection,
    yedek_alindi: bool,
    ara: &dyn Fn(&str) -> rusqlite::Result<()>,
) -> rusqlite::Result<bool> {
    if surum_sutunu_var(b)? {
        return Ok(false);
    }
    let kayit: i64 = b.query_row("SELECT COUNT(*) FROM alarmlar", [], |s| s.get(0))?;
    let yedekle_simdi = !yedek_alindi && kayit > 0;
    if yedekle_simdi {
        yedekle(b)?;
    }
    ara("yedek_alindi")?;
    let islem = rusqlite::Transaction::new_unchecked(b, rusqlite::TransactionBehavior::Immediate)?;
    if surum_sutunu_var(&islem)? {
        islem.commit()?;
        return Ok(yedekle_simdi);
    }
    for (ad, tip) in SURUM2_SUTUNLARI {
        islem.execute_batch(&format!("ALTER TABLE alarmlar ADD COLUMN {ad} {tip};"))?;
    }
    ara("sutunlar_eklendi")?;
    // Değiştirme tetikleyicisi yeni sütunları da kapsasın diye aynı işlemde yeniden kurulur (tetikleyicisiz bir an olmasın).
    islem.execute_batch("DROP TRIGGER IF EXISTS alarmlar_degistirilemez;")?;
    ara("tetikleyici_silindi")?;
    islem.execute_batch(ALARM_TETIKLEYICILERI)?;
    let sonra: i64 = islem.query_row("SELECT COUNT(*) FROM alarmlar", [], |s| s.get(0))?;
    if sonra != kayit {
        return Err(rusqlite::Error::InvalidQuery);
    }
    islem.commit()?;
    Ok(yedekle_simdi)
}

/// Testler için (saldırganı taklit): satırın şu anki içeriğiyle, kendi sürümünün formülüyle hash'i.
#[cfg(test)]
pub(crate) fn satiri_yeniden_hashle(b: &Connection, id: i64) -> String {
    b.query_row(
        "SELECT onceki_hash, tur, ip, zaman, aciklama, surum, seviye, kural, teknik, varliklar, dayanak,
                dayanak_toplam, parmak_izi FROM alarmlar WHERE id = ?1",
        [id],
        |s| {
            let (onceki, tur, ip, zaman, aciklama): (String, String, String, String, String) =
                (s.get(0)?, s.get(1)?, s.get(2)?, s.get(3)?, s.get(4)?);
            Ok(match s.get::<_, i64>(5)? {
                1 => kayit_hash(&onceki, &tur, &ip, &zaman, &aciklama),
                _ => {
                    let ek = EkAlanlar {
                        seviye: s.get(6)?,
                        kural: s.get(7)?,
                        teknik: s.get(8)?,
                        varliklar: s.get::<_, Option<String>>(9)?.unwrap_or_default(),
                        dayanak: s.get::<_, Option<String>>(10)?.unwrap_or_default(),
                        dayanak_toplam: s.get::<_, Option<i64>>(11)?.unwrap_or_default(),
                        parmak_izi: s.get(12)?,
                    };
                    kayit_hash_v2(&onceki, &tur, &ip, &zaman, &aciklama, &ek)
                }
            })
        },
    )
    .unwrap()
}

/// Depo aynı zamanda bir alarm kanalı: alarmlar konsola yazılırken buraya da kaydedilir.
impl AlarmKanali for OlayDeposu {
    fn ad(&self) -> &'static str {
        "olay_deposu"
    }

    fn kalici(&self) -> bool {
        true
    }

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

    /// Başka bir yazıcı kilidi 3 sn tutarken gelen alarm kaybolmaz (yavaş disk; Windows CI'da görüldü).
    #[test]
    fn uzun_kilitte_alarm_kaybolmaz() {
        let yol = std::env::temp_dir().join(format!("pg-depo-{}-kilit.db", std::process::id()));
        let _ = std::fs::remove_file(&yol);
        let mut depo = OlayDeposu::ac(&yol).unwrap();
        let (alindi, bekle) = std::sync::mpsc::channel();
        let tutan = {
            let yol = yol.clone();
            std::thread::spawn(move || {
                let d = OlayDeposu::ac(&yol).unwrap();
                let islem = d.yazma_islemi().unwrap();
                alindi.send(()).unwrap();
                std::thread::sleep(Duration::from_secs(3));
                drop(islem);
            })
        };
        bekle.recv().unwrap();
        depo.gonder(&alarm("kilitliyken")).unwrap();
        tutan.join().unwrap();
        assert_eq!(depo.zinciri_dogrula().unwrap().kayit_sayisi, 1);
        drop(depo);
        let _ = std::fs::remove_file(yol);
    }

    fn alarm_zamanli(aciklama: &str, zaman: &str) -> Alarm {
        Alarm {
            tur: "sql_injection",
            ip: String::from("198.51.100.77"),
            zaman: DateTime::parse_from_rfc3339(zaman).unwrap(),
            aciklama: aciklama.to_string(),
            ek: crate::detectors::AlarmEki::default(),
            kanit: Vec::new(),
        }
    }

    #[test]
    fn alarm_kaydedilir_ve_sayilir() {
        let depo = OlayDeposu::bellekte().unwrap();
        depo.kaydet(&alarm_zamanli("test 1", "2026-11-27T06:11:40+03:00"))
            .unwrap();
        depo.kaydet(&alarm_zamanli("test 2", "2026-11-27T06:11:41+03:00"))
            .unwrap();
        assert_eq!(depo.alarm_sayisi().unwrap(), 2);
    }

    #[test]
    fn zincir_girdileri_en_yeni_n_eskiden_yeniye_bozuk_zaman_sayilir() {
        let depo = OlayDeposu::bellekte().unwrap();
        for (i, zaman) in [
            "2026-11-27T06:00:00+03:00",
            "2026-11-27T06:01:00+03:00",
            "2026-11-27T06:02:00+03:00",
        ]
        .iter()
        .enumerate()
        {
            depo.kaydet(&alarm_zamanli(&format!("a{i}"), zaman)).unwrap();
        }
        depo.baglanti
            .execute(
                "INSERT INTO alarmlar (tur, ip, zaman, aciklama, onceki_hash, hash)
                 VALUES ('tarama', '203.0.113.1', 'bozuk', 'x', 'o', 'h')",
                [],
            )
            .unwrap();
        let (girdiler, okunamayan) = depo.zincir_girdileri(3).unwrap();
        assert_eq!(okunamayan, 1);
        let idler: Vec<Option<i64>> = girdiler.iter().map(|g| g.id).collect();
        assert_eq!(idler, vec![Some(2), Some(3)]);
        assert_eq!(girdiler[0].ip, "198.51.100.77");
        assert_eq!(girdiler[0].tur, "sql_injection");
    }

    #[test]
    fn zincir_girdisi_hesap_ve_ipleri_tasir() {
        let depo = OlayDeposu::bellekte().unwrap();
        let mut a = alarm("ipler");
        a.ek.hesap = Some((String::from("site"), String::from("ayse")));
        a.ek.ipler = vec![String::from("203.0.113.8")];
        depo.kaydet(&a).unwrap();
        depo.kaydet(&alarm("bos")).unwrap();
        let (g, _) = depo.zincir_girdileri(10).unwrap();
        assert_eq!((&g[0].hesap, &g[0].ipler), (&a.ek.hesap, &a.ek.ipler));
        assert_eq!((&g[1].hesap, g[1].ipler.len()), (&None, 0));
        let metin = |id: i64| -> String {
            let sql = "SELECT varliklar FROM alarmlar WHERE id = ?1";
            depo.baglanti.query_row(sql, [id], |s| s.get(0)).unwrap()
        };
        assert!(metin(1).contains("ipler"));
        assert!(!metin(2).contains("ipler"), "ilgili IP yoksa biçim eskisi gibi");
        assert!(depo.zinciri_dogrula().unwrap().saglam);
        for bozuk in ["", "[]", r#"{"hesap": 5, "ipler": "x"}"#] {
            assert_eq!(hesap_ve_ipler(bozuk), (None, Vec::new()));
        }
    }

    #[test]
    fn ayni_alarm_iki_kez_kaydedilmez() {
        // Aynı log yeniden taranınca aynı alarm (aynı içerik) ikinci kez yazılmaz.
        let depo = OlayDeposu::bellekte().unwrap();
        depo.kaydet(&alarm("aynı olay")).unwrap();
        depo.kaydet(&alarm("aynı olay")).unwrap();
        assert_eq!(depo.alarm_sayisi().unwrap(), 1);
        assert!(depo.zinciri_dogrula().unwrap().saglam);
    }

    #[test]
    fn ayni_saniyede_farkli_olaylar_ayri_kaydedilir() {
        // Aynı IP, aynı saniye, aynı tür ama farklı olay: ikisi de denetim kaydında kalmalı (delil kaybı yok).
        let depo = OlayDeposu::bellekte().unwrap();
        depo.kaydet(&alarm("script etiketi | GET /a?q=***")).unwrap();
        depo.kaydet(&alarm("iframe etiketi | GET /b?q=***")).unwrap();
        assert_eq!(depo.alarm_sayisi().unwrap(), 2);
        assert!(depo.zinciri_dogrula().unwrap().saglam);
    }

    /// 7.5 öncesi şema (UNIQUE (tur, ip, zaman)), sütunları ve tetikleyicileri tam, zinciri geçerli 3 kayıt.
    fn eski_anahtarli_db(yol: &Path) {
        let b = Connection::open(yol).unwrap();
        b.execute_batch(
            "CREATE TABLE alarmlar (id INTEGER PRIMARY KEY AUTOINCREMENT, tur TEXT NOT NULL,
               ip TEXT NOT NULL, zaman TEXT NOT NULL, aciklama TEXT NOT NULL,
               kaydedilme TEXT NOT NULL DEFAULT (datetime('now')), UNIQUE (tur, ip, zaman));
             CREATE INDEX idx_alarmlar_ip ON alarmlar(ip);
             ALTER TABLE alarmlar ADD COLUMN durum TEXT NOT NULL DEFAULT 'yeni';
             ALTER TABLE alarmlar ADD COLUMN onceki_hash TEXT;
             ALTER TABLE alarmlar ADD COLUMN hash TEXT;",
        )
        .unwrap();
        let mut onceki = baslangic_hash();
        for i in 1..=3 {
            let zaman = format!("2026-11-27T06:11:4{i}+03:00");
            let aciklama = format!("eski kayıt {i}");
            let hash = kayit_hash(&onceki, "xss", "192.0.2.4", &zaman, &aciklama);
            b.execute(
                "INSERT INTO alarmlar (tur, ip, zaman, aciklama, onceki_hash, hash) VALUES ('xss', '192.0.2.4', ?1, ?2, ?3, ?4)",
                params![zaman, aciklama, onceki, hash],
            )
            .unwrap();
            onceki = hash;
        }
        b.execute("UPDATE alarmlar SET durum = 'incelendi' WHERE id = 2", [])
            .unwrap();
        b.execute_batch(
            "CREATE TRIGGER alarmlar_silinemez BEFORE DELETE ON alarmlar
             BEGIN SELECT RAISE(ABORT, 'denetim kaydı: alarmlar silinemez'); END;
             CREATE TRIGGER alarmlar_degistirilemez
             BEFORE UPDATE OF tur, ip, zaman, aciklama, kaydedilme, onceki_hash, hash ON alarmlar
             WHEN OLD.hash IS NOT NULL
             BEGIN SELECT RAISE(ABORT, 'denetim kaydı: alarm içeriği değiştirilemez'); END;",
        )
        .unwrap();
    }

    fn gecici_db(ad: &str) -> std::path::PathBuf {
        let dizin = std::env::temp_dir().join(format!("pg-goc-{}-{ad}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dizin);
        std::fs::create_dir_all(&dizin).unwrap();
        dizin.join("olaylar.db")
    }

    /// (id, tur, ip, zaman, aciklama, kaydedilme, durum, onceki_hash, hash): göç öncesi ve sonrası karşılaştırma.
    fn butun_kayitlar(b: &Connection) -> Vec<Vec<Option<String>>> {
        let mut s = b
            .prepare(
                "SELECT CAST(id AS TEXT), tur, ip, zaman, aciklama, kaydedilme, durum, onceki_hash, hash
                   FROM alarmlar ORDER BY id",
            )
            .unwrap();
        s.query_map([], |r| (0..9).map(|i| r.get(i)).collect())
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap()
    }

    fn sema(b: &Connection) -> Vec<String> {
        let mut s = b
            .prepare("SELECT type || ' ' || name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY 1")
            .unwrap();
        s.query_map([], |r| r.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap()
    }

    #[test]
    fn eski_anahtarli_db_guvenli_goc_eder() {
        let yol = gecici_db("goc");
        eski_anahtarli_db(&yol);
        let once = butun_kayitlar(&Connection::open(&yol).unwrap());
        let once_son = OlayDeposu::salt_okunur_ac(&yol).unwrap().son_kayit().unwrap();

        let depo = OlayDeposu::ac(&yol).unwrap();
        assert_eq!(
            butun_kayitlar(&depo.baglanti),
            once,
            "kayıtlar, hash'ler ve durumlar korunmalı"
        );
        assert_eq!(depo.son_kayit().unwrap(), once_son);
        assert!(depo.zinciri_dogrula().unwrap().saglam);
        // Tetikleyiciler yerinde.
        assert!(depo.baglanti.execute("DELETE FROM alarmlar WHERE id = 1", []).is_err());
        assert!(depo
            .baglanti
            .execute("UPDATE alarmlar SET aciklama = 'x' WHERE id = 1", [])
            .is_err());
        // Yeni anahtar: aynı saniye/IP/tür, farklı açıklama artık kaydedilir; zincir devam eder.
        depo.kaydet(&Alarm {
            tur: "xss",
            ip: String::from("192.0.2.4"),
            zaman: DateTime::parse_from_rfc3339("2026-11-27T06:11:41+03:00").unwrap(),
            aciklama: String::from("aynı saniyede başka olay"),
            ek: crate::detectors::AlarmEki::default(),
            kanit: Vec::new(),
        })
        .unwrap();
        assert_eq!(depo.alarm_sayisi().unwrap(), 4);
        assert!(depo.zinciri_dogrula().unwrap().saglam);
        // Göç öncesi yedek alındı ve eski şemayı taşıyor.
        let yedekler: Vec<_> = std::fs::read_dir(yol.parent().unwrap())
            .unwrap()
            .filter_map(|g| g.ok().map(|g| g.file_name().to_string_lossy().into_owned()))
            .filter(|ad| ad.contains("goc-yedek"))
            .collect();
        assert_eq!(yedekler.len(), 1, "{yedekler:?}");
        let yedek = Connection::open(yol.parent().unwrap().join(&yedekler[0])).unwrap();
        assert_eq!(butun_kayitlar(&yedek), once);
        // İkinci açılış göç etmez, yeni yedek almaz.
        drop(depo);
        drop(OlayDeposu::ac(&yol).unwrap());
        let yedek_sayisi = std::fs::read_dir(yol.parent().unwrap())
            .unwrap()
            .filter(|g| {
                g.as_ref()
                    .is_ok_and(|g| g.file_name().to_string_lossy().contains("goc-yedek"))
            })
            .count();
        assert_eq!(yedek_sayisi, 1);
        // `--dogrula` (salt-okunur) göç edilmiş dosyada SAĞLAM.
        let capa = yol.with_extension("capa");
        let mut cikti = Vec::new();
        assert_eq!(crate::denetim::dogrula_komutu(&yol, &capa, &mut cikti), 0);
        assert!(String::from_utf8_lossy(&cikti).contains("SAĞLAM: 4 kayıt"));
        let _ = std::fs::remove_dir_all(yol.parent().unwrap());
    }

    #[test]
    fn yarida_kesilen_goc_eski_dbyi_bozmaz() {
        let yol = gecici_db("kesik");
        eski_anahtarli_db(&yol);
        let b = Connection::open(&yol).unwrap();
        surum2_gocu(&b, true, &|_| Ok(())).unwrap();
        let once_kayit = butun_kayitlar(&b);
        let once_sema = sema(&b);
        // Eski tablo silindikten SONRA hata: işlem geri alınmalı.
        let sonuc = tekrar_anahtari_gocu(&b, true, &|adim| {
            if adim == "eski_tablo_silindi" {
                Err(rusqlite::Error::InvalidQuery)
            } else {
                Ok(())
            }
        });
        assert!(sonuc.is_err());
        drop(b);
        let b = Connection::open(&yol).unwrap();
        assert_eq!(butun_kayitlar(&b), once_kayit);
        assert_eq!(sema(&b), once_sema);
        drop(b);
        // Sonraki normal açılış göçü tamamlar.
        let depo = OlayDeposu::ac(&yol).unwrap();
        assert_eq!(butun_kayitlar(&depo.baglanti), once_kayit);
        assert!(depo.zinciri_dogrula().unwrap().saglam);
        drop(depo);
        let _ = std::fs::remove_dir_all(yol.parent().unwrap());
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

        let hepsi = AlarmFiltresi {
            limit: 10,
            ..Default::default()
        };
        let liste = depo.alarmlari_listele(&hepsi).unwrap();
        assert_eq!(liste.len(), 2);
        assert_eq!(liste[0].aciklama, "b"); // en yeni önce
        assert_eq!(depo.yeni_alarm_sayisi().unwrap(), 2);

        assert!(depo.durum_guncelle(liste[0].id, "incelendi").unwrap());
        assert!(!depo.durum_guncelle(9999, "incelendi").unwrap());
        assert_eq!(depo.yeni_alarm_sayisi().unwrap(), 1);

        let sadece_yeni = AlarmFiltresi {
            durum: Some("yeni".into()),
            limit: 10,
            ..Default::default()
        };
        assert_eq!(depo.alarmlari_listele(&sadece_yeni).unwrap().len(), 1);
        let baska_ip = AlarmFiltresi {
            ip: Some("192.0.2.1".into()),
            limit: 10,
            ..Default::default()
        };
        assert!(depo.alarmlari_listele(&baska_ip).unwrap().is_empty());

        assert_eq!(
            depo.son_24_saat_ozeti().unwrap(),
            vec![("sql_injection".to_string(), 2)]
        );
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
        let liste = depo
            .alarmlari_listele(&AlarmFiltresi {
                limit: 10,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(liste[0].durum, "yeni");
        // Eski kayıt mühürlendi, sonradan eklenen kayıt zincire bağlandı.
        depo.kaydet(&alarm("yeni kayıt")).unwrap();
        let rapor = depo.zinciri_dogrula().unwrap();
        assert!(rapor.saglam, "{rapor:?}");
        assert_eq!(rapor.kayit_sayisi, 2);
    }

    /// Üç kayıtlı depo + saldırganın yapacağı gibi tetikleyicileri kaldırma.
    fn uc_kayitli_depo() -> OlayDeposu {
        let depo = OlayDeposu::bellekte().unwrap();
        for (i, z) in [
            "2026-11-27T06:11:40+03:00",
            "2026-11-27T06:11:41+03:00",
            "2026-11-27T06:11:42+03:00",
        ]
        .iter()
        .enumerate()
        {
            depo.kaydet(&alarm_zamanli(&format!("kayıt {}", i + 1), z)).unwrap();
        }
        depo
    }

    fn tetikleyicileri_kaldir(depo: &OlayDeposu) {
        depo.baglanti
            .execute_batch("DROP TRIGGER alarmlar_silinemez; DROP TRIGGER alarmlar_degistirilemez;")
            .unwrap();
    }

    #[test]
    fn saglam_zincir_dogrulanir() {
        let depo = uc_kayitli_depo();
        // Aynı alarm tekrar gelirse (INSERT OR IGNORE) zincir bozulmaz.
        depo.kaydet(&alarm_zamanli("kayıt 1", "2026-11-27T06:11:40+03:00"))
            .unwrap();
        let rapor = depo.zinciri_dogrula().unwrap();
        assert!(rapor.saglam);
        assert_eq!(rapor.kayit_sayisi, 3);
        assert_eq!(rapor.son_hash.len(), 64);
    }

    #[test]
    fn tetikleyiciler_silme_ve_degistirmeyi_engeller() {
        let depo = uc_kayitli_depo();
        assert!(depo.baglanti.execute("DELETE FROM alarmlar WHERE id = 2", []).is_err());
        assert!(depo
            .baglanti
            .execute("UPDATE alarmlar SET aciklama = 'zararsız' WHERE id = 2", [])
            .is_err());
        // İnceleme durumu zincirin parçası değil: değiştirilebilir.
        assert!(depo.durum_guncelle(2, "incelendi").unwrap());
        assert!(depo.zinciri_dogrula().unwrap().saglam);
    }

    #[test]
    fn degistirilen_kayit_yakalanir() {
        let depo = uc_kayitli_depo();
        tetikleyicileri_kaldir(&depo);
        depo.baglanti
            .execute("UPDATE alarmlar SET ip = '192.0.2.200' WHERE id = 2", [])
            .unwrap();
        let rapor = depo.zinciri_dogrula().unwrap();
        assert!(!rapor.saglam);
        assert_eq!(rapor.ilk_bozuk_id, Some(2));
        assert!(rapor.neden.unwrap().contains("içeriği değiştirilmiş"));
    }

    #[test]
    fn silinen_kayit_yakalanir() {
        let depo = uc_kayitli_depo();
        tetikleyicileri_kaldir(&depo);
        depo.baglanti.execute("DELETE FROM alarmlar WHERE id = 2", []).unwrap();
        let rapor = depo.zinciri_dogrula().unwrap();
        assert!(!rapor.saglam);
        assert_eq!(rapor.ilk_bozuk_id, Some(3));
        assert!(rapor.neden.unwrap().contains("zincir kopuk"));
    }

    #[test]
    fn hash_silinen_kayit_yeniden_muhurlenmez() {
        // Saldırgan 2. kaydı değiştirip 2 ve 3'ün hash'lerini NULL yapar; guard yeniden
        // açıldığında bunları "eski kayıt" sanıp mühürlememeli.
        let depo = uc_kayitli_depo();
        tetikleyicileri_kaldir(&depo);
        depo.baglanti
            .execute_batch(
                "UPDATE alarmlar SET ip = '192.0.2.200' WHERE id = 2;
                 UPDATE alarmlar SET onceki_hash = NULL, hash = NULL WHERE id >= 2;",
            )
            .unwrap();
        let depo = OlayDeposu::hazirla(depo.baglanti).unwrap();
        let rapor = depo.zinciri_dogrula().unwrap();
        assert!(!rapor.saglam, "{rapor:?}");
        assert_eq!(rapor.ilk_bozuk_id, Some(2));
    }

    #[test]
    fn hash_yeniden_hesaplansa_bile_zincir_kopar() {
        // Saldırgan 2. kaydı değiştirip hash'ini de yeniden hesaplarsa, 3. kaydın
        // onceki_hash'i artık uymaz: zincirin geri kalanını da yeniden yazması gerekir.
        let depo = uc_kayitli_depo();
        tetikleyicileri_kaldir(&depo);
        let (onceki, tur, zaman): (String, String, String) = depo
            .baglanti
            .query_row("SELECT onceki_hash, tur, zaman FROM alarmlar WHERE id = 2", [], |s| {
                Ok((s.get(0)?, s.get(1)?, s.get(2)?))
            })
            .unwrap();
        let _ = (onceki, tur, zaman);
        depo.baglanti
            .execute("UPDATE alarmlar SET ip = '192.0.2.200' WHERE id = 2", [])
            .unwrap();
        let sahte = satiri_yeniden_hashle(&depo.baglanti, 2);
        depo.baglanti
            .execute("UPDATE alarmlar SET hash = ?1 WHERE id = 2", params![sahte])
            .unwrap();
        let rapor = depo.zinciri_dogrula().unwrap();
        assert_eq!(rapor.ilk_bozuk_id, Some(3));
    }

    fn kanitli_alarm(aciklama: &str, kanit: &[&str]) -> Alarm {
        let mut a = alarm(aciklama);
        a.kanit = kanit.iter().map(|k| k.to_string()).collect();
        a
    }

    fn hepsi(depo: &OlayDeposu) -> Vec<KayitliAlarm> {
        depo.alarmlari_listele(&AlarmFiltresi {
            limit: 10,
            ..Default::default()
        })
        .unwrap()
    }

    #[test]
    fn kanit_yeniden_acilista_kalir_ve_zinciri_etkilemez() {
        let yol = gecici_db("kanit");
        {
            let depo = OlayDeposu::ac(&yol).unwrap();
            depo.kaydet(&kanitli_alarm(
                "x | GET /a?q=***",
                &["kural: k", "eşleşen parça: \"' or 1=\""],
            ))
            .unwrap();
            depo.kaydet(&alarm("kanıtsız")).unwrap();
            // Aynı alarm tekrar gelince (yok sayılır) kanıt da eklenmez, hata da olmaz.
            depo.kaydet(&kanitli_alarm("x | GET /a?q=***", &["başka"])).unwrap();
        }
        let depo = OlayDeposu::ac(&yol).unwrap();
        let liste = hepsi(&depo);
        assert_eq!(liste.len(), 2);
        let kanitli = liste.iter().find(|a| a.aciklama.starts_with("x |")).unwrap();
        assert_eq!(
            kanitli.kanit,
            Some(vec![
                String::from("kural: k"),
                String::from("eşleşen parça: \"' or 1=\"")
            ])
        );
        assert_eq!(liste.iter().find(|a| a.aciklama == "kanıtsız").unwrap().kanit, None);
        // Zincir biçimi aynı: hash kanıtsız hesaplanır, doğrulama sağlam.
        let r = depo.zinciri_dogrula().unwrap();
        assert!(r.saglam && r.kayit_sayisi == 2, "{r:?}");
        let (onceki, hash): (String, String) = depo
            .baglanti
            .query_row(
                "SELECT onceki_hash, hash FROM alarmlar WHERE id = ?1",
                [kanitli.id],
                |s| Ok((s.get(0)?, s.get(1)?)),
            )
            .unwrap();
        let _ = onceki;
        assert_eq!(hash, satiri_yeniden_hashle(&depo.baglanti, kanitli.id));
        // Kanıt da silinemez/değiştirilemez (tetikleyici).
        assert!(depo.baglanti.execute("DELETE FROM alarm_kanitlari", []).is_err());
        assert!(depo
            .baglanti
            .execute("UPDATE alarm_kanitlari SET metin = '[]'", [])
            .is_err());
        drop(depo);
        let _ = std::fs::remove_dir_all(yol.parent().unwrap());
    }

    #[test]
    fn kanit_tablosundan_once_yazilmis_kayitlarda_kanit_yok() {
        let yol = gecici_db("eski-kanit");
        eski_anahtarli_db(&yol);
        let depo = OlayDeposu::ac(&yol).unwrap();
        let liste = hepsi(&depo);
        assert_eq!(liste.len(), 3);
        assert!(liste.iter().all(|a| a.kanit.is_none()));
        drop(depo);
        let _ = std::fs::remove_dir_all(yol.parent().unwrap());
    }

    /// 7.5 anahtarlı ama sürüm 2 sütunları olmayan (8.6 öncesi) veritabanı: 3 sürüm 1 kaydı, eski tetikleyiciler.
    fn surum1_db(yol: &Path) {
        surum1_db_adetli(yol, 3);
    }

    fn surum1_db_adetli(yol: &Path, adet: usize) {
        let b = Connection::open(yol).unwrap();
        b.execute_batch(
            "CREATE TABLE alarmlar (id INTEGER PRIMARY KEY AUTOINCREMENT, tur TEXT NOT NULL,
               ip TEXT NOT NULL, zaman TEXT NOT NULL, aciklama TEXT NOT NULL,
               kaydedilme TEXT NOT NULL DEFAULT (datetime('now')), durum TEXT NOT NULL DEFAULT 'yeni',
               onceki_hash TEXT, hash TEXT, UNIQUE (tur, ip, zaman, aciklama));
             CREATE INDEX idx_alarmlar_ip ON alarmlar(ip);
             CREATE TRIGGER alarmlar_silinemez BEFORE DELETE ON alarmlar
             BEGIN SELECT RAISE(ABORT, 'x'); END;
             CREATE TRIGGER alarmlar_degistirilemez
             BEFORE UPDATE OF tur, ip, zaman, aciklama, kaydedilme, onceki_hash, hash ON alarmlar
             WHEN OLD.hash IS NOT NULL BEGIN SELECT RAISE(ABORT, 'x'); END;",
        )
        .unwrap();
        let mut onceki = baslangic_hash();
        b.execute_batch("BEGIN").unwrap();
        for i in 1..=adet {
            let zaman = "2026-11-30T10:00:01+03:00";
            let aciklama = format!("sürüm 1 kaydı {i}");
            let hash = kayit_hash(&onceki, "tarama", "203.0.113.9", zaman, &aciklama);
            b.execute(
                "INSERT INTO alarmlar (tur, ip, zaman, aciklama, onceki_hash, hash)
                 VALUES ('tarama', '203.0.113.9', ?1, ?2, ?3, ?4)",
                params![zaman, aciklama, onceki, hash],
            )
            .unwrap();
            onceki = hash;
        }
        b.execute_batch("COMMIT").unwrap();
    }

    /// 8.20 ölçümü (elle): `cargo test --release goc_suresi -- --ignored --nocapture`. Sürüm 1 veritabanının ilk
    /// açılışı: yedek + göç + yeni tablolar; yanında zincirin tam doğrulaması.
    #[test]
    #[ignore = "ölçüm; elle çalıştırılır"]
    fn goc_suresi() {
        for adet in [1_000, 100_000, 1_000_000] {
            let yol = gecici_db(&format!("sure-{adet}"));
            surum1_db_adetli(&yol, adet);
            let mb = std::fs::metadata(&yol).unwrap().len() as f64 / 1_048_576.0;
            let t = std::time::Instant::now();
            let depo = OlayDeposu::ac(&yol).unwrap();
            let goc = t.elapsed();
            assert_eq!(yedek_sayisi(&yol), 1);
            let t = std::time::Instant::now();
            let r = depo.zinciri_dogrula().unwrap();
            assert!(r.saglam && r.kayit_sayisi as usize == adet);
            println!("{adet} kayıt, {mb:.1} MB: göç {goc:?}, doğrulama {:?}", t.elapsed());
            drop(depo);
            let _ = std::fs::remove_dir_all(yol.parent().unwrap());
        }
    }

    fn yedek_sayisi(yol: &Path) -> usize {
        std::fs::read_dir(yol.parent().unwrap())
            .unwrap()
            .filter(|g| {
                g.as_ref()
                    .is_ok_and(|g| g.file_name().to_string_lossy().contains("goc-yedek"))
            })
            .count()
    }

    fn zengin_alarm(aciklama: &str, parmak: u128) -> Alarm {
        let mut a = alarm(aciklama);
        a.ek = crate::detectors::AlarmEki {
            seviye: Some(crate::detectors::Seviye::Yuksek),
            kural: Some(String::from("guard:sql_injection")),
            teknik: Some(String::from("T1190")),
            hesap: Some((String::from("site"), String::from("ayse"))),
            makine: None,
            ipler: Vec::new(),
            dayanak: vec![crate::olay_kaydi::OlayKimligi(7), crate::olay_kaydi::OlayKimligi(8)],
            dayanak_toplam: 2,
            parmak_izi: Some(parmak),
        };
        a
    }

    #[test]
    fn surum1_db_yedekli_goc_eder_karisik_zincir_saglam() {
        let yol = gecici_db("surum2");
        surum1_db(&yol);
        let once = butun_kayitlar(&Connection::open(&yol).unwrap());
        // Salt-okunur açılış göç etmez, sürüm 1 dosyayı doğrular, dosyaya dokunmaz.
        let baytlar = std::fs::read(&yol).unwrap();
        assert!(
            OlayDeposu::salt_okunur_ac(&yol)
                .unwrap()
                .zinciri_dogrula()
                .unwrap()
                .saglam
        );
        assert_eq!(std::fs::read(&yol).unwrap(), baytlar);

        let depo = OlayDeposu::ac(&yol).unwrap();
        assert_eq!(yedek_sayisi(&yol), 1);
        assert_eq!(
            butun_kayitlar(&depo.baglanti),
            once,
            "eski kayıtlar ve hash'ler korunmalı"
        );
        let surumler: Vec<i64> = depo
            .baglanti
            .prepare("SELECT surum FROM alarmlar ORDER BY id")
            .unwrap()
            .query_map([], |s| s.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(surumler, vec![1, 1, 1]);
        depo.kaydet(&zengin_alarm("sürüm 2 kaydı", 99)).unwrap();
        let r = depo.zinciri_dogrula().unwrap();
        assert!(r.saglam && r.kayit_sayisi == 4, "{r:?}");
        // Yeni tetikleyici yeni sütunları da korur.
        assert!(depo
            .baglanti
            .execute("UPDATE alarmlar SET dayanak = '[]' WHERE id = 4", [])
            .is_err());
        drop(depo);
        // İkinci açılış göç etmez, yeni yedek almaz.
        let depo = OlayDeposu::ac(&yol).unwrap();
        assert_eq!(yedek_sayisi(&yol), 1);
        assert!(depo.zinciri_dogrula().unwrap().saglam);
        drop(depo);
        let _ = std::fs::remove_dir_all(yol.parent().unwrap());
    }

    #[test]
    fn yarida_kesilen_surum2_gocu_geri_alinir() {
        for adim in ["sutunlar_eklendi", "tetikleyici_silindi"] {
            let yol = gecici_db(&format!("surum2-kesik-{adim}"));
            surum1_db(&yol);
            let b = Connection::open(&yol).unwrap();
            let (once_kayit, once_sema) = (butun_kayitlar(&b), sema(&b));
            let sonuc = surum2_gocu(&b, false, &|a| {
                if a == adim {
                    Err(rusqlite::Error::InvalidQuery)
                } else {
                    Ok(())
                }
            });
            assert!(sonuc.is_err());
            drop(b);
            let b = Connection::open(&yol).unwrap();
            assert_eq!(butun_kayitlar(&b), once_kayit, "{adim}");
            assert_eq!(sema(&b), once_sema, "{adim}");
            assert!(!surum_sutunu_var(&b).unwrap(), "{adim}: sütunlar geri alınmalı");
            // Eski tetikleyici yerinde.
            assert!(b
                .execute("UPDATE alarmlar SET aciklama = 'x' WHERE id = 1", [])
                .is_err());
            drop(b);
            let depo = OlayDeposu::ac(&yol).unwrap();
            assert!(surum_sutunu_var(&depo.baglanti).unwrap());
            assert!(depo.zinciri_dogrula().unwrap().saglam);
            drop(depo);
            let _ = std::fs::remove_dir_all(yol.parent().unwrap());
        }
    }

    #[test]
    fn surum2_alani_kurcalanirsa_ve_surum_dusurulurse_yakalanir() {
        let depo = OlayDeposu::bellekte().unwrap();
        depo.kaydet(&zengin_alarm("bir", 1)).unwrap();
        depo.kaydet(&zengin_alarm("iki", 2)).unwrap();
        assert!(depo.zinciri_dogrula().unwrap().saglam);
        tetikleyicileri_kaldir(&depo);
        // Dayanak değiştirildi, hash yeniden hesaplanmadı.
        depo.baglanti
            .execute("UPDATE alarmlar SET dayanak = '[]' WHERE id = 1", [])
            .unwrap();
        assert_eq!(depo.zinciri_dogrula().unwrap().ilk_bozuk_id, Some(1));
        // Sürüm düşürme: 2. kayıt v1 formülüyle yeniden mühürlenir (zincir halkası tutarlı) ama v2'den sonra v1.
        let depo = OlayDeposu::bellekte().unwrap();
        depo.kaydet(&zengin_alarm("bir", 1)).unwrap();
        depo.kaydet(&zengin_alarm("iki", 2)).unwrap();
        tetikleyicileri_kaldir(&depo);
        depo.baglanti
            .execute("UPDATE alarmlar SET surum = 1 WHERE id = 2", [])
            .unwrap();
        let yeni = satiri_yeniden_hashle(&depo.baglanti, 2);
        depo.baglanti
            .execute("UPDATE alarmlar SET hash = ?1 WHERE id = 2", [&yeni])
            .unwrap();
        let r = depo.zinciri_dogrula().unwrap();
        assert_eq!(r.ilk_bozuk_id, Some(2));
        assert!(r.neden.unwrap().contains("geriye"));
    }

    #[test]
    fn ayni_parmak_izi_ikinci_kez_yazilmaz() {
        let depo = OlayDeposu::bellekte().unwrap();
        depo.kaydet(&zengin_alarm("ilk metin", 42)).unwrap();
        // Yeniden işlemede açıklama değişse de (ör. sayaç) aynı kural + aynı tetikleyen olay tek alarm.
        depo.kaydet(&zengin_alarm("farklı metin", 42)).unwrap();
        depo.kaydet(&zengin_alarm("başka olay", 43)).unwrap();
        assert_eq!(depo.alarm_sayisi().unwrap(), 2);
        assert!(depo.zinciri_dogrula().unwrap().saglam);
    }

    /// 8F.2: metni birebir aynı iki alarm (aynı saniyede iki ayrı seri) parmak izleri farklıysa ayrı kalır.
    #[test]
    fn ayni_metin_farkli_parmak_izi_ayri_kaydedilir() {
        let depo = OlayDeposu::bellekte().unwrap();
        for _ in 0..2 {
            depo.kaydet(&zengin_alarm("aynı metin", 1)).unwrap();
            depo.kaydet(&zengin_alarm("aynı metin", 2)).unwrap();
        }
        assert_eq!(depo.alarm_sayisi().unwrap(), 2);
        assert!(depo.zinciri_dogrula().unwrap().saglam);
    }

    /// 8F.2: eski sürümün parmak izsiz yazdığı alarm, log yeniden taranınca parmak iziyle gelir; yine tek kayıt.
    #[test]
    fn parmak_izsiz_eski_kayit_yeniden_taramada_tekrarlanmaz() {
        let depo = OlayDeposu::bellekte().unwrap();
        depo.kaydet(&alarm("eski kayıt")).unwrap();
        depo.kaydet(&zengin_alarm("eski kayıt", 5)).unwrap();
        assert_eq!(depo.alarm_sayisi().unwrap(), 1);
        depo.kaydet(&zengin_alarm("yeni kayıt", 6)).unwrap();
        assert_eq!(depo.alarm_sayisi().unwrap(), 2);
    }

    /// 8F.2 öncesi güncel şema: sürüm 2 sütunları var, eski anahtar tablo kısıtı. Sürüm 1 ve 2 kayıtlar, kanıt, vaka
    /// bağı ve üstlenme dolu; silinmiş kimlikler için sayaç ileride.
    fn eski_kisitli_db(yol: &Path) {
        surum1_db(yol);
        let b = Connection::open(yol).unwrap();
        surum2_gocu(&b, true, &|_| Ok(())).unwrap();
        b.execute_batch(
            "CREATE UNIQUE INDEX idx_alarmlar_parmak_izi ON alarmlar(parmak_izi) WHERE parmak_izi IS NOT NULL;
             CREATE TABLE alarm_kanitlari (alarm_id INTEGER PRIMARY KEY, metin TEXT NOT NULL);",
        )
        .unwrap();
        crate::eylem::tablolari_kur(&b).unwrap();
        crate::kuyruk::tabloyu_kur(&b).unwrap();
        crate::vaka::tablolari_kur(&b).unwrap();
        let depo = OlayDeposu { baglanti: b };
        let mut a = zengin_alarm("sürüm 2 kaydı", 7);
        a.kanit = vec![String::from("neden")];
        depo.kaydet(&a).unwrap();
        depo.baglanti
            .execute_batch(
                "UPDATE alarmlar SET durum = 'incelendi' WHERE id = 2;
                 INSERT INTO vaka_alarmlari (alarm_id, vaka_id) VALUES (4, 1);
                 INSERT INTO alarm_ustlenme (alarm_id, kullanici, zaman) VALUES (4, 'ayse', 'z');
                 UPDATE sqlite_sequence SET seq = 50 WHERE name = 'alarmlar';",
            )
            .unwrap();
    }

    /// Alarmların bütün sütunları ve alarm kimliğine bağlı tablolar.
    fn alarm_dokumu(b: &Connection) -> Vec<String> {
        let sutunlar =
            "id, tur, ip, zaman, aciklama, kaydedilme, durum, onceki_hash, hash, surum, seviye, kural, teknik,
                        varliklar, dayanak, dayanak_toplam, parmak_izi";
        let mut dokum = Vec::new();
        for (tablo, sutunlar) in [
            ("alarmlar", sutunlar),
            ("alarm_kanitlari", "alarm_id, metin"),
            ("vaka_alarmlari", "alarm_id, vaka_id"),
            ("alarm_ustlenme", "alarm_id, kullanici, zaman"),
        ] {
            let mut s = b
                .prepare(&format!("SELECT json_array({sutunlar}) FROM {tablo} ORDER BY 1"))
                .unwrap();
            let satirlar = s.query_map([], |r| r.get::<_, String>(0)).unwrap();
            dokum.extend(satirlar.map(|r| format!("{tablo} {}", r.unwrap())));
        }
        dokum
    }

    fn tablo_kisiti_var(b: &Connection) -> bool {
        b.query_row(
            "SELECT COUNT(*) > 0 FROM pragma_index_list('alarmlar') WHERE origin = 'u'",
            [],
            |s| s.get(0),
        )
        .unwrap()
    }

    #[test]
    fn eski_kisit_gocu_kimlik_bag_zincir_ve_capayi_korur() {
        let yol = gecici_db("kisit");
        eski_kisitli_db(&yol);
        let once = alarm_dokumu(&Connection::open(&yol).unwrap());
        assert_eq!(once.len(), 7);
        let capa = yol.with_extension("capa");
        let salt_okunur = OlayDeposu::salt_okunur_ac(&yol).unwrap();
        crate::capa::gerekirse_capa_ekle(&salt_okunur, &capa).unwrap().unwrap();
        drop(salt_okunur);

        let depo = OlayDeposu::ac(&yol).unwrap();
        assert!(!tablo_kisiti_var(&depo.baglanti));
        assert_eq!(alarm_dokumu(&depo.baglanti), once);
        assert_eq!(yedek_sayisi(&yol), 1);
        // Tetikleyiciler yerinde, eski alarm (parmak izli ve izsiz) tekrarlanmıyor, kimlik sayacı sürüyor.
        for sql in [
            "DELETE FROM alarmlar WHERE id = 1",
            "UPDATE alarmlar SET dayanak = '[]' WHERE id = 4",
        ] {
            assert!(depo.baglanti.execute(sql, []).is_err(), "{sql}");
        }
        depo.kaydet(&zengin_alarm("sürüm 2 kaydı", 7)).unwrap();
        assert_eq!(depo.alarm_sayisi().unwrap(), 4);
        depo.kaydet(&zengin_alarm("sürüm 2 kaydı", 8)).unwrap();
        assert!(
            depo.son_kayit().unwrap().unwrap().0 > 50,
            "silinmiş kimlik yeniden kullanılmamalı"
        );
        drop(depo);
        // Çapa ve zincir sağlam; ikinci açılış göç etmez.
        assert_eq!(crate::denetim::dogrula_komutu(&yol, &capa, &mut Vec::new()), 0);
        drop(OlayDeposu::ac(&yol).unwrap());
        assert_eq!(yedek_sayisi(&yol), 1);
        let _ = std::fs::remove_dir_all(yol.parent().unwrap());
    }

    #[test]
    fn yarida_kesilen_kisit_gocu_geri_alinir() {
        for adim in ["yedek_alindi", "kopyalandi", "eski_tablo_silindi", "yeniden_kuruldu"] {
            let yol = gecici_db(&format!("kisit-kesik-{adim}"));
            eski_kisitli_db(&yol);
            let b = Connection::open(&yol).unwrap();
            let once = (alarm_dokumu(&b), sema(&b));
            let sonuc = tekrar_anahtari_gocu(&b, false, &|a| {
                if a == adim {
                    Err(rusqlite::Error::InvalidQuery)
                } else {
                    Ok(())
                }
            });
            assert!(sonuc.is_err(), "{adim}");
            drop(b);
            let b = Connection::open(&yol).unwrap();
            assert_eq!((alarm_dokumu(&b), sema(&b)), once, "{adim}");
            assert!(tablo_kisiti_var(&b), "{adim}");
            drop(b);
            let depo = OlayDeposu::ac(&yol).unwrap();
            assert!(!tablo_kisiti_var(&depo.baglanti), "{adim}");
            assert_eq!(alarm_dokumu(&depo.baglanti), once.0, "{adim}");
            assert!(depo.zinciri_dogrula().unwrap().saglam);
            drop(depo);
            let _ = std::fs::remove_dir_all(yol.parent().unwrap());
        }
    }
}
