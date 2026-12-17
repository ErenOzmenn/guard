// Vaka yönetimi (Faz 8.18): bir ya da daha çok alarmın birlikte incelenmesi.
//
// Durum akışı: yeni → araştırılıyor → çözüldü | yanlış pozitif. Kapalı vaka bir daha değişmez (yeni bulgu yeni
// vaka açar). Alarm en çok bir vakada olabilir.
//
// Geçmiş ayrı tutulmaz: her işlem eylem zincirine `vaka:<no>` nesnesiyle, değişiklikle AYNI işlemde yazılır
// (eylem.rs) ve vaka ekranı geçmişi oradan okur. Notlar ve kapanış gerekçesi de eylemin notudur; özetleri zincirde.
//
// Kanıt (K1a): eklenen alarmın dayanak olayları, ham depodaki (zaten ayıklanmış, 8.3) halleriyle buraya
// kopyalanır. Ham kayıt süre ya da kotayla silinse de vaka kanıtı kalır; vaka kapandıktan sonra ayarlanan süre
// dolunca silinir ve silme de eylem zincirine yazılır. Kanıt satırları zincirde DEĞİLDİR: dosyaya yazabilen biri
// değiştirirse `--dogrula` görmez (alarm_kanitlari ile aynı sınır).

use crate::eylem::{eylem_ekle, Eylem, BASARILI};
use crate::giris::{Kimlik, Rol};
use crate::ham_depo::HamDepo;
use crate::storage::{alarm_sutunlari, kayitli_alarm, KayitliAlarm, OlayDeposu};
use chrono::{DateTime, FixedOffset, Local};
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use serde::Serialize;
use serde_json::{json, Value};
use std::path::Path;

/// Saklama süresi dolan kanıtı silen (kişi değil, guard'ın kendisi). ':' kullanıcı adında geçemez.
const SAKLAMA: &str = "guard:saklama";
const MAKS_BASLIK: usize = 200;
const MAKS_NOT: usize = 4000;
/// Tek istekte vakaya eklenebilecek alarm sayısı (korelasyon zincirinin adım sınırıyla aynı).
const MAKS_ALARM: usize = crate::korelasyon::MAKS_ADIM;
const GUN_MS: i64 = 86_400_000;

const YENI: &str = "yeni";
const ARASTIRILIYOR: &str = "arastiriliyor";
/// Kapanış sonuçları.
const KAPALI: [&str; 2] = ["cozuldu", "yanlis_pozitif"];

/// Vaka işleminin hatası: istekten kaynaklanan (ekranda gösterilir) ya da veritabanı.
#[derive(Debug)]
pub enum VakaHatasi {
    Yok,
    /// İstek bu haliyle geçersiz (boş gerekçe, uzun metin).
    Gecersiz(String),
    /// Vakanın ya da alarmın şu anki durumu izin vermiyor (kapalı, başkasında, başka vakada).
    Cakisma(String),
    Db(rusqlite::Error),
}

impl From<rusqlite::Error> for VakaHatasi {
    fn from(h: rusqlite::Error) -> Self {
        VakaHatasi::Db(h)
    }
}

type Sonuc<T> = Result<T, VakaHatasi>;

/// Liste satırı ve ayrıntının başlığı.
#[derive(Debug, Serialize, PartialEq)]
pub struct Vaka {
    pub id: i64,
    pub baslik: String,
    pub durum: String,
    pub atanan: Option<String>,
    pub acan: String,
    pub acilis: String,
    pub kapanis: Option<String>,
    pub alarm_sayisi: i64,
    /// Alarmlarının en yüksek seviyesi (alarm yoksa None).
    pub seviye: Option<String>,
}

/// Geçmiş satırı (eylem zincirinden).
#[derive(Debug, Serialize)]
pub struct VakaOlayi {
    pub zaman: String,
    pub kullanici: String,
    pub eylem: String,
    pub ayrinti: String,
    #[serde(rename = "not")]
    pub not_metni: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct VakaAyrintisi {
    pub vaka: Vaka,
    pub alarmlar: Vec<KayitliAlarm>,
    /// Vakaya kopyalanmış dayanak olaylar (gösterim maskesiyle).
    pub kanit: Vec<Value>,
    /// Eskiden yeniye.
    pub gecmis: Vec<VakaOlayi>,
}

/// Vakaya eklenecek alarmın ham depodan okunmuş dayanağı. Yazma işleminden ÖNCE okunur (başka dosya; kilit
/// altında beklenmesin).
#[derive(Debug)]
pub struct AlarmKaniti {
    alarm_id: i64,
    olaylar: Vec<(String, Value)>,
}

pub fn tablolari_kur(b: &Connection) -> rusqlite::Result<()> {
    b.execute_batch(
        "CREATE TABLE IF NOT EXISTS vakalar (
             id         INTEGER PRIMARY KEY AUTOINCREMENT,
             baslik     TEXT NOT NULL,
             durum      TEXT NOT NULL CHECK (durum IN ('yeni', 'arastiriliyor', 'cozuldu', 'yanlis_pozitif')),
             atanan     TEXT,
             acan       TEXT NOT NULL,
             acilis     TEXT NOT NULL,
             kapanis    TEXT,
             kapanis_ms INTEGER
         );
         CREATE TABLE IF NOT EXISTS vaka_alarmlari (
             alarm_id INTEGER PRIMARY KEY,
             vaka_id  INTEGER NOT NULL
         );
         CREATE INDEX IF NOT EXISTS idx_vaka_alarmlari ON vaka_alarmlari(vaka_id);
         CREATE TABLE IF NOT EXISTS vaka_kanitlari (
             vaka_id  INTEGER NOT NULL,
             alarm_id INTEGER NOT NULL,
             kimlik   TEXT NOT NULL,
             olay     TEXT NOT NULL,
             PRIMARY KEY (vaka_id, alarm_id, kimlik)
         );
         CREATE INDEX IF NOT EXISTS idx_eylemler_nesne ON eylemler(nesne);",
    )
}

const VAKA_SUTUNLARI: &str = "v.id, v.baslik, v.durum, v.atanan, v.acan, v.acilis, v.kapanis,
     (SELECT COUNT(*) FROM vaka_alarmlari va WHERE va.vaka_id = v.id),
     (SELECT MIN(CASE a.seviye WHEN 'kritik' THEN 0 WHEN 'yuksek' THEN 1 WHEN 'dusuk' THEN 3 WHEN 'bilgi' THEN 4
                              ELSE 2 END)
        FROM vaka_alarmlari va JOIN alarmlar a ON a.id = va.alarm_id WHERE va.vaka_id = v.id) AS seviye_sirasi";

fn vaka_oku(s: &rusqlite::Row) -> rusqlite::Result<Vaka> {
    let sira: Option<usize> = s.get::<_, Option<i64>>(8)?.and_then(|n| usize::try_from(n).ok());
    Ok(Vaka {
        id: s.get(0)?,
        baslik: s.get(1)?,
        durum: s.get(2)?,
        atanan: s.get(3)?,
        acan: s.get(4)?,
        acilis: s.get(5)?,
        kapanis: s.get(6)?,
        alarm_sayisi: s.get(7)?,
        seviye: sira
            .and_then(|n| ["kritik", "yuksek", "orta", "dusuk", "bilgi"].get(n))
            .map(|s| s.to_string()),
    })
}

fn nesne(id: i64) -> String {
    format!("vaka:{id}")
}

/// Baştaki/sondaki boşluk atılır, boş ya da uzun metin reddedilir. Satır sonu dışındaki denetim karakterleri
/// boşluk olur.
fn metin_denetle(ad: &str, metin: &str, sinir: usize) -> Sonuc<String> {
    let temiz: String = metin
        .trim()
        .chars()
        .map(|c| if c.is_control() && c != '\n' { ' ' } else { c })
        .collect();
    if temiz.is_empty() {
        return Err(VakaHatasi::Gecersiz(format!("{ad} boş olamaz.")));
    }
    if temiz.chars().count() > sinir {
        return Err(VakaHatasi::Gecersiz(format!("{ad} en çok {sinir} karakter olabilir.")));
    }
    Ok(temiz)
}

/// Açık vakanın (durumu, atananı). Yoksa ya da kapalıysa hata.
fn acik_vaka(b: &Connection, id: i64) -> Sonuc<(String, Option<String>)> {
    let (durum, atanan): (String, Option<String>) = b
        .query_row("SELECT durum, atanan FROM vakalar WHERE id = ?1", [id], |s| {
            Ok((s.get(0)?, s.get(1)?))
        })
        .optional()?
        .ok_or(VakaHatasi::Yok)?;
    if KAPALI.contains(&durum.as_str()) {
        return Err(VakaHatasi::Cakisma(format!("Vaka #{id} kapalı; değiştirilemez.")));
    }
    Ok((durum, atanan))
}

/// Alarmları ve kanıtlarını vakaya bağlar. Başka bir vakada olan alarm bütün isteği geri çevirir.
fn alarmlari_bagla(islem: &Transaction, vaka: i64, kanitlar: &[AlarmKaniti]) -> Sonuc<String> {
    let mut olay_sayisi = 0;
    for k in kanitlar {
        let mevcut: Option<i64> = islem
            .query_row(
                "SELECT vaka_id FROM vaka_alarmlari WHERE alarm_id = ?1",
                [k.alarm_id],
                |s| s.get(0),
            )
            .optional()?;
        if let Some(v) = mevcut {
            return Err(VakaHatasi::Cakisma(format!(
                "Alarm #{} zaten vaka #{v} içinde.",
                k.alarm_id
            )));
        }
        islem.execute(
            "INSERT INTO vaka_alarmlari (alarm_id, vaka_id) VALUES (?1, ?2)",
            params![k.alarm_id, vaka],
        )?;
        for (kimlik, olay) in &k.olaylar {
            olay_sayisi += islem.execute(
                "INSERT OR IGNORE INTO vaka_kanitlari (vaka_id, alarm_id, kimlik, olay) VALUES (?1, ?2, ?3, ?4)",
                params![vaka, k.alarm_id, kimlik, olay.to_string()],
            )?;
        }
    }
    let alarmlar: Vec<String> = kanitlar.iter().map(|k| format!("#{}", k.alarm_id)).collect();
    Ok(format!("alarm {}; {olay_sayisi} kanıt olayı", alarmlar.join(", ")))
}

impl OlayDeposu {
    /// Alarmların dayanak olaylarını ham depodan okur (kopyalanmak üzere). Ham depoda bulunmayan olay (silinmiş,
    /// depo kapalı) açık bir işaretle geçer; kanıt sessizce eksik görünmez.
    pub fn alarm_kanitlari_oku(&self, ham: Option<&Path>, idler: &[i64]) -> Sonuc<Vec<AlarmKaniti>> {
        if idler.len() > MAKS_ALARM {
            return Err(VakaHatasi::Gecersiz(format!(
                "Tek seferde en çok {MAKS_ALARM} alarm eklenebilir."
            )));
        }
        let depo = ham.and_then(|yol| HamDepo::salt_okunur_ac(yol).ok());
        let mut sonuc: Vec<AlarmKaniti> = Vec::new();
        for id in idler {
            if sonuc.iter().any(|k| k.alarm_id == *id) {
                continue;
            }
            let alarm = self
                .alarm_getir(*id)?
                .ok_or_else(|| VakaHatasi::Gecersiz(format!("Alarm #{id} yok.")))?;
            let mut olaylar = Vec::new();
            for kimlik in alarm.dayanak {
                let olay = match &depo {
                    Some(d) => d.oku(&kimlik)?,
                    None => None,
                };
                let olay =
                    olay.unwrap_or_else(|| json!({ "kimlik": kimlik, "durum": "vakaya eklenirken ham depoda yoktu" }));
                olaylar.push((kimlik, olay));
            }
            sonuc.push(AlarmKaniti { alarm_id: *id, olaylar });
        }
        Ok(sonuc)
    }

    pub fn vaka_ac(&self, kim: &Kimlik, baslik: &str, kanitlar: &[AlarmKaniti]) -> Sonuc<i64> {
        let baslik = metin_denetle("Başlık", &baslik.replace('\n', " "), MAKS_BASLIK)?;
        let islem = self.yazma_islemi()?;
        islem.execute(
            "INSERT INTO vakalar (baslik, durum, acan, acilis) VALUES (?1, ?2, ?3, ?4)",
            params![baslik, YENI, kim.ad, Local::now().to_rfc3339()],
        )?;
        let id = islem.last_insert_rowid();
        let mut ayrinti = baslik;
        if !kanitlar.is_empty() {
            ayrinti = format!("{ayrinti} ({})", alarmlari_bagla(&islem, id, kanitlar)?);
        }
        eylem_ekle(&islem, &Eylem::kisi(kim, "vaka_ac", &nesne(id), BASARILI, &ayrinti))?;
        islem.commit()?;
        Ok(id)
    }

    pub fn vakaya_alarm_ekle(&self, kim: &Kimlik, id: i64, kanitlar: &[AlarmKaniti]) -> Sonuc<()> {
        if kanitlar.is_empty() {
            return Err(VakaHatasi::Gecersiz(String::from("Eklenecek alarm seçilmedi.")));
        }
        let islem = self.yazma_islemi()?;
        acik_vaka(&islem, id)?;
        let ayrinti = alarmlari_bagla(&islem, id, kanitlar)?;
        eylem_ekle(
            &islem,
            &Eylem::kisi(kim, "vaka_alarm_ekle", &nesne(id), BASARILI, &ayrinti),
        )?;
        islem.commit()?;
        Ok(())
    }

    /// Vakayı `kime` atar: kendine (üstlenme, devralma) ya da başkasına (devretme). `beklenen`, isteği yapanın
    /// ekranda gördüğü atanan: bu arada değişmişse istek reddedilir, iki kişi aynı anda üstlenemez.
    /// `kime`nin kayıtlı kullanıcı olduğunu çağıran denetler.
    pub fn vaka_ata(&self, kim: &Kimlik, id: i64, kime: &str, beklenen: Option<&str>) -> Sonuc<()> {
        let islem = self.yazma_islemi()?;
        let (_, atanan) = acik_vaka(&islem, id)?;
        if atanan.as_deref() != beklenen {
            let kimde = atanan.as_deref().unwrap_or("kimse");
            return Err(VakaHatasi::Cakisma(format!(
                "Vakanın ataması bu arada değişti (şimdi: {kimde})."
            )));
        }
        if atanan.as_deref() == Some(kime) {
            return Ok(());
        }
        // İlk atama araştırmayı başlatır; sonraki atamalarda durum zaten "araştırılıyor".
        islem.execute(
            "UPDATE vakalar SET atanan = ?1, durum = ?2 WHERE id = ?3",
            params![kime, ARASTIRILIYOR, id],
        )?;
        let eylem = if kime == kim.ad { "vaka_ustlen" } else { "vaka_devret" };
        let ayrinti = format!("{} → {kime}", atanan.as_deref().unwrap_or("-"));
        eylem_ekle(&islem, &Eylem::kisi(kim, eylem, &nesne(id), BASARILI, &ayrinti))?;
        islem.commit()?;
        Ok(())
    }

    pub fn vaka_not_ekle(&self, kim: &Kimlik, id: i64, metin: &str) -> Sonuc<()> {
        let metin = metin_denetle("Not", metin, MAKS_NOT)?;
        let islem = self.yazma_islemi()?;
        acik_vaka(&islem, id)?;
        eylem_ekle(
            &islem,
            &Eylem {
                not_metni: Some(&metin),
                ..Eylem::kisi(kim, "vaka_not", &nesne(id), BASARILI, "")
            },
        )?;
        islem.commit()?;
        Ok(())
    }

    /// Vakayı gerekçesiyle kapatır ve alarmlarını "incelendi" yapar. Yalnızca araştırılan vaka, yalnızca atananı
    /// (ya da yönetici) tarafından kapatılabilir.
    pub fn vaka_kapat(&self, kim: &Kimlik, id: i64, sonuc: &str, gerekce: &str) -> Sonuc<()> {
        if !KAPALI.contains(&sonuc) {
            return Err(VakaHatasi::Gecersiz(String::from(
                "Sonuç cozuldu ya da yanlis_pozitif olmalı.",
            )));
        }
        let gerekce = metin_denetle("Gerekçe", gerekce, MAKS_NOT)?;
        let islem = self.yazma_islemi()?;
        let (durum, atanan) = acik_vaka(&islem, id)?;
        if durum != ARASTIRILIYOR {
            return Err(VakaHatasi::Cakisma(String::from(
                "Araştırılmamış vaka kapatılamaz; önce üstlenin.",
            )));
        }
        if atanan.as_deref() != Some(kim.ad.as_str()) && kim.rol != Rol::Yonetici {
            return Err(VakaHatasi::Cakisma(format!(
                "Vaka {} üzerinde; kapatmak için önce devralın.",
                atanan.as_deref().unwrap_or("kimse")
            )));
        }
        let simdi = Local::now();
        islem.execute(
            "UPDATE vakalar SET durum = ?1, kapanis = ?2, kapanis_ms = ?3 WHERE id = ?4",
            params![sonuc, simdi.to_rfc3339(), simdi.timestamp_millis(), id],
        )?;
        islem.execute(
            "UPDATE alarmlar SET durum = 'incelendi' WHERE id IN (SELECT alarm_id FROM vaka_alarmlari WHERE vaka_id = ?1)",
            [id],
        )?;
        eylem_ekle(
            &islem,
            &Eylem {
                not_metni: Some(&gerekce),
                ..Eylem::kisi(kim, "vaka_kapat", &nesne(id), BASARILI, sonuc)
            },
        )?;
        islem.commit()?;
        Ok(())
    }

    /// Açık vakalar kuyruk sırasıyla (atanmamış, seviye, en eski), kapalılar son kapanandan geriye.
    pub fn vakalar(&self, kapali: bool) -> rusqlite::Result<Vec<Vaka>> {
        let (kosul, sira) = if kapali {
            ("v.kapanis_ms IS NOT NULL", "v.kapanis_ms DESC, v.id DESC")
        } else {
            (
                "v.kapanis_ms IS NULL",
                "v.atanan IS NOT NULL, COALESCE(seviye_sirasi, 2), v.id",
            )
        };
        let sql = format!("SELECT {VAKA_SUTUNLARI} FROM vakalar v WHERE {kosul} ORDER BY {sira} LIMIT 200");
        let mut sorgu = self.baglanti.prepare(&sql)?;
        let satirlar = sorgu.query_map([], vaka_oku)?;
        satirlar.collect()
    }

    pub fn vaka_ayrintisi(&self, id: i64) -> Sonuc<VakaAyrintisi> {
        let sql = format!("SELECT {VAKA_SUTUNLARI} FROM vakalar v WHERE v.id = ?1");
        let vaka = self
            .baglanti
            .query_row(&sql, [id], vaka_oku)
            .optional()?
            .ok_or(VakaHatasi::Yok)?;
        let sql = format!(
            "SELECT {} FROM vaka_alarmlari va JOIN alarmlar a ON a.id = va.alarm_id
               LEFT JOIN alarm_kanitlari k ON k.alarm_id = a.id WHERE va.vaka_id = ?1 ORDER BY a.id",
            alarm_sutunlari(true)
        );
        let mut sorgu = self.baglanti.prepare(&sql)?;
        let alarmlar = sorgu.query_map([id], kayitli_alarm)?.collect::<Result<_, _>>()?;
        // Aynı olay iki alarmın dayanağı olabilir: ekranda bir kez.
        let mut sorgu = self.baglanti.prepare(
            "SELECT olay FROM vaka_kanitlari WHERE vaka_id = ?1 GROUP BY kimlik
              ORDER BY COALESCE(julianday(json_extract(olay, '$.zaman')), 0), kimlik",
        )?;
        let kanit = sorgu
            .query_map([id], |s| s.get::<_, String>(0))?
            .map(|m| m.map(|m| crate::alarm_ayrinti::gosterim(serde_json::from_str(&m).unwrap_or_default())))
            .collect::<Result<_, _>>()?;
        let mut sorgu = self.baglanti.prepare(
            "SELECT e.zaman, e.kullanici, e.eylem, e.ayrinti, n.metin
               FROM eylemler e LEFT JOIN eylem_notlari n ON n.eylem_id = e.id WHERE e.nesne = ?1 ORDER BY e.id",
        )?;
        let gecmis = sorgu
            .query_map([nesne(id)], |s| {
                Ok(VakaOlayi {
                    zaman: s.get(0)?,
                    kullanici: s.get(1)?,
                    eylem: s.get(2)?,
                    ayrinti: s.get(3)?,
                    not_metni: s.get(4)?,
                })
            })?
            .collect::<Result<_, _>>()?;
        Ok(VakaAyrintisi {
            vaka,
            alarmlar,
            kanit,
            gecmis,
        })
    }

    /// Verilen alarmların vakaları: (alarm, vaka). Vakada olmayan alarm listede yoktur.
    pub fn alarm_vakalari(&self, idler: &[i64]) -> rusqlite::Result<Vec<(i64, i64)>> {
        let mut sorgu = self
            .baglanti
            .prepare("SELECT vaka_id FROM vaka_alarmlari WHERE alarm_id = ?1")?;
        let mut sonuc = Vec::new();
        for id in idler {
            if let Some(v) = sorgu.query_row([id], |s| s.get(0)).optional()? {
                sonuc.push((*id, v));
            }
        }
        Ok(sonuc)
    }

    /// Kapanışından bu yana `saklama_gun` geçmiş vakaların kanıtını siler; her vakanın silmesi eylem zincirine
    /// aynı işlemde yazılır. Açık vakanın kanıtına dokunmaz. Vaka, notlar ve alarmlar kalır. Dönüş: vaka sayısı.
    pub fn vaka_kaniti_temizle(&self, simdi: DateTime<FixedOffset>, saklama_gun: i64) -> rusqlite::Result<usize> {
        let sinir = simdi.timestamp_millis() - saklama_gun * GUN_MS;
        let islem = self.yazma_islemi()?;
        let dolanlar: Vec<(i64, i64)> = {
            let mut sorgu = islem.prepare(
                "SELECT v.id, COUNT(*) FROM vakalar v JOIN vaka_kanitlari k ON k.vaka_id = v.id
                  WHERE v.kapanis_ms IS NOT NULL AND v.kapanis_ms <= ?1 GROUP BY v.id",
            )?;
            let satirlar = sorgu.query_map([sinir], |s| Ok((s.get(0)?, s.get(1)?)))?;
            satirlar.collect::<Result<_, _>>()?
        };
        for (id, adet) in &dolanlar {
            islem.execute("DELETE FROM vaka_kanitlari WHERE vaka_id = ?1", [id])?;
            eylem_ekle(
                &islem,
                &Eylem {
                    kullanici: SAKLAMA,
                    rol: "-",
                    eylem: "vaka_kaniti_sil",
                    nesne: &nesne(*id),
                    sonuc: BASARILI,
                    ayrinti: &format!("{adet} kanıt olayı; saklama süresi {saklama_gun} gün doldu"),
                    not_metni: None,
                },
            )?;
        }
        islem.commit()?;
        Ok(dolanlar.len())
    }
}

#[cfg(test)]
mod testler {
    use super::*;
    use crate::ayarlar::Ayarlar;
    use crate::isleyici::Isleyici;
    use crate::kuyruk::testler::kim;
    use crate::olay_kaydi::Konum;
    use chrono::TimeDelta;
    use std::path::PathBuf;

    /// Geçici dizinde iki alarm (sql_injection, xss) ve ham deposu.
    fn kur(ad: &str) -> (PathBuf, PathBuf, OlayDeposu) {
        let dizin = std::env::temp_dir().join(format!("pg-vaka-{}-{ad}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dizin);
        std::fs::create_dir_all(&dizin).unwrap();
        let (db, ham) = (dizin.join("olaylar.db"), dizin.join("olaylar-ham.db"));
        let mut i = Isleyici::new(&Ayarlar::default(), vec![Box::new(OlayDeposu::ac(&db).unwrap())]);
        i.ham_depo_bagla(HamDepo::ac(&ham).unwrap(), &Ayarlar::default().ham_depo);
        for (n, yol) in ["/ara?q=%27%20or%201%3D1--&ref=k9x2", "/ara?q=%3Cscript%3E"]
            .iter()
            .enumerate()
        {
            let satir =
                format!("203.0.113.{n} - - [30/Nov/2026:10:00:00 +0300] \"GET {yol} HTTP/1.1\" 200 10 \"-\" \"x\"");
            i.satir_isle_konumlu(&satir, &Konum::dosya(None, n as u64 * 300));
        }
        drop(i);
        let depo = OlayDeposu::ac(&db).unwrap();
        (dizin, ham, depo)
    }

    fn mesaj<T: std::fmt::Debug>(s: Sonuc<T>) -> String {
        match s.unwrap_err() {
            VakaHatasi::Gecersiz(m) | VakaHatasi::Cakisma(m) => m,
            baska => panic!("{baska:?}"),
        }
    }

    /// Kabul 3, 4 ve 5'in vaka kısmı: A açar, üstlenir, not bırakır; B okur, devralır, gerekçeyle kapatır. Geçmiş
    /// eylem zincirinden, doğru kişilerle okunur.
    #[test]
    fn vaka_yasam_dongusu_denetim_kaydinda() {
        let (dizin, ham, d) = kur("dongu");
        let (a, b) = (kim("analist-a", Rol::Analist), kim("analist-b", Rol::Analist));
        let kanit = d.alarm_kanitlari_oku(Some(&ham), &[1]).unwrap();
        let v = d.vaka_ac(&a, "  SQL denemesi\nburada ", &kanit).unwrap();
        d.vaka_ata(&a, v, "analist-a", None).unwrap();
        d.vaka_not_ekle(&a, v, "ofis IP'si değil,\nsorgu çalışmış olabilir")
            .unwrap();

        let ay = d.vaka_ayrintisi(v).unwrap();
        assert_eq!(ay.vaka.durum, "arastiriliyor");
        assert_eq!(ay.vaka.baslik, "SQL denemesi burada");
        assert_eq!(ay.vaka.seviye.as_deref(), Some("yuksek"));
        assert!(ay
            .gecmis
            .iter()
            .any(|g| g.not_metni.as_deref().is_some_and(|n| n.contains("sorgu çalışmış"))));

        d.vaka_ata(&b, v, "analist-b", Some("analist-a")).unwrap();
        d.vaka_kapat(&b, v, "yanlis_pozitif", "Kendi tarama aracımız, 203.0.113.0")
            .unwrap();
        let ay = d.vaka_ayrintisi(v).unwrap();
        assert_eq!((ay.vaka.durum.as_str(), ay.vaka.alarm_sayisi), ("yanlis_pozitif", 1));
        assert_eq!(ay.alarmlar[0].durum, "incelendi");
        let gecmis: Vec<String> = ay
            .gecmis
            .iter()
            .map(|g| format!("{} {} {}", g.kullanici, g.eylem, g.ayrinti))
            .collect();
        assert_eq!(
            gecmis,
            [
                "analist-a vaka_ac SQL denemesi burada (alarm #1; 1 kanıt olayı)",
                "analist-a vaka_ustlen - → analist-a",
                "analist-a vaka_not ",
                "analist-b vaka_ustlen analist-a → analist-b",
                "analist-b vaka_kapat yanlis_pozitif",
            ]
        );
        assert!(ay.gecmis[4].not_metni.as_deref().unwrap().starts_with("Kendi tarama"));
        assert!(d.eylem_zincirini_dogrula().unwrap().saglam);
        drop(d);
        let _ = std::fs::remove_dir_all(dizin);
    }

    #[test]
    fn gecersiz_gecisler_ve_bos_gerekce_reddedilir() {
        let (dizin, ham, d) = kur("gecis");
        let (a, b) = (kim("a", Rol::Analist), kim("b", Rol::Analist));
        let v = d.vaka_ac(&a, "deneme", &[]).unwrap();
        let once = d.eylemleri_listele(100).unwrap().len();
        assert!(mesaj(d.vaka_kapat(&a, v, "cozuldu", "tamam")).contains("önce üstlenin"));
        d.vaka_ata(&a, v, "a", None).unwrap();
        assert!(mesaj(d.vaka_kapat(&a, v, "cozuldu", " \n ")).contains("Gerekçe boş"));
        assert!(mesaj(d.vaka_kapat(&a, v, "yeni", "x")).contains("Sonuç"));
        assert!(mesaj(d.vaka_kapat(&b, v, "cozuldu", "x")).contains("önce devralın"));
        // B ekranında "kimsede değil" görürken A almış: B'nin isteği sessizce üstüne yazmaz.
        assert!(mesaj(d.vaka_ata(&b, v, "b", None)).contains("şimdi: a"));
        assert!(mesaj(d.vaka_not_ekle(&a, v, &"x".repeat(MAKS_NOT + 1))).contains("en çok"));
        assert!(mesaj(d.vaka_ac(&a, "  ", &[])).contains("Başlık boş"));
        assert!(matches!(d.vaka_not_ekle(&a, 99, "x"), Err(VakaHatasi::Yok)));

        d.vaka_kapat(&a, v, "cozuldu", "tamam").unwrap();
        let kanit = d.alarm_kanitlari_oku(Some(&ham), &[1]).unwrap();
        for m in [
            mesaj(d.vaka_kapat(&a, v, "yanlis_pozitif", "x")),
            mesaj(d.vaka_ata(&b, v, "b", Some("a"))),
            mesaj(d.vaka_not_ekle(&a, v, "x")),
            mesaj(d.vakaya_alarm_ekle(&a, v, &kanit)),
        ] {
            assert!(m.contains("kapalı"), "{m}");
        }
        // Reddedilen isteklerin hiçbiri iz bırakmadı: yalnızca üstlenme ve kapatma eklendi.
        assert_eq!(d.eylemleri_listele(100).unwrap().len(), once + 2);
        drop(d);
        let _ = std::fs::remove_dir_all(dizin);
    }

    /// Alarm tek vakada olabilir; çakışan istek yarım kalmaz (vaka da açılmaz).
    #[test]
    fn alarm_iki_vakaya_girmez() {
        let (dizin, ham, d) = kur("cakisma");
        let a = kim("a", Rol::Analist);
        let bir = d.alarm_kanitlari_oku(Some(&ham), &[1, 1]).unwrap();
        let v = d.vaka_ac(&a, "ilk", &bir).unwrap();
        let ikisi = d.alarm_kanitlari_oku(Some(&ham), &[2, 1]).unwrap();
        assert!(mesaj(d.vaka_ac(&a, "ikinci", &ikisi)).contains("zaten vaka #1"));
        assert_eq!(d.vakalar(false).unwrap().len(), 1);
        assert_eq!(d.alarm_vakalari(&[1, 2]).unwrap(), [(1, v)]);
        let iki = d.alarm_kanitlari_oku(Some(&ham), &[2]).unwrap();
        d.vakaya_alarm_ekle(&a, v, &iki).unwrap();
        assert_eq!(d.vaka_ayrintisi(v).unwrap().alarmlar.len(), 2);
        assert!(mesaj(d.alarm_kanitlari_oku(None, &[77])).contains("#77 yok"));
        drop(d);
        let _ = std::fs::remove_dir_all(dizin);
    }

    /// Kabul 11 ve K1a: ham kayıt silinse de vaka kanıtı açılır; açık vakanınki hiç silinmez, kapalınınki süre
    /// dolunca (dolmadan değil) silinir ve silme kayda geçer. Gösterimde sorgu değeri maskeli (kabul 10).
    #[test]
    fn kanit_ham_kayittan_uzun_yasar_ve_suresinde_silinir() {
        let (dizin, ham, d) = kur("kanit");
        let a = kim("a", Rol::Analist);
        let bir = d.alarm_kanitlari_oku(Some(&ham), &[1]).unwrap();
        let iki = d.alarm_kanitlari_oku(Some(&ham), &[2]).unwrap();
        let kapali = d.vaka_ac(&a, "kapanacak", &bir).unwrap();
        let acik = d.vaka_ac(&a, "açık kalacak", &iki).unwrap();
        HamDepo::ac(&ham)
            .unwrap()
            .temizle(Local::now().fixed_offset() + TimeDelta::days(60), 30, u64::MAX)
            .unwrap();
        let ay = d.vaka_ayrintisi(kapali).unwrap();
        assert_eq!(ay.kanit[0]["eylem"], "http_istek", "{:?}", ay.kanit);
        assert!(!format!("{:?}", ay.kanit).contains("k9x2"), "sorgu değeri maskesiz");

        d.vaka_ata(&a, kapali, "a", None).unwrap();
        d.vaka_kapat(&a, kapali, "cozuldu", "bitti").unwrap();
        let gun = |n| Local::now().fixed_offset() + TimeDelta::days(n);
        assert_eq!(d.vaka_kaniti_temizle(gun(364), 365).unwrap(), 0);
        assert!(!d.vaka_ayrintisi(kapali).unwrap().kanit.is_empty());
        assert_eq!(d.vaka_kaniti_temizle(gun(366), 365).unwrap(), 1);
        assert_eq!(d.vaka_kaniti_temizle(gun(9999), 365).unwrap(), 0);
        let ay = d.vaka_ayrintisi(kapali).unwrap();
        assert!(ay.kanit.is_empty());
        assert!(!d.vaka_ayrintisi(acik).unwrap().kanit.is_empty());
        let son = ay.gecmis.last().unwrap();
        assert_eq!(
            (son.kullanici.as_str(), son.eylem.as_str()),
            (SAKLAMA, "vaka_kaniti_sil")
        );
        assert!(d.eylem_zincirini_dogrula().unwrap().saglam);

        // Ham kayıt yokken eklenen alarmın kanıtı açıkça "yok" der.
        let b = d.vaka_ac(&a, "geç", &[]).unwrap();
        d.baglanti
            .execute("DELETE FROM vaka_alarmlari WHERE alarm_id = 2", [])
            .unwrap();
        let gec = d.alarm_kanitlari_oku(Some(&ham), &[2]).unwrap();
        d.vakaya_alarm_ekle(&a, b, &gec).unwrap();
        assert!(d.vaka_ayrintisi(b).unwrap().kanit[0]["durum"]
            .as_str()
            .unwrap()
            .contains("yoktu"));
        drop(d);
        let _ = std::fs::remove_dir_all(dizin);
    }

    #[test]
    fn acik_vakalar_kuyruk_sirasinda() {
        let (dizin, ham, d) = kur("sira");
        let a = kim("a", Rol::Analist);
        let bos = d.vaka_ac(&a, "alarmsız", &[]).unwrap();
        let orta = d.alarm_kanitlari_oku(Some(&ham), &[2]).unwrap();
        let orta = d.vaka_ac(&a, "orta", &orta).unwrap();
        let yuksek = d.alarm_kanitlari_oku(Some(&ham), &[1]).unwrap();
        let yuksek = d.vaka_ac(&a, "yüksek", &yuksek).unwrap();
        let idler = |d: &OlayDeposu| d.vakalar(false).unwrap().iter().map(|v| v.id).collect::<Vec<_>>();
        assert_eq!(idler(&d), [yuksek, bos, orta]);
        d.vaka_ata(&a, yuksek, "a", None).unwrap();
        assert_eq!(idler(&d), [bos, orta, yuksek]);
        d.vaka_kapat(&a, yuksek, "cozuldu", "x").unwrap();
        assert_eq!(idler(&d), [bos, orta]);
        assert_eq!(d.vakalar(true).unwrap()[0].id, yuksek);
        drop(d);
        let _ = std::fs::remove_dir_all(dizin);
    }
}
