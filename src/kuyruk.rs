// Alarm kuyruğu (Faz 8.17): hangi alarma önce bakılacağı ve alarmı kimin üstlendiği.
//
// Üstlenme, alarm kaydının kendisine değil ayrı bir tabloya yazılır (alarm kaydı değiştirilemez). Tablo yalnızca
// "şu an kimde" sorusunun cevabıdır; kimin ne zaman aldığı eylem zincirindedir (eylem.rs), aynı işlemde yazılır.

use crate::eylem::{eylem_ekle, Eylem, BASARILI};
use crate::giris::{Kimlik, Rol};
use crate::storage::{alarm_sutunlari, kayitli_alarm, AlarmFiltresi, KayitliAlarm, OlayDeposu};
use chrono::Local;
use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;

pub fn tabloyu_kur(b: &Connection) -> rusqlite::Result<()> {
    b.execute_batch(
        "CREATE TABLE IF NOT EXISTS alarm_ustlenme (
             alarm_id  INTEGER PRIMARY KEY,
             kullanici TEXT NOT NULL,
             zaman     TEXT NOT NULL
         );",
    )
}

/// Kuyruktaki alarm: kayıt + üstlenen + içinde olduğu vaka.
#[derive(Debug, Serialize)]
pub struct KuyrukAlarmi {
    #[serde(flatten)]
    pub alarm: KayitliAlarm,
    pub ustlenen: Option<String>,
    pub vaka: Option<i64>,
}

/// Üstlenme ya da bırakma isteğinin sonucu.
#[derive(Debug, PartialEq)]
pub enum Ustlenme {
    Tamam,
    /// Alarm başka birinde (adı).
    Baskasinda(String),
    AlarmYok,
}

/// Kuyruk sırası: önce sahipsiz (üstlenilmemiş ve vakada olmayan), sonra seviye (yüksekten düşüğe), sonra yaş (en eski önce: en uzun
/// bekleyen). Seviyesi olmayan eski kayıt "orta" sayılır (canlı akışla aynı). `julianday` saat dilimi farkını
/// hesaba katar; zamanı okunamayan kayıt NULL olur ve öne gelir (görünmeden kalmasın).
const KUYRUK_SIRASI: &str = "(u.kullanici IS NOT NULL OR v.vaka_id IS NOT NULL),
     CASE a.seviye WHEN 'kritik' THEN 0 WHEN 'yuksek' THEN 1 WHEN 'dusuk' THEN 3 WHEN 'bilgi' THEN 4 ELSE 2 END,
     julianday(a.zaman), a.id";

impl OlayDeposu {
    /// Panelin alarm listesi. Bekleyenler (`durum = yeni`) kuyruk sırasıyla, diğer listeler en yeniden eskiye.
    pub fn kuyruk(&self, f: &AlarmFiltresi) -> rusqlite::Result<Vec<KuyrukAlarmi>> {
        let sira = if f.durum.as_deref() == Some("yeni") {
            KUYRUK_SIRASI
        } else {
            "a.id DESC"
        };
        let sql = format!(
            "SELECT {}, u.kullanici, v.vaka_id FROM alarmlar a
               LEFT JOIN alarm_kanitlari k ON k.alarm_id = a.id
               LEFT JOIN alarm_ustlenme u ON u.alarm_id = a.id
               LEFT JOIN vaka_alarmlari v ON v.alarm_id = a.id
              WHERE (?1 IS NULL OR a.tur = ?1)
                AND (?2 IS NULL OR a.ip = ?2)
                AND (?3 IS NULL OR a.durum = ?3)
              ORDER BY {sira} LIMIT ?4",
            alarm_sutunlari(true)
        );
        let mut sorgu = self.baglanti.prepare(&sql)?;
        let satirlar = sorgu.query_map(params![f.tur, f.ip, f.durum, f.limit], |s| {
            Ok(KuyrukAlarmi {
                alarm: kayitli_alarm(s)?,
                ustlenen: s.get(14)?,
                vaka: s.get(15)?,
            })
        })?;
        satirlar.collect()
    }

    /// Alarmı `kim` üzerine alır. İki kişi aynı anda isterse yalnızca biri alır: kilit baştan alındığı için
    /// "kimde?" sorusu ile yazma arasına başkası giremez.
    pub fn alarm_ustlen(&self, kim: &Kimlik, id: i64) -> rusqlite::Result<Ustlenme> {
        let islem = self.yazma_islemi()?;
        match alarm_kimde(&islem, id)? {
            None => return Ok(Ustlenme::AlarmYok),
            Some(Some(u)) if u == kim.ad => return Ok(Ustlenme::Tamam),
            Some(Some(u)) => return Ok(Ustlenme::Baskasinda(u)),
            Some(None) => {}
        }
        islem.execute(
            "INSERT INTO alarm_ustlenme (alarm_id, kullanici, zaman) VALUES (?1, ?2, ?3)",
            params![id, kim.ad, Local::now().to_rfc3339()],
        )?;
        eylem_ekle(
            &islem,
            &Eylem::kisi(kim, "alarm_ustlen", &format!("alarm:{id}"), BASARILI, ""),
        )?;
        islem.commit()?;
        Ok(Ustlenme::Tamam)
    }

    /// Üstlenmeyi kaldırır. Kendi alarmını herkes, başkasınınkini yalnızca yönetici bırakabilir (ayrılan ya da
    /// silinen kullanıcının alarmı kilitli kalmasın).
    pub fn alarm_birak(&self, kim: &Kimlik, id: i64) -> rusqlite::Result<Ustlenme> {
        let islem = self.yazma_islemi()?;
        let onceki = match alarm_kimde(&islem, id)? {
            None => return Ok(Ustlenme::AlarmYok),
            Some(None) => return Ok(Ustlenme::Tamam),
            Some(Some(u)) if u != kim.ad && kim.rol != Rol::Yonetici => return Ok(Ustlenme::Baskasinda(u)),
            Some(Some(u)) => u,
        };
        islem.execute("DELETE FROM alarm_ustlenme WHERE alarm_id = ?1", [id])?;
        let ayrinti = format!("üstlenen: {onceki}");
        eylem_ekle(
            &islem,
            &Eylem::kisi(kim, "alarm_birak", &format!("alarm:{id}"), BASARILI, &ayrinti),
        )?;
        islem.commit()?;
        Ok(Ustlenme::Tamam)
    }

    /// Alarmın inceleme durumunu değiştirir; eylem kaydı aynı işlemde yazılır. Alarm yoksa false.
    pub fn alarm_durumu_degistir(&self, kim: &Kimlik, id: i64, durum: &str) -> rusqlite::Result<bool> {
        let islem = self.yazma_islemi()?;
        if islem.execute("UPDATE alarmlar SET durum = ?1 WHERE id = ?2", params![durum, id])? == 0 {
            return Ok(false);
        }
        eylem_ekle(
            &islem,
            &Eylem::kisi(kim, "alarm_durumu", &format!("alarm:{id}"), BASARILI, durum),
        )?;
        islem.commit()?;
        Ok(true)
    }
}

/// Alarm yoksa None; varsa üstleneni (yoksa iç None).
fn alarm_kimde(b: &Connection, id: i64) -> rusqlite::Result<Option<Option<String>>> {
    b.query_row(
        "SELECT u.kullanici FROM alarmlar a LEFT JOIN alarm_ustlenme u ON u.alarm_id = a.id WHERE a.id = ?1",
        [id],
        |s| s.get(0),
    )
    .optional()
}

#[cfg(test)]
pub(crate) mod testler {
    use super::*;
    use crate::detectors::{Alarm, AlarmEki, Seviye};
    use chrono::DateTime;

    pub(crate) fn kim(ad: &str, rol: Rol) -> Kimlik {
        Kimlik {
            ad: ad.to_string(),
            rol,
        }
    }

    fn depo(ad: &str) -> OlayDeposu {
        let yol = std::env::temp_dir().join(format!("pg-kuyruk-{}-{ad}.db", std::process::id()));
        let _ = std::fs::remove_file(&yol);
        OlayDeposu::ac(&yol).unwrap()
    }

    fn alarm(aciklama: &str, zaman: &str, seviye: Option<Seviye>) -> Alarm {
        Alarm {
            tur: "xss",
            ip: String::from("203.0.113.5"),
            zaman: DateTime::parse_from_rfc3339(zaman).unwrap(),
            aciklama: aciklama.to_string(),
            kanit: Vec::new(),
            ek: AlarmEki {
                seviye,
                ..AlarmEki::default()
            },
        }
    }

    fn bekleyen() -> AlarmFiltresi {
        AlarmFiltresi {
            durum: Some(String::from("yeni")),
            limit: 100,
            ..AlarmFiltresi::default()
        }
    }

    /// 8.17: üstlenilmemiş → seviye → yaş. Farklı saat dilimindeki zamanlar gerçek ana göre sıralanır.
    #[test]
    fn kuyruk_sirasi() {
        let d = depo("sira");
        for (ad, zaman, seviye) in [
            ("orta-yeni", "2026-12-17T12:00:00+03:00", Some(Seviye::Orta)),
            // 11:30 (+03:00) ile aynı gün ama UTC yazılmış: metin olarak "orta-eski"den küçük, an olarak daha yeni.
            ("orta-utc", "2026-12-17T08:30:00+00:00", Some(Seviye::Orta)),
            ("orta-eski", "2026-12-17T11:00:00+03:00", None),
            ("dusuk", "2026-12-17T01:00:00+03:00", Some(Seviye::Dusuk)),
            ("kritik-alinmis", "2026-12-17T10:00:00+03:00", Some(Seviye::Kritik)),
            ("yuksek", "2026-12-17T12:30:00+03:00", Some(Seviye::Yuksek)),
            ("bilgi", "2026-12-17T01:00:00+03:00", Some(Seviye::Bilgi)),
            ("bitmis", "2026-12-17T01:00:00+03:00", Some(Seviye::Kritik)),
        ] {
            d.kaydet(&alarm(ad, zaman, seviye)).unwrap();
        }
        let ali = kim("ali", Rol::Analist);
        assert_eq!(d.alarm_ustlen(&ali, 5).unwrap(), Ustlenme::Tamam);
        assert!(d.alarm_durumu_degistir(&ali, 8, "incelendi").unwrap());
        let sira: Vec<String> = d
            .kuyruk(&bekleyen())
            .unwrap()
            .into_iter()
            .map(|k| k.alarm.aciklama)
            .collect();
        assert_eq!(
            sira,
            [
                "yuksek",
                "orta-eski",
                "orta-utc",
                "orta-yeni",
                "dusuk",
                "bilgi",
                "kritik-alinmis"
            ]
        );
        // Geçmiş listesi en yeniden eskiye.
        let hepsi = d
            .kuyruk(&AlarmFiltresi {
                limit: 2,
                ..AlarmFiltresi::default()
            })
            .unwrap();
        assert_eq!(hepsi.iter().map(|k| k.alarm.id).collect::<Vec<_>>(), [8, 7]);
    }

    #[test]
    fn ustlenme_ve_birakma_kurallari() {
        let d = depo("birak");
        d.kaydet(&alarm("a", "2026-12-17T12:00:00+03:00", None)).unwrap();
        let (ali, veli, ayse) = (
            kim("ali", Rol::Analist),
            kim("veli", Rol::Analist),
            kim("ayse", Rol::Yonetici),
        );
        assert_eq!(d.alarm_ustlen(&ali, 99).unwrap(), Ustlenme::AlarmYok);
        assert_eq!(d.alarm_ustlen(&ali, 1).unwrap(), Ustlenme::Tamam);
        assert_eq!(d.alarm_ustlen(&ali, 1).unwrap(), Ustlenme::Tamam);
        let baskasinda = || Ustlenme::Baskasinda(String::from("ali"));
        assert_eq!(d.alarm_ustlen(&veli, 1).unwrap(), baskasinda());
        assert_eq!(d.alarm_birak(&veli, 1).unwrap(), baskasinda());
        assert_eq!(d.alarm_birak(&ayse, 1).unwrap(), Ustlenme::Tamam);
        assert_eq!(d.alarm_ustlen(&veli, 1).unwrap(), Ustlenme::Tamam);
        // Yalnızca gerçekleşen değişiklikler kayıtta (tekrar ve geri çevrilen istek kayıt üretmez).
        let kayit: Vec<_> = d
            .eylemleri_listele(10)
            .unwrap()
            .into_iter()
            .rev()
            .map(|e| format!("{} {} {}", e.kullanici, e.eylem, e.nesne))
            .collect();
        assert_eq!(
            kayit,
            [
                "ali alarm_ustlen alarm:1",
                "ayse alarm_birak alarm:1",
                "veli alarm_ustlen alarm:1"
            ]
        );
    }

    /// Aynı alarmı aynı anda isteyen analistlerden tam biri alır (ayrı bağlantılar, gerçek dosya).
    #[test]
    fn ayni_alarmi_iki_kisi_alamaz() {
        let d = depo("yaris");
        for i in 0..20 {
            d.kaydet(&alarm(&format!("a{i}"), "2026-12-17T12:00:00+03:00", None))
                .unwrap();
        }
        let yol = std::env::temp_dir().join(format!("pg-kuyruk-{}-yaris.db", std::process::id()));
        let baslangic = std::sync::Arc::new(std::sync::Barrier::new(4));
        let isler: Vec<_> = (0..4)
            .map(|n| {
                let (yol, baslangic) = (yol.clone(), baslangic.clone());
                std::thread::spawn(move || {
                    let d = OlayDeposu::ac(&yol).unwrap();
                    let ben = kim(&format!("analist{n}"), Rol::Analist);
                    baslangic.wait();
                    (1..=20)
                        .filter(|id| {
                            let alindi = d.alarm_ustlen(&ben, *id).unwrap() == Ustlenme::Tamam;
                            // Ara vermeden yazan, bekleyeni aç bırakır (eylem.rs'teki eşzamanlılık testine bak).
                            std::thread::sleep(std::time::Duration::from_millis(150));
                            alindi
                        })
                        .count()
                })
            })
            .collect();
        let alinan: usize = isler.into_iter().map(|i| i.join().unwrap()).sum();
        assert_eq!(alinan, 20);
        assert_eq!(d.eylemleri_listele(100).unwrap().len(), 20);
        assert!(d.eylem_zincirini_dogrula().unwrap().saglam);
    }
}
