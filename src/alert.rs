// Alarm kanalları: alarmın nereye gönderileceği.
//
// Konsol, panel (canlı akış), olay veritabanı (storage.rs), Telegram (telegram.rs) ve bellek içi
// toplayıcı (replay/değerlendirme). Yeni kanallar (e-posta, webhook) aynı trait'i uygular;
// geri kalan kod değişmeden listeye eklenebilir.

use crate::detectors::Alarm;
use chrono::{DateTime, FixedOffset, Local};
use serde::Serialize;
use std::io::{self, Write};
use std::sync::{Arc, Mutex};
use tokio::sync::broadcast;

pub trait AlarmKanali {
    /// Alarmı gönderir. Gönderim başarısız olabilir (ağ, disk...), o yüzden `Result`.
    fn gonder(&mut self, alarm: &Alarm) -> io::Result<()>;

    /// Kanalın kısa adı (testlerde ve günlükte hangi kanalların kurulduğunu görmek için).
    fn ad(&self) -> &'static str;

    /// Alarmın kalıcı kaydı bu kanalda mı? Kayıt yazılamazsa alarm yazılana kadar bekletilir (8F.1); bildirim
    /// kanallarının (konsol, panel, Telegram) hatası izlemeyi bekletmez.
    fn kalici(&self) -> bool {
        false
    }
}

/// Alarmları YALNIZCA bellekte toplayan kanal (replay ve değerlendirme): hiçbir dış kanala yazmaz.
/// Paylaşılan liste: işleyici kanalı sahiplenir, çağıran listeyi okur/boşaltır.
#[derive(Clone, Default)]
pub struct AlarmToplayici(pub Arc<Mutex<Vec<Alarm>>>);

impl AlarmToplayici {
    /// Toplanan alarmları alır, listeyi boşaltır.
    pub fn bosalt(&self) -> Vec<Alarm> {
        self.0.lock().map(|mut l| std::mem::take(&mut *l)).unwrap_or_default()
    }
}

impl AlarmKanali for AlarmToplayici {
    fn ad(&self) -> &'static str {
        "toplayici"
    }

    fn gonder(&mut self, alarm: &Alarm) -> io::Result<()> {
        self.0
            .lock()
            .map_err(|_| io::Error::other("toplayıcı kilidi bozuk"))?
            .push(alarm.clone());
        Ok(())
    }
}

/// Alarmları standart çıktıya yazan kanal.
pub struct KonsolKanali;

impl AlarmKanali for KonsolKanali {
    fn ad(&self) -> &'static str {
        "konsol"
    }

    fn gonder(&mut self, alarm: &Alarm) -> io::Result<()> {
        let mut cikti = io::stdout().lock();
        writeln!(cikti, "{}", konsol_satiri(alarm))
    }
}

/// Alarm zamanı bu bilgisayarın saat diliminde. Kaynaklar farklı dilimlerde yazabilir (JSON logu UTC, erişim logu
/// +03:00); ekranda ve bildirimde aynı an aynı saat görünür. Kayıtta (olaylar.db) kaynağın dilimi korunur.
pub(crate) fn yerel_zaman(zaman: &DateTime<FixedOffset>) -> String {
    zaman.with_timezone(&Local).format("%Y-%m-%d %H:%M:%S").to_string()
}

/// Alarmın konsoldaki tek satırlık hali. IP ve açıklama saldırgan kontrolündeki metin
/// içerebilir: kontrol karakterleri (ESC, CR, LF...) görünür kaçış dizisine çevrilir,
/// böylece terminal komutu olarak yorumlanamaz ve sahte satır üretemez.
pub(crate) fn konsol_satiri(alarm: &Alarm) -> String {
    format!(
        "[{}] {:<14} {:<16} {}",
        yerel_zaman(&alarm.zaman),
        alarm.tur,
        kontrol_kacir(&alarm.ip),
        kontrol_kacir(&alarm.aciklama)
    )
}

/// Kontrol karakterlerini `\u{1b}` gibi görünür biçime çevirir; diğer karakterlere dokunmaz.
pub fn kontrol_kacir(metin: &str) -> String {
    let mut cikti = String::with_capacity(metin.len());
    for karakter in metin.chars() {
        if karakter.is_control() {
            cikti.extend(karakter.escape_default());
        } else {
            cikti.push(karakter);
        }
    }
    cikti
}

#[cfg(test)]
mod testler {
    use super::*;

    #[test]
    fn ayni_an_farkli_dilimde_ayni_saat_yazilir() {
        let z = |s: &str| yerel_zaman(&DateTime::parse_from_rfc3339(s).unwrap());
        assert_eq!(z("2026-12-17T13:38:03+03:00"), z("2026-12-17T10:38:03Z"));
        assert_ne!(z("2026-12-17T13:38:03+03:00"), z("2026-12-17T13:38:03Z"));
    }

    #[test]
    fn konsola_kacis_dizisi_gitmez() {
        // Saldırganın seçtiği kullanıcı adı / IP alanı terminali temizleyip sahte satır basamamalı.
        let alarm = Alarm {
            tur: "hesap_riski",
            ip: String::from("203.0.113.5\x1b[2J"),
            zaman: DateTime::parse_from_rfc3339("2026-11-28T10:00:00+03:00").unwrap(),
            aciklama: String::from("kullanıcı=ali\r\n[2026-11-28 10:00:00] sahte satır\x07"),
            ek: crate::detectors::AlarmEki::default(),
            kanit: Vec::new(),
        };
        let satir = konsol_satiri(&alarm);
        assert!(!satir.chars().any(|c| c.is_control()), "{satir:?}");
        assert!(satir.contains("\\u{1b}[2J"));
    }
}

/// Panelin canlı akışına giden alarm (JSON'a çevrilebilir hali).
#[derive(Debug, Clone, Serialize)]
pub struct PanelAlarmi {
    pub tur: String,
    /// Seviye (8.5): bilgi, dusuk, orta, yuksek, kritik.
    pub seviye: String,
    pub ip: String,
    pub zaman: String,
    pub aciklama: String,
    /// "Neden bu alarm" (canlı akışta; kalıcı kopyası zincir dışı `alarm_kanitlari` tablosunda, 7.9).
    pub kanit: Vec<String>,
}

/// Alarmları panele yayınlayan kanal. `broadcast`: aynı alarm, paneli açık olan
/// her tarayıcı sekmesine ayrı ayrı ulaşır. Dinleyen yoksa alarm sessizce düşer (hata değil).
pub struct PanelKanali {
    pub yayin: broadcast::Sender<PanelAlarmi>,
}

impl AlarmKanali for PanelKanali {
    fn ad(&self) -> &'static str {
        "panel"
    }

    fn gonder(&mut self, alarm: &Alarm) -> io::Result<()> {
        let _ = self.yayin.send(PanelAlarmi {
            tur: alarm.tur.to_string(),
            seviye: alarm.ek.seviye.map(|s| s.ad()).unwrap_or("orta").to_string(),
            ip: alarm.ip.clone(),
            zaman: yerel_zaman(&alarm.zaman),
            aciklama: alarm.aciklama.clone(),
            kanit: alarm.kanit.clone(),
        });
        Ok(())
    }
}
