// Alarm kanalları: alarmın nereye gönderileceği.
//
// Konsol, panel (canlı akış) ve olay veritabanı (storage.rs). İleride Telegram / e-posta /
// webhook kanalları da aynı trait'i uygulayacak; geri kalan kod değişmeden listeye eklenebilecek.

use crate::detectors::Alarm;
use serde::Serialize;
use std::io::{self, Write};
use tokio::sync::broadcast;

pub trait AlarmKanali {
    /// Alarmı gönderir. Gönderim başarısız olabilir (ağ, disk...), o yüzden `Result`.
    fn gonder(&mut self, alarm: &Alarm) -> io::Result<()>;
}

/// Alarmları standart çıktıya yazan kanal.
pub struct KonsolKanali;

impl AlarmKanali for KonsolKanali {
    fn gonder(&mut self, alarm: &Alarm) -> io::Result<()> {
        let mut cikti = io::stdout().lock();
        writeln!(
            cikti,
            "[{}] {:<14} {:<16} {}",
            alarm.zaman.format("%Y-%m-%d %H:%M:%S"),
            alarm.tur,
            alarm.ip,
            alarm.aciklama
        )
    }
}

/// Panelin canlı akışına giden alarm (JSON'a çevrilebilir hali).
#[derive(Debug, Clone, Serialize)]
pub struct PanelAlarmi {
    pub tur: String,
    pub ip: String,
    pub zaman: String,
    pub aciklama: String,
}

/// Alarmları panele yayınlayan kanal. `broadcast`: aynı alarm, paneli açık olan
/// her tarayıcı sekmesine ayrı ayrı ulaşır. Dinleyen yoksa alarm sessizce düşer (hata değil).
pub struct PanelKanali {
    pub yayin: broadcast::Sender<PanelAlarmi>,
}

impl AlarmKanali for PanelKanali {
    fn gonder(&mut self, alarm: &Alarm) -> io::Result<()> {
        let _ = self.yayin.send(PanelAlarmi {
            tur: alarm.tur.to_string(),
            ip: alarm.ip.clone(),
            zaman: alarm.zaman.format("%Y-%m-%d %H:%M:%S").to_string(),
            aciklama: alarm.aciklama.clone(),
        });
        Ok(())
    }
}
