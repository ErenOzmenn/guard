// Alarm kanalları: alarmın nereye gönderileceği.
//
// Şimdilik sadece konsol. İleride Telegram / e-posta / webhook kanalları aynı trait'i
// uygulayacak; main.rs'de hiçbir şey değişmeden listeye eklenebilecekler.

use crate::detectors::Alarm;
use std::io::{self, Write};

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
