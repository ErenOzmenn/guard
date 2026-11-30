//! Sigma kurallarını çalıştıran dedektör (Faz 5.4). Kural motoru: `crate::sigma`.

use super::{ip_anahtari, Alarm, AlarmEki, Dedektor, Seviye};
use crate::detectors::injection::guvenli_ozet;
use crate::parser::LogKaydi;
use crate::sigma::{AlanOnbellegi, SigmaKurali};
use chrono::{DateTime, FixedOffset, TimeDelta};
use std::collections::HashMap;
use std::sync::Arc;

/// Tekrar bastırma için izlenen (kural, kaynak) çifti sınırı. Dolunca süresi geçenler temizlenir; yine
/// doluysa yeni çift izlenmez (alarm verilir, bastırılmaz: kör kalmaktansa fazla alarm).
pub const MAKS_IZLENEN: usize = 100_000;

pub struct SigmaDedektoru {
    kurallar: Arc<Vec<SigmaKurali>>,
    tekrar: TimeDelta,
    son_alarm: HashMap<(usize, String), DateTime<FixedOffset>>,
    /// Tablo doluyken temizlik denemesi sayacı: her yeni kaynakta tam tarama yapılmasın (O(n^2) olmasın).
    dolu_deneme: u32,
}

impl SigmaDedektoru {
    pub fn new(kurallar: Arc<Vec<SigmaKurali>>, tekrar_sn: i64) -> Self {
        SigmaDedektoru {
            kurallar,
            tekrar: TimeDelta::seconds(tekrar_sn),
            son_alarm: HashMap::new(),
            dolu_deneme: 0,
        }
    }

    /// Bu kural + kaynak için tekrar süresi içinde alarm verildiyse false; değilse kaydeder, true.
    fn alarm_verilebilir(&mut self, kural: usize, kaynak: &str, simdi: DateTime<FixedOffset>) -> bool {
        let anahtar = (kural, kaynak.to_string());
        if self.son_alarm.get(&anahtar).is_some_and(|t| simdi - *t < self.tekrar) {
            return false;
        }
        if self.son_alarm.len() >= MAKS_IZLENEN && !self.son_alarm.contains_key(&anahtar) {
            // Doluyken en çok 1000 denemede bir tam temizlik.
            if self.dolu_deneme.is_multiple_of(1000) {
                let tekrar = self.tekrar;
                self.son_alarm.retain(|_, t| simdi - *t < tekrar);
            }
            self.dolu_deneme = self.dolu_deneme.wrapping_add(1);
        } else {
            self.dolu_deneme = 0;
        }
        if self.son_alarm.len() < MAKS_IZLENEN || self.son_alarm.contains_key(&anahtar) {
            self.son_alarm.insert(anahtar, simdi);
        }
        true
    }

    #[cfg(test)]
    fn izlenen(&self) -> usize {
        self.son_alarm.len()
    }
}

impl Dedektor for SigmaDedektoru {
    fn ad(&self) -> &'static str {
        "sigma"
    }

    /// Satıra uyan İLK kural (dosya adı sırasıyla) alarm verir; tekrar bastırılan kural sonrakine geçer.
    fn isle(&mut self, k: &LogKaydi) -> Option<Alarm> {
        let kaynak = ip_anahtari(&k.ip);
        let kurallar = Arc::clone(&self.kurallar);
        let mut onbellek = AlanOnbellegi::default();
        for (i, kural) in kurallar.iter().enumerate() {
            let Some(aramalar) = kural.eslesir_onbellekle(k, &mut onbellek) else {
                continue;
            };
            if !self.alarm_verilebilir(i, &kaynak, k.zaman) {
                continue;
            }
            let seviye = kural.seviye.as_deref().unwrap_or("-");
            return Some(Alarm {
                tur: "sigma",
                ip: k.ip.clone(),
                zaman: k.zaman,
                aciklama: format!(
                    "Sigma: {} [{}]: {} {}",
                    guvenli_ozet(&kural.baslik),
                    guvenli_ozet(seviye),
                    guvenli_ozet(&k.metot),
                    crate::maske::yol_ozeti(&k.yol)
                ),
                ek: AlarmEki {
                    seviye: kural.seviye.as_deref().and_then(Seviye::sigmadan),
                    kural: Some(format!(
                        "sigma:{}",
                        kural.kimlik.as_deref().unwrap_or(kural.kaynak.as_str())
                    )),
                    teknik: kural.teknik.clone(),
                    ..AlarmEki::default()
                },
                kanit: vec![
                    format!(
                        "kural: {} (dosya {}, id {})",
                        guvenli_ozet(&kural.baslik),
                        guvenli_ozet(&kural.kaynak),
                        guvenli_ozet(kural.kimlik.as_deref().unwrap_or("-"))
                    ),
                    format!("koşul: {}", guvenli_ozet(&kural.kosul_metni)),
                    format!("doğru çıkan aramalar: {}", guvenli_ozet(&aramalar.join(", "))),
                    format!("kaynak: {}", guvenli_ozet(&kaynak)),
                    format!(
                        "tekrar: aynı kural ve kaynak için {} sn içinde bir alarm",
                        self.tekrar.num_seconds()
                    ),
                ],
            });
        }
        None
    }
}

#[cfg(test)]
mod testler {
    use super::*;
    use crate::sigma::kural_oku;

    fn kural(baslik: &str, govde: &str) -> SigmaKurali {
        kural_oku(
            &format!("title: {baslik}\nlevel: high\nlogsource:\n  category: webserver\ndetection:\n{govde}"),
            "k.yml",
        )
        .unwrap()
    }

    fn kayit(ip: &str, sn: i64, yol: &str) -> LogKaydi {
        LogKaydi {
            ip: ip.to_string(),
            zaman: DateTime::parse_from_rfc3339("2026-11-29T10:00:00+03:00").unwrap() + TimeDelta::seconds(sn),
            metot: String::from("GET"),
            yol: yol.to_string(),
            durum: 404,
            user_agent: String::from("x"),
            oturum: None,
        }
    }

    fn dedektor() -> SigmaDedektoru {
        SigmaDedektoru::new(
            Arc::new(vec![
                kural("Env", "  s:\n    cs-uri-stem|startswith: '/.env'\n  condition: s"),
                kural("Herhangi 404", "  s:\n    sc-status: 404\n  condition: s"),
            ]),
            600,
        )
    }

    #[test]
    fn ilk_uyan_kural_alarm_verir_tekrar_bastirilir_sonraki_kurala_gecer() {
        let mut d = dedektor();
        let a = d.isle(&kayit("203.0.113.1", 0, "/.env?token=gizli123456789")).unwrap();
        assert_eq!(a.tur, "sigma");
        assert!(a.aciklama.starts_with("Sigma: Env [high]: GET /.env"), "{}", a.aciklama);
        assert!(
            !a.aciklama.contains("gizli123456789"),
            "sorgu değeri maskelenmeli: {}",
            a.aciklama
        );
        assert!(a.kanit.iter().any(|k| k == "doğru çıkan aramalar: s"));
        // Aynı kaynak 10 dk içinde: Env bastırılır, ikinci kural (404) alarm verir.
        let a = d.isle(&kayit("203.0.113.1", 5, "/.env")).unwrap();
        assert!(a.aciklama.starts_with("Sigma: Herhangi 404"), "{}", a.aciklama);
        assert!(d.isle(&kayit("203.0.113.1", 6, "/.env")).is_none());
        // Başka kaynak etkilenmez; süre geçince yeniden.
        assert!(d.isle(&kayit("203.0.113.2", 6, "/.env")).is_some());
        assert!(d
            .isle(&kayit("203.0.113.1", 700, "/.env"))
            .is_some_and(|a| a.aciklama.contains("Env")));
    }

    #[test]
    fn izlenen_cift_sayisi_sinirli() {
        let mut d = SigmaDedektoru::new(
            Arc::new(vec![kural("404", "  s:\n    sc-status: 404\n  condition: s")]),
            600,
        );
        for i in 0..(MAKS_IZLENEN as u32 + 5_000) {
            let ip = format!("2001:db8:{:x}:{:x}::1", i >> 16, i & 0xffff);
            assert!(d.isle(&kayit(&ip, 0, "/x")).is_some());
        }
        assert!(d.izlenen() <= MAKS_IZLENEN);
    }
}
