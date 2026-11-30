//! Oturum ele geçirme dedektörü (OSI L5: oturum katmanı).
//!
//! Log satırındaki oturum ÖZETİNİ (ham kimlik değil; bkz. `parser::LogKaydi::oturum`) izler:
//!
//! 1. **Farklı kaynaktan kullanım:** aynı oturum `pencere_dk` içinde, daha önce görülmemiş bir kaynaktan
//!    (IPv4 ya da IPv6 /64) VE (varsayılan) daha önce görülmemiş bir user-agent ile kullanılırsa: çalınmış
//!    çerez başka bir makinede kullanılıyor olabilir.
//! 2. **Çıkıştan sonra kullanım:** oturum bir çıkış yoluna gittikten sonra yeniden görülürse: çıkış
//!    sunucu tarafında oturumu kapatmış olsa bile, birinin elinde eski çerez var demektir.
//!
//! Yanlış pozitif riskleri ve kararlar: docs/tasarim-oturum.md. Bütün yapılar sınırlıdır.

use super::injection::{guvenli_ozet, url_coz};
use super::{ip_anahtari, Alarm, Dedektor};
use crate::ayarlar::OturumAyarlari;
use crate::parser::LogKaydi;
use chrono::{DateTime, FixedOffset, TimeDelta};
use std::collections::HashMap;

type Zaman = DateTime<FixedOffset>;

/// İzlenen en fazla oturum (doluysa yeni oturum izlenmez; sayılır).
const MAKS_OTURUM: usize = 100_000;
/// Oturum başına hatırlanan en fazla (kaynak, user-agent) çifti.
const MAKS_KULLANIM: usize = 8;
/// Bu kadar süre görülmeyen oturum unutulur (çıkıştan sonra yeniden kullanım da bu süre içinde aranır).
const OTURUM_OMRU: TimeDelta = TimeDelta::hours(24);
const TEMIZLIK_ARALIGI: u64 = 1_000;

#[derive(Clone)]
struct Kullanim {
    kaynak: String,
    ua: String,
    son: Zaman,
}

struct OturumDurumu {
    kullanimlar: Vec<Kullanim>,
    son_gorulme: Zaman,
    cikis: Option<Zaman>,
    son_alarm: HashMap<&'static str, Zaman>,
}

pub struct OturumDedektoru {
    a: OturumAyarlari,
    oturumlar: HashMap<String, OturumDurumu>,
    islenen: u64,
    /// Sınır dolu olduğu için izlenemeyen oturum sayısı (görünürlük).
    pub izlenemeyen: u64,
}

impl OturumDedektoru {
    pub fn new(a: OturumAyarlari) -> Self {
        OturumDedektoru {
            a,
            oturumlar: HashMap::new(),
            islenen: 0,
            izlenemeyen: 0,
        }
    }

    fn cikis_mi(&self, yol: &str) -> bool {
        let sade = url_coz(&url_coz(yol.split('?').next().unwrap_or(""))).to_lowercase();
        self.a.cikis_yollari.iter().any(|c| c.to_lowercase() == sade)
    }

    fn temizle(&mut self, simdi: Zaman) {
        self.oturumlar.retain(|_, d| simdi - d.son_gorulme <= OTURUM_OMRU);
    }

    /// Bu kullanım, penceredeki kullanımlara göre "yabancı" mı? Yabancıysa karşılaştırılan son kullanım.
    fn yabanci_mi(&self, d: &OturumDurumu, kaynak: &str, ua: &str, simdi: Zaman) -> Option<Kullanim> {
        let pencere = TimeDelta::minutes(self.a.pencere_dk);
        let yakin: Vec<&Kullanim> = d.kullanimlar.iter().filter(|k| simdi - k.son <= pencere).collect();
        if yakin.is_empty() || yakin.iter().any(|k| k.kaynak == kaynak) {
            return None;
        }
        if self.a.ua_degisimi_gerekli && yakin.iter().any(|k| k.ua == ua) {
            return None;
        }
        yakin.iter().max_by_key(|k| k.son).map(|k| (*k).clone())
    }

    fn alarm_verilebilir(&self, d: &OturumDurumu, kural: &'static str, simdi: Zaman) -> bool {
        d.son_alarm
            .get(kural)
            .is_none_or(|t| simdi - *t >= TimeDelta::minutes(self.a.tekrar_dk))
    }
}

/// Oturum özetinin ilk 8 karakteri (alarm metninde; tamamı kanıtta).
fn kisa(ozet: &str) -> &str {
    ozet.get(..8).unwrap_or(ozet)
}

impl Dedektor for OturumDedektoru {
    fn ad(&self) -> &'static str {
        "oturum"
    }

    fn katman(&self) -> crate::olay::Katman {
        crate::olay::Katman::L5
    }

    fn isle(&mut self, k: &LogKaydi) -> Option<Alarm> {
        let ozet = k.oturum.as_deref()?;
        let simdi = k.zaman;
        self.islenen += 1;
        if self.islenen.is_multiple_of(TEMIZLIK_ARALIGI) {
            self.temizle(simdi);
        }
        let kaynak = ip_anahtari(&k.ip);
        let cikis = self.cikis_mi(&k.yol);

        if !self.oturumlar.contains_key(ozet) {
            if self.oturumlar.len() >= MAKS_OTURUM {
                self.izlenemeyen += 1;
                return None;
            }
            self.oturumlar.insert(
                ozet.to_string(),
                OturumDurumu {
                    kullanimlar: Vec::new(),
                    son_gorulme: simdi,
                    cikis: None,
                    son_alarm: HashMap::new(),
                },
            );
        }
        let d = self.oturumlar.get(ozet)?;

        // 1) Çıkıştan sonra kullanım.
        let mut alarm = None;
        if let Some(cikis_zamani) = d.cikis.filter(|_| !cikis) {
            if self.alarm_verilebilir(d, "cikis_sonrasi", simdi) {
                let dk = (simdi - cikis_zamani).num_minutes();
                alarm = Some((
                    "cikis_sonrasi",
                    Alarm {
                        tur: "oturum_ele_gecirme",
                        ip: k.ip.clone(),
                        zaman: simdi,
                        aciklama: format!(
                            "çıkış yapılmış oturum ({}…) {dk} dk sonra yeniden kullanıldı: {} {}",
                            kisa(ozet),
                            k.metot,
                            crate::maske::yol_ozeti(&k.yol)
                        ),
                        ek: crate::detectors::AlarmEki::default(),
                        kanit: vec![
                            String::from("kural: çıkış yoluna giden oturum sonradan yeniden görüldü"),
                            format!("oturum özeti: {ozet} (ham kimlik loglanmaz)"),
                            format!("çıkış: {}", cikis_zamani.format("%Y-%m-%d %H:%M:%S")),
                            format!(
                                "yeniden kullanım: {} kaynak {kaynak}, UA {}",
                                simdi.format("%Y-%m-%d %H:%M:%S"),
                                guvenli_ozet(&k.user_agent)
                            ),
                        ],
                    },
                ));
            }
        }

        // 2) Farklı kaynaktan kullanım.
        if alarm.is_none() {
            if let Some(onceki) = self.yabanci_mi(d, &kaynak, &k.user_agent, simdi) {
                if self.alarm_verilebilir(d, "farkli_kaynak", simdi) {
                    let dk = (simdi - onceki.son).num_minutes();
                    let ua_degisti = onceki.ua != k.user_agent;
                    alarm = Some((
                        "farkli_kaynak",
                        Alarm {
                            tur: "oturum_ele_gecirme",
                            ip: k.ip.clone(),
                            zaman: simdi,
                            aciklama: format!(
                                "oturum ({}…) {dk} dk içinde farklı kaynaktan{}: önce {}, şimdi {}",
                                kisa(ozet),
                                if ua_degisti { " ve farklı tarayıcıyla" } else { "" },
                                onceki.kaynak,
                                kaynak
                            ),
                            ek: crate::detectors::AlarmEki::default(),
                            kanit: vec![
                                format!(
                                    "kural: aynı oturum {} dk içinde yeni bir kaynaktan{}",
                                    self.a.pencere_dk,
                                    if self.a.ua_degisimi_gerekli {
                                        " VE yeni bir user-agent ile"
                                    } else {
                                        ""
                                    }
                                ),
                                format!("oturum özeti: {ozet} (ham kimlik loglanmaz)"),
                                format!(
                                    "önceki: {} kaynak {}, UA {}",
                                    onceki.son.format("%H:%M:%S"),
                                    onceki.kaynak,
                                    guvenli_ozet(&onceki.ua)
                                ),
                                format!(
                                    "şimdi: {} kaynak {kaynak}, UA {}",
                                    simdi.format("%H:%M:%S"),
                                    guvenli_ozet(&k.user_agent)
                                ),
                            ],
                        },
                    ));
                }
            }
        }

        // Durumu güncelle.
        let d = self.oturumlar.get_mut(ozet)?;
        d.son_gorulme = d.son_gorulme.max(simdi);
        match d
            .kullanimlar
            .iter_mut()
            .find(|u| u.kaynak == kaynak && u.ua == k.user_agent)
        {
            Some(u) => u.son = u.son.max(simdi),
            None => {
                if d.kullanimlar.len() >= MAKS_KULLANIM {
                    // En eski kullanımı unut.
                    if let Some(i) = d
                        .kullanimlar
                        .iter()
                        .enumerate()
                        .min_by_key(|(_, u)| u.son)
                        .map(|(i, _)| i)
                    {
                        d.kullanimlar.swap_remove(i);
                    }
                }
                d.kullanimlar.push(Kullanim {
                    kaynak,
                    ua: k.user_agent.clone(),
                    son: simdi,
                });
            }
        }
        if cikis {
            d.cikis = Some(simdi);
        }
        let (kural, alarm) = alarm?;
        d.son_alarm.insert(kural, simdi);
        Some(alarm)
    }

    fn acikla(&self, k: &LogKaydi) -> Vec<String> {
        let Some(ozet) = k.oturum.as_deref() else {
            return vec![String::from(
                "satırda oturum özeti yok (log biçiminde `\"oturum=...\"` alanı gerekir)",
            )];
        };
        let kaynak = ip_anahtari(&k.ip);
        let Some(d) = self.oturumlar.get(ozet) else {
            return vec![format!("oturum {}… ilk kez görülüyor (kaynak {kaynak})", kisa(ozet))];
        };
        let mut v = vec![format!(
            "oturum {}…: bilinen kullanımlar (kaynak / UA / son görülme):",
            kisa(ozet)
        )];
        for u in &d.kullanimlar {
            v.push(format!(
                "  {} / {} / {}",
                u.kaynak,
                guvenli_ozet(&u.ua),
                u.son.format("%H:%M:%S")
            ));
        }
        if let Some(c) = d.cikis {
            v.push(format!("çıkış yapılmış: {}", c.format("%H:%M:%S")));
        }
        v.push(match self.yabanci_mi(d, &kaynak, &k.user_agent, k.zaman) {
            Some(_) => format!(
                "bu kullanım ({kaynak}) son {} dk'daki kullanımlara göre yabancı",
                self.a.pencere_dk
            ),
            None => String::from("bu kullanım bilinen kaynak ya da user-agent ile uyumlu"),
        });
        v
    }
}

#[cfg(test)]
mod testler {
    use super::*;

    const OZET: &str = "0123456789abcdef";
    const MASAUSTU: &str = "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0";
    const TELEFON: &str = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1) Mobile/15E148";

    fn kayit(ip: &str, sn: i64, yol: &str, ua: &str, ozet: Option<&str>) -> LogKaydi {
        LogKaydi {
            ip: ip.into(),
            zaman: DateTime::parse_from_rfc3339("2026-11-28T10:00:00+03:00").unwrap() + TimeDelta::seconds(sn),
            metot: "GET".into(),
            yol: yol.into(),
            durum: 200,
            user_agent: ua.into(),
            oturum: ozet.map(String::from),
        }
    }

    fn calistir(kayitlar: &[LogKaydi], a: OturumAyarlari) -> Vec<Alarm> {
        let mut d = OturumDedektoru::new(a);
        kayitlar.iter().filter_map(|k| d.isle(k)).collect()
    }

    #[test]
    fn calinan_cerez_farkli_makinede_alarm() {
        let v = vec![
            kayit("192.0.2.10", 0, "/portfoy", MASAUSTU, Some(OZET)),
            kayit("192.0.2.10", 60, "/islemler", MASAUSTU, Some(OZET)),
            kayit("203.0.113.66", 120, "/portfoy", "curl/8.10.1", Some(OZET)),
        ];
        let alarmlar = calistir(&v, OturumAyarlari::default());
        assert_eq!(alarmlar.len(), 1);
        assert_eq!(alarmlar[0].tur, "oturum_ele_gecirme");
        assert_eq!(alarmlar[0].ip, "203.0.113.66");
        assert!(
            alarmlar[0].aciklama.contains("önce 192.0.2.10, şimdi 203.0.113.66"),
            "{}",
            alarmlar[0].aciklama
        );
        // Ham oturum kimliği yok; özet kanıtta.
        assert!(alarmlar[0].kanit.iter().any(|k| k.contains(OZET)));
    }

    #[test]
    fn mobil_ag_gecisi_varsayilanda_alarm_vermez() {
        // Aynı telefon Wi-Fi'dan mobil veriye geçti: IP değişti, user-agent aynı.
        let v = vec![
            kayit("192.0.2.10", 0, "/portfoy", TELEFON, Some(OZET)),
            kayit("198.51.100.77", 90, "/portfoy", TELEFON, Some(OZET)),
        ];
        assert!(calistir(&v, OturumAyarlari::default()).is_empty());
        // Hassas modda (yalnızca kaynak değişimi) aynı durum alarm üretir: bilinçli ödünleşim.
        let hassas = OturumAyarlari {
            ua_degisimi_gerekli: false,
            ..Default::default()
        };
        assert_eq!(calistir(&v, hassas).len(), 1);
    }

    #[test]
    fn ayni_64_icinde_adres_degisimi_ayni_kaynak() {
        let v = vec![
            kayit("2001:db8:1:2::10", 0, "/portfoy", MASAUSTU, Some(OZET)),
            kayit("2001:db8:1:2::abcd", 60, "/portfoy", "baska-tarayici", Some(OZET)),
        ];
        assert!(calistir(&v, OturumAyarlari::default()).is_empty());
    }

    #[test]
    fn pencere_disindaki_degisim_alarm_vermez() {
        let v = vec![
            kayit("192.0.2.10", 0, "/portfoy", MASAUSTU, Some(OZET)),
            kayit("203.0.113.66", 31 * 60, "/portfoy", "curl/8.10.1", Some(OZET)),
        ];
        assert!(calistir(&v, OturumAyarlari::default()).is_empty());
    }

    #[test]
    fn cikistan_sonra_kullanim_alarm() {
        let v = vec![
            kayit("192.0.2.10", 0, "/portfoy", MASAUSTU, Some(OZET)),
            kayit("192.0.2.10", 30, "/cikis", MASAUSTU, Some(OZET)),
            // Aynı makineden bile olsa: çıkıştan sonra eski çerez kullanılıyor.
            kayit("192.0.2.10", 3600, "/portfoy", MASAUSTU, Some(OZET)),
        ];
        let alarmlar = calistir(&v, OturumAyarlari::default());
        assert_eq!(alarmlar.len(), 1);
        assert!(
            alarmlar[0].aciklama.contains("çıkış yapılmış oturum"),
            "{}",
            alarmlar[0].aciklama
        );
    }

    #[test]
    fn ozetsiz_satirlar_ve_tekrar_bastirma() {
        let mut v = vec![kayit("192.0.2.10", 0, "/portfoy", MASAUSTU, None)];
        v.push(kayit("192.0.2.10", 1, "/portfoy", MASAUSTU, Some(OZET)));
        for i in 0..5 {
            v.push(kayit("203.0.113.66", 10 + i, "/portfoy", "curl/8.10.1", Some(OZET)));
        }
        assert_eq!(calistir(&v, OturumAyarlari::default()).len(), 1, "tekrar bastırılmalı");
    }

    #[test]
    fn bellek_sinirli() {
        let mut d = OturumDedektoru::new(OturumAyarlari::default());
        for i in 0..(MAKS_OTURUM as i64 + 500) {
            let ozet = format!("{i:016x}");
            d.isle(&kayit("203.0.113.1", i / 1000, "/", "x", Some(&ozet)));
        }
        assert!(d.oturumlar.len() <= MAKS_OTURUM);
        assert!(d.izlenemeyen > 0);
        // Tek oturumda çok sayıda farklı kaynak: kullanım listesi sınırlı.
        let mut d = OturumDedektoru::new(OturumAyarlari::default());
        for i in 0..100 {
            d.isle(&kayit(
                &format!("198.51.100.{i}"),
                i,
                "/",
                &format!("ua{i}"),
                Some(OZET),
            ));
        }
        assert!(d.oturumlar[OZET].kullanimlar.len() <= MAKS_KULLANIM);
    }
}
