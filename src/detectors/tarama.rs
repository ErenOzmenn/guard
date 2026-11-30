// Tarama dedektörü: saldırganın "keşif" aşamasını yakalar.
//
// Üç kural (her biri ayarlardan açılıp kapatılabilir):
// - tarama:        hassas yol denemesi (/.env, /.git, /wp-admin, yedek dosyaları...)
// - saldiri_araci: bilinen saldırı aracı user-agent'ı (sqlmap, hydra, nikto...)
// - cok_404:       aynı IP'den kısa sürede çok sayıda 404 (dizin/dosya tahmin etme)
//
// Aynı IP için aynı türde alarm `tekrar_sn` boyunca tekrarlanmaz (alarm yağmuru olmasın).

use super::injection::{guvenli_ozet, url_coz};
use super::{ip_anahtari, son_kimlikler, zaman_listesi, Alarm, Dedektor};
use crate::ayarlar::TaramaAyarlari;
use crate::kurallar::{Alan, KuralSeti};
use crate::olay_kaydi::OlayKimligi;
use crate::parser::LogKaydi;
use chrono::{DateTime, FixedOffset, TimeDelta};
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

// Hassas yol, yedek uzantısı, dizin atlama ve saldırı aracı kalıpları artık veri: kurallar/varsayilan.json
// (ya da ayarlardaki tarama.kural_dosyasi). Bkz. src/kurallar.rs.

/// Bu kadar istekte bir, artık ilgisiz IP'ler bellekten silinir.
const TEMIZLIK_ARALIGI: u64 = 1000;

/// IP başına tutulan en fazla 404 zamanı (bellek sınırı). `esik_404` bunu aşamaz (`Ayarlar::dogrula`, panel
/// `/api/ayar-sinirlari`).
pub const MAKS_404: usize = 10_000;

type Zaman = DateTime<FixedOffset>;

pub struct TaramaDedektoru {
    ayarlar: TaramaAyarlari,
    kurallar: Arc<KuralSeti>,
    /// IP -> pencere içindeki 404 zamanları ve olay kimlikleri (8.5)
    hatalar_404: HashMap<String, VecDeque<(Zaman, Option<OlayKimligi>)>>,
    /// İşlenmekte olan olayın kalıcı kimliği (`isle_kimlikli` süresince).
    su_anki: Option<OlayKimligi>,
    /// (alarm türü, IP) -> son alarm zamanı
    son_alarm: HashMap<(&'static str, String), Zaman>,
    islenen: u64,
}

impl TaramaDedektoru {
    /// Yerleşik kurallarla (testler için; uygulama `kurallarla` ile ayardaki kural setini verir).
    #[cfg(test)]
    pub fn new(ayarlar: TaramaAyarlari) -> Self {
        TaramaDedektoru::kurallarla(ayarlar, Arc::new(KuralSeti::yerlesik()))
    }

    pub fn kurallarla(ayarlar: TaramaAyarlari, kurallar: Arc<KuralSeti>) -> Self {
        TaramaDedektoru {
            ayarlar,
            kurallar,
            hatalar_404: HashMap::new(),
            su_anki: None,
            son_alarm: HashMap::new(),
            islenen: 0,
        }
    }

    /// Bu tür için bu IP'ye yakın zamanda alarm verildiyse false; verilmediyse kaydeder, true.
    fn alarm_verilebilir(&mut self, tur: &'static str, ip: &str, simdi: Zaman) -> bool {
        let anahtar = (tur, ip.to_string());
        if let Some(onceki) = self.son_alarm.get(&anahtar) {
            if simdi - *onceki < TimeDelta::seconds(self.ayarlar.tekrar_sn) {
                return false;
            }
        }
        self.son_alarm.insert(anahtar, simdi);
        true
    }

    fn temizle(&mut self, simdi: Zaman) {
        let pencere = TimeDelta::seconds(self.ayarlar.pencere_404_sn);
        let tekrar = TimeDelta::seconds(self.ayarlar.tekrar_sn);
        self.hatalar_404
            .retain(|_, k| k.back().is_some_and(|(son, _)| simdi - *son <= pencere));
        self.son_alarm.retain(|_, z| simdi - *z < tekrar);
    }

    /// Yol hassas mı; öyleyse hangi kurala ve değere uyduğu (kanıt için).
    fn hassas_kalip(&self, yol: &str) -> Option<String> {
        self.kurallar
            .eslesen("tarama", Alan::Yol, yol)
            .map(|(ad, d)| format!("{ad} `{d}`"))
    }

    /// User-agent bilinen bir saldırı aracı içeriyor mu.
    fn saldiri_araci(&self, user_agent: &str) -> Option<String> {
        self.kurallar
            .eslesen("saldiri_araci", Alan::UserAgent, &user_agent.to_lowercase())
            .map(|(_, d)| d)
    }

    fn alarm(&self, tur: &'static str, kayit: &LogKaydi, aciklama: String, mut kanit: Vec<String>) -> Alarm {
        kanit.push(format!(
            "tekrar bastırma: aynı IP için aynı türde alarm {} sn içinde bir kez",
            self.ayarlar.tekrar_sn
        ));
        Alarm {
            tur,
            ip: kayit.ip.clone(),
            zaman: kayit.zaman,
            aciklama,
            ek: crate::detectors::AlarmEki::default(),
            kanit,
        }
    }
}

/// İstek yolu (sorgu kısmı hariç), URL kodlaması çözülmüş ve küçük harf.
fn sade_yol(yol: &str) -> String {
    let sorgusuz = yol.split('?').next().unwrap_or("");
    url_coz(&url_coz(sorgusuz)).to_lowercase()
}

impl Dedektor for TaramaDedektoru {
    fn ad(&self) -> &'static str {
        "tarama"
    }

    fn isle(&mut self, kayit: &LogKaydi) -> Option<Alarm> {
        let simdi = kayit.zaman;
        // Kaynak: IPv4 ya da IPv6 /64 (tekrar bastırma ve 404 sayacı bunun üzerinden).
        let kaynak = ip_anahtari(&kayit.ip);
        self.islenen += 1;
        if self.islenen.is_multiple_of(TEMIZLIK_ARALIGI) {
            self.temizle(simdi);
        }

        // 1) Saldırı aracı: en net belirti, önce bakılır.
        if self.ayarlar.saldiri_araci {
            if let Some(arac) = self.saldiri_araci(&kayit.user_agent) {
                if self.alarm_verilebilir("saldiri_araci", &kaynak, simdi) {
                    return Some(self.alarm(
                        "saldiri_araci",
                        kayit,
                        format!(
                            "saldırı aracı tespit edildi: {arac} | UA: {}",
                            guvenli_ozet(&kayit.user_agent)
                        ),
                        vec![
                            format!("kural: user-agent bilinen bir saldırı aracı adı içeriyor (`{arac}`)"),
                            format!("user-agent: {}", guvenli_ozet(&kayit.user_agent)),
                        ],
                    ));
                }
            }
        }

        // 2) Hassas yol denemesi.
        if self.ayarlar.hassas_yol {
            let yol = sade_yol(&kayit.yol);
            if let Some(kalip) = self.hassas_kalip(&yol) {
                if self.alarm_verilebilir("tarama", &kaynak, simdi) {
                    return Some(self.alarm(
                        "tarama",
                        kayit,
                        format!(
                            "hassas yol denemesi: {} {} -> {}",
                            kayit.metot,
                            crate::maske::yol_ozeti(&yol),
                            kayit.durum
                        ),
                        vec![
                            format!("kural: {kalip}"),
                            format!("sorgusuz, iki kez URL-çözülmüş yol: {}", crate::maske::yol_ozeti(&yol)),
                            format!("sunucu cevabı: {}", kayit.durum),
                        ],
                    ));
                }
            }
        }

        // 3) Kısa sürede çok sayıda 404.
        if self.ayarlar.cok_404 && kayit.durum == 404 {
            let pencere = TimeDelta::seconds(self.ayarlar.pencere_404_sn);
            let kuyruk = self.hatalar_404.entry(kaynak.clone()).or_default();
            kuyruk.push_back((simdi, self.su_anki));
            // Tek IP pencere içinde çok sayıda 404 yollarsa kuyruk büyümesin: en eski atılır. Kuyruk sınırdayken
            // sayı yine ≥ eşik olduğundan alarm mantığı değişmez.
            if kuyruk.len() > MAKS_404 {
                kuyruk.pop_front();
            }
            while kuyruk.front().is_some_and(|(ilk, _)| simdi - *ilk > pencere) {
                kuyruk.pop_front();
            }
            let adet = kuyruk.len();
            if adet >= self.ayarlar.esik_404 && self.alarm_verilebilir("cok_404", &kaynak, simdi) {
                // Kanıt metni yalnızca alarmda üretilir (her 404 satırında biçimlendirme yapılmasın).
                let pencere_404 = self.hatalar_404.get(&kaynak);
                let zamanlar = zaman_listesi(pencere_404.into_iter().flatten().map(|(z, _)| z));
                let dayanak = son_kimlikler(pencere_404.into_iter().flatten().map(|(_, k)| *k));
                let mut alarm = self.alarm(
                    "cok_404",
                    kayit,
                    format!(
                        "{} saniye içinde {adet} adet 404 (dizin/dosya tahmini)",
                        self.ayarlar.pencere_404_sn
                    ),
                    vec![
                        format!(
                            "kural: aynı IP'den {} sn içinde en az {} adet 404",
                            self.ayarlar.pencere_404_sn, self.ayarlar.esik_404
                        ),
                        format!("penceredeki 404'ler ({adet}, son 10): {zamanlar}"),
                    ],
                );
                alarm.ek.dayanak = dayanak;
                alarm.ek.dayanak_toplam = adet as u64;
                return Some(alarm);
            }
        }

        None
    }

    fn isle_kimlikli(&mut self, kayit: &LogKaydi, kimlik: OlayKimligi) -> Option<Alarm> {
        self.su_anki = Some(kimlik);
        let alarm = self.isle(kayit);
        self.su_anki = None;
        alarm
    }

    fn acikla(&self, kayit: &LogKaydi) -> Vec<String> {
        let mut v = Vec::new();
        let arac = self.saldiri_araci(&kayit.user_agent);
        v.push(match (self.ayarlar.saldiri_araci, arac) {
            (false, _) => String::from("saldırı aracı kuralı kapalı"),
            (true, Some(a)) => format!("user-agent saldırı aracı içeriyor: `{a}`"),
            (true, None) => String::from("user-agent bilinen saldırı araçlarından birini içermiyor"),
        });
        let yol = sade_yol(&kayit.yol);
        v.push(match (self.ayarlar.hassas_yol, self.hassas_kalip(&yol)) {
            (false, _) => String::from("hassas yol kuralı kapalı"),
            (true, Some(k)) => format!("hassas yol: {k}"),
            (true, None) => format!("yol hassas değil: {}", crate::maske::yol_ozeti(&yol)),
        });
        if self.ayarlar.cok_404 && kayit.durum == 404 {
            let pencere = TimeDelta::seconds(self.ayarlar.pencere_404_sn);
            let onceki = self
                .hatalar_404
                .get(&ip_anahtari(&kayit.ip))
                .map_or(0, |q| q.iter().filter(|(t, _)| kayit.zaman - *t <= pencere).count());
            v.push(format!(
                "404: bu IP'nin son {} sn'deki 404 sayısı {onceki}, bu satırla {}; eşik {}",
                self.ayarlar.pencere_404_sn,
                onceki + 1,
                self.ayarlar.esik_404
            ));
        }
        v
    }
}

#[cfg(test)]
mod testler {
    use super::*;

    fn kayit(ip: &str, sn: i64, yol: &str, durum: u16, ua: &str) -> LogKaydi {
        LogKaydi {
            ip: ip.to_string(),
            zaman: DateTime::parse_from_rfc3339("2026-11-27T05:30:00+03:00").unwrap() + TimeDelta::seconds(sn),
            metot: String::from("GET"),
            yol: yol.to_string(),
            durum,
            user_agent: ua.to_string(),
            oturum: None,
        }
    }

    fn turler(d: &mut TaramaDedektoru, kayitlar: &[LogKaydi]) -> Vec<&'static str> {
        kayitlar.iter().filter_map(|k| d.isle(k)).map(|a| a.tur).collect()
    }

    fn dedektor() -> TaramaDedektoru {
        TaramaDedektoru::new(TaramaAyarlari::default())
    }

    #[test]
    fn hassas_yollar_yakalanir() {
        for yol in [
            "/.env",
            "/.git/config",
            "/wp-login.php",
            "/admin",
            "/yedek/site.sql",
            "/%2e%65nv",
            "/static/../../etc/passwd",
            "/.ENV",
        ] {
            let mut d = dedektor();
            assert_eq!(
                turler(&mut d, &[kayit("203.0.113.99", 0, yol, 404, "curl/8.4.0")]),
                vec!["tarama"],
                "{yol}"
            );
        }
    }

    #[test]
    fn normal_yollar_temiz() {
        let mut d = dedektor();
        let kayitlar: Vec<LogKaydi> = ["/", "/portfoy", "/islemler?id=5", "/ara?q=.env", "/analiz/hisse/THYAO"]
            .iter()
            .map(|y| kayit("192.0.2.10", 0, y, 200, "Mozilla/5.0"))
            .collect();
        assert!(turler(&mut d, &kayitlar).is_empty());
    }

    #[test]
    fn saldiri_araci_yakalanir_ve_tekrarlanmaz() {
        let mut d = dedektor();
        let kayitlar = vec![
            kayit("198.51.100.77", 0, "/islemler?id=1", 400, "sqlmap/1.8#stable"),
            kayit("198.51.100.77", 1, "/islemler?id=2", 400, "sqlmap/1.8#stable"),
        ];
        assert_eq!(turler(&mut d, &kayitlar), vec!["saldiri_araci"]);
    }

    #[test]
    fn cok_404_esigi() {
        let mut d = dedektor();
        let esik = TaramaAyarlari::default().esik_404;
        let kayitlar: Vec<LogKaydi> = (0..esik as i64)
            .map(|i| kayit("203.0.113.50", i, &format!("/sayfa{i}"), 404, "Mozilla/5.0"))
            .collect();
        let sonuc = turler(&mut d, &kayitlar);
        assert_eq!(sonuc, vec!["cok_404"]);
    }

    #[test]
    fn ayni_64_icinden_404_taramasi_tek_kaynak() {
        let mut d = dedektor();
        let esik = TaramaAyarlari::default().esik_404;
        let kayitlar: Vec<LogKaydi> = (0..esik as i64)
            .map(|i| {
                kayit(
                    &format!("2001:db8:9:1::{:x}", i + 1),
                    i,
                    &format!("/sayfa{i}"),
                    404,
                    "Mozilla/5.0",
                )
            })
            .collect();
        assert_eq!(turler(&mut d, &kayitlar), vec!["cok_404"]);
    }

    #[test]
    fn yayilmis_404ler_alarm_vermez() {
        let mut d = dedektor();
        // Her biri 10 sn arayla: 60 sn'lik pencerede en fazla 7 tane.
        let kayitlar: Vec<LogKaydi> = (0..30)
            .map(|i| kayit("192.0.2.20", i * 10, &format!("/eski-link-{i}"), 404, "Mozilla/5.0"))
            .collect();
        assert!(turler(&mut d, &kayitlar).is_empty());
    }

    #[test]
    fn kapali_kurallar_calismaz() {
        let ayarlar = TaramaAyarlari {
            hassas_yol: false,
            saldiri_araci: false,
            ..Default::default()
        };
        let mut d = TaramaDedektoru::new(ayarlar);
        assert!(turler(&mut d, &[kayit("203.0.113.1", 0, "/.env", 404, "nikto")]).is_empty());
    }

    #[test]
    fn tekrar_suresi_dolunca_yeniden_alarm() {
        let mut d = dedektor();
        let tekrar = TaramaAyarlari::default().tekrar_sn;
        let kayitlar = vec![
            kayit("203.0.113.1", 0, "/.env", 404, "curl"),
            kayit("203.0.113.1", 5, "/.git/config", 404, "curl"),
            kayit("203.0.113.1", tekrar + 1, "/wp-admin", 404, "curl"),
        ];
        assert_eq!(turler(&mut d, &kayitlar), vec!["tarama", "tarama"]);
    }

    /// Tek IP pencere içinde 1 milyon 404: IP'nin 404 kuyruğu sınırı aşmaz, alarm yine verilir.
    #[test]
    fn tek_ip_milyon_404te_kuyruk_sinirli() {
        let mut d = TaramaDedektoru::new(TaramaAyarlari::default());
        let mut alarm = 0;
        for i in 0..1_000_000_i64 {
            if d.isle(&kayit("203.0.113.9", i / 100_000, "/yok", 404, "x")).is_some() {
                alarm += 1;
            }
        }
        let uzunluk = d.hatalar_404.get("203.0.113.9").map_or(0, |k| k.len());
        assert!(uzunluk <= MAKS_404, "404 kuyruğu {uzunluk} elemana büyüdü");
        assert!(alarm >= 1, "çok 404 alarmı verilmeli");
    }
}
