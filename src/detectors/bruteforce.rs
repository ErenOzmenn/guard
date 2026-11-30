// Brute force dedektörü: aynı IP'den kısa sürede çok sayıda 401/403.
//
// Kayan pencere (sliding window): her IP için son başarısız denemelerin zamanlarını
// bir kuyrukta tutarız. Yeni deneme gelince pencereden taşanları baştan atarız.
// Kuyrukta `esik` kadar deneme kalırsa alarm veririz.

use super::{ip_anahtari, son_kimlikler, zaman_listesi, Alarm, AlarmEki, Dedektor};
use crate::olay_kaydi::OlayKimligi;
use crate::parser::LogKaydi;
use chrono::{DateTime, FixedOffset, TimeDelta};
use std::collections::{HashMap, VecDeque};

pub struct BruteForceDedektoru {
    esik: usize,
    pencere: TimeDelta,
    /// IP -> pencere içindeki başarısız denemelerin zamanları ve olay kimlikleri (eskiden yeniye; kimlik
    /// yalnızca kalıcı kimlikli yoldan gelince, 8.5)
    denemeler: HashMap<String, VecDeque<Deneme>>,
    /// IP -> son alarm zamanı (aynı saldırı için alarm yağmurunu önler)
    son_alarm: HashMap<String, DateTime<FixedOffset>>,
    /// Kaç başarısız istek işlendi; her TEMIZLIK_ARALIGI'nda bir bellek temizliği yapılır.
    islenen: u64,
}

/// Penceredeki bir başarısız deneme: zamanı ve (biliniyorsa) kalıcı olay kimliği.
type Deneme = (DateTime<FixedOffset>, Option<OlayKimligi>);

/// Bu kadar başarısız istekte bir, artık ilgisiz IP'ler bellekten silinir.
const TEMIZLIK_ARALIGI: u64 = 1000;

/// IP başına kuyrukta tutulan en fazla deneme (7.11, bellek sınırı). Eşik bunu aşamaz (`Ayarlar::dogrula`,
/// panel `/api/ayar-sinirlari`): kuyruk sınırdayken sayı yine en az eşik olduğundan alarm mantığı değişmez.
pub const MAKS_DENEME: usize = 10_000;

impl BruteForceDedektoru {
    pub fn new(esik: usize, pencere: TimeDelta) -> Self {
        BruteForceDedektoru {
            esik,
            pencere,
            denemeler: HashMap::new(),
            son_alarm: HashMap::new(),
            islenen: 0,
        }
    }

    /// Penceresi tamamen dolmuş (son denemesi `pencere`den eski) IP'leri siler.
    /// Bu olmadan, günlerce çalışan serviste her farklı IP bellekte sonsuza kadar kalırdı;
    /// saldırgan binlerce sahte IP ile belleği şişirebilirdi.
    fn temizle(&mut self, simdi: DateTime<FixedOffset>) {
        let pencere = self.pencere;
        self.denemeler
            .retain(|_, kuyruk| kuyruk.back().is_some_and(|(son, _)| simdi - *son <= pencere));
        self.son_alarm.retain(|_, zaman| simdi - *zaman <= pencere);
    }

    #[cfg(test)]
    fn izlenen_ip_sayisi(&self) -> usize {
        self.denemeler.len()
    }
}

impl Dedektor for BruteForceDedektoru {
    fn ad(&self) -> &'static str {
        "brute_force"
    }

    fn isle(&mut self, kayit: &LogKaydi) -> Option<Alarm> {
        self.isle_ic(kayit, None)
    }

    fn isle_kimlikli(&mut self, kayit: &LogKaydi, kimlik: OlayKimligi) -> Option<Alarm> {
        self.isle_ic(kayit, Some(kimlik))
    }

    fn acikla(&self, kayit: &LogKaydi) -> Vec<String> {
        self.acikla_ic(kayit)
    }
}

impl BruteForceDedektoru {
    /// Eşik aşıldıysa alarm döner; dayanak: penceredeki denemelerin (en çok son 50) kimlikleri.
    /// Not: kayıtların zaman sırasıyla geldiğini varsayar (nginx logu öyle yazar).
    fn isle_ic(&mut self, kayit: &LogKaydi, kimlik: Option<OlayKimligi>) -> Option<Alarm> {
        if kayit.durum != 401 && kayit.durum != 403 {
            return None;
        }

        let simdi = kayit.zaman;
        self.islenen += 1;
        if self.islenen.is_multiple_of(TEMIZLIK_ARALIGI) {
            self.temizle(simdi);
        }

        // Kaynak: IPv4 adresi ya da IPv6 /64 (aynı /64'te adres değiştirmek sayacı sıfırlamaz).
        let kaynak = ip_anahtari(&kayit.ip);
        let kuyruk = self.denemeler.entry(kaynak.clone()).or_default();
        kuyruk.push_back((simdi, kimlik));
        // Tek IP pencere içinde çok sayıda istek yollarsa kuyruk büyümesin: en eski atılır.
        if kuyruk.len() > MAKS_DENEME {
            kuyruk.pop_front();
        }

        // Pencerenin dışına düşen eski denemeleri at.
        while let Some(&(en_eski, _)) = kuyruk.front() {
            if simdi - en_eski > self.pencere {
                kuyruk.pop_front();
            } else {
                break;
            }
        }

        let adet = kuyruk.len();
        if adet < self.esik {
            return None;
        }

        // Bu IP için yakın zamanda zaten alarm verdiysek tekrar verme.
        if let Some(&onceki) = self.son_alarm.get(&kaynak) {
            if simdi - onceki <= self.pencere {
                return None;
            }
        }
        self.son_alarm.insert(kaynak.clone(), simdi);
        let grup = if kaynak == kayit.ip {
            String::new()
        } else {
            format!(" (kaynak {kaynak})")
        };

        Some(Alarm {
            tur: "brute_force",
            ip: kayit.ip.clone(),
            zaman: simdi,
            aciklama: format!(
                "{} saniye içinde {} başarısız deneme (401/403){grup}",
                self.pencere.num_seconds(),
                adet
            ),
            ek: AlarmEki {
                dayanak: son_kimlikler(kuyruk.iter().map(|(_, k)| *k)),
                dayanak_toplam: adet as u64,
                ..AlarmEki::default()
            },
            kanit: vec![
                format!(
                    "kural: aynı IP'den {} sn içinde en az {} adet 401/403",
                    self.pencere.num_seconds(),
                    self.esik
                ),
                format!(
                    "kaynağın ({kaynak}) penceredeki denemeleri ({adet}): {}",
                    zaman_listesi(kuyruk.iter().map(|(z, _)| z))
                ),
                format!(
                    "tekrar bastırma: aynı IP için {} sn boyunca yeni alarm yok",
                    self.pencere.num_seconds()
                ),
            ],
        })
    }

    fn acikla_ic(&self, kayit: &LogKaydi) -> Vec<String> {
        if kayit.durum != 401 && kayit.durum != 403 {
            return vec![format!("durum {} (401/403 değil): sayılmaz", kayit.durum)];
        }
        let kaynak = ip_anahtari(&kayit.ip);
        let onceki = self.denemeler.get(&kaynak).map_or(0, |q| {
            q.iter().filter(|(t, _)| kayit.zaman - *t <= self.pencere).count()
        });
        let mut v = vec![format!(
            "başarısız deneme: kaynağın ({kaynak}) son {} sn'deki denemesi {onceki}, bu satırla {}; eşik {}",
            self.pencere.num_seconds(),
            onceki + 1,
            self.esik
        )];
        if let Some(t) = self
            .son_alarm
            .get(&kaynak)
            .filter(|t| kayit.zaman - **t <= self.pencere)
        {
            v.push(format!(
                "bu IP için {} tarihinde alarm verildi: tekrar bastırılıyor",
                t.format("%H:%M:%S")
            ));
        }
        v
    }
}

#[cfg(test)]
mod testler {
    use super::*;

    /// Başlangıçtan `saniye` sonra, verilen IP ve durumla bir kayıt üretir.
    fn kayit(ip: &str, saniye: i64, durum: u16) -> LogKaydi {
        let baslangic = DateTime::parse_from_rfc3339("2026-11-27T03:14:00+03:00").unwrap();
        LogKaydi {
            ip: ip.to_string(),
            zaman: baslangic + TimeDelta::seconds(saniye),
            metot: String::from("POST"),
            yol: String::from("/api/login"),
            durum,
            user_agent: String::from("test"),
            oturum: None,
        }
    }

    fn dedektor() -> BruteForceDedektoru {
        BruteForceDedektoru::new(5, TimeDelta::seconds(60))
    }

    #[test]
    fn ayni_64_icinde_adres_degistiren_tek_kaynak() {
        // Saldırgan her denemede /64'ü içinde farklı bir adres kullanır.
        let mut d = dedektor();
        let kayitlar: Vec<_> = (0..5)
            .map(|i| kayit(&format!("2001:db8:5:6::{:x}", i + 1), i, 401))
            .collect();
        let alarmlar = calistir(&mut d, &kayitlar);
        assert_eq!(alarmlar.len(), 1, "aynı /64 tek kaynak sayılmalı");
        assert!(
            alarmlar[0].aciklama.contains("2001:db8:5:6::/64"),
            "{}",
            alarmlar[0].aciklama
        );

        // Farklı /64'lerden birer deneme: ayrı kaynaklar, alarm yok.
        let mut d = dedektor();
        let kayitlar: Vec<_> = (0..5)
            .map(|i| kayit(&format!("2001:db8:5:{:x}::1", i + 10), i, 401))
            .collect();
        assert!(calistir(&mut d, &kayitlar).is_empty());
    }

    /// Kayıtları sırayla işler, üretilen alarmları toplar.
    fn calistir(d: &mut BruteForceDedektoru, kayitlar: &[LogKaydi]) -> Vec<Alarm> {
        kayitlar.iter().filter_map(|k| d.isle(k)).collect()
    }

    #[test]
    fn pencere_icinde_esik_asilirsa_alarm() {
        let mut d = dedektor();
        let kayitlar: Vec<LogKaydi> = (0..5).map(|i| kayit("203.0.113.1", i, 401)).collect();
        let alarmlar = calistir(&mut d, &kayitlar);
        assert_eq!(alarmlar.len(), 1);
        assert_eq!(alarmlar[0].ip, "203.0.113.1");
    }

    #[test]
    fn esik_altinda_alarm_yok() {
        let mut d = dedektor();
        let kayitlar: Vec<LogKaydi> = (0..4).map(|i| kayit("203.0.113.1", i, 401)).collect();
        assert!(calistir(&mut d, &kayitlar).is_empty());
    }

    #[test]
    fn pencereye_yayilmis_denemeler_alarm_vermez() {
        let mut d = dedektor();
        // 5 deneme ama her biri 30 sn arayla: herhangi 60 sn'de en fazla 3 deneme var.
        let kayitlar: Vec<LogKaydi> = (0..5).map(|i| kayit("203.0.113.1", i * 30, 401)).collect();
        assert!(calistir(&mut d, &kayitlar).is_empty());
    }

    #[test]
    fn basarili_istekler_sayilmaz() {
        let mut d = dedektor();
        let kayitlar: Vec<LogKaydi> = (0..10).map(|i| kayit("192.0.2.1", i, 200)).collect();
        assert!(calistir(&mut d, &kayitlar).is_empty());
    }

    #[test]
    fn ayni_saldiri_icin_tek_alarm() {
        let mut d = dedektor();
        let kayitlar: Vec<LogKaydi> = (0..12).map(|i| kayit("203.0.113.1", i, 401)).collect();
        assert_eq!(calistir(&mut d, &kayitlar).len(), 1);
    }

    #[test]
    fn ipler_birbirinden_bagimsiz_sayilir() {
        let mut d = dedektor();
        let mut kayitlar = Vec::new();
        for i in 0..3 {
            kayitlar.push(kayit("203.0.113.1", i, 401));
            kayitlar.push(kayit("203.0.113.2", i, 401));
        }
        // İki IP'nin toplamı 6, ama tek tek 3'er: alarm olmamalı.
        assert!(calistir(&mut d, &kayitlar).is_empty());
    }

    #[test]
    fn eski_ipler_bellekten_silinir() {
        let mut d = dedektor();
        // 999 farklı IP'den birer deneme (saldırganın sahte IP yağmuru).
        let eskiler: Vec<LogKaydi> = (0..999)
            .map(|i| kayit(&format!("198.51.100.{}", i % 250), i / 250, 401))
            .collect();
        calistir(&mut d, &eskiler);
        assert!(d.izlenen_ip_sayisi() > 200);

        // 1 saat sonra gelen 1000. deneme temizliği tetikler: eskiler pencere dışında.
        calistir(&mut d, &[kayit("203.0.113.9", 3600, 401)]);
        assert_eq!(d.izlenen_ip_sayisi(), 1);
    }

    /// Tek IP pencere içinde 1 milyon başarısız istek: IP'nin kuyruğu sınırı aşmaz, alarm yine verilir.
    #[test]
    fn tek_ip_milyon_istekte_kuyruk_sinirli() {
        let mut d = BruteForceDedektoru::new(10, TimeDelta::seconds(60));
        let mut alarm = 0;
        for i in 0..1_000_000_i64 {
            if d.isle(&kayit("203.0.113.9", i / 100_000, 401)).is_some() {
                alarm += 1;
            }
        }
        let uzunluk = d.denemeler.get("203.0.113.9").map_or(0, |k| k.len());
        assert!(uzunluk <= MAKS_DENEME, "kuyruk {uzunluk} elemana büyüdü");
        assert_eq!(alarm, 1, "pencere içinde tek alarm (tekrar bastırma)");
    }
}
