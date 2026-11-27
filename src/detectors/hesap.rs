// Hesap risk analizcisi: sitenin veritabanındaki olaylardan kullanıcı başına risk skoru.
//
// Her şüpheli belirti bir "etken" olarak puan ekler. Son PENCERE içindeki etkenlerin
// toplamı ESIK'i geçerse alarm. Tek bir belirti (ör. yeni IP) tek başına alarm vermez;
// birkaçı bir araya gelince (yeni IP + şifre değişikliği + büyük işlem) verir.

use super::Alarm;
use crate::site_db::HesapOlayi;
use chrono::{DateTime, FixedOffset, TimeDelta};
use std::collections::{HashMap, HashSet, VecDeque};

/// Skorun hesaplandığı zaman penceresi (dakika).
const PENCERE_DK: i64 = 60;
/// Bu skora ulaşınca alarm.
const ESIK: u32 = 60;
/// Alarmdan sonra skor en az bu kadar artarsa yeni ("risk yükseldi") alarm.
const YUKSELME: u32 = 30;
/// "Kısa süre içinde" tanımları (dakika).
const GIRIS_PENCERESI_DK: i64 = 10;
const SIFRE_SONRASI_DK: i64 = 30;
/// İşlem, kullanıcının medyan işleminin bu katıysa olağan dışı.
const HACIM_CARPANI: f64 = 5.0;
/// Hacim kıyası için gereken en az geçmiş işlem.
const MIN_GECMIS: usize = 3;
/// Kullanıcı başına saklanan son işlem tutarı sayısı.
const GECMIS_UZUNLUGU: usize = 50;

// Etken puanları
const PUAN_BASARISIZ_SONRASI_GIRIS: u32 = 25;
const PUAN_YENI_IP: u32 = 15;
const PUAN_ESZAMANLI_IP: u32 = 30;
const PUAN_SIFRE_DEGISIKLIGI: u32 = 10;
const PUAN_BUYUK_ISLEM: u32 = 30;
const PUAN_SIFRE_SONRASI_BUYUK_ISLEM: u32 = 40;

type Zaman = DateTime<FixedOffset>;

struct Etken {
    zaman: Zaman,
    puan: u32,
    neden: String,
}

/// Bir kullanıcı hakkında hatırladıklarımız.
#[derive(Default)]
struct KullaniciDurumu {
    islem_tutarlari: VecDeque<f64>,
    bilinen_ipler: HashSet<String>,
    son_ip: Option<String>,
    son_sifre_degisikligi: Option<Zaman>,
    basarisiz_girisler: VecDeque<Zaman>,
    basarili_girisler: VecDeque<(Zaman, String)>,
    etkenler: Vec<Etken>,
    son_alarm: Option<(Zaman, u32)>,
}

impl KullaniciDurumu {
    fn etken_ekle(&mut self, zaman: Zaman, puan: u32, neden: String) {
        self.etkenler.push(Etken { zaman, puan, neden });
    }
}

pub struct HesapRiskAnalizcisi {
    kullanicilar: HashMap<String, KullaniciDurumu>,
}

impl HesapRiskAnalizcisi {
    pub fn new() -> Self {
        HesapRiskAnalizcisi {
            kullanicilar: HashMap::new(),
        }
    }

    /// Olayları zaman sırasıyla vermek gerekir (site_db öyle döner).
    pub fn isle(&mut self, olay: &HesapOlayi) -> Option<Alarm> {
        let zaman = olay.zaman();
        let kullanici = olay.kullanici().to_string();
        let d = self.kullanicilar.entry(kullanici.clone()).or_default();

        match olay {
            HesapOlayi::Giris { basarili: false, .. } => {
                d.basarisiz_girisler.push_back(zaman);
            }
            HesapOlayi::Giris { ip, basarili: true, .. } => giris_degerlendir(d, zaman, ip),
            HesapOlayi::SifreDegisikligi { ip, .. } => {
                d.son_sifre_degisikligi = Some(zaman);
                d.son_ip = Some(ip.clone());
                d.etken_ekle(zaman, PUAN_SIFRE_DEGISIKLIGI, format!("şifre değiştirildi ({ip})"));
            }
            HesapOlayi::Islem { sembol, tur, tutar, .. } => {
                islem_degerlendir(d, zaman, sembol, tur, *tutar)
            }
        }

        skor_degerlendir(d, &kullanici, zaman)
    }
}

fn giris_degerlendir(d: &mut KullaniciDurumu, zaman: Zaman, ip: &str) {
    let giris_penceresi = TimeDelta::minutes(GIRIS_PENCERESI_DK);

    let yakin_basarisiz = d
        .basarisiz_girisler
        .iter()
        .filter(|t| zaman - **t <= giris_penceresi)
        .count();
    if yakin_basarisiz >= 3 {
        d.etken_ekle(
            zaman,
            PUAN_BASARISIZ_SONRASI_GIRIS,
            format!("{yakin_basarisiz} başarısız denemenin ardından başarılı giriş"),
        );
    }

    // İlk görülen IP "yeni" sayılmaz: kullanıcıyı ilk kez görüyoruz, kıyaslayacak bir şey yok.
    if !d.bilinen_ipler.is_empty() && !d.bilinen_ipler.contains(ip) {
        d.etken_ekle(zaman, PUAN_YENI_IP, format!("daha önce görülmemiş IP'den giriş ({ip})"));
    }

    let baska_ipden_yakin_giris = d
        .basarili_girisler
        .iter()
        .find(|(t, onceki_ip)| zaman - *t <= giris_penceresi && onceki_ip != ip);
    if let Some((_, onceki_ip)) = baska_ipden_yakin_giris {
        let neden = format!("{GIRIS_PENCERESI_DK} dk içinde farklı IP'lerden giriş ({onceki_ip}, {ip})");
        d.etken_ekle(zaman, PUAN_ESZAMANLI_IP, neden);
    }

    d.bilinen_ipler.insert(ip.to_string());
    d.basarili_girisler.push_back((zaman, ip.to_string()));
    while d.basarili_girisler.len() > 20 {
        d.basarili_girisler.pop_front();
    }
    d.basarisiz_girisler.clear();
    d.son_ip = Some(ip.to_string());
}

fn islem_degerlendir(d: &mut KullaniciDurumu, zaman: Zaman, sembol: &str, tur: &str, tutar: f64) {
    let medyan = if d.islem_tutarlari.len() >= MIN_GECMIS {
        medyan(&d.islem_tutarlari)
    } else {
        None
    };

    if let Some(m) = medyan {
        if tutar >= HACIM_CARPANI * m {
            d.etken_ekle(
                zaman,
                PUAN_BUYUK_ISLEM,
                format!(
                    "olağan dışı işlem: {sembol} {tur} {tutar:.0} TL (medyanın {:.1} katı)",
                    tutar / m
                ),
            );

            if let Some(sifre_zamani) = d.son_sifre_degisikligi {
                let gecen = zaman - sifre_zamani;
                if gecen >= TimeDelta::zero() && gecen <= TimeDelta::minutes(SIFRE_SONRASI_DK) {
                    d.etken_ekle(
                        zaman,
                        PUAN_SIFRE_SONRASI_BUYUK_ISLEM,
                        format!("şifre değişikliğinden {} dk sonra büyük işlem", gecen.num_minutes()),
                    );
                }
            }
        }
    }

    d.islem_tutarlari.push_back(tutar);
    while d.islem_tutarlari.len() > GECMIS_UZUNLUGU {
        d.islem_tutarlari.pop_front();
    }
}

fn skor_degerlendir(d: &mut KullaniciDurumu, kullanici: &str, zaman: Zaman) -> Option<Alarm> {
    let pencere = TimeDelta::minutes(PENCERE_DK);
    d.etkenler.retain(|e| zaman - e.zaman <= pencere);
    let skor: u32 = d.etkenler.iter().map(|e| e.puan).sum();

    if skor < ESIK {
        return None;
    }
    // Aynı risk için tekrar tekrar alarm verme; ama risk belirgin şekilde arttıysa ver.
    if let Some((onceki_zaman, onceki_skor)) = d.son_alarm {
        if zaman - onceki_zaman <= pencere && skor < onceki_skor + YUKSELME {
            return None;
        }
    }
    d.son_alarm = Some((zaman, skor));

    let nedenler: Vec<String> = d
        .etkenler
        .iter()
        .map(|e| format!("{} (+{})", e.neden, e.puan))
        .collect();
    Some(Alarm {
        tur: "hesap_riski",
        ip: d.son_ip.clone().unwrap_or_else(|| String::from("-")),
        zaman,
        aciklama: format!("kullanıcı={kullanici} skor={skor}: {}", nedenler.join("; ")),
    })
}

fn medyan(degerler: &VecDeque<f64>) -> Option<f64> {
    let mut sirali: Vec<f64> = degerler.iter().copied().filter(|v| v.is_finite()).collect();
    if sirali.is_empty() {
        return None;
    }
    sirali.sort_by(|a, b| a.total_cmp(b));
    let orta = sirali.len() / 2;
    Some(if sirali.len() % 2 == 0 {
        (sirali[orta - 1] + sirali[orta]) / 2.0
    } else {
        sirali[orta]
    })
}

#[cfg(test)]
mod testler {
    use super::*;

    fn z(dakika: i64) -> Zaman {
        DateTime::parse_from_rfc3339("2026-11-27T10:00:00Z").unwrap() + TimeDelta::minutes(dakika)
    }

    fn giris(ip: &str, basarili: bool, dk: i64) -> HesapOlayi {
        HesapOlayi::Giris { kullanici: "ayse".into(), ip: ip.into(), basarili, zaman: z(dk) }
    }

    fn sifre(ip: &str, dk: i64) -> HesapOlayi {
        HesapOlayi::SifreDegisikligi { kullanici: "ayse".into(), ip: ip.into(), zaman: z(dk) }
    }

    fn islem(tutar: f64, dk: i64) -> HesapOlayi {
        HesapOlayi::Islem {
            kullanici: "ayse".into(),
            sembol: "THYAO".into(),
            tur: "satim".into(),
            tutar,
            zaman: z(dk),
        }
    }

    fn calistir(olaylar: &[HesapOlayi]) -> Vec<Alarm> {
        let mut a = HesapRiskAnalizcisi::new();
        olaylar.iter().filter_map(|o| a.isle(o)).collect()
    }

    /// Kullanıcının normal davranışı: aynı IP, küçük işlemler.
    fn normal_gecmis() -> Vec<HesapOlayi> {
        vec![
            giris("192.0.2.60", true, 0),
            islem(1_000.0, 1),
            islem(1_200.0, 2),
            islem(900.0, 3),
        ]
    }

    #[test]
    fn normal_kullanim_alarm_vermez() {
        let mut olaylar = normal_gecmis();
        olaylar.push(islem(1_500.0, 4));
        olaylar.push(giris("192.0.2.60", true, 100));
        assert!(calistir(&olaylar).is_empty());
    }

    #[test]
    fn tek_belirti_alarm_vermez() {
        // Sadece büyük işlem (30) ya da sadece yeni IP (15): eşiğin (60) altında.
        let mut olaylar = normal_gecmis();
        olaylar.push(islem(20_000.0, 4));
        assert!(calistir(&olaylar).is_empty());

        let mut olaylar = normal_gecmis();
        olaylar.push(giris("203.0.113.77", true, 200));
        assert!(calistir(&olaylar).is_empty());
    }

    #[test]
    fn hesap_ele_gecirme_senaryosu_alarm_verir() {
        let mut olaylar = normal_gecmis();
        // Saldırgan: 3 başarısız + başarılı giriş (+25), yeni IP (+15),
        // şifre değişikliği (+10), büyük satış (+30) ve şifre sonrası büyük işlem (+40).
        for dk in 100..103 {
            olaylar.push(giris("203.0.113.77", false, dk));
        }
        olaylar.push(giris("203.0.113.77", true, 103));
        olaylar.push(sifre("203.0.113.77", 104));
        olaylar.push(islem(50_000.0, 106));

        let alarmlar = calistir(&olaylar);
        assert_eq!(alarmlar.len(), 1);
        assert_eq!(alarmlar[0].tur, "hesap_riski");
        assert_eq!(alarmlar[0].ip, "203.0.113.77");
        assert!(alarmlar[0].aciklama.contains("skor=120"));
        assert!(alarmlar[0].aciklama.contains("şifre değişikliğinden 2 dk sonra"));
    }

    #[test]
    fn risk_yukselirse_ikinci_alarm() {
        let mut olaylar = normal_gecmis();
        // Önce iki farklı IP'den yakın giriş + yeni IP + başarısızlar: 25+15+30 = 70 -> alarm
        for dk in 100..103 {
            olaylar.push(giris("203.0.113.77", false, dk));
        }
        olaylar.push(giris("203.0.113.77", true, 103));
        olaylar.push(giris("192.0.2.60", true, 104));
        // Ardından şifre + büyük işlem: skor 150 -> risk yükseldi alarmı
        olaylar.push(sifre("203.0.113.77", 105));
        olaylar.push(islem(50_000.0, 106));

        assert_eq!(calistir(&olaylar).len(), 2);
    }

    #[test]
    fn eski_etkenler_pencereden_duser() {
        let mut olaylar = normal_gecmis();
        olaylar.push(giris("203.0.113.77", true, 10)); // yeni IP (+15)
        olaylar.push(sifre("203.0.113.77", 11)); // +10
        // 2 saat sonra büyük işlem: önceki etkenler pencere dışında, şifre de 30 dk'dan eski.
        olaylar.push(islem(50_000.0, 130));
        assert!(calistir(&olaylar).is_empty());
    }

    #[test]
    fn medyan_hesabi() {
        assert_eq!(medyan(&VecDeque::from(vec![3.0, 1.0, 2.0])), Some(2.0));
        assert_eq!(medyan(&VecDeque::from(vec![4.0, 1.0, 2.0, 3.0])), Some(2.5));
        assert_eq!(medyan(&VecDeque::new()), None);
    }
}
