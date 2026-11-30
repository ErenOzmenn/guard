// Hesap risk analizcisi: sitenin veritabanındaki olaylardan kullanıcı başına risk skoru.
//
// Her şüpheli belirti bir "etken" olarak puan ekler. Son pencere içindeki etkenlerin
// toplamı eşiği geçerse alarm. Tek bir belirti (ör. yeni IP) tek başına alarm vermez;
// birkaçı bir araya gelince (yeni IP + şifre değişikliği + büyük işlem) verir.
// Bütün eşik ve puanlar ayarlardan (panel / ayarlar.json) gelir.

use super::injection::guvenli_ozet;
use super::{son_kimlikler, Alarm, AlarmEki};
use crate::ayarlar::HesapAyarlari;
use crate::olay_kaydi::OlayKimligi;
use crate::site_db::HesapOlayi;
use chrono::{DateTime, FixedOffset, TimeDelta};
use std::collections::{HashMap, HashSet, VecDeque};

/// Kullanıcı başına saklanan son işlem tutarı sayısı.
const GECMIS_UZUNLUGU: usize = 50;
/// Kullanıcı başına saklanan son başarılı giriş sayısı.
const GIRIS_GECMISI: usize = 20;
/// Kullanıcı başına tutulan en fazla başarısız giriş zamanı.
const MAKS_BASARISIZ: usize = 100;
/// Kullanıcı başına hatırlanan en fazla farklı IP.
const MAKS_BILINEN_IP: usize = 100;
/// Bellekte tutulan en fazla kullanıcı. Kullanıcı adı saldırganın seçtiği bir metin olabilir
/// (giriş formuna yazılan her şey), bu yüzden sert bir üst sınır gerekir.
const MAKS_KULLANICI: usize = 50_000;
/// Bu kadar olayda bir, profili olmayan ve penceresi dolmuş kullanıcılar silinir.
const TEMIZLIK_ARALIGI: u64 = 1_000;

type Zaman = DateTime<FixedOffset>;

struct Etken {
    zaman: Zaman,
    puan: u32,
    neden: String,
    /// Etkeni oluşturan olayların kalıcı kimlikleri (alarm dayanağı, 8.5).
    olaylar: Vec<OlayKimligi>,
}

/// Bir kullanıcı hakkında hatırladıklarımız.
#[derive(Default)]
struct KullaniciDurumu {
    islem_tutarlari: VecDeque<f64>,
    bilinen_ipler: HashSet<String>,
    son_ip: Option<String>,
    son_sifre_degisikligi: Option<Zaman>,
    basarisiz_girisler: VecDeque<(Zaman, Option<OlayKimligi>)>,
    basarili_girisler: VecDeque<(Zaman, String)>,
    etkenler: Vec<Etken>,
    son_alarm: Option<(Zaman, u32)>,
    /// İşlenmekte olan olayın kalıcı kimliği (8.5).
    su_anki: Option<OlayKimligi>,
}

impl KullaniciDurumu {
    /// Gerçek bir hesaba ait öğrenilmiş bilgi var mı (başarılı giriş, işlem, şifre değişikliği)?
    /// Sadece başarısız denemesi olan "kullanıcılar" uydurma ad olabilir; temizlikte silinebilirler.
    fn profil_var(&self) -> bool {
        !self.bilinen_ipler.is_empty() || !self.islem_tutarlari.is_empty() || self.son_sifre_degisikligi.is_some()
    }

    fn etken_ekle(&mut self, zaman: Zaman, puan: u32, neden: String) {
        self.etken_ekle_dayanakli(zaman, puan, neden, Vec::new());
    }

    /// Etken + onu oluşturan önceki olaylar (ör. başarısız girişler); şu anki olay da eklenir.
    fn etken_ekle_dayanakli(&mut self, zaman: Zaman, puan: u32, neden: String, mut olaylar: Vec<OlayKimligi>) {
        // Puanı 0 yapılan etken kapatılmış sayılır.
        if puan > 0 {
            olaylar.extend(self.su_anki);
            self.etkenler.push(Etken {
                zaman,
                puan,
                neden,
                olaylar,
            });
        }
    }
}

pub struct HesapRiskAnalizcisi {
    ayarlar: HesapAyarlari,
    kullanicilar: HashMap<String, KullaniciDurumu>,
    islenen: u64,
    /// Kullanıcı sınırı dolu olduğu için işlenmeden atlanan olay sayısı.
    pub atlanan: u64,
    /// İşlenmekte olan olayın kalıcı kimliği (`isle_kayit` süresince, 8.5).
    su_anki: Option<OlayKimligi>,
}

impl HesapRiskAnalizcisi {
    pub fn new(ayarlar: HesapAyarlari) -> Self {
        HesapRiskAnalizcisi {
            ayarlar,
            kullanicilar: HashMap::new(),
            islenen: 0,
            atlanan: 0,
            su_anki: None,
        }
    }

    /// Pencereleri dolmuş kayıtları kırpar; profili olmayan ve artık hiçbir şey tutmayan
    /// kullanıcıları siler.
    fn temizle(&mut self, simdi: Zaman) {
        let giris_penceresi = TimeDelta::minutes(self.ayarlar.giris_penceresi_dk);
        let pencere = TimeDelta::minutes(self.ayarlar.pencere_dk);
        self.kullanicilar.retain(|_, d| {
            d.basarisiz_girisler.retain(|(t, _)| simdi - *t <= giris_penceresi);
            d.etkenler.retain(|e| simdi - e.zaman <= pencere);
            let yakin_alarm = d.son_alarm.is_some_and(|(t, _)| simdi - t <= pencere);
            d.profil_var() || !d.basarisiz_girisler.is_empty() || !d.etkenler.is_empty() || yakin_alarm
        });
    }

    /// Yeni kullanıcıya yer açar. Yer yoksa false (olay atlanır).
    /// Başarısız giriş için yer açılmaz: uydurma adlarla dolu bir tabloda gerçek kullanıcıyı
    /// öğrenmek (başarılı giriş, işlem) daha değerli.
    fn yer_ac(&mut self, olay: &HesapOlayi) -> bool {
        if matches!(olay, HesapOlayi::Giris { basarili: false, .. }) {
            return false;
        }
        self.temizle(olay.zaman());
        if self.kullanicilar.len() < MAKS_KULLANICI {
            return true;
        }
        let profilsiz = self
            .kullanicilar
            .iter()
            .find(|(_, d)| !d.profil_var())
            .map(|(ad, _)| ad.clone());
        match profilsiz {
            Some(ad) => {
                self.kullanicilar.remove(&ad);
                true
            }
            None => false,
        }
    }

    /// Olayları zaman sırasıyla vermek gerekir (site_db öyle döner).
    pub fn isle(&mut self, olay: &HesapOlayi) -> Option<Alarm> {
        let zaman = olay.zaman();
        self.islenen += 1;
        if self.islenen.is_multiple_of(TEMIZLIK_ARALIGI) {
            self.temizle(zaman);
        }
        let yeni_kullanici = !self.kullanicilar.contains_key(olay.kullanici());
        if yeni_kullanici && self.kullanicilar.len() >= MAKS_KULLANICI && !self.yer_ac(olay) {
            self.atlanan += 1;
            return None;
        }

        let a = &self.ayarlar;
        let kullanici = olay.kullanici().to_string();
        let d = self.kullanicilar.entry(kullanici.clone()).or_default();
        d.su_anki = self.su_anki;

        match olay {
            HesapOlayi::Giris { basarili: false, .. } => {
                let giris_penceresi = TimeDelta::minutes(a.giris_penceresi_dk);
                d.basarisiz_girisler.push_back((zaman, d.su_anki));
                while d.basarisiz_girisler.len() > MAKS_BASARISIZ
                    || d.basarisiz_girisler
                        .front()
                        .is_some_and(|(t, _)| zaman - *t > giris_penceresi)
                {
                    d.basarisiz_girisler.pop_front();
                }
            }
            HesapOlayi::Giris { ip, basarili: true, .. } => giris_degerlendir(a, d, zaman, ip),
            HesapOlayi::SifreDegisikligi { ip, .. } => {
                d.son_sifre_degisikligi = Some(zaman);
                d.son_ip = Some(ip.clone());
                d.etken_ekle(zaman, a.puanlar.sifre_degisikligi, format!("şifre değiştirildi ({ip})"));
            }
            HesapOlayi::Islem { sembol, tur, tutar, .. } => islem_degerlendir(a, d, zaman, sembol, tur, *tutar),
        }

        skor_degerlendir(a, d, &kullanici, zaman)
    }
}

fn giris_degerlendir(a: &HesapAyarlari, d: &mut KullaniciDurumu, zaman: Zaman, ip: &str) {
    let giris_penceresi = TimeDelta::minutes(a.giris_penceresi_dk);

    let yakin: Vec<Option<OlayKimligi>> = d
        .basarisiz_girisler
        .iter()
        .filter(|(t, _)| zaman - *t <= giris_penceresi)
        .map(|(_, k)| *k)
        .collect();
    let yakin_basarisiz = yakin.len();
    if yakin_basarisiz >= 3 {
        d.etken_ekle_dayanakli(
            zaman,
            a.puanlar.basarisiz_sonrasi_giris,
            format!("{yakin_basarisiz} başarısız denemenin ardından başarılı giriş"),
            yakin.into_iter().flatten().collect(),
        );
    }

    // İlk görülen IP "yeni" sayılmaz: kullanıcıyı ilk kez görüyoruz, kıyaslayacak bir şey yok.
    if !d.bilinen_ipler.is_empty() && !d.bilinen_ipler.contains(ip) {
        d.etken_ekle(
            zaman,
            a.puanlar.yeni_ip,
            format!("daha önce görülmemiş IP'den giriş ({ip})"),
        );
    }

    let baska_ipden_yakin_giris = d
        .basarili_girisler
        .iter()
        .find(|(t, onceki_ip)| zaman - *t <= giris_penceresi && onceki_ip != ip)
        .map(|(_, onceki_ip)| onceki_ip.clone());
    if let Some(onceki_ip) = baska_ipden_yakin_giris {
        let neden = format!(
            "{} dk içinde farklı IP'lerden giriş ({onceki_ip}, {ip})",
            a.giris_penceresi_dk
        );
        d.etken_ekle(zaman, a.puanlar.eszamanli_ip, neden);
    }

    // Sınır dolunca yeni IP hatırlanmaz (bundan sonraki her farklı IP "yeni" sayılmaya devam eder).
    if d.bilinen_ipler.len() < MAKS_BILINEN_IP {
        d.bilinen_ipler.insert(ip.to_string());
    }
    d.basarili_girisler.push_back((zaman, ip.to_string()));
    while d.basarili_girisler.len() > GIRIS_GECMISI {
        d.basarili_girisler.pop_front();
    }
    d.basarisiz_girisler.clear();
    d.son_ip = Some(ip.to_string());
}

fn islem_degerlendir(a: &HesapAyarlari, d: &mut KullaniciDurumu, zaman: Zaman, sembol: &str, tur: &str, tutar: f64) {
    let medyan = if d.islem_tutarlari.len() >= a.min_gecmis {
        medyan(&d.islem_tutarlari)
    } else {
        None
    };

    if let Some(m) = medyan {
        if tutar >= a.hacim_carpani * m {
            d.etken_ekle(
                zaman,
                a.puanlar.buyuk_islem,
                format!(
                    "olağan dışı işlem: {sembol} {tur} {tutar:.0} TL (medyanın {:.1} katı)",
                    tutar / m
                ),
            );

            if let Some(sifre_zamani) = d.son_sifre_degisikligi {
                let gecen = zaman - sifre_zamani;
                if gecen >= TimeDelta::zero() && gecen <= TimeDelta::minutes(a.sifre_sonrasi_dk) {
                    d.etken_ekle(
                        zaman,
                        a.puanlar.sifre_sonrasi_buyuk_islem,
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

fn skor_degerlendir(a: &HesapAyarlari, d: &mut KullaniciDurumu, kullanici: &str, zaman: Zaman) -> Option<Alarm> {
    let pencere = TimeDelta::minutes(a.pencere_dk);
    d.etkenler.retain(|e| zaman - e.zaman <= pencere);
    let skor: u32 = d.etkenler.iter().map(|e| e.puan).sum();

    if skor < a.esik {
        return None;
    }
    // Aynı risk için tekrar tekrar alarm verme; ama risk belirgin şekilde arttıysa ver.
    if let Some((onceki_zaman, onceki_skor)) = d.son_alarm {
        if zaman - onceki_zaman <= pencere && skor < onceki_skor + a.yukselme {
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
        // Kullanıcı adı giriş formundan gelir (saldırgan seçebilir): kısaltılıp zararsızlaştırılır.
        aciklama: format!(
            "kullanıcı={} skor={skor}: {}",
            guvenli_ozet(kullanici),
            nedenler.join("; ")
        ),
        ek: AlarmEki {
            dayanak: son_kimlikler(d.etkenler.iter().flat_map(|e| e.olaylar.iter().map(|k| Some(*k)))),
            dayanak_toplam: d.etkenler.iter().map(|e| e.olaylar.len() as u64).sum(),
            ..AlarmEki::default()
        },
        kanit: etken_kaniti(a, d, skor),
    })
}

/// Skoru oluşturan etkenler, puanları ve zamanları; eşik ve pencere.
fn etken_kaniti(a: &HesapAyarlari, d: &KullaniciDurumu, skor: u32) -> Vec<String> {
    let mut v = vec![format!(
        "kural: son {} dk'daki etken puanlarının toplamı ≥ {} (şu an {skor})",
        a.pencere_dk, a.esik
    )];
    v.extend(
        d.etkenler
            .iter()
            .map(|e| format!("+{:<3} {}  ({})", e.puan, e.neden, e.zaman.format("%Y-%m-%d %H:%M:%S"))),
    );
    v
}

/// Ortak olay yolu (Faz 4.1): yalnızca site veritabanı olaylarını işler.
impl crate::olay::OlayDedektoru for HesapRiskAnalizcisi {
    fn dedektor_adi(&self) -> &'static str {
        "hesap_riski"
    }

    fn isle_olay(&mut self, olay: &crate::olay::Olay) -> Option<Alarm> {
        match olay {
            crate::olay::Olay::Hesap(h) => self.isle(h),
            _ => None,
        }
    }

    fn isle_kayit(&mut self, kayit: &crate::olay_kaydi::OlayKaydi) -> Option<Alarm> {
        self.su_anki = Some(kayit.kimlik);
        let alarm = self.isle_olay(&kayit.olay());
        self.su_anki = None;
        alarm
    }

    fn acikla_olay(&self, olay: &crate::olay::Olay) -> Vec<String> {
        match olay {
            crate::olay::Olay::Hesap(h) => self.kullanici_acikla(h.kullanici(), h.zaman()),
            _ => vec![String::from(
                "yalnızca site veritabanı olaylarını işler (bkz. --hesap-acikla)",
            )],
        }
    }
}

impl HesapRiskAnalizcisi {
    /// `--hesap-acikla`: bir kullanıcı hakkında bilinenler ve skoru oluşturan etkenler.
    /// `simdi`: pencerenin hesaplanacağı an (genelde son olayın zamanı).
    pub fn kullanici_acikla(&self, kullanici: &str, simdi: Zaman) -> Vec<String> {
        let Some(d) = self.kullanicilar.get(kullanici) else {
            return vec![String::from("bu kullanıcıya ait olay yok")];
        };
        let a = &self.ayarlar;
        let pencere = TimeDelta::minutes(a.pencere_dk);
        let gecerli: Vec<&Etken> = d.etkenler.iter().filter(|e| simdi - e.zaman <= pencere).collect();
        let skor: u32 = gecerli.iter().map(|e| e.puan).sum();
        let mut v = vec![
            format!(
                "skor: {skor} (eşik {}, pencere {} dk, an {})",
                a.esik,
                a.pencere_dk,
                simdi.format("%Y-%m-%d %H:%M:%S")
            ),
            format!(
                "bilinen IP sayısı: {} (en fazla {MAKS_BILINEN_IP} hatırlanır)",
                d.bilinen_ipler.len()
            ),
            format!(
                "işlem geçmişi: {} işlem, medyan tutar {}",
                d.islem_tutarlari.len(),
                medyan(&d.islem_tutarlari).map_or(String::from("-"), |m| format!("{m:.0} TL"))
            ),
        ];
        if let Some((t, s)) = d.son_alarm {
            v.push(format!("son alarm: {} (skor {s})", t.format("%Y-%m-%d %H:%M:%S")));
        }
        if gecerli.is_empty() {
            v.push(String::from("penceredeki etken: yok"));
        } else {
            v.push(String::from("penceredeki etkenler:"));
            v.extend(gecerli.iter().map(|e| {
                format!(
                    "  +{:<3} {}  ({})",
                    e.puan,
                    e.neden,
                    e.zaman.format("%Y-%m-%d %H:%M:%S")
                )
            }));
        }
        v
    }
}

fn medyan(degerler: &VecDeque<f64>) -> Option<f64> {
    let mut sirali: Vec<f64> = degerler.iter().copied().filter(|v| v.is_finite()).collect();
    if sirali.is_empty() {
        return None;
    }
    sirali.sort_by(|a, b| a.total_cmp(b));
    let orta = sirali.len() / 2;
    Some(if sirali.len().is_multiple_of(2) {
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
        HesapOlayi::Giris {
            kullanici: "ayse".into(),
            ip: ip.into(),
            basarili,
            zaman: z(dk),
        }
    }

    fn sifre(ip: &str, dk: i64) -> HesapOlayi {
        HesapOlayi::SifreDegisikligi {
            kullanici: "ayse".into(),
            ip: ip.into(),
            zaman: z(dk),
        }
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

    fn calistir_ayarla(ayarlar: HesapAyarlari, olaylar: &[HesapOlayi]) -> Vec<Alarm> {
        let mut a = HesapRiskAnalizcisi::new(ayarlar);
        olaylar.iter().filter_map(|o| a.isle(o)).collect()
    }

    fn calistir(olaylar: &[HesapOlayi]) -> Vec<Alarm> {
        calistir_ayarla(HesapAyarlari::default(), olaylar)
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

    /// Saldırgan: 3 başarısız + başarılı giriş, şifre değişikliği, büyük satış.
    fn ele_gecirme() -> Vec<HesapOlayi> {
        let mut olaylar = normal_gecmis();
        for dk in 100..103 {
            olaylar.push(giris("203.0.113.77", false, dk));
        }
        olaylar.push(giris("203.0.113.77", true, 103));
        olaylar.push(sifre("203.0.113.77", 104));
        olaylar.push(islem(50_000.0, 106));
        olaylar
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
        // 25 + 15 + 10 + 30 + 40 = 120
        let alarmlar = calistir(&ele_gecirme());
        assert_eq!(alarmlar.len(), 1);
        assert_eq!(alarmlar[0].tur, "hesap_riski");
        assert_eq!(alarmlar[0].ip, "203.0.113.77");
        assert!(alarmlar[0].aciklama.contains("skor=120"));
        assert!(alarmlar[0].aciklama.contains("şifre değişikliğinden 2 dk sonra"));
    }

    #[test]
    fn hesap_alarmi_etkenleri_kanit_olarak_tasir_ve_aciklanir() {
        let mut a = HesapRiskAnalizcisi::new(HesapAyarlari::default());
        let alarmlar: Vec<Alarm> = ele_gecirme().iter().filter_map(|o| a.isle(o)).collect();
        let kanit = alarmlar[0].kanit.join("\n");
        assert!(
            kanit.starts_with("kural: son 60 dk'daki etken puanlarının toplamı ≥ 60 (şu an 120)"),
            "{kanit}"
        );
        assert!(
            kanit.contains("+40  şifre değişikliğinden 2 dk sonra büyük işlem"),
            "{kanit}"
        );

        let aciklama = a.kullanici_acikla("ayse", z(106)).join("\n");
        assert!(aciklama.contains("skor: 120 (eşik 60"), "{aciklama}");
        assert!(aciklama.contains("bilinen IP sayısı: 2"), "{aciklama}");
        assert!(
            aciklama.contains("+15  daha önce görülmemiş IP'den giriş (203.0.113.77)"),
            "{aciklama}"
        );
        assert!(a.kullanici_acikla("yok", z(106))[0].contains("olay yok"));
    }

    #[test]
    fn esik_ayardan_gelir() {
        let ayarlar = HesapAyarlari {
            esik: 200,
            ..Default::default()
        };
        assert!(calistir_ayarla(ayarlar, &ele_gecirme()).is_empty());
    }

    #[test]
    fn puani_sifir_olan_etken_kapali() {
        let mut ayarlar = HesapAyarlari::default();
        ayarlar.puanlar.sifre_sonrasi_buyuk_islem = 0;
        let alarmlar = calistir_ayarla(ayarlar, &ele_gecirme());
        assert!(alarmlar[0].aciklama.contains("skor=80"));
        assert!(!alarmlar[0].aciklama.contains("şifre değişikliğinden"));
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

    fn basarisiz(kullanici: &str, ip: &str, saniye: i64) -> HesapOlayi {
        HesapOlayi::Giris {
            kullanici: kullanici.into(),
            ip: ip.into(),
            basarili: false,
            zaman: z(0) + TimeDelta::seconds(saniye),
        }
    }

    #[test]
    fn uydurma_kullanici_adlari_bellegi_sisirmez() {
        // Credential stuffing: her denemede farklı, var olmayan kullanıcı adı.
        let mut a = HesapRiskAnalizcisi::new(HesapAyarlari::default());
        for i in 0..20_000 {
            a.isle(&basarisiz(&format!("sahte{i}"), "203.0.113.9", i));
        }
        // 20 000 saniye (5.5 saat) yayıldı: pencere (en fazla 60 dk) dışındakiler silinmiş olmalı.
        assert!(
            a.kullanicilar.len() <= 4_000,
            "kullanıcı sayısı: {}",
            a.kullanicilar.len()
        );
    }

    #[test]
    fn kullanici_sayisinin_sert_ust_siniri_var() {
        // Hepsi aynı saniyede: pencere temizliği işe yaramaz, sert sınır devreye girmeli.
        let mut a = HesapRiskAnalizcisi::new(HesapAyarlari::default());
        for i in 0..(MAKS_KULLANICI + 5_000) {
            a.isle(&basarisiz(&format!("sahte{i}"), "203.0.113.9", 0));
        }
        assert!(a.kullanicilar.len() <= MAKS_KULLANICI);
    }

    #[test]
    fn tek_kullaniciya_cok_deneme_sinirli_kalir() {
        let mut a = HesapRiskAnalizcisi::new(HesapAyarlari::default());
        for i in 0..10_000 {
            a.isle(&basarisiz("ayse", "203.0.113.9", i / 100));
        }
        let d = &a.kullanicilar["ayse"];
        assert!(d.basarisiz_girisler.len() <= MAKS_BASARISIZ);
    }

    #[test]
    fn bilinen_ip_kumesi_sinirli() {
        let mut a = HesapRiskAnalizcisi::new(HesapAyarlari::default());
        for i in 0..1_000 {
            let ip = format!("198.51.100.{}", i % 250);
            a.isle(&HesapOlayi::Giris {
                kullanici: "ayse".into(),
                ip: format!("{ip}-{i}"),
                basarili: true,
                zaman: z(i),
            });
        }
        assert!(a.kullanicilar["ayse"].bilinen_ipler.len() <= MAKS_BILINEN_IP);
    }

    #[test]
    fn temizlik_gercek_kullanici_profilini_silmez() {
        let mut a = HesapRiskAnalizcisi::new(HesapAyarlari::default());
        for o in normal_gecmis() {
            a.isle(&o);
        }
        // Çok sonra binlerce sahte deneme: temizlik çalışır ama ayse'nin profili kalmalı.
        for i in 0..5_000 {
            a.isle(&basarisiz(&format!("sahte{i}"), "203.0.113.9", 100_000 + i));
        }
        assert!(a.kullanicilar.contains_key("ayse"));
    }

    #[test]
    fn medyan_hesabi() {
        assert_eq!(medyan(&VecDeque::from(vec![3.0, 1.0, 2.0])), Some(2.0));
        assert_eq!(medyan(&VecDeque::from(vec![4.0, 1.0, 2.0, 3.0])), Some(2.5));
        assert_eq!(medyan(&VecDeque::new()), None);
    }

    /// 8.5: kalıcı kimlikli yolda alarmın dayanağı, etkenleri oluşturan olaylar (başarısız girişler dahil).
    #[test]
    fn hesap_alarmi_dayanak_olaylari_tasir() {
        use crate::olay::{OlayDedektoru, SahipliOlay};
        use crate::olay_kaydi::{KaynakOlayi, Konum, OlayKaydi};
        let mut a = HesapRiskAnalizcisi::new(HesapAyarlari::default());
        let kayitlar: Vec<OlayKaydi> = ele_gecirme()
            .into_iter()
            .enumerate()
            .map(|(i, o)| {
                OlayKaydi::kaynaktan(
                    KaynakOlayi {
                        olay: SahipliOlay::Hesap(o),
                        konum: Konum::db("t", i as i64),
                    },
                    "site_db",
                    "site",
                )
            })
            .collect();
        let alarmlar: Vec<Alarm> = kayitlar.iter().filter_map(|k| a.isle_kayit(k)).collect();
        let ek = &alarmlar[0].ek;
        let kimlikler: Vec<_> = kayitlar.iter().map(|k| k.kimlik).collect();
        assert!(!ek.dayanak.is_empty());
        assert!(ek.dayanak.iter().all(|d| kimlikler.contains(d)));
        // Başarısız girişler de dayanakta (etkenin "başarısızlar sonrası giriş" kanıtı).
        let basarisizlar: Vec<_> = kayitlar
            .iter()
            .filter(|k| k.eylem == "authn_login_fail")
            .map(|k| k.kimlik)
            .collect();
        assert!(!basarisizlar.is_empty() && basarisizlar.iter().all(|b| ek.dayanak.contains(b)));
        assert_eq!(ek.dayanak_toplam, ek.dayanak.len() as u64);
    }
}
