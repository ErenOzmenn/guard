// Hesap tabanlı giriş tespiti (Faz 8.11): aynı uygulamada aynı hesapta, pencere içinde en az N başarısız girişten
// sonra başarılı giriş. Brute force dedektörü IP sayar; bu kural hesabı sayar: dağıtık denemeyi (her deneme başka
// IP'den) de yakalar ve NAT arkasındaki farklı kullanıcıları (aynı IP, farklı hesap) birleştirmez.
//
// Hesap anahtarı (uygulama, kullanıcı): iki bağımsız uygulamanın `admin`'i ayrı hesaptır. Aynı uygulamanın aynı
// girişini iki kaynak görebilir (demo site: site DB ve JSON güvenlik logu). Çift sayılmasın diye başarılı giriş
// yalnızca KENDİ kaynağındaki başarısızlarla değerlendirilir; alarm veren girişin öbür kaynaktaki kopyası susar.
// İki kaynağın uygulama adı aynı olmalı (`kaynaklar.uygulama` ve eşlemedeki `uygulama`).

use super::injection::guvenli_ozet;
use super::{son_kimlikler, zaman_listesi, Alarm, AlarmEki, Seviye};
use crate::ayarlar::HesapGirisAyarlari;
use crate::olay::{Olay, OlayDedektoru};
use crate::olay_kaydi::{OlayKaydi, OlayKimligi};
use chrono::{DateTime, FixedOffset, TimeDelta};
use std::collections::{HashMap, VecDeque};

/// Hesap başına tutulan en fazla başarısız giriş (eşiğin üst sınırı da budur).
pub const MAKS_BASARISIZ: usize = 100;
/// Bellekte tutulan en fazla hesap. Kullanıcı adı saldırganın yazdığı bir metin olabilir: sert üst sınır.
const MAKS_HESAP: usize = 50_000;
/// Bu kadar olayda bir, penceresi dolmuş hesaplar silinir.
const TEMIZLIK_ARALIGI: u64 = 1_000;

/// İki kaynağın aynı giriş için yazdığı zamanlar en çok bu kadar ayrılır (site veritabanı saniyeye yuvarlar).
const KOPYA_FARKI: TimeDelta = TimeDelta::seconds(2);

type Zaman = DateTime<FixedOffset>;

struct Basarisiz {
    zaman: Zaman,
    kaynak: String,
    ip: Option<String>,
    kimlik: OlayKimligi,
}

/// Alarm veren başarılı giriş.
struct SonAlarm {
    zaman: Zaman,
    kaynak: String,
    ip: Option<String>,
}

pub struct HesapGirisDedektoru {
    ayarlar: HesapGirisAyarlari,
    /// (uygulama, kullanıcı) → pencere içindeki başarısız girişler (eskiden yeniye).
    hesaplar: HashMap<(String, String), VecDeque<Basarisiz>>,
    son_alarmlar: HashMap<(String, String), SonAlarm>,
    sayac: u64,
}

impl HesapGirisDedektoru {
    pub fn new(ayarlar: HesapGirisAyarlari) -> Self {
        HesapGirisDedektoru {
            ayarlar,
            hesaplar: HashMap::new(),
            son_alarmlar: HashMap::new(),
            sayac: 0,
        }
    }

    fn pencere(&self) -> TimeDelta {
        TimeDelta::minutes(self.ayarlar.pencere_dk)
    }

    fn temizle(&mut self, simdi: Zaman) {
        let sinir = simdi - self.pencere();
        self.hesaplar
            .retain(|_, liste| liste.back().is_some_and(|b| b.zaman >= sinir));
        self.son_alarmlar.retain(|_, a| a.zaman >= sinir);
    }

    fn degerlendir(&mut self, k: &OlayKaydi) -> Option<Alarm> {
        let basarisiz = match k.eylem {
            "authn_login_fail" => true,
            "authn_login_success" => false,
            _ => return None,
        };
        let kullanici = k.kullanici.as_deref().filter(|u| !u.is_empty())?;
        self.sayac += 1;
        if self.sayac.is_multiple_of(TEMIZLIK_ARALIGI) {
            self.temizle(k.zaman);
        }
        let anahtar = (k.uygulama.clone(), kullanici.to_string());
        let sinir = k.zaman - self.pencere();

        if basarisiz {
            if !self.hesaplar.contains_key(&anahtar) && self.hesaplar.len() >= MAKS_HESAP {
                self.temizle(k.zaman);
                if self.hesaplar.len() >= MAKS_HESAP {
                    return None;
                }
            }
            let liste = self.hesaplar.entry(anahtar).or_default();
            liste.push_back(Basarisiz {
                zaman: k.zaman,
                kaynak: k.kaynak.clone(),
                ip: k.kaynak_ip.clone(),
                kimlik: k.kimlik,
            });
            while liste.len() > MAKS_BASARISIZ {
                liste.pop_front();
            }
            return None;
        }

        // Başarılı giriş: penceredeki, AYNI kaynaktan gelen başarısızlar sayılır. Sonuç ne olursa olsun bu
        // kaynağın listesi sıfırlanır (başarılı giriş seriyi bitirir; ikinci başarı ikinci alarm vermez).
        let liste = self.hesaplar.get_mut(&anahtar)?;
        let (bu_kaynak, diger): (VecDeque<Basarisiz>, VecDeque<Basarisiz>) =
            liste.drain(..).partition(|b| b.kaynak == k.kaynak);
        *liste = diger;
        if liste.is_empty() {
            self.hesaplar.remove(&anahtar);
        }
        let seri: Vec<Basarisiz> = bu_kaynak
            .into_iter()
            .filter(|b| b.zaman >= sinir && b.zaman <= k.zaman)
            .collect();
        if seri.len() < self.ayarlar.esik {
            return None;
        }
        let anahtar = (k.uygulama.clone(), kullanici.to_string());
        if self
            .son_alarmlar
            .get(&anahtar)
            .is_some_and(|a| a.kaynak != k.kaynak && a.ip == k.kaynak_ip && (a.zaman - k.zaman).abs() <= KOPYA_FARKI)
        {
            return None;
        }
        self.son_alarmlar.insert(
            anahtar,
            SonAlarm {
                zaman: k.zaman,
                kaynak: k.kaynak.clone(),
                ip: k.kaynak_ip.clone(),
            },
        );
        Some(self.alarm(k, kullanici, &seri))
    }

    fn alarm(&self, k: &OlayKaydi, kullanici: &str, seri: &[Basarisiz]) -> Alarm {
        let hesap_adi = format!("{}/{}", k.uygulama, guvenli_ozet(kullanici));
        let mut ipler: Vec<&str> = Vec::new();
        for ip in seri.iter().filter_map(|b| b.ip.as_deref()) {
            if !ipler.contains(&ip) {
                ipler.push(ip);
            }
        }
        let ip_ozeti: Vec<String> = ipler.iter().take(10).map(|ip| guvenli_ozet(ip)).collect();
        Alarm {
            tur: "hesap_giris",
            ip: k.kaynak_ip.clone().unwrap_or_else(|| String::from("-")),
            zaman: k.zaman,
            aciklama: format!(
                "{hesap_adi}: {} başarısız girişten sonra başarılı giriş ({} dk içinde)",
                seri.len(),
                self.ayarlar.pencere_dk
            ),
            kanit: vec![
                format!(
                    "{} başarısız giriş, {} dk pencere içinde (eşik {}), ardından başarılı giriş",
                    seri.len(),
                    self.ayarlar.pencere_dk,
                    self.ayarlar.esik
                ),
                format!("hesap: {hesap_adi} (anahtar uygulama + kullanıcı)"),
                format!(
                    "başarısız giriş zamanları: {}",
                    zaman_listesi(seri.iter().map(|b| &b.zaman))
                ),
                format!(
                    "başarısız girişlerin kaynakları ({} farklı IP): {}",
                    ipler.len(),
                    ip_ozeti.join(", ")
                ),
            ],
            ek: AlarmEki {
                seviye: Some(Seviye::Yuksek),
                kural: Some(String::from("guard:hesap_giris")),
                teknik: Some(String::from("T1110")),
                hesap: Some((k.uygulama.clone(), kullanici.to_string())),
                dayanak: son_kimlikler(seri.iter().map(|b| Some(b.kimlik))),
                dayanak_toplam: seri.len() as u64 + 1,
                ..AlarmEki::default()
            },
        }
    }
}

impl OlayDedektoru for HesapGirisDedektoru {
    fn dedektor_adi(&self) -> &'static str {
        "hesap_giris"
    }

    /// Kalıcı kimliği olmayan yol (testler, `--acikla`): bu kural yalnızca ortak olay kaydıyla çalışır.
    fn isle_olay(&mut self, _olay: &Olay) -> Option<Alarm> {
        None
    }

    fn isle_kayit(&mut self, kayit: &OlayKaydi) -> Option<Alarm> {
        self.degerlendir(kayit)
    }
}

#[cfg(test)]
mod testler {
    use super::*;
    use crate::olay_kaydi::{Kategori, Konum, OlayGovdesi, Sonuc};
    use chrono::TimeZone;

    fn z(saniye: i64) -> Zaman {
        FixedOffset::east_opt(3 * 3600)
            .unwrap()
            .with_ymd_and_hms(2026, 12, 11, 10, 0, 0)
            .unwrap()
            + TimeDelta::seconds(saniye)
    }

    /// `json:<uygulama>` kaynağından giriş olayı; `sira` kimliği (konumu) farklılaştırır.
    fn giris(uygulama: &str, kullanici: &str, ip: &str, basarili: bool, saniye: i64, sira: u64) -> OlayKaydi {
        let kaynak = format!("json:{uygulama}");
        OlayKaydi {
            kimlik: OlayKimligi::hesapla(&kaynak, &Konum::satir(sira), &z(saniye)),
            kaynak,
            uygulama: uygulama.to_string(),
            zaman: z(saniye),
            kategori: Kategori::KimlikDogrulama,
            eylem: if basarili {
                "authn_login_success"
            } else {
                "authn_login_fail"
            },
            sonuc: if basarili { Sonuc::Basarili } else { Sonuc::Basarisiz },
            kaynak_ip: Some(ip.to_string()),
            kullanici: Some(kullanici.to_string()),
            makine: None,
            govde: OlayGovdesi::Json(crate::olay_kaydi::JsonGovde {
                zaman: z(saniye),
                alanlar: Default::default(),
            }),
        }
    }

    fn ayar() -> HesapGirisAyarlari {
        HesapGirisAyarlari {
            aktif: true,
            esik: 5,
            pencere_dk: 15,
        }
    }

    fn calistir(olaylar: &[OlayKaydi]) -> Vec<Alarm> {
        let mut d = HesapGirisDedektoru::new(ayar());
        olaylar.iter().filter_map(|o| d.isle_kayit(o)).collect()
    }

    /// N başarısız (farklı IP'lerden: dağıtık deneme), ardından başarılı.
    fn senaryo(uygulama: &str, n: u64, basari_sn: i64) -> Vec<OlayKaydi> {
        let ipler = [
            "203.0.113.10",
            "203.0.113.11",
            "198.51.100.12",
            "198.51.100.13",
            "192.0.2.14",
            "192.0.2.15",
        ];
        let mut v: Vec<OlayKaydi> = (0..n)
            .map(|i| {
                giris(
                    uygulama,
                    "admin",
                    ipler[i as usize % ipler.len()],
                    false,
                    i as i64 * 10,
                    i,
                )
            })
            .collect();
        v.push(giris(uygulama, "admin", "203.0.113.99", true, basari_sn, 1000));
        v
    }

    /// Kabul 2: eşik kadar başarısızdan sonra başarılı giriş TAM BİR alarm; dayanak başarısızlar.
    #[test]
    fn esik_kadar_basarisizdan_sonra_basari_tek_alarm() {
        let mut olaylar = senaryo("bir", 5, 120);
        // Başarıdan sonra ikinci başarılı giriş ikinci alarm üretmez (liste sıfırlandı).
        olaylar.push(giris("bir", "admin", "203.0.113.99", true, 130, 1001));
        let a = calistir(&olaylar);
        assert_eq!(a.len(), 1, "{:?}", a.iter().map(|a| &a.aciklama).collect::<Vec<_>>());
        let a = &a[0];
        assert_eq!(a.tur, "hesap_giris");
        assert_eq!(a.ip, "203.0.113.99");
        assert_eq!(a.ek.hesap, Some(("bir".to_string(), "admin".to_string())));
        assert_eq!(a.ek.teknik.as_deref(), Some("T1110"));
        assert_eq!(a.ek.dayanak, olaylar[..5].iter().map(|o| o.kimlik).collect::<Vec<_>>());
        assert_eq!(a.ek.dayanak_toplam, 6, "5 başarısız + başarılı giriş");
        assert!(a.kanit.iter().any(|k| k.contains("5 başarısız")), "{:?}", a.kanit);
    }

    #[test]
    fn esik_altinda_alarm_yok() {
        assert!(calistir(&senaryo("bir", 4, 120)).is_empty());
    }

    #[test]
    fn basari_baska_hesapta_alarm_yok() {
        let mut olaylar = senaryo("bir", 5, 120);
        olaylar.pop();
        olaylar.push(giris("bir", "ayse", "203.0.113.99", true, 120, 1000));
        assert!(calistir(&olaylar).is_empty());
    }

    /// Kabul 7: birinci uygulamadaki başarısızlar ile ikincideki başarılı giriş birleşmez.
    #[test]
    fn basari_baska_uygulamada_alarm_yok() {
        let mut olaylar = senaryo("bir", 5, 120);
        olaylar.pop();
        olaylar.push(giris("iki", "admin", "203.0.113.99", true, 120, 1000));
        assert!(calistir(&olaylar).is_empty());
    }

    #[test]
    fn pencere_disindaki_basarisizlar_sayilmaz() {
        // 5 başarısız 0-40. saniyede; pencere 15 dk; başarı 16. dakikada: hepsi düşmüş.
        assert!(calistir(&senaryo("bir", 5, 16 * 60)).is_empty());
        // Sınırın içi: başarı 14. dakikada → alarm.
        assert_eq!(calistir(&senaryo("bir", 5, 14 * 60)).len(), 1);
    }

    /// Kabul 8 (NAT): aynı IP'den farklı hesapların başarısızları tek hesapta toplanmaz.
    #[test]
    fn ayni_ipden_farkli_hesaplar_birlesmez() {
        let ip = "203.0.113.50";
        let mut olaylar: Vec<OlayKaydi> = ["ali", "ayse", "can", "deniz", "ece"]
            .iter()
            .enumerate()
            .map(|(i, ad)| giris("bir", ad, ip, false, i as i64, i as u64))
            .collect();
        olaylar.push(giris("bir", "ali", ip, true, 60, 100));
        assert!(calistir(&olaylar).is_empty());
    }

    /// Aynı giriş iki kaynaktan gelirse (site DB + JSON log) başarısızlar iki kat sayılmaz.
    #[test]
    fn baska_kaynagin_kopyasi_cift_sayilmaz() {
        let mut olaylar = Vec::new();
        for i in 0..3u64 {
            olaylar.push(giris("bir", "admin", "203.0.113.10", false, i as i64, i));
            let mut kopya = giris("bir", "admin", "203.0.113.10", false, i as i64, i);
            kopya.kaynak = String::from("site_db");
            kopya.kimlik = OlayKimligi::hesapla("site_db", &Konum::db("giris_denemeleri", i as i64), &z(i as i64));
            olaylar.push(kopya);
        }
        olaylar.push(giris("bir", "admin", "203.0.113.10", true, 60, 100));
        assert!(calistir(&olaylar).is_empty(), "3 gerçek başarısız, eşik 5");
    }

    fn site_kopyasi(o: &OlayKaydi) -> OlayKaydi {
        let mut k = o.clone();
        k.kaynak = String::from("site_db");
        k.kimlik = OlayKimligi::hesapla("site_db", &Konum::db("giris_denemeleri", 7), &o.zaman);
        // Site veritabanı saniyenin kesirini yazmaz.
        k.zaman -= TimeDelta::milliseconds(700);
        k
    }

    /// Aynı girişi iki kaynak görünce tek alarm; hangisinin önce geldiği fark etmez.
    #[test]
    fn iki_kaynagin_gordugu_giris_tek_alarm() {
        let json = senaryo("bir", 5, 120);
        let site: Vec<OlayKaydi> = json.iter().map(site_kopyasi).collect();
        for sira in [[&json, &site], [&site, &json]] {
            let olaylar: Vec<OlayKaydi> = sira.into_iter().flatten().cloned().collect();
            assert_eq!(calistir(&olaylar).len(), 1);
        }
    }

    /// Kopya sayılmaz: başka IP, zaman farkı, aynı kaynaktan ikinci saldırı.
    #[test]
    fn ayri_girisler_kopya_sayilmaz() {
        let json = senaryo("bir", 5, 120);
        let site: Vec<OlayKaydi> = json.iter().map(site_kopyasi).collect();
        let mut baska_ip = site.clone();
        baska_ip[5].kaynak_ip = Some(String::from("203.0.113.98"));
        let mut gec = site.clone();
        gec[5].zaman += TimeDelta::seconds(10);
        let mut ayni_kaynak = json.clone();
        ayni_kaynak[5].zaman += TimeDelta::seconds(1);
        for ikinci in [baska_ip, gec, ayni_kaynak] {
            assert_eq!(calistir(&[json.clone(), ikinci].concat()).len(), 2);
        }
    }

    #[test]
    fn hesap_ve_basarisiz_sayisi_sinirli() {
        let mut d = HesapGirisDedektoru::new(ayar());
        for i in 0..(MAKS_HESAP as u64 + 10) {
            d.isle_kayit(&giris("bir", &format!("u{i}"), "203.0.113.1", false, 0, i));
        }
        assert!(d.hesaplar.len() <= MAKS_HESAP);
        let mut d = HesapGirisDedektoru::new(ayar());
        for i in 0..(MAKS_BASARISIZ as u64 * 3) {
            d.isle_kayit(&giris("bir", "admin", "203.0.113.1", false, 0, i));
        }
        assert_eq!(d.hesaplar.values().next().map(|l| l.len()), Some(MAKS_BASARISIZ));
    }
}
