// Kaynak sağlığı (Faz 8.13): her kaynak için son olay, son başarılı okuma, son hata (yalnızca tür ve zaman,
// içerik yok), olay/sn ve ayrıştırma hatası. İki ayrı uyarı:
// - "kaynak okunamıyor": dosya yok, izin yok, okuma hatası;
// - "beklenen sürede olay yok": kaynak okunuyor ama eşik (kaynak başına ayar) boyunca olay gelmedi.
// Uyarı alarm olarak bir kez verilir (tür `kaynak_sagligi`); kaynak düzelince kapanır ve sonra yeniden
// verilebilir. Panel `ozet()`i gösterir.

use crate::detectors::{Alarm, AlarmEki, Seviye};
use chrono::{DateTime, FixedOffset, Local, TimeDelta};
use std::collections::{BTreeMap, VecDeque};
use std::sync::Mutex;

/// Olay/sn bu kadar saniyelik pencereden hesaplanır.
const HIZ_PENCERESI_SN: i64 = 60;
/// Hız penceresinde tutulan en fazla zaman damgası (bellek sınırı; aşılırsa hız "en az" değerdir).
const MAKS_HIZ_ORNEGI: usize = 100_000;

type Zaman = DateTime<FixedOffset>;

#[derive(Debug, Default)]
struct Durum {
    son_olay: Option<Zaman>,
    son_okuma: Option<Zaman>,
    /// Son hata: (tür, zaman). Okuma düzelince silinmez (geçmiş bilgi), `okunamiyor` kapanır.
    son_hata: Option<(String, Zaman)>,
    okunamiyor: bool,
    ayristirma_hatasi: u64,
    olaylar: VecDeque<Zaman>,
    /// Sessizlik ölçümünün başlangıcı (kaynak ilk görüldüğünde).
    ilk_gorulme: Option<Zaman>,
    okunamiyor_uyarildi: bool,
    sessiz_uyarildi: bool,
    /// Beklenen en uzun sessizlik (kaynak başına ayar); `None`: sessizlik denetlenmez.
    sessizlik: Option<TimeDelta>,
}

/// Panelde ve `/api/durum`da gösterilen özet.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct KaynakOzeti {
    pub ad: String,
    /// "sağlıklı", "sessiz" ya da "okunamıyor".
    pub durum: &'static str,
    pub son_olay: Option<String>,
    pub son_okuma: Option<String>,
    pub son_hata: Option<String>,
    pub son_hata_zamani: Option<String>,
    pub olay_sn: f64,
    pub ayristirma_hatasi: u64,
}

#[derive(Debug, Default)]
pub struct KaynakSagligi {
    kaynaklar: Mutex<BTreeMap<String, Durum>>,
}

impl KaynakSagligi {
    fn guncelle(&self, ad: &str, simdi: Zaman, f: impl FnOnce(&mut Durum)) {
        if let Ok(mut k) = self.kaynaklar.lock() {
            let d = k.entry(ad.to_string()).or_default();
            d.ilk_gorulme.get_or_insert(simdi);
            f(d);
        }
    }

    /// Kaynağı izlemeye alır (henüz olay yokken sessizlik buradan ölçülür). `sessizlik`: beklenen en uzun sessizlik.
    pub fn kaydet(&self, ad: &str, sessizlik: Option<TimeDelta>) {
        self.kaydet_zamanli(ad, sessizlik, simdi());
    }

    pub fn kaydet_zamanli(&self, ad: &str, sessizlik: Option<TimeDelta>, simdi: Zaman) {
        self.guncelle(ad, simdi, |d| d.sessizlik = sessizlik);
    }

    pub fn olay(&self, ad: &str) {
        self.olay_zamanli(ad, simdi());
    }

    pub fn olay_zamanli(&self, ad: &str, simdi: Zaman) {
        self.guncelle(ad, simdi, |d| {
            d.son_olay = Some(simdi);
            d.sessiz_uyarildi = false;
            d.olaylar.push_back(simdi);
            let sinir = simdi - TimeDelta::seconds(HIZ_PENCERESI_SN);
            while d.olaylar.front().is_some_and(|z| *z < sinir) || d.olaylar.len() > MAKS_HIZ_ORNEGI {
                d.olaylar.pop_front();
            }
        });
    }

    /// Başarılı okuma (veri geldi). Okunamıyor durumunu KAPATMAZ: izni kaldırılmış dosya açık tanıtıcıdan okunmaya
    /// devam edebilir; durum yalnızca erişim kontrolü (`erisim_tamam`) başarılı olunca kapanır.
    pub fn okundu(&self, ad: &str) {
        let simdi = simdi();
        self.guncelle(ad, simdi, |d| d.son_okuma = Some(simdi));
    }

    /// Erişim kontrolü başarılı (dosya var ve açılabiliyor ya da kaynak okunabildi): okunamıyor durumu kapanır.
    pub fn erisim_tamam(&self, ad: &str) {
        self.erisim_tamam_zamanli(ad, simdi());
    }

    pub fn erisim_tamam_zamanli(&self, ad: &str, simdi: Zaman) {
        self.guncelle(ad, simdi, |d| {
            d.son_okuma = Some(simdi);
            d.okunamiyor = false;
            d.okunamiyor_uyarildi = false;
        });
    }

    /// Aynı erişim hatası sürdükçe her denemede yeniden uyarmamak için.
    pub fn okunamiyor(&self, ad: &str) -> bool {
        self.kaynaklar
            .lock()
            .is_ok_and(|k| k.get(ad).is_some_and(|d| d.okunamiyor))
    }

    /// Ayarlardan kapatılan kaynağın bekleyen uyarısı da kalkar.
    pub fn kaldir(&self, ad: &str) {
        if let Ok(mut k) = self.kaynaklar.lock() {
            k.remove(ad);
        }
    }

    /// Okuma hatası. `tur`: hatanın türü (ör. `io::ErrorKind` adı); hata metni ya da içerik DEĞİL.
    pub fn hata(&self, ad: &str, tur: &str) {
        self.hata_zamanli(ad, tur, simdi());
    }

    pub fn hata_zamanli(&self, ad: &str, tur: &str, simdi: Zaman) {
        self.guncelle(ad, simdi, |d| {
            d.son_hata = Some((tur.chars().take(64).collect(), simdi));
            d.okunamiyor = true;
        });
    }

    pub fn ayristirma_hatasi(&self, ad: &str) {
        self.guncelle(ad, simdi(), |d| d.ayristirma_hatasi += 1);
    }

    /// Yeni açılan uyarılar (her uyarı bir kez; kaynak düzelince kapanır).
    pub fn denetle(&self, simdi: Zaman) -> Vec<Alarm> {
        let mut alarmlar = Vec::new();
        let Ok(mut k) = self.kaynaklar.lock() else {
            return alarmlar;
        };
        for (ad, d) in k.iter_mut() {
            if d.okunamiyor {
                if !d.okunamiyor_uyarildi {
                    d.okunamiyor_uyarildi = true;
                    let tur = d.son_hata.as_ref().map_or("bilinmiyor", |h| h.0.as_str());
                    alarmlar.push(alarm(
                        simdi,
                        "okunamiyor",
                        format!("{ad}: kaynak okunamıyor ({tur})"),
                        vec![
                            format!("son hata: {tur}"),
                            String::from("okuma düzelince uyarı kapanır"),
                        ],
                    ));
                }
                // Okunamayan kaynağın sessizliği ayrıca uyarılmaz (neden zaten belli).
                continue;
            }
            let Some(esik) = d.sessizlik else { continue };
            let Some(bas) = d.son_olay.or(d.ilk_gorulme) else {
                continue;
            };
            if simdi - bas > esik && !d.sessiz_uyarildi {
                d.sessiz_uyarildi = true;
                let dk = (simdi - bas).num_minutes();
                alarmlar.push(alarm(
                    simdi,
                    "sessiz",
                    format!(
                        "{ad}: {dk} dakikadır olay yok (beklenen en çok {} dk)",
                        esik.num_minutes()
                    ),
                    vec![
                        format!(
                            "son olay: {}",
                            d.son_olay
                                .map_or(String::from("hiç yok"), |z| z.format("%Y-%m-%d %H:%M:%S").to_string())
                        ),
                        String::from("kaynak okunabiliyor; yeni olay gelince uyarı kapanır"),
                    ],
                ));
            }
        }
        alarmlar
    }

    pub fn ozet(&self, simdi: Zaman) -> Vec<KaynakOzeti> {
        let Ok(k) = self.kaynaklar.lock() else {
            return Vec::new();
        };
        let z = |t: &Option<Zaman>| t.map(|t| t.format("%Y-%m-%d %H:%M:%S").to_string());
        k.iter()
            .map(|(ad, d)| {
                let sinir = simdi - TimeDelta::seconds(HIZ_PENCERESI_SN);
                let son_dk = d.olaylar.iter().filter(|t| **t >= sinir).count();
                let sessiz = d
                    .sessizlik
                    .zip(d.son_olay.or(d.ilk_gorulme))
                    .is_some_and(|(e, b)| simdi - b > e);
                KaynakOzeti {
                    ad: ad.clone(),
                    durum: if d.okunamiyor {
                        "okunamıyor"
                    } else if sessiz {
                        "sessiz"
                    } else {
                        "sağlıklı"
                    },
                    son_olay: z(&d.son_olay),
                    son_okuma: z(&d.son_okuma),
                    son_hata: d.son_hata.as_ref().map(|h| h.0.clone()),
                    son_hata_zamani: z(&d.son_hata.as_ref().map(|h| h.1)),
                    olay_sn: son_dk as f64 / HIZ_PENCERESI_SN as f64,
                    ayristirma_hatasi: d.ayristirma_hatasi,
                }
            })
            .collect()
    }
}

fn simdi() -> Zaman {
    Local::now().fixed_offset()
}

fn alarm(zaman: Zaman, alt: &str, aciklama: String, kanit: Vec<String>) -> Alarm {
    Alarm {
        tur: "kaynak_sagligi",
        ip: String::from("-"),
        zaman,
        aciklama,
        kanit,
        ek: AlarmEki {
            seviye: Some(Seviye::Orta),
            kural: Some(format!("guard:kaynak_sagligi:{alt}")),
            ..AlarmEki::default()
        },
    }
}

#[cfg(test)]
mod testler {
    use super::*;

    fn z(dk: i64) -> Zaman {
        DateTime::parse_from_rfc3339("2026-12-11T12:00:00+03:00").unwrap() + TimeDelta::minutes(dk)
    }

    fn on_dk() -> Option<TimeDelta> {
        Some(TimeDelta::minutes(10))
    }

    /// Kabul: sessiz kaynak ile okunamayan kaynak FARKLI uyarı verir; her uyarı bir kez.
    #[test]
    fn sessiz_ve_okunamayan_farkli_uyari() {
        let s = KaynakSagligi::default();
        s.kaydet_zamanli("sessiz", on_dk(), z(0));
        s.kaydet_zamanli("bozuk", on_dk(), z(0));
        s.olay_zamanli("sessiz", z(0));
        s.olay_zamanli("bozuk", z(0));
        s.hata_zamanli("bozuk", "NotFound", z(1));
        let a = s.denetle(z(11));
        let kurallar: Vec<_> = a.iter().map(|a| a.ek.kural.clone().unwrap()).collect();
        assert_eq!(
            kurallar,
            ["guard:kaynak_sagligi:okunamiyor", "guard:kaynak_sagligi:sessiz"]
        );
        assert!(
            a[0].aciklama.contains("bozuk: kaynak okunamıyor (NotFound)"),
            "{}",
            a[0].aciklama
        );
        assert!(
            a[1].aciklama.contains("sessiz: 11 dakikadır olay yok"),
            "{}",
            a[1].aciklama
        );
        assert!(a
            .iter()
            .all(|a| a.tur == "kaynak_sagligi" && a.ek.seviye == Some(Seviye::Orta)));
        assert!(s.denetle(z(12)).is_empty(), "aynı uyarı tekrar verilmez");
        let ozet = s.ozet(z(12));
        assert_eq!(
            ozet.iter().map(|o| o.durum).collect::<Vec<_>>(),
            ["okunamıyor", "sessiz"]
        );
    }

    /// Kaynak düzelince uyarı kapanır; sonra yeniden bozulursa yeniden uyarılır.
    #[test]
    fn duzelince_kapanir_ve_yeniden_acilabilir() {
        let s = KaynakSagligi::default();
        s.kaydet_zamanli("log", on_dk(), z(0));
        s.hata_zamanli("log", "PermissionDenied", z(0));
        // Veri okunması okunamıyor durumunu kapatmaz (açık tanıtıcı); erişim kontrolü kapatır.
        s.okundu("log");
        assert_eq!(s.ozet(z(0))[0].durum, "okunamıyor");
        assert_eq!(s.denetle(z(0)).len(), 1);
        s.erisim_tamam_zamanli("log", z(1));
        s.olay_zamanli("log", z(1));
        assert!(s.denetle(z(2)).is_empty());
        assert_eq!(s.ozet(z(2))[0].durum, "sağlıklı");
        assert_eq!(
            s.ozet(z(2))[0].son_hata.as_deref(),
            Some("PermissionDenied"),
            "geçmiş hata görünür"
        );
        s.hata_zamanli("log", "NotFound", z(3));
        assert_eq!(s.denetle(z(3)).len(), 1, "yeniden bozulunca yeniden uyarı");
        // Sessizlik: olay gelince kapanır, yeniden sessizleşince yeniden uyarılır.
        s.erisim_tamam_zamanli("log", z(4));
        assert_eq!(s.denetle(z(12)).len(), 1);
        s.olay_zamanli("log", z(13));
        assert!(s.denetle(z(14)).is_empty());
        assert_eq!(s.denetle(z(24)).len(), 1);
    }

    /// Eşiği olmayan kaynak sessizlikten uyarı vermez; hiç olay gelmemiş kaynak ilk görülmeden ölçülür.
    #[test]
    fn esiksiz_kaynak_ve_hic_olay_gelmeyen() {
        let s = KaynakSagligi::default();
        s.kaydet_zamanli("esiksiz", None, z(0));
        assert!(s.denetle(z(60)).is_empty());
        s.kaydet_zamanli("yeni", on_dk(), z(0));
        assert_eq!(s.denetle(z(11)).len(), 1, "hiç olay gelmeyen kaynak da sessiz");
        s.olay_zamanli("hizli", z(0));
        s.olay_zamanli("hizli", z(0));
        let o = s.ozet(z(0));
        assert_eq!(o.iter().find(|k| k.ad == "hizli").unwrap().olay_sn, 2.0 / 60.0);
    }
}
