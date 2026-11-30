//! IDOR / ID tarama dedektörü.
//!
//! Saldırgan kendi hesabıyla giriş yapıp `/islemler?id=1`, `2`, `3`... diye başkalarının kayıtlarını
//! dener (Insecure Direct Object Reference). Belirtiler, aynı kaynakta (oturum özeti varsa oturum, yoksa
//! IP ya da IPv6 /64) kısa sürede:
//! - çok sayıda FARKLI ID (normal kullanıcı kendi birkaç kaydına bakar), VE
//! - ya yüksek 401/403/404 oranı (sunucu reddediyor: başkasının kaydı),
//! - ya da büyük ölçüde ardışık ID'ler (sunucu reddetmese bile: site gerçekten IDOR'a açıksa cevaplar 200
//!   döner ve hata oranı düşüktür; en tehlikeli durum budur).
//!
//! Bütün yapılar sınırlıdır.

use super::injection::{guvenli_ozet, url_coz};
use super::{ip_anahtari, son_kimlikler, Alarm, AlarmEki, Dedektor};
use crate::ayarlar::IdTaramaAyarlari;
use crate::olay_kaydi::OlayKimligi;
use crate::parser::LogKaydi;
use chrono::{DateTime, FixedOffset, TimeDelta};
use std::collections::{BTreeSet, HashMap, VecDeque};

type Zaman = DateTime<FixedOffset>;

/// Kaynak başına penceredeki en fazla istek (bellek sınırı). Farklı ID sayısı bunu aşamaz; bu yüzden
/// `esik_farkli_id` ayarının üst sınırı da budur (`Ayarlar::dogrula`, panel formu `/api/ayar-sinirlari`).
pub const MAKS_ISTEK: usize = 512;
/// İzlenen en fazla kaynak.
const MAKS_KAYNAK: usize = 50_000;
const TEMIZLIK_ARALIGI: u64 = 1_000;

struct IdIstegi {
    zaman: Zaman,
    /// Sorgusuz yol + parametre adı (farklı uç noktalardaki aynı sayı ayrı sayılır).
    uc: String,
    id: u64,
    hata: bool,
    /// Kalıcı olay kimliği (8.5; konumsuz yolda yok).
    kimlik: Option<OlayKimligi>,
}

#[derive(Default)]
struct KaynakDurumu {
    istekler: VecDeque<IdIstegi>,
    son_alarm: Option<Zaman>,
}

pub struct IdTaramaDedektoru {
    a: IdTaramaAyarlari,
    /// İşlenmekte olan olayın kalıcı kimliği (`isle_kimlikli` süresince).
    su_anki: Option<OlayKimligi>,
    kaynaklar: HashMap<String, KaynakDurumu>,
    islenen: u64,
}

/// Pencere özeti: kuralın baktığı sayılar.
struct Ozet {
    istek: usize,
    farkli: usize,
    hata_orani: f64,
    sirali_oran: f64,
    en_kucuk: u64,
    en_buyuk: u64,
    uc: String,
}

impl IdTaramaDedektoru {
    pub fn new(a: IdTaramaAyarlari) -> Self {
        IdTaramaDedektoru {
            a,
            su_anki: None,
            kaynaklar: HashMap::new(),
            islenen: 0,
        }
    }

    /// İstekteki sayısal ID parametresi: (uç nokta, id).
    fn id_bul(&self, yol: &str) -> Option<(String, u64)> {
        let (yol, sorgu) = yol.split_once('?')?;
        for parca in sorgu.split('&') {
            let (ad, deger) = parca.split_once('=')?;
            if self.a.param_adlari.iter().any(|p| p == ad) {
                let deger = url_coz(deger);
                if !deger.is_empty() && deger.len() <= 18 && deger.chars().all(|c| c.is_ascii_digit()) {
                    let id = deger.parse().ok()?;
                    return Some((format!("{}?{ad}=", url_coz(yol).to_lowercase()), id));
                }
            }
        }
        None
    }

    fn kaynak(k: &LogKaydi) -> String {
        match &k.oturum {
            Some(o) => format!("oturum {o}"),
            None => ip_anahtari(&k.ip),
        }
    }

    fn ozetle(q: &VecDeque<IdIstegi>) -> Option<Ozet> {
        // En çok istek alan uç nokta üzerinden değerlendir.
        let mut uclar: HashMap<&str, usize> = HashMap::new();
        for i in q {
            *uclar.entry(i.uc.as_str()).or_insert(0) += 1;
        }
        let uc = uclar
            .into_iter()
            .max_by(|x, y| x.1.cmp(&y.1).then_with(|| y.0.cmp(x.0)))?
            .0
            .to_string();
        let ilgili: Vec<&IdIstegi> = q.iter().filter(|i| i.uc == uc).collect();
        let idler: BTreeSet<u64> = ilgili.iter().map(|i| i.id).collect();
        let hata = ilgili.iter().filter(|i| i.hata).count();
        let sirali: Vec<u64> = idler.iter().copied().collect();
        let ardisik = sirali.windows(2).filter(|w| w[1] == w[0] + 1).count();
        Some(Ozet {
            istek: ilgili.len(),
            farkli: idler.len(),
            hata_orani: hata as f64 / ilgili.len().max(1) as f64,
            sirali_oran: ardisik as f64 / (sirali.len().saturating_sub(1)).max(1) as f64,
            en_kucuk: sirali.first().copied().unwrap_or(0),
            en_buyuk: sirali.last().copied().unwrap_or(0),
            uc,
        })
    }

    fn ozet_metni(&self, o: &Ozet) -> Vec<String> {
        let isaret = |tamam: bool| if tamam { "✓" } else { "✗" };
        vec![
            format!(
                "{} farklı ID: {} ≥ {} ({} istek, {} sn pencere, uç nokta {})",
                isaret(o.farkli >= self.a.esik_farkli_id),
                o.farkli,
                self.a.esik_farkli_id,
                o.istek,
                self.a.pencere_sn,
                crate::maske::yol_ozeti(&o.uc)
            ),
            format!(
                "{} 401/403/404 oranı: %{:.0} ≥ %{:.0}",
                isaret(o.hata_orani >= self.a.min_hata_orani),
                o.hata_orani * 100.0,
                self.a.min_hata_orani * 100.0
            ),
            format!(
                "{} ardışık ID oranı: %{:.0} ≥ %{:.0} (aralık {}-{})",
                isaret(o.sirali_oran >= self.a.min_sirali_oran),
                o.sirali_oran * 100.0,
                self.a.min_sirali_oran * 100.0,
                o.en_kucuk,
                o.en_buyuk
            ),
        ]
    }
}

impl Dedektor for IdTaramaDedektoru {
    fn ad(&self) -> &'static str {
        "id_tarama"
    }

    fn isle(&mut self, k: &LogKaydi) -> Option<Alarm> {
        let simdi = k.zaman;
        self.islenen += 1;
        if self.islenen.is_multiple_of(TEMIZLIK_ARALIGI) {
            let pencere = TimeDelta::seconds(self.a.pencere_sn);
            let tekrar = TimeDelta::minutes(self.a.tekrar_dk);
            self.kaynaklar.retain(|_, d| {
                d.istekler.back().is_some_and(|i| simdi - i.zaman <= pencere)
                    || d.son_alarm.is_some_and(|t| simdi - t < tekrar)
            });
        }
        let (uc, id) = self.id_bul(&k.yol)?;
        let kaynak = Self::kaynak(k);
        if !self.kaynaklar.contains_key(&kaynak) && self.kaynaklar.len() >= MAKS_KAYNAK {
            return None;
        }
        let pencere = TimeDelta::seconds(self.a.pencere_sn);
        let d = self.kaynaklar.entry(kaynak.clone()).or_default();
        d.istekler.push_back(IdIstegi {
            zaman: simdi,
            uc,
            id,
            hata: matches!(k.durum, 401 | 403 | 404),
            kimlik: self.su_anki,
        });
        while d.istekler.len() > MAKS_ISTEK || d.istekler.front().is_some_and(|i| simdi - i.zaman > pencere) {
            d.istekler.pop_front();
        }
        if d.son_alarm
            .is_some_and(|t| simdi - t < TimeDelta::minutes(self.a.tekrar_dk))
        {
            return None;
        }
        let o = Self::ozetle(&d.istekler)?;
        let tetik = o.farkli >= self.a.esik_farkli_id
            && (o.hata_orani >= self.a.min_hata_orani || o.sirali_oran >= self.a.min_sirali_oran);
        if !tetik {
            return None;
        }
        let mut dayanak = Vec::new();
        let mut toplam = 0;
        if let Some(d) = self.kaynaklar.get_mut(&kaynak) {
            d.son_alarm = Some(simdi);
            dayanak = son_kimlikler(d.istekler.iter().map(|i| i.kimlik));
            toplam = d.istekler.len() as u64;
        }
        let mut kanit = vec![format!(
            "kural: {} sn içinde en az {} farklı ID VE (hata oranı ≥ %{:.0} YA DA ardışık oran ≥ %{:.0})",
            self.a.pencere_sn,
            self.a.esik_farkli_id,
            self.a.min_hata_orani * 100.0,
            self.a.min_sirali_oran * 100.0
        )];
        kanit.push(format!("kaynak: {}", guvenli_ozet(&kaynak)));
        kanit.extend(self.ozet_metni(&o));
        Some(Alarm {
            tur: "id_tarama",
            ip: k.ip.clone(),
            zaman: simdi,
            aciklama: format!(
                "{} sn içinde {} farklı ID ({}-{}){}, red oranı %{:.0}: {}",
                self.a.pencere_sn,
                o.farkli,
                o.en_kucuk,
                o.en_buyuk,
                if o.sirali_oran >= self.a.min_sirali_oran {
                    ", sıralı"
                } else {
                    ""
                },
                o.hata_orani * 100.0,
                crate::maske::yol_ozeti(&o.uc)
            ),
            ek: AlarmEki {
                dayanak,
                dayanak_toplam: toplam,
                ..AlarmEki::default()
            },
            kanit,
        })
    }

    fn isle_kimlikli(&mut self, k: &LogKaydi, kimlik: OlayKimligi) -> Option<Alarm> {
        self.su_anki = Some(kimlik);
        let alarm = self.isle(k);
        self.su_anki = None;
        alarm
    }

    fn acikla(&self, k: &LogKaydi) -> Vec<String> {
        let Some((uc, id)) = self.id_bul(&k.yol) else {
            return vec![format!(
                "sayısal ID parametresi yok (izlenenler: {:?})",
                self.a.param_adlari
            )];
        };
        let kaynak = Self::kaynak(k);
        let mut v = vec![format!(
            "ID {id} ({}), kaynak {}",
            crate::maske::yol_ozeti(&uc),
            guvenli_ozet(&kaynak)
        )];
        match self.kaynaklar.get(&kaynak).and_then(|d| Self::ozetle(&d.istekler)) {
            Some(o) => {
                v.push(String::from("bu satırdan önceki pencere:"));
                v.extend(self.ozet_metni(&o).into_iter().map(|s| format!("  {s}")));
            }
            None => v.push(String::from("bu kaynaktan penceredeki ilk ID isteği")),
        }
        v
    }
}

#[cfg(test)]
mod testler {
    use super::*;

    fn kayit(ip: &str, sn: i64, yol: &str, durum: u16, oturum: Option<&str>) -> LogKaydi {
        LogKaydi {
            ip: ip.into(),
            zaman: DateTime::parse_from_rfc3339("2026-11-28T10:00:00+03:00").unwrap() + TimeDelta::seconds(sn),
            metot: "GET".into(),
            yol: yol.into(),
            durum,
            user_agent: "x".into(),
            oturum: oturum.map(String::from),
        }
    }

    fn calistir(v: &[LogKaydi]) -> Vec<Alarm> {
        let mut d = IdTaramaDedektoru::new(IdTaramaAyarlari::default());
        v.iter().filter_map(|k| d.isle(k)).collect()
    }

    #[test]
    fn sirali_id_taramasi_red_alirken_alarm() {
        // 40 sıralı ID, kendi 2 kaydı dışında hepsi 404.
        let v: Vec<_> = (1..=40)
            .map(|id| {
                kayit(
                    "203.0.113.70",
                    id,
                    &format!("/islemler?id={id}"),
                    if id <= 2 { 200 } else { 404 },
                    Some("aaaaaaaaaaaaaaaa"),
                )
            })
            .collect();
        let a = calistir(&v);
        assert_eq!(a.len(), 1, "tek alarm (tekrar bastırma)");
        assert_eq!(a[0].tur, "id_tarama");
        assert!(
            a[0].aciklama.contains("20 farklı ID (1-20), sıralı"),
            "{}",
            a[0].aciklama
        );
        assert!(a[0].kanit.iter().any(|k| k.starts_with("✓ 401/403/404 oranı")));
    }

    #[test]
    fn acik_site_200_donse_de_sirali_tarama_alarm() {
        // Site gerçekten IDOR'a açık: hepsi 200. Hata oranı 0, ama ardışık.
        let v: Vec<_> = (100..130)
            .map(|id| kayit("203.0.113.71", id, &format!("/islemler?id={id}"), 200, None))
            .collect();
        assert_eq!(calistir(&v).len(), 1);
    }

    #[test]
    fn normal_gezinme_alarm_vermez() {
        // Kullanıcı kendi 5 işlemine tekrar tekrar bakar; ayrıca rastgele birkaç eski bağlantı (404).
        let mut v = Vec::new();
        for tur in 0..10 {
            for (j, id) in [11, 57, 203, 980, 4410].iter().enumerate() {
                v.push(kayit(
                    "192.0.2.5",
                    tur * 10 + j as i64,
                    &format!("/islemler?id={id}"),
                    200,
                    Some("bbbbbbbbbbbbbbbb"),
                ));
            }
        }
        assert!(calistir(&v).is_empty());
    }

    #[test]
    fn rastgele_dagilmis_ve_basarili_cok_id_alarm_vermez() {
        // Yoğun ama meşru: 25 farklı, ardışık olmayan kendi kaydı, hepsi 200 (ör. dışa aktarım listesi).
        let v: Vec<_> = (0..25)
            .map(|i| kayit("192.0.2.6", i, &format!("/islemler?id={}", 1000 + i * 37), 200, None))
            .collect();
        assert!(calistir(&v).is_empty());
    }

    #[test]
    fn farkli_oturumlar_ayri_kaynak_ve_sayisal_olmayan_id_yok_sayilir() {
        // Aynı IP'den (NAT) iki farklı oturum, her biri 15 ID: ayrı kaynaklar, alarm yok.
        let mut v = Vec::new();
        for id in 1..=15 {
            v.push(kayit(
                "198.51.100.9",
                id,
                &format!("/islemler?id={id}"),
                404,
                Some("cccccccccccccccc"),
            ));
            v.push(kayit(
                "198.51.100.9",
                id,
                &format!("/islemler?id={}", id + 15),
                404,
                Some("dddddddddddddddd"),
            ));
        }
        assert!(calistir(&v).is_empty());
        let d = IdTaramaDedektoru::new(IdTaramaAyarlari::default());
        assert_eq!(d.id_bul("/islemler?id=abc"), None);
        assert_eq!(d.id_bul("/islemler?id=1%2B1"), None);
        assert_eq!(d.id_bul("/islemler?x=1&id=42").map(|x| x.1), Some(42));
        assert_eq!(d.id_bul("/islemler?id=99999999999999999999"), None);
    }

    #[test]
    fn bellek_sinirli() {
        let mut d = IdTaramaDedektoru::new(IdTaramaAyarlari::default());
        for i in 0..(MAKS_KAYNAK as i64 + 100) {
            d.isle(&kayit(
                &format!("2001:db8:{:x}:{:x}::1", i >> 16, i & 0xffff),
                0,
                "/islemler?id=1",
                404,
                None,
            ));
        }
        assert!(d.kaynaklar.len() <= MAKS_KAYNAK);
        let mut d = IdTaramaDedektoru::new(IdTaramaAyarlari::default());
        for id in 0..2000 {
            d.isle(&kayit("203.0.113.9", 0, &format!("/islemler?id={id}"), 200, None));
        }
        assert!(d.kaynaklar["203.0.113.9"].istekler.len() <= MAKS_ISTEK);
    }
}
