//! Popülasyon dedektörü: tek tek IP'lere değil, giriş ucunun toplam davranışına bakar.
//!
//! Dağıtık credential stuffing her IP'den 1-2 deneme yapar; IP başına sayan brute force kuralı onu
//! göremez. Bu dedektör kayan pencerede başarısız girişlerin sayısını, farklı IP sayısını, "yeni" IP
//! oranını ve başarı oranını öğrenilmiş bir baz çizgiyle karşılaştırır. Ek olarak tek bir IP'nin
//! uzun sürede ısrarlı ama yavaş denemelerini (spraying'in görünür kısmı) yakalar.
//!
//! Tasarım ve gerekçeler: docs/tasarim-populasyon.md. Bütün yapılar bellek sınırlıdır.

use super::injection::{guvenli_ozet, url_coz};
use super::{ip_anahtari, son_kimlikler, zaman_listesi, Alarm, AlarmEki, Dedektor};
use crate::ayarlar::PopulasyonAyarlari;
use crate::olay_kaydi::OlayKimligi;
use crate::parser::LogKaydi;
use chrono::{DateTime, FixedOffset, TimeDelta};
use std::collections::{HashMap, VecDeque};

type Zaman = DateTime<FixedOffset>;

/// Penceredeki en fazla başarısız giriş olayı (taşarsa en eskisi düşer).
const MAKS_PENCERE_OLAYI: usize = 20_000;
/// Hatırlanan en fazla IP (ilk/son görülme). Doluysa yeni IP eklenmez ("yeni" sayılır).
const MAKS_BILINEN_IP: usize = 200_000;
/// Bu süreden uzun görülmeyen IP temizlikte unutulur.
const BILINEN_IP_OMRU: TimeDelta = TimeDelta::days(7);
/// Bir IP, başarısız denemesinden en az bu kadar önce görülmüş olmalı ki "bilinen" sayılsın.
const TANINMA_SURESI: TimeDelta = TimeDelta::minutes(10);
/// Yavaş kural: IP başına tutulan en fazla deneme zamanı ve izlenen en fazla IP.
const MAKS_YAVAS_DENEME: usize = 64;
const MAKS_YAVAS_IP: usize = 50_000;
/// Yavaş kural yalnızca denemeler en az bu kadar süreye yayıldıysa (hızlısı brute force'un işi).
const YAVAS_EN_AZ_YAYILMA: TimeDelta = TimeDelta::minutes(10);
/// Baz çizgi: üstel ortalama katsayısı (~70 dk yarı ömür) ve ısınma süresi (dakika).
const ALFA: f64 = 0.01;
const ISINMA_DK: u32 = 60;
/// Isınmadan sonra öğrenilen dakika değeri `ortalama + KIRPMA_K * sapma` ile kırpılır
/// (sapma en az KIRPMA_EN_AZ): yavaş artan bir saldırı baz çizgiyi hızla yukarı çekemesin.
const KIRPMA_K: f64 = 3.0;
const KIRPMA_EN_AZ: f64 = 0.5;
/// Bir IP'nin pencere toplamına katkısı en fazla bu kadar deneme. Tek IP'nin çok denemesi brute
/// force'tur; dağıtık kural "çok IP'den az deneme"yi ölçer.
const IP_KATKI: u32 = 2;
/// Temizlik aralığı (satır).
const TEMIZLIK_ARALIGI: u64 = 1_000;

/// Penceredeki bir başarısız giriş.
struct Basarisiz {
    zaman: Zaman,
    ip: String,
    ua: String,
    yeni: bool,
    /// Kalıcı olay kimliği (8.5; konumsuz yolda yok).
    kimlik: Option<OlayKimligi>,
}

#[derive(Clone, Copy)]
struct BilinenIp {
    ilk: Zaman,
    son: Zaman,
    son_basari: Option<Zaman>,
}

/// Dakikalık başarısız giriş sayısının üstel hareketli ortalaması ve varyansı.
#[derive(Default)]
struct BazCizgi {
    ortalama: f64,
    varyans: f64,
    ogrenilen_dk: u32,
}

impl BazCizgi {
    fn ogren(&mut self, x: f64) {
        let x = if self.ogrenilen_dk >= ISINMA_DK {
            x.min(self.ortalama + KIRPMA_K * self.varyans.sqrt().max(KIRPMA_EN_AZ))
        } else {
            x
        };
        if self.ogrenilen_dk == 0 {
            self.ortalama = x;
        } else {
            let fark = x - self.ortalama;
            self.ortalama += ALFA * fark;
            self.varyans = (1.0 - ALFA) * (self.varyans + ALFA * fark * fark);
        }
        self.ogrenilen_dk = self.ogrenilen_dk.saturating_add(1);
    }
}

/// Son dağıtık alarm (kampanyanın ilk alarmı): zamanı, o andaki farklı IP sayısı,
/// "kampanya büyüyor" bildirildi mi.
#[derive(Clone, Copy)]
struct SonAlarm {
    zaman: Zaman,
    ip_sayisi: usize,
    buyume_bildirildi: bool,
}

/// Penceredeki bir IP: deneme sayısı ve pencereye girdiğinde yeni miydi.
struct PencereIp {
    adet: u32,
    yeni: bool,
}

pub struct PopulasyonDedektoru {
    a: PopulasyonAyarlari,
    pencere: VecDeque<Basarisiz>,
    ip_sayac: HashMap<String, PencereIp>,
    ua_sayac: HashMap<String, u32>,
    /// Yeni IP'lerden gelen başarısız deneme sayısı (başarı oranı için).
    yeni_sayisi: usize,
    /// Pencerede, pencereye "yeni" olarak giren farklı IP sayısı.
    yeni_ip: usize,
    /// Her IP en fazla IP_KATKI kez sayılarak pencerenin başarısız toplamı.
    katkili_toplam: usize,
    /// Penceredeki başarılı girişler (zaman, IP yeni miydi) ve yeni IP'lerin başarılı giriş sayısı.
    /// Başarı oranı yalnızca yeni IP'ler üzerinden hesaplanır: bilinen kullanıcıların yoğun başarılı
    /// girişleri saldırıyı örtmesin.
    basarililar: VecDeque<(Zaman, bool)>,
    yeni_basarili: usize,
    bilinen: HashMap<String, BilinenIp>,
    yavas: HashMap<String, VecDeque<(Zaman, Option<OlayKimligi>)>>,
    /// İşlenmekte olan olayın kalıcı kimliği (`isle_kimlikli` süresince).
    su_anki: Option<OlayKimligi>,
    yavas_son_alarm: HashMap<String, Zaman>,
    baz: BazCizgi,
    /// Şu anki dakika (unix dakikası) ve o dakikadaki başarısız sayısı.
    dakika: Option<i64>,
    dakika_sayac: u32,
    son_alarm: Option<SonAlarm>,
    islenen: u64,
}

impl PopulasyonDedektoru {
    pub fn new(a: PopulasyonAyarlari) -> Self {
        PopulasyonDedektoru {
            a,
            pencere: VecDeque::new(),
            ip_sayac: HashMap::new(),
            ua_sayac: HashMap::new(),
            yeni_sayisi: 0,
            yeni_ip: 0,
            katkili_toplam: 0,
            basarililar: VecDeque::new(),
            yeni_basarili: 0,
            bilinen: HashMap::new(),
            yavas: HashMap::new(),
            su_anki: None,
            yavas_son_alarm: HashMap::new(),
            baz: BazCizgi::default(),
            dakika: None,
            dakika_sayac: 0,
            son_alarm: None,
            islenen: 0,
        }
    }

    fn pencere(&self) -> TimeDelta {
        TimeDelta::minutes(self.a.pencere_dk)
    }

    fn giris_istegi_mi(&self, k: &LogKaydi) -> bool {
        if k.metot != "POST" {
            return false;
        }
        let yol = k.yol.split('?').next().unwrap_or("");
        let yol = url_coz(yol);
        self.a.giris_yollari.contains(&yol)
    }

    /// Dakika değiştiyse biten dakikaların sayısını baz çizgiye katar.
    /// Alarm durumundaki dakikalar katılmaz: saldırı baz çizgiyi "normal" diye zehirlemesin.
    fn dakika_ilerlet(&mut self, simdi: Zaman) {
        let m = simdi.timestamp().div_euclid(60);
        match self.dakika {
            None => self.dakika = Some(m),
            Some(d) if m > d => {
                // Öğrenme yalnızca "sakin" dakikalarda: son alarmdan beri bir pencere geçmiş VE pencerenin
                // bileşimi saldırıya benzemiyor. Yalnızca alarm anını dışlamak yetmiyordu: süren bir
                // kampanya alarmdan 10 dk sonra öğrenilmeye başlayıp baz çizgiyi yukarı çekiyordu
                // (ölçümde bulundu, docs/gunluk.md 1.4).
                let alarmda = self.son_alarm.is_some_and(|s| simdi - s.zaman <= self.pencere());
                if !alarmda && !self.bilesim_supheli() {
                    self.baz.ogren(self.dakika_sayac as f64);
                    // Arada hiç olay olmayan dakikalar 0 (en fazla bir gün).
                    for _ in 0..(m - d - 1).min(1_440) {
                        self.baz.ogren(0.0);
                    }
                }
                self.dakika = Some(m);
                self.dakika_sayac = 0;
            }
            // Aynı dakika ya da geriye giden zaman (sırasız satır): aynı dakikaya say.
            Some(_) => {}
        }
    }

    fn pencereyi_kirp(&mut self, simdi: Zaman) {
        let pencere = self.pencere();
        while self.pencere.front().is_some_and(|b| simdi - b.zaman > pencere) {
            self.en_eskiyi_cikar();
        }
        while self.basarililar.front().is_some_and(|(t, _)| simdi - *t > pencere) {
            self.en_eski_basariliyi_cikar();
        }
    }

    fn en_eski_basariliyi_cikar(&mut self) {
        if let Some((_, true)) = self.basarililar.pop_front() {
            self.yeni_basarili = self.yeni_basarili.saturating_sub(1);
        }
    }

    /// IP yeni mi: guard onu hiç görmedi ya da ilk görülmesi TANINMA_SURESI'nden yakın.
    fn yeni_mi(&self, ip: &str, simdi: Zaman) -> bool {
        self.bilinen.get(ip).is_none_or(|b| simdi - b.ilk < TANINMA_SURESI)
    }

    fn en_eskiyi_cikar(&mut self) {
        let Some(b) = self.pencere.pop_front() else { return };
        if let Some(p) = self.ip_sayac.get_mut(&b.ip) {
            if p.adet <= IP_KATKI {
                self.katkili_toplam = self.katkili_toplam.saturating_sub(1);
            }
            p.adet = p.adet.saturating_sub(1);
            if p.adet == 0 {
                if p.yeni {
                    self.yeni_ip = self.yeni_ip.saturating_sub(1);
                }
                self.ip_sayac.remove(&b.ip);
            }
        }
        azalt(&mut self.ua_sayac, &b.ua);
        if b.yeni {
            self.yeni_sayisi = self.yeni_sayisi.saturating_sub(1);
        }
    }

    /// Başarısız denemeyi pencereye ekler. Dönüş: IP'nin katkısı toplamı artırdı mı.
    fn pencereye_ekle(&mut self, b: Basarisiz) -> bool {
        if self.pencere.len() >= MAKS_PENCERE_OLAYI {
            self.en_eskiyi_cikar();
        }
        let p = self
            .ip_sayac
            .entry(b.ip.clone())
            .or_insert(PencereIp { adet: 0, yeni: b.yeni });
        if p.adet == 0 && p.yeni {
            self.yeni_ip += 1;
        }
        p.adet = p.adet.saturating_add(1);
        let katki = p.adet <= IP_KATKI;
        if katki {
            self.katkili_toplam += 1;
        }
        *self.ua_sayac.entry(b.ua.clone()).or_insert(0) += 1;
        if b.yeni {
            self.yeni_sayisi += 1;
        }
        self.pencere.push_back(b);
        katki
    }

    fn ip_gorundu(&mut self, ip: &str, simdi: Zaman) {
        if let Some(b) = self.bilinen.get_mut(ip) {
            b.son = b.son.max(simdi);
        } else if self.bilinen.len() < MAKS_BILINEN_IP {
            self.bilinen.insert(
                ip.to_string(),
                BilinenIp {
                    ilk: simdi,
                    son: simdi,
                    son_basari: None,
                },
            );
        }
    }

    fn temizle(&mut self, simdi: Zaman) {
        self.bilinen.retain(|_, b| simdi - b.son <= BILINEN_IP_OMRU);
        let yavas = TimeDelta::minutes(self.a.yavas_pencere_dk);
        self.yavas
            .retain(|_, q| q.back().is_some_and(|(t, _)| simdi - *t <= yavas));
        let tekrar = TimeDelta::minutes(self.a.tekrar_dk);
        self.yavas_son_alarm.retain(|_, t| simdi - *t <= tekrar);
    }

    /// Yavaş tek-IP kuralı: IP yavas_pencere içinde yavas_esik deneme, en az 10 dk'ya yayılmış,
    /// bu sürede başarılı girişi yok.
    fn yavas_kontrol(&mut self, k: &LogKaydi, kaynak: &str) -> Option<Alarm> {
        let kaynak = kaynak.to_string();
        if self.a.yavas_esik == 0 {
            return None;
        }
        let simdi = k.zaman;
        let yavas_pencere = TimeDelta::minutes(self.a.yavas_pencere_dk);
        if !self.yavas.contains_key(&kaynak) && self.yavas.len() >= MAKS_YAVAS_IP {
            return None;
        }
        let q = self.yavas.entry(kaynak.clone()).or_default();
        q.push_back((simdi, self.su_anki));
        while q.len() > MAKS_YAVAS_DENEME || q.front().is_some_and(|(t, _)| simdi - *t > yavas_pencere) {
            q.pop_front();
        }
        let adet = q.len();
        let yayilma = q.front().map(|(ilk, _)| simdi - *ilk).unwrap_or_default();
        let q_zamanlari: Vec<Zaman> = q.iter().map(|(z, _)| *z).collect();
        let q_dayanak = son_kimlikler(q.iter().map(|(_, k)| *k));
        if adet < self.a.yavas_esik || yayilma < YAVAS_EN_AZ_YAYILMA {
            return None;
        }
        let basarili = self
            .bilinen
            .get(&kaynak)
            .and_then(|b| b.son_basari)
            .is_some_and(|t| simdi - t <= yavas_pencere);
        if basarili {
            return None;
        }
        let tekrar = TimeDelta::minutes(self.a.tekrar_dk);
        if self.yavas_son_alarm.get(&kaynak).is_some_and(|t| simdi - *t < tekrar) {
            return None;
        }
        self.yavas_son_alarm.insert(kaynak.clone(), simdi);
        Some(Alarm {
            tur: "dagitik_giris",
            ip: k.ip.clone(),
            zaman: simdi,
            aciklama: format!(
                "yavaş tek-IP denemesi: {} dk içinde {adet} başarısız giriş ({} dk'ya yayılmış), başarılı giriş yok",
                self.a.yavas_pencere_dk,
                yayilma.num_minutes()
            ),
            ek: AlarmEki {
                dayanak: q_dayanak,
                dayanak_toplam: adet as u64,
                kural: Some(String::from("guard:dagitik_giris:yavas_tek_ip")),
                teknik: Some(String::from("T1110.003")),
                ..AlarmEki::default()
            },
            kanit: vec![
                format!(
                    "kural: bir IP {} dk içinde en az {} başarısız giriş, en az {} dk'ya yayılmış, başarılı girişi yok",
                    self.a.yavas_pencere_dk,
                    self.a.yavas_esik,
                    YAVAS_EN_AZ_YAYILMA.num_minutes()
                ),
                format!(
                    "bu IP'nin denemeleri ({adet}, son 10): {}",
                    zaman_listesi(q_zamanlari.iter())
                ),
                format!("tekrar bastırma: aynı IP için {} dk", self.a.tekrar_dk),
            ],
        })
    }

    /// Yeni IP'lerin giriş başarı oranı (bilinen kullanıcılar hesaba katılmaz).
    fn yeni_basari_orani(&self) -> f64 {
        let yeni_deneme = self.yeni_basarili + self.yeni_sayisi;
        if yeni_deneme == 0 {
            0.0
        } else {
            self.yeni_basarili as f64 / yeni_deneme as f64
        }
    }

    /// Pencerenin bileşimi dağıtık saldırıya benziyor mu (baz çizgi kapısı hariç bütün koşullar)?
    fn bilesim_supheli(&self) -> bool {
        let d = self.ip_sayac.len();
        self.katkili_toplam >= self.a.min_basarisiz
            && d >= self.a.min_ip
            && self.yeni_ip as f64 / d as f64 >= self.a.min_yeni_ip_orani
            && self.yeni_basari_orani() <= self.a.en_fazla_basari_orani
    }

    /// Dağıtık kural: pencere genelinde başarısız giriş patlaması, çok IP, çoğu yeni, başarı düşük.
    fn dagitik_kontrol(&mut self, simdi: Zaman) -> Option<Alarm> {
        if !self.bilesim_supheli() {
            return None;
        }
        let f = self.katkili_toplam;
        let d = self.ip_sayac.len();
        let w = self.a.pencere_dk as f64;
        let beklenen = w * self.baz.ortalama;
        let sapma = (w.sqrt() * self.baz.varyans.sqrt()).max(1.0);
        let ust = beklenen + self.a.sapma_k * sapma;
        let isindi = self.baz.ogrenilen_dk >= ISINMA_DK;
        if isindi && (f as f64) <= ust {
            return None;
        }
        let yeni_oran = self.yeni_ip as f64 / d as f64;
        let basari_orani = self.yeni_basari_orani();

        // Tekrar penceresinde yeni alarm yok; yalnızca IP sayısı ilk alarmdakinin 2 katına çıkarsa
        // bir kez "kampanya büyüyor". Pencerenin başlangıcı ilk alarmın zamanıdır.
        let buyuyor = match self.son_alarm {
            Some(s) if simdi - s.zaman < TimeDelta::minutes(self.a.tekrar_dk) => {
                if s.buyume_bildirildi || d < s.ip_sayisi.saturating_mul(2) {
                    return None;
                }
                self.son_alarm = Some(SonAlarm {
                    buyume_bildirildi: true,
                    ..s
                });
                true
            }
            _ => {
                self.son_alarm = Some(SonAlarm {
                    zaman: simdi,
                    ip_sayisi: d,
                    buyume_bildirildi: false,
                });
                false
            }
        };

        let (ua, ua_adet) = self
            .ua_sayac
            .iter()
            .max_by(|x, y| x.1.cmp(y.1).then_with(|| y.0.cmp(x.0)))
            .map(|(ua, n)| (ua.as_str(), *n))
            .unwrap_or(("-", 0));
        let ilk_ipler: Vec<String> = {
            let mut gorulen: Vec<&str> = Vec::new();
            for b in &self.pencere {
                if !gorulen.contains(&b.ip.as_str()) {
                    gorulen.push(&b.ip);
                }
                if gorulen.len() == 5 {
                    break;
                }
            }
            gorulen.iter().map(|ip| guvenli_ozet(ip)).collect()
        };
        let beklenen_metni = if isindi {
            format!("beklenen üst sınır {ust:.1}")
        } else {
            String::from("baz çizgi ısınıyor")
        };
        Some(Alarm {
            tur: "dagitik_giris",
            ip: String::from("dağıtık"),
            zaman: simdi,
            aciklama: format!(
                "{}{} dk içinde {} başarısız giriş (IP başına en çok {IP_KATKI} sayılınca {f}; {beklenen_metni}), \
                 {d} farklı IP (%{:.0} yeni), yeni IP'lerin başarı oranı %{:.0}; en sık UA %{:.0}: {}; ilk IP'ler: {}",
                if buyuyor {
                    "kampanya büyüyor: "
                } else {
                    "dağıtık giriş saldırısı olası: "
                },
                self.a.pencere_dk,
                self.pencere.len(),
                yeni_oran * 100.0,
                basari_orani * 100.0,
                ua_adet as f64 * 100.0 / self.pencere.len().max(1) as f64,
                guvenli_ozet(ua),
                ilk_ipler.join(", ")
            ),
            ek: AlarmEki {
                dayanak: son_kimlikler(self.pencere.iter().map(|b| b.kimlik)),
                dayanak_toplam: self.pencere.len() as u64,
                kural: Some(String::from("guard:dagitik_giris:populasyon")),
                teknik: Some(String::from("T1110.004")),
                ..AlarmEki::default()
            },
            kanit: {
                let mut k = vec![format!(
                    "kural: {} dk'lık pencerede aşağıdaki koşulların hepsi (✓) sağlandı",
                    self.a.pencere_dk
                )];
                k.extend(self.pencere_durumu());
                k
            },
        })
    }

    /// Pencerenin anlık durumu: kuralın baktığı bütün sayılar (kanıt ve --acikla için).
    fn pencere_durumu(&self) -> Vec<String> {
        let f = self.katkili_toplam;
        let d = self.ip_sayac.len();
        let w = self.a.pencere_dk as f64;
        let sapma = (w.sqrt() * self.baz.varyans.sqrt()).max(1.0);
        let ust = w * self.baz.ortalama + self.a.sapma_k * sapma;
        let isindi = self.baz.ogrenilen_dk >= ISINMA_DK;
        let yeni_oran = if d == 0 { 0.0 } else { self.yeni_ip as f64 / d as f64 };
        let isaret = |tamam: bool| if tamam { "✓" } else { "✗" };
        vec![
            format!(
                "{} başarısız giriş (IP başına en çok {IP_KATKI}): {f} (ham {}) ≥ {}",
                isaret(f >= self.a.min_basarisiz),
                self.pencere.len(),
                self.a.min_basarisiz
            ),
            format!("{} farklı IP: {d} ≥ {}", isaret(d >= self.a.min_ip), self.a.min_ip),
            format!(
                "{} yeni IP oranı: %{:.0} ≥ %{:.0} ({} / {d})",
                isaret(yeni_oran >= self.a.min_yeni_ip_orani),
                yeni_oran * 100.0,
                self.a.min_yeni_ip_orani * 100.0,
                self.yeni_ip
            ),
            format!(
                "{} yeni IP'lerin başarı oranı: %{:.0} ≤ %{:.0}",
                isaret(self.yeni_basari_orani() <= self.a.en_fazla_basari_orani),
                self.yeni_basari_orani() * 100.0,
                self.a.en_fazla_basari_orani * 100.0
            ),
            if isindi {
                format!(
                    "{} baz çizgi: {f} > {ust:.1} (ortalama {:.2}/dk, sapma {:.2}, k = {})",
                    isaret(f as f64 > ust),
                    self.baz.ortalama,
                    self.baz.varyans.sqrt(),
                    self.a.sapma_k
                )
            } else {
                format!(
                    "· baz çizgi ısınıyor ({}/{ISINMA_DK} dk): yalnızca mutlak eşikler",
                    self.baz.ogrenilen_dk
                )
            },
        ]
    }

    #[cfg(test)]
    fn bellek_boyutu(&self) -> (usize, usize, usize, usize) {
        (
            self.pencere.len(),
            self.ip_sayac.len(),
            self.bilinen.len(),
            self.yavas.len(),
        )
    }
}

fn azalt(sayac: &mut HashMap<String, u32>, anahtar: &str) {
    if let Some(n) = sayac.get_mut(anahtar) {
        *n = n.saturating_sub(1);
        if *n == 0 {
            sayac.remove(anahtar);
        }
    }
}

impl Dedektor for PopulasyonDedektoru {
    fn ad(&self) -> &'static str {
        "populasyon"
    }

    fn isle_kimlikli(&mut self, k: &LogKaydi, kimlik: OlayKimligi) -> Option<Alarm> {
        self.su_anki = Some(kimlik);
        let alarm = self.isle(k);
        self.su_anki = None;
        alarm
    }

    fn acikla(&self, k: &LogKaydi) -> Vec<String> {
        let kaynak = ip_anahtari(&k.ip);
        if !self.giris_istegi_mi(k) {
            return vec![format!(
                "giriş isteği değil (POST ve yol {:?} olmalı): yalnızca IP'nin 'görüldü' bilgisi güncellenir",
                self.a.giris_yollari
            )];
        }
        let mut v = vec![format!(
            "giriş isteği, durum {} ({}); IP {}",
            k.durum,
            match k.durum {
                401 | 403 => "başarısız",
                200 | 302 | 303 => "başarılı",
                _ => "sayılmaz",
            },
            if self.yeni_mi(&kaynak, k.zaman) {
                "yeni (10 dk'dan önce görülmemiş)"
            } else {
                "bilinen"
            }
        )];
        v.push(format!(
            "dağıtık kural, bu satırdan önceki {} dk'lık pencere:",
            self.a.pencere_dk
        ));
        v.extend(self.pencere_durumu().into_iter().map(|s| format!("  {s}")));
        if let Some(s) = self
            .son_alarm
            .filter(|s| k.zaman - s.zaman < TimeDelta::minutes(self.a.tekrar_dk))
        {
            v.push(format!(
                "  son dağıtık alarm {}: tekrar bastırma süresi içinde",
                s.zaman.format("%H:%M:%S")
            ));
        }
        let yavas = self.yavas.get(&kaynak).map_or(0, |q| {
            q.iter()
                .filter(|(t, _)| k.zaman - *t <= TimeDelta::minutes(self.a.yavas_pencere_dk))
                .count()
        });
        v.push(format!(
            "yavaş tek-IP kuralı: bu IP'nin son {} dk'daki başarısız denemesi {yavas}; eşik {}",
            self.a.yavas_pencere_dk, self.a.yavas_esik
        ));
        v
    }

    fn isle(&mut self, k: &LogKaydi) -> Option<Alarm> {
        // Kaynak: IPv4 ya da IPv6 /64. Bütün sayaçlar (pencere, bilinen IP'ler, yavaş kural) bununla.
        let kaynak = ip_anahtari(&k.ip);
        let simdi = k.zaman;
        self.islenen += 1;
        if self.islenen.is_multiple_of(TEMIZLIK_ARALIGI) {
            self.temizle(simdi);
        }
        self.dakika_ilerlet(simdi);

        if !self.giris_istegi_mi(k) {
            self.ip_gorundu(&kaynak, simdi);
            return None;
        }
        self.pencereyi_kirp(simdi);

        match k.durum {
            200 | 302 | 303 => {
                let yeni = self.yeni_mi(&kaynak, simdi);
                if self.basarililar.len() >= MAKS_PENCERE_OLAYI {
                    self.en_eski_basariliyi_cikar();
                }
                self.basarililar.push_back((simdi, yeni));
                if yeni {
                    self.yeni_basarili += 1;
                }
                self.ip_gorundu(&kaynak, simdi);
                if let Some(b) = self.bilinen.get_mut(&kaynak) {
                    b.son_basari = Some(simdi);
                }
                None
            }
            401 | 403 => {
                let yeni = self.yeni_mi(&kaynak, simdi);
                let katki = self.pencereye_ekle(Basarisiz {
                    zaman: simdi,
                    ip: kaynak.clone(),
                    ua: k.user_agent.clone(),
                    yeni,
                    kimlik: self.su_anki,
                });
                // Baz çizgi de aynı ölçüyü öğrenir: IP başına en çok IP_KATKI deneme.
                if katki {
                    self.dakika_sayac = self.dakika_sayac.saturating_add(1);
                }
                self.ip_gorundu(&kaynak, simdi);

                self.dagitik_kontrol(simdi).or_else(|| self.yavas_kontrol(k, &kaynak))
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod testler {
    use super::*;

    fn t0() -> Zaman {
        DateTime::parse_from_rfc3339("2026-11-28T10:00:00+03:00").unwrap()
    }

    fn kayit(ip: &str, sn: i64, metot: &str, yol: &str, durum: u16, ua: &str) -> LogKaydi {
        LogKaydi {
            ip: ip.into(),
            zaman: t0() + TimeDelta::seconds(sn),
            metot: metot.into(),
            yol: yol.into(),
            durum,
            user_agent: ua.into(),
            oturum: None,
        }
    }

    fn giris(ip: &str, sn: i64, durum: u16) -> LogKaydi {
        kayit(ip, sn, "POST", "/api/login", durum, "Mozilla/5.0 test")
    }

    /// Normal trafik: 200 kullanıcı 3 saat boyunca geziyor, giriş yapıyor, ara sıra şifre yanlış.
    fn normal_trafik(saat: i64) -> Vec<LogKaydi> {
        let mut v = Vec::new();
        let mut sn = 0;
        let mut i: u64 = 0;
        while sn < saat * 3600 {
            let ip = format!("192.0.2.{}", 1 + i % 200);
            v.push(kayit(&ip, sn, "GET", "/portfoy", 200, "Mozilla/5.0 normal"));
            if i.is_multiple_of(20) {
                let durum = if i.is_multiple_of(140) { 401 } else { 302 };
                v.push(giris(&ip, sn + 1, durum));
            }
            sn += 2;
            i += 1;
        }
        v
    }

    fn calistir(d: &mut PopulasyonDedektoru, kayitlar: &[LogKaydi]) -> Vec<Alarm> {
        kayitlar.iter().filter_map(|k| d.isle(k)).collect()
    }

    /// Normal trafiğin üstüne, `baslangic_sn`'den itibaren `sure_sn` boyunca `ip_sayisi` IP'den
    /// birer deneme (zaman sırasına göre karıştırılmış).
    fn stuffing_ekle(mut v: Vec<LogKaydi>, baslangic_sn: i64, sure_sn: i64, ip_sayisi: i64) -> Vec<LogKaydi> {
        for i in 0..ip_sayisi {
            let ip = format!("2001:db8:1:{i:x}::1");
            v.push(giris(&ip, baslangic_sn + i * sure_sn / ip_sayisi, 401));
        }
        v.sort_by_key(|k| k.zaman);
        v
    }

    #[test]
    fn normal_trafikte_alarm_yok() {
        let mut d = PopulasyonDedektoru::new(PopulasyonAyarlari::default());
        assert!(calistir(&mut d, &normal_trafik(3)).is_empty());
    }

    #[test]
    fn dagitik_stuffing_yakalanir_bir_kez() {
        // 2 saat normal (baz çizgi), sonra 30 dk'da 300 IP'den birer deneme (10/dk).
        let v = stuffing_ekle(normal_trafik(3), 2 * 3600, 1800, 300);
        let mut d = PopulasyonDedektoru::new(PopulasyonAyarlari::default());
        let alarmlar = calistir(&mut d, &v);
        // Kampanya süresi (12:00-12:30) içindeki alarmlar. Sonrasında, pencere hâlâ doluyken tekrar
        // süresi (30 dk) dolarsa yeniden bildirim beklenen davranış (uzun kampanyalar unutulmasın).
        let bitis = t0() + TimeDelta::seconds(2 * 3600 + 1800);
        let dagitik: Vec<_> = alarmlar
            .iter()
            .filter(|a| a.ip == "dağıtık" && a.zaman <= bitis)
            .collect();
        assert!(!dagitik.is_empty(), "stuffing yakalanmadı");
        // Tekrar bastırma: en fazla 2 alarm (ilk + en fazla bir "büyüyor").
        assert!(
            dagitik.len() <= 2,
            "{} alarm: {:?}",
            dagitik.len(),
            dagitik
                .iter()
                .map(|a| (a.zaman.format("%H:%M:%S").to_string(), &a.aciklama[..60]))
                .collect::<Vec<_>>()
        );
        let ilk = &dagitik[0];
        assert!(ilk.zaman >= t0() + TimeDelta::seconds(2 * 3600));
        assert!(ilk.aciklama.contains("farklı IP"), "{}", ilk.aciklama);
    }

    #[test]
    fn yogun_gunduz_trafiginde_de_stuffing_yakalanir() {
        // Bilinen kullanıcılar sürekli başarılı giriş yapıyor (10 dk'da ~300). Genel başarı oranı
        // yüksek olsa da yeni IP'lerin başarısı ~0: stuffing yine yakalanmalı.
        let mut v = normal_trafik(3);
        let mut sn = 1;
        while sn < 3 * 3600 {
            v.push(giris(&format!("198.51.100.{}", 1 + (sn / 2) % 100), sn, 302));
            sn += 2;
        }
        let v = stuffing_ekle(v, 2 * 3600, 1800, 300);
        let mut d = PopulasyonDedektoru::new(PopulasyonAyarlari::default());
        let alarmlar = calistir(&mut d, &v);
        assert!(
            alarmlar.iter().any(|a| a.ip == "dağıtık"),
            "yoğun trafikte stuffing kaçtı"
        );
    }

    #[test]
    fn brute_force_artı_normal_hatalar_dagitik_sayilmaz() {
        // Tek saldırgan IP 10 dk'da 20 deneme + o sırada 9 farklı normal kullanıcının birer hatası.
        let mut v = normal_trafik(3);
        for i in 0..20 {
            v.push(giris("203.0.113.7", 2 * 3600 + i * 25, 401));
        }
        for i in 0..9 {
            v.push(giris(&format!("192.0.2.{}", 10 + i), 2 * 3600 + i * 50, 401));
        }
        v.sort_by_key(|k| k.zaman);
        let mut d = PopulasyonDedektoru::new(PopulasyonAyarlari::default());
        let alarmlar = calistir(&mut d, &v);
        assert!(alarmlar.iter().all(|a| a.ip != "dağıtık"), "{alarmlar:?}");
    }

    #[test]
    fn yavas_artan_kampanya_baz_cizgiyi_zehirlemez() {
        // 2 saat normal, sonra 2 saat boyunca dakikada 3 yeni IP'den birer deneme (yavaşça başlayan
        // ve süren kampanya). Baz çizgi saldırıyı "normal" diye öğrenip susmamalı.
        let mut v = normal_trafik(4);
        for i in 0..360i64 {
            v.push(giris(&format!("2001:db8:3:{i:x}::1"), 2 * 3600 + i * 20, 401));
        }
        v.sort_by_key(|k| k.zaman);
        let mut d = PopulasyonDedektoru::new(PopulasyonAyarlari::default());
        assert!(calistir(&mut d, &v).iter().any(|a| a.ip == "dağıtık"));
    }

    #[test]
    fn uzun_kampanya_baz_cizgiyi_zehirleyip_susturamaz() {
        // 2 saat normal; sonra 3 saat boyunca dakikada 5 yeni IP'den birer deneme. İlk alarmdan sonra
        // kampanya sürdükçe baz çizgi onu öğrenmemeli: tekrar süresi (30 dk) dolunca yeniden bildirim
        // gelmeli, yani 3 saatte en az 4 dağıtık alarm (yaklaşık her 30 dk).
        let mut v = normal_trafik(5);
        for i in 0..900i64 {
            v.push(giris(&format!("2001:db8:4:{i:x}::1"), 2 * 3600 + i * 12, 401));
        }
        v.sort_by_key(|k| k.zaman);
        let mut d = PopulasyonDedektoru::new(PopulasyonAyarlari::default());
        let dagitik = calistir(&mut d, &v).into_iter().filter(|a| a.ip == "dağıtık").count();
        assert!(dagitik >= 4, "{dagitik} alarm: kampanya baz çizgiye karıştı");
        // Doğrudan mekanizma: normal trafikte dakikada ~0.07 başarısız; 3 saatlik kampanyadan sonra
        // öğrenilen ortalama kampanyanın hızına (5/dk) doğru tırmanmamış olmalı.
        assert!(
            d.baz.ortalama < 0.5,
            "baz çizgi ortalaması {:.2}: kampanya öğrenildi",
            d.baz.ortalama
        );
    }

    #[test]
    fn yeni_ziyaretcilerin_basarili_girisleri_dagitik_sayilmaz() {
        // Kampanya: 300 yeni IP; çoğu başarılı giriş yapıyor, %15'i önce bir kez şifreyi yanlış giriyor.
        let mut v = normal_trafik(3);
        for i in 0..300i64 {
            let ip = format!("2001:db8:2:{i:x}::1");
            let sn = 2 * 3600 + i * 6;
            if i % 7 == 0 {
                v.push(giris(&ip, sn, 401));
            }
            v.push(giris(&ip, sn + 3, 302));
        }
        v.sort_by_key(|k| k.zaman);
        let mut d = PopulasyonDedektoru::new(PopulasyonAyarlari::default());
        assert!(calistir(&mut d, &v).iter().all(|a| a.ip != "dağıtık"));
    }

    #[test]
    fn tek_64_icinde_adres_rotasyonu_dagitik_sayilmaz() {
        // 100 deneme, her biri aynı /64 içinde farklı adresten: bu tek kaynak (brute force'un işi).
        let mut v = normal_trafik(2);
        for i in 0..100i64 {
            v.push(giris(&format!("2001:db8:7:8::{:x}", i + 1), 3600 + i * 3, 401));
        }
        v.sort_by_key(|k| k.zaman);
        let mut d = PopulasyonDedektoru::new(PopulasyonAyarlari::default());
        assert!(calistir(&mut d, &v).iter().all(|a| a.ip != "dağıtık"));
    }

    #[test]
    fn tek_ipden_brute_force_dagitik_sayilmaz() {
        let mut v = normal_trafik(2);
        for i in 0..100 {
            v.push(giris("203.0.113.5", 3600 + i, 401));
        }
        v.sort_by_key(|k| k.zaman);
        let mut d = PopulasyonDedektoru::new(PopulasyonAyarlari::default());
        assert!(calistir(&mut d, &v).iter().all(|a| a.ip != "dağıtık"));
    }

    #[test]
    fn bilinen_kullanicilarin_toplu_sifre_unutmasi_dagitik_sayilmaz() {
        // Siteyi saatlerdir gezen 50 kullanıcı aynı 5 dakikada birer kez yanlış şifre girer.
        let mut v = normal_trafik(2);
        for i in 0..50 {
            v.push(giris(&format!("192.0.2.{}", 1 + i), 3600 + i * 6, 401));
        }
        v.sort_by_key(|k| k.zaman);
        let mut d = PopulasyonDedektoru::new(PopulasyonAyarlari::default());
        assert!(calistir(&mut d, &v).iter().all(|a| a.ip != "dağıtık"));
    }

    #[test]
    fn yavas_tek_ip_denemesi_yakalanir() {
        // Bir IP 25 dakikada 12 deneme (2 dk'da bir): brute force penceresi (60 sn'de 5) görmez.
        let mut v = normal_trafik(2);
        for i in 0..12 {
            v.push(giris("203.0.113.40", 3600 + i * 125, 401));
        }
        v.sort_by_key(|k| k.zaman);
        let mut d = PopulasyonDedektoru::new(PopulasyonAyarlari::default());
        let alarmlar = calistir(&mut d, &v);
        assert_eq!(alarmlar.len(), 1, "{alarmlar:?}");
        assert_eq!(alarmlar[0].ip, "203.0.113.40");
        assert!(alarmlar[0].aciklama.contains("yavaş tek-IP"));
    }

    #[test]
    fn hizli_brute_force_yavas_kurala_takilmaz() {
        let mut d = PopulasyonDedektoru::new(PopulasyonAyarlari::default());
        let v: Vec<_> = (0..30).map(|i| giris("203.0.113.6", i * 2, 401)).collect();
        assert!(calistir(&mut d, &v).is_empty());
    }

    #[test]
    fn bellek_sinirli_kalir() {
        // 300 000 farklı sahte IP'den birer deneme, 50 saniyeye sıkıştırılmış.
        let mut d = PopulasyonDedektoru::new(PopulasyonAyarlari::default());
        for i in 0..300_000i64 {
            let ip = format!("2001:db8:{:x}:{:x}::1", i >> 16, i & 0xffff);
            d.isle(&giris(&ip, i / 6_000, 401));
        }
        let (pencere, ip_sayac, bilinen, yavas) = d.bellek_boyutu();
        assert!(pencere <= MAKS_PENCERE_OLAYI);
        assert!(ip_sayac <= MAKS_PENCERE_OLAYI);
        assert!(bilinen <= MAKS_BILINEN_IP);
        assert!(yavas <= MAKS_YAVAS_IP);
    }

    #[test]
    fn giris_yolu_ve_yontem() {
        let d = PopulasyonDedektoru::new(PopulasyonAyarlari::default());
        assert!(d.giris_istegi_mi(&giris("192.0.2.1", 0, 401)));
        assert!(d.giris_istegi_mi(&kayit("192.0.2.1", 0, "POST", "/giris?sonra=/portfoy", 401, "x")));
        assert!(!d.giris_istegi_mi(&kayit("192.0.2.1", 0, "GET", "/api/login", 401, "x")));
        assert!(!d.giris_istegi_mi(&kayit("192.0.2.1", 0, "POST", "/api/islem", 401, "x")));
    }
}
