//! Korelasyon motoru (Faz 5.3; tasarım: docs/tasarim-korelasyon.md).
//!
//! Kaydedilmiş alarmları kaynağa (IP, IPv6'da /64) ve hesaba göre "saldırı zincirlerine" bağlar:
//! keşif → ilk erişim → kimlik bilgisi erişimi → etki. Sorgu anında çalışır; denetim kaydına yazmaz.

use crate::detectors::ip_anahtari;
use crate::storage::OlayDeposu;
use chrono::{DateTime, FixedOffset, TimeDelta};
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::net::IpAddr;
use std::path::Path;

/// Aynı kaynağın ya da hesabın iki ardışık alarmı arasında bundan uzun sessizlik yeni zincir başlatır.
pub const ZINCIR_BOSLUGU_DK: i64 = 60;
/// Panel ve CLI'nın değerlendirdiği en çok alarm (en yeniler).
pub const ZINCIR_GIRDI_SINIRI: i64 = 5000;
/// Zincir başına listelenen en çok adım (gerisi `atlanan_adim`'da sayılır).
pub const MAKS_ADIM: usize = 50;
/// Zincir başına listelenen en çok kaynak ve hesap (gerçek kaynak sayısı `kaynak_sayisi`'nda).
pub const MAKS_KAYNAK: usize = 20;

/// Saldırı aşaması. Sıra önemli: `ilerleyen` karşılaştırması bu sırayla yapılır.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Asama {
    Kesif,
    IlkErisim,
    KimlikErisimi,
    Etki,
}

impl Asama {
    pub fn ad(&self) -> &'static str {
        match self {
            Asama::Kesif => "keşif",
            Asama::IlkErisim => "ilk erişim",
            Asama::KimlikErisimi => "kimlik bilgisi erişimi",
            Asama::Etki => "etki",
        }
    }

    /// Yaklaşık MITRE ATT&CK taktiği (projenin eşlemesi; resmî değil).
    pub fn attack_taktigi(&self) -> &'static str {
        match self {
            Asama::Kesif => "TA0043",
            Asama::IlkErisim => "TA0001",
            Asama::KimlikErisimi => "TA0006",
            Asama::Etki => "TA0040",
        }
    }
}

/// Alarm türünün aşaması. Zincire girmeyen türler (TLS, bilinmeyen) için `None`.
pub fn asama(tur: &str) -> Option<Asama> {
    match tur {
        "tarama" | "saldiri_araci" | "cok_404" => Some(Asama::Kesif),
        "sql_injection" | "xss" => Some(Asama::IlkErisim),
        "brute_force" | "dagitik_giris" | "hesap_giris" | "oturum_ele_gecirme" => Some(Asama::KimlikErisimi),
        "hesap_riski" | "id_tarama" => Some(Asama::Etki),
        _ => None,
    }
}

/// Korelasyona giren alarm özeti. `id`: olay veritabanındaki kayıt (ölçümde yoksa `None`).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct ZincirGirdisi {
    pub id: Option<i64>,
    pub tur: String,
    pub ip: String,
    pub zaman: DateTime<FixedOffset>,
    /// (uygulama, kullanıcı)
    pub hesap: Option<(String, String)>,
    /// Kendi IP'si dışında ilgili IP'ler.
    pub ipler: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ZincirAdimi {
    pub id: Option<i64>,
    pub tur: String,
    pub ip: String,
    /// "uygulama/kullanıcı"
    pub hesap: Option<String>,
    pub asama: Asama,
    pub asama_adi: &'static str,
    /// Yaklaşık MITRE ATT&CK taktik kimliği (projenin eşlemesi).
    pub attack_taktigi: &'static str,
    pub zaman: String,
}

/// Ortak kaynak ya da hesapla bağlı alarm dizisi.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Zincir {
    /// İlk kaynak (IP yoksa hesap): başlık için.
    pub kaynak: String,
    /// Alarmların ve denemelerin IP'leri, ilk görülme sırasıyla.
    pub kaynaklar: Vec<String>,
    pub kaynak_sayisi: usize,
    /// "uygulama/kullanıcı"
    pub hesaplar: Vec<String>,
    pub baslangic: String,
    pub bitis: String,
    /// Görülen aşamalar, ilk görülme sırasıyla.
    pub asamalar: Vec<Asama>,
    pub asama_adlari: Vec<&'static str>,
    /// Aşamalar ilk görülme sırasına göre artıyor mu (keşif → ... → etki).
    pub ilerleyen: bool,
    pub alarm_sayisi: usize,
    pub adimlar: Vec<ZincirAdimi>,
    /// `MAKS_ADIM` sınırı yüzünden listelenmeyen adım sayısı.
    pub atlanan_adim: usize,
    /// Girdideki sıra numaraları (ölçüm için; JSON'a yazılmaz).
    #[serde(skip)]
    pub girdi_sirasi: Vec<usize>,
    #[serde(skip)]
    bitis_zamani: Option<DateTime<FixedOffset>>,
}

/// Alarmları birbirine bağlayan ortak özellik.
#[derive(PartialEq, Eq, Hash)]
enum Anahtar<'a> {
    Kaynak(String),
    Hesap(&'a str, &'a str),
}

/// IP olarak çözülebiliyorsa kaynak anahtarı ("dağıtık" ve "-" bir kaynak değildir).
fn kaynak(ip: &str) -> Option<String> {
    ip.trim().parse::<IpAddr>().is_ok().then(|| ip_anahtari(ip))
}

/// Alarmın kendi IP'si ve ilgili IP'leri (ör. denemelerin geldiği), tekrarsız; kendi IP'si önce.
fn alarm_kaynaklari(g: &ZincirGirdisi) -> Vec<String> {
    let mut v: Vec<String> = Vec::new();
    for k in std::iter::once(&g.ip).chain(&g.ipler).filter_map(|ip| kaynak(ip)) {
        if !v.contains(&k) {
            v.push(k);
        }
    }
    v
}

/// Birleşim kümesinin kökü (yol kısaltmalı).
fn kok(ust: &mut [usize], mut i: usize) -> usize {
    while let Some(&u) = ust.get(i).filter(|u| **u != i) {
        let dede = ust.get(u).copied().unwrap_or(u);
        if let Some(x) = ust.get_mut(i) {
            *x = dede;
        }
        i = dede;
    }
    i
}

/// Alarmları zincirlere bağlar. İki alarm aynı kaynağı ya da aynı hesabı paylaşıyor ve o anahtarda aralarında en çok
/// `bosluk` varsa bağlıdır; bağ geçişlidir (A'dan deneme, B'den giriş, B'den tarama tek zincir). Aşaması olmayan
/// türler atlanır. Hangi grubun gösterileceği: `zincir_kur`.
/// Sonuç: aşama sayısı çok olan önce, eşitse son alarmı yeni olan önce.
pub fn zincirle(girdiler: &[ZincirGirdisi], bosluk: TimeDelta) -> Vec<Zincir> {
    let mut sirali: Vec<(usize, &ZincirGirdisi, Asama)> = girdiler
        .iter()
        .enumerate()
        .filter_map(|(i, g)| Some((i, g, asama(&g.tur)?)))
        .collect();
    // Kararlı: aynı zamandaki alarmlar girdi sırasında kalır.
    sirali.sort_by_key(|(_, g, _)| g.zaman);

    let mut ust: Vec<usize> = (0..sirali.len()).collect();
    let mut son_gorulen: HashMap<Anahtar, (usize, DateTime<FixedOffset>)> = HashMap::new();
    for (n, (_, g, _)) in sirali.iter().enumerate() {
        let hesap = g.hesap.as_ref().map(|(u, k)| Anahtar::Hesap(u, k));
        for anahtar in alarm_kaynaklari(g).into_iter().map(Anahtar::Kaynak).chain(hesap) {
            if let Some((onceki, zaman)) = son_gorulen.insert(anahtar, (n, g.zaman)) {
                if g.zaman - zaman <= bosluk {
                    let (a, b) = (kok(&mut ust, onceki), kok(&mut ust, n));
                    if let Some(x) = ust.get_mut(b) {
                        *x = a;
                    }
                }
            }
        }
    }

    let mut gruplar: HashMap<usize, Vec<(usize, Asama)>> = HashMap::new();
    for (n, (i, _, a)) in sirali.iter().enumerate() {
        gruplar.entry(kok(&mut ust, n)).or_default().push((*i, *a));
    }
    let mut zincirler: Vec<Zincir> = gruplar.values().filter_map(|g| zincir_kur(g, girdiler)).collect();
    zincirler.sort_by(|a, b| {
        b.asamalar
            .len()
            .cmp(&a.asamalar.len())
            .then_with(|| b.bitis_zamani.cmp(&a.bitis_zamani))
            .then_with(|| a.kaynak.cmp(&b.kaynak))
            .then_with(|| a.girdi_sirasi.cmp(&b.girdi_sirasi))
    });
    zincirler
}

/// Zaman sıralı grubu zincire çevirir. Zincir sayılması için en az iki aşama; ya da hesabı bilinen bir alarm ve en az
/// iki farklı tür veya kaynak (A'dan deneme, B'den aynı hesaba giriş) gerekir. Aynı kaynaktan aynı türün tekrarı
/// zaten alarm listesinde.
fn zincir_kur(grup: &[(usize, Asama)], girdiler: &[ZincirGirdisi]) -> Option<Zincir> {
    let mut asamalar: Vec<Asama> = Vec::new();
    let mut turler: HashSet<&str> = HashSet::new();
    let mut alarm_ipleri: HashSet<String> = HashSet::new();
    let mut gorulen: HashSet<String> = HashSet::new();
    let mut kaynaklar: Vec<String> = Vec::new();
    let mut hesaplar: Vec<String> = Vec::new();
    for (i, a) in grup {
        let g = girdiler.get(*i)?;
        if !asamalar.contains(a) {
            asamalar.push(*a);
        }
        turler.insert(&g.tur);
        alarm_ipleri.extend(kaynak(&g.ip));
        for k in alarm_kaynaklari(g) {
            if gorulen.insert(k.clone()) && kaynaklar.len() < MAKS_KAYNAK {
                kaynaklar.push(k);
            }
        }
        if let Some((u, k)) = &g.hesap {
            let hesap = format!("{u}/{k}");
            if hesaplar.len() < MAKS_KAYNAK && !hesaplar.contains(&hesap) {
                hesaplar.push(hesap);
            }
        }
    }
    let hesapla_bagli = !hesaplar.is_empty() && (turler.len() >= 2 || alarm_ipleri.len() >= 2);
    if asamalar.len() < 2 && !hesapla_bagli {
        return None;
    }
    let ilk = girdiler.get(grup.first()?.0)?.zaman;
    let son = girdiler.get(grup.last()?.0)?.zaman;
    let adimlar: Vec<ZincirAdimi> = grup
        .iter()
        .take(MAKS_ADIM)
        .filter_map(|(i, a)| {
            let g = girdiler.get(*i)?;
            Some(ZincirAdimi {
                id: g.id,
                tur: g.tur.clone(),
                ip: g.ip.clone(),
                hesap: g.hesap.as_ref().map(|(u, k)| format!("{u}/{k}")),
                asama: *a,
                asama_adi: a.ad(),
                attack_taktigi: a.attack_taktigi(),
                zaman: g.zaman.to_rfc3339(),
            })
        })
        .collect();
    Some(Zincir {
        kaynak: kaynaklar.first().or(hesaplar.first()).cloned().unwrap_or_default(),
        kaynaklar,
        kaynak_sayisi: gorulen.len(),
        hesaplar,
        baslangic: ilk.to_rfc3339(),
        bitis: son.to_rfc3339(),
        ilerleyen: asamalar.len() >= 2 && asamalar.windows(2).all(|w| w[0] < w[1]),
        asama_adlari: asamalar.iter().map(Asama::ad).collect(),
        asamalar,
        alarm_sayisi: grup.len(),
        atlanan_adim: grup.len().saturating_sub(adimlar.len()),
        adimlar,
        girdi_sirasi: grup.iter().map(|(i, _)| *i).collect(),
        bitis_zamani: Some(son),
    })
}

/// Panel ve CLI'nın ortak sonucu.
#[derive(Debug, Serialize)]
pub struct KorelasyonRaporu {
    pub degerlendirilen: usize,
    /// Zamanı okunamadığı için atlanan kayıt.
    pub okunamayan: usize,
    pub sinir: i64,
    pub bosluk_dk: i64,
    pub zincirler: Vec<Zincir>,
}

/// Olay veritabanını SALT-OKUNUR açıp son `ZINCIR_GIRDI_SINIRI` alarmdan zincir raporu üretir.
pub fn rapor(db: &Path) -> Result<KorelasyonRaporu, String> {
    let depo = OlayDeposu::salt_okunur_ac(db)?;
    let (girdiler, okunamayan) = depo
        .zincir_girdileri(ZINCIR_GIRDI_SINIRI)
        .map_err(|h| format!("{}: {h}", db.display()))?;
    Ok(KorelasyonRaporu {
        degerlendirilen: girdiler.len(),
        okunamayan,
        sinir: ZINCIR_GIRDI_SINIRI,
        bosluk_dk: ZINCIR_BOSLUGU_DK,
        zincirler: zincirle(&girdiler, TimeDelta::minutes(ZINCIR_BOSLUGU_DK)),
    })
}

/// `--korelasyon`: zincirleri terminale yazar. Çıkış kodu: 0 (zincir olsun olmasın), hata 1.
pub fn komut(db: &Path, cikti: &mut dyn Write) -> i32 {
    let r = match rapor(db) {
        Ok(r) => r,
        Err(h) => {
            let _ = writeln!(cikti, "Hata: {h}");
            return 1;
        }
    };
    let _ = writeln!(
        cikti,
        "Korelasyon: son {} alarm değerlendirildi (sınır {}, boşluk {} dk){}; {} zincir",
        r.degerlendirilen,
        r.sinir,
        r.bosluk_dk,
        if r.okunamayan > 0 {
            format!(", zamanı okunamayan {} kayıt atlandı", r.okunamayan)
        } else {
            String::new()
        },
        r.zincirler.len()
    );
    for (n, c) in r.zincirler.iter().enumerate() {
        let _ = writeln!(cikti);
        let _ = writeln!(
            cikti,
            "{}. {} | {} → {} | {} alarm | {}{}",
            n + 1,
            konsol_guvenli(&baslik(c)),
            c.baslangic,
            c.bitis,
            c.alarm_sayisi,
            c.asama_adlari.join(" → "),
            if c.ilerleyen { " (ilerleyen)" } else { "" }
        );
        for a in &c.adimlar {
            let id = a.id.map(|i| format!("#{i} ")).unwrap_or_default();
            let _ = writeln!(
                cikti,
                "   {id}{} [{}, {}] {} {}",
                a.zaman,
                a.asama_adi,
                a.attack_taktigi,
                konsol_guvenli(&a.tur),
                konsol_guvenli(&a.ip)
            );
        }
        if c.atlanan_adim > 0 {
            let _ = writeln!(cikti, "   ... {} adım daha", c.atlanan_adim);
        }
    }
    0
}

/// "hesap: site/ayse | 203.0.113.5, 198.51.100.7 (+3)": ilk üç kaynak.
fn baslik(c: &Zincir) -> String {
    let hesap = if c.hesaplar.is_empty() {
        String::new()
    } else {
        format!("hesap: {} | ", c.hesaplar.join(", "))
    };
    let ilk: Vec<&str> = c.kaynaklar.iter().take(3).map(String::as_str).collect();
    let kalan = c.kaynak_sayisi - ilk.len();
    let kalan = if kalan > 0 {
        format!(" (+{kalan})")
    } else {
        String::new()
    };
    format!("{hesap}{}{kalan}", ilk.join(", "))
}

/// Kaynak alanı veritabanından gelir (elle kurcalanmış olabilir): kontrol karakterleri terminale gitmesin.
fn konsol_guvenli(metin: &str) -> String {
    metin.chars().map(|c| if c.is_control() { '?' } else { c }).collect()
}

#[cfg(test)]
mod testler {
    use super::*;

    fn z(dk: i64) -> DateTime<FixedOffset> {
        DateTime::parse_from_rfc3339("2026-11-29T10:00:00+03:00").unwrap() + TimeDelta::minutes(dk)
    }

    fn g(tur: &str, ip: &str, dk: i64) -> ZincirGirdisi {
        ZincirGirdisi {
            id: None,
            tur: tur.to_string(),
            ip: ip.to_string(),
            zaman: z(dk),
            ..Default::default()
        }
    }

    fn h(tur: &str, ip: &str, dk: i64, hesap: &str, ipler: &[&str]) -> ZincirGirdisi {
        ZincirGirdisi {
            hesap: Some((String::from("site"), hesap.to_string())),
            ipler: ipler.iter().map(|s| s.to_string()).collect(),
            ..g(tur, ip, dk)
        }
    }

    /// Tarama ve denemeler A'dan, giriş B'den, sonrası C'den: hesap ve deneme IP'leri üzerinden tek zincir.
    #[test]
    fn ip_degistiren_saldiri_tek_zincir() {
        let (a, b, c) = ("203.0.113.5", "198.51.100.7", "192.0.2.9");
        let girdiler = vec![
            g("tarama", a, 0),
            h("hesap_giris", b, 20, "ayse", &[a]),
            g("sql_injection", b, 30),
            h("hesap_riski", c, 60, "ayse", &[]),
        ];
        let z = zincirle(&girdiler, bosluk());
        assert_eq!(z.len(), 1);
        assert_eq!(z[0].alarm_sayisi, 4);
        assert_eq!(z[0].kaynaklar, [a, b, c]);
        assert_eq!(z[0].hesaplar, ["site/ayse"]);
        assert_eq!(z[0].asamalar.len(), 4);
        // Zaman aralığı bu bağlarda da geçerli.
        let uzak = vec![g("tarama", a, 0), h("hesap_giris", b, 61, "ayse", &[a])];
        assert!(zincirle(&uzak, bosluk()).is_empty());
    }

    #[test]
    fn hesap_bagi_uygulama_ve_kullaniciya_ozel() {
        let (a, b) = ("203.0.113.5", "198.51.100.7");
        // Aynı hesap, iki kaynak: tek aşama olsa da gösterilir, "ilerleyen" değildir.
        let z = zincirle(
            &[h("hesap_giris", a, 0, "ayse", &[]), h("hesap_giris", b, 5, "ayse", &[])],
            bosluk(),
        );
        assert_eq!(z.len(), 1);
        assert!(!z[0].ilerleyen);
        // Başka kullanıcı, başka uygulama ya da aynı kaynaktan aynı tür: zincir yok.
        let mut baska = h("hesap_giris", b, 5, "ayse", &[]);
        baska.hesap = Some((String::from("diger"), String::from("ayse")));
        for ikinci in [
            h("hesap_giris", b, 5, "ali", &[]),
            baska,
            h("hesap_giris", a, 5, "ayse", &[]),
            h("hesap_giris", a, 5, "ali", &[]),
        ] {
            assert!(zincirle(&[h("hesap_giris", a, 0, "ayse", &[]), ikinci], bosluk()).is_empty());
        }
    }

    #[test]
    fn ipsiz_alarm_hesapla_baglanir_kaynak_listesi_sinirli() {
        let ipler: Vec<String> = (1..=40).map(|i| format!("203.0.113.{i}")).collect();
        let ipler: Vec<&str> = ipler.iter().map(String::as_str).collect();
        let z = zincirle(
            &[
                h("hesap_giris", "-", 0, "ayse", &ipler),
                h("hesap_riski", "-", 5, "ayse", &["bozuk"]),
            ],
            bosluk(),
        );
        assert_eq!(z.len(), 1);
        assert_eq!(z[0].kaynaklar.len(), MAKS_KAYNAK);
        assert_eq!(z[0].kaynak_sayisi, 40);
    }

    fn bosluk() -> TimeDelta {
        TimeDelta::minutes(ZINCIR_BOSLUGU_DK)
    }

    #[test]
    fn ayni_kaynagin_asamalari_tek_ilerleyen_zincir() {
        let girdiler = vec![
            g("tarama", "203.0.113.5", 0),
            g("tarama", "203.0.113.5", 2),
            g("sql_injection", "203.0.113.5", 20),
            g("brute_force", "203.0.113.5", 45),
            g("hesap_riski", "203.0.113.5", 70),
        ];
        let zincirler = zincirle(&girdiler, bosluk());
        assert_eq!(zincirler.len(), 1);
        let c = &zincirler[0];
        assert_eq!(c.kaynak, "203.0.113.5");
        assert_eq!(
            c.asamalar,
            vec![Asama::Kesif, Asama::IlkErisim, Asama::KimlikErisimi, Asama::Etki]
        );
        assert!(c.ilerleyen);
        assert_eq!(c.alarm_sayisi, 5);
        assert_eq!(c.adimlar.len(), 5);
        assert_eq!(c.girdi_sirasi, vec![0, 1, 2, 3, 4]);
    }

    #[test]
    fn tek_asamali_kaynak_zincir_sayilmaz() {
        let girdiler = vec![g("tarama", "203.0.113.5", 0), g("cok_404", "203.0.113.5", 5)];
        assert!(zincirle(&girdiler, bosluk()).is_empty());
    }

    #[test]
    fn uzun_sessizlik_zinciri_boler() {
        // 90 dk boşluk: iki ayrı tek aşamalı grup, zincir yok.
        let girdiler = vec![g("tarama", "203.0.113.5", 0), g("brute_force", "203.0.113.5", 90)];
        assert!(zincirle(&girdiler, bosluk()).is_empty());
        // 60 dk tam sınırda: bağlanır.
        let girdiler = vec![g("tarama", "203.0.113.5", 0), g("brute_force", "203.0.113.5", 60)];
        assert_eq!(zincirle(&girdiler, bosluk()).len(), 1);
    }

    #[test]
    fn farkli_kaynaklar_karismaz_ipv6_64_birlesir() {
        let girdiler = vec![
            g("tarama", "203.0.113.5", 0),
            g("brute_force", "203.0.113.6", 5),
            g("tarama", "2001:db8:1:2::1", 0),
            g("xss", "2001:db8:1:2::ffff", 3),
        ];
        let zincirler = zincirle(&girdiler, bosluk());
        assert_eq!(zincirler.len(), 1);
        assert_eq!(zincirler[0].kaynak, "2001:db8:1:2::/64");
    }

    #[test]
    fn ip_olmayan_kaynak_ve_asamasiz_tur_atlanir() {
        let girdiler = vec![
            g("dagitik_giris", "dağıtık", 0),
            g("tarama", "dağıtık", 1),
            g("tarama", "-", 2),
            g("brute_force", "-", 3),
            g("tls_sertifika", "203.0.113.5", 0),
            g("tarama", "203.0.113.5", 1),
        ];
        assert!(zincirle(&girdiler, bosluk()).is_empty());
    }

    #[test]
    fn karisik_sira_ilerleyen_degil_ve_siralama() {
        let girdiler = vec![
            // Kaynak A: önce kaba kuvvet sonra tarama (2 aşama, ilerlemiyor).
            g("brute_force", "203.0.113.7", 0),
            g("tarama", "203.0.113.7", 10),
            // Kaynak B: 3 aşama, daha eski.
            g("tarama", "203.0.113.8", -30),
            g("xss", "203.0.113.8", -25),
            g("brute_force", "203.0.113.8", -20),
        ];
        // Girdi sırası zamana göre değil: motor sıralamalı.
        let zincirler = zincirle(&girdiler, bosluk());
        assert_eq!(zincirler.len(), 2);
        assert_eq!(zincirler[0].kaynak, "203.0.113.8");
        assert!(zincirler[0].ilerleyen);
        assert_eq!(zincirler[1].kaynak, "203.0.113.7");
        assert!(!zincirler[1].ilerleyen);
        assert_eq!(zincirler[1].asamalar, vec![Asama::KimlikErisimi, Asama::Kesif]);
    }

    #[test]
    fn adim_listesi_sinirli_sayim_dogru() {
        let mut girdiler = vec![g("tarama", "203.0.113.9", 0)];
        for i in 0..200 {
            girdiler.push(g("brute_force", "203.0.113.9", 1 + i / 10));
        }
        let zincirler = zincirle(&girdiler, bosluk());
        assert_eq!(zincirler.len(), 1);
        assert_eq!(zincirler[0].alarm_sayisi, 201);
        assert_eq!(zincirler[0].adimlar.len(), MAKS_ADIM);
        assert_eq!(zincirler[0].atlanan_adim, 201 - MAKS_ADIM);
        assert_eq!(zincirler[0].girdi_sirasi.len(), 201);
    }

    #[test]
    fn asama_eslemesi() {
        assert_eq!(asama("cok_404"), Some(Asama::Kesif));
        assert_eq!(asama("oturum_ele_gecirme"), Some(Asama::KimlikErisimi));
        assert_eq!(asama("id_tarama"), Some(Asama::Etki));
        assert_eq!(asama("hesap_giris"), Some(Asama::KimlikErisimi));
        assert_eq!(asama("tls_sertifika"), None);
        assert!(Asama::Kesif < Asama::Etki);
    }
}
