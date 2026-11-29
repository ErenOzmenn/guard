//! Korelasyon motoru (Faz 5.3; tasarım: docs/tasarim-korelasyon.md).
//!
//! Kaydedilmiş alarmları kaynağa (IP, IPv6'da /64) göre "saldırı zincirlerine" bağlar:
//! keşif → ilk erişim → kimlik bilgisi erişimi → etki. Sorgu anında çalışır; denetim kaydına yazmaz.

use crate::detectors::ip_anahtari;
use crate::storage::OlayDeposu;
use chrono::{DateTime, FixedOffset, TimeDelta};
use serde::Serialize;
use std::collections::HashMap;
use std::io::Write;
use std::net::IpAddr;
use std::path::Path;

/// Aynı kaynağın iki ardışık alarmı arasında bundan uzun sessizlik yeni zincir başlatır.
pub const ZINCIR_BOSLUGU_DK: i64 = 60;
/// Panel ve CLI'nın değerlendirdiği en çok alarm (en yeniler).
pub const ZINCIR_GIRDI_SINIRI: i64 = 5000;
/// Zincir başına listelenen en çok adım (gerisi `atlanan_adim`'da sayılır).
pub const MAKS_ADIM: usize = 50;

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
        "brute_force" | "dagitik_giris" | "oturum_ele_gecirme" => Some(Asama::KimlikErisimi),
        "hesap_riski" | "id_tarama" => Some(Asama::Etki),
        _ => None,
    }
}

/// Korelasyona giren alarm özeti. `id`: olay veritabanındaki kayıt (ölçümde yoksa `None`).
#[derive(Debug, Clone, PartialEq)]
pub struct ZincirGirdisi {
    pub id: Option<i64>,
    pub tur: String,
    pub ip: String,
    pub zaman: DateTime<FixedOffset>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ZincirAdimi {
    pub id: Option<i64>,
    pub tur: String,
    pub asama: Asama,
    pub asama_adi: &'static str,
    /// Yaklaşık MITRE ATT&CK taktik kimliği (projenin eşlemesi).
    pub attack_taktigi: &'static str,
    pub zaman: String,
}

/// Bir kaynağın aşamalar arası ilerleyen alarm dizisi.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Zincir {
    pub kaynak: String,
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

/// Alarmları zincirlere bağlar. Zincir: aynı kaynak, ardışık alarmlar arası en çok `bosluk`, en az iki farklı
/// aşama. IP olarak çözülemeyen kaynaklar ("dağıtık", "-") ve aşaması olmayan türler atlanır.
/// Sonuç: aşama sayısı çok olan önce, eşitse son alarmı yeni olan önce.
pub fn zincirle(girdiler: &[ZincirGirdisi], bosluk: TimeDelta) -> Vec<Zincir> {
    // Kaynak -> (girdi sırası, aşama), zamana göre sıralanacak.
    let mut kaynaklar: HashMap<String, Vec<(usize, Asama)>> = HashMap::new();
    for (i, g) in girdiler.iter().enumerate() {
        let Some(a) = asama(&g.tur) else { continue };
        if g.ip.trim().parse::<IpAddr>().is_err() {
            continue;
        }
        kaynaklar.entry(ip_anahtari(&g.ip)).or_default().push((i, a));
    }

    let mut zincirler = Vec::new();
    for (kaynak, mut liste) in kaynaklar {
        // Kararlı: aynı zamandaki alarmlar girdi sırasında kalır.
        liste.sort_by_key(|(i, _)| girdiler.get(*i).map(|g| g.zaman));
        let mut grup: Vec<(usize, Asama)> = Vec::new();
        let mut onceki: Option<DateTime<FixedOffset>> = None;
        for (i, a) in liste {
            let Some(g) = girdiler.get(i) else { continue };
            if onceki.is_some_and(|o| g.zaman - o > bosluk) {
                zincirler.extend(zincir_kur(&kaynak, &grup, girdiler));
                grup.clear();
            }
            onceki = Some(g.zaman);
            grup.push((i, a));
        }
        zincirler.extend(zincir_kur(&kaynak, &grup, girdiler));
    }

    zincirler.sort_by(|a, b| {
        b.asamalar
            .len()
            .cmp(&a.asamalar.len())
            .then_with(|| b.bitis_zamani.cmp(&a.bitis_zamani))
            .then_with(|| a.kaynak.cmp(&b.kaynak))
    });
    zincirler
}

/// Zaman sıralı grubu zincire çevirir; iki aşamadan azsa `None`.
fn zincir_kur(kaynak: &str, grup: &[(usize, Asama)], girdiler: &[ZincirGirdisi]) -> Option<Zincir> {
    let mut asamalar: Vec<Asama> = Vec::new();
    for (_, a) in grup {
        if !asamalar.contains(a) {
            asamalar.push(*a);
        }
    }
    if asamalar.len() < 2 {
        return None;
    }
    let zaman = |i: usize| girdiler.get(i).map(|g| g.zaman.to_rfc3339()).unwrap_or_default();
    let ilk = grup.first().map(|(i, _)| *i)?;
    let son = grup.last().map(|(i, _)| *i)?;
    let adimlar: Vec<ZincirAdimi> = grup
        .iter()
        .take(MAKS_ADIM)
        .filter_map(|(i, a)| {
            let g = girdiler.get(*i)?;
            Some(ZincirAdimi {
                id: g.id,
                tur: g.tur.clone(),
                asama: *a,
                asama_adi: a.ad(),
                attack_taktigi: a.attack_taktigi(),
                zaman: g.zaman.to_rfc3339(),
            })
        })
        .collect();
    Some(Zincir {
        kaynak: kaynak.to_string(),
        baslangic: zaman(ilk),
        bitis: zaman(son),
        ilerleyen: asamalar.windows(2).all(|w| w[0] < w[1]),
        asama_adlari: asamalar.iter().map(Asama::ad).collect(),
        asamalar,
        alarm_sayisi: grup.len(),
        atlanan_adim: grup.len().saturating_sub(adimlar.len()),
        adimlar,
        girdi_sirasi: grup.iter().map(|(i, _)| *i).collect(),
        bitis_zamani: girdiler.get(son).map(|g| g.zaman),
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
            konsol_guvenli(&c.kaynak),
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
                "   {id}{} [{}, {}] {}",
                a.zaman,
                a.asama_adi,
                a.attack_taktigi,
                konsol_guvenli(&a.tur)
            );
        }
        if c.atlanan_adim > 0 {
            let _ = writeln!(cikti, "   ... {} adım daha", c.atlanan_adim);
        }
    }
    0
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
        }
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
        assert_eq!(asama("tls_sertifika"), None);
        assert!(Asama::Kesif < Asama::Etki);
    }
}
