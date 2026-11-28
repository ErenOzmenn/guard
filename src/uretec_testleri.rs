//! Sahte log üretecinin testleri (parser ile uyum dahil). Ana crate'te yalnızca testte derlenir.

use crate::parser::Parser;
use crate::uretec::*;

fn hepsi(ayar: &UretecAyari) -> (Vec<Satir>, Ozet) {
    let mut satirlar = Vec::new();
    let ozet = uret(ayar, |s| satirlar.push(s.clone()));
    (satirlar, ozet)
}

fn kucuk(tohum: u64) -> UretecAyari {
    UretecAyari {
        satir: 20_000,
        tohum,
        yogunluk: 20.0,
        ..Default::default()
    }
}

#[test]
fn ayni_tohum_ayni_log() {
    let (a, _) = hepsi(&kucuk(7));
    let (b, _) = hepsi(&kucuk(7));
    let (c, _) = hepsi(&kucuk(8));
    assert_eq!(a, b);
    assert_ne!(a, c);
}

#[test]
fn istenen_satir_sayisi_ve_ozet_tutarli() {
    let (satirlar, ozet) = hepsi(&kucuk(1));
    assert_eq!(satirlar.len() as u64, 20_000);
    assert_eq!(ozet.toplam, 20_000);
    let saldiri: u64 = ozet.saldirilar.iter().map(|(_, _, s)| s).sum();
    assert_eq!(ozet.normal + saldiri, ozet.toplam);
    assert_eq!(
        satirlar.iter().filter(|s| s.etiket.saldiri_mi()).count() as u64,
        saldiri
    );
    for (tur, bolum, _) in &ozet.saldirilar {
        assert!(*bolum >= 1, "{tur} için bölüm yok");
    }
    assert!(ozet.zor_normal > 0);
}

#[test]
fn parser_her_satiri_okur_ve_zaman_sirali() {
    let parser = Parser::new();
    let (satirlar, _) = hepsi(&kucuk(3));
    let mut onceki = None;
    for s in &satirlar {
        let kayit = parser.parse(&s.metin).unwrap_or_else(|h| panic!("{h}: {}", s.metin));
        assert_eq!(kayit.ip, s.etiket.ip);
        if let Some(o) = onceki {
            assert!(kayit.zaman >= o, "zaman geriye gitti: {}", s.metin);
        }
        onceki = Some(kayit.zaman);
    }
}

fn dagitikli(tohum: u64) -> UretecAyari {
    let mut turler = SALDIRI_TURLERI.to_vec();
    turler.extend(DAGITIK_TURLER);
    UretecAyari {
        turler,
        dagitik_yogunluk: 5.0,
        ..kucuk(tohum)
    }
}

#[test]
fn ipler_belgeleme_bloklarindan() {
    let (satirlar, _) = hepsi(&dagitikli(4));
    for s in &satirlar {
        let ip = &s.etiket.ip;
        let blok_uygun = if s.etiket.saldiri_mi() {
            ip.starts_with("203.0.113.") || ip.starts_with("2001:db8:")
        } else {
            ip.starts_with("192.0.2.") || ip.starts_with("198.51.100.")
        };
        assert!(blok_uygun, "{ip}");
    }
}

#[test]
fn dagitik_turler_varsayilanda_yok() {
    let (satirlar, _) = hepsi(&kucuk(5));
    assert!(satirlar.iter().all(|s| !DAGITIK_TURLER.contains(&s.etiket.tur)));
}

#[test]
fn stuffing_bolumu_cok_ip_ip_basina_az_deneme() {
    let (satirlar, ozet) = hepsi(&dagitikli(6));
    let mut ip_basina: std::collections::HashMap<(u32, &str), usize> = std::collections::HashMap::new();
    for s in satirlar.iter().filter(|s| s.etiket.tur == "stuffing") {
        *ip_basina.entry((s.etiket.bolum, s.etiket.ip.as_str())).or_insert(0) += 1;
        assert!(s.metin.contains("\"POST /giris HTTP/1.1\" 401"));
    }
    assert!(ip_basina.values().all(|n| *n <= 2));
    let bolumler: std::collections::HashSet<u32> = ip_basina.keys().map(|(b, _)| *b).collect();
    for b in bolumler {
        let ip = ip_basina.keys().filter(|(bb, _)| *bb == b).count();
        assert!((150..=400).contains(&ip), "bölüm {b}: {ip} IP");
    }
    assert!(ozet.saldirilar.iter().any(|(t, _, _)| *t == "spray"));
}

#[test]
fn rastgele_aralik_sinirlari() {
    let mut r = Rastgele::new(1);
    for _ in 0..10_000 {
        let x = r.aralik(3, 5);
        assert!((3..=5).contains(&x));
        let f = r.ondalik();
        assert!((0.0..1.0).contains(&f));
    }
    assert_eq!(r.aralik(9, 2), 9);
}
