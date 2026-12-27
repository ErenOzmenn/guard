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

#[test]
fn zincir_bolumu_tek_ip_uc_asama_sirali_ve_varsayilanda_yok() {
    let (varsayilan, _) = hepsi(&kucuk(9));
    assert!(varsayilan.iter().all(|s| s.etiket.tur != ZINCIR_TURU));

    let ayar = UretecAyari {
        turler: vec![ZINCIR_TURU],
        ..kucuk(9)
    };
    let (satirlar, ozet) = hepsi(&ayar);
    assert_eq!(ozet.saldirilar.len(), 1);
    let parser = Parser::new();
    let mut bolumler: std::collections::BTreeMap<u32, Vec<crate::parser::LogKaydi>> = Default::default();
    for s in satirlar.iter().filter(|s| s.etiket.tur == ZINCIR_TURU) {
        bolumler
            .entry(s.etiket.bolum)
            .or_default()
            .push(parser.parse(&s.metin).unwrap());
    }
    assert!(bolumler.len() >= 2);
    for (b, kayitlar) in &bolumler {
        assert!(
            kayitlar.iter().all(|k| k.ip == kayitlar[0].ip),
            "bölüm {b}: birden çok IP"
        );
        // Aşama: 0 tarama (404), 1 SQLi (GET, 404 değil), 2 kaba kuvvet (POST /giris 401).
        let asama = |k: &crate::parser::LogKaydi| match (k.metot.as_str(), k.durum) {
            (_, 404) => 0,
            ("POST", 401) => 2,
            _ => 1,
        };
        let sira: Vec<u8> = kayitlar.iter().map(asama).collect();
        assert!(sira.windows(2).all(|w| w[0] <= w[1]), "bölüm {b}: aşamalar sırasız");
        for a in 0..3u8 {
            assert!(sira.contains(&a), "bölüm {b}: aşama {a} yok");
        }
        // Aşamalar arası en az 5 dk.
        for a in 0..2u8 {
            let son = kayitlar
                .iter()
                .filter(|k| asama(k) == a)
                .map(|k| k.zaman)
                .max()
                .unwrap();
            let ilk = kayitlar
                .iter()
                .filter(|k| asama(k) == a + 1)
                .map(|k| k.zaman)
                .min()
                .unwrap();
            assert!(
                (ilk - son).num_minutes() >= 5,
                "bölüm {b}: aşama {a}->{} arası kısa",
                a + 1
            );
        }
    }
}

// --- Faz 8.11: JSON uygulama senaryoları ---

#[test]
fn json_senaryosu_tekrarlanabilir_ve_erisim_logundan_bagimsiz() {
    let a = uret_json(&kucuk(7), false, false);
    assert_eq!(a, uret_json(&kucuk(7), false, false));
    assert_ne!(a, uret_json(&kucuk(8), false, false));
    // Erişim logu JSON üretiminden etkilenmez (ayrı rastgele akış): önce/sonra aynı.
    let (once, _) = hepsi(&kucuk(7));
    let _ = uret_json(&kucuk(7), false, false);
    assert_eq!(once, hepsi(&kucuk(7)).0);
}

#[test]
fn json_senaryosu_demo_eslemesiyle_okunur_ve_etiketleri_tutarli() {
    use crate::json_kaynak::{Ceviri, Esleme};
    use crate::olay_kaydi::Konum;
    let esleme = Esleme::metinden(include_str!("../kaynaklar/portfoy-demo.json")).unwrap();
    let satirlar = uret_json(&kucuk(42), false, false);
    let mut onceki = None;
    let mut bolumler = std::collections::BTreeMap::<u32, (u32, u32)>::new();
    let mut notlar = std::collections::BTreeSet::new();
    for (i, s) in satirlar.iter().enumerate() {
        let Ok(Ceviri::Olay(k)) = esleme.cevir(&s.metin, &Konum::satir(i as u64 + 1)) else {
            panic!("eşlenemedi: {}", s.metin);
        };
        assert!(onceki.is_none_or(|o| o <= k.zaman), "zaman sırası bozuk");
        onceki = Some(k.zaman);
        assert_eq!(k.kullanici.as_deref(), Some(s.etiket.hesap.as_str()));
        if s.etiket.bolum > 0 {
            assert_eq!(s.etiket.tur, HESAP_GIRIS_TURU);
            let b = bolumler.entry(s.etiket.bolum).or_default();
            if k.eylem == "authn_login_fail" {
                b.0 += 1;
            } else {
                b.1 += 1;
            }
        }
        notlar.insert(s.etiket.not);
    }
    assert!(!bolumler.is_empty());
    for (bolum, (hata, basari)) in &bolumler {
        assert!(
            (6..=15).contains(hata) && *basari == 1,
            "bölüm {bolum}: {hata} hata, {basari} başarı"
        );
    }
    for not in ["zor:unutkan", "zor:nat", "zor:yanlis_sifre"] {
        assert!(notlar.contains(not), "{not} senaryosu yok: {notlar:?}");
    }
}

/// 8.20: zor bölümler temel olayları değiştirmez (çıkarılınca aynı sıra kalır); üç yeni senaryo da üretilir.
#[test]
fn json_zor_senaryo_temel_olaylari_degistirmez() {
    let temel = uret_json(&kucuk(42), false, false);
    let zor = uret_json(&kucuk(42), true, false);
    let yeni = ["zor:israrci", "zor:ayni_ad", "yavas"];
    let kalan: Vec<_> = zor.iter().filter(|s| !yeni.contains(&s.etiket.not)).cloned().collect();
    assert_eq!(kalan, temel);
    for not in yeni {
        assert!(zor.iter().any(|s| s.etiket.not == not), "{not} yok");
    }
    let ikinci: Vec<_> = zor.iter().filter(|s| s.metin.contains(r#""app":"ikinci""#)).collect();
    assert!(!ikinci.is_empty());
    assert!(ikinci
        .iter()
        .all(|s| s.etiket.not == "zor:ayni_ad" && s.metin.contains("authn_login_success")));
}

/// Yavaş bölümler `zor` olaylarını değiştirmez ve başka hesap kullanır; altı yeni senaryo da üretilir.
#[test]
fn json_yavas_senaryo_oncekileri_degistirmez() {
    let zor = uret_json(&kucuk(42), true, false);
    let hepsi = uret_json(&kucuk(42), false, true);
    let yeni_mi = |s: &&JsonSatir| s.etiket.hesap.starts_with("hedef-") || s.etiket.hesap.starts_with("yavas-k");
    let kalan: Vec<_> = hepsi.iter().filter(|s| !yeni_mi(s)).cloned().collect();
    assert_eq!(kalan, zor);
    for not in [
        "cok_yavas",
        "yavas_dagitik",
        "yavas_sahipli",
        "zor:sahip",
        "zor:eski_istemci",
        "zor:birakan",
    ] {
        assert!(hepsi.iter().any(|s| s.etiket.not == not), "{not} yok");
    }
    let bolumler: std::collections::BTreeSet<u32> = hepsi.iter().map(|s| s.etiket.bolum).collect();
    assert_eq!(
        bolumler.len() as u32,
        bolumler.last().unwrap() + 1,
        "bölüm numaraları kesintisiz (0 = normal)"
    );
}
