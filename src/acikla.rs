//! Explain modu.
//!
//! - `--acikla "LOG SATIRI"`: satırı bağlamsız açıklar (parse sonucu, her dedektörün değerlendirmesi).
//! - `--acikla DOSYA:N`: dosyanın ilk N-1 satırını dedektörlerden geçirip durumu kurar, N'inci satırı
//!   o bağlamda açıklar (brute force sayacı, pencere, baz çizgi gerçek değerleriyle).
//! - `--hesap-acikla KULLANICI`: site veritabanındaki (salt-okunur) olayları işleyip kullanıcının risk
//!   etkenlerini, puanlarını ve skorunu gösterir.
//!
//! Hiçbiri olay veritabanına ya da Telegram'a dokunmaz.

use crate::alert::kontrol_kacir;
use crate::ayarlar::Ayarlar;
use crate::beyaz_liste::BeyazListe;
use crate::detectors::hesap::HesapRiskAnalizcisi;
use crate::isleyici::{dedektorleri_kur, KAYNAK_ERISIM_LOGU};
use crate::olay::Olay;
use crate::olay_kaydi::{Konum, OlayKaydi};
use crate::parser::Parser;
use crate::site_db::SiteVeritabani;
use chrono::Local;
use std::fmt::Write as _;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;

/// `baglam` satırlarını işledikten sonra `satir`ın açıklaması (test edilebilir saf metin).
pub fn acikla_metni(baglam: &[String], satir: &str, ayarlar: &Ayarlar) -> String {
    let parser = Parser::new();
    let mut dedektorler = dedektorleri_kur(ayarlar);
    // Beyaz liste dedektörlerden önce uygulanır (Isleyici ile aynı sıra), bağlam satırlarına da:
    // servis beyaz listeli satırı hiçbir dedektöre vermez, açıklama da aynı durumu kurmalı.
    let beyaz = BeyazListe::kur(&ayarlar.beyaz_liste).ok();
    for b in baglam {
        if let Ok(k) = parser.parse(b) {
            if beyaz.as_ref().is_some_and(|w| w.eslesen(&k).is_some()) {
                continue;
            }
            for d in dedektorler.iter_mut() {
                let _ = d.isle_olay(&Olay::Log(&k));
            }
        }
    }

    let mut m = String::new();
    let _ = writeln!(m, "Satır: {}", kontrol_kacir(&crate::maske::satir_maskele(satir)));
    if !baglam.is_empty() {
        let _ = writeln!(m, "Bağlam: önceki {} satır işlendi", baglam.len());
    }
    let kayit = match parser.parse(satir) {
        Ok(k) => k,
        Err(h) => {
            let _ = writeln!(
                m,
                "Parse: HATA ({}) → satır hiçbir dedektöre gitmez",
                kontrol_kacir(&h.to_string())
            );
            return m;
        }
    };
    let _ = writeln!(
        m,
        "Parse: olay={} (katman {}) ip={} zaman={} metot={} yol={} durum={} ua={}",
        Olay::Log(&kayit).tur_adi(),
        Olay::Log(&kayit).katman().ad(),
        kontrol_kacir(&kayit.ip),
        Olay::Log(&kayit).zaman().to_rfc3339(),
        kontrol_kacir(&kayit.metot),
        crate::maske::yol_ozeti(&kayit.yol),
        kayit.durum,
        kontrol_kacir(&kayit.user_agent)
    );
    // Ortak olay kaydı (8.2): satırın dosyadaki sırası konum olarak kullanılır.
    let ortak = OlayKaydi::logdan(
        kayit.clone(),
        KAYNAK_ERISIM_LOGU,
        &ayarlar.kaynaklar.uygulama,
        &Konum::satir(baglam.len() as u64 + 1),
    );
    let _ = writeln!(
        m,
        "Olay kaydı: kimlik={} ({}) kaynak={} uygulama={} zaman={} kategori={} eylem={} sonuç={} kaynak_ip={} kullanıcı={} makine={}",
        ortak.kimlik,
        Konum::satir(baglam.len() as u64 + 1).metin(),
        ortak.kaynak,
        kontrol_kacir(&ortak.uygulama),
        ortak.zaman.to_rfc3339(),
        ortak.kategori.ad(),
        ortak.eylem,
        ortak.sonuc.ad(),
        kontrol_kacir(ortak.kaynak_ip.as_deref().unwrap_or("-")),
        kontrol_kacir(ortak.kullanici.as_deref().unwrap_or("-")),
        kontrol_kacir(ortak.makine.as_deref().unwrap_or("-")),
    );
    // Ham depoya yazılacak alanlar (8.3, K1b). Bu bir GÖSTERİM: yol gösterim kuralıyla (bütün sorgu
    // değerleri) maskelenir; depoda sır adlı ve token benzeri değerler dışındakiler kalır (7.3 garantisi).
    let mut saklanacak = ortak.saklanacak(&[]);
    if let Some(yol) = saklanacak.ayrinti.get_mut("yol") {
        *yol = serde_json::Value::String(crate::maske::yol_ozeti(&kayit.yol));
    }
    let _ = writeln!(
        m,
        "Saklanacak alanlar (gösterimde sorgu değerleri maskeli): {}",
        kontrol_kacir(&serde_json::to_string(&saklanacak).unwrap_or_default())
    );
    if let Some(beyaz) = &beyaz {
        if let Some(kural) = beyaz.eslesen(&kayit) {
            let _ = writeln!(
                m,
                "Beyaz liste: kural \"{}\" eşleşti → satır hiçbir dedektöre gitmez (yalnızca sayılır)",
                kontrol_kacir(&kural)
            );
            return m;
        }
        if !beyaz.bos_mu() {
            let _ = writeln!(m, "Beyaz liste: hiçbir kural eşleşmedi");
        }
    }
    let adlar: Vec<&str> = dedektorler.iter().map(|d| d.dedektor_adi()).collect();
    let _ = writeln!(m, "Açık dedektörler: {}", adlar.join(", "));

    for d in dedektorler.iter_mut() {
        let _ = writeln!(m, "\n[{}, {}]", d.dedektor_adi(), d.katman().ad());
        for s in d.acikla_olay(&Olay::Log(&kayit)) {
            let _ = writeln!(m, "  {}", kontrol_kacir(&s));
        }
        match d.isle_olay(&Olay::Log(&kayit)) {
            Some(a) => {
                let _ = writeln!(m, "  → ALARM {}: {}", a.tur, kontrol_kacir(&a.aciklama));
                for k in &a.kanit {
                    let _ = writeln!(m, "      kanıt: {}", kontrol_kacir(k));
                }
            }
            None => {
                let _ = writeln!(m, "  → alarm yok");
            }
        }
    }
    m
}

/// `DOSYA:N` biçimini ayırır; dosya yoksa ya da N sayı değilse None (o zaman metin bir log satırıdır).
fn dosya_satiri(hedef: &str) -> Option<(&Path, usize)> {
    let (yol, no) = hedef.rsplit_once(':')?;
    let no: usize = no.parse().ok()?;
    let yol = Path::new(yol);
    (yol.is_file() && no >= 1).then_some((yol, no))
}

pub fn calistir(hedef: &str, ayarlar: &Ayarlar) -> Result<(), String> {
    let metin = match dosya_satiri(hedef) {
        Some((yol, no)) => {
            let dosya = File::open(yol).map_err(|h| format!("{}: {h}", yol.display()))?;
            let mut satirlar = Vec::with_capacity(no);
            for s in BufReader::new(dosya).split(b'\n').take(no) {
                let s = s.map_err(|h| format!("{}: {h}", yol.display()))?;
                satirlar.push(String::from_utf8_lossy(&s).trim_end_matches('\r').to_string());
            }
            if satirlar.len() < no {
                return Err(format!("{} yalnızca {} satır", yol.display(), satirlar.len()));
            }
            let satir = satirlar.pop().unwrap_or_default();
            acikla_metni(&satirlar, &satir, ayarlar)
        }
        None => acikla_metni(&[], hedef, ayarlar),
    };
    print!("{metin}");
    Ok(())
}

/// `--hesap-acikla KULLANICI`: site veritabanını (salt-okunur) baştan işler, kullanıcıyı açıklar.
pub fn hesap_calistir(kullanici: &str, ayarlar: &Ayarlar) -> Result<(), String> {
    let yol = ayarlar.kaynaklar.site_db.trim();
    if yol.is_empty() {
        return Err(String::from(
            "site veritabanı verilmedi (--site-db YOL ya da ayarlar.json)",
        ));
    }
    let mut site = SiteVeritabani::ac(Path::new(yol)).map_err(|h| format!("{yol}: {h}"))?;
    let olaylar: Vec<_> = site
        .yeni_olaylar()
        .map_err(|h| format!("{yol}: {h}"))?
        .into_iter()
        .map(|o| o.olay)
        .collect();
    let mut analizci = HesapRiskAnalizcisi::new(ayarlar.hesap.clone());
    let mut alarmlar = Vec::new();
    for o in &olaylar {
        if let Some(a) = analizci.isle(o) {
            if o.kullanici() == kullanici {
                alarmlar.push(a);
            }
        }
    }
    let simdi = olaylar
        .last()
        .map(|o| o.zaman())
        .unwrap_or_else(|| Local::now().fixed_offset());
    println!(
        "Kullanıcı: {} ({} olay işlendi, salt-okunur)",
        kontrol_kacir(kullanici),
        olaylar.len()
    );
    for s in analizci.kullanici_acikla(kullanici, simdi) {
        println!("  {}", kontrol_kacir(&s));
    }
    if !alarmlar.is_empty() {
        println!("\nBu kullanıcı için üretilen alarmlar:");
        for a in alarmlar {
            println!(
                "  {} {}",
                crate::alert::yerel_zaman(&a.zaman),
                kontrol_kacir(&a.aciklama)
            );
            for k in &a.kanit {
                println!("      kanıt: {}", kontrol_kacir(k));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod testler {
    use super::*;

    fn satir(ip: &str, sn: u32, metot: &str, yol: &str, durum: u16, ua: &str) -> String {
        format!(
            "{ip} - - [28/Nov/2026:10:{:02}:{:02} +0300] \"{metot} {yol} HTTP/1.1\" {durum} 10 \"-\" \"{ua}\"",
            sn / 60,
            sn % 60
        )
    }

    fn alarm_aciklanir(baglam: &[String], son: &str, tur: &str) -> String {
        let m = acikla_metni(baglam, son, &Ayarlar::default());
        assert!(m.contains(&format!("→ ALARM {tur}:")), "{tur} alarmı yok:\n{m}");
        assert!(m.contains("kanıt: kural:"), "{tur} için kural kanıtı yok:\n{m}");
        m
    }

    #[test]
    fn brute_force_neden() {
        let baglam: Vec<String> = (0..4)
            .map(|i| satir("203.0.113.5", i, "POST", "/api/login", 401, "x"))
            .collect();
        let m = alarm_aciklanir(
            &baglam,
            &satir("203.0.113.5", 4, "POST", "/api/login", 401, "x"),
            "brute_force",
        );
        assert!(m.contains("bu satırla 5; eşik 5"), "{m}");
    }

    #[test]
    fn injection_neden() {
        let m = alarm_aciklanir(
            &[],
            &satir("198.51.100.1", 0, "GET", "/a?q=%3Cscript%3E", 200, "x"),
            "xss",
        );
        assert!(m.contains("eşleşen parça: \"<script\""), "{m}");
        alarm_aciklanir(
            &[],
            &satir("198.51.100.1", 0, "GET", "/a?id=1+UNION+SELECT+1", 200, "x"),
            "sql_injection",
        );
    }

    #[test]
    fn tarama_turleri_neden() {
        let m = alarm_aciklanir(&[], &satir("198.51.100.2", 0, "GET", "/.env", 404, "x"), "tarama");
        assert!(m.contains("hassas yol öneki `/.env`"), "{m}");
        alarm_aciklanir(
            &[],
            &satir("198.51.100.3", 0, "GET", "/", 200, "sqlmap/1.8"),
            "saldiri_araci",
        );
        let baglam: Vec<String> = (0..19)
            .map(|i| satir("198.51.100.4", i, "GET", &format!("/x{i}"), 404, "x"))
            .collect();
        alarm_aciklanir(&baglam, &satir("198.51.100.4", 19, "GET", "/x19", 404, "x"), "cok_404");
    }

    #[test]
    fn dagitik_neden_kosullari_gosterir() {
        // 20 farklı yeni IP'den birer deneme; 20'ncisi eşiği aşar (ısınma: yalnızca mutlak eşikler).
        let baglam: Vec<String> = (0..19)
            .map(|i| satir(&format!("2001:db8:9:{i:x}::1"), i * 5, "POST", "/api/login", 401, "x"))
            .collect();
        let m = alarm_aciklanir(
            &baglam,
            &satir("2001:db8:9:ff::1", 100, "POST", "/api/login", 401, "x"),
            "dagitik_giris",
        );
        // Satırdan önceki durum (19 deneme: eşiğin altı) ve alarm kanıtındaki durum (20: eşikte).
        assert!(
            m.contains("✗ başarısız giriş (IP başına en çok 2): 19 (ham 19) ≥ 20"),
            "{m}"
        );
        assert!(m.contains("kanıt: ✓ farklı IP: 20 ≥ 10"), "{m}");
        assert!(m.contains("baz çizgi ısınıyor"), "{m}");
    }

    #[test]
    fn alarm_olmayan_satir_ve_bozuk_satir() {
        let m = acikla_metni(
            &[],
            &satir("192.0.2.1", 0, "GET", "/portfoy", 200, "x"),
            &Ayarlar::default(),
        );
        assert!(!m.contains("ALARM"));
        assert!(m.contains("durum 200 (401/403 değil): sayılmaz"), "{m}");
        let m = acikla_metni(&[], "bozuk\x1b[2J", &Ayarlar::default());
        assert!(m.contains("Parse: HATA"));
        assert!(!m.contains('\x1b'), "kaçış dizisi temizlenmeli");
    }

    #[test]
    fn beyaz_listeye_takilan_kural_gosterilir() {
        let mut ayarlar = Ayarlar::default();
        ayarlar.beyaz_liste.yol_onekleri = vec![String::from("/arama")];
        let s = satir("198.51.100.56", 0, "GET", "/arama?q=sleep+(uyku)+fonu", 200, "x");
        let m = acikla_metni(&[], &s, &ayarlar);
        assert!(m.contains("Beyaz liste: kural \"yol öneki /arama\" eşleşti"), "{m}");
        assert!(!m.contains("ALARM"), "{m}");
        // Kural yokken aynı satır SQLi alarmı (bilinen yanlış pozitif).
        assert!(acikla_metni(&[], &s, &Ayarlar::default()).contains("→ ALARM sql_injection"));
    }

    #[test]
    fn beyaz_listeli_baglam_satirlari_dedektor_durumuna_girmez() {
        // Servisteki gibi: beyaz listeye takılan önceki satırlar brute force sayacını artırmaz.
        let mut ayarlar = Ayarlar::default();
        ayarlar.beyaz_liste.user_agentlar = vec![String::from("izleme-botu")];
        let baglam: Vec<String> = (0..4)
            .map(|i| satir("203.0.113.5", i, "POST", "/api/login", 401, "izleme-botu/1.0"))
            .collect();
        let son = satir("203.0.113.5", 4, "POST", "/api/login", 401, "x");
        let m = acikla_metni(&baglam, &son, &ayarlar);
        assert!(!m.contains("→ ALARM brute_force"), "{m}");
        assert!(m.contains("bu satırla 1; eşik 5"), "{m}");
    }

    #[test]
    fn dosya_satiri_bicimi() {
        assert!(dosya_satiri("203.0.113.5 - - [x]").is_none());
        assert!(dosya_satiri("olmayan.log:3").is_none());
        assert_eq!(dosya_satiri("Cargo.toml:2"), Some((Path::new("Cargo.toml"), 2)));
        assert!(dosya_satiri("Cargo.toml:0").is_none());
    }
}
