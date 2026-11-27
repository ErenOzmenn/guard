// Parça 3: Kayıtlar üzerinde basit istatistikler.

use crate::parser::LogKaydi;
use std::collections::HashMap;

/// 401 (yetkisiz) veya 403 (yasak) ise true.
fn reddedildi_mi(kayit: &LogKaydi) -> bool {
    kayit.durum == 401 || kayit.durum == 403
}

/// En çok 401/403 alan ilk `n` IP'yi (ip, adet) olarak döner.
/// Sıralama: adet çoktan aza; eşitlikte IP alfabetik (çıktı her seferinde aynı olsun).
pub fn en_cok_reddedilen_ipler(kayitlar: &[LogKaydi], n: usize) -> Vec<(String, usize)> {
    let mut sayaclar: HashMap<&str, usize> = HashMap::new();

    for kayit in kayitlar {
        if reddedildi_mi(kayit) {
            *sayaclar.entry(kayit.ip.as_str()).or_insert(0) += 1;
        }
    }

    let mut liste: Vec<(String, usize)> = sayaclar
        .into_iter()
        .map(|(ip, adet)| (ip.to_string(), adet))
        .collect();

    liste.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    liste.truncate(n);
    liste
}

#[cfg(test)]
mod testler {
    use super::*;

    fn kayit(ip: &str, durum: u16) -> LogKaydi {
        LogKaydi {
            ip: ip.to_string(),
            zaman: chrono::DateTime::parse_from_rfc3339("2026-11-27T03:14:01+03:00").unwrap(),
            metot: String::from("POST"),
            yol: String::from("/api/login"),
            durum,
            user_agent: String::from("test"),
        }
    }

    #[test]
    fn sadece_401_ve_403_sayilir() {
        let kayitlar = vec![
            kayit("192.0.2.1", 401),
            kayit("192.0.2.1", 403),
            kayit("192.0.2.1", 200),
            kayit("192.0.2.1", 404),
        ];
        let sonuc = en_cok_reddedilen_ipler(&kayitlar, 10);
        assert_eq!(sonuc, vec![(String::from("192.0.2.1"), 2)]);
    }

    #[test]
    fn coktan_aza_siralanir_ve_n_ile_kesilir() {
        let kayitlar = vec![
            kayit("192.0.2.1", 401),
            kayit("192.0.2.2", 401),
            kayit("192.0.2.2", 401),
            kayit("192.0.2.3", 403),
            kayit("192.0.2.3", 403),
            kayit("192.0.2.3", 403),
        ];
        let sonuc = en_cok_reddedilen_ipler(&kayitlar, 2);
        assert_eq!(
            sonuc,
            vec![
                (String::from("192.0.2.3"), 3),
                (String::from("192.0.2.2"), 2),
            ]
        );
    }

    #[test]
    fn bos_liste_bos_sonuc() {
        assert!(en_cok_reddedilen_ipler(&[], 10).is_empty());
    }
}
