// Kayıtlar üzerinde basit istatistikler (tek seferlik tarama: en çok 401/403 alan IP'ler).

use crate::parser::LogKaydi;
use std::collections::HashMap;

/// 401 (yetkisiz) veya 403 (yasak) ise true.
fn reddedildi_mi(kayit: &LogKaydi) -> bool {
    kayit.durum == 401 || kayit.durum == 403
}

/// Okurken tutulan 401/403 sayacı (7.12): kayıtlar biriktirilmez, bellek kayıt sayısıyla değil farklı
/// reddedilen IP sayısıyla büyür.
#[derive(Default)]
pub struct RedSayaci {
    sayaclar: HashMap<String, usize>,
}

impl RedSayaci {
    pub fn ekle(&mut self, kayit: &LogKaydi) {
        if reddedildi_mi(kayit) {
            match self.sayaclar.get_mut(&kayit.ip) {
                Some(adet) => *adet += 1,
                None => {
                    self.sayaclar.insert(kayit.ip.clone(), 1);
                }
            }
        }
    }

    /// En çok 401/403 alan ilk `n` IP (ip, adet).
    /// Sıralama: adet çoktan aza; eşitlikte IP alfabetik (çıktı her seferinde aynı olsun).
    pub fn en_cok(&self, n: usize) -> Vec<(String, usize)> {
        let mut liste: Vec<(String, usize)> = self.sayaclar.iter().map(|(ip, adet)| (ip.clone(), *adet)).collect();
        liste.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        liste.truncate(n);
        liste
    }

    #[cfg(test)]
    pub fn ip_sayisi(&self) -> usize {
        self.sayaclar.len()
    }
}

/// Eski yöntem (bütün kayıtları alır): yalnızca testlerde, `RedSayaci` için başvuru uygulaması.
#[cfg(test)]
pub fn en_cok_reddedilen_ipler(kayitlar: &[LogKaydi], n: usize) -> Vec<(String, usize)> {
    let mut sayaclar: HashMap<&str, usize> = HashMap::new();

    for kayit in kayitlar {
        if reddedildi_mi(kayit) {
            *sayaclar.entry(kayit.ip.as_str()).or_insert(0) += 1;
        }
    }

    let mut liste: Vec<(String, usize)> = sayaclar.into_iter().map(|(ip, adet)| (ip.to_string(), adet)).collect();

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
            oturum: None,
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
            vec![(String::from("192.0.2.3"), 3), (String::from("192.0.2.2"), 2),]
        );
    }

    #[test]
    fn bos_liste_bos_sonuc() {
        assert!(en_cok_reddedilen_ipler(&[], 10).is_empty());
    }

    /// Okurken tutulan sayaç, kayıtları biriktiren eski yöntemle aynı sonucu verir (eşitlik sırası dahil).
    #[test]
    fn sayac_eski_yontemle_ayni_sonuc_esitlik_sirasi_dahil() {
        let mut kayitlar = Vec::new();
        // 12 IP, eşit sayılar bilerek çok (eşitlikte alfabetik sıra denetlensin), araya 200/404.
        for i in 0..600u32 {
            let ip = format!("198.51.100.{}", (i * 7) % 12);
            let durum = [401, 403, 200, 404, 401][(i % 5) as usize];
            kayitlar.push(kayit(&ip, durum));
        }
        let mut sayac = RedSayaci::default();
        for k in &kayitlar {
            sayac.ekle(k);
        }
        for n in [1, 3, 10, 50] {
            assert_eq!(sayac.en_cok(n), en_cok_reddedilen_ipler(&kayitlar, n), "n = {n}");
        }
        assert_eq!(sayac.ip_sayisi(), 12);
    }
}
