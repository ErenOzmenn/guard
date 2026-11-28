//! Beyaz liste: güvenilen kaynakların satırları dedektörlere gitmez, ama sayılır.
//!
//! Üç kural türü (ayarlar.json → `beyaz_liste`):
//! - `ipler`: tek IP ya da CIDR ağı (IPv4/IPv6), ör. `192.0.2.10`, `198.51.100.0/24`, `2001:db8::/32`
//! - `yol_onekleri`: istek yolu öneki (sorgu hariç, URL-çözülmüş, küçük harf), ör. `/saglik`
//! - `user_agentlar`: user-agent içinde geçen metin (büyük/küçük harf duyarsız, en az 3 karakter)
//!
//! Kural eşleşen satır dedektörlerin HİÇBİRİNE gitmez (brute force sayacı, popülasyon penceresi ve baz
//! çizgisi de etkilenmez). Görünürlük kaybolmasın diye her kuralın kaç satırı atladığı sayılır (panel,
//! özet). `--acikla` hangi kurala takıldığını gösterir.
//! Dikkat: geniş bir kural (ör. `/` öneki ya da `Mozilla`) her şeyi körleştirir; UA kolayca taklit edilir.

use crate::ayarlar::BeyazListeAyarlari;
use crate::detectors::injection::url_coz;
use crate::parser::LogKaydi;
use std::net::IpAddr;

/// Bir kural listesinde en fazla bu kadar öğe.
pub const MAKS_KURAL: usize = 1_000;
/// User-agent kuralının en kısa uzunluğu ("a" gibi bir kural her şeyi beyaz listeye alırdı).
pub const EN_KISA_UA: usize = 3;

/// IP ağı (CIDR). Tek IP, tam önek uzunluğunda ağdır.
#[derive(Debug, Clone, PartialEq)]
pub struct IpAgi {
    ag: IpAddr,
    onek: u8,
}

impl IpAgi {
    pub fn coz(metin: &str) -> Result<IpAgi, String> {
        let metin = metin.trim();
        let (ip, onek) = match metin.split_once('/') {
            Some((ip, onek)) => (ip, Some(onek)),
            None => (metin, None),
        };
        let ip: IpAddr = ip.parse().map_err(|_| format!("geçersiz IP: {metin}"))?;
        let en_fazla: u8 = if ip.is_ipv4() { 32 } else { 128 };
        let onek = match onek {
            Some(o) => o
                .parse::<u8>()
                .ok()
                .filter(|o| *o <= en_fazla)
                .ok_or_else(|| format!("geçersiz önek uzunluğu: {metin} (0-{en_fazla})"))?,
            None => en_fazla,
        };
        Ok(IpAgi {
            ag: ag_adresi(ip, onek),
            onek,
        })
    }

    pub fn icerir(&self, ip: &IpAddr) -> bool {
        ag_adresi(*ip, self.onek) == self.ag
    }
}

/// Adresin ilk `onek` bitini tutar, gerisini sıfırlar. Aile farklıysa karşılaştırma zaten eşleşmez.
fn ag_adresi(ip: IpAddr, onek: u8) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => {
            let maske = if onek == 0 {
                0
            } else {
                u32::MAX << (32 - u32::from(onek.min(32)))
            };
            IpAddr::V4((u32::from(v4) & maske).into())
        }
        IpAddr::V6(v6) => {
            let maske = if onek == 0 {
                0
            } else {
                u128::MAX << (128 - u32::from(onek.min(128)))
            };
            IpAddr::V6((u128::from(v6) & maske).into())
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct BeyazListe {
    ipler: Vec<(String, IpAgi)>,
    yollar: Vec<String>,
    ualar: Vec<(String, String)>,
}

impl BeyazListe {
    /// Ayarlardan kurar; geçersiz kural varsa açıklayıcı hata (ayar doğrulaması da bunu kullanır).
    pub fn kur(a: &BeyazListeAyarlari) -> Result<BeyazListe, Vec<String>> {
        let mut hatalar = Vec::new();
        for (ad, n) in [
            ("IP", a.ipler.len()),
            ("yol öneki", a.yol_onekleri.len()),
            ("user-agent", a.user_agentlar.len()),
        ] {
            if n > MAKS_KURAL {
                hatalar.push(format!("Beyaz liste: en fazla {MAKS_KURAL} {ad} kuralı ({n} verildi)."));
            }
        }
        let mut ipler = Vec::new();
        for m in &a.ipler {
            match IpAgi::coz(m) {
                Ok(ag) => ipler.push((m.trim().to_string(), ag)),
                Err(h) => hatalar.push(format!("Beyaz liste: {h}")),
            }
        }
        let mut yollar = Vec::new();
        for y in &a.yol_onekleri {
            let y = y.trim();
            if !y.starts_with('/') || y.len() > 200 || y.contains(char::is_whitespace) {
                hatalar.push(format!(
                    "Beyaz liste: yol öneki '/' ile başlamalı, boşluk içermemeli: {y}"
                ));
            } else {
                yollar.push(y.to_lowercase());
            }
        }
        let mut ualar = Vec::new();
        for u in &a.user_agentlar {
            let u = u.trim();
            if u.chars().count() < EN_KISA_UA || u.len() > 200 {
                hatalar.push(format!(
                    "Beyaz liste: user-agent kuralı {EN_KISA_UA}-200 karakter olmalı: {u:?}"
                ));
            } else {
                ualar.push((u.to_string(), u.to_lowercase()));
            }
        }
        if hatalar.is_empty() {
            Ok(BeyazListe { ipler, yollar, ualar })
        } else {
            Err(hatalar)
        }
    }

    pub fn bos_mu(&self) -> bool {
        self.ipler.is_empty() && self.yollar.is_empty() && self.ualar.is_empty()
    }

    /// IP bir kurala uyuyorsa kuralın adı ("ip 198.51.100.0/24").
    pub fn ip_eslesen(&self, ip: &str) -> Option<String> {
        let ip: IpAddr = ip.trim().parse().ok()?;
        self.ipler
            .iter()
            .find(|(_, ag)| ag.icerir(&ip))
            .map(|(m, _)| format!("ip {m}"))
    }

    /// Satır bir kurala uyuyorsa kuralın adı. Sayaçlarda ve `--acikla`'da bu ad kullanılır.
    pub fn eslesen(&self, k: &LogKaydi) -> Option<String> {
        if self.bos_mu() {
            return None;
        }
        if let Some(r) = self.ip_eslesen(&k.ip) {
            return Some(r);
        }
        if !self.yollar.is_empty() {
            let yol = url_coz(&url_coz(k.yol.split('?').next().unwrap_or(""))).to_lowercase();
            if let Some(y) = self.yollar.iter().find(|y| yol.starts_with(y.as_str())) {
                return Some(format!("yol öneki {y}"));
            }
        }
        let ua = k.user_agent.to_lowercase();
        self.ualar
            .iter()
            .find(|(_, kucuk)| ua.contains(kucuk.as_str()))
            .map(|(m, _)| format!("user-agent {m:?}"))
    }
}

#[cfg(test)]
mod testler {
    use super::*;
    use chrono::DateTime;

    fn kayit(ip: &str, yol: &str, ua: &str) -> LogKaydi {
        LogKaydi {
            ip: ip.into(),
            zaman: DateTime::parse_from_rfc3339("2026-11-28T10:00:00+03:00").unwrap(),
            metot: "GET".into(),
            yol: yol.into(),
            durum: 200,
            user_agent: ua.into(),
            oturum: None,
        }
    }

    fn liste(ipler: &[&str], yollar: &[&str], ualar: &[&str]) -> Result<BeyazListe, Vec<String>> {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect();
        BeyazListe::kur(&BeyazListeAyarlari {
            ipler: s(ipler),
            yol_onekleri: s(yollar),
            user_agentlar: s(ualar),
        })
    }

    #[test]
    fn cidr_ipv4_ve_ipv6() {
        let ag = IpAgi::coz("198.51.100.0/24").unwrap();
        assert!(ag.icerir(&"198.51.100.200".parse().unwrap()));
        assert!(!ag.icerir(&"198.51.101.1".parse().unwrap()));
        let tek = IpAgi::coz("192.0.2.10").unwrap();
        assert!(tek.icerir(&"192.0.2.10".parse().unwrap()));
        assert!(!tek.icerir(&"192.0.2.11".parse().unwrap()));
        let v6 = IpAgi::coz("2001:db8:1::/48").unwrap();
        assert!(v6.icerir(&"2001:db8:1:ff::1".parse().unwrap()));
        assert!(!v6.icerir(&"2001:db8:2::1".parse().unwrap()));
        // Aile farklı: eşleşmez. /0 her şeyi (aynı ailede) kapsar.
        assert!(!ag.icerir(&"2001:db8::1".parse().unwrap()));
        assert!(IpAgi::coz("0.0.0.0/0").unwrap().icerir(&"203.0.113.9".parse().unwrap()));
        // Ağ adresi normalize edilir: 198.51.100.77/24 == 198.51.100.0/24
        assert_eq!(IpAgi::coz("198.51.100.77/24").unwrap(), ag);
    }

    #[test]
    fn gecersiz_kurallar_reddedilir() {
        for kotu in ["abc", "192.0.2.0/33", "192.0.2.0/x", "2001:db8::/129", "", "192.0.2.1/"] {
            assert!(IpAgi::coz(kotu).is_err(), "{kotu:?} kabul edildi");
        }
        assert!(liste(&[], &["saglik"], &[]).is_err());
        assert!(liste(&[], &["/sag lik"], &[]).is_err());
        assert!(
            liste(&[], &[], &["ab"]).is_err(),
            "çok kısa UA kuralı her şeyi beyazlatır"
        );
        let cok: Vec<String> = (0..=MAKS_KURAL).map(|i| format!("/y{i}")).collect();
        let cok: Vec<&str> = cok.iter().map(|s| s.as_str()).collect();
        assert!(liste(&[], &cok, &[]).is_err());
    }

    #[test]
    fn eslesme_ve_kural_adi() {
        let b = liste(&["198.51.100.0/24"], &["/saglik"], &["UptimeRobot"]).unwrap();
        assert_eq!(
            b.eslesen(&kayit("198.51.100.9", "/", "x")).as_deref(),
            Some("ip 198.51.100.0/24")
        );
        // Yol: sorgu hariç, iki kez URL-çözülmüş ve küçük harf.
        assert_eq!(
            b.eslesen(&kayit("203.0.113.1", "/%53aglik/db?x=1", "x")).as_deref(),
            Some("yol öneki /saglik")
        );
        assert_eq!(
            b.eslesen(&kayit("203.0.113.1", "/", "Mozilla/5.0 (compatible; uptimerobot/2.0)"))
                .as_deref(),
            Some("user-agent \"UptimeRobot\"")
        );
        assert_eq!(b.eslesen(&kayit("203.0.113.1", "/sagli", "curl")), None);
        // Bozuk IP alanı panik yapmaz, eşleşmez.
        assert_eq!(b.ip_eslesen("-"), None);
    }
}
