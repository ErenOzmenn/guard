//! Alarm ayrıntısı (Faz 8.7, Pilot 1'in ilk teslimi): "bu alarm neden çıktı?" sorusunun cevabı.
//!
//! Alarm (kural, seviye, teknik, kanıt), dayanak olaylar (ham depodan; ilki tetikleyen), aynı hesabın ve aynı
//! IP'nin alarm çevresindeki kayıtları. Ortak IP yalnızca "ilişkili olabilir" ipucudur (NAT), ayrı listelenir.
//! Bu bir GÖSTERİMdir: URL sorgu değerleri `maske::yol_ozeti` ile maskelenir (K1b, alarm metniyle aynı kural).

use crate::ham_depo::{HamDepo, Varlik};
use crate::storage::{KayitliAlarm, OlayDeposu};
use chrono::DateTime;
use serde::Serialize;
use serde_json::Value;
use std::path::Path;

/// İlişkili kayıtların aranacağı aralık: alarmdan bu kadar önce...
const ONCE_MS: i64 = 60 * 60 * 1000;
/// ...ve bu kadar sonra.
const SONRA_MS: i64 = 5 * 60 * 1000;
/// Her listede en çok kayıt.
const ILISKILI_SINIR: i64 = 20;

#[derive(Debug, Serialize)]
pub struct AlarmAyrintisi {
    pub alarm: KayitliAlarm,
    /// "acik", "kapali", panelde "acilamadi" ya da "okunamadi: <neden>".
    pub ham_depo: String,
    /// Dayanak olaylar (kimlik sırasıyla). Ham depoda artık yoksa `{"kimlik":..,"durum":"ham depoda yok"}`.
    pub dayanak: Vec<Value>,
    /// Aynı hesabın (uygulama + kullanıcı) alarm çevresindeki kayıtları.
    pub ayni_hesap: Vec<Value>,
    /// Aynı IP'nin kayıtları: farklı kişiler aynı IP'yi paylaşabilir (NAT), yalnızca ipucu.
    pub ayni_ip_iliskili_olabilir: Vec<Value>,
}

/// Ham olay kaydını gösterim kuralıyla maskeler: yol (bütün sorgu değerleri) ve user-agent.
pub(crate) fn gosterim(mut o: Value) -> Value {
    if let Some(ayrinti) = o.get_mut("ayrinti") {
        if let Some(yol) = ayrinti.get("yol").and_then(Value::as_str).map(crate::maske::yol_ozeti) {
            ayrinti["yol"] = Value::String(yol);
        }
        if let Some(ua) = ayrinti
            .get("user_agent")
            .and_then(Value::as_str)
            .map(crate::detectors::injection::guvenli_ozet)
        {
            ayrinti["user_agent"] = Value::String(ua);
        }
    }
    o
}

/// Alarm ayrıntısı. `ham_yolu`: ham depo dosyası (kapalıysa `None`). Alarm yoksa `Ok(None)`.
pub fn ayrinti(olay_db: &OlayDeposu, ham_yolu: Option<&Path>, id: i64) -> Result<Option<AlarmAyrintisi>, String> {
    let Some(alarm) = olay_db.alarm_getir(id).map_err(|h| h.to_string())? else {
        return Ok(None);
    };
    let mut sonuc = AlarmAyrintisi {
        ham_depo: String::from("kapali"),
        dayanak: Vec::new(),
        ayni_hesap: Vec::new(),
        ayni_ip_iliskili_olabilir: Vec::new(),
        alarm,
    };
    let Some(yol) = ham_yolu else {
        return Ok(Some(sonuc));
    };
    let depo = match HamDepo::salt_okunur_ac(yol) {
        Ok(d) => d,
        Err(h) => {
            sonuc.ham_depo = format!("okunamadi: {h}");
            return Ok(Some(sonuc));
        }
    };
    sonuc.ham_depo = String::from("acik");
    for k in &sonuc.alarm.dayanak {
        let o = depo.oku(k).map_err(|h| h.to_string())?;
        sonuc.dayanak.push(match o {
            Some(o) => gosterim(o),
            None => serde_json::json!({ "kimlik": k, "durum": eksik_nedeni(&depo, k) }),
        });
    }
    let Ok(zaman) = DateTime::parse_from_rfc3339(&sonuc.alarm.zaman) else {
        return Ok(Some(sonuc));
    };
    let ms = zaman.timestamp_millis();
    let (bas, bitis) = (ms - ONCE_MS, ms + SONRA_MS);
    let hesap = sonuc
        .alarm
        .varliklar
        .as_ref()
        .and_then(|v| v.get("hesap"))
        .and_then(Value::as_array)
        .and_then(|h| Some((h.first()?.as_str()?.to_string(), h.get(1)?.as_str()?.to_string())));
    if let Some((uygulama, kullanici)) = hesap {
        sonuc.ayni_hesap = depo
            .varlik_olaylari(&Varlik::Hesap(uygulama, kullanici), bas, bitis, ILISKILI_SINIR)
            .map_err(|h| h.to_string())?
            .into_iter()
            .map(gosterim)
            .collect();
    }
    if sonuc.alarm.ip.parse::<std::net::IpAddr>().is_ok() {
        sonuc.ayni_ip_iliskili_olabilir = depo
            .varlik_olaylari(&Varlik::Ip(sonuc.alarm.ip.clone()), bas, bitis, ILISKILI_SINIR)
            .map_err(|h| h.to_string())?
            .into_iter()
            .map(gosterim)
            .collect();
    }
    Ok(Some(sonuc))
}

/// `--acikla-alarm ID`: ayrıntıyı terminale yazar (salt-okunur). Çıkış kodu: 0, alarm yoksa ya da hata 1.
pub fn komut(olay_db: &Path, ham_yolu: Option<&Path>, id: i64, cikti: &mut dyn std::io::Write) -> i32 {
    use crate::alert::kontrol_kacir;
    let depo = match OlayDeposu::salt_okunur_ac(olay_db) {
        Ok(d) => d,
        Err(h) => {
            let _ = writeln!(cikti, "Hata: {h}");
            return 1;
        }
    };
    let a = match ayrinti(&depo, ham_yolu, id) {
        Ok(Some(a)) => a,
        Ok(None) => {
            let _ = writeln!(cikti, "Hata: {id} numaralı alarm yok");
            return 1;
        }
        Err(h) => {
            let _ = writeln!(cikti, "Hata: {h}");
            return 1;
        }
    };
    let al = &a.alarm;
    let _ = writeln!(
        cikti,
        "Alarm #{} [{}] {} {} {}",
        al.id,
        al.seviye.as_deref().unwrap_or("-"),
        al.tur,
        al.zaman,
        kontrol_kacir(&al.ip)
    );
    let _ = writeln!(
        cikti,
        "Kural: {}  Teknik: {}  Kayıt sürümü: {}",
        al.kural.as_deref().unwrap_or("-"),
        al.teknik.as_deref().unwrap_or("-"),
        al.surum
    );
    let _ = writeln!(cikti, "Açıklama: {}", kontrol_kacir(&al.aciklama));
    for k in al.kanit.iter().flatten() {
        let _ = writeln!(cikti, "  kanıt: {}", kontrol_kacir(k));
    }
    let _ = writeln!(
        cikti,
        "Dayanak olaylar ({} gösteriliyor, toplam {}; ham depo {}):",
        a.dayanak.len(),
        al.dayanak_toplam,
        a.ham_depo
    );
    let satir = |o: &Value| -> String {
        let s = |anahtar: &str| o.get(anahtar).and_then(Value::as_str).unwrap_or("-").to_string();
        // Ham depoda olmayan dayanak: panel gibi nedenini söyle, boş alanları basma.
        if let Some(durum) = o.get("durum").and_then(Value::as_str) {
            return kontrol_kacir(&format!("{}: {durum}", s("kimlik")));
        }
        let ayrinti = o.get("ayrinti").map(|v| v.to_string()).unwrap_or_default();
        kontrol_kacir(&format!(
            "{} {} {} {} ip={} kullanıcı={} {}",
            s("zaman"),
            s("eylem"),
            s("sonuc"),
            s("kimlik"),
            s("kaynak_ip"),
            s("kullanici"),
            ayrinti
        ))
    };
    for o in &a.dayanak {
        let _ = writeln!(cikti, "  {}", satir(o));
    }
    if !a.ayni_hesap.is_empty() {
        let _ = writeln!(cikti, "Aynı hesabın kayıtları:");
        for o in &a.ayni_hesap {
            let _ = writeln!(cikti, "  {}", satir(o));
        }
    }
    if !a.ayni_ip_iliskili_olabilir.is_empty() {
        let _ = writeln!(
            cikti,
            "Aynı IP (ilişkili olabilir; paylaşılan IP farklı kişiler olabilir):"
        );
        for o in &a.ayni_ip_iliskili_olabilir {
            let _ = writeln!(cikti, "  {}", satir(o));
        }
    }
    0
}

/// Dayanak olay ham depoda neden yok? Kimliğin ilk 48 biti olay zamanıdır (UTC ms).
fn eksik_nedeni(depo: &HamDepo, kimlik: &str) -> &'static str {
    let ms = kimlik.get(..12).and_then(|k| i64::from_str_radix(k, 16).ok());
    // Eski ham depoda `bosluklar` tablosu yoktur (salt-okunur açılış oluşturmaz): bilinmiyor sayılır.
    if ms.is_some_and(|ms| depo.bosluk_olaylari(ms, ms).is_ok_and(|n| n > 0)) {
        "ham depoda yok (o sırada ham depo yazılamıyordu)"
    } else {
        "ham depoda yok (silinmiş ya da yazılamamış)"
    }
}

#[cfg(test)]
mod testler {
    use super::*;
    use crate::alert::AlarmToplayici;
    use crate::ayarlar::Ayarlar;
    use crate::isleyici::Isleyici;
    use crate::olay_kaydi::Konum;

    /// Geçici dizinde: satırları ham depo ve olay veritabanıyla işler.
    fn kur(ad: &str, satirlar: &[String]) -> (std::path::PathBuf, std::path::PathBuf) {
        let dizin = std::env::temp_dir().join(format!("pg-ayrinti-{}-{ad}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dizin);
        std::fs::create_dir_all(&dizin).unwrap();
        let (db, ham) = (dizin.join("olaylar.db"), dizin.join("olaylar-ham.db"));
        let depo = OlayDeposu::ac(&db).unwrap();
        let mut i = Isleyici::new(
            &Ayarlar::default(),
            vec![Box::new(depo), Box::new(AlarmToplayici::default())],
        );
        i.ham_depo_bagla(HamDepo::ac(&ham).unwrap(), &Ayarlar::default().ham_depo);
        for (n, s) in satirlar.iter().enumerate() {
            i.satir_isle_konumlu(s, &Konum::dosya(None, n as u64 * 300));
        }
        drop(i);
        (db, ham)
    }

    fn satir(ip: &str, sn: u32, yol: &str, durum: u16) -> String {
        format!("{ip} - - [30/Nov/2026:10:00:{sn:02} +0300] \"GET {yol} HTTP/1.1\" {durum} 10 \"-\" \"x\"")
    }

    #[test]
    fn sqli_ve_brute_force_alarmindan_dayanaga_ulasilir_gosterim_maskeli() {
        let mut satirlar: Vec<String> = (0..6).map(|sn| satir("203.0.113.1", sn, "/giris", 401)).collect();
        satirlar.push(satir("203.0.113.2", 10, "/ara?q=%27%20or%201%3D1--&ref=k9x2", 200));
        let (db, ham) = kur("temel", &satirlar);
        let depo = OlayDeposu::ac(&db).unwrap();
        let alarmlar = depo
            .alarmlari_listele(&crate::storage::AlarmFiltresi {
                limit: 10,
                ..Default::default()
            })
            .unwrap();
        let bf = alarmlar.iter().find(|a| a.tur == "brute_force").unwrap();
        let sqli = alarmlar.iter().find(|a| a.tur == "sql_injection").unwrap();

        let a = ayrinti(&depo, Some(&ham), bf.id).unwrap().unwrap();
        assert_eq!(a.ham_depo, "acik");
        assert_eq!(a.dayanak.len(), 5);
        assert_eq!(a.alarm.dayanak_toplam, 5);
        assert!(a
            .dayanak
            .iter()
            .all(|o| o["eylem"] == "http_istek" && o["sonuc"] == "basarisiz"));
        assert_eq!(a.alarm.seviye.as_deref(), Some("orta"));
        assert_eq!(a.alarm.teknik.as_deref(), Some("T1110.001"));
        // Aynı IP listesi ayrı başlıkta (ilişkili olabilir).
        assert!(!a.ayni_ip_iliskili_olabilir.is_empty());

        let a = ayrinti(&depo, Some(&ham), sqli.id).unwrap().unwrap();
        assert_eq!(a.dayanak.len(), 1);
        let json = serde_json::to_string(&a).unwrap();
        assert!(!json.contains("k9x2"), "gösterimde sorgu değeri maskeli olmalı: {json}");
        // "Neden" kanıttaki eşleşen kural parçasıyla okunabilir.
        assert!(
            a.alarm.kanit.iter().flatten().any(|k| k.contains("eşleşen")),
            "{:?}",
            a.alarm.kanit
        );

        // Ham depo kapalı / alarm yok.
        assert_eq!(ayrinti(&depo, None, sqli.id).unwrap().unwrap().ham_depo, "kapali");
        assert!(ayrinti(&depo, Some(&ham), 9_999).unwrap().is_none());
        // CLI.
        drop(depo);
        let mut cikti = Vec::new();
        assert_eq!(komut(&db, Some(&ham), bf.id, &mut cikti), 0);
        let metin = String::from_utf8(cikti).unwrap();
        assert!(
            metin.contains("Dayanak olaylar (5 gösteriliyor, toplam 5; ham depo acik)"),
            "{metin}"
        );
        let mut cikti = Vec::new();
        assert_eq!(komut(&db, Some(&ham), 9_999, &mut cikti), 1);
        let _ = std::fs::remove_dir_all(db.parent().unwrap());
    }

    /// Ham kayıt silinmişse ayrıntı "ham depoda yok (silinmiş ya da yazılamamış)" der, alarm ve dayanak kimlikleri yine görünür.
    #[test]
    fn silinmis_dayanak_acikca_belirtilir() {
        let satirlar: Vec<String> = vec![satir("203.0.113.3", 1, "/ara?q=%3Cscript%3E", 200)];
        let (db, ham) = kur("silinmis", &satirlar);
        {
            let mut h = HamDepo::ac(&ham).unwrap();
            let gelecek = DateTime::parse_from_rfc3339("2027-06-01T00:00:00+03:00").unwrap();
            assert!(h.temizle(gelecek, 30, u64::MAX).unwrap() > 0);
        }
        let depo = OlayDeposu::ac(&db).unwrap();
        let id = depo
            .alarmlari_listele(&crate::storage::AlarmFiltresi {
                limit: 1,
                ..Default::default()
            })
            .unwrap()[0]
            .id;
        let a = ayrinti(&depo, Some(&ham), id).unwrap().unwrap();
        assert_eq!(a.dayanak[0]["durum"], "ham depoda yok (silinmiş ya da yazılamamış)");
        assert_eq!(a.dayanak[0]["kimlik"], a.alarm.dayanak[0].as_str());
        let _ = std::fs::remove_dir_all(db.parent().unwrap());
    }

    /// 8F.1: yazılamadığı bilinen dayanak, silinmiş olandan ayrılır.
    #[test]
    fn eksik_dayanagin_nedeni() {
        let mut d = HamDepo::bellekte().unwrap();
        let mut bosluk = None;
        crate::ham_depo::Bosluk::ekle(&mut bosluk, "2026-12-27T10:00:00+03:00");
        d.yaz_toplu(&[], std::iter::empty(), bosluk).unwrap();
        let ms = bosluk.unwrap().ilk_ms;
        let kimlik = |ms: i64| format!("{ms:012x}{}", "0".repeat(20));
        assert!(eksik_nedeni(&d, &kimlik(ms)).contains("yazılamıyordu"));
        assert!(eksik_nedeni(&d, &kimlik(ms + 1)).contains("silinmiş"));
        assert!(eksik_nedeni(&d, "ğ").contains("silinmiş"));
    }
}
