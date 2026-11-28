// Çalışma zamanı ayarları: ayarlar.json dosyasında durur, panelden değiştirilebilir.
//
// Dosya yoksa varsayılanlar kullanılır. Dosyada eksik alan varsa o alan için varsayılan
// gelir (`#[serde(default)]`), böylece yeni bir ayar eklediğimizde eski dosyalar bozulmaz.

use serde::{Deserialize, Serialize};
use std::fs;
use std::io;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Ayarlar {
    pub kaynaklar: KaynakAyarlari,
    pub brute_force: BruteForceAyarlari,
    pub injection: InjectionAyarlari,
    pub tarama: TaramaAyarlari,
    pub hesap: HesapAyarlari,
    pub telegram: TelegramAyarlari,
    pub panel: PanelAyarlari,
}

/// Alarm türleri (panelde ve doğrulamada kullanılır).
pub const ALARM_TURLERI: [&str; 7] = [
    "brute_force",
    "sql_injection",
    "xss",
    "tarama",
    "saldiri_araci",
    "cok_404",
    "hesap_riski",
];

/// Keşif / tarama belirtileri.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct TaramaAyarlari {
    /// /.env, /.git, /wp-admin, yedek dosyaları gibi hassas yol denemeleri.
    pub hassas_yol: bool,
    /// sqlmap, hydra, nikto gibi saldırı aracı user-agent'ları.
    pub saldiri_araci: bool,
    /// Kısa sürede çok sayıda 404.
    pub cok_404: bool,
    pub esik_404: usize,
    pub pencere_404_sn: i64,
    /// Aynı IP için aynı türde alarm bu kadar saniye tekrarlanmaz.
    pub tekrar_sn: i64,
}

impl Default for TaramaAyarlari {
    fn default() -> Self {
        TaramaAyarlari {
            hassas_yol: true,
            saldiri_araci: true,
            cok_404: true,
            esik_404: 20,
            pencere_404_sn: 60,
            tekrar_sn: 600,
        }
    }
}

/// Telegram bildirimleri. Bot token'ı burada DEĞİL, .env dosyasında durur (sır).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct TelegramAyarlari {
    pub aktif: bool,
    /// Mesajın gideceği sohbet: kişi/grup için sayı (ör. 123456789, -100...), kanal için @ad.
    pub chat_id: String,
    /// Gönderilecek alarm türleri. Boşsa hepsi.
    pub turler: Vec<String>,
    /// Hız sınırı: bir dakikada en fazla bu kadar mesaj. Fazlası sayılır, sonraki mesajda bildirilir.
    pub dakikada_en_fazla: u32,
}

impl Default for TelegramAyarlari {
    fn default() -> Self {
        TelegramAyarlari {
            aktif: false,
            chat_id: String::new(),
            turler: Vec::new(),
            dakikada_en_fazla: 10,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct KaynakAyarlari {
    /// İzlenecek nginx erişim logu.
    pub log_yolu: String,
    /// Sitenin veritabanı (boşsa hesap analizi kapalı). Salt-okunur açılır.
    pub site_db: String,
    /// Site veritabanının kaç saniyede bir kontrol edileceği.
    pub site_db_kontrol_sn: u64,
}

impl Default for KaynakAyarlari {
    fn default() -> Self {
        KaynakAyarlari {
            log_yolu: String::from("test-data/sample.log"),
            site_db: String::new(),
            site_db_kontrol_sn: 5,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct BruteForceAyarlari {
    pub aktif: bool,
    /// Bu kadar başarısız deneme...
    pub esik: usize,
    /// ...bu kadar saniye içinde olursa alarm.
    pub pencere_sn: i64,
}

impl Default for BruteForceAyarlari {
    fn default() -> Self {
        BruteForceAyarlari {
            aktif: true,
            esik: 5,
            pencere_sn: 60,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct InjectionAyarlari {
    pub sql: bool,
    pub xss: bool,
}

impl Default for InjectionAyarlari {
    fn default() -> Self {
        InjectionAyarlari { sql: true, xss: true }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct HesapAyarlari {
    pub aktif: bool,
    /// Bu skora ulaşınca alarm.
    pub esik: u32,
    /// Skorun hesaplandığı pencere (dakika).
    pub pencere_dk: i64,
    /// Alarmdan sonra skor en az bu kadar artarsa yeni alarm.
    pub yukselme: u32,
    /// "Kısa sürede" girişler için pencere (dakika).
    pub giris_penceresi_dk: i64,
    /// Şifre değişikliğinden sonra bu kadar dakika içindeki büyük işlem şüpheli.
    pub sifre_sonrasi_dk: i64,
    /// İşlem, kullanıcının medyan işleminin bu katıysa olağan dışı.
    pub hacim_carpani: f64,
    /// Hacim kıyası için gereken en az geçmiş işlem sayısı.
    pub min_gecmis: usize,
    pub puanlar: HesapPuanlari,
}

impl Default for HesapAyarlari {
    fn default() -> Self {
        HesapAyarlari {
            aktif: true,
            esik: 60,
            pencere_dk: 60,
            yukselme: 30,
            giris_penceresi_dk: 10,
            sifre_sonrasi_dk: 30,
            hacim_carpani: 5.0,
            min_gecmis: 3,
            puanlar: HesapPuanlari::default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct HesapPuanlari {
    pub basarisiz_sonrasi_giris: u32,
    pub yeni_ip: u32,
    pub eszamanli_ip: u32,
    pub sifre_degisikligi: u32,
    pub buyuk_islem: u32,
    pub sifre_sonrasi_buyuk_islem: u32,
}

impl Default for HesapPuanlari {
    fn default() -> Self {
        HesapPuanlari {
            basarisiz_sonrasi_giris: 25,
            yeni_ip: 15,
            eszamanli_ip: 30,
            sifre_degisikligi: 10,
            buyuk_islem: 30,
            sifre_sonrasi_buyuk_islem: 40,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PanelAyarlari {
    pub port: u16,
}

impl Default for PanelAyarlari {
    fn default() -> Self {
        PanelAyarlari { port: 8080 }
    }
}

impl Ayarlar {
    /// Dosyadan okur; dosya yoksa varsayılanları döner.
    pub fn yukle(yol: &Path) -> io::Result<Ayarlar> {
        let metin = match fs::read_to_string(yol) {
            Ok(m) => m,
            Err(hata) if hata.kind() == io::ErrorKind::NotFound => return Ok(Ayarlar::default()),
            Err(hata) => return Err(hata),
        };
        let ayarlar: Ayarlar = serde_json::from_str(&metin)
            .map_err(|hata| io::Error::new(io::ErrorKind::InvalidData, format!("ayarlar.json okunamadı: {hata}")))?;
        ayarlar
            .dogrula()
            .map_err(|hatalar| io::Error::new(io::ErrorKind::InvalidData, hatalar.join("; ")))?;
        Ok(ayarlar)
    }

    /// Önce geçici dosyaya yazar, sonra yerine taşır: yazma yarıda kesilirse
    /// (elektrik, çökme) eski dosya bozulmadan kalır.
    pub fn kaydet(&self, yol: &Path) -> io::Result<()> {
        let metin = serde_json::to_string_pretty(self).map_err(io::Error::other)?;
        let gecici = yol.with_extension("json.tmp");
        fs::write(&gecici, metin)?;
        fs::rename(&gecici, yol)
    }

    /// Mantıksız değerleri reddeder. Panelden gelen her değişiklik buradan geçer.
    pub fn dogrula(&self) -> Result<(), Vec<String>> {
        let mut h = Vec::new();
        let k = &self.kaynaklar;
        if k.log_yolu.trim().is_empty() {
            h.push("Log dosyası yolu boş olamaz.".to_string());
        }
        if !(1..=3600).contains(&k.site_db_kontrol_sn) {
            h.push("Site DB kontrol aralığı 1-3600 sn olmalı.".to_string());
        }

        let b = &self.brute_force;
        if !(2..=10_000).contains(&b.esik) {
            h.push("Brute force eşiği 2-10000 olmalı.".to_string());
        }
        if !(1..=86_400).contains(&b.pencere_sn) {
            h.push("Brute force penceresi 1-86400 sn olmalı.".to_string());
        }

        let t = &self.tarama;
        if !(2..=10_000).contains(&t.esik_404) {
            h.push("404 eşiği 2-10000 olmalı.".to_string());
        }
        if !(1..=86_400).contains(&t.pencere_404_sn) {
            h.push("404 penceresi 1-86400 sn olmalı.".to_string());
        }
        if !(0..=86_400).contains(&t.tekrar_sn) {
            h.push("Tarama alarmı tekrar süresi 0-86400 sn olmalı.".to_string());
        }

        let s = &self.hesap;
        if !(1..=10_000).contains(&s.esik) {
            h.push("Hesap risk eşiği 1-10000 olmalı.".to_string());
        }
        for (ad, deger) in [
            ("Risk penceresi", s.pencere_dk),
            ("Giriş penceresi", s.giris_penceresi_dk),
            ("Şifre sonrası süre", s.sifre_sonrasi_dk),
        ] {
            if !(1..=10_080).contains(&deger) {
                h.push(format!("{ad} 1-10080 dk olmalı."));
            }
        }
        if !s.hacim_carpani.is_finite() || s.hacim_carpani < 1.0 || s.hacim_carpani > 1000.0 {
            h.push("Hacim çarpanı 1-1000 olmalı.".to_string());
        }
        if !(1..=1000).contains(&s.min_gecmis) {
            h.push("En az geçmiş işlem 1-1000 olmalı.".to_string());
        }

        let t = &self.telegram;
        let chat = t.chat_id.trim();
        if t.aktif && chat.is_empty() {
            h.push("Telegram açıkken sohbet kimliği (chat id) boş olamaz.".to_string());
        }
        if !chat.is_empty() && !chat_id_gecerli(chat) {
            h.push("Sohbet kimliği bir sayı (ör. 123456789, -1001234567890) ya da @kanal_adi olmalı.".to_string());
        }
        if let Some(bilinmeyen) = t.turler.iter().find(|tur| !ALARM_TURLERI.contains(&tur.as_str())) {
            h.push(format!("Bilinmeyen alarm türü: {bilinmeyen}"));
        }
        if !(1..=60).contains(&t.dakikada_en_fazla) {
            h.push("Telegram hız sınırı dakikada 1-60 mesaj olmalı.".to_string());
        }

        if self.panel.port < 1024 {
            h.push("Panel portu 1024-65535 olmalı.".to_string());
        }

        if h.is_empty() {
            Ok(())
        } else {
            Err(h)
        }
    }
}

/// "123456789", "-1001234567890" ya da "@kanal_adi" (5-32 karakter, harf/rakam/_).
pub fn chat_id_gecerli(chat: &str) -> bool {
    if let Some(ad) = chat.strip_prefix('@') {
        return (5..=32).contains(&ad.len()) && ad.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    }
    let rakamlar = chat.strip_prefix('-').unwrap_or(chat);
    !rakamlar.is_empty() && rakamlar.len() <= 20 && rakamlar.chars().all(|c| c.is_ascii_digit())
}

#[cfg(test)]
mod testler {
    use super::*;

    #[test]
    fn telegram_dogrulama() {
        let mut a = Ayarlar::default();
        a.telegram.aktif = true;
        assert!(a.dogrula().is_err(), "aktif ama chat id boş");

        for gecerli in ["123456789", "-1001234567890", "@portfoy_alarm"] {
            a.telegram.chat_id = gecerli.into();
            assert!(a.dogrula().is_ok(), "{gecerli} geçerli olmalı");
        }
        for gecersiz in ["abc", "12 34", "@a", "-", "@kanal adı"] {
            a.telegram.chat_id = gecersiz.into();
            assert!(a.dogrula().is_err(), "{gecersiz} geçersiz olmalı");
        }

        a.telegram.chat_id = "123".into();
        a.telegram.turler = vec!["xss".into(), "uydurma".into()];
        assert!(a.dogrula().is_err());
    }

    #[test]
    fn varsayilanlar_gecerli() {
        assert!(Ayarlar::default().dogrula().is_ok());
    }

    #[test]
    fn eksik_alanlar_varsayilanla_dolar() {
        let a: Ayarlar = serde_json::from_str(r#"{"brute_force": {"esik": 10}}"#).unwrap();
        assert_eq!(a.brute_force.esik, 10);
        assert_eq!(a.brute_force.pencere_sn, 60);
        assert_eq!(a.hesap, HesapAyarlari::default());
    }

    #[test]
    fn mantiksiz_degerler_reddedilir() {
        let mut a = Ayarlar::default();
        a.brute_force.esik = 0;
        a.hesap.hacim_carpani = f64::NAN;
        a.kaynaklar.log_yolu = String::from("  ");
        let hatalar = a.dogrula().unwrap_err();
        assert_eq!(hatalar.len(), 3);
    }

    #[test]
    fn kaydet_ve_yukle() {
        let yol = std::env::temp_dir().join(format!("pg-ayar-{}.json", std::process::id()));
        let mut a = Ayarlar::default();
        a.hesap.esik = 75;
        a.kaydet(&yol).unwrap();
        assert_eq!(Ayarlar::yukle(&yol).unwrap(), a);
        let _ = fs::remove_file(&yol);
    }

    #[test]
    fn olmayan_dosya_varsayilan_doner() {
        let yol = Path::new("kesinlikle-olmayan-ayarlar-dosyasi.json");
        assert_eq!(Ayarlar::yukle(yol).unwrap(), Ayarlar::default());
    }
}
