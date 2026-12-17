// Telegram bildirim kanalı.
//
// GÜVENLİK
// - Bot token'ı bir paroladır: sadece TELEGRAM_BOT_TOKEN ortam değişkeninden ya da .env
//   dosyasından okunur. ayarlar.json'a, panele, loglara ve hata mesajlarına asla yazılmaz.
//   Token istek adresinin (URL) içinde gittiği için ağ hatalarında URL hata mesajından silinir.
// - Mesajlar düz metin gönderilir (parse_mode yok): saldırganın alarm açıklamasına koyduğu
//   metin Telegram'da biçimlendirme ya da tıklanabilir bağlantıya dönüşmez.
//
// Alarmlar ana döngüyü bekletmesin diye ağ isteği ayrı bir görevde (task) yapılır;
// kanal sadece mesajı kuyruğa koyar.

use crate::alert::AlarmKanali;
use crate::ayarlar::Ayarlar;
use crate::detectors::Alarm;
use crate::isleyici::CalismaDurumu;
use chrono::Local;
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::fs;
use std::io;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::watch;

const TOKEN_DEGISKENI: &str = "TELEGRAM_BOT_TOKEN";
/// Telegram mesaj sınırı 4096 karakter; açıklamayı bunun altında tutuyoruz.
const ACIKLAMA_SINIRI: usize = 3000;

/// Telegram Bot API istemcisi. `Clone`: içindeki HTTP istemcisi ucuzca kopyalanır,
/// aynı bağlantı havuzunu paylaşır (panel ve kanal aynı istemciyi kullanır).
#[derive(Clone)]
pub struct TelegramIstemci {
    http: reqwest::Client,
    token: Option<String>,
}

/// Bir sohbet (kişi, grup ya da kanal).
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct Sohbet {
    pub chat_id: String,
    pub ad: String,
    pub tur: String,
}

impl TelegramIstemci {
    /// Token'ı ortam değişkeninden, yoksa .env dosyasından okur.
    pub fn yukle() -> Self {
        let token = token_bul(Path::new(".env"));
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap_or_default();
        TelegramIstemci { http, token }
    }

    /// Testler için: token'sız istemci (`.env` okunmaz, hiçbir şey gönderilemez).
    #[cfg(test)]
    pub fn tokensiz() -> Self {
        TelegramIstemci {
            http: reqwest::Client::new(),
            token: None,
        }
    }

    pub fn token_var(&self) -> bool {
        self.token.is_some()
    }

    fn adres(&self, metot: &str) -> Result<String, String> {
        match &self.token {
            Some(token) => Ok(format!("https://api.telegram.org/bot{token}/{metot}")),
            None => Err(format!("{TOKEN_DEGISKENI} tanımlı değil (.env dosyasına ekleyin)")),
        }
    }

    /// Bot API'ye istek atar, `result` alanını döner. Hata mesajında token bulunmaz.
    async fn cagir(&self, metot: &str, govde: Value) -> Result<Value, String> {
        let adres = self.adres(metot)?;
        let cevap = self
            .http
            .post(adres)
            .json(&govde)
            .send()
            .await
            .map_err(|hata| format!("Telegram'a ulaşılamadı: {}", hata.without_url()))?;
        let durum = cevap.status();
        let veri: Value = cevap
            .json()
            .await
            .map_err(|hata| format!("Telegram cevabı okunamadı: {}", hata.without_url()))?;

        if veri["ok"].as_bool() == Some(true) {
            return Ok(veri["result"].clone());
        }
        let aciklama = veri["description"].as_str().unwrap_or("bilinmeyen hata");
        Err(match durum.as_u16() {
            401 | 404 => format!("Bot token geçersiz ({aciklama})"),
            _ => format!("Telegram hatası {}: {aciklama}", durum.as_u16()),
        })
    }

    pub async fn mesaj_gonder(&self, chat_id: &str, metin: &str) -> Result<(), String> {
        self.cagir(
            "sendMessage",
            json!({ "chat_id": chat_id, "text": metin, "disable_web_page_preview": true }),
        )
        .await
        .map(|_| ())
    }

    /// Bota son mesaj atan / botu ekleyen sohbetler. Kullanıcı chat id'sini buradan bulur:
    /// önce Telegram'da bota bir mesaj yazar, sonra panelde "Sohbetleri bul"a basar.
    pub async fn son_sohbetler(&self) -> Result<Vec<Sohbet>, String> {
        let guncellemeler = self.cagir("getUpdates", json!({ "limit": 50 })).await?;
        Ok(sohbetleri_cikar(&guncellemeler))
    }
}

/// getUpdates cevabından benzersiz sohbetleri çıkarır.
fn sohbetleri_cikar(guncellemeler: &Value) -> Vec<Sohbet> {
    let mut sohbetler: Vec<Sohbet> = Vec::new();
    let Some(liste) = guncellemeler.as_array() else {
        return sohbetler;
    };
    for g in liste {
        let ileti = ["message", "edited_message", "channel_post", "my_chat_member"]
            .iter()
            .find_map(|alan| g.get(*alan));
        let Some(chat) = ileti.and_then(|i| i.get("chat")) else {
            continue;
        };
        let Some(id) = chat["id"].as_i64() else {
            continue;
        };
        let ad = ["title", "username", "first_name"]
            .iter()
            .find_map(|alan| chat[*alan].as_str())
            .unwrap_or("(adsız)")
            .to_string();
        let sohbet = Sohbet {
            chat_id: id.to_string(),
            ad,
            tur: chat["type"].as_str().unwrap_or("").to_string(),
        };
        if !sohbetler.iter().any(|s| s.chat_id == sohbet.chat_id) {
            sohbetler.push(sohbet);
        }
    }
    sohbetler
}

/// Token'ı bulur: önce ortam değişkeni, sonra .env dosyası. Biçimi bozuksa yok sayılır
/// (token URL'ye yerleştirildiği için yalnızca beklenen karakterlere izin veriyoruz).
fn token_bul(env_dosyasi: &Path) -> Option<String> {
    let aday = std::env::var(TOKEN_DEGISKENI)
        .ok()
        .filter(|t| !t.trim().is_empty())
        .or_else(|| env_dosyasindan_oku(env_dosyasi, TOKEN_DEGISKENI))?;
    let aday = aday.trim().to_string();
    if token_gecerli(&aday) {
        Some(aday)
    } else {
        eprintln!("Uyarı: {TOKEN_DEGISKENI} beklenen biçimde değil (123456:ABC... olmalı), yok sayıldı.");
        None
    }
}

/// Basit .env okuyucu: `ANAHTAR=deger` satırları; # ile başlayanlar yorum; tırnaklar atılır.
/// Not: ortam değişkenini DEĞİŞTİRMEZ (çok iş parçacıklı programda bu güvenli değil),
/// sadece istenen değeri okuyup döner.
fn env_dosyasindan_oku(yol: &Path, anahtar: &str) -> Option<String> {
    let metin = fs::read_to_string(yol).ok()?;
    for satir in metin.lines() {
        let satir = satir.trim();
        if satir.is_empty() || satir.starts_with('#') {
            continue;
        }
        let Some((ad, deger)) = satir.split_once('=') else {
            continue;
        };
        if ad.trim() == anahtar {
            let deger = deger.trim().trim_matches(|c| c == '"' || c == '\'');
            return (!deger.is_empty()).then(|| deger.to_string());
        }
    }
    None
}

/// Telegram bot token biçimi: "<sayı>:<harf, rakam, _ ve ->"
fn token_gecerli(token: &str) -> bool {
    let Some((bot_id, gizli)) = token.split_once(':') else {
        return false;
    };
    !bot_id.is_empty()
        && bot_id.chars().all(|c| c.is_ascii_digit())
        && gizli.len() >= 30
        && gizli.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

/// Dakikalık hız sınırı (kayan pencere).
#[derive(Default)]
struct HizSiniri {
    gonderimler: VecDeque<Instant>,
}

impl HizSiniri {
    fn izin_ver(&mut self, simdi: Instant, dakikada_en_fazla: u32) -> bool {
        while let Some(&ilk) = self.gonderimler.front() {
            if simdi.duration_since(ilk) >= Duration::from_secs(60) {
                self.gonderimler.pop_front();
            } else {
                break;
            }
        }
        if self.gonderimler.len() < dakikada_en_fazla as usize {
            self.gonderimler.push_back(simdi);
            true
        } else {
            false
        }
    }
}

/// Alarmdan Telegram mesajı (düz metin).
pub(crate) fn mesaj_metni(alarm: &Alarm, bastirilan: u32) -> String {
    let mut aciklama: String = alarm.aciklama.chars().take(ACIKLAMA_SINIRI).collect();
    if alarm.aciklama.chars().count() > ACIKLAMA_SINIRI {
        aciklama.push('…');
    }
    let mut metin = format!(
        "⚠️ portfoy-guard: {}\nZaman: {}\nIP: {}\n\n{}",
        alarm.tur,
        crate::alert::yerel_zaman(&alarm.zaman),
        alarm.ip,
        aciklama
    );
    if bastirilan > 0 {
        metin.push_str(&format!(
            "\n\n(+{bastirilan} alarm hız sınırı ya da kuyruk taşması nedeniyle gönderilmedi; ayrıntı panelde)"
        ));
    }
    metin
}

/// Gönderilmeyi bekleyen en fazla mesaj (7.10). Gönderim yavaşsa (ağ yok, 10 sn zaman aşımı) kuyruk büyümesin.
pub const TELEGRAM_KUYRUK_SINIRI: usize = 100;

/// Kuyruktaki mesaj. `bastirilan`: metnin içinde "+N gönderilmedi" diye bildirdiği alarm sayısı (mesaj
/// atılırsa bu sayı kaybolmasın diye).
#[derive(Debug, Clone)]
pub(crate) struct KuyrukMesaji {
    chat_id: String,
    pub(crate) metin: String,
    pub(crate) bastirilan: u32,
}

/// Sınırlı gönderim kuyruğu: dolunca EN ESKİ mesaj atılır (yeni alarm daha değerli), atılan döndürülür.
#[derive(Default)]
pub(crate) struct TelegramKuyrugu {
    ic: Mutex<VecDeque<KuyrukMesaji>>,
    uyari: tokio::sync::Notify,
}

impl TelegramKuyrugu {
    /// Mesajı ekler; kuyruk doluysa en eskiyi atıp döndürür.
    fn ekle(&self, m: KuyrukMesaji) -> Option<KuyrukMesaji> {
        let atilan = match self.ic.lock() {
            Ok(mut ic) => {
                let atilan = if ic.len() >= TELEGRAM_KUYRUK_SINIRI {
                    ic.pop_front()
                } else {
                    None
                };
                ic.push_back(m);
                atilan
            }
            Err(_) => Some(m),
        };
        self.uyari.notify_one();
        atilan
    }

    /// Sıradaki mesajı bekler. (`notify_one` bekleyen yokken izni saklar: ekle/al yarışında kayıp yok.)
    async fn al(&self) -> KuyrukMesaji {
        loop {
            if let Some(m) = self.ic.lock().ok().and_then(|mut ic| ic.pop_front()) {
                return m;
            }
            self.uyari.notified().await;
        }
    }

    #[cfg(test)]
    fn uzunluk(&self) -> usize {
        self.ic.lock().map(|ic| ic.len()).unwrap_or(0)
    }

    #[cfg(test)]
    fn hepsi(&self) -> Vec<KuyrukMesaji> {
        self.ic
            .lock()
            .map(|ic| ic.iter().cloned().collect())
            .unwrap_or_default()
    }
}

/// Alarmları Telegram'a gönderen kanal.
pub struct TelegramKanali {
    ayarlar: watch::Receiver<Ayarlar>,
    kuyruk: Arc<TelegramKuyrugu>,
    hiz: HizSiniri,
    /// Henüz bir mesajda bildirilmemiş, gönderilmeyen alarm sayısı (hız sınırı + kuyruk taşması).
    bastirilan: u32,
    durum: Arc<CalismaDurumu>,
}

impl TelegramKanali {
    /// Kuyruğu verilen kanal (gönderim görevi yok; `baslat` ve testler kullanır).
    fn kuyrukla(ayarlar: watch::Receiver<Ayarlar>, kuyruk: Arc<TelegramKuyrugu>, durum: Arc<CalismaDurumu>) -> Self {
        TelegramKanali {
            ayarlar,
            kuyruk,
            hiz: HizSiniri::default(),
            bastirilan: 0,
            durum,
        }
    }

    /// Gönderim görevini başlatır ve kanalı döner.
    pub fn baslat(istemci: TelegramIstemci, ayarlar: watch::Receiver<Ayarlar>, durum: Arc<CalismaDurumu>) -> Self {
        let kuyruk = Arc::new(TelegramKuyrugu::default());
        let gorev_kuyrugu = kuyruk.clone();
        let gorev_durumu = durum.clone();
        tokio::spawn(async move {
            let durum = gorev_durumu;
            loop {
                let KuyrukMesaji { chat_id, metin, .. } = gorev_kuyrugu.al().await;
                let sonuc = istemci.mesaj_gonder(&chat_id, &metin).await;
                let saat = Local::now().format("%H:%M:%S");
                match sonuc {
                    Ok(()) => CalismaDurumu::yaz(&durum.telegram_durumu, format!("çalışıyor (son gönderim {saat})")),
                    Err(hata) => {
                        eprintln!("Uyarı: Telegram'a gönderilemedi: {hata}");
                        CalismaDurumu::yaz(&durum.telegram_durumu, format!("hata ({saat}): {hata}"));
                    }
                }
            }
        });
        TelegramKanali::kuyrukla(ayarlar, kuyruk, durum)
    }
}

impl AlarmKanali for TelegramKanali {
    fn ad(&self) -> &'static str {
        "telegram"
    }

    fn gonder(&mut self, alarm: &Alarm) -> io::Result<()> {
        // Her alarmda güncel ayarlara bakılır: panelden yapılan değişiklik hemen geçerli.
        let t = self.ayarlar.borrow().telegram.clone();
        if !t.aktif || t.chat_id.trim().is_empty() {
            return Ok(());
        }
        if !t.turler.is_empty() && !t.turler.iter().any(|tur| tur == alarm.tur) {
            return Ok(());
        }
        if !self.hiz.izin_ver(Instant::now(), t.dakikada_en_fazla) {
            self.bastirilan += 1;
            return Ok(());
        }
        let mesaj = KuyrukMesaji {
            chat_id: t.chat_id.trim().to_string(),
            metin: mesaj_metni(alarm, self.bastirilan),
            bastirilan: self.bastirilan,
        };
        self.bastirilan = 0;
        if let Some(atilan) = self.kuyruk.ekle(mesaj) {
            // Atılan mesajın alarmı ve onun bildirdiği bastırılmışlar bir sonraki mesajda bildirilir.
            self.bastirilan += 1 + atilan.bastirilan;
            self.durum
                .telegram_dusen
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        Ok(())
    }
}

#[cfg(test)]
mod testler {
    use super::*;
    use chrono::DateTime;

    fn alarm(aciklama: &str) -> Alarm {
        Alarm {
            tur: "brute_force",
            ip: String::from("203.0.113.66"),
            zaman: DateTime::parse_from_rfc3339("2026-11-27T17:06:51+03:00").unwrap(),
            aciklama: aciklama.to_string(),
            ek: crate::detectors::AlarmEki::default(),
            kanit: Vec::new(),
        }
    }

    #[test]
    fn mesaj_bicimi() {
        let a = alarm("60 saniye içinde 5 başarısız deneme");
        let zaman = crate::alert::yerel_zaman(&a.zaman);
        assert_eq!(
            mesaj_metni(&a, 0),
            format!("⚠️ portfoy-guard: brute_force\nZaman: {zaman}\nIP: 203.0.113.66\n\n60 saniye içinde 5 başarısız deneme")
        );
        assert!(mesaj_metni(&alarm("x"), 7)
            .ends_with("(+7 alarm hız sınırı ya da kuyruk taşması nedeniyle gönderilmedi; ayrıntı panelde)"));
    }

    #[test]
    fn uzun_aciklama_kisaltilir() {
        let m = mesaj_metni(&alarm(&"ç".repeat(5000)), 0);
        assert!(m.chars().count() < 4096);
        assert!(m.ends_with('…'));
    }

    #[test]
    fn hiz_siniri() {
        let mut h = HizSiniri::default();
        let t0 = Instant::now();
        assert!(h.izin_ver(t0, 2));
        assert!(h.izin_ver(t0, 2));
        assert!(!h.izin_ver(t0 + Duration::from_secs(30), 2));
        // 60 sn sonra ilk ikisi pencereden düşer.
        assert!(h.izin_ver(t0 + Duration::from_secs(61), 2));
    }

    #[test]
    fn token_bicimi() {
        assert!(token_gecerli("123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw"));
        assert!(!token_gecerli("123456789"));
        assert!(!token_gecerli("abc:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw"));
        assert!(!token_gecerli("123:kisa"));
        // URL'yi bozabilecek karakterler reddedilir.
        assert!(!token_gecerli("123:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw/../x"));
    }

    #[test]
    fn env_dosyasi_okunur() {
        let yol = std::env::temp_dir().join(format!("pg-env-{}", std::process::id()));
        fs::write(&yol, "# yorum\nBASKA=1\nTELEGRAM_BOT_TOKEN = \"123:abc\"\n").unwrap();
        assert_eq!(env_dosyasindan_oku(&yol, "TELEGRAM_BOT_TOKEN"), Some("123:abc".into()));
        assert_eq!(env_dosyasindan_oku(&yol, "YOK"), None);
        let _ = fs::remove_file(&yol);
    }

    #[test]
    fn get_updates_cevabindan_sohbetler() {
        let veri = json!([
            { "update_id": 1, "message": { "chat": { "id": 111, "type": "private", "first_name": "Eren" } } },
            { "update_id": 2, "message": { "chat": { "id": 111, "type": "private", "first_name": "Eren" } } },
            { "update_id": 3, "my_chat_member": { "chat": { "id": -1002, "type": "group", "title": "Alarmlar" } } },
            { "update_id": 4, "bilinmeyen": {} }
        ]);
        let s = sohbetleri_cikar(&veri);
        assert_eq!(s.len(), 2);
        assert_eq!(
            s[0],
            Sohbet {
                chat_id: "111".into(),
                ad: "Eren".into(),
                tur: "private".into()
            }
        );
        assert_eq!(s[1].ad, "Alarmlar");
    }

    #[tokio::test]
    async fn token_yoksa_anlasilir_hata() {
        let istemci = TelegramIstemci {
            http: reqwest::Client::new(),
            token: None,
        };
        let hata = istemci.mesaj_gonder("123", "test").await.unwrap_err();
        assert!(hata.contains("TELEGRAM_BOT_TOKEN tanımlı değil"));
    }

    #[tokio::test]
    async fn filtre_ve_aktiflik() {
        let mut ayarlar = Ayarlar::default();
        let (gonderici, alici) = watch::channel(ayarlar.clone());
        let kuyruk = Arc::new(TelegramKuyrugu::default());
        let mut kanal = TelegramKanali::kuyrukla(alici, kuyruk.clone(), Arc::new(CalismaDurumu::default()));

        // Kapalıyken gönderilmez.
        kanal.gonder(&alarm("a")).unwrap();
        assert_eq!(kuyruk.uzunluk(), 0);

        // Açık, ama sadece hesap_riski isteniyor: brute_force gönderilmez.
        ayarlar.telegram.aktif = true;
        ayarlar.telegram.chat_id = "123".into();
        ayarlar.telegram.turler = vec!["hesap_riski".into()];
        gonderici.send_replace(ayarlar.clone());
        kanal.gonder(&alarm("b")).unwrap();
        assert_eq!(kuyruk.uzunluk(), 0);

        // Tür filtresi boş: hepsi gönderilir.
        ayarlar.telegram.turler.clear();
        gonderici.send_replace(ayarlar);
        kanal.gonder(&alarm("c")).unwrap();
        let m = kuyruk.hepsi().pop().unwrap();
        assert_eq!(m.chat_id, "123");
        assert!(m.metin.ends_with("c"));
    }

    /// Kuyruk taşınca en eski mesaj atılır, kuyruk sınırı aşılmaz; atılan mesaj (ve içinde bildirdiği
    /// bastırılmış alarmlar) bir sonraki mesajda bildirilir ve panel sayacına yazılır: sessiz kayıp yok.
    #[test]
    fn kuyruk_tasinca_en_eski_atilir_ve_sayilir() {
        let mut a = Ayarlar::default();
        a.telegram.aktif = true;
        a.telegram.chat_id = String::from("123");
        a.telegram.dakikada_en_fazla = 10_000; // hız sınırı bu testin konusu değil
        let kuyruk = Arc::new(TelegramKuyrugu::default());
        let durum = Arc::new(CalismaDurumu::default());
        let mut kanal = TelegramKanali::kuyrukla(watch::channel(a).1, kuyruk.clone(), durum.clone());
        for i in 0..TELEGRAM_KUYRUK_SINIRI + 5 {
            kanal.gonder(&alarm(&format!("alarm-{i}"))).unwrap();
        }
        assert_eq!(kuyruk.uzunluk(), TELEGRAM_KUYRUK_SINIRI);
        assert_eq!(durum.telegram_dusen.load(std::sync::atomic::Ordering::Relaxed), 5);
        let mesajlar = kuyruk.hepsi();
        assert!(
            mesajlar[0].metin.contains("alarm-5"),
            "en eski atılmalı: {}",
            mesajlar[0].metin
        );
        // Kuyrukta bildirilen + henüz bildirilmeyen = atılan (sayı korunur).
        let bildirilen: u32 = mesajlar.iter().map(|m| m.bastirilan).sum();
        assert_eq!(bildirilen + kanal.bastirilan, 5);
        assert!(mesajlar.last().unwrap().metin.contains("gönderilmedi"));
    }
}
