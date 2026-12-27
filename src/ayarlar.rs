// Çalışma zamanı ayarları: ayarlar.json dosyasında durur, panelden değiştirilebilir.
//
// Dosya yoksa varsayılanlar kullanılır. Dosyada eksik alan varsa o alan için varsayılan
// gelir (`#[serde(default)]`), böylece yeni bir ayar eklediğimizde eski dosyalar bozulmaz.

use crate::detectors::bruteforce::MAKS_DENEME;
use crate::detectors::id_tarama::MAKS_ISTEK;
use crate::detectors::tarama::MAKS_404;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io;
use std::path::Path;

/// ID tarama eşiğinin alt sınırı (üst sınır `MAKS_ISTEK`).
const ID_ESIK_EN_AZ: usize = 2;
/// Brute force eşiğinin alt sınırı (üst sınır `MAKS_DENEME`).
const BRUTE_ESIK_EN_AZ: usize = 2;
/// 404 eşiğinin alt sınırı (üst sınır `MAKS_404`).
const ESIK_404_EN_AZ: usize = 2;

/// Kod sabitinden türeyen ayar sınırları (panel formu bunları `/api/ayar-sinirlari`'ndan alır; ikinci bir
/// elle yazılı sayı olmasın). Anahtar: ayarın JSON yolu.
pub fn ayar_sinirlari() -> serde_json::Value {
    serde_json::json!({
        "id_tarama.esik_farkli_id": {
            "min": ID_ESIK_EN_AZ,
            "max": MAKS_ISTEK,
            "yardim": format!("En çok {MAKS_ISTEK}: kaynak başına en çok {MAKS_ISTEK} istek tutulur (bellek sınırı)."),
        },
        "brute_force.esik": {
            "min": BRUTE_ESIK_EN_AZ,
            "max": MAKS_DENEME,
            "yardim": format!("Bu kadar başarısız deneme… (en çok {MAKS_DENEME}: IP başına tutulan deneme sınırı)"),
        },
        "tarama.esik_404": {
            "min": ESIK_404_EN_AZ,
            "max": MAKS_404,
            "yardim": format!("En çok {MAKS_404}: IP başına tutulan 404 sınırı (bellek)."),
        }
    })
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Ayarlar {
    pub kaynaklar: KaynakAyarlari,
    pub brute_force: BruteForceAyarlari,
    pub injection: InjectionAyarlari,
    pub tarama: TaramaAyarlari,
    pub populasyon: PopulasyonAyarlari,
    pub beyaz_liste: BeyazListeAyarlari,
    pub oturum: OturumAyarlari,
    pub hesap_giris: HesapGirisAyarlari,
    pub id_tarama: IdTaramaAyarlari,
    pub tls: TlsAyarlari,
    pub capa: CapaAyarlari,
    pub hesap: HesapAyarlari,
    pub telegram: TelegramAyarlari,
    pub panel: PanelAyarlari,
    pub sigma: SigmaAyarlari,
    pub ham_depo: HamDepoAyarlari,
    pub vaka: VakaAyarlari,
}

/// Alarm türleri (panelde ve doğrulamada kullanılır).
pub const ALARM_TURLERI: [&str; 14] = [
    "brute_force",
    "sql_injection",
    "xss",
    "tarama",
    "saldiri_araci",
    "cok_404",
    "dagitik_giris",
    "oturum_ele_gecirme",
    "id_tarama",
    "hesap_riski",
    "hesap_giris",
    "sigma",
    "tls_sertifika",
    "kaynak_sagligi",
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
    /// Kural dosyası (JSON, bkz. kurallar/varsayilan.json). Boşsa yerleşik kurallar.
    pub kural_dosyasi: String,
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
            kural_dosyasi: String::new(),
        }
    }
}

/// Popülasyon dedektörü: dağıtık / yavaş giriş saldırıları (tasarım: docs/tasarim-populasyon.md).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PopulasyonAyarlari {
    pub aktif: bool,
    /// Kayan pencere (dakika).
    pub pencere_dk: i64,
    /// Pencerede en az bu kadar başarısız giriş...
    pub min_basarisiz: usize,
    /// ...en az bu kadar farklı IP'den.
    pub min_ip: usize,
    /// Baz çizginin kaç standart sapma üstü anormal sayılır.
    pub sapma_k: f64,
    /// Başarısız deneyen IP'lerin en az bu oranı "yeni" olmalı (0-1).
    pub min_yeni_ip_orani: f64,
    /// Pencerede başarı oranı en fazla bu kadar olmalı (0-1).
    pub en_fazla_basari_orani: f64,
    /// Yavaş tek-IP kuralı: bu kadar dakikada...
    pub yavas_pencere_dk: i64,
    /// ...bu kadar başarısız deneme (0 = kural kapalı).
    pub yavas_esik: usize,
    /// Aynı alarm bu kadar dakika tekrarlanmaz.
    pub tekrar_dk: i64,
    /// Giriş isteği sayılan yollar (POST, sorgu hariç).
    pub giris_yollari: Vec<String>,
}

impl Default for PopulasyonAyarlari {
    fn default() -> Self {
        PopulasyonAyarlari {
            aktif: true,
            pencere_dk: 10,
            min_basarisiz: 20,
            min_ip: 10,
            sapma_k: 4.0,
            min_yeni_ip_orani: 0.5,
            en_fazla_basari_orani: 0.2,
            yavas_pencere_dk: 30,
            yavas_esik: 10,
            tekrar_dk: 30,
            giris_yollari: vec![
                String::from("/api/login"),
                String::from("/giris"),
                String::from("/login"),
            ],
        }
    }
}

/// Hesap tabanlı giriş tespiti (8.11): aynı uygulamada aynı hesapta, pencere içinde en az `esik` başarısız
/// girişten sonra başarılı giriş. Yavaş tahmin: yavaş pencerede en az `yavas_esik` ayrı zamanda denemeden sonra
/// hesabın tanımadığı bir IP'den başarılı giriş.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct HesapGirisAyarlari {
    pub aktif: bool,
    pub esik: usize,
    pub pencere_dk: i64,
    pub yavas_esik: usize,
    /// 0: yavaş tahmin aranmaz.
    pub yavas_pencere_dk: i64,
}

impl Default for HesapGirisAyarlari {
    fn default() -> Self {
        HesapGirisAyarlari {
            aktif: true,
            esik: 5,
            pencere_dk: 15,
            yavas_esik: 5,
            yavas_pencere_dk: 360,
        }
    }
}

/// Oturum ele geçirme dedektörü (log satırında oturum özeti alanı gerekir; bkz. parser).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct OturumAyarlari {
    pub aktif: bool,
    /// Aynı oturumun farklı kaynaktan kullanımı bu kadar dakika içinde olursa şüpheli.
    pub pencere_dk: i64,
    /// true: kaynak (IP ya da /64) VE user-agent birlikte değişmeli (mobil ağ geçişi alarm vermez).
    /// false: yalnızca kaynak değişimi yeter (daha hassas, mobil kullanıcılarda yanlış alarm riski).
    pub ua_degisimi_gerekli: bool,
    /// Çıkış yolları: bu yollara istekten sonra aynı oturum kullanılırsa alarm.
    pub cikis_yollari: Vec<String>,
    /// Aynı oturum için aynı türde alarm bu kadar dakika tekrarlanmaz.
    pub tekrar_dk: i64,
}

impl Default for OturumAyarlari {
    fn default() -> Self {
        OturumAyarlari {
            aktif: true,
            pencere_dk: 30,
            ua_degisimi_gerekli: true,
            cikis_yollari: vec![
                String::from("/cikis"),
                String::from("/logout"),
                String::from("/api/logout"),
            ],
            tekrar_dk: 30,
        }
    }
}

/// Sigma kuralları (Faz 5.4, tasarım: docs/tasarim-sigma.md). Varsayılan kapalı.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SigmaAyarlari {
    pub aktif: bool,
    /// `.yml`/`.yaml` kurallarının dizini (yalnızca dosyadan; panelden değiştirilmez).
    pub kural_dizini: String,
    /// Aynı kural + aynı kaynak için bu kadar saniye ikinci alarm yok.
    pub tekrar_sn: i64,
}

impl Default for SigmaAyarlari {
    fn default() -> Self {
        SigmaAyarlari {
            aktif: false,
            kural_dizini: String::new(),
            tekrar_sn: 600,
        }
    }
}

/// Ham olay deposu (Faz 8.4, K1): ayıklanmış olaylar ayrı dosyada; alarm dayanakları ve yeniden başlatmada
/// durum kurma buradan okunur. Açma/kapama ve yol değişikliği yeniden başlatınca geçerli olur.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct HamDepoAyarlari {
    pub aktif: bool,
    /// Boşsa olay veritabanının yanında `<ad>-ham.db`.
    pub yol: String,
    /// Bundan eski olaylar silinir...
    pub saklama_gun: i64,
    /// ...ve dosya bu boyutu aşarsa en eskiden başlanarak silinir (hangisine önce ulaşılırsa).
    pub kota_mb: u64,
    /// Değeri her zaman maskelenecek ek sorgu parametre adları (küçük harf; K1b).
    pub ek_sir_parametreleri: Vec<String>,
}

impl Default for HamDepoAyarlari {
    fn default() -> Self {
        HamDepoAyarlari {
            aktif: true,
            yol: String::new(),
            saklama_gun: 30,
            kota_mb: 2048,
            ek_sir_parametreleri: Vec::new(),
        }
    }
}

/// Vaka kanıtı (K1a): kapanıştan bu kadar gün sonra silinir; açık vakanınki silinmez.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct VakaAyarlari {
    pub kanit_saklama_gun: i64,
}

impl Default for VakaAyarlari {
    fn default() -> Self {
        VakaAyarlari { kanit_saklama_gun: 365 }
    }
}

/// Hash çapası (src/capa.rs): denetim kaydının son durumu veritabanı dışına yazılır.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct CapaAyarlari {
    /// Canlı modda periyodik çapa.
    pub aktif: bool,
    /// Çapa dosyası; boşsa veritabanının yanında `<db>.capa`. Koruma için saldırganın yazamayacağı bir yer olmalı.
    pub dosya: String,
    pub aralik_dk: u64,
    /// Son hash'i ayrıca Telegram'a gönder (Telegram açıksa). Varsayılan kapalı.
    pub telegram: bool,
}

impl Default for CapaAyarlari {
    fn default() -> Self {
        CapaAyarlari {
            aktif: true,
            dosya: String::new(),
            aralik_dk: 60,
            telegram: false,
        }
    }
}

/// TLS / sertifika denetçisi (`--tls-denetle`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct TlsAyarlari {
    /// Sertifikanın bitmesine bu kadar gün (ya da daha az) kalınca alarm.
    pub uyari_gun: i64,
    /// Bağlantı ve el sıkışma için zaman aşımı.
    pub zaman_asimi_sn: u64,
}

impl Default for TlsAyarlari {
    fn default() -> Self {
        TlsAyarlari {
            uyari_gun: 14,
            zaman_asimi_sn: 10,
        }
    }
}

/// IDOR / ID tarama dedektörü.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct IdTaramaAyarlari {
    pub aktif: bool,
    /// Bu kadar saniyelik pencerede...
    pub pencere_sn: i64,
    /// ...en az bu kadar farklı ID istenirse ve aşağıdakilerden biri sağlanırsa alarm.
    pub esik_farkli_id: usize,
    /// 401/403/404 oranı en az bu kadar (sunucu reddediyor: başkasının kaydını deniyor)...
    pub min_hata_orani: f64,
    /// ...ya da ID'lerin en az bu oranı ardışık (+1) (sunucu reddetmese bile, ör. gerçek IDOR açığı).
    pub min_sirali_oran: f64,
    /// ID sayılan sorgu parametreleri (sayısal değer).
    pub param_adlari: Vec<String>,
    pub tekrar_dk: i64,
}

impl Default for IdTaramaAyarlari {
    fn default() -> Self {
        IdTaramaAyarlari {
            aktif: true,
            pencere_sn: 300,
            esik_farkli_id: 20,
            min_hata_orani: 0.5,
            min_sirali_oran: 0.8,
            param_adlari: vec![String::from("id")],
            tekrar_dk: 30,
        }
    }
}

/// Beyaz liste (ayrıntı: src/beyaz_liste.rs). Eşleşen satırlar dedektörlere gitmez, sayılır.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct BeyazListeAyarlari {
    /// Tek IP ya da CIDR (198.51.100.0/24, 2001:db8::/32).
    pub ipler: Vec<String>,
    /// İstek yolu öneki (/saglik).
    pub yol_onekleri: Vec<String>,
    /// User-agent içinde geçen metin (büyük/küçük harf duyarsız).
    pub user_agentlar: Vec<String>,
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
    /// İzlenen uygulamanın adı (olay kayıtlarında; hesap varlığı uygulama + kullanıcıdır, 8.2).
    pub uygulama: String,
    /// JSON-lines uygulama olayı kaynakları (8.8): her biri log dosyası + eşleme dosyası.
    pub json: Vec<JsonKaynakAyari>,
    /// Erişim logunda bu kadar dakika olay gelmezse "beklenen sürede olay yok" uyarısı (8.13); 0: denetlenmez.
    pub log_sessizlik_dk: u64,
}

/// Bir JSON-lines kaynağı (8.8). Değişiklik yeniden başlatınca geçerli olur.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JsonKaynakAyari {
    /// Uygulamanın JSON-lines güvenlik logu.
    pub dosya: String,
    /// Eşleme dosyası (src/json_kaynak.rs başındaki biçim).
    pub esleme: String,
    /// Bu kadar dakika olay gelmezse "beklenen sürede olay yok" uyarısı (8.13); 0: denetlenmez.
    #[serde(default)]
    pub sessizlik_dk: u64,
}

/// Kaynak sessizlik eşiğinin üst sınırı (dakika, 1 hafta).
pub const MAKS_SESSIZLIK_DK: u64 = 7 * 24 * 60;

/// Aynı anda izlenebilecek en çok JSON kaynağı.
pub const MAKS_JSON_KAYNAK: usize = 20;

impl Default for KaynakAyarlari {
    fn default() -> Self {
        KaynakAyarlari {
            log_yolu: String::from("test-data/sample.log"),
            site_db: String::new(),
            site_db_kontrol_sn: 5,
            uygulama: String::from(crate::olay_kaydi::VARSAYILAN_UYGULAMA),
            json: Vec::new(),
            log_sessizlik_dk: 0,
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
        // Uygulama adı olay kimliğine ve hesap varlığına girer: kısa, boşluksuz, küçük harf.
        if !crate::json_kaynak::uygulama_adi_gecerli(&k.uygulama) {
            h.push("Uygulama adı 1-64 karakter olmalı (küçük harf, rakam, - _ .).".to_string());
        }
        if k.log_sessizlik_dk > MAKS_SESSIZLIK_DK || k.json.iter().any(|j| j.sessizlik_dk > MAKS_SESSIZLIK_DK) {
            h.push(format!(
                "Sessizlik eşiği en çok {MAKS_SESSIZLIK_DK} dk (1 hafta) olabilir; 0 kapalı."
            ));
        }
        if k.json.len() > MAKS_JSON_KAYNAK {
            h.push(format!("En çok {MAKS_JSON_KAYNAK} JSON kaynağı tanımlanabilir."));
        }
        let mut uygulamalar = std::collections::BTreeSet::new();
        for j in &k.json {
            if j.dosya.trim().is_empty() || j.dosya.len() > 500 {
                h.push("JSON kaynağı dosya yolu 1-500 karakter olmalı.".to_string());
            }
            match crate::json_kaynak::Esleme::yukle(std::path::Path::new(j.esleme.trim())) {
                // Uygulama adı kaynağın kimliği (olay kimliği, kalıcı okuma konumu): iki dosya aynı adı paylaşamaz.
                Ok(e) if !uygulamalar.insert(e.uygulama.clone()) => {
                    h.push(format!(
                        "JSON kaynaklarında uygulama adı {:?} birden çok kez kullanılmış.",
                        e.uygulama
                    ));
                }
                Ok(_) => {}
                Err(hata) => h.push(hata),
            }
        }

        let b = &self.brute_force;
        if !(BRUTE_ESIK_EN_AZ..=MAKS_DENEME).contains(&b.esik) {
            h.push(format!(
                "Brute force eşiği {BRUTE_ESIK_EN_AZ}-{MAKS_DENEME} olmalı: IP başına en çok {MAKS_DENEME} deneme \
                 tutulur (bellek sınırı)."
            ));
        }
        if !(1..=86_400).contains(&b.pencere_sn) {
            h.push("Brute force penceresi 1-86400 sn olmalı.".to_string());
        }

        let hg = &self.hesap_giris;
        let maks_hg = crate::detectors::hesap_giris::MAKS_BASARISIZ;
        if !(2..=maks_hg).contains(&hg.esik) {
            h.push(format!(
                "Hesap giriş eşiği 2-{maks_hg} olmalı (hesap başına en çok {maks_hg} başarısız giriş tutulur)."
            ));
        }
        if !(1..=1440).contains(&hg.pencere_dk) {
            h.push("Hesap giriş penceresi 1-1440 dk olmalı.".to_string());
        }
        let maks_yavas = crate::detectors::hesap_giris::MAKS_OTURUS;
        if !(2..=maks_yavas).contains(&hg.yavas_esik) {
            h.push(format!("Hesap giriş yavaş tahmin eşiği 2-{maks_yavas} olmalı."));
        }
        if !(0..=1440).contains(&hg.yavas_pencere_dk) {
            h.push("Hesap giriş yavaş tahmin penceresi 0-1440 dk olmalı (0 = kapalı).".to_string());
        }

        let t = &self.tarama;
        if !(ESIK_404_EN_AZ..=MAKS_404).contains(&t.esik_404) {
            h.push(format!(
                "404 eşiği {ESIK_404_EN_AZ}-{MAKS_404} olmalı: IP başına en çok {MAKS_404} adet 404 tutulur (bellek sınırı)."
            ));
        }
        if !(1..=86_400).contains(&t.pencere_404_sn) {
            h.push("404 penceresi 1-86400 sn olmalı.".to_string());
        }
        if !(0..=86_400).contains(&t.tekrar_sn) {
            h.push("Tarama alarmı tekrar süresi 0-86400 sn olmalı.".to_string());
        }
        if let Err(hata) = crate::kurallar::KuralSeti::yukle(&t.kural_dosyasi) {
            h.push(hata);
        }

        if let Err(hatalar) = crate::beyaz_liste::BeyazListe::kur(&self.beyaz_liste) {
            h.extend(hatalar);
        }

        if !(1..=3650).contains(&self.vaka.kanit_saklama_gun) {
            h.push(String::from("Vaka kanıtı saklama süresi 1-3650 gün olmalı."));
        }
        let hd = &self.ham_depo;
        if !(1..=3650).contains(&hd.saklama_gun) || !(10..=1_048_576).contains(&hd.kota_mb) || hd.yol.len() > 500 {
            h.push("Ham depo: saklama 1-3650 gün, kota 10-1048576 MB, yol en fazla 500 karakter olmalı.".to_string());
        }
        if hd.ek_sir_parametreleri.len() > 100
            || hd.ek_sir_parametreleri.iter().any(|p| {
                !(1..=64).contains(&p.len())
                    || !p
                        .chars()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '-'))
            })
        {
            h.push("Ek sır parametreleri: en çok 100 ad, her biri 1-64 karakter (küçük harf, rakam, _ -).".to_string());
        }
        let s = &self.sigma;
        if !(0..=86_400).contains(&s.tekrar_sn) || s.kural_dizini.len() > 500 {
            h.push("Sigma tekrar süresi 0-86400 sn, kural dizini en fazla 500 karakter olmalı.".to_string());
        } else if s.aktif {
            if s.kural_dizini.trim().is_empty() {
                h.push("Sigma açıkken kural dizini (sigma.kural_dizini) verilmeli.".to_string());
            } else {
                match crate::sigma::dizin_yukle(std::path::Path::new(s.kural_dizini.trim())) {
                    Err(hata) => h.push(hata),
                    Ok(sonuc) if sonuc.kurallar.is_empty() && sonuc.reddedilenler.is_empty() => {
                        h.push(format!("Sigma kural dizininde kural yok: {}", s.kural_dizini.trim()))
                    }
                    Ok(sonuc) => h.extend(
                        sonuc
                            .reddedilenler
                            .into_iter()
                            .map(|(_, neden)| format!("Sigma kuralı reddedildi: {neden}")),
                    ),
                }
            }
        }

        if !(1..=1440).contains(&self.capa.aralik_dk) || self.capa.dosya.len() > 500 {
            h.push("Çapa aralığı 1-1440 dk olmalı, dosya yolu en fazla 500 karakter.".to_string());
        }
        if !(0..=365).contains(&self.tls.uyari_gun) || !(1..=120).contains(&self.tls.zaman_asimi_sn) {
            h.push("TLS uyarı süresi 0-365 gün, zaman aşımı 1-120 sn olmalı.".to_string());
        }

        let i = &self.id_tarama;
        if !(10..=86_400).contains(&i.pencere_sn) {
            h.push("ID tarama penceresi 10-86400 sn olmalı.".to_string());
        }
        if !(ID_ESIK_EN_AZ..=MAKS_ISTEK).contains(&i.esik_farkli_id) {
            h.push(format!(
                "ID tarama eşiği {ID_ESIK_EN_AZ}-{MAKS_ISTEK} olmalı: kaynak başına en çok {MAKS_ISTEK} istek tutulur \
                 (bellek sınırı), daha büyük eşik hiç tetiklenemez."
            ));
        }
        if [i.min_hata_orani, i.min_sirali_oran]
            .iter()
            .any(|o| !o.is_finite() || !(0.0..=1.0).contains(o))
        {
            h.push("ID tarama oranları 0-1 arasında olmalı.".to_string());
        }
        if i.param_adlari.is_empty()
            || i.param_adlari.len() > 20
            || i.param_adlari
                .iter()
                .any(|p| p.is_empty() || p.len() > 50 || !p.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
        {
            h.push("ID parametre adları 1-20 adet, harf/rakam/_ olmalı.".to_string());
        }
        if !(0..=1440).contains(&i.tekrar_dk) {
            h.push("ID tarama tekrar aralığı 0-1440 dk olmalı.".to_string());
        }

        let o = &self.oturum;
        if !(1..=1440).contains(&o.pencere_dk) || !(0..=1440).contains(&o.tekrar_dk) {
            h.push("Oturum penceresi 1-1440 dk, tekrar aralığı 0-1440 dk olmalı.".to_string());
        }
        if o.cikis_yollari.len() > 20
            || o.cikis_yollari
                .iter()
                .any(|y| !y.starts_with('/') || y.len() > 200 || y.contains(char::is_whitespace))
        {
            h.push("Çıkış yolları en fazla 20 adet, '/' ile başlamalı, boşluk içermemeli.".to_string());
        }

        let p = &self.populasyon;
        for (ad, deger) in [
            ("Dağıtık pencere", p.pencere_dk),
            ("Yavaş deneme penceresi", p.yavas_pencere_dk),
        ] {
            if !(1..=1440).contains(&deger) {
                h.push(format!("{ad} 1-1440 dk olmalı."));
            }
        }
        if !(0..=1440).contains(&p.tekrar_dk) {
            h.push("Dağıtık alarm tekrar aralığı 0-1440 dk olmalı.".to_string());
        }
        if !(2..=100_000).contains(&p.min_basarisiz) || !(2..=100_000).contains(&p.min_ip) {
            h.push("Dağıtık en az başarısız giriş ve en az IP 2-100000 olmalı.".to_string());
        }
        if p.yavas_esik > 10_000 {
            h.push("Yavaş deneme eşiği 0-10000 olmalı.".to_string());
        }
        if !p.sapma_k.is_finite() || !(0.0..=100.0).contains(&p.sapma_k) {
            h.push("Sapma katsayısı 0-100 olmalı.".to_string());
        }
        for (ad, deger) in [
            ("Yeni IP oranı", p.min_yeni_ip_orani),
            ("Başarı oranı", p.en_fazla_basari_orani),
        ] {
            if !deger.is_finite() || !(0.0..=1.0).contains(&deger) {
                h.push(format!("{ad} 0-1 arasında olmalı."));
            }
        }
        if p.giris_yollari.is_empty() || p.giris_yollari.len() > 20 {
            h.push("Giriş yolları 1-20 adet olmalı.".to_string());
        }
        if let Some(kotu) = p
            .giris_yollari
            .iter()
            .find(|y| !y.starts_with('/') || y.len() > 200 || y.contains(char::is_whitespace) || y.contains('?'))
        {
            h.push(format!(
                "Giriş yolu '/' ile başlamalı, boşluk ve '?' içermemeli: {kotu}"
            ));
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
    fn json_kaynak_ayarlari_dogrulanir() {
        let dizin = std::env::temp_dir().join(format!("pg-ayar-json-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dizin);
        std::fs::create_dir_all(&dizin).unwrap();
        let iyi = dizin.join("iyi.json");
        std::fs::write(
            &iyi,
            r#"{"uygulama":"a","zaman":"t","eylem":"e","degerler":{"x":"authz_fail"}}"#,
        )
        .unwrap();
        let kotu = dizin.join("kotu.json");
        std::fs::write(
            &kotu,
            r#"{"uygulama":"a","zaman":"t","eylem":"e","degerler":{"x":"uydurma"}}"#,
        )
        .unwrap();
        let kaynak = |esleme: &std::path::Path| JsonKaynakAyari {
            dosya: String::from("a.jsonl"),
            esleme: esleme.to_string_lossy().into_owned(),
            sessizlik_dk: 0,
        };
        let mut a = Ayarlar::default();
        a.kaynaklar.json = vec![kaynak(&iyi)];
        assert!(a.dogrula().is_ok());
        a.kaynaklar.json = vec![kaynak(&kotu)];
        let h = a.dogrula().unwrap_err();
        assert!(h.iter().any(|h| h.contains("sözlükte yok")), "{h:?}");
        a.kaynaklar.json = vec![kaynak(&dizin.join("yok.json"))];
        assert!(a.dogrula().is_err());
        a.kaynaklar.json = vec![kaynak(&iyi); MAKS_JSON_KAYNAK + 1];
        assert!(a.dogrula().is_err());
        // 8.12: iki kaynak aynı uygulama adını paylaşamaz (kalıcı konum anahtarı).
        a.kaynaklar.json = vec![kaynak(&iyi), kaynak(&iyi)];
        assert!(a.dogrula().unwrap_err().iter().any(|h| h.contains("birden çok kez")));
        // 8.13: sessizlik eşiği sınırlı.
        a.kaynaklar.json = vec![kaynak(&iyi)];
        a.kaynaklar.json[0].sessizlik_dk = MAKS_SESSIZLIK_DK + 1;
        assert!(a.dogrula().unwrap_err().iter().any(|h| h.contains("Sessizlik eşiği")));
        a.kaynaklar.json[0].sessizlik_dk = 60;
        assert!(a.dogrula().is_ok());
        // Bilinmeyen alan (yazım hatası) ayar dosyasında reddedilir.
        assert!(serde_json::from_str::<JsonKaynakAyari>(r#"{"dosya":"a","esleme":"b","fazla":1}"#).is_err());
        let _ = std::fs::remove_dir_all(&dizin);
    }

    #[test]
    fn sigma_ayarlari_dogrulanir() {
        let mut a = Ayarlar::default();
        assert!(!a.sigma.aktif, "varsayılan kapalı");
        a.sigma.aktif = true;
        let h = a.dogrula().unwrap_err();
        assert!(h.iter().any(|h| h.contains("kural dizini")), "{h:?}");
        a.sigma.kural_dizini = format!("{}/kurallar/sigma", env!("CARGO_MANIFEST_DIR"));
        assert!(a.dogrula().is_ok());
        a.sigma.kural_dizini = String::from("olmayan-dizin-xyz");
        assert!(a.dogrula().is_err());

        let dizin = std::env::temp_dir().join(format!("pg-ayar-sigma-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dizin);
        std::fs::create_dir_all(&dizin).unwrap();
        std::fs::write(dizin.join("k.yml"), "title: T\nlogsource:\n  category: proxy\n").unwrap();
        a.sigma.kural_dizini = dizin.to_string_lossy().into_owned();
        let h = a.dogrula().unwrap_err();
        assert!(
            h.iter().any(|h| h.contains("reddedildi") && h.contains("webserver")),
            "{h:?}"
        );
        a.sigma.kural_dizini = format!("{}/kurallar/sigma", env!("CARGO_MANIFEST_DIR"));
        a.sigma.tekrar_sn = -1;
        assert!(a.dogrula().is_err());
        let _ = std::fs::remove_dir_all(&dizin);
    }

    #[test]
    fn eksik_alanlar_varsayilanla_dolar() {
        let a: Ayarlar = serde_json::from_str(r#"{"brute_force": {"esik": 10}}"#).unwrap();
        assert_eq!(a.brute_force.esik, 10);
        assert_eq!(a.brute_force.pencere_sn, 60);
        assert_eq!(a.hesap, HesapAyarlari::default());
    }

    #[test]
    fn populasyon_dogrulama() {
        let gecersizler: [fn(&mut PopulasyonAyarlari); 7] = [
            |p| p.pencere_dk = 0,
            |p| p.min_ip = 1,
            |p| p.sapma_k = f64::INFINITY,
            |p| p.min_yeni_ip_orani = 1.5,
            |p| p.giris_yollari.clear(),
            |p| p.giris_yollari = vec![String::from("api/login")],
            |p| p.giris_yollari = vec![String::from("/giris yolu")],
        ];
        for (i, boz) in gecersizler.iter().enumerate() {
            let mut a = Ayarlar::default();
            boz(&mut a.populasyon);
            assert!(a.dogrula().is_err(), "{i}. geçersiz değer kabul edildi");
        }
        let mut a = Ayarlar::default();
        a.populasyon.yavas_esik = 0; // kural kapalı: geçerli
        assert!(a.dogrula().is_ok());
    }

    #[test]
    fn id_tarama_dogrulamasi() {
        let mut a = Ayarlar::default();
        a.id_tarama.param_adlari = vec![String::from("id;drop")];
        assert!(a.dogrula().is_err());
        let mut a = Ayarlar::default();
        a.id_tarama.min_sirali_oran = 1.5;
        assert!(a.dogrula().is_err());
    }

    #[test]
    fn brute_force_esigi_kuyruk_sinirini_asamaz() {
        let mut a = Ayarlar::default();
        a.brute_force.esik = MAKS_DENEME;
        assert!(a.dogrula().is_ok(), "eşik = sınır kabul edilmeli");
        a.brute_force.esik = MAKS_DENEME + 1;
        let hatalar = a.dogrula().unwrap_err();
        assert!(
            hatalar.iter().any(|h| h.contains(&MAKS_DENEME.to_string())),
            "{hatalar:?}"
        );
        assert_eq!(ayar_sinirlari()["brute_force.esik"]["max"], MAKS_DENEME);
        let js = include_str!("../static/js/ayarlar.js");
        let satir = js.lines().find(|s| s.contains("\"brute_force.esik\"")).unwrap();
        assert!(!satir.contains("max:"), "{satir}");
    }

    #[test]
    fn esik_404_kuyruk_sinirini_asamaz() {
        let mut a = Ayarlar::default();
        a.tarama.esik_404 = MAKS_404;
        assert!(a.dogrula().is_ok(), "eşik = sınır kabul edilmeli");
        a.tarama.esik_404 = MAKS_404 + 1;
        let hatalar = a.dogrula().unwrap_err();
        assert!(hatalar.iter().any(|h| h.contains(&MAKS_404.to_string())), "{hatalar:?}");
        assert_eq!(ayar_sinirlari()["tarama.esik_404"]["max"], MAKS_404);
        let js = include_str!("../static/js/ayarlar.js");
        let satir = js.lines().find(|s| s.contains("\"tarama.esik_404\"")).unwrap();
        assert!(!satir.contains("max:"), "{satir}");
    }

    #[test]
    fn id_tarama_esigi_bellek_sinirini_asamaz() {
        use crate::detectors::id_tarama::MAKS_ISTEK;
        let mut a = Ayarlar::default();
        a.id_tarama.esik_farkli_id = MAKS_ISTEK;
        assert!(a.dogrula().is_ok(), "eşik = sınır kabul edilmeli");
        a.id_tarama.esik_farkli_id = MAKS_ISTEK + 1;
        let hatalar = a.dogrula().unwrap_err();
        assert!(
            hatalar
                .iter()
                .any(|h| h.contains(&MAKS_ISTEK.to_string()) && h.contains("tetiklenemez")),
            "{hatalar:?}"
        );
        a.id_tarama.esik_farkli_id = 1;
        assert!(a.dogrula().is_err());
        // Panelin kullandığı sınır tablosu aynı sabitten.
        let s = ayar_sinirlari();
        assert_eq!(s["id_tarama.esik_farkli_id"]["min"], 2);
        assert_eq!(s["id_tarama.esik_farkli_id"]["max"], MAKS_ISTEK);
    }

    #[test]
    fn panel_formunda_id_esigi_elle_yazilmaz() {
        // Form bu alanın sınırını /api/ayar-sinirlari'ndan alır; ikinci bir elle yazılı sayı kalmamalı.
        let js = include_str!("../static/js/ayarlar.js");
        let satir = js.lines().find(|s| s.contains("\"id_tarama.esik_farkli_id\"")).unwrap();
        assert!(!satir.contains("max:") && !satir.contains("min:"), "{satir}");
        assert!(js.contains("/api/ayar-sinirlari"));
    }

    #[test]
    fn oturum_dogrulamasi() {
        let mut a = Ayarlar::default();
        a.oturum.pencere_dk = 0;
        assert!(a.dogrula().is_err());
        let mut a = Ayarlar::default();
        a.oturum.cikis_yollari = vec![String::from("cikis")];
        assert!(a.dogrula().is_err());
    }

    #[test]
    fn beyaz_liste_dogrulamasi() {
        let mut a = Ayarlar::default();
        a.beyaz_liste.ipler = vec![String::from("198.51.100.0/24"), String::from("2001:db8::/32")];
        a.beyaz_liste.yol_onekleri = vec![String::from("/saglik")];
        a.beyaz_liste.user_agentlar = vec![String::from("UptimeRobot")];
        assert!(a.dogrula().is_ok());
        a.beyaz_liste.ipler.push(String::from("10.0.0.0/40"));
        a.beyaz_liste.user_agentlar.push(String::from("x"));
        assert_eq!(a.dogrula().unwrap_err().len(), 2);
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
