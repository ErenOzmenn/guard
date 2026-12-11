// Canlı servis döngüsü: log takibi, site veritabanı kontrolü, ayar değişiklikleri ve Ctrl+C.
//
// Ayarlar panelden değiştirildiğinde guard yeniden başlatılmadan uygulanır:
// dedektörler yeniden kurulur, log yolu değiştiyse takip yeni dosyaya geçer,
// site veritabanı ya da hesap ayarları değiştiyse hesap izleyici yeniden kurulur.

use crate::ayarlar::Ayarlar;
use crate::isleyici::{CalismaDurumu, Isleyici};
use crate::json_kaynak;
use crate::olay::{Kaynak, SahipliOlay};
use crate::olay_kaydi::{KaynakOlayi, Konum};
use crate::site_db::SiteVeritabani;
use crate::takip;
use chrono::Local;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

/// Site veritabanı kaynağı (Faz 4.1): yalnızca okur, olayları işleyiciye verir. Analiz (hesap risk
/// skoru) işleyicinin içindeki hesap dedektöründe.
pub struct SiteDbKaynagi {
    site: SiteVeritabani,
    durum: Arc<CalismaDurumu>,
}

impl SiteDbKaynagi {
    /// Ayarlarda hesap analizi açık ve site veritabanı verilmişse kurar; değilse durumu yazıp None.
    pub fn kur(ayarlar: &Ayarlar, durum: &Arc<CalismaDurumu>) -> Option<Self> {
        let yol = ayarlar.kaynaklar.site_db.trim();
        if !ayarlar.hesap.aktif || yol.is_empty() {
            CalismaDurumu::yaz(&durum.site_db_durumu, "kapalı");
            return None;
        }
        match SiteVeritabani::ac(Path::new(yol)) {
            Ok(site) => {
                CalismaDurumu::yaz(&durum.site_db_durumu, "izleniyor");
                Some(SiteDbKaynagi {
                    site,
                    durum: durum.clone(),
                })
            }
            Err(hata) => {
                eprintln!("Uyarı: site veritabanı açılamadı ({yol}): {hata}");
                CalismaDurumu::yaz(&durum.site_db_durumu, format!("hata: {hata}"));
                None
            }
        }
    }

    /// Kaynağı kurar ve (istenirse) mevcut geçmişi alarm üretmeden işleyiciye öğretir: hesap dedektörü
    /// kullanıcıların "normal"ini öğrenir, alarmlar yalnızca bundan sonraki olaylar için çıkar.
    pub fn kur_ve_ogret(ayarlar: &Ayarlar, isleyici: &mut Isleyici, gecmisi_sessiz_ogren: bool) -> Option<Self> {
        let mut kaynak = SiteDbKaynagi::kur(ayarlar, &isleyici.durum)?;
        if gecmisi_sessiz_ogren {
            if let Err(hata) = isleyici.kaynaktan_isle(&mut kaynak, true) {
                eprintln!("Uyarı: {hata}");
            }
        }
        Some(kaynak)
    }

    /// Yeni olayları işleyiciden geçirir (alarmlar kanallara gider).
    pub fn kontrol_et(&mut self, isleyici: &mut Isleyici) {
        if let Err(hata) = isleyici.kaynaktan_isle(self, false) {
            eprintln!("Uyarı: {hata}");
        }
    }
}

impl Kaynak for SiteDbKaynagi {
    fn ad(&self) -> &'static str {
        "site_db"
    }

    fn oku(&mut self) -> Result<Vec<KaynakOlayi>, String> {
        match self.site.yeni_olaylar() {
            Ok(olaylar) => {
                let zaman = Local::now().format("%H:%M:%S");
                CalismaDurumu::yaz(&self.durum.site_db_durumu, format!("izleniyor (son kontrol {zaman})"));
                Ok(olaylar
                    .into_iter()
                    .map(|o| KaynakOlayi {
                        konum: Konum::db(o.tablo, o.id),
                        olay: SahipliOlay::Hesap(o.olay),
                    })
                    .collect())
            }
            // Site o an veritabanını kilitlemiş olabilir: bir sonraki turda yeniden denenir.
            Err(hata) => {
                CalismaDurumu::yaz(&self.durum.site_db_durumu, format!("hata: {hata}"));
                Err(format!("site veritabanı okunamadı: {hata}"))
            }
        }
    }
}
type LogGorevi = JoinHandle<io::Result<()>>;

/// Log satırı kanalının kapasitesi (satır). En kötü durumda ~`LOG_KUYRUK_SINIRI × MAKS_SATIR` bellek.
pub const LOG_KUYRUK_SINIRI: usize = 10_000;

/// Log takibini ayrı bir görevde (task) başlatır; satırlar SINIRLI kanal üzerinden gelir (7.10).
/// İşleyici yetişemezse kanal dolar ve okuma bekler (geri basınç): satır düşmez, veri zaten diskte.
fn log_takibini_baslat(
    yol: &str,
    bastan: bool,
    durum: &Arc<CalismaDurumu>,
) -> (LogGorevi, mpsc::Receiver<(String, Konum)>) {
    let (gonderici, alici) = mpsc::channel::<(String, Konum)>(LOG_KUYRUK_SINIRI);
    let yol = PathBuf::from(yol);
    CalismaDurumu::yaz(&durum.log_durumu, "izleniyor");
    let durum = durum.clone();
    let gorev = tokio::spawn(async move {
        takip::takip_et(&yol, bastan, &durum.uzun_satir, |satir: String, konum: Konum| {
            let g = gonderici.clone();
            async move {
                let _ = g.send((satir, konum)).await;
            }
        })
        .await
    });
    (gorev, alici)
}

/// Canlı takip edilen JSON kaynakları (8.8): eşlemeler, kaynak başına sayaçlar ve satır kanalı.
pub struct JsonTakibi {
    pub eslemeler: Vec<(PathBuf, json_kaynak::Esleme)>,
    pub sayaclar: Vec<json_kaynak::JsonSayac>,
    pub alici: mpsc::Receiver<(usize, String, Konum)>,
    gorevler: Vec<JoinHandle<()>>,
}

impl Drop for JsonTakibi {
    fn drop(&mut self) {
        for g in &self.gorevler {
            g.abort();
        }
    }
}

/// Her JSON kaynağını ayrı görevde takip eder; satırlar tek bir SINIRLI kanalda (geri basınç, satır düşmez).
/// Eşlemesi geçersiz ya da dosyası açılamayan kaynak uyarıyla atlanır; diğerleri çalışır.
pub fn json_takibini_baslat(ayarlar: &Ayarlar, bastan: bool, durum: &Arc<CalismaDurumu>) -> JsonTakibi {
    let (gonderici, alici) = mpsc::channel::<(usize, String, Konum)>(LOG_KUYRUK_SINIRI);
    let mut eslemeler = Vec::new();
    let mut gorevler = Vec::new();
    for j in &ayarlar.kaynaklar.json {
        let esleme = match json_kaynak::Esleme::yukle(Path::new(j.esleme.trim())) {
            Ok(e) => e,
            Err(h) => {
                eprintln!("Uyarı: {h}; JSON kaynağı atlandı");
                continue;
            }
        };
        let sira = eslemeler.len();
        let yol = PathBuf::from(j.dosya.trim());
        println!("JSON kaynağı takip ediliyor: {} ({})", yol.display(), esleme.uygulama);
        eslemeler.push((yol.clone(), esleme));
        let g = gonderici.clone();
        let durum = durum.clone();
        gorevler.push(tokio::spawn(async move {
            let sonuc = takip::takip_et(&yol, bastan, &durum.uzun_satir, |satir: String, konum: Konum| {
                let g = g.clone();
                async move {
                    let _ = g.send((sira, satir, konum)).await;
                }
            })
            .await;
            if let Err(h) = sonuc {
                eprintln!("Uyarı: JSON kaynağı {} takibi durdu: {h}", yol.display());
            }
        }));
    }
    let sayaclar = vec![json_kaynak::JsonSayac::default(); eslemeler.len()];
    JsonTakibi {
        eslemeler,
        sayaclar,
        alici,
        gorevler,
    }
}

/// Servis döngüsü. Ctrl+C ile düzgünce biter.
/// `panelli`: panel açıksa log hatası servisi durdurmaz (kullanıcı panelden düzeltebilir).
pub async fn calistir(
    mut ayarlar: Ayarlar,
    mut ayar_alici: watch::Receiver<Ayarlar>,
    isleyici: &mut Isleyici,
    bastan: bool,
    panelli: bool,
) -> io::Result<()> {
    let durum = isleyici.durum.clone();

    println!("Takip ediliyor: {} (durdurmak için Ctrl+C)", ayarlar.kaynaklar.log_yolu);
    let (mut log_gorevi, mut alici) = log_takibini_baslat(&ayarlar.kaynaklar.log_yolu, bastan, &durum);
    let mut log_acik = true;
    let mut json = json_takibini_baslat(&ayarlar, bastan, &durum);
    let mut json_acik = !json.eslemeler.is_empty();

    let mut hesap = SiteDbKaynagi::kur_ve_ogret(&ayarlar, isleyici, true);
    if hesap.is_some() {
        println!(
            "Site veritabanı: {} (salt-okunur, {} sn'de bir)",
            ayarlar.kaynaklar.site_db, ayarlar.kaynaklar.site_db_kontrol_sn
        );
    }
    let mut zamanlayici = tokio::time::interval(Duration::from_secs(ayarlar.kaynaklar.site_db_kontrol_sn));
    let mut ayar_kanali_acik = true;
    // Ham olay deposu tamponu: dolunca zaten yazılır; sakin trafikte de en geç 2 sn'de bir (8.4).
    let mut ham_zamanlayici = tokio::time::interval(Duration::from_secs(2));

    let ctrl_c = tokio::signal::ctrl_c();
    tokio::pin!(ctrl_c);

    loop {
        tokio::select! {
            // JSON kaynağı satırı (8.8). Bütün kaynak görevleri biterse dal kapanır.
            j = json.alici.recv(), if json_acik => match j {
                Some((sira, satir, konum)) => {
                    if let (Some((yol, esleme)), Some(sayac)) = (json.eslemeler.get(sira), json.sayaclar.get_mut(sira)) {
                        json_kaynak::satir_isle(esleme, &satir, &konum, isleyici, sayac, yol);
                    }
                }
                None => json_acik = false,
            },
            // Yeni log satırı. `if log_acik`: takip durduysa bu dal beklenmez.
            satir = alici.recv(), if log_acik => match satir {
                Some((satir, konum)) => {
                    isleyici.satir_isle_konumlu(&satir, &konum);
                }
                // Gönderen taraf kapandı: log görevi bitti, yani bir hata oluştu.
                None => {
                    log_acik = false;
                    let neden = match (&mut log_gorevi).await {
                        Ok(Err(hata)) => hata.to_string(),
                        Ok(Ok(())) => String::from("takip beklenmedik şekilde bitti"),
                        Err(hata) => hata.to_string(),
                    };
                    eprintln!("Uyarı: log takibi durdu: {neden}");
                    CalismaDurumu::yaz(&durum.log_durumu, format!("hata: {neden}"));
                    if !panelli {
                        return Err(io::Error::other(neden));
                    }
                }
            },

            // Site veritabanı kontrol zamanı. `if hesap.is_some()`: kapalıysa beklenmez.
            _ = ham_zamanlayici.tick() => isleyici.ham_bosalt(),
            _ = zamanlayici.tick(), if hesap.is_some() => {
                if let Some(h) = hesap.as_mut() {
                    h.kontrol_et(isleyici);
                }
            }

            // Panelden yeni ayar geldi.
            sonuc = ayar_alici.changed(), if ayar_kanali_acik => {
                if sonuc.is_err() {
                    // Gönderen yok (panel kapalı): bir daha bekleme.
                    ayar_kanali_acik = false;
                    continue;
                }
                let yeni = ayar_alici.borrow_and_update().clone();
                let yenilenen = isleyici.ayarlari_uygula(&yeni);
                if !yenilenen.is_empty() {
                    println!("Yeniden kurulan dedektörler (hafızası sıfırlandı): {}", yenilenen.join(", "));
                }

                if yeni.kaynaklar.log_yolu != ayarlar.kaynaklar.log_yolu || !log_acik {
                    log_gorevi.abort();
                    (log_gorevi, alici) = log_takibini_baslat(&yeni.kaynaklar.log_yolu, false, &durum);
                    log_acik = true;
                    println!("Log takibi: {}", yeni.kaynaklar.log_yolu);
                }
                if yeni.kaynaklar.site_db != ayarlar.kaynaklar.site_db || yeni.hesap != ayarlar.hesap {
                    hesap = SiteDbKaynagi::kur_ve_ogret(&yeni, isleyici, true);
                }
                if yeni.kaynaklar.site_db_kontrol_sn != ayarlar.kaynaklar.site_db_kontrol_sn {
                    zamanlayici = tokio::time::interval(Duration::from_secs(yeni.kaynaklar.site_db_kontrol_sn));
                }
                ayarlar = yeni;
                println!("Ayarlar güncellendi ve uygulandı.");
            }

            _ = &mut ctrl_c => {
                println!("\nDurduruluyor...");
                log_gorevi.abort();
                return Ok(());
            }
        }
    }
}

#[cfg(test)]
mod testler {
    use super::*;

    /// Tüketici hiç okumazken kuyruk sınırı aşılmaz; sonra okununca satır kaybı yoktur (geri basınç).
    #[tokio::test]
    async fn log_kuyrugu_sinirli_ve_kayipsiz() {
        let yol = std::env::temp_dir().join(format!("pg-kuyruk-{}.log", std::process::id()));
        let toplam = LOG_KUYRUK_SINIRI * 2;
        let metin: String = (0..toplam).map(|i| format!("satir {i}\n")).collect();
        tokio::fs::write(&yol, metin).await.unwrap();
        let durum = Arc::new(CalismaDurumu::default());
        let (gorev, mut alici) = log_takibini_baslat(&yol.to_string_lossy(), true, &durum);

        tokio::time::sleep(Duration::from_millis(700)).await;
        assert!(alici.len() <= LOG_KUYRUK_SINIRI, "kuyruk {} satıra büyüdü", alici.len());
        assert_eq!(alici.len(), LOG_KUYRUK_SINIRI, "okuyucu kuyruğu doldurup beklemeli");

        // Konum (8.2): dosya parmak izi ("satir 0" satırı) + satır başının bayt konumu.
        let parmak = crate::olay_kaydi::DosyaParmakIzi::bastan(b"satir 0\n");
        let mut okunan = 0;
        let mut bayt = 0u64;
        while okunan < toplam {
            let (satir, konum) = tokio::time::timeout(Duration::from_secs(5), alici.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(satir, format!("satir {okunan}"));
            assert_eq!(konum, Konum::dosya(parmak, bayt));
            bayt += satir.len() as u64 + 1;
            okunan += 1;
        }
        gorev.abort();
        let _ = tokio::fs::remove_file(&yol).await;
    }

    /// 8.8 canlı yol: JSON kaynağı satırları kaynak sırası ve dosya konumuyla gelir; geçersiz eşlemeli kaynak
    /// atlanır, diğeri çalışır.
    #[tokio::test]
    async fn json_takibi_satirlari_konumuyla_verir() {
        let d = std::env::temp_dir().join(format!("pg-json-takip-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let esleme = d.join("e.json");
        std::fs::write(
            &esleme,
            r#"{"uygulama":"a","zaman":"ts","eylem":"e","degerler":{"ok":"authn_login_success"}}"#,
        )
        .unwrap();
        std::fs::write(d.join("kotu.json"), "{").unwrap();
        let log = d.join("a.jsonl");
        let satirlar = [
            "{\"ts\":\"2026-12-11T10:00:00Z\",\"e\":\"ok\"}",
            "{\"ts\":\"2026-12-11T10:00:01Z\",\"e\":\"ok\"}",
        ];
        tokio::fs::write(&log, format!("{}\n{}\n", satirlar[0], satirlar[1]))
            .await
            .unwrap();
        let mut ayarlar = Ayarlar::default();
        ayarlar.kaynaklar.json = vec![
            crate::ayarlar::JsonKaynakAyari {
                dosya: d.join("yok.jsonl").to_string_lossy().into_owned(),
                esleme: d.join("kotu.json").to_string_lossy().into_owned(),
            },
            crate::ayarlar::JsonKaynakAyari {
                dosya: log.to_string_lossy().into_owned(),
                esleme: esleme.to_string_lossy().into_owned(),
            },
        ];
        let mut t = json_takibini_baslat(&ayarlar, true, &Arc::new(CalismaDurumu::default()));
        assert_eq!(t.eslemeler.len(), 1, "geçersiz eşlemeli kaynak atlanmalı");
        let parmak = crate::olay_kaydi::DosyaParmakIzi::bastan(format!("{}\n", satirlar[0]).as_bytes());
        let mut bayt = 0u64;
        for beklenen in satirlar {
            let (sira, satir, konum) = tokio::time::timeout(Duration::from_secs(5), t.alici.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!((sira, satir.as_str()), (0, beklenen));
            assert_eq!(konum, Konum::dosya(parmak, bayt));
            bayt += beklenen.len() as u64 + 1;
        }
        drop(t);
        let _ = std::fs::remove_dir_all(&d);
    }
}
