// Canlı servis döngüsü: log takibi, site veritabanı kontrolü, ayar değişiklikleri ve Ctrl+C.
//
// Ayarlar panelden değiştirildiğinde guard yeniden başlatılmadan uygulanır:
// dedektörler yeniden kurulur, log yolu değiştiyse takip yeni dosyaya geçer,
// site veritabanı ya da hesap ayarları değiştiyse hesap izleyici yeniden kurulur.

use crate::ayarlar::Ayarlar;
use crate::detectors::hesap::HesapRiskAnalizcisi;
use crate::isleyici::{CalismaDurumu, Isleyici};
use crate::site_db::SiteVeritabani;
use crate::takip;
use chrono::Local;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

/// Site veritabanını okuyan ve okuduklarını risk analizcisinden geçiren ikili.
pub struct HesapIzleyici {
    site: SiteVeritabani,
    analizci: HesapRiskAnalizcisi,
    durum: Arc<CalismaDurumu>,
}

impl HesapIzleyici {
    /// Ayarlarda hesap analizi açık ve site veritabanı verilmişse kurar.
    /// `gecmisi_sessiz_ogren`: true ise mevcut geçmiş alarm üretmeden okunur; analizci
    /// kullanıcıların "normal"ini öğrenir, alarmlar sadece bundan sonraki olaylar için çıkar.
    pub fn kur(ayarlar: &Ayarlar, durum: &Arc<CalismaDurumu>, gecmisi_sessiz_ogren: bool) -> Option<Self> {
        let yol = ayarlar.kaynaklar.site_db.trim();
        if !ayarlar.hesap.aktif || yol.is_empty() {
            CalismaDurumu::yaz(&durum.site_db_durumu, "kapalı");
            return None;
        }
        let site = match SiteVeritabani::ac(Path::new(yol)) {
            Ok(site) => site,
            Err(hata) => {
                eprintln!("Uyarı: site veritabanı açılamadı ({yol}): {hata}");
                CalismaDurumu::yaz(&durum.site_db_durumu, format!("hata: {hata}"));
                return None;
            }
        };
        let mut izleyici = HesapIzleyici {
            site,
            analizci: HesapRiskAnalizcisi::new(ayarlar.hesap.clone()),
            durum: durum.clone(),
        };
        if gecmisi_sessiz_ogren {
            if let Ok(gecmis) = izleyici.site.yeni_olaylar() {
                for olay in &gecmis {
                    let _ = izleyici.analizci.isle(olay);
                }
            }
        }
        CalismaDurumu::yaz(&durum.site_db_durumu, "izleniyor");
        Some(izleyici)
    }

    /// Yeni olayları okur, alarm çıkanları işleyicinin kanallarına gönderir.
    pub fn kontrol_et(&mut self, isleyici: &mut Isleyici) {
        match self.site.yeni_olaylar() {
            Ok(olaylar) => {
                for olay in &olaylar {
                    if let Some(alarm) = self.analizci.isle(olay) {
                        isleyici.hesap_alarmi(&alarm);
                    }
                }
                let zaman = Local::now().format("%H:%M:%S");
                CalismaDurumu::yaz(&self.durum.site_db_durumu, format!("izleniyor (son kontrol {zaman})"));
            }
            // Site o an veritabanını kilitlemiş olabilir: bir sonraki turda yeniden denenir.
            Err(hata) => {
                eprintln!("Uyarı: site veritabanı okunamadı: {hata}");
                CalismaDurumu::yaz(&self.durum.site_db_durumu, format!("hata: {hata}"));
            }
        }
    }
}

type LogGorevi = JoinHandle<io::Result<()>>;

/// Log takibini ayrı bir görevde (task) başlatır; satırlar kanal (channel) üzerinden gelir.
/// Not: sınırsız kanal; işleyici yetişemezse satırlar bellekte birikir.
fn log_takibini_baslat(
    yol: &str,
    bastan: bool,
    durum: &Arc<CalismaDurumu>,
) -> (LogGorevi, mpsc::UnboundedReceiver<String>) {
    let (gonderici, alici) = mpsc::unbounded_channel::<String>();
    let yol = PathBuf::from(yol);
    CalismaDurumu::yaz(&durum.log_durumu, "izleniyor");
    let gorev = tokio::spawn(async move {
        takip::takip_et(&yol, bastan, |satir| {
            let _ = gonderici.send(satir.to_string());
        })
        .await
    });
    (gorev, alici)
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

    let mut hesap = HesapIzleyici::kur(&ayarlar, &durum, true);
    if hesap.is_some() {
        println!(
            "Site veritabanı: {} (salt-okunur, {} sn'de bir)",
            ayarlar.kaynaklar.site_db, ayarlar.kaynaklar.site_db_kontrol_sn
        );
    }
    let mut zamanlayici = tokio::time::interval(Duration::from_secs(ayarlar.kaynaklar.site_db_kontrol_sn));
    let mut ayar_kanali_acik = true;

    let ctrl_c = tokio::signal::ctrl_c();
    tokio::pin!(ctrl_c);

    loop {
        tokio::select! {
            // Yeni log satırı. `if log_acik`: takip durduysa bu dal beklenmez.
            satir = alici.recv(), if log_acik => match satir {
                Some(satir) => {
                    isleyici.satir_isle(&satir);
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
                isleyici.ayarlari_uygula(&yeni);

                if yeni.kaynaklar.log_yolu != ayarlar.kaynaklar.log_yolu || !log_acik {
                    log_gorevi.abort();
                    (log_gorevi, alici) = log_takibini_baslat(&yeni.kaynaklar.log_yolu, false, &durum);
                    log_acik = true;
                    println!("Log takibi: {}", yeni.kaynaklar.log_yolu);
                }
                if yeni.kaynaklar.site_db != ayarlar.kaynaklar.site_db || yeni.hesap != ayarlar.hesap {
                    hesap = HesapIzleyici::kur(&yeni, &durum, true);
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
