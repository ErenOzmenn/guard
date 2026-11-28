// Canlı servis döngüsü: log takibi, site veritabanı kontrolü, ayar değişiklikleri ve Ctrl+C.
//
// Ayarlar panelden değiştirildiğinde guard yeniden başlatılmadan uygulanır:
// dedektörler yeniden kurulur, log yolu değiştiyse takip yeni dosyaya geçer,
// site veritabanı ya da hesap ayarları değiştiyse hesap izleyici yeniden kurulur.

use crate::ayarlar::Ayarlar;
use crate::isleyici::{CalismaDurumu, Isleyici};
use crate::olay::{Kaynak, SahipliOlay};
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

    fn oku(&mut self) -> Result<Vec<SahipliOlay>, String> {
        match self.site.yeni_olaylar() {
            Ok(olaylar) => {
                let zaman = Local::now().format("%H:%M:%S");
                CalismaDurumu::yaz(&self.durum.site_db_durumu, format!("izleniyor (son kontrol {zaman})"));
                Ok(olaylar.into_iter().map(SahipliOlay::Hesap).collect())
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

    let mut hesap = SiteDbKaynagi::kur_ve_ogret(&ayarlar, isleyici, true);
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
