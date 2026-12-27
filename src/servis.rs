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
use chrono::{DateTime, FixedOffset, Local, TimeDelta};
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
                if !durum.saglik.okunamiyor("site_db") {
                    eprintln!("Uyarı: site veritabanı açılamadı ({yol}): {hata}");
                }
                durum.saglik.hata("site_db", "açma hatası");
                CalismaDurumu::yaz(&durum.site_db_durumu, format!("hata: {hata}"));
                None
            }
        }
    }

    /// Kaynağı kurar ve mevcut geçmişi alarm üretmeden işleyiciye öğretir: hesap dedektörü
    /// kullanıcıların "normal"ini öğrenir, alarmlar yalnızca bundan sonraki olaylar için çıkar.
    pub fn kur_ve_ogret(ayarlar: &Ayarlar, isleyici: &mut Isleyici) -> Option<Self> {
        let uyarildi = isleyici.durum.saglik.okunamiyor("site_db");
        let mut kaynak = SiteDbKaynagi::kur(ayarlar, &isleyici.durum)?;
        if let Err(hata) = isleyici.kaynaktan_isle(&mut kaynak, true) {
            if !uyarildi {
                eprintln!("Uyarı: {hata}");
            }
            // Dosya şemadan önce gelebilir. İlk başarılı okumaya kadar geçmişi sessiz öğren.
            return None;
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
                self.durum.saglik.erisim_tamam("site_db");
                for _ in &olaylar {
                    self.durum.saglik.olay("site_db");
                }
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
                // Sağlık kaydına yalnızca tür (içerik yok): SQLite hata metni yol ya da sorgu içerebilir.
                self.durum.saglik.hata("site_db", "okuma hatası");
                Err(format!("site veritabanı okunamadı: {hata}"))
            }
        }
    }
}
type LogGorevi = JoinHandle<io::Result<()>>;

/// Saati biraz geri olan kaynağın yeni olayları susturulmasın diye geç gelen kaynakta bırakılan pay.
const GECMIS_PAYI: TimeDelta = TimeDelta::minutes(10);

/// Kayıtlı konumu olmayan kaynağın dosyası izleme başlarken yoksa, dosya gelince baştan okunur (8F.4): satırları
/// izlemeden sonra yazılmış olmalı. Ama dosya geçmişiyle de gelebilir (geç bağlanan disk, geri yüklenen log). İkinci
/// değer: bu andan `GECMIS_PAYI` öncesine ait olaylar alarm üretmeden öğrenilir. İzin hatası dosyanın var olduğunu
/// gösterir: o zaman bugünkü gibi sondan okunur.
fn acilis_baslangici(yol: &Path, baslangic: takip::Baslangic) -> (takip::Baslangic, Option<DateTime<FixedOffset>>) {
    let yok = std::fs::metadata(yol).is_err_and(|h| h.kind() == io::ErrorKind::NotFound);
    if baslangic != takip::Baslangic::Son || !yok {
        return (baslangic, None);
    }
    let sinir = Local::now().fixed_offset() - GECMIS_PAYI;
    println!(
        "Bilgi: {} henüz yok; gelince baştan okunacak, {} öncesine ait olaylar alarm üretmeden öğrenilecek",
        crate::alert::kontrol_kacir(&yol.to_string_lossy()),
        sinir.format("%H:%M")
    );
    (takip::Baslangic::Bastan, Some(sinir))
}

/// Log satırı kanalının kapasitesi (satır). En kötü durumda ~`LOG_KUYRUK_SINIRI × MAKS_SATIR` bellek.
pub const LOG_KUYRUK_SINIRI: usize = 10_000;

/// Log takibini ayrı bir görevde (task) başlatır; satırlar SINIRLI kanal üzerinden gelir (7.10).
/// İşleyici yetişemezse kanal dolar ve okuma bekler (geri basınç): satır düşmez, veri zaten diskte.
fn log_takibini_baslat(
    yol: &str,
    baslangic: takip::Baslangic,
    durum: &Arc<CalismaDurumu>,
) -> (LogGorevi, mpsc::Receiver<(String, Konum)>) {
    let (gonderici, alici) = mpsc::channel::<(String, Konum)>(LOG_KUYRUK_SINIRI);
    let yol = PathBuf::from(yol);
    CalismaDurumu::yaz(&durum.log_durumu, "izleniyor");
    let durum = durum.clone();
    let gorev = tokio::spawn(async move {
        let saglik = Some((durum.saglik.clone(), String::from(crate::isleyici::KAYNAK_ERISIM_LOGU)));
        takip::takip_et_saglikli(
            &yol,
            baslangic,
            &durum.uzun_satir,
            saglik,
            |satir: String, konum: Konum| {
                let g = gonderici.clone();
                async move {
                    let _ = g.send((satir, konum)).await;
                }
            },
        )
        .await
    });
    (gorev, alici)
}

/// Canlı takip edilen JSON kaynakları (8.8): eşlemeler, kaynak başına sayaçlar ve satır kanalı.
pub struct JsonTakibi {
    pub eslemeler: Vec<(PathBuf, json_kaynak::Esleme)>,
    pub sayaclar: Vec<json_kaynak::JsonSayac>,
    pub alici: mpsc::Receiver<(usize, String, Konum)>,
    /// Açılışta dosyası olmayan kaynakların sessiz öğrenme sınırı (`acilis_baslangici`).
    pub gecmis_sinirlari: Vec<(String, DateTime<FixedOffset>)>,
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
/// Geçersiz eşleme atlanır. Dosya henüz yoksa yalnızca o kaynağın okuyucusu bekler.
/// `baslangic`: kaynak adına (`json:<uygulama>`) göre nereden okunacağı (8.12: kayıtlı konumdan devam).
pub fn json_takibini_baslat(
    ayarlar: &Ayarlar,
    baslangic: impl Fn(&str) -> takip::Baslangic,
    durum: &Arc<CalismaDurumu>,
) -> JsonTakibi {
    let (gonderici, alici) = mpsc::channel::<(usize, String, Konum)>(LOG_KUYRUK_SINIRI);
    let mut eslemeler = Vec::new();
    let mut gorevler = Vec::new();
    let mut gecmis_sinirlari = Vec::new();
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
        // Görev beklenmedik bir hatayla dönüp yeniden başlarsa dosya baştan okunmaz (olaylar iki kez sayılırdı).
        let sonraki = baslangic(&esleme.kaynak_adi());
        let (ilk, sinir) = acilis_baslangici(&yol, sonraki.clone());
        if let Some(s) = sinir {
            gecmis_sinirlari.push((esleme.kaynak_adi(), s));
        }
        let sessizlik = (j.sessizlik_dk > 0).then(|| chrono::TimeDelta::minutes(j.sessizlik_dk as i64));
        durum.saglik.kaydet(&esleme.kaynak_adi(), sessizlik);
        let saglik = Some((durum.saglik.clone(), esleme.kaynak_adi()));
        println!("JSON kaynağı takip ediliyor: {} ({})", yol.display(), esleme.uygulama);
        eslemeler.push((yol.clone(), esleme));
        let g = gonderici.clone();
        let durum = durum.clone();
        gorevler.push(tokio::spawn(async move {
            // İlk açılışı takipçi bekler. Konumlanma veya rotasyonda görevden dönen hata da takibi bitirmesin.
            let mut uyarildi = false;
            let mut bas = Some(ilk);
            loop {
                let sonuc = takip::takip_et_saglikli(
                    &yol,
                    bas.take().unwrap_or_else(|| sonraki.clone()),
                    &durum.uzun_satir,
                    saglik.clone(),
                    |satir: String, konum: Konum| {
                        let g = g.clone();
                        async move {
                            let _ = g.send((sira, satir, konum)).await;
                        }
                    },
                )
                .await;
                let Err(h) = sonuc else { break };
                if !uyarildi {
                    eprintln!(
                        "Uyarı: JSON kaynağı {} izlenemiyor ({:?}), yeniden denenecek",
                        yol.display(),
                        h.kind()
                    );
                    uyarildi = true;
                }
                if let Some((s, ad)) = &saglik {
                    s.hata(ad, &format!("{:?}", h.kind()));
                }
                tokio::time::sleep(takip::YENIDEN_DENEME).await;
            }
        }));
    }
    let sayaclar = vec![json_kaynak::JsonSayac::default(); eslemeler.len()];
    JsonTakibi {
        eslemeler,
        sayaclar,
        alici,
        gecmis_sinirlari,
        gorevler,
    }
}

/// İzlenen JSON kaynaklarının adları (`json:<uygulama>`). Okunamayan eşlemeyi `json_takibini_baslat` bildirir.
fn json_kaynak_adlari(ayarlar: &Ayarlar) -> Vec<String> {
    ayarlar
        .kaynaklar
        .json
        .iter()
        .filter_map(|j| json_kaynak::Esleme::yukle(Path::new(j.esleme.trim())).ok())
        .map(|e| e.kaynak_adi())
        .collect()
}

/// Servis döngüsü. Ctrl+C ile düzgünce biter.
/// Açılış hatalarını okuyucu yeniden dener. Görev beklenmedik şekilde biterse panelden yol değiştirilebilir.
pub async fn calistir(
    mut ayarlar: Ayarlar,
    mut ayar_alici: watch::Receiver<Ayarlar>,
    isleyici: &mut Isleyici,
    bastan: bool,
    panelli: bool,
) -> io::Result<()> {
    let durum = isleyici.durum.clone();

    // 8.12 (D9): dedektör durumu ham depodaki son pencereden kurulur, kaynaklar kayıtlı konumdan devam eder.
    // `--bastan`: her şey baştan işlenir (ham depo ve alarmlar kimlikle tekilleşir), öğrenmeye gerek yok.
    if !bastan {
        let simdi = chrono::Local::now().fixed_offset();
        let pencere = crate::isleyici::ogrenme_penceresi(&ayarlar);
        let ozet = isleyici.depodan_ogren(simdi, pencere, &json_kaynak_adlari(&ayarlar));
        if let Some(o) = &ozet {
            println!(
                "Dedektör durumu ham depodan kuruldu: {} olay (son {} dk; {} site DB/TLS olayı atlandı)",
                o.olay,
                pencere.num_minutes(),
                o.atlanan
            );
        }
        if let Some(uyari) = crate::isleyici::durum_kurma_uyarisi(ozet.as_ref(), simdi, pencere) {
            eprintln!("Uyarı: {uyari}");
        }
    }
    let baslangic = |kaynak: &str| -> takip::Baslangic {
        if bastan {
            return takip::Baslangic::Bastan;
        }
        isleyici
            .kayitli_konum(kaynak)
            .map_or(takip::Baslangic::Son, takip::Baslangic::Devam)
    };
    let log_yolu = Path::new(&ayarlar.kaynaklar.log_yolu);
    let log_baslangic = if bastan {
        takip::Baslangic::Bastan
    } else {
        isleyici
            .log_konumu(log_yolu)
            .map_or(takip::Baslangic::Son, takip::Baslangic::Devam)
    };
    let (log_baslangic, log_siniri) = acilis_baslangici(log_yolu, log_baslangic);
    let log_sessizlik = |a: &Ayarlar| {
        (a.kaynaklar.log_sessizlik_dk > 0).then(|| chrono::TimeDelta::minutes(a.kaynaklar.log_sessizlik_dk as i64))
    };
    durum
        .saglik
        .kaydet(crate::isleyici::KAYNAK_ERISIM_LOGU, log_sessizlik(&ayarlar));
    if let takip::Baslangic::Devam(k) = &log_baslangic {
        println!("Erişim logu kayıtlı konumdan devam ediyor ({k})");
    }
    println!("Takip ediliyor: {} (durdurmak için Ctrl+C)", ayarlar.kaynaklar.log_yolu);
    let (mut log_gorevi, mut alici) = log_takibini_baslat(&ayarlar.kaynaklar.log_yolu, log_baslangic, &durum);
    let mut log_acik = true;
    let mut json = json_takibini_baslat(&ayarlar, baslangic, &durum);
    let mut json_acik = !json.eslemeler.is_empty();
    isleyici.gecmis_siniri(crate::isleyici::KAYNAK_ERISIM_LOGU, log_siniri);
    for (kaynak, sinir) in &json.gecmis_sinirlari {
        isleyici.gecmis_siniri(kaynak, Some(*sinir));
    }

    let mut hesap = SiteDbKaynagi::kur_ve_ogret(&ayarlar, isleyici);
    if hesap.is_some() {
        println!(
            "Site veritabanı: {} (salt-okunur, {} sn'de bir)",
            ayarlar.kaynaklar.site_db, ayarlar.kaynaklar.site_db_kontrol_sn
        );
    }
    let mut zamanlayici = tokio::time::interval(Duration::from_secs(ayarlar.kaynaklar.site_db_kontrol_sn));
    let mut site_deneme = tokio::time::Instant::now() + takip::YENIDEN_DENEME;
    let mut ayar_kanali_acik = true;
    // Ham olay deposu tamponu: dolunca zaten yazılır; sakin trafikte de en geç 2 sn'de bir (8.4).
    let mut ham_zamanlayici = tokio::time::interval(Duration::from_secs(2));
    // Kilitli depoda deneme 15 sn sürebilir: kaçan tikler peş peşe gelip Ctrl+C'yi bekletmesin.
    ham_zamanlayici.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut saglik_zamanlayici = tokio::time::interval(Duration::from_secs(30));

    let ctrl_c = tokio::signal::ctrl_c();
    tokio::pin!(ctrl_c);

    let mut bekliyordu = false;
    loop {
        // Yazılamayan alarm varken hiçbir kaynaktan okunmaz (8F.1, F1): satırlar kuyrukta ve dosyada bekler.
        // Yazma `ham_zamanlayici` ile yeniden denenir; ayar değişikliği ve Ctrl+C çalışmaya devam eder.
        let bekliyor = isleyici.alarm_bekliyor();
        if bekliyordu && !bekliyor {
            // Birikmiş satırlar okunmadan "kaynak sessiz" uyarısı çıkmasın.
            saglik_zamanlayici.reset();
        }
        bekliyordu = bekliyor;
        tokio::select! {
            // JSON kaynağı satırı (8.8). Bütün kaynak görevleri biterse dal kapanır.
            j = json.alici.recv(), if json_acik && !bekliyor => match j {
                Some((sira, satir, konum)) => {
                    if let (Some((yol, esleme)), Some(sayac)) = (json.eslemeler.get(sira), json.sayaclar.get_mut(sira)) {
                        let (olay, bozuk) = (sayac.olay, sayac.bozuk);
                        json_kaynak::satir_isle(esleme, &satir, &konum, isleyici, sayac, yol);
                        let ad = esleme.kaynak_adi();
                        if sayac.olay > olay {
                            durum.saglik.olay(&ad);
                        }
                        if sayac.bozuk > bozuk {
                            durum.saglik.ayristirma_hatasi(&ad);
                        }
                    }
                }
                None => json_acik = false,
            },
            // Yeni log satırı. `if log_acik`: takip durduysa bu dal beklenmez.
            satir = alici.recv(), if log_acik && !bekliyor => match satir {
                Some((satir, konum)) => {
                    let ad = crate::isleyici::KAYNAK_ERISIM_LOGU;
                    match isleyici.satir_isle_konumlu(&satir, &konum) {
                        Some(_) => durum.saglik.olay(ad),
                        None if !satir.is_empty() => durum.saglik.ayristirma_hatasi(ad),
                        None => {}
                    }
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
                    durum.saglik.hata(crate::isleyici::KAYNAK_ERISIM_LOGU, "takip durdu");
                    CalismaDurumu::yaz(&durum.log_durumu, format!("hata: {neden}"));
                    if !panelli {
                        return Err(io::Error::other(neden));
                    }
                }
            },

            _ = ham_zamanlayici.tick() => isleyici.ham_bosalt(),
            // Kaynak sağlığı (8.13): yeni açılan uyarılar alarm olarak.
            _ = saglik_zamanlayici.tick(), if !bekliyor => {
                for alarm in durum.saglik.denetle(chrono::Local::now().fixed_offset()) {
                    // Konsol da alarm kanalı. Açılış uyarısını burada bir daha yazma.
                    isleyici.harici_alarm(alarm);
                }
            }
            // İlk açılışı normal kontrol aralığından bağımsız dene. Diğer kaynaklar ve Ctrl+C beklemez.
            _ = tokio::time::sleep_until(site_deneme),
                if !bekliyor && hesap.is_none() && ayarlar.hesap.aktif && !ayarlar.kaynaklar.site_db.trim().is_empty() => {
                hesap = SiteDbKaynagi::kur_ve_ogret(&ayarlar, isleyici);
                site_deneme = tokio::time::Instant::now() + takip::YENIDEN_DENEME;
                zamanlayici.reset();
            }
            _ = zamanlayici.tick(), if hesap.is_some() && !bekliyor => {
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
                    let (bas, sinir) = acilis_baslangici(Path::new(&yeni.kaynaklar.log_yolu), takip::Baslangic::Son);
                    isleyici.gecmis_siniri(crate::isleyici::KAYNAK_ERISIM_LOGU, sinir);
                    (log_gorevi, alici) = log_takibini_baslat(&yeni.kaynaklar.log_yolu, bas, &durum);
                    log_acik = true;
                    println!("Log takibi: {}", yeni.kaynaklar.log_yolu);
                }
                if yeni.kaynaklar.site_db != ayarlar.kaynaklar.site_db || yeni.hesap != ayarlar.hesap {
                    if yeni.kaynaklar.site_db != ayarlar.kaynaklar.site_db || !yeni.hesap.aktif {
                        durum.saglik.kaldir("site_db");
                    }
                    hesap = SiteDbKaynagi::kur_ve_ogret(&yeni, isleyici);
                    site_deneme = tokio::time::Instant::now() + takip::YENIDEN_DENEME;
                }
                if yeni.kaynaklar.site_db_kontrol_sn != ayarlar.kaynaklar.site_db_kontrol_sn {
                    zamanlayici = tokio::time::interval(Duration::from_secs(yeni.kaynaklar.site_db_kontrol_sn));
                }
                durum.saglik.kaydet(crate::isleyici::KAYNAK_ERISIM_LOGU, log_sessizlik(&yeni));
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
        let (gorev, mut alici) = log_takibini_baslat(&yol.to_string_lossy(), takip::Baslangic::Bastan, &durum);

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
                sessizlik_dk: 0,
            },
            crate::ayarlar::JsonKaynakAyari {
                dosya: log.to_string_lossy().into_owned(),
                esleme: esleme.to_string_lossy().into_owned(),
                sessizlik_dk: 0,
            },
        ];
        let mut t = json_takibini_baslat(
            &ayarlar,
            |_| takip::Baslangic::Bastan,
            &Arc::new(CalismaDurumu::default()),
        );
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

    // --- 8.12: yeniden başlatma tutarlılığı (kabul 6a, 6b, 6c) ---
    // Servisin açılış sırası (depodan öğren → kayıtlı konumdan devam) gerçek takip, gerçek olay veritabanı ve
    // gerçek ham depo ile kuruluyor; JSON kaynağı ve hesap tabanlı giriş kuralı (eşik 5) kullanılıyor.

    const ESLEME_812: &str = r#"{"uygulama":"app","zaman":"ts","eylem":"event","kullanici":"user","kaynak_ip":"ip",
        "degerler":{"fail":"authn_login_fail","ok":"authn_login_success"}}"#;

    struct Ortam812 {
        dizin: PathBuf,
        log: PathBuf,
        ayar: Ayarlar,
    }

    impl Ortam812 {
        fn yeni(ad: &str) -> Self {
            let dizin = std::env::temp_dir().join(format!("pg-812-{ad}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dizin);
            std::fs::create_dir_all(&dizin).unwrap();
            let log = dizin.join("app.jsonl");
            std::fs::write(&log, "").unwrap();
            Ortam812 {
                dizin,
                log,
                ayar: Ayarlar::default(),
            }
        }

        fn ekle(&self, satirlar: &[String]) {
            use std::io::Write;
            let mut d = std::fs::OpenOptions::new().append(true).open(&self.log).unwrap();
            for s in satirlar {
                writeln!(d, "{s}").unwrap();
            }
        }

        fn isleyici(&self, ek: Vec<Box<dyn crate::alert::AlarmKanali>>) -> Isleyici {
            let mut kanallar: Vec<Box<dyn crate::alert::AlarmKanali>> = vec![Box::new(
                crate::storage::OlayDeposu::ac(&self.dizin.join("olaylar.db")).unwrap(),
            )];
            kanallar.extend(ek);
            let mut i = Isleyici::new(&self.ayar, kanallar);
            i.ham_depo_bagla(
                crate::ham_depo::HamDepo::ac(&self.dizin.join("ham.db")).unwrap(),
                &self.ayar.ham_depo,
            );
            i
        }

        /// Servisin açılışı ve takibi: öğren, kayıtlı konumdan (ya da baştan) oku, satırları işle.
        async fn calistir(&self, i: &mut Isleyici, bastan: bool) {
            let esleme = json_kaynak::Esleme::metinden(ESLEME_812).unwrap();
            let baslangic = if bastan {
                takip::Baslangic::Bastan
            } else {
                let simdi = chrono::Local::now().fixed_offset();
                i.depodan_ogren(
                    simdi,
                    crate::isleyici::ogrenme_penceresi(&self.ayar),
                    &[esleme.kaynak_adi()],
                );
                i.kayitli_konum(&esleme.kaynak_adi())
                    .map_or(takip::Baslangic::Bastan, takip::Baslangic::Devam)
            };
            let mut satirlar = Vec::new();
            let uzun = std::sync::atomic::AtomicU64::new(0);
            let takip = takip::takip_et(&self.log, baslangic, &uzun, |s: String, k: Konum| {
                satirlar.push((s, k));
                async {}
            });
            let _ = tokio::time::timeout(Duration::from_millis(700), takip).await;
            let mut sayac = json_kaynak::JsonSayac::default();
            for (s, k) in &satirlar {
                json_kaynak::satir_isle(&esleme, s, k, i, &mut sayac, &self.log);
            }
        }

        /// `hesap_giris` alarmlarının dayanak listeleri.
        fn alarmlar(&self) -> Vec<Vec<String>> {
            let db = rusqlite::Connection::open(self.dizin.join("olaylar.db")).unwrap();
            let mut s = db
                .prepare("SELECT dayanak FROM alarmlar WHERE tur = 'hesap_giris' ORDER BY id")
                .unwrap();
            s.query_map([], |r| r.get::<_, String>(0))
                .unwrap()
                .map(|d| serde_json::from_str(&d.unwrap()).unwrap())
                .collect()
        }
    }

    fn giris_812(eylem: &str, kullanici: &str, saniye: i64) -> String {
        let ts =
            (chrono::Local::now() - chrono::TimeDelta::minutes(5) + chrono::TimeDelta::seconds(saniye)).to_rfc3339();
        serde_json::json!({"ts": ts, "event": eylem, "user": kullanici, "ip": "203.0.113.7"}).to_string()
    }

    fn basarisizlar_812() -> Vec<String> {
        (0..5).map(|i| giris_812("fail", "admin", i)).collect()
    }

    /// 6a: aynı kayıtlar yeniden okununca (kayıtlı konumdan devam da, `--bastan` da) ikinci alarm yok.
    #[tokio::test]
    async fn yeniden_okumada_ikinci_alarm_yok() {
        let o = Ortam812::yeni("6a");
        o.ekle(&basarisizlar_812());
        o.ekle(&[giris_812("ok", "admin", 10)]);
        let mut i = o.isleyici(Vec::new());
        o.calistir(&mut i, false).await;
        drop(i);
        assert_eq!(o.alarmlar().len(), 1);
        let mut i = o.isleyici(Vec::new());
        o.calistir(&mut i, false).await;
        drop(i);
        let mut i = o.isleyici(Vec::new());
        o.calistir(&mut i, true).await;
        drop(i);
        assert_eq!(o.alarmlar().len(), 1, "yeniden okuma ikinci alarm üretmemeli");
        let _ = std::fs::remove_dir_all(&o.dizin);
    }

    /// Açılışta yalnızca izlenen JSON kaynaklarından öğrenilir; adlar ayarlardaki eşleme dosyalarından gelir.
    #[tokio::test]
    async fn acilista_yalnizca_izlenen_json_kaynagindan_ogrenilir() {
        let mut o = Ortam812::yeni("json-ogren");
        o.ekle(&basarisizlar_812());
        let mut i = o.isleyici(Vec::new());
        o.calistir(&mut i, false).await;
        drop(i);
        let esleme = o.dizin.join("esleme.json");
        std::fs::write(&esleme, ESLEME_812).unwrap();
        for (kaynaklar, beklenen) in [
            (serde_json::json!([]), 0),
            (serde_json::json!([{ "dosya": o.log, "esleme": esleme }]), 5),
        ] {
            o.ayar.kaynaklar.json = serde_json::from_value(kaynaklar).unwrap();
            let mut i = o.isleyici(Vec::new());
            let simdi = chrono::Local::now().fixed_offset();
            let ozet = i.depodan_ogren(simdi, chrono::TimeDelta::minutes(15), &json_kaynak_adlari(&o.ayar));
            assert_eq!(ozet.unwrap().olay, beklenen);
        }
        let _ = std::fs::remove_dir_all(&o.dizin);
    }

    /// 6b: başarısızlar kaydedildikten sonra guard yeniden başlar, sonra başarılı giriş gelir: tam bir alarm,
    /// dayanakta beş başarısız ve başarılı giriş.
    #[tokio::test]
    async fn yarim_tespit_yeniden_baslatmadan_sonra_tamamlanir() {
        let o = Ortam812::yeni("6b");
        o.ekle(&basarisizlar_812());
        let mut i = o.isleyici(Vec::new());
        o.calistir(&mut i, false).await;
        drop(i);
        assert!(o.alarmlar().is_empty());
        o.ekle(&[giris_812("ok", "admin", 10)]);
        let mut i = o.isleyici(Vec::new());
        o.calistir(&mut i, false).await;
        drop(i);
        let a = o.alarmlar();
        assert_eq!(a.len(), 1, "ne iki ne sıfır");
        assert_eq!(a[0].len(), 6, "tetikleyen + 5 başarısız: {:?}", a[0]);
        let _ = std::fs::remove_dir_all(&o.dizin);
    }

    /// 6c (i): süreç alarm yazıldıktan sonra, konum ve ham olaylar kalıcı olmadan kesilir (`mem::forget`:
    /// tampon boşaltılmaz). Yeniden açılışta toplu iş yeniden işlenir: tam bir alarm, doğru dayanak.
    #[tokio::test]
    async fn alarm_sonrasi_konum_oncesi_kesinti() {
        let o = Ortam812::yeni("6c1");
        o.ekle(&basarisizlar_812());
        o.ekle(&[giris_812("ok", "admin", 10)]);
        let mut i = o.isleyici(Vec::new());
        o.calistir(&mut i, false).await;
        assert_eq!(o.alarmlar().len(), 1, "alarm eşzamanlı yazılmış olmalı");
        let once = o.alarmlar();
        std::mem::forget(i);
        let mut i = o.isleyici(Vec::new());
        o.calistir(&mut i, false).await;
        drop(i);
        assert_eq!(o.alarmlar(), once, "tam bir alarm, aynı dayanak");
        let _ = std::fs::remove_dir_all(&o.dizin);
    }

    /// Alarm anında ham depoya bakan kanal: tetikleyen satırın konumu o anda kalıcı mı?
    struct KonumGozcusu {
        ham: PathBuf,
        gorulen: Arc<std::sync::Mutex<Vec<Option<String>>>>,
    }

    impl crate::alert::AlarmKanali for KonumGozcusu {
        fn gonder(&mut self, _alarm: &crate::detectors::Alarm) -> io::Result<()> {
            let k = crate::ham_depo::HamDepo::salt_okunur_ac(&self.ham)
                .ok()
                .and_then(|h| h.konum("json:app").ok().flatten());
            if let Ok(mut g) = self.gorulen.lock() {
                g.push(k);
            }
            Ok(())
        }
        fn ad(&self) -> &'static str {
            "konum_gozcusu"
        }
    }

    /// 6c (ii): "konum yazıldı, alarm yazılmadı" sırası oluşamaz. Tetikleyen satır tamponu dolduran 1000. olay
    /// (aynı çağrıda boşaltma olur); alarm kanallara ulaştığı anda ham depodaki konum hâlâ tetikleyenden ÖNCE.
    #[tokio::test]
    async fn konum_alarmdan_once_kalici_olamaz() {
        let o = Ortam812::yeni("6c2");
        let mut satirlar: Vec<String> = (0..994).map(|i| giris_812("ok", &format!("u{i}"), 0)).collect();
        satirlar.extend(basarisizlar_812());
        satirlar.push(giris_812("ok", "admin", 10));
        o.ekle(&satirlar);
        let gorulen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let gozcu = KonumGozcusu {
            ham: o.dizin.join("ham.db"),
            gorulen: gorulen.clone(),
        };
        let mut i = o.isleyici(vec![Box::new(gozcu)]);
        o.calistir(&mut i, false).await;
        // Tampon tetikleyenle birlikte boşaltıldı: konum şimdi tetikleyen satır.
        let son = i.kayitli_konum("json:app").expect("konum kalıcı olmalı");
        drop(i);
        let g = gorulen.lock().unwrap().clone();
        assert_eq!(g.len(), 1, "tek alarm");
        assert_ne!(
            g[0].as_deref(),
            Some(son.as_str()),
            "alarm anında konum tetikleyen satırı göstermemeli"
        );
        assert_eq!(o.alarmlar().len(), 1);
        let _ = std::fs::remove_dir_all(&o.dizin);
    }
}
