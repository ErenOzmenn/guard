// portfoy-guard: nginx loglarını ve sitenin veritabanını izleyip şüpheli davranışta alarm üretir.
// Kullanım için config.rs'nin başına bak. Servis + panel: `portfoy-guard --panel`

#![forbid(unsafe_code)]

mod acikla;
mod alarm_ayrinti;
mod alert;
mod analiz;
mod ayarlar;
mod beyaz_liste;
mod capa;
mod config;
mod denetim;
mod detectors;
mod eylem;
mod giris;
mod ham_depo;
mod isleyici;
mod json_kaynak;
mod kaynak_sagligi;
mod korelasyon;
mod kurallar;
mod kuyruk;
mod maske;
mod olay;
mod olay_kaydi;
mod olcum;
mod panel;
mod parser;
mod satir;
mod servis;
mod sigma;
mod site_db;
mod storage;
mod takip;
mod tekrar;
mod telegram;
mod tls;
mod vaka;
// Sahte log üretecinin çekirdeği; burada yalnızca testleri (parser ile uyum) derlenir.
#[cfg(test)]
mod uretec;
#[cfg(test)]
mod uretec_testleri;

use alert::{AlarmKanali, KonsolKanali, PanelKanali};
use ayarlar::Ayarlar;
use chrono::Local;
use config::{Argumanlar, Komut};
use giris::GirisYoneticisi;
use isleyici::Isleyici;
use panel::PanelDurumu;
use servis::SiteDbKaynagi;
use std::fs::File;
use std::io::{self, BufReader};
use std::path::Path;
use std::process;
use std::sync::Arc;
use storage::OlayDeposu;
use telegram::{TelegramIstemci, TelegramKanali};
use tokio::sync::{broadcast, watch};

/// `#[tokio::main]`: async main'i çalıştıracak tokio çalışma zamanını (runtime) kurar.
/// Her çağrı tek bir komut çalıştırır (`config::Komut`, 7.15); her komutun kendi fonksiyonu var.
#[tokio::main]
async fn main() {
    let arg = match Argumanlar::oku(std::env::args().skip(1)) {
        Ok(a) => a,
        Err(hata) => {
            eprintln!("Hata: {hata}");
            eprintln!(
                "Kullanım: portfoy-guard [--panel] [--takip] [--bastan] [--ayarlar YOL] [--db YOL] [--site-db YOL] [LOG_DOSYASI]"
            );
            eprintln!(
                "Diğer komutlar ve hangi seçeneklerle kullanılacağı: src/config.rs başındaki liste ya da README."
            );
            process::exit(2);
        }
    };

    // Kullanıcı komutları ayar dosyasına ihtiyaç duymaz: bozuk ayar dosyası girişi kurtarmayı engellemesin.
    if let Some(kod) = kullanici_komutu(&arg) {
        process::exit(kod);
    }

    let mut ayarlar = match Ayarlar::yukle(&arg.ayarlar_yolu) {
        Ok(a) => a,
        Err(hata) => {
            eprintln!("Hata: {} okunamadı: {hata}", arg.ayarlar_yolu.display());
            process::exit(1);
        }
    };
    // Komut satırında verilen yollar ayarlar dosyasındakilerin yerine geçer.
    if let Some(yol) = &arg.log_yolu {
        ayarlar.kaynaklar.log_yolu = yol.to_string_lossy().into_owned();
    }
    if let Some(yol) = &arg.site_db {
        ayarlar.kaynaklar.site_db = yol.to_string_lossy().into_owned();
    }

    let kod = match &arg.komut {
        k if k.cevrimdisi() => cevrimdisi(k, &arg, &ayarlar).await,
        // Denetim komutları veritabanını salt-okunur açar (7.1).
        Komut::Dogrula => {
            let capa = capa::capa_yolu(&arg.db_yolu, &ayarlar.capa);
            denetim::dogrula_komutu(&arg.db_yolu, &capa, &mut io::stdout())
        }
        Komut::CapaYaz => {
            let capa = capa::capa_yolu(&arg.db_yolu, &ayarlar.capa);
            denetim::capa_yaz_komutu(&arg.db_yolu, &capa, &mut io::stdout())
        }
        Komut::Korelasyon => korelasyon::komut(&arg.db_yolu, &mut io::stdout()),
        Komut::AciklaAlarm(id) => {
            let ham = ayarlar
                .ham_depo
                .aktif
                .then(|| ham_depo::varsayilan_yol(&arg.db_yolu, &ayarlar.ham_depo.yol));
            alarm_ayrinti::komut(&arg.db_yolu, ham.as_deref(), *id, &mut io::stdout())
        }
        Komut::Servis { panel, bastan } => servis_komutu(&arg, ayarlar, *panel, *bastan).await,
        _ => tek_seferlik_komutu(&arg, &ayarlar),
    };
    process::exit(kod);
}

/// `--kullanici-ekle` ve `--kullanici-sifirla`: ayar dosyasını açmaz; eylemi denetim kaydına (olay veritabanı)
/// yazar, yazamazsa kullanıcıyı değiştirmez. Önce istek, dosya yazıldıktan sonra sonuç kaydedilir. Başka komutta None.
fn kullanici_komutu(arg: &Argumanlar) -> Option<i32> {
    let (yol, eski) = (arg.kullanici_yolu(), arg.eski_sifre_yolu());
    let kaydet = |ad: &str, eylem: &str, sonuc: &str, ayrinti: &str| {
        OlayDeposu::ac(&arg.db_yolu)
            .and_then(|d| {
                d.eylem_kaydet(&eylem::Eylem {
                    kullanici: eylem::YEREL,
                    rol: "-",
                    eylem,
                    nesne: &ad.trim().to_ascii_lowercase(),
                    sonuc,
                    ayrinti,
                    not_metni: None,
                })
            })
            .map(|_| ())
            .map_err(|h| format!("denetim kaydı yazılamadı ({}): {h}", arg.db_yolu.display()))
    };
    let (ad, eylem, ayrinti) = match &arg.komut {
        Komut::KullaniciEkle { ad, rol } => (ad, "kullanici_ekle", format!("rol: {}", rol.ad())),
        Komut::KullaniciSifirla(ad) => (ad, "kullanici_sifre_sifirla", String::new()),
        _ => return None,
    };
    let mut istendi = false;
    let iz = || {
        kaydet(ad, eylem, eylem::ISTENDI, &ayrinti)?;
        istendi = true;
        Ok(())
    };
    let sonuc = match &arg.komut {
        Komut::KullaniciEkle { rol, .. } => giris::yerelden_ekle(&yol, &eski, ad, *rol, iz),
        _ => giris::yerelden_sifirla(&yol, &eski, ad, iz),
    };
    let kayit = match &sonuc {
        Ok(_) => kaydet(ad, eylem, eylem::BASARILI, &ayrinti),
        Err(h) if istendi => kaydet(ad, eylem, eylem::BASARISIZ, h),
        Err(_) => Ok(()),
    };
    if let Err(h) = kayit {
        eprintln!("Uyarı: işlemin sonucu kaydedilemedi, kayıtta yalnızca istek var: {h}");
    }
    Some(match sonuc {
        Ok(sifre) => {
            println!("Kullanıcı: {}", ad.trim().to_ascii_lowercase());
            println!("Şifre: {sifre}");
            println!("Bu şifre bir daha gösterilmeyecek; panele girdikten sonra değiştirilebilir.");
            0
        }
        Err(hata) => {
            eprintln!("Hata: {hata}");
            1
        }
    })
}

/// Ölçüm ve inceleme komutları: olay veritabanına ve kanallara (Telegram dahil) dokunmaz.
async fn cevrimdisi(komut: &Komut, arg: &Argumanlar, ayarlar: &Ayarlar) -> i32 {
    let kaynak = if arg.ayarlar_yolu.exists() {
        arg.ayarlar_yolu.display().to_string()
    } else {
        format!("varsayılanlar ({} yok)", arg.ayarlar_yolu.display())
    };
    let sonuc = match komut {
        Komut::Benchmark(log) => olcum::benchmark(log, ayarlar, &kaynak),
        Komut::Degerlendir(log, etiketler) => olcum::degerlendir(log, etiketler, ayarlar, &kaynak),
        Komut::DegerlendirJson(log, etiketler) => olcum::degerlendir_json(log, etiketler, ayarlar, &kaynak),
        Komut::TekrarOynat { log, ozet } => tekrar::calistir(log, ozet.as_deref(), ayarlar, &kaynak),
        Komut::Acikla(hedef) => acikla::calistir(hedef, ayarlar),
        Komut::HesapAcikla(kullanici) => acikla::hesap_calistir(kullanici, ayarlar),
        Komut::TlsDenetle(hedefler) => tls::calistir(hedefler, ayarlar).await,
        Komut::SigmaKontrol(dizin) => sigma::kontrol_komutu(dizin),
        _ => Ok(()),
    };
    match sonuc {
        Ok(()) => 0,
        Err(hata) => {
            eprintln!("Hata: {hata}");
            1
        }
    }
}

/// Olay deposunu (yazılabilir: oluşturma, göç) açıp alarm kanallarının ilk listesini kurar.
fn kanallari_kur(
    arg: &Argumanlar,
    yayin: Option<&broadcast::Sender<alert::PanelAlarmi>>,
) -> Option<Vec<Box<dyn AlarmKanali>>> {
    let depo = match OlayDeposu::ac(&arg.db_yolu) {
        Ok(d) => d,
        Err(hata) => {
            eprintln!("Hata: veritabanı açılamadı ({}): {hata}", arg.db_yolu.display());
            return None;
        }
    };
    let mut kanallar: Vec<Box<dyn AlarmKanali>> = vec![Box::new(KonsolKanali), Box::new(depo)];
    if let Some(yayin) = yayin {
        kanallar.push(Box::new(PanelKanali { yayin: yayin.clone() }));
    }
    Some(kanallar)
}

/// Seçenek verilmediğinde: log dosyasını (ve site veritabanını) bir kez tarar.
fn tek_seferlik_komutu(arg: &Argumanlar, ayarlar: &Ayarlar) -> i32 {
    let Some(kanallar) = kanallari_kur(arg, None) else {
        return 1;
    };
    let mut isleyici = Isleyici::new(ayarlar, kanallar);
    ham_depoyu_bagla(arg, ayarlar, &mut isleyici);
    let log = &ayarlar.kaynaklar.log_yolu;
    let erisim = tek_seferlik_tara(Path::new(log), &mut isleyici);
    // Yazılamayan alarm varken sonraki kaynağa geçilmez (F1); okunmayanlar yeniden taramada işlenir.
    let mut eksikler = if isleyici.alarm_bekliyor() {
        Vec::new()
    } else {
        json_kaynaklarini_tara(ayarlar, &mut isleyici)
    };
    let site = ayarlar.kaynaklar.site_db.trim();
    if ayarlar.hesap.aktif && !site.is_empty() && !isleyici.alarm_bekliyor() {
        match SiteDbKaynagi::kur(ayarlar, &isleyici.durum) {
            Some(mut hesap) => {
                println!("\nHesap alarmları (site veritabanı):");
                // Geçmişi de incele ve sorgu hatasını tarama sonucuna yansıt.
                if let Err(hata) = isleyici.kaynaktan_isle(&mut hesap, false) {
                    eprintln!("Uyarı: {hata}");
                    eksikler.push(format!("site veritabanı: {site}"));
                }
            }
            None => eksikler.push(format!("site veritabanı: {site}")),
        }
    }
    let kaydedildi = isleyici.ham_taramayi_bitir();
    let mut kod = if eksikler.is_empty() && kaydedildi { 0 } else { 3 };
    if let Err(hata) = erisim {
        eprintln!("Hata: '{}' okunamadı: {hata}", alert::kontrol_kacir(log));
        eksikler.push(format!("erişim logu: {log}"));
        kod = 1;
    }
    ozet_yazdir(arg, &isleyici);
    for kaynak in eksikler {
        println!("  Okunamayan kaynak: {}", alert::kontrol_kacir(&kaynak));
    }
    if !kaydedildi {
        println!("  {}", isleyici.kaydedilemeyen());
        println!("  Tarama yarım kaldı: sorunu giderip yeniden tarayın (kaydedilenler tekrarlanmaz).");
    }
    kod
}

/// `--takip` / `--panel`: canlı takip, Telegram, çapa ve (istenirse) panel.
async fn servis_komutu(arg: &Argumanlar, ayarlar: Ayarlar, panel: bool, bastan: bool) -> i32 {
    let (yayin, _) = broadcast::channel(256);
    let Some(kanallar) = kanallari_kur(arg, panel.then_some(&yayin)) else {
        return 1;
    };
    let mut isleyici = Isleyici::new(&ayarlar, kanallar);
    ham_depoyu_bagla(arg, &ayarlar, &mut isleyici);
    let (ayar_gonderici, ayar_alici) = watch::channel(ayarlar.clone());
    // Telegram sadece canlı modda: tek seferlik taramada geçmiş alarmlar telefona yağmasın.
    let telegram = TelegramIstemci::yukle();
    if telegram.token_var() {
        println!(
            "Telegram: token bulundu (bildirimler {})",
            if ayarlar.telegram.aktif {
                "açık"
            } else {
                "kapalı, panelden açılabilir"
            }
        );
    }
    let kanal = TelegramKanali::baslat(telegram.clone(), ayar_alici.clone(), isleyici.durum.clone());
    isleyici.kanal_ekle(Box::new(kanal));
    println!("Alarm kanalları: {}", isleyici.kanal_adlari().join(", "));
    if ayarlar.capa.aktif {
        println!(
            "Denetim çapası: {} ({} dk'da bir{})",
            capa::capa_yolu(&arg.db_yolu, &ayarlar.capa).display(),
            ayarlar.capa.aralik_dk,
            if capa::telegram_gonderilmeli(&ayarlar, telegram.token_var()) {
                ", Telegram'a da"
            } else {
                ""
            }
        );
    }
    capa::periyodik_baslat(arg.db_yolu.clone(), ayar_alici.clone(), telegram.clone());
    if panel {
        paneli_baslat(arg, &ayarlar, ayar_gonderici, yayin, telegram, &isleyici);
    }
    // Panel yoksa `ayar_gonderici` burada düşer; servis döngüsü bunu fark edip ayar beklemez.
    let sonuc = servis::calistir(ayarlar.clone(), ayar_alici, &mut isleyici, bastan, panel).await;
    if !isleyici.kaydi_bitir(1) {
        eprintln!("Uyarı: {}", isleyici.kaydedilemeyen());
        eprintln!(
            "Log satırları yeniden başlatınca kayıtlı konumdan yeniden işlenir; site veritabanı alarmları kaybolur."
        );
    }
    if let Err(hata) = sonuc {
        eprintln!("Hata: '{}' okunamadı: {hata}", ayarlar.kaynaklar.log_yolu);
        return 1;
    }
    ozet_yazdir(arg, &isleyici);
    0
}

/// Ham olay deposu açıksa açar ve işleyiciye bağlar (8.4). Açılamazsa uyarır; izleme sürer (alarmlar yine
/// denetim kaydına yazılır, yalnızca dayanak olaylar saklanmaz).
fn ham_depoyu_bagla(arg: &Argumanlar, ayarlar: &Ayarlar, isleyici: &mut Isleyici) {
    if !ayarlar.ham_depo.aktif {
        println!("Ham olay deposu: kapalı (alarm dayanakları saklanmaz)");
        return;
    }
    let yol = ham_depo::varsayilan_yol(&arg.db_yolu, &ayarlar.ham_depo.yol);
    match ham_depo::HamDepo::ac(&yol) {
        Ok(depo) => {
            println!(
                "Ham olay deposu: {} ({} gün ya da {} MB)",
                yol.display(),
                ayarlar.ham_depo.saklama_gun,
                ayarlar.ham_depo.kota_mb
            );
            isleyici.ham_depo_bagla(depo, &ayarlar.ham_depo);
        }
        Err(hata) => eprintln!("Uyarı: ham olay deposu açılamadı ({}): {hata}", yol.display()),
    }
}

/// Tarama veya takip sonunda işlenen kayıtları ve veritabanı toplamını gösterir.
fn ozet_yazdir(arg: &Argumanlar, isleyici: &Isleyici) {
    isleyici.ozet_yazdir();
    // Depo kanallar listesine taşındı (ownership); toplamı okumak için ayrı bağlantı açıyoruz.
    if let Ok(toplam) = OlayDeposu::ac(&arg.db_yolu).and_then(|d| d.alarm_sayisi()) {
        println!("  veritabanı   toplam {toplam} alarm ({})", arg.db_yolu.display());
    }
}

fn paneli_baslat(
    arg: &Argumanlar,
    ayarlar: &Ayarlar,
    ayar_gonderici: watch::Sender<Ayarlar>,
    yayin: broadcast::Sender<alert::PanelAlarmi>,
    telegram: TelegramIstemci,
    isleyici: &Isleyici,
) {
    // İlk çalıştırmada ayarlar dosyasını oluştur ki kullanıcı nerede olduğunu görsün.
    if !arg.ayarlar_yolu.exists() {
        if let Err(hata) = ayarlar.kaydet(&arg.ayarlar_yolu) {
            eprintln!("Uyarı: {} oluşturulamadı: {hata}", arg.ayarlar_yolu.display());
        }
    }
    let (giris, tasindi) = match GirisYoneticisi::yukle(&arg.kullanici_yolu(), &arg.eski_sifre_yolu()) {
        Ok(sonuc) => sonuc,
        Err(hata) if hata.kind() == io::ErrorKind::NotFound => {
            eprintln!("Panel başlatılmadı: henüz kullanıcı yok. İlk yöneticiyi oluşturup yeniden başlatın:");
            eprintln!("  portfoy-guard --kullanici-ekle AD --rol yonetici");
            return;
        }
        Err(hata) => {
            eprintln!("Hata: panel kullanıcıları okunamadı: {hata}. Panel başlatılmadı.");
            return;
        }
    };
    if tasindi {
        println!(
            "Panel artık kullanıcı adı ister: eski panel şifresi '{}' kullanıcısına taşındı (şifre aynı).",
            giris::TASINAN_AD
        );
    }

    let port = ayarlar.panel.port;
    let durum = Arc::new(PanelDurumu {
        etkin: panel::EtkinKaynaklar::yeni(ayarlar, &arg.db_yolu, isleyici.ham_depo_bagli()),
        arama_izni: panel::arama_izni(),
        db_yolu: arg.db_yolu.clone(),
        ayarlar_yolu: arg.ayarlar_yolu.clone(),
        ayarlar: ayar_gonderici,
        yayin,
        calisma: isleyici.durum.clone(),
        telegram,
        giris,
        baslangic: Local::now(),
        port,
        denetim: Arc::new(denetim::DenetimOnbellegi::default()),
    });
    tokio::spawn(async move {
        if let Err(hata) = panel::calistir(durum).await {
            eprintln!("Hata: panel başlatılamadı (port {port}): {hata}");
        }
    });
    println!("Panel: http://127.0.0.1:{port}");
}

/// Tüm JSON kaynaklarını tarar ve özet için okunamayan kaynakları döndürür.
fn json_kaynaklarini_tara(ayarlar: &Ayarlar, isleyici: &mut Isleyici) -> Vec<String> {
    let mut eksikler = Vec::new();
    if ayarlar.kaynaklar.json.is_empty() {
        return eksikler;
    }
    let mut toplam = json_kaynak::JsonSayac::default();
    for j in &ayarlar.kaynaklar.json {
        let esleme = match json_kaynak::Esleme::yukle(Path::new(j.esleme.trim())) {
            Ok(e) => e,
            Err(h) => {
                eprintln!("Uyarı: {h}; kaynak atlandı");
                eksikler.push(format!("JSON: {} (eşleme: {})", j.dosya.trim(), j.esleme.trim()));
                continue;
            }
        };
        let yol = Path::new(j.dosya.trim());
        match json_kaynak::dosyayi_tara(yol, &esleme, isleyici) {
            Ok(s) => {
                println!(
                    "JSON kaynağı {} ({}): {} olay, {} eşlenmeyen, {} bozuk satır",
                    yol.display(),
                    esleme.uygulama,
                    s.olay,
                    s.eslenmeyen,
                    s.bozuk
                );
                toplam.olay += s.olay;
                toplam.eslenmeyen += s.eslenmeyen;
                toplam.bozuk += s.bozuk;
            }
            Err(h) => {
                eprintln!("Uyarı: JSON kaynağı {} okunamadı: {h}", yol.display());
                eksikler.push(format!("JSON: {}", yol.display()));
            }
        }
    }
    println!(
        "JSON kaynakları toplam: {} olay, {} eşlenmeyen, {} bozuk satır",
        toplam.olay, toplam.eslenmeyen, toplam.bozuk
    );
    eksikler
}

/// Dosyayı baştan sona bir kez okur, sonunda en çok 401/403 alan IP'leri yazdırır.
fn tek_seferlik_tara(yol: &Path, isleyici: &mut Isleyici) -> io::Result<()> {
    println!("Alarmlar:");
    // Kalıcı olay kimliği için dosyanın parmak izi (8.2; servisle aynı konum biçimi).
    let parmak_izi = olay_kaydi::DosyaParmakIzi::dosyadan(yol)?;
    let sayac = satirlari_tara(BufReader::new(File::open(yol)?), parmak_izi, isleyici)?;
    println!("\nEn çok 401/403 alan IP'ler:");
    for (sira, (ip, adet)) in sayac.en_cok(10).iter().enumerate() {
        println!("{:>2}. {:<16} {}", sira + 1, ip, adet);
    }
    Ok(())
}

/// Satırları tek geçişte işler; 401/403 sayacını OKURKEN tutar (7.12: kayıtlar biriktirilmez).
fn satirlari_tara(
    mut okuyucu: impl io::BufRead,
    parmak_izi: Option<olay_kaydi::DosyaParmakIzi>,
    isleyici: &mut Isleyici,
) -> io::Result<analiz::RedSayaci> {
    let mut okuma = satir::SatirOkuyucu::default();
    let mut sayac = analiz::RedSayaci::default();
    // Bayt bayt, satır sınırlı okuma: geçersiz UTF-8 taramayı durdurmaz, dev satır belleğe alınmaz (7.10).
    while let Some(o) = okuma.sonraki(&mut okuyucu)? {
        match o {
            satir::Okunan::Satir(s) => {
                let konum = olay_kaydi::Konum::dosya(parmak_izi, okuma.son_satir_basi());
                if let Some(log) = isleyici.satir_isle_konumlu(&s, &konum).as_ref().and_then(|k| k.log()) {
                    sayac.ekle(log);
                }
                if !isleyici.okuma_surebilir() {
                    break;
                }
            }
            satir::Okunan::Uzun => {
                isleyici
                    .durum
                    .uzun_satir
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        }
    }
    Ok(sayac)
}

#[cfg(test)]
mod testler {
    use super::*;

    /// 100 000 satır, 3 IP: sayaç 3 kayıt tutar (bellek kayıt sayısıyla değil IP sayısıyla büyür).
    #[test]
    fn tek_seferlik_tarama_kayit_biriktirmez() {
        let mut log = String::new();
        for i in 0..100_000u32 {
            let ip = ["192.0.2.1", "192.0.2.2", "192.0.2.3"][(i % 3) as usize];
            let durum = if i % 4 == 0 { 200 } else { 401 };
            log.push_str(&format!(
                "{ip} - - [29/Nov/2026:10:00:00 +0300] \"POST /api/login HTTP/1.1\" {durum} 10 \"-\" \"x\"\n"
            ));
        }
        let mut ayarlar = Ayarlar::default();
        ayarlar.brute_force.aktif = false; // yalnızca sayaç ölçülüyor
        let mut isleyici = Isleyici::new(&ayarlar, Vec::new());
        let sayac = satirlari_tara(log.as_bytes(), None, &mut isleyici).unwrap();
        assert_eq!(sayac.ip_sayisi(), 3);
        assert_eq!(
            sayac.en_cok(10),
            vec![
                (String::from("192.0.2.1"), 25_000),
                (String::from("192.0.2.2"), 25_000),
                (String::from("192.0.2.3"), 25_000),
            ]
        );
    }
}
