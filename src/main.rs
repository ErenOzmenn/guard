// portfoy-guard: nginx loglarını ve sitenin veritabanını izleyip şüpheli davranışta alarm üretir.
// Kullanım için config.rs'nin başına bak. Servis + panel: `portfoy-guard --panel`

#![forbid(unsafe_code)]

mod acikla;
mod alert;
mod analiz;
mod ayarlar;
mod beyaz_liste;
mod capa;
mod config;
mod detectors;
mod giris;
mod isleyici;
mod kurallar;
mod olay;
mod olcum;
mod panel;
mod parser;
mod servis;
mod site_db;
mod storage;
mod takip;
mod tekrar;
mod telegram;
mod tls;
// Sahte log üretecinin çekirdeği; burada yalnızca testleri (parser ile uyum) derlenir.
#[cfg(test)]
mod uretec;
#[cfg(test)]
mod uretec_testleri;

use alert::{AlarmKanali, KonsolKanali, PanelKanali};
use ayarlar::Ayarlar;
use chrono::Local;
use config::Argumanlar;
use giris::GirisYoneticisi;
use isleyici::Isleyici;
use panel::PanelDurumu;
use servis::SiteDbKaynagi;
use std::fs::File;
use std::io::{self, BufRead, BufReader};
use std::path::Path;
use std::process;
use std::sync::Arc;
use storage::OlayDeposu;
use telegram::{TelegramIstemci, TelegramKanali};
use tokio::sync::{broadcast, watch};

/// `#[tokio::main]`: async main'i çalıştıracak tokio çalışma zamanını (runtime) kurar.
#[tokio::main]
async fn main() {
    let arg = match Argumanlar::oku(std::env::args().skip(1)) {
        Ok(a) => a,
        Err(hata) => {
            eprintln!("Hata: {hata}");
            eprintln!(
                "Kullanım: portfoy-guard [--panel] [--takip] [--bastan] [--ayarlar YOL] [--db YOL] [--site-db YOL] [LOG_DOSYASI]"
            );
            process::exit(2);
        }
    };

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

    // Ölçüm ve inceleme modları olay veritabanına ve kanallara (Telegram dahil) dokunmaz:
    // olay deposu ve Telegram aşağıda, bu dallardan SONRA kurulur.
    if arg.cevrimdisi_mod() {
        let kaynak = if arg.ayarlar_yolu.exists() {
            arg.ayarlar_yolu.display().to_string()
        } else {
            format!("varsayılanlar ({} yok)", arg.ayarlar_yolu.display())
        };
        let sonuc = if let Some(log) = &arg.benchmark {
            olcum::benchmark(log, &ayarlar, &kaynak)
        } else if let Some((log, etiketler)) = &arg.degerlendir {
            olcum::degerlendir(log, etiketler, &ayarlar, &kaynak)
        } else if let Some(log) = &arg.tekrar_oynat {
            tekrar::calistir(log, arg.ozet.as_deref(), &ayarlar, &kaynak)
        } else if let Some(hedef) = &arg.acikla {
            acikla::calistir(hedef, &ayarlar)
        } else if let Some(kullanici) = &arg.hesap_acikla {
            acikla::hesap_calistir(kullanici, &ayarlar)
        } else if let Some(hedefler) = &arg.tls_denetle {
            tls::calistir(hedefler, &ayarlar).await
        } else {
            Ok(())
        };
        if let Err(hata) = sonuc {
            eprintln!("Hata: {hata}");
            process::exit(1);
        }
        return;
    }

    let depo = match OlayDeposu::ac(&arg.db_yolu) {
        Ok(d) => d,
        Err(hata) => {
            eprintln!("Hata: veritabanı açılamadı ({}): {hata}", arg.db_yolu.display());
            process::exit(1);
        }
    };

    let capa_dosyasi = capa::capa_yolu(&arg.db_yolu, &ayarlar.capa);
    if arg.dogrula {
        let zincir = zinciri_dogrula(&depo, &arg);
        let capa = capa_dogrula(&depo, &capa_dosyasi);
        process::exit(zincir.max(capa));
    }
    if arg.capa_yaz {
        match capa::gerekirse_capa_ekle(&depo, &capa_dosyasi) {
            Ok(Some(c)) => println!(
                "Çapa eklendi ({}): kayıt #{} {}",
                capa_dosyasi.display(),
                c.son_id,
                c.son_hash
            ),
            Ok(None) => println!("Çapa güncel ya da zincir boş ({})", capa_dosyasi.display()),
            Err(h) => {
                eprintln!("Hata: {h}");
                process::exit(1);
            }
        }
        process::exit(0);
    }
    if arg.sifre_sifirla {
        match giris::yeni_sifre_uret(&arg.sifre_yolu()) {
            Ok(sifre) => {
                println!("Yeni panel şifresi: {sifre}");
                println!("Bu şifre bir daha gösterilmeyecek; panele girdikten sonra değiştirebilirsin.");
                process::exit(0);
            }
            Err(hata) => {
                eprintln!("Hata: şifre kaydedilemedi: {hata}");
                process::exit(1);
            }
        }
    }

    let (yayin, _) = broadcast::channel(256);
    let mut kanallar: Vec<Box<dyn AlarmKanali>> = vec![Box::new(KonsolKanali), Box::new(depo)];
    if arg.panel {
        kanallar.push(Box::new(PanelKanali { yayin: yayin.clone() }));
    }
    let mut isleyici = Isleyici::new(&ayarlar, kanallar);

    let sonuc = if arg.canli() {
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
        if arg.panel {
            paneli_baslat(&arg, &ayarlar, ayar_gonderici, yayin, telegram, &isleyici);
        }
        // Panel yoksa `ayar_gonderici` burada düşer; servis döngüsü bunu fark edip ayar beklemez.
        servis::calistir(ayarlar.clone(), ayar_alici, &mut isleyici, arg.bastan, arg.panel).await
    } else {
        tek_seferlik(&ayarlar, &mut isleyici)
    };

    if let Err(hata) = sonuc {
        eprintln!("Hata: '{}' okunamadı: {hata}", ayarlar.kaynaklar.log_yolu);
        process::exit(1);
    }

    isleyici.ozet_yazdir();
    // Depo kanallar listesine taşındı (ownership); toplamı okumak için ayrı bağlantı açıyoruz.
    if let Ok(toplam) = OlayDeposu::ac(&arg.db_yolu).and_then(|d| d.alarm_sayisi()) {
        println!("  veritabanı   toplam {toplam} alarm ({})", arg.db_yolu.display());
    }
}

/// `--dogrula`: zinciri doğrular, sonucu yazar; çıkış kodu döner (0 sağlam, 1 bozuk/hata).
fn zinciri_dogrula(depo: &OlayDeposu, arg: &Argumanlar) -> i32 {
    match depo.zinciri_dogrula() {
        Ok(r) if r.saglam => {
            println!(
                "Denetim zinciri SAĞLAM: {} kayıt ({})",
                r.kayit_sayisi,
                arg.db_yolu.display()
            );
            println!("Son hash: {}", r.son_hash);
            0
        }
        Ok(r) => {
            println!(
                "Denetim zinciri BOZUK: kayıt #{} -> {}",
                r.ilk_bozuk_id.unwrap_or(0),
                r.neden.unwrap_or_default()
            );
            1
        }
        Err(hata) => {
            eprintln!("Hata: zincir okunamadı: {hata}");
            1
        }
    }
}

/// `--dogrula` çapa kısmı: her çapadaki kayıt veritabanında aynı hash'le duruyor mu (0 sağlam, 1 bozuk).
fn capa_dogrula(depo: &OlayDeposu, yol: &Path) -> i32 {
    let capalar = match capa::capalari_oku(yol) {
        Ok(c) => c,
        Err(h) => {
            eprintln!("Hata: çapa dosyası: {h}");
            return 1;
        }
    };
    if capalar.is_empty() {
        println!("Çapa yok ({}): sondan silme denetlenemedi (--capa-yaz)", yol.display());
        return 0;
    }
    match capa::capa_dogrula(depo, &capalar) {
        Ok(r) if r.saglam => {
            println!("Çapalar SAĞLAM: {} çapa ({})", r.capa_sayisi, yol.display());
            0
        }
        Ok(r) => {
            println!("Çapa FARKI: {}", r.sorun.unwrap_or_default());
            1
        }
        Err(h) => {
            eprintln!("Hata: çapa doğrulanamadı: {h}");
            1
        }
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
    let (giris, yeni_sifre) = match GirisYoneticisi::yukle_ya_da_olustur(&arg.sifre_yolu()) {
        Ok(sonuc) => sonuc,
        Err(hata) => {
            eprintln!("Hata: panel şifresi okunamadı ({}): {hata}", arg.sifre_yolu().display());
            eprintln!("Panel başlatılmadı. Sıfırlamak için: portfoy-guard --panel-sifresi-sifirla");
            return;
        }
    };
    if let Some(sifre) = yeni_sifre {
        println!();
        println!("==================== PANEL ŞİFRESİ (ilk açılış) ====================");
        println!("  {sifre}");
        println!("  Bu şifre bir daha gösterilmeyecek. Not al ya da panele girip değiştir.");
        println!("  Unutursan: portfoy-guard --panel-sifresi-sifirla");
        println!("=====================================================================");
        println!();
    }

    let port = ayarlar.panel.port;
    let durum = Arc::new(PanelDurumu {
        db_yolu: arg.db_yolu.clone(),
        ayarlar_yolu: arg.ayarlar_yolu.clone(),
        ayarlar: ayar_gonderici,
        yayin,
        calisma: isleyici.durum.clone(),
        telegram,
        giris,
        baslangic: Local::now(),
        port,
    });
    tokio::spawn(async move {
        if let Err(hata) = panel::calistir(durum).await {
            eprintln!("Hata: panel başlatılamadı (port {port}): {hata}");
        }
    });
    println!("Panel: http://127.0.0.1:{port}");
}

/// Log dosyasını bir kez tarar; site veritabanı verildiyse onu da analiz eder.
fn tek_seferlik(ayarlar: &Ayarlar, isleyici: &mut Isleyici) -> io::Result<()> {
    let sonuc = tek_seferlik_tara(Path::new(&ayarlar.kaynaklar.log_yolu), isleyici);
    // Tek seferlik taramada geçmişin kendisi incelenmek istenir: sessiz öğrenme yok.
    if let Some(mut hesap) = SiteDbKaynagi::kur_ve_ogret(ayarlar, isleyici, false) {
        println!("\nHesap alarmları (site veritabanı):");
        hesap.kontrol_et(isleyici);
    }
    sonuc
}

/// Dosyayı baştan sona bir kez okur, sonunda en çok 401/403 alan IP'leri yazdırır.
fn tek_seferlik_tara(yol: &Path, isleyici: &mut Isleyici) -> io::Result<()> {
    let mut okuyucu = BufReader::new(File::open(yol)?);
    let mut tampon: Vec<u8> = Vec::new();
    let mut kayitlar = Vec::new();

    println!("Alarmlar:");
    // `lines()` yerine bayt bayt okuma: geçersiz UTF-8 içeren satır taramayı durdurmasın.
    while okuyucu.read_until(b'\n', &mut tampon)? > 0 {
        let satir = String::from_utf8_lossy(&tampon);
        if let Some(kayit) = isleyici.satir_isle(satir.trim_end_matches(['\r', '\n'])) {
            kayitlar.push(kayit);
        }
        tampon.clear();
    }

    println!("\nEn çok 401/403 alan IP'ler:");
    for (sira, (ip, adet)) in analiz::en_cok_reddedilen_ipler(&kayitlar, 10).iter().enumerate() {
        println!("{:>2}. {:<16} {}", sira + 1, ip, adet);
    }
    Ok(())
}
