// Bir log satırının baştan sona yolculuğu:
// satır -> parser -> her dedektör -> (alarm varsa) her kanal.
// Hem tek seferlik taramada hem canlı takipte aynı işleyici kullanılır.
// Site veritabanından gelen hesap alarmları da aynı kanallardan geçer.

use crate::alert::AlarmKanali;
use crate::ayarlar::Ayarlar;
use crate::detectors::bruteforce::BruteForceDedektoru;
use crate::detectors::injection::InjectionDedektoru;
use crate::detectors::populasyon::PopulasyonDedektoru;
use crate::detectors::tarama::TaramaDedektoru;
use crate::detectors::{Alarm, Dedektor};
use crate::parser::{LogKaydi, Parser};
use chrono::{Local, TimeDelta};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// Servisin anlık durumu. Panel bunu ayrı bir görevden okur; o yüzden `Arc` ile paylaşılır
/// ve içindeki her alan kendi başına güvenli (atomik sayaç ya da Mutex).
#[derive(Default)]
pub struct CalismaDurumu {
    pub gecerli: AtomicU64,
    pub bozuk: AtomicU64,
    /// Dedektör adı -> ürettiği alarm sayısı (bu çalıştırmada).
    pub alarm_sayilari: Mutex<BTreeMap<&'static str, u64>>,
    /// Son işlenen log satırının zamanı.
    pub son_satir: Mutex<Option<String>>,
    /// Kaynakların durumu: "çalışıyor", "kapalı" ya da hata mesajı.
    pub log_durumu: Mutex<String>,
    pub site_db_durumu: Mutex<String>,
    /// Son Telegram gönderiminin sonucu (boşsa henüz gönderim yok).
    pub telegram_durumu: Mutex<String>,
}

impl CalismaDurumu {
    pub fn yaz(alan: &Mutex<String>, deger: impl Into<String>) {
        if let Ok(mut d) = alan.lock() {
            *d = deger.into();
        }
    }

    pub fn oku(alan: &Mutex<String>) -> String {
        alan.lock().map(|d| d.clone()).unwrap_or_default()
    }

    fn alarm_say(&self, kaynak: &'static str) {
        if let Ok(mut sayilar) = self.alarm_sayilari.lock() {
            *sayilar.entry(kaynak).or_insert(0) += 1;
        }
    }
}

pub struct Isleyici {
    parser: Parser,
    dedektorler: Vec<Box<dyn Dedektor>>,
    kanallar: Vec<Box<dyn AlarmKanali>>,
    pub durum: Arc<CalismaDurumu>,
}

/// Ayarlarda açık olan dedektörleri kurar.
pub(crate) fn dedektorleri_kur(a: &Ayarlar) -> Vec<Box<dyn Dedektor>> {
    let mut liste: Vec<Box<dyn Dedektor>> = Vec::new();
    if a.brute_force.aktif {
        liste.push(Box::new(BruteForceDedektoru::new(
            a.brute_force.esik,
            TimeDelta::seconds(a.brute_force.pencere_sn),
        )));
    }
    if a.injection.sql || a.injection.xss {
        liste.push(Box::new(InjectionDedektoru::new(a.injection.sql, a.injection.xss)));
    }
    let t = &a.tarama;
    if t.hassas_yol || t.saldiri_araci || t.cok_404 {
        liste.push(Box::new(TaramaDedektoru::new(t.clone())));
    }
    if a.populasyon.aktif {
        liste.push(Box::new(PopulasyonDedektoru::new(a.populasyon.clone())));
    }
    liste
}

impl Isleyici {
    pub fn new(ayarlar: &Ayarlar, kanallar: Vec<Box<dyn AlarmKanali>>) -> Self {
        Isleyici {
            parser: Parser::new(),
            dedektorler: dedektorleri_kur(ayarlar),
            kanallar,
            durum: Arc::new(CalismaDurumu::default()),
        }
    }

    /// Kurulu alarm kanallarının adları (başlangıçta ekrana yazılır).
    pub fn kanal_adlari(&self) -> Vec<&'static str> {
        self.kanallar.iter().map(|k| k.ad()).collect()
    }

    /// Sonradan bir alarm kanalı ekler (ör. işleyicinin durumuna ihtiyaç duyan Telegram kanalı).
    pub fn kanal_ekle(&mut self, kanal: Box<dyn AlarmKanali>) {
        self.kanallar.push(kanal);
    }

    /// Yeni ayarlarla dedektörleri yeniden kurar.
    /// Not: dedektörlerin hafızası (ör. brute force sayaçları) sıfırlanır.
    pub fn ayarlari_uygula(&mut self, ayarlar: &Ayarlar) {
        self.dedektorler = dedektorleri_kur(ayarlar);
    }

    /// Satırı parse edip dedektörlerden geçirir.
    /// Geçerliyse kaydı geri verir (çağıran istatistik için saklamak isteyebilir).
    pub fn satir_isle(&mut self, satir: &str) -> Option<LogKaydi> {
        if satir.is_empty() {
            return None;
        }

        let kayit = match self.parser.parse(satir) {
            Ok(kayit) => kayit,
            Err(hata) => {
                self.durum.bozuk.fetch_add(1, Ordering::Relaxed);
                eprintln!(
                    "Uyarı: satır atlandı: {}",
                    crate::alert::kontrol_kacir(&hata.to_string())
                );
                return None;
            }
        };
        self.durum.gecerli.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut son) = self.durum.son_satir.lock() {
            *son = Some(Local::now().format("%Y-%m-%d %H:%M:%S").to_string());
        }

        for dedektor in self.dedektorler.iter_mut() {
            if let Some(alarm) = dedektor.isle(&kayit) {
                self.durum.alarm_say(dedektor.ad());
                kanallara_gonder(&mut self.kanallar, &alarm);
            }
        }

        Some(kayit)
    }

    /// Hesap risk analizcisinden gelen alarmı kanallara gönderir.
    pub fn hesap_alarmi(&mut self, alarm: &Alarm) {
        self.durum.alarm_say("hesap_riski");
        kanallara_gonder(&mut self.kanallar, alarm);
    }

    pub fn ozet_yazdir(&self) {
        println!(
            "\nÖzet: {} geçerli kayıt, {} bozuk satır",
            self.durum.gecerli.load(Ordering::Relaxed),
            self.durum.bozuk.load(Ordering::Relaxed)
        );
        let sayilar = self.durum.alarm_sayilari.lock().map(|s| s.clone()).unwrap_or_default();
        for ad in ["brute_force", "injection", "tarama", "populasyon", "hesap_riski"] {
            println!("  {:<12} {} alarm", ad, sayilar.get(ad).copied().unwrap_or(0));
        }
    }
}

/// Ayrı fonksiyon (metot değil): `satir_isle` içinde `self.dedektorler` ödünç alınmışken
/// `self.kanallar`'ı ayrıca ödünç verebilmek için. Rust iki farklı alanı aynı anda ödünç
/// vermeye izin verir, ama `&mut self` alan bir metodu çağırmaya izin vermez.
fn kanallara_gonder(kanallar: &mut [Box<dyn AlarmKanali>], alarm: &Alarm) {
    for kanal in kanallar.iter_mut() {
        // Bir kanal başarısız olursa diğerleri yine denensin; program durmasın.
        if let Err(hata) = kanal.gonder(alarm) {
            eprintln!("Uyarı: alarm gönderilemedi: {hata}");
        }
    }
}

#[cfg(test)]
mod testler {
    use super::*;

    fn adlar(i: &Isleyici) -> Vec<&'static str> {
        i.dedektorler.iter().map(|d| d.ad()).collect()
    }

    #[test]
    fn populasyon_ayari_yeniden_baslatmadan_uygulanir() {
        let mut ayarlar = Ayarlar::default();
        ayarlar.populasyon.aktif = false;
        let mut i = Isleyici::new(&ayarlar, Vec::new());
        assert!(!adlar(&i).contains(&"populasyon"));

        // Panelden gelen değişiklik: servis döngüsü `ayarlari_uygula` çağırır.
        ayarlar.populasyon.aktif = true;
        i.ayarlari_uygula(&ayarlar);
        assert!(adlar(&i).contains(&"populasyon"));

        // 6 yeni IP'den birer deneme: varsayılan eşikte (20 deneme, 10 IP) alarm yok,
        // panelden düşürülen eşikte (4 deneme, 3 IP) alarm var.
        let populasyon_alarmi = |i: &mut Isleyici, dakika: u32| {
            for k in 0..6 {
                let satir = format!(
                    "203.0.113.{} - - [28/Nov/2026:10:{dakika:02}:{k:02} +0300] \"POST /api/login HTTP/1.1\" 401 10 \"-\" \"x\"",
                    1 + k + dakika
                );
                i.satir_isle(&satir);
            }
            i.durum
                .alarm_sayilari
                .lock()
                .map(|m| m.get("populasyon").copied().unwrap_or(0))
                .unwrap_or(0)
        };
        assert_eq!(populasyon_alarmi(&mut i, 0), 0);
        ayarlar.populasyon.min_basarisiz = 4;
        ayarlar.populasyon.min_ip = 3;
        i.ayarlari_uygula(&ayarlar);
        assert_eq!(populasyon_alarmi(&mut i, 20), 1);
    }
}
