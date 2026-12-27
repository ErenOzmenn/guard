// Bir log satırının baştan sona yolculuğu:
// satır -> parser -> her dedektör -> (alarm varsa) her kanal.
// Hem tek seferlik taramada hem canlı takipte aynı işleyici kullanılır.
// Site veritabanı olayları (ve ileride başka kaynaklar) aynı yoldan geçer: olay_isle (bkz. olay.rs).

use crate::alert::AlarmKanali;
use crate::ayarlar::Ayarlar;
use crate::ayarlar::HamDepoAyarlari;
use crate::beyaz_liste::BeyazListe;
use crate::detectors::bruteforce::BruteForceDedektoru;
use crate::detectors::hesap::HesapRiskAnalizcisi;
use crate::detectors::id_tarama::IdTaramaDedektoru;
use crate::detectors::injection::InjectionDedektoru;
use crate::detectors::oturum::OturumDedektoru;
use crate::detectors::populasyon::PopulasyonDedektoru;
use crate::detectors::sigma::SigmaDedektoru;
use crate::detectors::tarama::TaramaDedektoru;
use crate::detectors::{Alarm, Seviye, MAKS_DAYANAK};
use crate::ham_depo::{Bosluk, HamDepo, HamDepoDurumu};
use crate::kurallar::KuralSeti;
use crate::olay::{Kaynak, Olay, OlayDedektoru};
use crate::olay_kaydi::{kaynak_anahtari, DosyaParmakIzi, Konum, OlayKaydi, SaklananOlay};
use crate::parser::Parser;
use crate::tls::TlsDedektoru;
use chrono::{DateTime, FixedOffset, Local, TimeDelta};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, VecDeque};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Erişim logu toplayıcısının olay kaydındaki adı.
pub const KAYNAK_ERISIM_LOGU: &str = "erisim_logu";

/// Servisin anlık durumu. Panel bunu ayrı bir görevden okur; o yüzden `Arc` ile paylaşılır
/// ve içindeki her alan kendi başına güvenli (atomik sayaç ya da Mutex).
#[derive(Default)]
pub struct CalismaDurumu {
    pub gecerli: AtomicU64,
    pub bozuk: AtomicU64,
    /// Satır sınırını (64 KiB) aşıp atlanan log satırları (7.10; sessiz kayıp yok).
    pub uzun_satir: AtomicU64,
    /// Telegram kuyruğu taştığı için atılan mesajlar (7.10).
    pub telegram_dusen: AtomicU64,
    /// Ham olay deposuna yazılamayıp atılan olaylar (8.4; sessiz kayıp yok).
    pub ham_yazilamayan: AtomicU64,
    /// Yazılmayı bekleyen kayıtlar (8F.1).
    pub kayit: Mutex<BekleyenKayit>,
    /// Dedektör adı -> ürettiği alarm sayısı (bu çalıştırmada).
    pub alarm_sayilari: Mutex<BTreeMap<&'static str, u64>>,
    /// Son işlenen log satırının zamanı.
    pub son_satir: Mutex<Option<String>>,
    /// Kaynakların durumu: "çalışıyor", "kapalı" ya da hata mesajı.
    pub log_durumu: Mutex<String>,
    pub site_db_durumu: Mutex<String>,
    /// Son Telegram gönderiminin sonucu (boşsa henüz gönderim yok).
    pub telegram_durumu: Mutex<String>,
    /// Beyaz liste kuralı -> dedektörlere gönderilmeyen satır/alarm sayısı (görünürlük kaybolmasın).
    pub beyaz_liste: Mutex<BTreeMap<String, u64>>,
    /// Kaynak sağlığı (8.13): kaynak başına son olay, son okuma, son hata, olay/sn, ayrıştırma hatası.
    pub saglik: Arc<crate::kaynak_sagligi::KaynakSagligi>,
}

/// Yazılamadığı için bekleyen alarm ve olaylar (8F.1; panelde görünür).
#[derive(Debug, Clone, Default)]
pub struct BekleyenKayit {
    /// Sıradaki alarm. Sıfırdan büyükse kaynaklardan okuma durmuştur.
    pub alarm: usize,
    pub olay: usize,
    pub baslangic: Option<DateTime<Local>>,
    pub son_hata: Option<String>,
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

    fn beyaz_say(&self, kural: String) {
        if let Ok(mut m) = self.beyaz_liste.lock() {
            *m.entry(kural).or_insert(0) += 1;
        }
    }

    fn alarm_say(&self, kaynak: &'static str) {
        if let Ok(mut sayilar) = self.alarm_sayilari.lock() {
            *sayilar.entry(kaynak).or_insert(0) += 1;
        }
    }
}

/// Kurulu bir dedektör ve onu kuran ayarların anahtarı (ayar bölümünün JSON'u).
/// Ayar değişince yalnızca anahtarı değişen dedektör yeniden kurulur; diğerlerinin hafızası korunur.
pub(crate) struct KuruluDedektor {
    pub anahtar: String,
    pub dedektor: Box<dyn OlayDedektoru>,
}

pub struct Isleyici {
    parser: Parser,
    dedektorler: Vec<KuruluDedektor>,
    beyaz_liste: BeyazListe,
    alarmlar: AlarmGonderici,
    pub durum: Arc<CalismaDurumu>,
    /// İzlenen uygulamanın adı (olay kaydında; hesap varlığı = uygulama + kullanıcı, 8.2).
    uygulama: String,
    /// Konumu verilmeyen satırların (`satir_isle`) sıra numarası: `satir:<n>` konumu.
    satir_no: u64,
    /// Ham olay deposu (8.4; bağlıysa). Olaylar tamponlanır, alarmlarından SONRA toplu yazılır (D9).
    ham: Option<HamYazici>,
    /// Geç gelen kaynakların sessiz öğrenme sınırı (8F.4): bundan eski olaylar alarm üretmez.
    gecmis_sinirlari: std::collections::BTreeMap<String, DateTime<FixedOffset>>,
}

/// Ham depoya toplu yazıcı.
/// Durum kurmada en çok bu kadar olay okunur (bellek ve açılış süresi sınırı).
const MAKS_OGRENME: usize = 5_000_000;
/// Durum kurma penceresinin üst sınırı (D9).
const MAKS_OGRENME_PENCERESI_SN: i64 = 24 * 3600;

/// `depodan_ogren` sonucu.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct OgrenmeOzeti {
    /// Öğren kipinde işlenen olay.
    pub olay: usize,
    /// Geri kurulmayan (site DB, TLS) olay.
    pub atlanan: usize,
    /// Ham depo temizliğinin sildiği en yeni olay (UTC ms).
    pub silinen_son_ms: Option<i64>,
    pub sinira_ulasti: bool,
    /// Pencerede ham depoya yazılamamış olay (8F.1).
    pub yazilamamis: i64,
}

/// Durum kurma penceresi P (D9): açık dedektörlerin en uzun penceresi ya da tekrar bastırma süresi, en çok 24
/// saat. Site DB hesap dedektörü hariç (kendi tarihçesinden öğrenir).
pub fn ogrenme_penceresi(a: &Ayarlar) -> TimeDelta {
    let mut sn: Vec<i64> = Vec::new();
    if a.brute_force.aktif {
        sn.push(a.brute_force.pencere_sn);
    }
    if a.tarama.hassas_yol || a.tarama.saldiri_araci || a.tarama.cok_404 {
        sn.extend([a.tarama.pencere_404_sn, a.tarama.tekrar_sn]);
    }
    if a.populasyon.aktif {
        sn.extend(
            [
                a.populasyon.pencere_dk,
                a.populasyon.yavas_pencere_dk,
                a.populasyon.tekrar_dk,
            ]
            .map(|d| d * 60),
        );
    }
    if a.oturum.aktif {
        sn.extend([a.oturum.pencere_dk, a.oturum.tekrar_dk].map(|d| d * 60));
    }
    if a.id_tarama.aktif {
        sn.extend([a.id_tarama.pencere_sn, a.id_tarama.tekrar_dk * 60]);
    }
    if a.hesap_giris.aktif {
        sn.extend([a.hesap_giris.pencere_dk, a.hesap_giris.yavas_pencere_dk].map(|d| d * 60));
    }
    if a.sigma.aktif {
        sn.push(a.sigma.tekrar_sn);
    }
    TimeDelta::seconds(sn.into_iter().max().unwrap_or(0).clamp(0, MAKS_OGRENME_PENCERESI_SN))
}

/// Açılış uyarısı (D9, sessiz eksiklik yok): ham depo kapalıysa ya da temizlik gereken pencereden olay
/// sildiyse. Sorun yoksa `None`.
pub fn durum_kurma_uyarisi(
    ozet: Option<&OgrenmeOzeti>,
    simdi: DateTime<FixedOffset>,
    pencere: TimeDelta,
) -> Option<String> {
    let Some(o) = ozet else {
        return Some(String::from(
            "ham olay deposu kapalı: dedektör durumu boş başlıyor ve okuma konumu saklanmıyor (kaynaklar sondan okunur)",
        ));
    };
    let gereken = pencere.num_minutes();
    if o.sinira_ulasti {
        return Some(format!(
            "dedektör durumu en yeni {MAKS_OGRENME} olayla kuruldu (sınır); gereken {gereken} dakikanın başı eksik olabilir"
        ));
    }
    let bas = (simdi - pencere).timestamp_millis();
    match o.silinen_son_ms {
        Some(ms) if ms >= bas => {
            let kurulan = (simdi.timestamp_millis() - ms).max(0) / 60_000;
            Some(format!(
                "dedektör durumu {kurulan} dakikayla kuruldu, gereken {gereken} dakika (eski olaylar saklama sınırıyla silinmiş)"
            ))
        }
        _ if o.yazilamamis > 0 => Some(format!(
            "dedektör durumu eksik olabilir: gereken {gereken} dakikada {} olay ham depoya yazılamamıştı",
            o.yazilamamis
        )),
        _ => None,
    }
}

struct HamYazici {
    depo: HamDepo,
    /// Yazılana kadar burada durur; yazma başarısızsa konumlarla BİRLİKTE bekler. Yalnızca konum beklese olaylar
    /// yeniden başlatmada hem depodan öğrenilir hem yeniden okunur, iki kez sayılırdı (8F.1).
    tampon: Vec<SaklananOlay>,
    /// Kaynak başına son işlenen satırın konumu; tamponla aynı işlemde yazılır (8.12, D9).
    konumlar: std::collections::BTreeMap<String, String>,
    ayar: HamDepoAyarlari,
    son_temizlik: Option<Instant>,
    /// Son yazma başarısızsa hatası ve zamanı.
    hata: Option<YazmaHatasi>,
    /// `HAM_BEKLEME_SINIRI` aşıldığı için bırakılan olaylar; ilk başarılı yazmada kaydedilir.
    bosluk: Option<Bosluk>,
}

/// Alarm kanalları (ayrı yapı: `isle_ortak` dedektörleri ödünç almışken de çağrılabilsin). Kalıcı kanala yazılamayan alarm sırada bekler; bildirim kanallarına yalnızca bir kez gidilir.
struct AlarmGonderici {
    kanallar: Vec<Box<dyn AlarmKanali>>,
    /// Boş değilken ham olay ve konum da yazılmaz, servis kaynaklardan okumaz (8F.1, F1).
    bekleyen: VecDeque<Alarm>,
    hata: Option<YazmaHatasi>,
}

impl AlarmGonderici {
    fn gonder(&mut self, alarm: Alarm) {
        // Sırada bekleyen varken yeni alarm onu geçmesin (zincir sırası).
        let sirada_var = !self.bekleyen.is_empty();
        let mut yazilamadi = false;
        for kanal in &mut self.kanallar {
            if kanal.kalici() && sirada_var {
                yazilamadi = true;
                continue;
            }
            // Bir kanal başarısız olursa diğerleri yine denensin; program durmasın.
            let Err(hata) = kanal.gonder(&alarm) else { continue };
            if kanal.kalici() {
                eprintln!("Uyarı: alarm kaydedilemedi ({hata}); yazılana kadar kaynaklardan okuma bekliyor");
                self.hata = Some(YazmaHatasi::yeni(hata));
                yazilamadi = true;
            } else {
                eprintln!("Uyarı: alarm gönderilemedi: {hata}");
            }
        }
        if yazilamadi {
            self.bekleyen.push_back(alarm);
        }
    }

    /// Bekleyenleri sırayla yalnızca kalıcı kanala yazar; ilk hatada durur.
    fn bekleyenleri_yaz(&mut self) {
        let adet = self.bekleyen.len();
        while let Some(alarm) = self.bekleyen.front() {
            for kanal in self.kanallar.iter_mut().filter(|k| k.kalici()) {
                if let Err(hata) = kanal.gonder(alarm) {
                    self.hata = Some(YazmaHatasi::yeni(hata));
                    return;
                }
            }
            self.bekleyen.pop_front();
        }
        if adet > 0 {
            println!("Bekleyen {adet} alarm kaydedildi; okuma sürüyor.");
        }
        self.hata = None;
    }
}

impl HamYazici {
    /// Tampondaki olayları, konumları ve varsa boşluğu tek işlemle yazar; zamanı geldiyse saklama temizliği yapar.
    fn yaz(&mut self) {
        if !self.tampon.is_empty() || !self.konumlar.is_empty() {
            let konumlar = self.konumlar.iter().map(|(a, k)| (a.as_str(), k.as_str()));
            if let Err(hata) = self.depo.yaz_toplu(&self.tampon, konumlar, self.bosluk) {
                if self.hata.is_none() {
                    eprintln!("Uyarı: ham olay deposuna yazılamadı, olaylar bellekte bekliyor: {hata}");
                }
                self.hata = Some(YazmaHatasi::yeni(hata));
                return;
            }
            if self.hata.take().is_some() {
                println!(
                    "Ham olay deposuna yeniden yazılıyor ({} olay yazıldı).",
                    self.tampon.len()
                );
            }
            self.tampon.clear();
            self.konumlar.clear();
            self.bosluk = None;
        }
        if self.son_temizlik.is_none_or(|t| t.elapsed() >= HAM_TEMIZLIK_ARALIGI) {
            self.son_temizlik = Some(Instant::now());
            let kota = self.ayar.kota_mb.saturating_mul(1024 * 1024);
            if let Err(hata) = self
                .depo
                .temizle(Local::now().fixed_offset(), self.ayar.saklama_gun, kota)
            {
                eprintln!("Uyarı: ham olay deposu temizlenemedi: {hata}");
            }
        }
    }

    /// Yazılamayan depo belleği doldurmasın: sınır aşılınca en eski olaylar bırakılır, boşluk not edilir.
    /// Dönüş: bırakılan olay sayısı.
    fn sinirla(&mut self) -> u64 {
        if self.hata.is_none() || self.tampon.len() <= HAM_BEKLEME_SINIRI {
            return 0;
        }
        let fazla = (self.tampon.len() - HAM_BEKLEME_SINIRI).max(HAM_TAMPON);
        for o in self.tampon.drain(..fazla) {
            Bosluk::ekle(&mut self.bosluk, &o.zaman);
        }
        fazla as u64
    }
}

struct YazmaHatasi {
    metin: String,
    zaman: Instant,
}

impl YazmaHatasi {
    fn yeni(h: impl std::fmt::Display) -> Self {
        YazmaHatasi {
            metin: h.to_string(),
            zaman: Instant::now(),
        }
    }

    /// Yeniden deneme zamanı gelmedi mi? Her deneme kilit süresince iş parçacığını tutar: her olayda denenmez.
    fn erken(hata: &Option<Self>) -> bool {
        hata.as_ref().is_some_and(|h| h.zaman.elapsed() < YAZMA_DENEME_ARALIGI)
    }
}

/// Tampon bu kadar olay biriktirince yazılır (servis ayrıca periyodik boşaltır).
const HAM_TAMPON: usize = 1_000;
/// Ham depo yazılamazken bellekte en çok bu kadar olay bekler (F1); aşılırsa en eskiler `HAM_TAMPON`'luk bırakılır.
const HAM_BEKLEME_SINIRI: usize = 20_000;
/// Tek seferlik taramada yazılamayan kayıt için deneme sayısı (F1: bekleme sınırlı).
const TARAMA_DENEMESI: u32 = 3;
/// Başarısız yazmadan sonra yeniden denemeden önce beklenen süre.
const YAZMA_DENEME_ARALIGI: Duration = Duration::from_secs(2);
/// Ham depo saklama temizliği en çok bu aralıkla.
const HAM_TEMIZLIK_ARALIGI: Duration = Duration::from_secs(600);

/// Ayarlar doğrulanmış olmalı; yine de geçersiz kural varsa uyarıp boş liste kullanır (servis durmasın).
fn beyaz_listeyi_kur(a: &Ayarlar) -> BeyazListe {
    BeyazListe::kur(&a.beyaz_liste).unwrap_or_else(|hatalar| {
        eprintln!("Uyarı: beyaz liste kullanılmadı: {}", hatalar.join("; "));
        BeyazListe::default()
    })
}

fn anahtar<T: serde::Serialize>(bolum: &T) -> String {
    serde_json::to_string(bolum).unwrap_or_default()
}

/// Ayarlarda açık olan dedektörleri, ayar anahtarlarıyla birlikte kurar.
pub(crate) fn dedektor_listesi(a: &Ayarlar) -> Vec<KuruluDedektor> {
    let mut liste: Vec<KuruluDedektor> = Vec::new();
    let mut ekle = |anahtar: String, dedektor: Box<dyn OlayDedektoru>| liste.push(KuruluDedektor { anahtar, dedektor });
    if a.brute_force.aktif {
        ekle(
            anahtar(&a.brute_force),
            Box::new(BruteForceDedektoru::new(
                a.brute_force.esik,
                TimeDelta::seconds(a.brute_force.pencere_sn),
            )),
        );
    }
    if a.injection.sql || a.injection.xss {
        ekle(
            anahtar(&a.injection),
            Box::new(InjectionDedektoru::new(a.injection.sql, a.injection.xss)),
        );
    }
    let t = &a.tarama;
    if t.hassas_yol || t.saldiri_araci || t.cok_404 {
        // Ayarlar doğrulandığı için kural dosyası genelde geçerli; değilse uyarıp yerleşik kurallar.
        let kurallar = KuralSeti::yukle(&t.kural_dosyasi).unwrap_or_else(|h| {
            eprintln!("Uyarı: {h}; yerleşik kurallar kullanılıyor");
            KuralSeti::yerlesik()
        });
        // Anahtarda kural içeriği de var: dosya değişince ayar uygulanırken dedektör yeniden kurulur.
        ekle(
            format!("{}|{}", anahtar(t), kurallar.ozet()),
            Box::new(TaramaDedektoru::kurallarla(t.clone(), Arc::new(kurallar))),
        );
    }
    if a.populasyon.aktif {
        ekle(
            anahtar(&a.populasyon),
            Box::new(PopulasyonDedektoru::new(a.populasyon.clone())),
        );
    }
    if a.oturum.aktif {
        ekle(anahtar(&a.oturum), Box::new(OturumDedektoru::new(a.oturum.clone())));
    }
    if a.hesap_giris.aktif {
        ekle(
            anahtar(&a.hesap_giris),
            Box::new(crate::detectors::hesap_giris::HesapGirisDedektoru::new(
                a.hesap_giris.clone(),
            )),
        );
    }
    if a.id_tarama.aktif {
        ekle(
            anahtar(&a.id_tarama),
            Box::new(IdTaramaDedektoru::new(a.id_tarama.clone())),
        );
    }
    if a.sigma.aktif && !a.sigma.kural_dizini.trim().is_empty() {
        // Ayarlar doğrulandığı için genelde hepsi yüklenir; değilse uyarıp yüklenenlerle devam.
        match crate::sigma::dizin_yukle(std::path::Path::new(a.sigma.kural_dizini.trim())) {
            Ok(s) => {
                for (_, neden) in &s.reddedilenler {
                    eprintln!("Uyarı: Sigma kuralı reddedildi: {neden}");
                }
                // Anahtarda kural başlıkları ve koşulları: dizin değişince ayar uygulanırken yeniden kurulur.
                let ozet: Vec<String> = s
                    .kurallar
                    .iter()
                    .map(|k| format!("{}#{}#{}", k.kaynak, k.baslik, k.kosul_metni))
                    .collect();
                ekle(
                    format!("{}|{}", anahtar(&a.sigma), ozet.join(";")),
                    Box::new(SigmaDedektoru::new(Arc::new(s.kurallar), a.sigma.tekrar_sn)),
                );
            }
            Err(h) => eprintln!("Uyarı: {h}; Sigma kuralları yüklenmedi"),
        }
    }
    if a.hesap.aktif {
        // Site DB yolu da anahtarda: başka veritabanına geçilince kullanıcı profilleri sıfırlanır.
        ekle(
            format!("{}|{}", anahtar(&a.hesap), a.kaynaklar.site_db.trim()),
            Box::new(HesapRiskAnalizcisi::new(a.hesap.clone())),
        );
    }
    // TLS gözlemleri yalnızca TLS kaynağından gelir (--tls-denetle); diğer olaylarda maliyeti yok.
    ekle(anahtar(&a.tls), Box::new(TlsDedektoru::new(a.tls.uyari_gun)));
    liste
}

/// Yalnızca dedektörler (ölçüm, açıklama gibi işleyicisiz kullanımlar için).
pub(crate) fn dedektorleri_kur(a: &Ayarlar) -> Vec<Box<dyn OlayDedektoru>> {
    dedektor_listesi(a).into_iter().map(|k| k.dedektor).collect()
}

impl Isleyici {
    pub fn new(ayarlar: &Ayarlar, kanallar: Vec<Box<dyn AlarmKanali>>) -> Self {
        Isleyici {
            parser: Parser::new(),
            dedektorler: dedektor_listesi(ayarlar),
            beyaz_liste: beyaz_listeyi_kur(ayarlar),
            alarmlar: AlarmGonderici {
                kanallar,
                bekleyen: VecDeque::new(),
                hata: None,
            },
            durum: Arc::new(CalismaDurumu::default()),
            uygulama: ayarlar.kaynaklar.uygulama.clone(),
            satir_no: 0,
            ham: None,
            gecmis_sinirlari: Default::default(),
        }
    }

    /// Kurulu alarm kanallarının adları (başlangıçta ekrana yazılır).
    pub fn kanal_adlari(&self) -> Vec<&'static str> {
        self.alarmlar.kanallar.iter().map(|k| k.ad()).collect()
    }

    /// Sonradan bir alarm kanalı ekler (ör. işleyicinin durumuna ihtiyaç duyan Telegram kanalı).
    pub fn kanal_ekle(&mut self, kanal: Box<dyn AlarmKanali>) {
        self.alarmlar.kanallar.push(kanal);
    }

    /// Yeni ayarları uygular. Yalnızca ayarı değişen dedektör yeniden kurulur (hafızası sıfırlanır);
    /// ayarı aynı kalanlar sayaçlarını, pencerelerini ve öğrendiklerini korur.
    /// Dönüş: yeniden kurulan dedektörlerin adları.
    pub fn ayarlari_uygula(&mut self, ayarlar: &Ayarlar) -> Vec<&'static str> {
        let mut eskiler: Vec<KuruluDedektor> = std::mem::take(&mut self.dedektorler);
        let mut yenilenen = Vec::new();
        for yeni in dedektor_listesi(ayarlar) {
            let ad = yeni.dedektor.dedektor_adi();
            let eski_konum = eskiler
                .iter()
                .position(|e| e.dedektor.dedektor_adi() == ad && e.anahtar == yeni.anahtar);
            match eski_konum {
                Some(i) => self.dedektorler.push(eskiler.swap_remove(i)),
                None => {
                    yenilenen.push(ad);
                    self.dedektorler.push(yeni);
                }
            }
        }
        self.beyaz_liste = beyaz_listeyi_kur(ayarlar);
        self.uygulama.clone_from(&ayarlar.kaynaklar.uygulama);
        if let Some(h) = self.ham.as_mut() {
            // Açma/kapama ve yol yeniden başlatınca; süre, kota ve sır listesi hemen geçerli.
            h.ayar.saklama_gun = ayarlar.ham_depo.saklama_gun;
            h.ayar.kota_mb = ayarlar.ham_depo.kota_mb;
            h.ayar
                .ek_sir_parametreleri
                .clone_from(&ayarlar.ham_depo.ek_sir_parametreleri);
            h.son_temizlik = None;
        }
        yenilenen
    }

    /// Bir olayı bütün dedektörlerden geçirir. Tek giriş noktası (log, site DB, ileride diğerleri).
    /// `ogren`: true ise dedektörler durumunu günceller ama alarm gönderilmez (geçmişi sessiz öğrenme).
    pub fn olay_isle(&mut self, olay: &Olay, ogren: bool) {
        self.isle_ortak(olay, None, ogren);
    }

    /// Tek işleme yolu. `kayit` varsa (kalıcı kimlikli ortak olay) dedektörler `isle_kayit` ile çağrılır ve
    /// alarm tetikleyen olayla zenginleştirilir (8.5). Dönüş: kanallara alarm gönderildi mi?
    fn isle_ortak(&mut self, olay: &Olay, kayit: Option<&OlayKaydi>, ogren: bool) -> bool {
        // Beyaz listedeki log satırı hiçbir dedektöre gitmez (sayaçlar, pencereler, baz çizgi etkilenmez);
        // yalnızca hangi kuralın kaç satırı atladığı sayılır.
        if let Olay::Log(kayit) = olay {
            if let Some(kural) = self.beyaz_liste.eslesen(kayit) {
                self.durum.beyaz_say(kural);
                return false;
            }
        }
        let mut gonderildi = false;
        for kurulu in self.dedektorler.iter_mut() {
            let alarm = match kayit {
                Some(k) => kurulu.dedektor.isle_kayit(k),
                None => kurulu.dedektor.isle_olay(olay),
            };
            let Some(mut alarm) = alarm else {
                continue;
            };
            if ogren {
                continue;
            }
            zenginlestir(&mut alarm, kayit);
            // Log dışı olaylarda (ör. hesap) satır kuralı yok: alarmın IP'si beyaz listedeyse gönderilmez.
            if !matches!(olay, Olay::Log(_)) {
                if let Some(kural) = self.beyaz_liste.ip_eslesen(&alarm.ip) {
                    self.durum.beyaz_say(format!("{kural} ({})", alarm.tur));
                    continue;
                }
            }
            self.durum.alarm_say(kurulu.dedektor.dedektor_adi());
            self.alarmlar.gonder(alarm);
            gonderildi = true;
        }
        gonderildi
    }

    /// Bir kaynağın bütün yeni olaylarını işler. Dönüş: işlenen olay sayısı.
    pub fn kaynaktan_isle(&mut self, kaynak: &mut dyn Kaynak, ogren: bool) -> Result<usize, String> {
        let olaylar = kaynak.oku().map_err(|h| format!("{}: {h}", kaynak.ad()))?;
        let adet = olaylar.len();
        for o in olaylar {
            let kayit = OlayKaydi::kaynaktan(o, kaynak.ad(), &self.uygulama);
            self.kayit_isle(&kayit, ogren);
        }
        Ok(adet)
    }

    /// Ortak olay kaydını dedektörlerden geçirir (8.2: her olay buradan geçer).
    pub fn kayit_isle(&mut self, kayit: &OlayKaydi, ogren: bool) {
        let ogren = ogren
            || self
                .gecmis_sinirlari
                .get(&kayit.kaynak)
                .is_some_and(|s| kayit.zaman < *s);
        let alarm = self.isle_ortak(&kayit.olay(), Some(kayit), ogren);
        let dolu = match self.ham.as_mut() {
            Some(h) => {
                h.tampon.push(kayit.saklanacak(&h.ayar.ek_sir_parametreleri));
                h.tampon.len() >= HAM_TAMPON
            }
            None => false,
        };
        // Alarm varsa beklemeden: dayanak olayları alarmla birlikte okunabilsin (8.22). Sıra değişmez: alarm
        // yazıldı, olaylar ve konum ondan sonra kalıcı oluyor (8.12).
        if dolu || alarm {
            self.ham_bosalt();
        }
    }

    /// Kaynağın `sinir`dan eski olayları alarm üretmeden öğrenilir (yine depoya yazılır): geçmişiyle gelen dosya
    /// eski saldırılar için alarm yağdırmasın, ama dedektör hafızasına ve depoya girsin (8F.4). `None`
    /// sınırı kaldırır.
    pub fn gecmis_siniri(&mut self, kaynak: &str, sinir: Option<DateTime<FixedOffset>>) {
        match sinir {
            Some(s) => {
                self.gecmis_sinirlari.insert(kaynak.to_string(), s);
            }
            None => {
                self.gecmis_sinirlari.remove(kaynak);
            }
        }
    }

    pub fn ham_depo_bagli(&self) -> bool {
        self.ham.is_some()
    }

    /// Ham olay deposunu bağlar (8.4). Açılışta bir kez saklama temizliği yapılır.
    pub fn ham_depo_bagla(&mut self, depo: HamDepo, ayar: &HamDepoAyarlari) {
        self.ham = Some(HamYazici {
            depo,
            tampon: Vec::new(),
            konumlar: Default::default(),
            ayar: ayar.clone(),
            son_temizlik: None,
            hata: None,
            bosluk: None,
        });
        self.ham_bosalt();
    }

    /// Tek seferlik taramada son grup da süre ve kota denetiminden geçer. Dönüş: bütün kayıtlar yazıldı mı?
    pub fn ham_taramayi_bitir(&mut self) -> bool {
        if let Some(h) = self.ham.as_mut() {
            h.son_temizlik = None;
        }
        // Alarm bekliyorsa okurken zaten denendi.
        self.kaydi_bitir(if self.alarm_bekliyor() { 1 } else { TARAMA_DENEMESI })
    }

    /// Bekleyen alarmları, sonra tampondaki olayları ve konumları yazar (sıra: D9). Yazılamayan kayıt atılmaz,
    /// sonraki çağrıda yeniden denenir.
    pub fn ham_bosalt(&mut self) {
        self.kaydi_yaz(false);
    }

    /// Kapanışta ve tarama sonunda: beklemeden, en çok `deneme` kez. Dönüş: bekleyen kayıt kalmadı mı?
    pub fn kaydi_bitir(&mut self, deneme: u32) -> bool {
        for i in 0..deneme {
            if i > 0 {
                std::thread::sleep(Duration::from_secs(1));
            }
            self.kaydi_yaz(true);
            if !self.alarm_bekliyor() && self.ham.as_ref().is_none_or(|h| h.hata.is_none()) {
                return true;
            }
        }
        false
    }

    /// Yazılamamış alarm var mı? Varken yeni satır okunmamalı: konum ilerlemez, satırlar dosyada bekler (F1).
    pub fn alarm_bekliyor(&self) -> bool {
        !self.alarmlar.bekleyen.is_empty()
    }

    /// Tek seferlik okuyucular her satırdan sonra sorar: yazılamayan alarm için kısa süre bekler, yine
    /// yazılamazsa `false` (okuma durmalı).
    pub fn okuma_surebilir(&mut self) -> bool {
        if self.alarm_bekliyor() {
            self.kaydi_bitir(TARAMA_DENEMESI);
        }
        !self.alarm_bekliyor()
    }

    /// Yazılamamış kayıtların özeti (kapanış ve tarama sonu mesajı).
    pub fn kaydedilemeyen(&self) -> String {
        let k = self.durum.kayit.lock().map(|k| k.clone()).unwrap_or_default();
        format!(
            "Kaydedilemeyen: {} alarm, {} ham olay ({})",
            k.alarm,
            k.olay,
            k.son_hata.unwrap_or_default()
        )
    }

    fn kaydi_yaz(&mut self, zorla: bool) {
        if zorla || !YazmaHatasi::erken(&self.alarmlar.hata) {
            self.alarmlar.bekleyenleri_yaz();
        }
        let alarm_bekliyor = self.alarm_bekliyor();
        if let Some(h) = self.ham.as_mut() {
            if !alarm_bekliyor && (zorla || !YazmaHatasi::erken(&h.hata)) {
                h.yaz();
            }
            self.durum.ham_yazilamayan.fetch_add(h.sinirla(), Ordering::Relaxed);
        }
        self.bekleyeni_bildir();
    }

    /// Bekleyen kayıt durumunu panele yansıtır.
    fn bekleyeni_bildir(&self) {
        let Ok(mut k) = self.durum.kayit.lock() else { return };
        let ham_hatasi = self.ham.as_ref().and_then(|h| h.hata.as_ref());
        let Some(hata) = self.alarmlar.hata.as_ref().or(ham_hatasi) else {
            *k = BekleyenKayit::default();
            return;
        };
        k.alarm = self.alarmlar.bekleyen.len();
        k.olay = self.ham.as_ref().map_or(0, |h| h.tampon.len());
        k.baslangic.get_or_insert_with(Local::now);
        k.son_hata = Some(hata.metin.clone());
    }

    /// Dedektör dışından gelen alarm (kaynak sağlığı, 8.13): zenginleştirilip kanallara gönderilir.
    pub fn harici_alarm(&mut self, mut alarm: Alarm) {
        zenginlestir(&mut alarm, None);
        self.durum.alarm_say(alarm.tur);
        self.alarmlar.gonder(alarm);
        self.ham_bosalt();
    }

    /// Kaynağın son işlenen satırının konumunu not eder (yalnızca dosya konumu; ham depo bağlıysa). Konum,
    /// tampon boşaltılınca o satıra kadarki olaylarla aynı işlemde kalıcı olur (8.12, D9). Alarmlar o anda zaten
    /// yazılmıştır: `isle_ortak` kanallara eşzamanlı gönderir, boşaltma ondan sonra gelir.
    pub fn konum_kaydet(&mut self, kaynak: &str, konum: &Konum) {
        if let Some(h) = self.ham.as_mut() {
            if konum.metin().starts_with("dosya:") {
                h.konumlar.insert(kaynak.to_string(), konum.metin().to_string());
            }
        }
    }

    /// Kaynağın ham depodaki kalıcı konumu (yeniden başlatmada kaldığı yerden devam, 8.12).
    pub fn kayitli_konum(&self, kaynak: &str) -> Option<String> {
        let h = self.ham.as_ref()?;
        match h.depo.konum(kaynak) {
            Ok(k) => k,
            Err(hata) => {
                eprintln!("Uyarı: {kaynak} için kayıtlı okuma konumu okunamadı: {hata}");
                None
            }
        }
    }

    /// Erişim logunun kayıtlı konumu. Bu uygulama adıyla konum yoksa aynı dosyanın başka adla yazılmış konumu: ad
    /// değişince (ya da 8F.3 öncesi ortak anahtardan geçişte) kapalıyken yazılan satırlar kaçmasın.
    pub fn log_konumu(&self, yol: &Path) -> Option<String> {
        if let Some(k) = self.kayitli_konum(&kaynak_anahtari(KAYNAK_ERISIM_LOGU, &self.uygulama)) {
            return Some(k);
        }
        let parmak = DosyaParmakIzi::dosyadan(yol).ok().flatten()?;
        match self.ham.as_ref()?.depo.dosya_konumu(KAYNAK_ERISIM_LOGU, parmak) {
            Ok(k) => k,
            Err(hata) => {
                eprintln!("Uyarı: erişim logunun önceki okuma konumu aranamadı: {hata}");
                None
            }
        }
    }

    /// Açılışta dedektör durumunu ham depodaki son `pencere`den kurar (8.12, D9): olaylar "öğren" kipinde
    /// işlenir, alarm üretilmez, ham depoya yeniden yazılmaz. Depoyu başka uygulamaların guard'ları da kullanabilir:
    /// yalnızca bu guard'ın izlediği kaynaklar (kendi uygulaması ve `json` adlı kaynaklar) işlenir. Ham depo bağlı
    /// değilse `None`.
    pub fn depodan_ogren(
        &mut self,
        simdi: DateTime<FixedOffset>,
        pencere: TimeDelta,
        json: &[String],
    ) -> Option<OgrenmeOzeti> {
        let h = self.ham.take()?;
        let bas = (simdi - pencere).timestamp_millis();
        let uygulama = self.uygulama.clone();
        let izlenen = |k: &OlayKaydi| {
            if k.kaynak.starts_with("json:") {
                json.contains(&k.kaynak)
            } else {
                k.uygulama == uygulama
            }
        };
        let mut ozet = OgrenmeOzeti::default();
        let sonuc = h
            .depo
            .pencere_olaylari(bas, MAKS_OGRENME, |s| match OlayKaydi::depodan(&s) {
                Some(k) if !izlenen(&k) => {}
                Some(k) => {
                    self.isle_ortak(&k.olay(), Some(&k), true);
                    ozet.olay += 1;
                }
                None => ozet.atlanan += 1,
            });
        ozet.silinen_son_ms = h.depo.silinen_son_ms().unwrap_or(None);
        ozet.yazilamamis = h.depo.bosluk_olaylari(bas, simdi.timestamp_millis()).unwrap_or(0);
        self.ham = Some(h);
        match sonuc {
            Ok(n) => ozet.sinira_ulasti = n >= MAKS_OGRENME,
            Err(hata) => eprintln!("Uyarı: dedektör durumu ham depodan kurulamadı: {hata}"),
        }
        Some(ozet)
    }

    /// Ham deponun durumu (bağlı değilse `None`).
    pub fn ham_durumu(&self) -> Option<HamDepoDurumu> {
        self.ham.as_ref().and_then(|h| h.depo.durum().ok())
    }

    /// Konumu bilinmeyen satır (bellekteki satırlar, testler): `satir:<sıra no>` konumuyla işlenir.
    pub fn satir_isle(&mut self, satir: &str) -> Option<OlayKaydi> {
        self.satir_no += 1;
        let konum = Konum::satir(self.satir_no);
        self.satir_isle_konumlu(satir, &konum)
    }

    /// Satırı parse edip ortak olay kaydına çevirir ve dedektörlerden geçirir. `konum`: satırın dosyadaki
    /// yeri (kalıcı olay kimliği, 8.2). Geçerliyse kaydı geri verir (çağıran istatistik için kullanabilir).
    pub fn satir_isle_konumlu(&mut self, satir: &str, konum: &Konum) -> Option<OlayKaydi> {
        if satir.is_empty() {
            return None;
        }
        // Bozuk satırın konumu da ilerler (yeniden başlatmada tekrar okunmasın, 8.12).
        let anahtar = kaynak_anahtari(KAYNAK_ERISIM_LOGU, &self.uygulama);
        self.konum_kaydet(&anahtar, konum);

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
        let kayit = OlayKaydi::logdan(kayit, KAYNAK_ERISIM_LOGU, &self.uygulama, konum);
        self.kayit_isle(&kayit, false);
        Some(kayit)
    }

    pub fn ozet_yazdir(&self) {
        println!(
            "\nÖzet: {} geçerli kayıt, {} bozuk satır, {} uzun satır atlandı",
            self.durum.gecerli.load(Ordering::Relaxed),
            self.durum.bozuk.load(Ordering::Relaxed),
            self.durum.uzun_satir.load(Ordering::Relaxed)
        );
        let sayilar = self.durum.alarm_sayilari.lock().map(|s| s.clone()).unwrap_or_default();
        for ad in [
            "brute_force",
            "injection",
            "tarama",
            "populasyon",
            "oturum",
            "id_tarama",
            "hesap_riski",
            "hesap_giris",
        ] {
            println!("  {:<12} {} alarm", ad, sayilar.get(ad).copied().unwrap_or(0));
        }
        if let Some(d) = self.ham_durumu() {
            println!(
                "  ham depo     {} olay, {:.1} MB, {} günlük (en eski {}){}",
                d.kayit,
                d.boyut_bayt as f64 / (1024.0 * 1024.0),
                d.kalan_gun,
                d.en_eski.as_deref().unwrap_or("-"),
                match self.durum.ham_yazilamayan.load(Ordering::Relaxed) {
                    0 => String::new(),
                    n => format!(", YAZILAMAYAN {n}"),
                }
            );
        }
        let beyaz = self.durum.beyaz_liste.lock().map(|m| m.clone()).unwrap_or_default();
        for (kural, adet) in beyaz {
            println!("  beyaz liste  {adet} satır atlandı ({kural})");
        }
    }
}

/// Alarm türünün varsayılan seviyesi ve ATT&CK tekniği (tespit kataloğu, docs/tespit-katalogu.md). Dedektör
/// kendisi verdiyse (ör. Sigma kuralı) o kullanılır. Doğrudan ATT&CK karşılığı olmayanlarda teknik boş.
fn tur_tablosu(tur: &str) -> (Seviye, Option<&'static str>) {
    match tur {
        "brute_force" => (Seviye::Orta, Some("T1110.001")),
        "dagitik_giris" => (Seviye::Yuksek, Some("T1110")),
        "sql_injection" => (Seviye::Yuksek, Some("T1190")),
        "xss" => (Seviye::Orta, Some("T1190")),
        "tarama" => (Seviye::Dusuk, Some("T1595.003")),
        "saldiri_araci" => (Seviye::Dusuk, Some("T1595.002")),
        "cok_404" => (Seviye::Dusuk, Some("T1595.003")),
        "oturum_ele_gecirme" => (Seviye::Yuksek, Some("T1550.004")),
        "id_tarama" => (Seviye::Yuksek, None),
        "hesap_riski" => (Seviye::Yuksek, Some("T1078")),
        "hesap_giris" => (Seviye::Yuksek, Some("T1110")),
        "tls_sertifika" => (Seviye::Orta, None),
        "kaynak_sagligi" => (Seviye::Orta, None),
        _ => (Seviye::Orta, None),
    }
}

/// Alarmı tamamlar (8.5, tasarım D5): seviye, kural, teknik, varlıklar, tetikleyen olay (dayanağın başında)
/// ve parmak izi. Dedektörün verdiği değerler korunur.
fn zenginlestir(alarm: &mut Alarm, kayit: Option<&OlayKaydi>) {
    let (seviye, teknik) = tur_tablosu(alarm.tur);
    let ek = &mut alarm.ek;
    ek.seviye.get_or_insert(seviye);
    if ek.teknik.is_none() {
        ek.teknik = teknik.map(String::from);
    }
    let kural = ek.kural.get_or_insert_with(|| format!("guard:{}", alarm.tur)).clone();
    let Some(k) = kayit else {
        return;
    };
    if ek.hesap.is_none() {
        ek.hesap = k.kullanici.as_ref().map(|u| (k.uygulama.clone(), u.clone()));
    }
    if ek.makine.is_none() {
        ek.makine.clone_from(&k.makine);
    }
    // Tetikleyen olay her zaman ilk; dedektörün listesinde de varsa tekrarlanmaz. Liste sınırlı.
    ek.dayanak.retain(|d| *d != k.kimlik);
    ek.dayanak.insert(0, k.kimlik);
    if ek.dayanak.len() > MAKS_DAYANAK {
        // İlki (tetikleyen) kalır, kalan yer en yenilere.
        let fazla = ek.dayanak.len() - MAKS_DAYANAK;
        ek.dayanak.drain(1..=fazla);
    }
    ek.dayanak_toplam = ek.dayanak_toplam.max(ek.dayanak.len() as u64);
    let mut h = Sha256::new();
    h.update(kural.as_bytes());
    h.update([0u8]);
    h.update(k.kimlik.to_string().as_bytes());
    let ozet = h.finalize();
    let mut b = [0u8; 16];
    for (hedef, kaynak) in b.iter_mut().zip(ozet.iter()) {
        *hedef = *kaynak;
    }
    ek.parmak_izi = Some(u128::from_be_bytes(b));
}

/// İşleyici bırakılırken tamponda kalan ham olaylar yazılır (kayıp yok).
impl Drop for Isleyici {
    fn drop(&mut self) {
        self.ham_bosalt();
    }
}

#[cfg(test)]
mod testler {
    use super::*;

    fn adlar(i: &Isleyici) -> Vec<&'static str> {
        i.dedektorler.iter().map(|d| d.dedektor.dedektor_adi()).collect()
    }

    fn brute_satirlari(ip: &str) -> Vec<String> {
        (0..6)
            .map(|i| {
                format!("{ip} - - [28/Nov/2026:11:00:{i:02} +0300] \"POST /api/login HTTP/1.1\" 401 10 \"-\" \"izleme-botu/1.0\"")
            })
            .collect()
    }

    /// `acik` değilken yazamayan kalıcı kanal.
    struct KayitKanali {
        acik: Arc<std::sync::atomic::AtomicBool>,
        yazilan: Arc<Mutex<Vec<String>>>,
    }

    impl AlarmKanali for KayitKanali {
        fn gonder(&mut self, alarm: &Alarm) -> std::io::Result<()> {
            if !self.acik.load(Ordering::Relaxed) {
                return Err(std::io::Error::other("disk dolu"));
            }
            self.yazilan.lock().unwrap().push(alarm.ip.clone());
            Ok(())
        }

        fn ad(&self) -> &'static str {
            "deneme"
        }

        fn kalici(&self) -> bool {
            true
        }
    }

    /// 8F.1: yazılamayan alarmlar geliş sırasıyla bekler; bildirim kanalı her alarmı bir kez görür.
    #[test]
    fn bekleyen_alarmlar_sirayla_yazilir_bildirim_tekrarlanmaz() {
        let acik = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let yazilan = Arc::new(Mutex::new(Vec::new()));
        let bildirim = crate::alert::AlarmToplayici::default();
        let kayit = KayitKanali {
            acik: acik.clone(),
            yazilan: yazilan.clone(),
        };
        let mut i = Isleyici::new(&Ayarlar::default(), vec![Box::new(bildirim.clone()), Box::new(kayit)]);
        for ip in ["203.0.113.1", "203.0.113.2"] {
            for s in brute_satirlari(ip) {
                i.satir_isle(&s);
            }
        }
        assert!(i.alarm_bekliyor());
        assert_eq!(i.durum.kayit.lock().unwrap().alarm, 2);
        // Depo düzeldi ama yeniden deneme zamanı gelmedi: yeni alarm sırayı bozmaz.
        acik.store(true, Ordering::Relaxed);
        for s in brute_satirlari("203.0.113.3") {
            i.satir_isle(&s);
        }
        assert!(yazilan.lock().unwrap().is_empty());
        assert!(i.kaydi_bitir(1));
        assert_eq!(*yazilan.lock().unwrap(), ["203.0.113.1", "203.0.113.2", "203.0.113.3"]);
        assert_eq!(bildirim.0.lock().unwrap().len(), 3);
        assert!(i.durum.kayit.lock().unwrap().son_hata.is_none());
    }

    /// 8F.1 (F1): ham depo yazılamazken bellek sınırlı kalır; bırakılan olayların aralığı depoya ve açılış
    /// uyarısına geçer.
    #[test]
    fn ham_depo_yazilamazsa_sinirli_bekler_bosluk_kaydedilir() {
        let d = std::env::temp_dir().join(format!("pg-bosluk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let yol = d.join("ham.db");
        let mut i = Isleyici::new(&Ayarlar::default(), Vec::new());
        i.ham_depo_bagla(HamDepo::ac(&yol).unwrap(), &HamDepoAyarlari::default());
        let b = rusqlite::Connection::open(&yol).unwrap();
        b.execute_batch("CREATE TRIGGER engel BEFORE INSERT ON olaylar BEGIN SELECT RAISE(ABORT, 'disk dolu'); END;")
            .unwrap();
        let gun = Local::now().format("%d/%b/%Y");
        for n in 0..=HAM_BEKLEME_SINIRI {
            let saat = if n < HAM_TAMPON { "01" } else { "03" };
            i.satir_isle(&format!(
                "192.0.2.1 - - [{gun}:{saat}:00:00 +0000] \"GET / HTTP/1.1\" 200 1 \"-\" \"x\""
            ));
        }
        let kalan = HAM_BEKLEME_SINIRI + 1 - HAM_TAMPON;
        assert_eq!(i.durum.kayit.lock().unwrap().olay, kalan);
        assert_eq!(i.durum.ham_yazilamayan.load(Ordering::Relaxed), HAM_TAMPON as u64);
        assert!(!i.kaydi_bitir(1));

        b.execute_batch("DROP TRIGGER engel").unwrap();
        assert!(i.kaydi_bitir(1));
        assert_eq!(i.ham_durumu().unwrap().kayit, kalan as i64);
        let iki = DateTime::parse_from_str(&format!("{gun} 02:00:00 +0000"), "%d/%b/%Y %H:%M:%S %z").unwrap();
        let depo = HamDepo::salt_okunur_ac(&yol).unwrap();
        let ms = iki.timestamp_millis();
        assert_eq!(depo.bosluk_olaylari(0, ms).unwrap(), HAM_TAMPON as i64);
        assert_eq!(depo.bosluk_olaylari(ms, i64::MAX).unwrap(), 0);

        let saat = TimeDelta::hours(1);
        let ozet = i.depodan_ogren(iki, saat, &[]);
        let u = durum_kurma_uyarisi(ozet.as_ref(), iki, saat).unwrap();
        assert!(u.contains("1000 olay ham depoya yazılamamıştı"), "{u}");
        drop((i, b, depo));
        std::fs::remove_dir_all(d).unwrap();
    }

    /// Aynı depoyu paylaşan iki guard: açılışta yalnızca kendi izlediği kaynakların olaylarından öğrenilir.
    #[test]
    fn acilista_baska_uygulamadan_ogrenilmez() {
        let yol = std::env::temp_dir().join(format!("pg-ogren-uygulama-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&yol);
        let simdi = Local::now().fixed_offset();
        let satir = |sn: i64| {
            let z = (simdi - TimeDelta::seconds(sn)).format("%d/%b/%Y:%H:%M:%S %z");
            format!("203.0.113.7 - - [{z}] \"POST /api/login HTTP/1.1\" 401 10 \"-\" \"x\"")
        };
        let guard = |uygulama: &str| {
            let mut a = Ayarlar::default();
            a.kaynaklar.uygulama = uygulama.to_string();
            let mut i = Isleyici::new(&a, Vec::new());
            i.ham_depo_bagla(HamDepo::ac(&yol).unwrap(), &a.ham_depo);
            i
        };
        // "blog" guard'ı eşiğin bir altında kalan denemeleri depoya yazar.
        let mut blog = guard("blog");
        for sn in 2..6 {
            blog.satir_isle(&satir(sn));
        }
        assert!(blog.kaydi_bitir(1));
        drop(blog);
        for (uygulama, olay, alarm) in [("dukkan", 0, 0), ("blog", 4, 1)] {
            let mut i = guard(uygulama);
            let ozet = i.depodan_ogren(simdi, TimeDelta::minutes(5), &[]).unwrap();
            assert_eq!(ozet.olay, olay, "{uygulama}");
            i.satir_isle(&satir(1));
            assert_eq!(brute_alarmi(&i), alarm, "{uygulama}");
            i.ham = None;
        }
        let _ = std::fs::remove_file(&yol);
    }

    fn brute_alarmi(i: &Isleyici) -> u64 {
        i.durum
            .alarm_sayilari
            .lock()
            .map(|m| m.get("brute_force").copied().unwrap_or(0))
            .unwrap_or(0)
    }

    #[test]
    fn beyaz_liste_alarm_uretmez_ama_sayar() {
        let mut ayarlar = Ayarlar::default();
        ayarlar.beyaz_liste.ipler = vec![String::from("198.51.100.0/24")];
        let mut i = Isleyici::new(&ayarlar, Vec::new());

        for s in brute_satirlari("198.51.100.20") {
            i.satir_isle(&s);
        }
        assert_eq!(brute_alarmi(&i), 0, "beyaz listedeki IP alarm üretmemeli");
        let sayac = i.durum.beyaz_liste.lock().unwrap().clone();
        assert_eq!(
            sayac.get("ip 198.51.100.0/24"),
            Some(&6),
            "görünürlük: satırlar sayılmalı"
        );
        assert_eq!(
            i.durum.gecerli.load(Ordering::Relaxed),
            6,
            "satırlar yine geçerli sayılır"
        );

        // Listede olmayan IP aynı davranışta alarm üretir.
        for s in brute_satirlari("203.0.113.20") {
            i.satir_isle(&s);
        }
        assert_eq!(brute_alarmi(&i), 1);

        // UA kuralı da çalışır ve panelden eklenince yeniden başlatmadan uygulanır.
        ayarlar.beyaz_liste.user_agentlar = vec![String::from("izleme-botu")];
        i.ayarlari_uygula(&ayarlar);
        for s in brute_satirlari("203.0.113.21") {
            i.satir_isle(&s);
        }
        assert_eq!(brute_alarmi(&i), 1);
    }

    // Hesap alarmının beyaz liste testi olay yoluna taşındı: olay::testler::beyaz_listedeki_ip_icin_...

    #[test]
    fn kural_dosyasindan_derlemeden_kural_eklenir_ve_hatali_dosya_reddedilir() {
        let yol = std::env::temp_dir().join(format!("pg-kurallar-{}.json", std::process::id()));
        std::fs::write(
            &yol,
            r#"{"surum":1,"kurallar":[
                {"ad":"şirkete özel gizli yol","tur":"tarama","alan":"yol","eslesme":"onek","degerler":["/gizli-panel"]},
                {"ad":"yeni tarayıcı","tur":"saldiri_araci","alan":"user_agent","eslesme":"icerir","degerler":["kotu-tarayici"]}
            ]}"#,
        )
        .unwrap();
        let mut ayarlar = Ayarlar::default();
        ayarlar.tarama.kural_dosyasi = yol.to_string_lossy().into_owned();
        assert!(ayarlar.dogrula().is_ok());
        let mut i = Isleyici::new(&ayarlar, Vec::new());
        let satir = |ip: &str, yol: &str, ua: &str| {
            format!("{ip} - - [29/Nov/2026:10:00:00 +0300] \"GET {yol} HTTP/1.1\" 404 10 \"-\" \"{ua}\"")
        };
        i.satir_isle(&satir("203.0.113.40", "/Gizli-Panel/giris", "Mozilla/5.0"));
        i.satir_isle(&satir("203.0.113.41", "/", "KOTU-TARAYICI/1.0"));
        // Yerleşik /.env kuralı bu dosyada yok: alarm vermez (kurallar tamamen dosyadan).
        i.satir_isle(&satir("203.0.113.42", "/.env", "Mozilla/5.0"));
        let sayac = i
            .durum
            .alarm_sayilari
            .lock()
            .unwrap()
            .get("tarama")
            .copied()
            .unwrap_or(0);
        assert_eq!(sayac, 2);

        // Bozuk dosya: ayar doğrulaması açıklayıcı hatayla reddeder (panik yok).
        std::fs::write(
            &yol,
            r#"{"surum":1,"kurallar":[{"ad":"x","tur":"tarama","alan":"yol","eslesme":"onek","degerler":[""]}]}"#,
        )
        .unwrap();
        let hatalar = ayarlar.dogrula().unwrap_err();
        assert!(
            hatalar.iter().any(|h| h.contains("boş değer her isteğe uyar")),
            "{hatalar:?}"
        );
        let _ = std::fs::remove_file(&yol);
    }

    #[test]
    fn ayar_degisikligi_yalnizca_degisen_dedektoru_sifirlar() {
        let mut ayarlar = Ayarlar::default();
        let mut i = Isleyici::new(&ayarlar, Vec::new());
        // Brute force sayacı 4 denemede (eşik 5).
        for s in brute_satirlari("203.0.113.30").iter().take(4) {
            i.satir_isle(s);
        }
        // Yalnızca tarama ayarı değişti: brute force hafızası korunmalı.
        ayarlar.tarama.esik_404 = 30;
        let yenilenen = i.ayarlari_uygula(&ayarlar);
        assert_eq!(yenilenen, vec!["tarama"]);
        for s in brute_satirlari("203.0.113.30").iter().skip(4) {
            i.satir_isle(s);
        }
        assert_eq!(brute_alarmi(&i), 1, "5. deneme önceki 4'ün üstüne sayılmalı");

        // Brute force ayarı değişince onun hafızası sıfırlanır.
        ayarlar.brute_force.esik = 6;
        assert_eq!(i.ayarlari_uygula(&ayarlar), vec!["brute_force"]);
        // Aynı ayarı tekrar uygulamak hiçbirini sıfırlamaz.
        assert!(i.ayarlari_uygula(&ayarlar).is_empty());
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

    /// 8F.3: uygulamanın kendi konumu, aynı dosyanın başka adla yazılmış daha ileri konumundan önce gelir.
    #[test]
    fn log_konumunda_uygulamanin_kendi_konumu_oncelikli() {
        let dizin = std::env::temp_dir().join(format!("pg-log-konumu-{}", std::process::id()));
        std::fs::create_dir_all(&dizin).unwrap();
        let log = dizin.join("web.log");
        std::fs::write(&log, "ilk satır\n").unwrap();
        let parmak = DosyaParmakIzi::dosyadan(&log).unwrap().unwrap();
        let mut ayarlar = Ayarlar::default();
        ayarlar.kaynaklar.uygulama = String::from("blog");
        let mut i = Isleyici::new(&ayarlar, Vec::new());
        i.ham_depo_bagla(HamDepo::ac(&dizin.join("ham.db")).unwrap(), &ayarlar.ham_depo);
        assert_eq!(i.log_konumu(&log), None);
        for (anahtar, bayt) in [("erisim_logu", 900), ("erisim_logu:blog", 40)] {
            i.konum_kaydet(anahtar, &Konum::dosya(Some(parmak), bayt));
            i.ham_bosalt();
            assert_eq!(i.log_konumu(&log), Some(format!("dosya:{parmak}:{bayt}")));
        }
        drop(i);
        let _ = std::fs::remove_dir_all(&dizin);
    }

    /// 8.4: olaylar ham depoya yazılır; aynı satırlar aynı konumlarla yeniden işlenince kayıt artmaz (D9).
    #[test]
    fn ham_depoya_yazar_yeniden_islemede_cogaltmaz() {
        let yol = std::env::temp_dir().join(format!("pg-isleyici-ham-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&yol);
        let satirlar: Vec<String> = (0..5)
            .map(|i| {
                format!("203.0.113.7 - - [30/Nov/2026:10:00:0{i} +0300] \"POST /giris HTTP/1.1\" 401 10 \"-\" \"x\"")
            })
            .collect();
        let isle = || {
            let mut i = Isleyici::new(&Ayarlar::default(), Vec::new());
            i.ham_depo_bagla(HamDepo::ac(&yol).unwrap(), &HamDepoAyarlari::default());
            for (n, s) in satirlar.iter().enumerate() {
                i.satir_isle_konumlu(s, &Konum::dosya(None, n as u64 * 100));
            }
            i.ham_bosalt();
            i.ham_durumu().unwrap().kayit
        };
        assert_eq!(isle(), 5);
        assert_eq!(isle(), 5, "yeniden işleme kayıt çoğalttı");
        // Bırakılırken (drop) tamponda kalan da yazılır.
        {
            let mut i = Isleyici::new(&Ayarlar::default(), Vec::new());
            i.ham_depo_bagla(HamDepo::ac(&yol).unwrap(), &HamDepoAyarlari::default());
            i.satir_isle_konumlu(&satirlar[0], &Konum::dosya(None, 999));
        }
        assert_eq!(HamDepo::ac(&yol).unwrap().durum().unwrap().kayit, 6);
        let _ = std::fs::remove_file(&yol);
    }

    /// 8.22 (canlı demoda görüldü): alarm görünür olduğunda dayanağı da ham depodadır; tampon beklenirse alarmı
    /// hemen vakaya ekleyen analist tetikleyen olayı kanıta alamıyordu. Alarmsız satır tamponda kalır.
    #[test]
    fn alarmla_birlikte_dayanak_hemen_ham_depoda() {
        let yol = std::env::temp_dir().join(format!("pg-isleyici-hemen-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&yol);
        let mut i = Isleyici::new(&Ayarlar::default(), Vec::new());
        i.ham_depo_bagla(HamDepo::ac(&yol).unwrap(), &HamDepoAyarlari::default());
        let kayit = || HamDepo::salt_okunur_ac(&yol).unwrap().durum().unwrap().kayit;
        for n in 0..5 {
            assert_eq!(kayit(), 0);
            let s =
                format!("203.0.113.7 - - [30/Nov/2026:10:00:0{n} +0300] \"POST /giris HTTP/1.1\" 401 10 \"-\" \"x\"");
            i.satir_isle_konumlu(&s, &Konum::dosya(None, n * 100));
        }
        assert_eq!(kayit(), 5, "alarm anında boşaltma yok");
        drop(i);
        let _ = std::fs::remove_file(&yol);
    }

    /// 8.5 kabulü: her alarmın dayanak olayları ham depodan okunabiliyor; tetikleyen ilk sırada; toplu
    /// alarmda dayanak penceredeki olaylar; seviye, kural, teknik ve parmak izi dolu.
    #[test]
    fn alarm_dayanaklari_ham_depodan_okunur() {
        use crate::alert::AlarmToplayici;
        let yol = std::env::temp_dir().join(format!("pg-isleyici-dayanak-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&yol);
        let satir = |ip: &str, sn: u32, yol: &str, durum: u16| {
            format!(
                "{ip} - - [30/Nov/2026:10:{:02}:{:02} +0300] \"GET {yol} HTTP/1.1\" {durum} 10 \"-\" \"x\"",
                sn / 60,
                sn % 60
            )
        };
        let mut satirlar = Vec::new();
        for sn in 0..6 {
            satirlar.push(satir("203.0.113.1", sn, "/giris", 401)); // brute force (eşik 5)
        }
        satirlar.push(satir("203.0.113.2", 10, "/ara?q=%27%20or%201%3D1--", 200)); // SQLi
        satirlar.push(satir("203.0.113.3", 11, "/.env", 404)); // tarama
        for sn in 0..25 {
            satirlar.push(satir("203.0.113.4", 20 + sn, &format!("/yok{sn}"), 404));
            // çok 404
        }
        for id in 1..=25 {
            satirlar.push(satir("203.0.113.5", 60 + id, &format!("/islemler?id={id}"), 403));
            // ID tarama
        }
        let toplayici = AlarmToplayici::default();
        let mut i = Isleyici::new(&Ayarlar::default(), vec![Box::new(toplayici.clone())]);
        i.ham_depo_bagla(HamDepo::ac(&yol).unwrap(), &HamDepoAyarlari::default());
        for (n, s) in satirlar.iter().enumerate() {
            i.satir_isle_konumlu(s, &Konum::dosya(None, n as u64 * 200));
        }
        i.ham_bosalt();
        drop(i);
        let depo = HamDepo::ac(&yol).unwrap();
        let alarmlar = toplayici.bosalt();
        let mut turler: Vec<&str> = alarmlar.iter().map(|a| a.tur).collect();
        turler.sort();
        turler.dedup();
        for beklenen in ["brute_force", "cok_404", "id_tarama", "sql_injection", "tarama"] {
            assert!(turler.contains(&beklenen), "{beklenen} yok: {turler:?}");
        }
        for a in &alarmlar {
            let ek = &a.ek;
            assert!(
                ek.seviye.is_some() && ek.kural.is_some() && ek.parmak_izi.is_some(),
                "{a:?}"
            );
            assert!(!ek.dayanak.is_empty(), "{} dayanaksız", a.tur);
            for k in &ek.dayanak {
                let o = depo.oku(&k.to_string()).unwrap();
                assert!(o.is_some(), "{} dayanağı {k} ham depoda yok", a.tur);
            }
            // Tetikleyen olay: alarmın IP'si ve zamanı.
            let ilk = depo.oku(&ek.dayanak[0].to_string()).unwrap().unwrap();
            assert_eq!(ilk["kaynak_ip"], a.ip.as_str(), "{}", a.tur);
            assert_eq!(ilk["zaman"], a.zaman.to_rfc3339(), "{}", a.tur);
        }
        let bf = alarmlar.iter().find(|a| a.tur == "brute_force").unwrap();
        assert_eq!((bf.ek.dayanak.len(), bf.ek.dayanak_toplam), (5, 5));
        assert_eq!(bf.ek.teknik.as_deref(), Some("T1110.001"));
        assert_eq!(bf.ek.kural.as_deref(), Some("guard:brute_force"));
        let sqli = alarmlar.iter().find(|a| a.tur == "sql_injection").unwrap();
        assert_eq!(sqli.ek.dayanak.len(), 1);
        let cok404 = alarmlar.iter().find(|a| a.tur == "cok_404").unwrap();
        assert_eq!(cok404.ek.dayanak_toplam, 20);
        // Parmak izi deterministik: aynı satırlar aynı konumlarla yeniden işlenince aynı parmak izi.
        let toplayici2 = AlarmToplayici::default();
        let mut i = Isleyici::new(&Ayarlar::default(), vec![Box::new(toplayici2.clone())]);
        for (n, s) in satirlar.iter().enumerate() {
            i.satir_isle_konumlu(s, &Konum::dosya(None, n as u64 * 200));
        }
        drop(i);
        let izler = |l: &[Alarm]| l.iter().map(|a| a.ek.parmak_izi).collect::<Vec<_>>();
        assert_eq!(izler(&alarmlar), izler(&toplayici2.bosalt()));
        drop(depo);
        let _ = std::fs::remove_file(&yol);
    }

    /// 8.12: durum kurma uyarıları; sessiz eksiklik yok.
    #[test]
    fn durum_kurma_uyarilari() {
        let simdi = chrono::DateTime::parse_from_rfc3339("2026-12-11T12:00:00+03:00").unwrap();
        let p = TimeDelta::minutes(60);
        let kapali = durum_kurma_uyarisi(None, simdi, p).unwrap();
        assert!(kapali.contains("ham olay deposu kapalı"), "{kapali}");
        let tam = OgrenmeOzeti::default();
        assert_eq!(durum_kurma_uyarisi(Some(&tam), simdi, p), None);
        // Temizlik pencerenin dışını sildiyse sorun yok; içini sildiyse uyarı ve kurulabilen süre.
        let eski = OgrenmeOzeti {
            silinen_son_ms: Some((simdi - TimeDelta::minutes(90)).timestamp_millis()),
            ..Default::default()
        };
        assert_eq!(durum_kurma_uyarisi(Some(&eski), simdi, p), None);
        let kisa = OgrenmeOzeti {
            silinen_son_ms: Some((simdi - TimeDelta::minutes(20)).timestamp_millis()),
            ..Default::default()
        };
        let u = durum_kurma_uyarisi(Some(&kisa), simdi, p).unwrap();
        assert!(u.contains("20 dakikayla kuruldu, gereken 60 dakika"), "{u}");
        let sinir = OgrenmeOzeti {
            sinira_ulasti: true,
            ..Default::default()
        };
        let u = durum_kurma_uyarisi(Some(&sinir), simdi, p).unwrap();
        assert!(u.contains("en yeni") && u.contains("başı eksik"), "{u}");
    }

    /// 8.12: öğrenme penceresi açık dedektörlerin en uzun penceresi, en çok 24 saat.
    #[test]
    fn ogrenme_penceresi_ayarlardan() {
        let mut a = Ayarlar::default();
        let varsayilan = ogrenme_penceresi(&a);
        assert_eq!(
            varsayilan,
            TimeDelta::minutes(a.hesap_giris.yavas_pencere_dk),
            "en uzun pencere"
        );
        a.hesap_giris.pencere_dk = 1440 * 3;
        assert_eq!(ogrenme_penceresi(&a), TimeDelta::hours(24));
        a.hesap_giris.aktif = false;
        assert!(ogrenme_penceresi(&a) < varsayilan);
    }

    /// 8.12: kota temizliği pencereden olay sildiyse açılışta depodan öğrenme uyarı verecek özeti döner.
    #[test]
    fn kota_pencereyi_kisaltinca_uyari() {
        let dizin = std::env::temp_dir().join(format!("pg-kota-uyari-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dizin);
        std::fs::create_dir_all(&dizin).unwrap();
        let mut ham = crate::ham_depo::HamDepo::ac(&dizin.join("ham.db")).unwrap();
        let simdi = Local::now().fixed_offset();
        let kayit = |dk: i64, no: u64| {
            let l = crate::parser::LogKaydi {
                ip: String::from("203.0.113.1"),
                zaman: simdi - TimeDelta::minutes(dk),
                metot: String::from("GET"),
                yol: format!("/{}", "x".repeat(400)),
                durum: 200,
                user_agent: String::from("x"),
                oturum: None,
            };
            OlayKaydi::logdan(l, KAYNAK_ERISIM_LOGU, "site", &Konum::satir(no)).saklanacak(&[])
        };
        let olaylar: Vec<_> = (0..2000).map(|i| kayit(50 - (i as i64 % 50), i)).collect();
        ham.yaz(&olaylar).unwrap();
        ham.temizle(simdi, 30, 1).unwrap(); // 1 baytlık kota: en eskiden silinir
        let ayar = Ayarlar::default();
        let mut i = Isleyici::new(&ayar, Vec::new());
        i.ham_depo_bagla(ham, &ayar.ham_depo);
        let p = ogrenme_penceresi(&ayar);
        let ozet = i.depodan_ogren(simdi, p, &[]);
        let u = durum_kurma_uyarisi(ozet.as_ref(), simdi, p).expect("kota pencereyi kısalttı: uyarı");
        assert!(u.contains("dakikayla kuruldu"), "{u}");
        drop(i);
        let _ = std::fs::remove_dir_all(&dizin);
    }

    /// 8.13: kaynak sağlığı alarmı kanallara `kaynak_sagligi` türü, orta seviye ve kendi kuralıyla gider.
    #[test]
    fn kaynak_sagligi_alarmi_kanallara_gider() {
        let toplayici = crate::alert::AlarmToplayici::default();
        let mut i = Isleyici::new(&Ayarlar::default(), vec![Box::new(toplayici.clone())]);
        let s = crate::kaynak_sagligi::KaynakSagligi::default();
        s.hata("json:app", "NotFound");
        for a in s.denetle(Local::now().fixed_offset()) {
            i.harici_alarm(a);
        }
        let a = toplayici.bosalt();
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].tur, "kaynak_sagligi");
        assert_eq!(a[0].ek.seviye, Some(Seviye::Orta));
        assert_eq!(a[0].ek.kural.as_deref(), Some("guard:kaynak_sagligi:okunamiyor"));
        assert_eq!(i.durum.alarm_sayilari.lock().unwrap().get("kaynak_sagligi"), Some(&1));
    }
}
