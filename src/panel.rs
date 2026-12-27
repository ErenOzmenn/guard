// İzleme paneli: http://127.0.0.1:<port>
//
// Arayüz (static/ klasörü) programın içine gömülür, ayrı dosya kopyalamaya gerek yok.
// API: durum, alarm listesi, alarm durumu, ayarlar, canlı alarm akışı (Server-Sent Events).

use crate::alert::PanelAlarmi;
use crate::ayarlar::{chat_id_gecerli, Ayarlar, JsonKaynakAyari};
use crate::denetim;
use crate::eylem::{self, Eylem};
use crate::giris::{self, GirisHatasi, GirisYoneticisi, Kimlik, Rol};
use crate::ham_depo::OlayFiltresi;
use crate::isleyici::CalismaDurumu;
use crate::kuyruk::Ustlenme;
use crate::storage::{AlarmFiltresi, OlayDeposu, DURUMLAR};
use crate::telegram::TelegramIstemci;
use crate::vaka::VakaHatasi;
use axum::extract::{Extension, Path, Query, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use chrono::{DateTime, Local};
use serde::Deserialize;
use serde_json::json;
use std::convert::Infallible;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use tokio::sync::{broadcast, watch};
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::StreamExt;

const HTML: &str = include_str!("../static/panel.html");
const CSS: &str = include_str!("../static/panel.css");
/// Panel betiği: ES modülleri (8.16). Derleme adımı yok; tarayıcı `import` ile birbirinden yükler.
const MODULLER: &[(&str, &str)] = &[
    ("ana.js", include_str!("../static/js/ana.js")),
    ("api.js", include_str!("../static/js/api.js")),
    ("ortak.js", include_str!("../static/js/ortak.js")),
    ("durum.js", include_str!("../static/js/durum.js")),
    ("canli.js", include_str!("../static/js/canli.js")),
    ("alarmlar.js", include_str!("../static/js/alarmlar.js")),
    ("vakalar.js", include_str!("../static/js/vakalar.js")),
    ("vaka_sec.js", include_str!("../static/js/vaka_sec.js")),
    ("zincirler.js", include_str!("../static/js/zincirler.js")),
    ("olaylar.js", include_str!("../static/js/olaylar.js")),
    ("kaynaklar.js", include_str!("../static/js/kaynaklar.js")),
    ("ayarlar.js", include_str!("../static/js/ayarlar.js")),
    ("kullanicilar.js", include_str!("../static/js/kullanicilar.js")),
    ("hesabim.js", include_str!("../static/js/hesabim.js")),
];
const GIRIS_HTML: &str = include_str!("../static/giris.html");
const GIRIS_JS: &str = include_str!("../static/giris.js");

/// Giriş yapmadan erişilebilen adresler (giriş sayfasının kendisi ve onun dosyaları).
const ACIK_YOLLAR: [&str; 4] = ["/giris", "/giris.js", "/panel.css", "/api/giris"];

/// Değişiklik isteklerinde (PUT/POST) zorunlu başlık. Başka bir site tarayıcını kullanarak
/// bu başlıkla istek gönderemez (tarayıcı önce izin sorar, biz izin vermeyiz): CSRF koruması.
const ISTEK_BASLIGI: &str = "x-guard-istegi";

/// Kullanıcı dosyasının yeniden okunma aralığı: CLI ile silinen kullanıcının açık oturumu da kapansın.
const KULLANICI_TAZELEME: std::time::Duration = std::time::Duration::from_secs(5);

/// Olay araması sınırları (8.19b). Depoda IP/hesap indeksi olmadığı için aralıktaki satırlar gezilir: aralık, süre
/// ve aynı anda süren arama sayısı sınırlı (canlı izleme aynı diski kullanıyor).
const ARAMA_SATIR: usize = 500;
const ARAMA_GUN: i64 = 31;
const ARAMA_SURESI: std::time::Duration = std::time::Duration::from_secs(15);
const ARAMA_ES_ZAMANLI: usize = 2;

pub fn arama_izni() -> Arc<tokio::sync::Semaphore> {
    Arc::new(tokio::sync::Semaphore::new(ARAMA_ES_ZAMANLI))
}

/// Süresi dolan vaka kanıtının silinme aralığı.
const KANIT_TEMIZLEME: std::time::Duration = std::time::Duration::from_secs(3600);

/// İsteğin gerektirdiği rol (8.14). Varsayılan RET: aşağıda analiste açılmamış her değiştirici uç (yeni eklenip
/// unutulan dahil) yönetici ister. Okuma uçlarından yalnızca kullanıcı listesi ve eylem kaydı yöneticiye özeldir.
fn gereken_rol(metot: &Method, yol: &str) -> Rol {
    let analiste_acik = if metot == Method::GET {
        !yol.starts_with("/api/kullanicilar") && !yol.starts_with("/api/eylemler")
    } else {
        // Kendi oturumu ve şifresi, denetimi yeniden doğrulatma, alarm ve vaka inceleme.
        matches!(yol, "/api/cikis" | "/api/sifre" | "/api/denetim/dogrula")
            || yol == "/api/vakalar"
            || (yol.starts_with("/api/vakalar/")
                && matches!(yol.rsplit('/').next(), Some("alarmlar" | "ata" | "not" | "kapat")))
            || (yol.starts_with("/api/alarmlar/")
                && matches!(yol.rsplit('/').next(), Some("durum" | "ustlen" | "birak")))
    };
    if analiste_acik {
        Rol::Analist
    } else {
        Rol::Yonetici
    }
}

/// Kaydetmek yazıcıyı ve JSON takipçilerini yeniden kurmaz.
pub struct EtkinKaynaklar {
    ham_aktif: bool,
    ham_yolu: PathBuf,
    ham_acilamadi: bool,
    json: Vec<JsonKaynakAyari>,
}

impl EtkinKaynaklar {
    pub fn yeni(ayarlar: &Ayarlar, db: &std::path::Path, ham_bagli: bool) -> Self {
        Self {
            ham_aktif: ayarlar.ham_depo.aktif,
            ham_yolu: crate::ham_depo::varsayilan_yol(db, &ayarlar.ham_depo.yol),
            ham_acilamadi: ayarlar.ham_depo.aktif && !ham_bagli,
            json: ayarlar.kaynaklar.json.clone(),
        }
    }
}

/// Panelin bütün handler'larla paylaştığı durum.
pub struct PanelDurumu {
    pub db_yolu: PathBuf,
    pub ayarlar_yolu: PathBuf,
    pub etkin: EtkinKaynaklar,
    /// Kaydedilen ayarlar. Servis döngüsü çalışırken değişebilenleri uygular.
    pub ayarlar: watch::Sender<Ayarlar>,
    pub yayin: broadcast::Sender<PanelAlarmi>,
    pub calisma: Arc<CalismaDurumu>,
    pub telegram: TelegramIstemci,
    pub giris: GirisYoneticisi,
    pub baslangic: DateTime<Local>,
    pub port: u16,
    /// Denetim doğrulamasının önbelleği (tek arka plan görevi yazar, istekler okur).
    pub denetim: Arc<denetim::DenetimOnbellegi>,
    /// Aynı anda süren olay aramaları (8.19b).
    pub arama_izni: Arc<tokio::sync::Semaphore>,
}

pub async fn calistir(durum: Arc<PanelDurumu>) -> io::Result<()> {
    let port = durum.port;
    denetim_baslat(&durum);
    tokio::spawn(kullanicilari_tazele(durum.clone()));
    tokio::spawn(vaka_kaniti_temizle(durum.clone()));
    let uygulama = yonlendirici(durum);
    // Sadece bu bilgisayardan erişilebilir.
    let dinleyici = tokio::net::TcpListener::bind(("127.0.0.1", port)).await?;
    axum::serve(dinleyici, uygulama).await
}

/// Eylemi denetim kaydına yazar (8.15). Ayar ve kullanıcı değişiklikleri bunu değişiklikten ÖNCE çağırır ve
/// yazılamazsa değişikliği yapmaz.
fn eylem_yaz(
    d: &PanelDurumu,
    kim: &Kimlik,
    eylem: &str,
    nesne: &str,
    sonuc: &str,
    ayrinti: &str,
) -> Result<(), String> {
    eylem_ekle(d, &Eylem::kisi(kim, eylem, nesne, sonuc, ayrinti))
}

fn eylem_ekle(d: &PanelDurumu, e: &Eylem) -> Result<(), String> {
    OlayDeposu::ac(&d.db_yolu)
        .and_then(|depo| depo.eylem_kaydet(e))
        .map(|_| ())
        .map_err(|h| {
            eprintln!("Uyarı: eylem denetim kaydına yazılamadı ({}): {h}", e.eylem);
            String::from("Denetim kaydı yazılamadı; işlem yapılmadı.")
        })
}

async fn vaka_kaniti_temizle(durum: Arc<PanelDurumu>) {
    loop {
        let gun = durum.ayarlar.borrow().vaka.kanit_saklama_gun;
        let sonuc =
            OlayDeposu::ac(&durum.db_yolu).and_then(|d| d.vaka_kaniti_temizle(Local::now().fixed_offset(), gun));
        match sonuc {
            Ok(0) => {}
            Ok(n) => println!("{n} kapalı vakanın kanıtı silindi (saklama süresi {gun} gün)"),
            Err(h) => eprintln!("Uyarı: süresi dolan vaka kanıtı silinemedi: {h}"),
        }
        tokio::time::sleep(KANIT_TEMIZLEME).await;
    }
}

async fn kullanicilari_tazele(durum: Arc<PanelDurumu>) {
    let mut son_hata = None;
    loop {
        tokio::time::sleep(KULLANICI_TAZELEME).await;
        let hata = durum.giris.tazele().err();
        // Aynı hata her turda yeniden yazılmaz.
        if let Some(h) = hata.as_ref().filter(|_| hata != son_hata) {
            eprintln!("Uyarı: kullanıcı dosyası okunamıyor, eldeki liste geçerli: {h}");
        }
        son_hata = hata;
    }
}

/// Bütün yollar ve güvenlik katmanı (testler gerçek dinleyiciyle rastgele portta kurar).
fn yonlendirici(durum: Arc<PanelDurumu>) -> Router {
    Router::new()
        .route("/", get(|| async { dosya(HTML, "text/html; charset=utf-8") }))
        .route("/panel.css", get(|| async { dosya(CSS, "text/css; charset=utf-8") }))
        .route("/js/{ad}", get(modul))
        .route(
            "/giris",
            get(|| async { dosya(GIRIS_HTML, "text/html; charset=utf-8") }),
        )
        .route(
            "/giris.js",
            get(|| async { dosya(GIRIS_JS, "text/javascript; charset=utf-8") }),
        )
        .route("/api/giris", post(api_giris))
        .route("/api/cikis", post(api_cikis))
        .route("/api/sifre", post(api_sifre))
        .route("/api/ben", get(|Extension(k): Extension<Kimlik>| async { Json(k) }))
        .route("/api/eylemler", get(api_eylemler))
        .route("/api/kullanicilar", get(api_kullanicilar).post(api_kullanici_ekle))
        .route("/api/kullanicilar/{ad}", delete(api_kullanici_sil))
        .route("/api/kullanicilar/{ad}/rol", post(api_kullanici_rol))
        .route("/api/kullanicilar/{ad}/sifre-sifirla", post(api_kullanici_sifirla))
        .route("/api/denetim", get(api_denetim))
        .route("/api/denetim/dogrula", post(api_denetim_dogrula))
        .route("/api/durum", get(api_durum))
        .route("/api/alarmlar", get(api_alarmlar))
        .route("/api/alarmlar/{id}", get(api_alarm_ayrintisi))
        .route("/api/zincirler", get(api_zincirler))
        .route("/api/alarmlar/{id}/durum", post(api_alarm_durumu))
        .route("/api/alarmlar/{id}/ustlen", post(api_alarm_ustlen))
        .route("/api/alarmlar/{id}/birak", post(api_alarm_birak))
        .route("/api/vakalar", get(api_vakalar).post(api_vaka_ac))
        .route("/api/vakalar/{id}", get(api_vaka))
        .route("/api/vakalar/{id}/alarmlar", post(api_vaka_alarm_ekle))
        .route("/api/vakalar/{id}/ata", post(api_vaka_ata))
        .route("/api/vakalar/{id}/not", post(api_vaka_not))
        .route("/api/vakalar/{id}/kapat", post(api_vaka_kapat))
        .route("/api/ekip", get(api_ekip))
        .route("/api/ham-depo", get(api_ham_depo))
        .route("/api/olaylar", get(api_olaylar))
        .route("/api/ayarlar", get(api_ayarlar).put(api_ayarlari_kaydet))
        .route(
            "/api/ayar-sinirlari",
            get(|| async { Json(crate::ayarlar::ayar_sinirlari()) }),
        )
        .route("/api/canli", get(api_canli))
        .route("/api/telegram/test", post(api_telegram_test))
        .route("/api/telegram/sohbetler", post(api_telegram_sohbetler))
        .layer(middleware::from_fn_with_state(durum.clone(), guvenlik))
        .with_state(durum)
}

fn dosya(icerik: &'static str, tur: &'static str) -> Response {
    ([(header::CONTENT_TYPE, tur)], icerik).into_response()
}

async fn modul(Path(ad): Path<String>) -> Response {
    match MODULLER.iter().find(|(m, _)| *m == ad) {
        Some((_, icerik)) => dosya(icerik, "text/javascript; charset=utf-8"),
        None => hata(StatusCode::NOT_FOUND, "Dosya yok."),
    }
}

fn hata(kod: StatusCode, mesaj: impl Into<String>) -> Response {
    (kod, Json(json!({ "hatalar": [mesaj.into()] }))).into_response()
}

/// Her istekten önce çalışan güvenlik kontrolleri ve her cevaba eklenen güvenlik başlıkları.
async fn guvenlik(State(d): State<Arc<PanelDurumu>>, mut istek: Request, sonraki: Next) -> Response {
    // DNS rebinding'e karşı: kötü niyetli bir alan adı 127.0.0.1'e yönlendirilse bile
    // Host başlığı o alan adı olur; sadece kendi adresimizi kabul ediyoruz.
    let host = istek
        .headers()
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .unwrap_or("");
    let izinli = [format!("127.0.0.1:{}", d.port), format!("localhost:{}", d.port)];
    let yol = istek.uri().path().to_string();
    let kimlik = istek_anahtari(istek.headers()).and_then(|a| d.giris.oturum_kimligi(&a));

    let mut cevap = if !izinli.iter().any(|h| h == host) {
        (StatusCode::FORBIDDEN, "Geçersiz Host başlığı").into_response()
    } else if istek.method() != Method::GET && !istek.headers().contains_key(ISTEK_BASLIGI) {
        hata(StatusCode::FORBIDDEN, "Eksik güvenlik başlığı")
    } else if ACIK_YOLLAR.contains(&yol.as_str()) {
        sonraki.run(istek).await
    } else if let Some(k) = kimlik {
        if k.rol != Rol::Yonetici && gereken_rol(istek.method(), &yol) == Rol::Yonetici {
            let nesne = format!("{} {yol}", istek.method());
            let _ = eylem_yaz(&d, &k, "yetki_reddi", &nesne, eylem::REDDEDILDI, "");
            hata(StatusCode::FORBIDDEN, "Bu işlem için yönetici rolü gerekli.")
        } else {
            istek.extensions_mut().insert(k);
            sonraki.run(istek).await
        }
    } else if yol.starts_with("/api/") {
        // Giriş yapılmamış: API'ye 401, sayfalara giriş sayfasına yönlendirme.
        hata(StatusCode::UNAUTHORIZED, "Giriş gerekli.")
    } else {
        (StatusCode::FOUND, [(header::LOCATION, "/giris")]).into_response()
    };

    let b = cevap.headers_mut();
    // Sadece kendi dosyalarımızdan script/stil yüklenebilir (XSS'e karşı ek katman).
    b.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'self'; frame-ancestors 'none'"),
    );
    b.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    b.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    b.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    cevap
}

fn istek_anahtari(basliklar: &HeaderMap) -> Option<String> {
    let cerez = basliklar.get(header::COOKIE)?.to_str().ok()?;
    giris::cerezden_anahtar(cerez)
}

#[derive(Deserialize)]
struct GirisIstegi {
    kullanici: String,
    sifre: String,
}

async fn api_giris(State(d): State<Arc<PanelDurumu>>, Json(istek): Json<GirisIstegi>) -> Response {
    match d.giris.giris_yap(&istek.kullanici, istek.sifre).await {
        Ok((anahtar, kimlik)) => {
            // Kayıt yazılamasa da giriş açılır: yönetici sorunu panelden görebilsin (uyarı konsolda).
            let _ = eylem_yaz(&d, &kimlik, "giris", "panel", eylem::BASARILI, "");
            (
                [(header::SET_COOKIE, giris::oturum_cerezi(&anahtar))],
                Json(json!({ "tamam": true })),
            )
                .into_response()
        }
        // Kilitliyken gelen denemeler kaydedilmez: girişsiz biri kaydı sınırsız büyütemesin (kilidi dolduran
        // yanlış denemelerin her biri kayıtlıdır).
        Err(GirisHatasi::Hatali) => {
            let ad = d.giris.kayitli_ad(&istek.kullanici);
            let _ = eylem_ekle(
                &d,
                &Eylem {
                    kullanici: ad.as_deref().unwrap_or(eylem::BILINMEYEN),
                    rol: "-",
                    eylem: "giris",
                    nesne: "panel",
                    sonuc: eylem::BASARISIZ,
                    ..Eylem::default()
                },
            );
            eprintln!("Uyarı: panele hatalı bilgilerle giriş denemesi");
            hata(StatusCode::UNAUTHORIZED, "Kullanıcı adı ya da şifre hatalı.")
        }
        Err(GirisHatasi::Kilitli { kalan_sn }) => hata(
            StatusCode::TOO_MANY_REQUESTS,
            format!("Çok fazla hatalı deneme. {kalan_sn} sn sonra tekrar deneyin."),
        ),
        Err(GirisHatasi::Sunucu(h)) => hata(StatusCode::INTERNAL_SERVER_ERROR, h),
    }
}

async fn api_cikis(
    State(d): State<Arc<PanelDurumu>>,
    Extension(ben): Extension<Kimlik>,
    basliklar: HeaderMap,
) -> Response {
    if let Some(anahtar) = istek_anahtari(&basliklar) {
        d.giris.cikis(&anahtar);
    }
    let _ = eylem_yaz(&d, &ben, "cikis", "panel", eylem::BASARILI, "");
    (
        [(header::SET_COOKIE, giris::cerez_sil())],
        Json(json!({ "tamam": true })),
    )
        .into_response()
}

#[derive(Deserialize)]
struct SifreIstegi {
    eski: String,
    yeni: String,
}

async fn api_sifre(
    State(d): State<Arc<PanelDurumu>>,
    Extension(ben): Extension<Kimlik>,
    basliklar: HeaderMap,
    Json(istek): Json<SifreIstegi>,
) -> Response {
    let anahtar = istek_anahtari(&basliklar).unwrap_or_default();
    let iz = || eylem_yaz(&d, &ben, "sifre_degistir", &ben.ad, eylem::ISTENDI, "");
    let sonuc = d
        .giris
        .sifre_degistir(&ben.ad, istek.eski, istek.yeni, &anahtar, iz)
        .await;
    kullanici_cevabi(&d, &ben, "sifre_degistir", &ben.ad, "", sonuc.map(|()| None))
}

// Kullanıcı yönetimi (8.14): yetki `guvenlik` katmanında denetlenir (yalnızca yönetici).

async fn api_kullanicilar(State(d): State<Arc<PanelDurumu>>) -> Json<Vec<Kimlik>> {
    Json(d.giris.listele())
}

/// Analist eylemleri (8.15), en yeniden eskiye son 200 kayıt.
async fn api_eylemler(State(d): State<Arc<PanelDurumu>>) -> Response {
    match OlayDeposu::ac(&d.db_yolu).and_then(|depo| depo.eylemleri_listele(200)) {
        Ok(liste) => Json(liste).into_response(),
        Err(h) => hata(StatusCode::INTERNAL_SERVER_ERROR, format!("olay veritabanı: {h}")),
    }
}

/// Kullanıcı işleminin sonucunu denetim kaydına yazar ve cevabı (varsa üretilen şifreyle) hazırlar. İstek,
/// değişiklikten önce yazılmıştır (8F.7 kalıbı): gerçekleşmemiş değişiklik "basarili" görünmez.
fn kullanici_cevabi(
    d: &PanelDurumu,
    ben: &Kimlik,
    eylem: &str,
    nesne: &str,
    ayrinti: &str,
    sonuc: Result<Option<String>, String>,
) -> Response {
    match sonuc {
        Ok(sifre) => {
            let mut cevap = match sifre {
                Some(s) => json!({ "sifre": s }),
                None => json!({ "tamam": true }),
            };
            if eylem_yaz(d, ben, eylem, nesne, eylem::BASARILI, ayrinti).is_err() {
                cevap["uyari"] =
                    json!("Değişiklik yapıldı ama sonucu denetim kaydına yazılamadı; kayıtta yalnızca istek var.");
            }
            Json(cevap).into_response()
        }
        Err(h) => {
            let _ = eylem_yaz(d, ben, eylem, nesne, eylem::BASARISIZ, &h);
            hata(StatusCode::BAD_REQUEST, h)
        }
    }
}

#[derive(Deserialize)]
struct YeniKullanici {
    ad: String,
    rol: Rol,
}

/// Üretilen şifre yalnızca bu cevapta bir kez döner.
async fn api_kullanici_ekle(
    State(d): State<Arc<PanelDurumu>>,
    Extension(ben): Extension<Kimlik>,
    Json(istek): Json<YeniKullanici>,
) -> Response {
    let ayrinti = format!("rol: {}", istek.rol.ad());
    let iz = || eylem_yaz(&d, &ben, "kullanici_ekle", &istek.ad, eylem::ISTENDI, &ayrinti);
    let sonuc = d.giris.kullanici_ekle(&istek.ad, istek.rol, iz).await;
    kullanici_cevabi(&d, &ben, "kullanici_ekle", &istek.ad, &ayrinti, sonuc.map(Some))
}

async fn api_kullanici_sifirla(
    State(d): State<Arc<PanelDurumu>>,
    Extension(ben): Extension<Kimlik>,
    Path(ad): Path<String>,
) -> Response {
    let iz = || eylem_yaz(&d, &ben, "kullanici_sifre_sifirla", &ad, eylem::ISTENDI, "");
    let sonuc = d.giris.sifre_sifirla(&ad, iz).await;
    kullanici_cevabi(&d, &ben, "kullanici_sifre_sifirla", &ad, "", sonuc.map(Some))
}

#[derive(Deserialize)]
struct RolIstegi {
    rol: Rol,
}

async fn api_kullanici_rol(
    State(d): State<Arc<PanelDurumu>>,
    Extension(ben): Extension<Kimlik>,
    Path(ad): Path<String>,
    Json(istek): Json<RolIstegi>,
) -> Response {
    let ayrinti = format!("yeni rol: {}", istek.rol.ad());
    let iz = || eylem_yaz(&d, &ben, "kullanici_rol", &ad, eylem::ISTENDI, &ayrinti);
    let sonuc = d.giris.rol_degistir(&ad, istek.rol, iz);
    kullanici_cevabi(&d, &ben, "kullanici_rol", &ad, &ayrinti, sonuc.map(|()| None))
}

async fn api_kullanici_sil(
    State(d): State<Arc<PanelDurumu>>,
    Extension(ben): Extension<Kimlik>,
    Path(ad): Path<String>,
) -> Response {
    let iz = || eylem_yaz(&d, &ben, "kullanici_sil", &ad, eylem::ISTENDI, "");
    let sonuc = d.giris.kullanici_sil(&ad, iz);
    kullanici_cevabi(&d, &ben, "kullanici_sil", &ad, "", sonuc.map(|()| None))
}

/// Son denetim sonucu (zincir ve çapa ayrı), arka plan görevinin önbelleğinden. İstek doğrulama ÇALIŞTIRMAZ.
async fn api_denetim(State(d): State<Arc<PanelDurumu>>) -> Response {
    Json(json!({ "sonuc": d.denetim.son(), "dogrulaniyor": d.denetim.dogrulaniyor() })).into_response()
}

/// "Şimdi doğrula": arka plan görevini tetikler. Doğrulama zaten bekliyor/çalışıyorsa yok sayılır.
async fn api_denetim_dogrula(State(d): State<Arc<PanelDurumu>>) -> Response {
    (StatusCode::ACCEPTED, Json(json!({ "tetiklendi": d.denetim.tetikle() }))).into_response()
}

/// Denetim doğrulamasının arka plan görevini başlatır (panel başlarken bir kez). Çapa yolu her
/// doğrulamada güncel ayarlardan alınır (panelden değişebilir).
pub fn denetim_baslat(durum: &Arc<PanelDurumu>) {
    let db = durum.db_yolu.clone();
    let ayarlar = durum.ayarlar.subscribe();
    let dogrulayici: Arc<dyn Fn() -> denetim::DenetimSonucu + Send + Sync> = Arc::new(move || {
        let capa_yolu = crate::capa::capa_yolu(&db, &ayarlar.borrow().capa);
        denetim::denetle(&db, &capa_yolu)
    });
    tokio::spawn(denetim::arka_plan_calistir(
        durum.denetim.clone(),
        dogrulayici,
        denetim::DENETIM_ARALIGI,
    ));
}

// Not: Aşağıdaki handler'lar SQLite'a doğrudan (bloklayarak) erişiyor. Sorgular küçük ve
// panel tek kullanıcılı olduğu için sorun değil; yük artarsa `spawn_blocking`'e taşınmalı.

async fn api_durum(State(d): State<Arc<PanelDurumu>>) -> Response {
    let depo = match OlayDeposu::ac(&d.db_yolu) {
        Ok(depo) => depo,
        Err(h) => return hata(StatusCode::INTERNAL_SERVER_ERROR, format!("olay veritabanı: {h}")),
    };
    let c = &d.calisma;
    let ayarlar = d.ayarlar.borrow().clone();
    let ozet: Vec<_> = depo
        .son_24_saat_ozeti()
        .unwrap_or_default()
        .into_iter()
        .map(|(tur, adet)| json!({ "tur": tur, "adet": adet }))
        .collect();
    let kayit = c.kayit.lock().map(|k| k.clone()).unwrap_or_default();
    let bu_oturum = c.alarm_sayilari.lock().map(|s| s.clone()).unwrap_or_default();
    let log_durumu = if c.saglik.okunamiyor(crate::isleyici::KAYNAK_ERISIM_LOGU) {
        String::from("hata: kaynak okunamıyor")
    } else {
        CalismaDurumu::oku(&c.log_durumu)
    };

    Json(json!({
        "calisma_suresi_sn": (Local::now() - d.baslangic).num_seconds(),
        "gecerli": c.gecerli.load(Ordering::Relaxed),
        "bozuk": c.bozuk.load(Ordering::Relaxed),
        "uzun_satir": c.uzun_satir.load(Ordering::Relaxed),
        "telegram_dusen": c.telegram_dusen.load(Ordering::Relaxed),
        "son_satir": c.son_satir.lock().ok().and_then(|s| s.clone()),
        "bu_oturum_alarmlari": bu_oturum,
        "beyaz_liste": c.beyaz_liste.lock().map(|m| m.clone()).unwrap_or_default(),
        "ozet_24s": ozet,
        "yeni_alarm": depo.yeni_alarm_sayisi().unwrap_or(0),
        // Ekranlar bu değişince yenilenir: başka bir analistin yaptığı değişiklik de görünsün.
        "son_eylem": depo.son_eylem().ok().flatten().map_or(0, |(_, id, _)| id),
        "kayit": {
            "alarm": kayit.alarm,
            "olay": kayit.olay,
            "bekleme_sn": kayit.baslangic.map_or(0, |b| (Local::now() - b).num_seconds()),
            "son_hata": kayit.son_hata,
        },
        "kaynak_sagligi": c.saglik.ozet(Local::now().fixed_offset()),
        "kaynaklar": {
            "yeniden_baslatma": yeniden_baslatma_uyarilari(&d, &ayarlar),
            "log_yolu": ayarlar.kaynaklar.log_yolu,
            "log_durumu": log_durumu,
            "site_db": ayarlar.kaynaklar.site_db,
            "site_db_durumu": CalismaDurumu::oku(&c.site_db_durumu),
            "telegram_durumu": telegram_durumu(&d, &ayarlar),
        },
    }))
    .into_response()
}

fn telegram_durumu(d: &PanelDurumu, ayarlar: &Ayarlar) -> String {
    if !d.telegram.token_var() {
        return String::from("kapalı (TELEGRAM_BOT_TOKEN .env'de yok)");
    }
    if !ayarlar.telegram.aktif {
        return String::from("kapalı");
    }
    let son = CalismaDurumu::oku(&d.calisma.telegram_durumu);
    if son.is_empty() {
        String::from("izleniyor (henüz gönderim yok)")
    } else {
        son
    }
}

#[derive(Deserialize)]
struct TelegramTestIstegi {
    chat_id: String,
}

/// Formdaki (henüz kaydedilmemiş olabilir) sohbet kimliğine deneme mesajı gönderir.
async fn api_telegram_test(State(d): State<Arc<PanelDurumu>>, Json(istek): Json<TelegramTestIstegi>) -> Response {
    let chat_id = istek.chat_id.trim();
    if !chat_id_gecerli(chat_id) {
        return hata(StatusCode::BAD_REQUEST, "Geçerli bir sohbet kimliği girin.");
    }
    let metin = format!(
        "✅ portfoy-guard test bildirimi\n{}\nBu mesajı görüyorsanız Telegram alarmları çalışıyor.",
        Local::now().format("%Y-%m-%d %H:%M:%S")
    );
    match d.telegram.mesaj_gonder(chat_id, &metin).await {
        Ok(()) => Json(json!({ "tamam": true })).into_response(),
        Err(h) => hata(StatusCode::BAD_GATEWAY, h),
    }
}

/// Bota yakın zamanda yazan sohbetler: kullanıcı chat id'sini buradan seçer.
async fn api_telegram_sohbetler(State(d): State<Arc<PanelDurumu>>) -> Response {
    match d.telegram.son_sohbetler().await {
        Ok(liste) => Json(liste).into_response(),
        Err(h) => hata(StatusCode::BAD_GATEWAY, h),
    }
}

#[derive(Deserialize)]
struct AlarmSorgusu {
    tur: Option<String>,
    ip: Option<String>,
    durum: Option<String>,
    limit: Option<i64>,
}

/// Boş metin "filtre yok" demek.
fn bos_degilse(deger: Option<String>) -> Option<String> {
    deger.map(|d| d.trim().to_string()).filter(|d| !d.is_empty())
}

/// Alarm ayrıntısı (8.7): kural, kanıt, dayanak olaylar, aynı hesabın ve (ilişkili olabilir) aynı IP'nin
/// kayıtları. Ham depo salt-okunur açılır; iş engelleyici olduğu için ayrı iş parçacığında.
async fn api_alarm_ayrintisi(State(d): State<Arc<PanelDurumu>>, Path(id): Path<i64>) -> Response {
    let ham = ham_depo_yolu(&d);
    let db = d.db_yolu.clone();
    let sonuc = tokio::task::spawn_blocking(move || {
        let depo = OlayDeposu::ac(&db).map_err(|h| h.to_string())?;
        crate::alarm_ayrinti::ayrinti(&depo, ham.as_deref(), id)
    })
    .await;
    match sonuc {
        Ok(Ok(Some(mut a))) => {
            if d.etkin.ham_acilamadi {
                a.ham_depo = String::from("acilamadi");
            }
            Json(a).into_response()
        }
        Ok(Ok(None)) => hata(StatusCode::NOT_FOUND, "alarm yok"),
        Ok(Err(h)) => hata(StatusCode::INTERNAL_SERVER_ERROR, format!("alarm ayrıntısı: {h}")),
        Err(_) => hata(
            StatusCode::INTERNAL_SERVER_ERROR,
            "alarm ayrıntısı görevi tamamlanamadı",
        ),
    }
}

async fn api_alarmlar(State(d): State<Arc<PanelDurumu>>, Query(s): Query<AlarmSorgusu>) -> Response {
    let filtre = AlarmFiltresi {
        tur: bos_degilse(s.tur),
        ip: bos_degilse(s.ip),
        durum: bos_degilse(s.durum),
        limit: s.limit.unwrap_or(100).clamp(1, 500),
    };
    match OlayDeposu::ac(&d.db_yolu).and_then(|depo| depo.kuyruk(&filtre)) {
        Ok(liste) => Json(liste).into_response(),
        Err(h) => hata(StatusCode::INTERNAL_SERVER_ERROR, format!("olay veritabanı: {h}")),
    }
}

/// Korelasyon (5.3): son alarmlardan saldırı zincirleri. Veritabanı salt-okunur açılır; iş engelleyici
/// olduğu için (5000 satır okuma) tokio iş parçacığını bloklamasın.
async fn api_zincirler(State(d): State<Arc<PanelDurumu>>) -> Response {
    let yol = d.db_yolu.clone();
    let rapor = move || -> Result<serde_json::Value, String> {
        let r = crate::korelasyon::rapor(&yol)?;
        // Zincirden vaka önerisi (8.18): adımların hangileri zaten bir vakada.
        let idler: Vec<i64> = r
            .zincirler
            .iter()
            .flat_map(|z| &z.adimlar)
            .filter_map(|a| a.id)
            .collect();
        let vakalar = OlayDeposu::ac(&yol)
            .and_then(|d| d.alarm_vakalari(&idler))
            .map_err(|h| h.to_string())?;
        let mut json = serde_json::to_value(r).map_err(|h| h.to_string())?;
        json["alarm_vakalari"] = vakalar.into_iter().map(|(a, v)| (a.to_string(), json!(v))).collect();
        Ok(json)
    };
    match tokio::task::spawn_blocking(rapor).await {
        Ok(Ok(r)) => Json(r).into_response(),
        Ok(Err(h)) => hata(StatusCode::INTERNAL_SERVER_ERROR, format!("korelasyon: {h}")),
        Err(_) => hata(
            StatusCode::INTERNAL_SERVER_ERROR,
            String::from("korelasyon görevi tamamlanamadı"),
        ),
    }
}

#[derive(Deserialize)]
struct DurumIstegi {
    durum: String,
}

async fn api_alarm_durumu(
    State(d): State<Arc<PanelDurumu>>,
    Extension(ben): Extension<Kimlik>,
    Path(id): Path<i64>,
    Json(istek): Json<DurumIstegi>,
) -> Response {
    if !DURUMLAR.contains(&istek.durum.as_str()) {
        return hata(StatusCode::BAD_REQUEST, "Geçersiz durum.");
    }
    match OlayDeposu::ac(&d.db_yolu).and_then(|depo| depo.alarm_durumu_degistir(&ben, id, &istek.durum)) {
        Ok(true) => Json(json!({ "tamam": true })).into_response(),
        Ok(false) => hata(StatusCode::NOT_FOUND, "Alarm bulunamadı."),
        Err(h) => hata(StatusCode::INTERNAL_SERVER_ERROR, format!("olay veritabanı: {h}")),
    }
}

async fn api_alarm_ustlen(
    State(d): State<Arc<PanelDurumu>>,
    Extension(ben): Extension<Kimlik>,
    Path(id): Path<i64>,
) -> Response {
    ustlenme_cevabi(OlayDeposu::ac(&d.db_yolu).and_then(|depo| depo.alarm_ustlen(&ben, id)))
}

async fn api_alarm_birak(
    State(d): State<Arc<PanelDurumu>>,
    Extension(ben): Extension<Kimlik>,
    Path(id): Path<i64>,
) -> Response {
    ustlenme_cevabi(OlayDeposu::ac(&d.db_yolu).and_then(|depo| depo.alarm_birak(&ben, id)))
}

fn ustlenme_cevabi(sonuc: rusqlite::Result<Ustlenme>) -> Response {
    match sonuc {
        Ok(Ustlenme::Tamam) => Json(json!({ "tamam": true })).into_response(),
        Ok(Ustlenme::Baskasinda(u)) => hata(StatusCode::CONFLICT, format!("Bu alarmı {u} üstlenmiş.")),
        Ok(Ustlenme::AlarmYok) => hata(StatusCode::NOT_FOUND, "Alarm bulunamadı."),
        Err(h) => hata(StatusCode::INTERNAL_SERVER_ERROR, format!("olay veritabanı: {h}")),
    }
}

// ---------------- Vakalar (8.18) ----------------

#[derive(Deserialize)]
struct VakaSorgusu {
    #[serde(default)]
    kapali: bool,
}

async fn api_vakalar(State(d): State<Arc<PanelDurumu>>, Query(s): Query<VakaSorgusu>) -> Response {
    vaka_cevabi(
        OlayDeposu::ac(&d.db_yolu)
            .and_then(|depo| depo.vakalar(s.kapali))
            .map_err(VakaHatasi::Db),
    )
}

async fn api_vaka(State(d): State<Arc<PanelDurumu>>, Path(id): Path<i64>) -> Response {
    vaka_cevabi(vaka_islemi(&d, |depo| depo.vaka_ayrintisi(id)))
}

/// Vakanın atanabileceği kişiler (yalnızca adlar; kullanıcı yönetimi yöneticiye özel).
async fn api_ekip(State(d): State<Arc<PanelDurumu>>) -> Json<Vec<String>> {
    Json(d.giris.listele().into_iter().map(|k| k.ad).collect())
}

#[derive(Deserialize)]
struct VakaAcIstegi {
    baslik: String,
    #[serde(default)]
    alarmlar: Vec<i64>,
}

async fn api_vaka_ac(
    State(d): State<Arc<PanelDurumu>>,
    Extension(ben): Extension<Kimlik>,
    Json(istek): Json<VakaAcIstegi>,
) -> Response {
    let ham = ham_depo_yolu(&d);
    vaka_cevabi(vaka_islemi(&d, |depo| {
        let kanit = depo.alarm_kanitlari_oku(ham.as_deref(), &istek.alarmlar)?;
        depo.vaka_ac(&ben, &istek.baslik, &kanit).map(|id| json!({ "id": id }))
    }))
}

#[derive(Deserialize)]
struct VakaAlarmIstegi {
    alarmlar: Vec<i64>,
}

async fn api_vaka_alarm_ekle(
    State(d): State<Arc<PanelDurumu>>,
    Extension(ben): Extension<Kimlik>,
    Path(id): Path<i64>,
    Json(istek): Json<VakaAlarmIstegi>,
) -> Response {
    let ham = ham_depo_yolu(&d);
    vaka_cevabi(vaka_islemi(&d, |depo| {
        let kanit = depo.alarm_kanitlari_oku(ham.as_deref(), &istek.alarmlar)?;
        depo.vakaya_alarm_ekle(&ben, id, &kanit)
    }))
}

#[derive(Deserialize)]
struct VakaAtaIstegi {
    kime: String,
    /// İsteği yapanın ekranda gördüğü atanan.
    beklenen: Option<String>,
}

async fn api_vaka_ata(
    State(d): State<Arc<PanelDurumu>>,
    Extension(ben): Extension<Kimlik>,
    Path(id): Path<i64>,
    Json(istek): Json<VakaAtaIstegi>,
) -> Response {
    let Some(kime) = d.giris.kayitli_ad(&istek.kime) else {
        return hata(StatusCode::BAD_REQUEST, "Böyle bir kullanıcı yok.");
    };
    vaka_cevabi(vaka_islemi(&d, |depo| {
        depo.vaka_ata(&ben, id, &kime, istek.beklenen.as_deref())
    }))
}

#[derive(Deserialize)]
struct VakaNotIstegi {
    metin: String,
}

async fn api_vaka_not(
    State(d): State<Arc<PanelDurumu>>,
    Extension(ben): Extension<Kimlik>,
    Path(id): Path<i64>,
    Json(istek): Json<VakaNotIstegi>,
) -> Response {
    vaka_cevabi(vaka_islemi(&d, |depo| depo.vaka_not_ekle(&ben, id, &istek.metin)))
}

#[derive(Deserialize)]
struct VakaKapatIstegi {
    sonuc: String,
    #[serde(default)]
    gerekce: String,
}

async fn api_vaka_kapat(
    State(d): State<Arc<PanelDurumu>>,
    Extension(ben): Extension<Kimlik>,
    Path(id): Path<i64>,
    Json(istek): Json<VakaKapatIstegi>,
) -> Response {
    vaka_cevabi(vaka_islemi(&d, |depo| {
        depo.vaka_kapat(&ben, id, &istek.sonuc, &istek.gerekce)
    }))
}

#[derive(Deserialize)]
struct OlaySorgusu {
    /// RFC 3339; ikisi de zorunlu.
    bas: Option<String>,
    bitis: Option<String>,
    ip: Option<String>,
    uygulama: Option<String>,
    kullanici: Option<String>,
    eylem: Option<String>,
    sonuc: Option<String>,
}

impl OlaySorgusu {
    fn filtre(self) -> Result<OlayFiltresi, String> {
        let zaman = |ad: &str, z: Option<String>| {
            z.and_then(|z| chrono::DateTime::parse_from_rfc3339(&z).ok())
                .ok_or(format!("Arama için zaman aralığı gerekli ({ad} okunamadı)."))
        };
        let (bas, bitis) = (zaman("başlangıç", self.bas)?, zaman("bitiş", self.bitis)?);
        if bitis < bas {
            return Err(String::from("Bitiş, başlangıçtan önce olamaz."));
        }
        if bitis - bas > chrono::TimeDelta::days(ARAMA_GUN) {
            return Err(format!("Aralık en çok {ARAMA_GUN} gün olabilir."));
        }
        let mut uzun = false;
        let mut metin = |m: Option<String>| {
            let m = m.map(|m| m.trim().to_string()).filter(|m| !m.is_empty());
            uzun |= m.as_ref().is_some_and(|m| m.len() > 1024);
            m
        };
        let f = OlayFiltresi {
            bas_ms: bas.timestamp_millis(),
            bitis_ms: bitis.timestamp_millis(),
            ip: metin(self.ip),
            uygulama: metin(self.uygulama),
            kullanici: metin(self.kullanici),
            eylem: metin(self.eylem),
            sonuc: metin(self.sonuc),
        };
        if uzun {
            return Err(String::from("Filtre değeri çok uzun."));
        }
        Ok(f)
    }
}

/// Ham depoda arama (8.19b). Sonuç gösterim maskesinden geçer.
async fn api_olaylar(State(d): State<Arc<PanelDurumu>>, Query(s): Query<OlaySorgusu>) -> Response {
    let filtre = match s.filtre() {
        Ok(f) => f,
        Err(h) => return hata(StatusCode::BAD_REQUEST, h),
    };
    let Some(yol) = ham_depo_yolu(&d) else {
        if d.etkin.ham_acilamadi {
            return hata(StatusCode::SERVICE_UNAVAILABLE, "Ham depo açılışta açılamadı.");
        }
        return hata(StatusCode::CONFLICT, "Ham depo kapalı; aranacak olay yok.");
    };
    let Ok(izin) = d.arama_izni.clone().try_acquire_owned() else {
        return hata(
            StatusCode::TOO_MANY_REQUESTS,
            "Şu an başka aramalar sürüyor; biraz sonra dene.",
        );
    };
    let depo = match crate::ham_depo::HamDepo::salt_okunur_ac(&yol) {
        Ok(depo) => depo,
        Err(h) => return hata(StatusCode::INTERNAL_SERVER_ERROR, format!("ham depo: {h}")),
    };
    let durdur = depo.durdurucu();
    let mut gorev = tokio::task::spawn_blocking(move || {
        let _izin = izin; // arama gerçekten bitince bırakılır
        depo.ara(&filtre, ARAMA_SATIR)
    });
    let sonuc = match tokio::time::timeout(ARAMA_SURESI, &mut gorev).await {
        Ok(sonuc) => sonuc,
        Err(_) => {
            durdur.interrupt();
            return hata(StatusCode::SERVICE_UNAVAILABLE, "Arama çok uzun sürdü; aralığı daralt.");
        }
    };
    match sonuc {
        Ok(Ok((olaylar, kesildi))) => {
            let olaylar: Vec<_> = olaylar.into_iter().map(crate::alarm_ayrinti::gosterim).collect();
            Json(json!({ "olaylar": olaylar, "kesildi": kesildi })).into_response()
        }
        Ok(Err(h)) => hata(StatusCode::INTERNAL_SERVER_ERROR, format!("ham depo: {h}")),
        Err(h) => hata(StatusCode::INTERNAL_SERVER_ERROR, h.to_string()),
    }
}

/// Ham deponun durumu (8.19). Kayıt sayımı bütün tabloyu gezer; `/api/durum` gibi 5 sn'de bir sorulmaz.
async fn api_ham_depo(State(d): State<Arc<PanelDurumu>>) -> Response {
    let Some(yol) = ham_depo_yolu(&d) else {
        let durum = if d.etkin.ham_acilamadi { "acilamadi" } else { "kapali" };
        return Json(json!({ "durum": durum })).into_response();
    };
    let (saklama_gun, kota_mb) = {
        let ayar = &d.ayarlar.borrow().ham_depo;
        (ayar.saklama_gun, ayar.kota_mb)
    };
    let oku = move || crate::ham_depo::HamDepo::salt_okunur_ac(&yol).and_then(|h| h.durum());
    let depo = match tokio::task::spawn_blocking(oku).await {
        Ok(Ok(depo)) => depo,
        Ok(Err(h)) => return Json(json!({ "durum": "okunamadi", "hata": h.to_string() })).into_response(),
        Err(h) => return hata(StatusCode::INTERNAL_SERVER_ERROR, h.to_string()),
    };
    Json(json!({ "durum": "acik", "saklama_gun": saklama_gun, "kota_mb": kota_mb, "depo": depo })).into_response()
}

/// Yalnızca yazıcının bağlandığı depoyu oku. Başarısız açılıştan sonra dosya sonradan oluşabilir.
fn ham_depo_yolu(d: &PanelDurumu) -> Option<PathBuf> {
    (d.etkin.ham_aktif && !d.etkin.ham_acilamadi).then(|| d.etkin.ham_yolu.clone())
}

fn vaka_islemi<T>(d: &PanelDurumu, f: impl FnOnce(&OlayDeposu) -> Result<T, VakaHatasi>) -> Result<T, VakaHatasi> {
    f(&OlayDeposu::ac(&d.db_yolu)?)
}

fn vaka_cevabi<T: serde::Serialize>(sonuc: Result<T, VakaHatasi>) -> Response {
    match sonuc {
        Ok(v) => Json(v).into_response(),
        Err(VakaHatasi::Yok) => hata(StatusCode::NOT_FOUND, "Vaka bulunamadı."),
        Err(VakaHatasi::Gecersiz(m)) => hata(StatusCode::BAD_REQUEST, m),
        Err(VakaHatasi::Cakisma(m)) => hata(StatusCode::CONFLICT, m),
        Err(VakaHatasi::Db(h)) => hata(StatusCode::INTERNAL_SERVER_ERROR, format!("olay veritabanı: {h}")),
    }
}

async fn api_ayarlar(State(d): State<Arc<PanelDurumu>>) -> Json<Ayarlar> {
    Json(d.ayarlar.borrow().clone())
}

fn yeniden_baslatma_uyarilari(d: &PanelDurumu, yeni: &Ayarlar) -> Vec<String> {
    let mut uyarilar = Vec::new();
    if yeni.panel.port != d.port {
        uyarilar.push("Panel portu guard yeniden başlatılınca değişecek.".to_string());
    }
    if yeni.ham_depo.aktif != d.etkin.ham_aktif {
        let islem = if yeni.ham_depo.aktif { "açılacak" } else { "kapanacak" };
        uyarilar.push(format!("Ham depo guard yeniden başlatılınca {islem}."));
    }
    if crate::ham_depo::varsayilan_yol(&d.db_yolu, &yeni.ham_depo.yol) != d.etkin.ham_yolu {
        uyarilar.push("Ham depo yolu guard yeniden başlatılınca değişecek.".to_string());
    }
    if yeni.kaynaklar.json != d.etkin.json {
        uyarilar.push("JSON kaynakları guard yeniden başlatılınca değişecek.".to_string());
    }
    uyarilar
}

async fn api_ayarlari_kaydet(
    State(d): State<Arc<PanelDurumu>>,
    Extension(ben): Extension<Kimlik>,
    Json(yeni): Json<Ayarlar>,
) -> Response {
    if let Err(hatalar) = yeni.dogrula() {
        return (StatusCode::BAD_REQUEST, Json(json!({ "hatalar": hatalar }))).into_response();
    }

    // Kaydetmeyi engellemeyen ama kullanıcının bilmesi gereken durumlar.
    let mut uyarilar = yeniden_baslatma_uyarilari(&d, &yeni);
    if !std::path::Path::new(&yeni.kaynaklar.log_yolu).is_file() {
        uyarilar.push(format!("Log dosyası bulunamadı: {}", yeni.kaynaklar.log_yolu));
    }
    let site_db = yeni.kaynaklar.site_db.trim();
    if !site_db.is_empty() && !std::path::Path::new(site_db).is_file() {
        uyarilar.push(format!("Site veritabanı bulunamadı: {site_db}"));
    }

    let fark = {
        let json = |a: &Ayarlar| serde_json::to_value(a).unwrap_or_default();
        eylem::ayar_farki(&json(&d.ayarlar.borrow()), &json(&yeni))
    };
    // Önce istek, dosya yazıldıktan sonra sonuç (8F.7): gerçekleşmemiş değişiklik "basarili" görünmesin. İstek
    // yazılamıyorsa ayar değişmez.
    let iz = |sonuc: &str, ayrinti: &str| eylem_yaz(&d, &ben, "ayar_degistir", "ayarlar", sonuc, ayrinti);
    if let Err(h) = iz(eylem::ISTENDI, &fark) {
        return hata(StatusCode::INTERNAL_SERVER_ERROR, h);
    }
    if let Err(h) = yeni.kaydet(&d.ayarlar_yolu) {
        let _ = iz(eylem::BASARISIZ, "dosyaya yazılamadı");
        return hata(StatusCode::INTERNAL_SERVER_ERROR, format!("ayarlar kaydedilemedi: {h}"));
    }
    d.ayarlar.send_replace(yeni.clone());
    if iz(eylem::BASARILI, &fark).is_err() {
        uyarilar.push("Ayar değişti ama sonucu denetim kaydına yazılamadı; kayıtta yalnızca istek var.".to_string());
    }
    Json(json!({ "ayarlar": yeni, "uyarilar": uyarilar })).into_response()
}

/// Canlı alarm akışı. Tarayıcı `EventSource` ile bağlanır, bağlantı açık kalır;
/// her yeni alarm anında "alarm" olayı olarak gönderilir.
///
/// Akış, açıldığı oturuma bağlıdır (7.7): çıkış, şifre değişimi (diğer oturumlar) ya da oturum süresinin
/// dolması akışı bitirir. Yetki yalnızca açılışta denetlenseydi kapatılan oturum alarm almaya devam ederdi.
async fn api_canli(State(d): State<Arc<PanelDurumu>>, basliklar: HeaderMap) -> Response {
    let Some(iz) = istek_anahtari(&basliklar).and_then(|a| d.giris.oturum_izi(&a)) else {
        return hata(StatusCode::UNAUTHORIZED, "Giriş gerekli.");
    };
    let alarmlar = BroadcastStream::new(d.yayin.subscribe()).filter_map(|sonuc| match sonuc {
        Ok(alarm) => Event::default().event("alarm").json_data(&alarm).ok().map(Some),
        // Tarayıcı çok yavaş kaldıysa kaçırılan alarmlar atlanır; liste zaten DB'den yenilenir.
        Err(_) => None,
    });
    let (bitir, bitis_alici) = tokio::sync::mpsc::channel::<()>(1);
    tokio::spawn(oturum_bitince_haber_ver(iz, bitir));
    // Alarm olayları `Some`, bitiş işareti `None`; ilk `None`'da akış (ve HTTP cevabı) biter.
    let akis = alarmlar
        .merge(tokio_stream::wrappers::ReceiverStream::new(bitis_alici).map(|()| None))
        .take_while(Option::is_some)
        .filter_map(|olay| olay.map(Ok::<Event, Infallible>));
    Sse::new(akis).keep_alive(KeepAlive::default()).into_response()
}

/// Oturum kapanınca (iptal sinyali düşer) ya da süresi dolunca bitiş işaretini gönderir.
/// İstemci bağlantıyı kendisi kapatırsa (alıcı düşer) görev de biter; arkada görev birikmez.
async fn oturum_bitince_haber_ver(mut iz: giris::OturumIzi, bitir: tokio::sync::mpsc::Sender<()>) {
    tokio::select! {
        _ = async { while iz.iptal.changed().await.is_ok() {} } => {}
        _ = tokio::time::sleep_until(tokio::time::Instant::from_std(iz.bitis)) => {}
        _ = bitir.closed() => return,
    }
    let _ = bitir.send(()).await;
}

#[cfg(test)]
mod testler {
    use super::*;
    use std::time::Duration;

    /// Geçici dizinde gerçek bir panel sunucusu (rastgele port). Dönüş: (adres, durum, şifre).
    async fn sunucu(ad: &str) -> (String, Arc<PanelDurumu>, String) {
        let dizin = std::env::temp_dir().join(format!("pg-panel-{}-{ad}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dizin);
        std::fs::create_dir_all(&dizin).unwrap();
        let (yol, eski) = (dizin.join("panel-kullanicilar.json"), dizin.join("panel-sifre.hash"));
        let sifre = giris::yerelden_ekle(&yol, &eski, "ayse", Rol::Yonetici, || Ok(())).unwrap();
        let (giris, _) = GirisYoneticisi::yukle(&yol, &eski).unwrap();
        let dinleyici = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = dinleyici.local_addr().unwrap().port();
        let durum = Arc::new(PanelDurumu {
            etkin: EtkinKaynaklar::yeni(&Ayarlar::default(), &dizin.join("olaylar.db"), true),
            arama_izni: arama_izni(),
            db_yolu: dizin.join("olaylar.db"),
            ayarlar_yolu: dizin.join("ayarlar.json"),
            ayarlar: watch::channel(Ayarlar::default()).0,
            yayin: broadcast::channel(16).0,
            calisma: Arc::new(CalismaDurumu::default()),
            telegram: TelegramIstemci::tokensiz(),
            giris,
            baslangic: Local::now(),
            port,
            denetim: Arc::new(crate::denetim::DenetimOnbellegi::default()),
        });
        denetim_baslat(&durum);
        let uygulama = yonlendirici(durum.clone());
        tokio::spawn(async move { axum::serve(dinleyici, uygulama).await });
        (format!("http://127.0.0.1:{port}"), durum, sifre)
    }

    fn istemci() -> reqwest::Client {
        reqwest::Client::builder().no_proxy().build().unwrap()
    }

    /// Yönetici (`ayse`) olarak giriş yapar, oturum çerezini ("guard_oturum=...") döner.
    async fn giris_yap(adres: &str, sifre: &str) -> String {
        giris_yap_ad(adres, "ayse", sifre).await
    }

    async fn giris_yap_ad(adres: &str, ad: &str, sifre: &str) -> String {
        let c = istemci()
            .post(format!("{adres}/api/giris"))
            .header(ISTEK_BASLIGI, "1")
            .json(&json!({ "kullanici": ad, "sifre": sifre }))
            .send()
            .await
            .unwrap();
        assert_eq!(c.status(), 200);
        let cerez = c.headers()[header::SET_COOKIE].to_str().unwrap();
        cerez.split(';').next().unwrap().to_string()
    }

    async fn akis_ac(adres: &str, cerez: &str) -> reqwest::Response {
        let c = istemci()
            .get(format!("{adres}/api/canli"))
            .header(header::COOKIE, cerez)
            .send()
            .await
            .unwrap();
        assert_eq!(c.status(), 200);
        c
    }

    /// Akış 3 sn içinde kapanırsa true (sunucu bağlantıyı bitirdi).
    async fn kapandi(akis: &mut reqwest::Response) -> bool {
        kapandi_icinde(akis, Duration::from_secs(3)).await
    }

    async fn kapandi_icinde(akis: &mut reqwest::Response, sure: Duration) -> bool {
        let sinir = tokio::time::Instant::now() + sure;
        loop {
            match tokio::time::timeout_at(sinir, akis.chunk()).await {
                Ok(Ok(None)) | Ok(Err(_)) => return true,
                Ok(Ok(Some(_))) => continue,
                Err(_) => return false,
            }
        }
    }

    /// Akış hâlâ açık ve yeni alarmı alıyor mu.
    async fn alarm_aliyor(durum: &PanelDurumu, akis: &mut reqwest::Response) -> bool {
        let _ = durum.yayin.send(PanelAlarmi {
            tur: String::from("xss"),
            seviye: String::from("orta"),
            ip: String::from("192.0.2.1"),
            zaman: String::from("2026-11-29 10:00:00"),
            aciklama: String::from("deneme"),
            kanit: Vec::new(),
        });
        let sinir = tokio::time::Instant::now() + Duration::from_secs(3);
        while let Ok(Ok(Some(parca))) = tokio::time::timeout_at(sinir, akis.chunk()).await {
            if String::from_utf8_lossy(&parca).contains("deneme") {
                return true;
            }
        }
        false
    }

    async fn cikis(adres: &str, cerez: &str) {
        let c = istemci()
            .post(format!("{adres}/api/cikis"))
            .header(ISTEK_BASLIGI, "1")
            .header(header::COOKIE, cerez)
            .send()
            .await
            .unwrap();
        assert_eq!(c.status(), 200);
    }

    #[tokio::test]
    async fn cikista_yalnizca_o_oturumun_akisi_kapanir() {
        let (adres, durum, sifre) = sunucu("cikis").await;
        let a = giris_yap(&adres, &sifre).await;
        let b = giris_yap(&adres, &sifre).await;
        let mut akis_a = akis_ac(&adres, &a).await;
        let mut akis_b = akis_ac(&adres, &b).await;
        cikis(&adres, &a).await;
        assert!(kapandi(&mut akis_a).await, "çıkış yapan oturumun akışı açık kaldı");
        assert!(
            alarm_aliyor(&durum, &mut akis_b).await,
            "diğer oturumun akışı etkilendi"
        );
    }

    #[tokio::test]
    async fn sifre_degisince_diger_oturumlarin_akisi_kapanir() {
        let (adres, durum, sifre) = sunucu("sifre").await;
        let a = giris_yap(&adres, &sifre).await;
        let b = giris_yap(&adres, &sifre).await;
        let mut akis_a = akis_ac(&adres, &a).await;
        let mut akis_b = akis_ac(&adres, &b).await;
        let c = istemci()
            .post(format!("{adres}/api/sifre"))
            .header(ISTEK_BASLIGI, "1")
            .header(header::COOKIE, &a)
            .json(&json!({ "eski": sifre, "yeni": "yeni-uzun-sifre-123" }))
            .send()
            .await
            .unwrap();
        assert_eq!(c.status(), 200);
        assert!(kapandi(&mut akis_b).await, "diğer oturumun akışı açık kaldı");
        assert!(
            alarm_aliyor(&durum, &mut akis_a).await,
            "şifreyi değiştiren oturumun akışı kapandı"
        );
    }

    #[tokio::test]
    async fn suresi_dolan_oturumun_akisi_kapanir() {
        let (adres, durum, sifre) = sunucu("sure").await;
        // Yavaş makinede 1 sn'lik oturum akış açılmadan dolabiliyor (401, Windows CI): daha uzun ömürle yeniden dene.
        for sn in [1, 5, 20] {
            durum_suresi(&durum, Duration::from_secs(sn));
            let a = giris_yap(&adres, &sifre).await;
            let mut akis = istemci()
                .get(format!("{adres}/api/canli"))
                .header(header::COOKIE, &a)
                .send()
                .await
                .unwrap();
            if akis.status() == 401 {
                continue;
            }
            assert_eq!(akis.status(), 200);
            let sinir = Duration::from_secs(sn + 3);
            assert!(
                kapandi_icinde(&mut akis, sinir).await,
                "süresi dolan oturumun akışı açık kaldı"
            );
            return;
        }
        panic!("oturum 20 sn ömürle bile akış açılmadan doldu");
    }

    fn durum_suresi(d: &PanelDurumu, sure: Duration) {
        d.giris.oturum_suresi_ayarla(sure);
    }

    async fn denetim_al(adres: &str, cerez: &str) -> serde_json::Value {
        istemci()
            .get(format!("{adres}/api/denetim"))
            .header(header::COOKIE, cerez)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap()
    }

    /// Arka plan doğrulamasının ilk sonucunu bekler.
    async fn ilk_denetim(adres: &str, cerez: &str) -> serde_json::Value {
        for _ in 0..300 {
            let d = denetim_al(adres, cerez).await;
            if !d["sonuc"].is_null() {
                return d;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("arka plan doğrulaması sonuç üretmedi");
    }

    #[tokio::test]
    async fn denetim_zincir_ve_capayi_ayri_gosterir_capa_yoksa_saglam_demez() {
        let (adres, durum, sifre) = sunucu("denetim").await;
        drop(OlayDeposu::ac(&durum.db_yolu).unwrap());
        durum.denetim.tetikle();
        let a = giris_yap(&adres, &sifre).await;
        let d = ilk_denetim(&adres, &a).await;
        // İlk sonuç veritabanı oluşmadan alınmış olabilir: tetiklenen doğrulamayı bekle.
        let mut d = d;
        for _ in 0..300 {
            if d["sonuc"]["zincir"]["durum"] == "saglam" {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
            d = denetim_al(&adres, &a).await;
        }
        assert_eq!(d["sonuc"]["zincir"]["durum"], "saglam", "{d}");
        assert_eq!(d["sonuc"]["capa"]["durum"], "yok", "{d}");
        assert!(d["sonuc"]["zaman"].is_string());
    }

    #[tokio::test]
    async fn eszamanli_denetim_istekleri_dogrulama_calistirmaz_tetik_tek_calisir() {
        let (adres, durum, sifre) = sunucu("denetim-eszamanli").await;
        let a = giris_yap(&adres, &sifre).await;
        ilk_denetim(&adres, &a).await;
        while durum.denetim.dogrulaniyor() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let once = durum.denetim.calisma_sayisi.load(Ordering::SeqCst);
        // 10 eşzamanlı okuma: önbellekten, doğrulama yok.
        let okumalar: Vec<_> = (0..10)
            .map(|_| {
                let (adres, a) = (adres.clone(), a.clone());
                tokio::spawn(async move { denetim_al(&adres, &a).await })
            })
            .collect();
        for o in okumalar {
            o.await.unwrap();
        }
        assert_eq!(durum.denetim.calisma_sayisi.load(Ordering::SeqCst), once);
        // 10 eşzamanlı "şimdi doğrula": en çok bir doğrulama.
        let tetikler: Vec<_> = (0..10)
            .map(|_| {
                let (adres, a) = (adres.clone(), a.clone());
                tokio::spawn(async move {
                    let c = istemci()
                        .post(format!("{adres}/api/denetim/dogrula"))
                        .header(ISTEK_BASLIGI, "1")
                        .header(header::COOKIE, a)
                        .send()
                        .await
                        .unwrap();
                    assert_eq!(c.status(), 202);
                    c.json::<serde_json::Value>().await.unwrap()["tetiklendi"] == true
                })
            })
            .collect();
        let mut kabul = 0u64;
        for t in tetikler {
            if t.await.unwrap() {
                kabul += 1;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        while durum.denetim.dogrulaniyor() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        // Yığılma yok: her doğrulama kabul edilmiş bir tetiklemeye karşılık gelir; doğrulama sürerken gelenler
        // yok sayılır. (Sıkı "10 tetik = 1 doğrulama" yavaş doğrulayıcıyla denetim.rs testinde.)
        let sonra = durum.denetim.calisma_sayisi.load(Ordering::SeqCst);
        assert!(kabul >= 1, "hiç tetik kabul edilmedi");
        assert_eq!(sonra - once, kabul);
    }

    #[tokio::test]
    async fn zincirler_girissiz_401_girisle_zincir_doner() {
        let (adres, durum, sifre) = sunucu("zincirler").await;
        let depo = OlayDeposu::ac(&durum.db_yolu).unwrap();
        let z = |dk: i64| {
            DateTime::parse_from_rfc3339("2026-11-29T10:00:00+03:00").unwrap() + chrono::TimeDelta::minutes(dk)
        };
        for (tur, dk) in [("tarama", 0), ("sql_injection", 10), ("brute_force", 20)] {
            depo.kaydet(&crate::detectors::Alarm {
                tur,
                ip: String::from("203.0.113.50"),
                zaman: z(dk),
                aciklama: format!("{tur} örneği"),
                ek: crate::detectors::AlarmEki::default(),
                kanit: Vec::new(),
            })
            .unwrap();
        }
        drop(depo);

        let c = istemci().get(format!("{adres}/api/zincirler")).send().await.unwrap();
        assert_eq!(c.status(), 401);

        let cerez = giris_yap(&adres, &sifre).await;
        let r: serde_json::Value = istemci()
            .get(format!("{adres}/api/zincirler"))
            .header(header::COOKIE, &cerez)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(r["degerlendirilen"], 3);
        let zincirler = r["zincirler"].as_array().unwrap();
        assert_eq!(zincirler.len(), 1);
        assert_eq!(zincirler[0]["kaynak"], "203.0.113.50");
        assert_eq!(zincirler[0]["ilerleyen"], true);
        assert_eq!(
            zincirler[0]["asamalar"],
            json!(["kesif", "ilk_erisim", "kimlik_erisimi"])
        );
        assert_eq!(zincirler[0]["adimlar"][0]["id"], 1);
        assert!(zincirler[0].get("girdi_sirasi").is_none());
    }

    /// Değiştirici istek; durum kodu ve JSON gövdesi.
    async fn gonder(
        adres: &str,
        cerez: &str,
        metot: &str,
        yol: &str,
        govde: serde_json::Value,
    ) -> (u16, serde_json::Value) {
        let c = istemci()
            .request(metot.parse().unwrap(), format!("{adres}{yol}"))
            .header(ISTEK_BASLIGI, "1")
            .header(header::COOKIE, cerez)
            .json(&govde)
            .send()
            .await
            .unwrap();
        (c.status().as_u16(), c.json().await.unwrap_or_default())
    }

    /// 8.14 kabulü: analist ayar, kural ve kullanıcı uçlarında 403 alır (etkisi de olmaz); yönetici 200.
    #[tokio::test]
    async fn analist_403_yonetici_200() {
        let (adres, durum, sifre) = sunucu("rol").await;
        let ali = durum
            .giris
            .kullanici_ekle("ali", Rol::Analist, || Ok(()))
            .await
            .unwrap();
        let analist = giris_yap_ad(&adres, "ali", &ali).await;
        let yonetici = giris_yap(&adres, &sifre).await;
        let mut yeni = Ayarlar::default();
        yeni.brute_force.esik += 7;
        let yeni = serde_json::to_value(&yeni).unwrap();

        for (metot, yol, govde) in [
            ("PUT", "/api/ayarlar", yeni.clone()),
            ("POST", "/api/telegram/test", json!({ "chat_id": "1" })),
            ("POST", "/api/telegram/sohbetler", json!({})),
            ("GET", "/api/kullanicilar", json!({})),
            ("POST", "/api/kullanicilar", json!({ "ad": "veli", "rol": "yonetici" })),
            ("POST", "/api/kullanicilar/ali/rol", json!({ "rol": "yonetici" })),
            ("POST", "/api/kullanicilar/ayse/sifre-sifirla", json!({})),
            ("DELETE", "/api/kullanicilar/ayse", json!({})),
        ] {
            let (kod, _) = gonder(&adres, &analist, metot, yol, govde).await;
            assert_eq!(kod, 403, "{metot} {yol}");
        }
        assert_eq!(*durum.ayarlar.borrow(), Ayarlar::default(), "reddedilen ayar uygulandı");
        assert!(!durum.ayarlar_yolu.exists(), "reddedilen ayar yazıldı");
        assert_eq!(durum.giris.listele().len(), 2);

        assert_eq!(gonder(&adres, &yonetici, "PUT", "/api/ayarlar", yeni).await.0, 200);
        assert_eq!(
            durum.ayarlar.borrow().brute_force.esik,
            Ayarlar::default().brute_force.esik + 7
        );
        // Analistin kendi işi açık: alarm durumu (alarm yok: 404, 403 değil) ve okuma uçları.
        let (kod, _) = gonder(
            &adres,
            &analist,
            "POST",
            "/api/alarmlar/1/durum",
            json!({ "durum": "incelendi" }),
        )
        .await;
        assert_eq!(kod, 404);
        let (kod, ben) = gonder(&adres, &analist, "GET", "/api/ben", json!({})).await;
        assert_eq!((kod, ben), (200, json!({ "ad": "ali", "rol": "analist" })));
    }

    /// 8.15 kabulü: reddedilen ve kabul edilen istekler doğru kullanıcıyla denetim kaydında; şifre ve ham giriş
    /// adı kayda girmez; kurcalama `--dogrula`da görünür.
    #[tokio::test]
    async fn eylemler_denetim_kaydinda() {
        let (adres, durum, sifre) = sunucu("eylem").await;
        let yonetici = giris_yap(&adres, &sifre).await;
        let (_, c) = gonder(
            &adres,
            &yonetici,
            "POST",
            "/api/kullanicilar",
            json!({ "ad": "ali", "rol": "analist" }),
        )
        .await;
        let ali = c["sifre"].as_str().unwrap().to_string();
        let analist = giris_yap_ad(&adres, "ali", &ali).await;
        for (ad, s) in [("Ali", "yanlis-sifre-1"), ("sifremi-buraya-yazdim", "yanlis-sifre-2")] {
            let (kod, _) = gonder(&adres, "", "POST", "/api/giris", json!({ "kullanici": ad, "sifre": s })).await;
            assert_eq!(kod, 401);
        }
        let mut yeni = Ayarlar::default();
        yeni.brute_force.esik = 12;
        let yeni = serde_json::to_value(&yeni).unwrap();
        assert_eq!(
            gonder(&adres, &analist, "PUT", "/api/ayarlar", yeni.clone()).await.0,
            403
        );
        assert_eq!(gonder(&adres, &analist, "GET", "/api/eylemler", json!({})).await.0, 403);
        assert_eq!(gonder(&adres, &yonetici, "PUT", "/api/ayarlar", yeni).await.0, 200);
        let (kod, _) = gonder(&adres, &yonetici, "DELETE", "/api/kullanicilar/ayse", json!({})).await;
        assert_eq!(kod, 400);
        cikis(&adres, &analist).await;

        let (_, l) = gonder(&adres, &yonetici, "GET", "/api/eylemler", json!({})).await;
        let ozet: Vec<String> = l
            .as_array()
            .unwrap()
            .iter()
            .rev()
            .map(|e| {
                let a = |ad: &str| e[ad].as_str().unwrap().to_string();
                format!(
                    "{} {} {} {} {}",
                    a("kullanici"),
                    a("rol"),
                    a("eylem"),
                    a("nesne"),
                    a("sonuc")
                )
            })
            .collect();
        assert_eq!(
            ozet,
            [
                "ayse yonetici giris panel basarili",
                "ayse yonetici kullanici_ekle ali istendi",
                "ayse yonetici kullanici_ekle ali basarili",
                "ali analist giris panel basarili",
                "ali - giris panel basarisiz",
                "(bilinmeyen) - giris panel basarisiz",
                "ali analist yetki_reddi PUT /api/ayarlar reddedildi",
                "ali analist yetki_reddi GET /api/eylemler reddedildi",
                "ayse yonetici ayar_degistir ayarlar istendi",
                "ayse yonetici ayar_degistir ayarlar basarili",
                "ayse yonetici kullanici_sil ayse basarisiz",
                "ali analist cikis panel basarili",
            ]
        );
        let metin = l.to_string();
        assert!(metin.contains("brute_force.esik: 5 → 12"), "{metin}");
        for sir in [&sifre, &ali, "yanlis-sifre", "sifremi-buraya"] {
            assert!(!metin.contains(sir), "denetim kaydında sır: {metin}");
        }

        let capa = durum.db_yolu.with_extension("capa");
        assert_eq!(denetim::denetle(&durum.db_yolu, &capa).cikis_kodu(), 0);
        rusqlite::Connection::open(&durum.db_yolu)
            .unwrap()
            .execute_batch("DROP TRIGGER eylemler_degistirilemez; UPDATE eylemler SET kullanici = 'veli' WHERE id = 8;")
            .unwrap();
        let s = denetim::denetle(&durum.db_yolu, &capa);
        assert_eq!((s.eylem.durum, s.eylem.ilk_bozuk_id), ("bozuk", Some(8)));
        assert_eq!((s.zincir.durum, s.cikis_kodu()), ("saglam", 1));
    }

    /// Denetim kaydı yazılamıyorsa ayar ve kullanıcı değişikliği yapılmaz.
    #[tokio::test]
    async fn kayit_yazilamazsa_degisiklik_yok() {
        let (adres, durum, sifre) = sunucu("eylem-yok").await;
        let yonetici = giris_yap(&adres, &sifre).await;
        rusqlite::Connection::open(&durum.db_yolu)
            .unwrap()
            .execute_batch("CREATE TRIGGER dolu BEFORE INSERT ON eylemler BEGIN SELECT RAISE(ABORT, 'disk dolu'); END;")
            .unwrap();
        let mut yeni = Ayarlar::default();
        yeni.brute_force.esik = 12;
        let yeni = serde_json::to_value(&yeni).unwrap();
        assert_eq!(gonder(&adres, &yonetici, "PUT", "/api/ayarlar", yeni).await.0, 500);
        assert!(!durum.ayarlar_yolu.exists());
        assert_eq!(*durum.ayarlar.borrow(), Ayarlar::default());
        let g = json!({ "ad": "ali", "rol": "analist" });
        assert_eq!(gonder(&adres, &yonetici, "POST", "/api/kullanicilar", g).await.0, 400);
        assert_eq!(durum.giris.listele().len(), 1);
    }

    /// Ayar değişikliğinin denetim kaydındaki sonuçları, eskiden yeniye; zincir sağlam olmalı.
    fn ayar_eylemleri(durum: &PanelDurumu) -> Vec<String> {
        let capa = durum.db_yolu.with_extension("capa");
        assert_eq!(denetim::denetle(&durum.db_yolu, &capa).eylem.durum, "saglam");
        let b = rusqlite::Connection::open(&durum.db_yolu).unwrap();
        let mut s = b
            .prepare("SELECT sonuc FROM eylemler WHERE eylem = 'ayar_degistir' ORDER BY id")
            .unwrap();
        let sonuclar = s.query_map([], |r| r.get(0)).unwrap();
        sonuclar.map(Result::unwrap).collect()
    }

    fn esik_ayari(esik: usize) -> serde_json::Value {
        let mut a = Ayarlar::default();
        a.brute_force.esik = esik;
        serde_json::to_value(&a).unwrap()
    }

    /// 8F.7: dosya yazılamazsa kayıtta hiçbir an "basarili" görünmez, çalışan ayar da değişmez.
    #[tokio::test]
    async fn ayar_dosyasi_yazilamazsa_basarili_gorunmez() {
        let (adres, durum, sifre) = sunucu("ayar-dosya").await;
        let yonetici = giris_yap(&adres, &sifre).await;
        std::fs::create_dir(&durum.ayarlar_yolu).unwrap();
        let (kod, _) = gonder(&adres, &yonetici, "PUT", "/api/ayarlar", esik_ayari(12)).await;
        assert_eq!(kod, 500);
        assert_eq!(ayar_eylemleri(&durum), ["istendi", "basarisiz"]);
        assert_eq!(*durum.ayarlar.borrow(), Ayarlar::default());
    }

    /// 8F.7: ayar yazıldıktan sonra sonuç kaydedilemezse iz olarak istek kalır ve kullanıcı uyarılır.
    #[tokio::test]
    async fn ayar_sonucu_yazilamazsa_istek_kalir() {
        let (adres, durum, sifre) = sunucu("ayar-sonuc").await;
        let yonetici = giris_yap(&adres, &sifre).await;
        rusqlite::Connection::open(&durum.db_yolu)
            .unwrap()
            .execute_batch(
                "CREATE TRIGGER dolu BEFORE INSERT ON eylemler WHEN NEW.sonuc = 'basarili'
                 BEGIN SELECT RAISE(ABORT, 'disk dolu'); END;",
            )
            .unwrap();
        let (kod, cevap) = gonder(&adres, &yonetici, "PUT", "/api/ayarlar", esik_ayari(12)).await;
        assert_eq!(kod, 200, "{cevap}");
        assert!(
            cevap["uyarilar"].to_string().contains("denetim kaydına yazılamadı"),
            "{cevap}"
        );
        assert_eq!(ayar_eylemleri(&durum), ["istendi"]);
        assert_eq!(durum.ayarlar.borrow().brute_force.esik, 12);
        assert!(durum.ayarlar_yolu.is_file());
    }

    fn kullanici_eylemleri(durum: &PanelDurumu) -> Vec<String> {
        let b = rusqlite::Connection::open(&durum.db_yolu).unwrap();
        let mut s = b
            .prepare("SELECT eylem || ' ' || sonuc FROM eylemler WHERE eylem <> 'giris' ORDER BY id")
            .unwrap();
        let l = s.query_map([], |r| r.get(0)).unwrap();
        l.map(Result::unwrap).collect()
    }

    /// Kullanıcı dosyası yazılamazsa kayıtta hiçbir an "basarili" görünmez (8F.7'nin kullanıcı karşılığı).
    #[tokio::test]
    async fn kullanici_dosyasi_yazilamazsa_basarili_gorunmez() {
        let (adres, durum, sifre) = sunucu("kullanici-dosya").await;
        let yonetici = giris_yap(&adres, &sifre).await;
        // Geçici dosyanın yerinde bir klasör var: okuma çalışır, yazma çalışmaz.
        std::fs::create_dir(durum.db_yolu.with_file_name("panel-kullanicilar.json.tmp")).unwrap();
        let g = json!({ "ad": "ali", "rol": "analist" });
        assert_eq!(gonder(&adres, &yonetici, "POST", "/api/kullanicilar", g).await.0, 400);
        assert_eq!(
            kullanici_eylemleri(&durum),
            ["kullanici_ekle istendi", "kullanici_ekle basarisiz"]
        );
        assert_eq!(durum.giris.listele().len(), 1);
    }

    /// Değişiklik yapıldı ama sonucu kaydedilemedi: iz olarak istek kalır, kullanıcı uyarılır, şifre yine döner.
    #[tokio::test]
    async fn kullanici_sonucu_yazilamazsa_istek_kalir() {
        let (adres, durum, sifre) = sunucu("kullanici-sonuc").await;
        let yonetici = giris_yap(&adres, &sifre).await;
        rusqlite::Connection::open(&durum.db_yolu)
            .unwrap()
            .execute_batch(
                "CREATE TRIGGER dolu BEFORE INSERT ON eylemler WHEN NEW.sonuc = 'basarili'
                 BEGIN SELECT RAISE(ABORT, 'disk dolu'); END;",
            )
            .unwrap();
        let g = json!({ "ad": "ali", "rol": "analist" });
        let (kod, c) = gonder(&adres, &yonetici, "POST", "/api/kullanicilar", g).await;
        assert_eq!(kod, 200, "{c}");
        assert!(c["sifre"].is_string());
        assert!(
            c["uyari"].to_string().contains("denetim kaydına yazılamadı"),
            "uyarı yok"
        );
        assert_eq!(kullanici_eylemleri(&durum), ["kullanici_ekle istendi"]);
        assert_eq!(durum.giris.listele().len(), 2);
    }

    /// Listede olmayan değiştirici uç (ileride eklenip unutulan dahil) yönetici ister.
    #[test]
    fn varsayilan_yetki_ret() {
        for yol in ["/api/yeni-uc", "/api/ayarlar", "/api/alarmlar/1/sil", "/api/sifre/x"] {
            assert_eq!(gereken_rol(&Method::POST, yol), Rol::Yonetici, "{yol}");
        }
        assert_eq!(gereken_rol(&Method::POST, "/api/alarmlar/1/durum"), Rol::Analist);
        assert_eq!(gereken_rol(&Method::GET, "/api/alarmlar"), Rol::Analist);
    }

    /// 8.14 kabulü: silinen ya da rolü düşen kullanıcının oturumu VE akışı kapanır; diğerleri etkilenmez.
    #[tokio::test]
    async fn silinen_ve_rolu_dusen_kullanicinin_akisi_kapanir() {
        let (adres, durum, sifre) = sunucu("rol-akis").await;
        let yonetici = giris_yap(&adres, &sifre).await;
        let mut akis_y = akis_ac(&adres, &yonetici).await;
        let (kod, c) = gonder(
            &adres,
            &yonetici,
            "POST",
            "/api/kullanicilar",
            json!({ "ad": "ali", "rol": "yonetici" }),
        )
        .await;
        assert_eq!(kod, 200);
        let ali = c["sifre"].as_str().unwrap().to_string();

        for (metot, yol, govde) in [
            ("POST", "/api/kullanicilar/ali/rol", json!({ "rol": "analist" })),
            ("DELETE", "/api/kullanicilar/ali", json!({})),
        ] {
            let cerez = giris_yap_ad(&adres, "ali", &ali).await;
            let mut akis = akis_ac(&adres, &cerez).await;
            assert_eq!(gonder(&adres, &yonetici, metot, yol, govde).await.0, 200);
            assert!(kapandi(&mut akis).await, "{metot} {yol}: akış açık kaldı");
            assert_eq!(gonder(&adres, &cerez, "GET", "/api/durum", json!({})).await.0, 401);
        }
        // Son yönetici kendini silemez; oturumu ve akışı sürer.
        let (kod, _) = gonder(&adres, &yonetici, "DELETE", "/api/kullanicilar/ayse", json!({})).await;
        assert_eq!(kod, 400);
        assert!(alarm_aliyor(&durum, &mut akis_y).await);
    }

    /// 8.17: iki analist aynı alarmı aynı anda isterse biri 200, diğeri 409 alır; kayıt kazananın adına.
    #[tokio::test]
    async fn alarm_ustlenme_yarisi() {
        let (adres, durum, sifre) = sunucu("ustlen").await;
        let ali = durum
            .giris
            .kullanici_ekle("ali", Rol::Analist, || Ok(()))
            .await
            .unwrap();
        let a = giris_yap_ad(&adres, "ali", &ali).await;
        let y = giris_yap(&adres, &sifre).await;
        let (yol, bos) = ("/api/alarmlar/1/ustlen", json!({}));
        assert_eq!(gonder(&adres, &a, "POST", yol, bos.clone()).await.0, 404);
        let alarm = crate::detectors::Alarm {
            tur: "xss",
            ip: String::from("203.0.113.5"),
            zaman: Local::now().fixed_offset(),
            aciklama: String::from("deneme"),
            kanit: Vec::new(),
            ek: crate::detectors::AlarmEki::default(),
        };
        OlayDeposu::ac(&durum.db_yolu).unwrap().kaydet(&alarm).unwrap();
        let (r1, r2) = tokio::join!(
            gonder(&adres, &a, "POST", yol, bos.clone()),
            gonder(&adres, &y, "POST", yol, bos.clone())
        );
        let kazanan = match (r1.0, r2.0) {
            (200, 409) => "ali",
            (409, 200) => "ayse",
            baska => panic!("{baska:?}"),
        };
        let (_, l) = gonder(&adres, &a, "GET", "/api/alarmlar?durum=yeni", bos.clone()).await;
        assert_eq!(l[0]["ustlenen"], kazanan);
        let (_, e) = gonder(&adres, &y, "GET", "/api/eylemler", bos).await;
        assert_eq!(
            (
                e[0]["eylem"].as_str(),
                e[0]["kullanici"].as_str(),
                e[0]["nesne"].as_str()
            ),
            (Some("alarm_ustlen"), Some(kazanan), Some("alarm:1"))
        );
    }

    /// 8.18 uçları: analist vaka açar, üstlenir, not yazar; ikinci kişi devralıp gerekçeyle kapatır. Olmayan
    /// kullanıcıya atama ve gerekçesiz kapatma reddedilir; zincir raporu alarmın vakasını söyler.
    #[tokio::test]
    async fn vaka_uclari() {
        let (adres, durum, sifre) = sunucu("vaka").await;
        let ali = durum
            .giris
            .kullanici_ekle("ali", Rol::Analist, || Ok(()))
            .await
            .unwrap();
        let a = giris_yap_ad(&adres, "ali", &ali).await;
        let y = giris_yap(&adres, &sifre).await;
        let depo = OlayDeposu::ac(&durum.db_yolu).unwrap();
        for tur in ["tarama", "sql_injection"] {
            depo.kaydet(&crate::detectors::Alarm {
                tur,
                ip: String::from("203.0.113.5"),
                zaman: Local::now().fixed_offset(),
                aciklama: String::from("deneme"),
                kanit: Vec::new(),
                ek: crate::detectors::AlarmEki::default(),
            })
            .unwrap();
        }
        let (kod, v) = gonder(
            &adres,
            &a,
            "POST",
            "/api/vakalar",
            json!({ "baslik": "x", "alarmlar": [1] }),
        )
        .await;
        assert_eq!((kod, &v["id"]), (200, &json!(1)));
        let (_, z) = gonder(&adres, &a, "GET", "/api/zincirler", json!({})).await;
        assert_eq!(z["zincirler"].as_array().unwrap().len(), 1);
        assert_eq!(z["alarm_vakalari"], json!({ "1": 1 }));
        for (cerez, yol, govde, beklenen) in [
            (&a, "ata", json!({ "kime": "yok", "beklenen": null }), 400),
            (&a, "ata", json!({ "kime": "ali", "beklenen": null }), 200),
            (&y, "ata", json!({ "kime": "ayse", "beklenen": null }), 409),
            (&a, "not", json!({ "metin": "bak" }), 200),
            (&a, "alarmlar", json!({ "alarmlar": [2] }), 200),
            (&y, "ata", json!({ "kime": "ayse", "beklenen": "ali" }), 200),
            (&a, "kapat", json!({ "sonuc": "cozuldu", "gerekce": "ben" }), 409),
            (&y, "kapat", json!({ "sonuc": "cozuldu" }), 400),
            (&y, "kapat", json!({ "sonuc": "cozuldu", "gerekce": "engellendi" }), 200),
        ] {
            let (kod, c) = gonder(&adres, cerez, "POST", &format!("/api/vakalar/1/{yol}"), govde).await;
            assert_eq!(kod, beklenen, "{yol}: {c}");
        }
        let (_, v) = gonder(&adres, &a, "GET", "/api/vakalar/1", json!({})).await;
        assert_eq!(v["vaka"]["durum"], "cozuldu");
        let son = v["gecmis"].as_array().unwrap().last().unwrap();
        assert_eq!((&son["kullanici"], &son["not"]), (&json!("ayse"), &json!("engellendi")));
        let (_, l) = gonder(&adres, &a, "GET", "/api/alarmlar?durum=incelendi", json!({})).await;
        assert_eq!((l.as_array().unwrap().len(), &l[0]["vaka"]), (2, &json!(1)));
        assert_eq!(
            gonder(&adres, &a, "GET", "/api/ekip", json!({})).await.1,
            json!(["ayse", "ali"])
        );
    }

    /// 8.19: sessiz ve okunamayan kaynak API'de ayrı durumlar, iki zaman ayrı; ham deponun boyutu ve gerçekte
    /// tuttuğu gün. Depo dosyası yoksa "okunamadi" (boş depo gibi görünmez).
    #[tokio::test]
    async fn kaynak_sagligi_ve_ham_depo_uclari() {
        let (adres, durum, sifre) = sunucu("saglik").await;
        let c = giris_yap(&adres, &sifre).await;
        let z = |dk: i64| Local::now().fixed_offset() - chrono::TimeDelta::minutes(dk);
        let s = &durum.calisma.saglik;
        s.kaydet_zamanli("a-sessiz", Some(chrono::TimeDelta::minutes(10)), z(60));
        s.olay_zamanli("a-sessiz", z(30));
        s.erisim_tamam_zamanli("a-sessiz", z(0));
        s.kaydet_zamanli("b-bozuk", Some(chrono::TimeDelta::minutes(10)), z(60));
        s.hata_zamanli("b-bozuk", "PermissionDenied", z(1));
        let (_, d) = gonder(&adres, &c, "GET", "/api/durum", json!({})).await;
        let k = &d["kaynak_sagligi"];
        assert_eq!(
            (&k[0]["durum"], &k[1]["durum"]),
            (&json!("sessiz"), &json!("okunamıyor"))
        );
        assert!(k[0]["son_olay"].as_str().unwrap() < k[0]["son_okuma"].as_str().unwrap());
        assert_eq!(k[1]["son_hata"], "PermissionDenied");
        assert_eq!(k[1]["son_okuma"], json!(null));

        let (kod, h) = gonder(&adres, &c, "GET", "/api/ham-depo", json!({})).await;
        assert_eq!((kod, &h["durum"]), (200, &json!("okunamadi")));
        let yol = crate::ham_depo::varsayilan_yol(&durum.db_yolu, "");
        let kayit = |gun: i64, no: u64| {
            let l = crate::parser::LogKaydi {
                ip: String::from("203.0.113.1"),
                zaman: z(gun * 1440),
                metot: String::from("GET"),
                yol: String::from("/"),
                durum: 200,
                user_agent: String::from("x"),
                oturum: None,
            };
            crate::olay_kaydi::OlayKaydi::logdan(l, "erisim_logu", "site", &crate::olay_kaydi::Konum::satir(no))
                .saklanacak(&[])
        };
        crate::ham_depo::HamDepo::ac(&yol)
            .unwrap()
            .yaz(&[kayit(5, 1), kayit(0, 2)])
            .unwrap();
        let (_, h) = gonder(&adres, &c, "GET", "/api/ham-depo", json!({})).await;
        assert_eq!(h["durum"], "acik");
        assert_eq!((&h["depo"]["kayit"], &h["depo"]["kalan_gun"]), (&json!(2), &json!(6)));
        assert!(h["depo"]["boyut_bayt"].as_u64().unwrap() > 0);
        assert_eq!((&h["saklama_gun"], &h["kota_mb"]), (&json!(30), &json!(2048)));
    }

    /// 8.19b: aralıksız, ters ya da çok geniş istek reddedilir; sonuç maskeli; aynı anda en çok iki arama.
    #[tokio::test]
    async fn olay_aramasi_ucu() {
        let (adres, durum, sifre) = sunucu("arama").await;
        let ham_yolu = crate::ham_depo::varsayilan_yol(&durum.db_yolu, "");
        let mut i = crate::isleyici::Isleyici::new(&Ayarlar::default(), Vec::new());
        i.ham_depo_bagla(
            crate::ham_depo::HamDepo::ac(&ham_yolu).unwrap(),
            &Ayarlar::default().ham_depo,
        );
        for (n, ip) in ["203.0.113.9", "203.0.113.10"].iter().enumerate() {
            let s = format!("{ip} - - [30/Nov/2026:10:00:01 +0300] \"GET /ara?ref=k9x2 HTTP/1.1\" 200 10 \"-\" \"x\"");
            i.satir_isle_konumlu(&s, &crate::olay_kaydi::Konum::satir(n as u64));
        }
        drop(i);
        let c = giris_yap(&adres, &sifre).await;
        let ara = |sorgu: &str| {
            let (adres, c, yol) = (adres.clone(), c.clone(), format!("/api/olaylar?{sorgu}"));
            async move { gonder(&adres, &c, "GET", &yol, json!({})).await }
        };
        for (sorgu, neden) in [
            ("ip=203.0.113.9", "zaman aralığı"),
            ("bas=2026-11-30T00:00:00Z", "zaman aralığı"),
            ("bas=dun&bitis=bugun", "zaman aralığı"),
            ("bas=2026-12-01T00:00:00Z&bitis=2026-11-30T00:00:00Z", "önce olamaz"),
            ("bas=2026-10-30T00:00:00Z&bitis=2026-11-30T00:00:01Z", "en çok 31 gün"),
        ] {
            let (kod, r) = ara(sorgu).await;
            assert_eq!(kod, 400, "{sorgu}");
            assert!(r.to_string().contains(neden), "{sorgu}: {r}");
        }
        let gun = "bas=2026-11-30T00:00:00Z&bitis=2026-12-01T00:00:00Z";
        let (kod, r) = ara(&format!("{gun}&ip=203.0.113.9&eylem=http_istek&kullanici=")).await;
        assert_eq!(
            (kod, r["olaylar"].as_array().unwrap().len(), &r["kesildi"]),
            (200, 1, &json!(false))
        );
        assert_eq!(r["olaylar"][0]["kaynak_ip"], "203.0.113.9");
        assert!(!r.to_string().contains("k9x2"), "{r}");
        let _izinler = durum
            .arama_izni
            .clone()
            .try_acquire_many_owned(ARAMA_ES_ZAMANLI as u32)
            .unwrap();
        assert_eq!(ara(gun).await.0, 429);
    }

    /// Alarm türü listesi tek: seviye tablosundaki her tür ayarlarda ve paneldeki seçim listesinde var.
    /// (8B'de eklenen türler unutulmuş, panelde ve Telegram filtresinde seçilemiyordu.)
    #[test]
    fn alarm_turleri_her_yerde_ayni() {
        let ortak = MODULLER.iter().find(|(m, _)| *m == "ortak.js").unwrap().1;
        let satir = ortak
            .lines()
            .find(|s| s.starts_with("export const ALARM_TURLERI"))
            .unwrap();
        let js: Vec<&str> = satir.split('"').skip(1).step_by(2).collect();
        assert_eq!(js, crate::ayarlar::ALARM_TURLERI);
        let isleyici = include_str!("isleyici.rs");
        let tablo = isleyici
            .split("fn tur_tablosu")
            .nth(1)
            .unwrap()
            .split("_ =>")
            .next()
            .unwrap();
        for tur in tablo
            .lines()
            .filter_map(|s| s.trim().strip_prefix('"')?.split('"').next())
        {
            assert!(js.contains(&tur), "{tur} seçim listesinde yok");
        }
    }

    /// 8.16: modüllerin birbirinden istediği her dosya gömülü listede; sayfa giriş modülünü yüklüyor; listede
    /// olmayan ad 404. (Eksik modül tarayıcıda boş sayfa demek, derleme bunu yakalamaz.)
    #[tokio::test]
    async fn panel_modulleri_eksiksiz() {
        let (adres, _, sifre) = sunucu("moduller").await;
        let cerez = giris_yap(&adres, &sifre).await;
        assert!(HTML.contains(r#"<script type="module" src="/js/ana.js">"#));
        for (ad, icerik) in MODULLER {
            for satir in icerik.lines().filter(|s| s.starts_with("import ")) {
                let hedef = satir.split("\"./").nth(1).and_then(|s| s.strip_suffix("\";"));
                let hedef = hedef.unwrap_or_else(|| panic!("{ad}: {satir}"));
                assert!(MODULLER.iter().any(|(m, _)| *m == hedef), "{ad}: {hedef} gömülü değil");
            }
            let c = istemci().get(format!("{adres}/js/{ad}")).header(header::COOKIE, &cerez);
            let c = c.send().await.unwrap();
            assert_eq!(c.status(), 200, "{ad}");
            assert!(c.headers()[header::CONTENT_TYPE]
                .to_str()
                .unwrap()
                .starts_with("text/javascript"));
        }
        assert_eq!(gonder(&adres, &cerez, "GET", "/js/yok.js", json!({})).await.0, 404);
    }

    /// Saldırganın metni HTML olarak işlenmesin: hiçbir betik HTML yazan arayüzleri kullanmaz.
    #[test]
    fn panel_betikleri_html_yazmaz() {
        for (ad, icerik) in MODULLER.iter().chain(&[("giris.js", GIRIS_JS)]) {
            let kod: String = icerik.lines().filter(|s| !s.trim_start().starts_with("//")).collect();
            for yasak in [
                "innerHTML",
                "outerHTML",
                "insertAdjacentHTML",
                "document.write",
                "eval(",
            ] {
                assert!(!kod.contains(yasak), "{ad}: {yasak}");
            }
        }
    }

    /// 8.7 ilk teslim: alarmdan dayanak olaylara panel API'siyle ulaşılır; girişsiz 401; gösterim maskeli.
    #[tokio::test]
    async fn alarm_ayrintisi_dayanak_olaylari_doner() {
        let (adres, durum, sifre) = sunucu("ayrinti").await;
        let ham_yolu = crate::ham_depo::varsayilan_yol(&durum.db_yolu, "");
        {
            let depo = OlayDeposu::ac(&durum.db_yolu).unwrap();
            let mut i = crate::isleyici::Isleyici::new(&Ayarlar::default(), vec![Box::new(depo)]);
            i.ham_depo_bagla(
                crate::ham_depo::HamDepo::ac(&ham_yolu).unwrap(),
                &Ayarlar::default().ham_depo,
            );
            let s = "203.0.113.9 - - [30/Nov/2026:10:00:01 +0300] \"GET /ara?q=%27%20or%201%3D1--&ref=k9x2 HTTP/1.1\" 200 10 \"-\" \"x\"";
            i.satir_isle_konumlu(s, &crate::olay_kaydi::Konum::satir(1));
        }
        let c = istemci().get(format!("{adres}/api/alarmlar/1")).send().await.unwrap();
        assert_eq!(c.status(), 401);
        let cerez = giris_yap(&adres, &sifre).await;
        let cevap = istemci()
            .get(format!("{adres}/api/alarmlar/1"))
            .header(header::COOKIE, &cerez)
            .send()
            .await
            .unwrap();
        assert_eq!(cevap.status(), 200);
        let metin = cevap.text().await.unwrap();
        assert!(!metin.contains("k9x2"), "{metin}");
        let r: serde_json::Value = serde_json::from_str(&metin).unwrap();
        assert_eq!(r["alarm"]["tur"], "sql_injection");
        assert_eq!(r["ham_depo"], "acik");
        assert_eq!(r["dayanak"].as_array().unwrap().len(), 1);
        assert_eq!(r["dayanak"][0]["kaynak_ip"], "203.0.113.9");
        let yok = istemci()
            .get(format!("{adres}/api/alarmlar/999"))
            .header(header::COOKIE, &cerez)
            .send()
            .await
            .unwrap();
        assert_eq!(yok.status(), 404);
    }
}
