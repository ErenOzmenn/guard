//! TLS / sertifika denetçisi (Faz 4.2, OSI L6).
//!
//! `--tls-denetle HOST:PORT[,HOST:PORT...]`: her hedefe TLS el sıkışması yapar; sertifikanın bitiş tarihini,
//! konu/yayıncı/SAN bilgisini, adın sertifikaya uyup uymadığını, anlaşılan protokol sürümünü ve şifre
//! takımını raporlar. Gözlemler ortak olay yolundan (`Kaynak` → `Isleyici` → `TlsDedektoru`) geçer; bu,
//! "yeni kaynak eklemek için yalnızca bir `Kaynak` yazmak yeter" tasarımının gerçek örneğidir (Faz 4.1).
//!
//! GÜVENLİK / KAPSAM
//! - YALNIZCA kullanıcının kendi hedefleri için. Program hedef seçmez; verilen adrese bağlanır.
//! - İnceleme için doğrulayıcı **her sertifikayı kabul eder** (süresi dolmuş ya da kendinden imzalı olanı da
//!   görebilmek için). El sıkışma imzaları yine sağlayıcının algoritmalarıyla doğrulanır. Bu bağlantı
//!   üzerinden hiçbir veri gönderilmez/alınmaz; el sıkışmadan sonra kapatılır.
//! - Zayıf şifre takımı tespiti SINIRLI: rustls eski protokolleri (SSL3, TLS 1.0/1.1) ve zayıf takımları hiç
//!   desteklemez. Sunucu yalnızca bunları sunuyorsa el sıkışma başarısız olur ve bu raporlanır; sunucunun
//!   güçlü takımların YANINDA zayıf olanları da sunup sunmadığı bu yöntemle görülemez.
//! - Zincirin güvenilir bir köke bağlanıp bağlanmadığı denetlenmiyor (yalnızca uç sertifika ve ad uyumu).

use crate::detectors::injection::guvenli_ozet;
use crate::detectors::Alarm;
use crate::olay::{Katman, Kaynak, Olay, OlayDedektoru, SahipliOlay};
use chrono::{DateTime, FixedOffset, Local, TimeDelta, TimeZone, Utc};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Bir hedefin TLS gözlemi.
#[derive(Debug, Clone, PartialEq)]
pub struct TlsGozlemi {
    /// "host:port"
    pub hedef: String,
    pub zaman: DateTime<FixedOffset>,
    /// El sıkışma ya da bağlantı hatası (varsa diğer alanlar boş olabilir).
    pub hata: Option<String>,
    pub protokol: Option<String>,
    pub sifre_takimi: Option<String>,
    pub bitis: Option<DateTime<FixedOffset>>,
    pub konu: Option<String>,
    pub yayinci: Option<String>,
    /// Sertifikadaki adlar (DNS ve IP).
    pub adlar: Vec<String>,
    /// Bağlanılan ad sertifikadaki bir ada uyuyor mu.
    pub ad_uyuyor: bool,
}

/// Sertifika bitişinin gözlem anına göre durumu (7.14).
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum BitisDurumu {
    /// Süresi doldu; ne kadar önce.
    Doldu(TimeDelta),
    /// Henüz dolmadı; ne kadar kaldı.
    Kaldi(TimeDelta),
}

impl TlsGozlemi {
    /// Karar bitiş ANI ile gözlem anının doğrudan karşılaştırmasıyla verilir (`bitis <= zaman` → doldu). Gün
    /// sayısı yalnızca gösterimdir: `num_days()` sıfıra doğru kestiği için birkaç saat önce dolan sertifika
    /// "0 gün" görünüp "doluyor" diye tarif ediliyordu.
    pub fn bitis_durumu(&self) -> Option<BitisDurumu> {
        let bitis = self.bitis?;
        Some(if bitis <= self.zaman {
            BitisDurumu::Doldu(self.zaman - bitis)
        } else {
            BitisDurumu::Kaldi(bitis - self.zaman)
        })
    }
}

/// Süre gösterimi: bir günden azsa saat/dakika, değilse gün.
fn sure_metni(sure: TimeDelta) -> String {
    if sure >= TimeDelta::days(1) {
        format!("{} gün", sure.num_days())
    } else if sure >= TimeDelta::hours(1) {
        format!("{} saat", sure.num_hours())
    } else if sure >= TimeDelta::minutes(1) {
        format!("{} dakika", sure.num_minutes())
    } else {
        String::from("1 dakikadan az")
    }
}

/// "host:port" → (host, port). IPv6 köşeli parantezle: "[::1]:443".
pub fn hedef_coz(hedef: &str) -> Result<(String, u16), String> {
    let hedef = hedef.trim();
    let (host, port) = if let Some(kalan) = hedef.strip_prefix('[') {
        let (h, p) = kalan
            .split_once("]:")
            .ok_or_else(|| format!("geçersiz hedef: {hedef} ([ipv6]:port)"))?;
        (h, p)
    } else {
        hedef
            .rsplit_once(':')
            .ok_or_else(|| format!("geçersiz hedef: {hedef} (host:port)"))?
    };
    let port: u16 = port.parse().map_err(|_| format!("geçersiz port: {hedef}"))?;
    if host.is_empty()
        || host.len() > 253
        || !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':'))
    {
        return Err(format!("geçersiz host: {hedef}"));
    }
    Ok((host.to_string(), port))
}

/// Her sertifikayı kabul eden ama uç sertifikayı saklayan doğrulayıcı (yalnızca inceleme için).
#[derive(Debug)]
struct Inceleyici {
    saglayici: Arc<CryptoProvider>,
    sertifika: Mutex<Option<Vec<u8>>>,
}

impl ServerCertVerifier for Inceleyici {
    fn verify_server_cert(
        &self,
        uc: &CertificateDer<'_>,
        _ara: &[CertificateDer<'_>],
        _ad: &ServerName<'_>,
        _ocsp: &[u8],
        _simdi: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if let Ok(mut s) = self.sertifika.lock() {
            *s = Some(uc.as_ref().to_vec());
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        mesaj: &[u8],
        sertifika: &CertificateDer<'_>,
        imza: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            mesaj,
            sertifika,
            imza,
            &self.saglayici.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        mesaj: &[u8],
        sertifika: &CertificateDer<'_>,
        imza: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            mesaj,
            sertifika,
            imza,
            &self.saglayici.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.saglayici.signature_verification_algorithms.supported_schemes()
    }
}

/// Bir hedefe el sıkışması yapıp gözlem döner. Hata panik değil, gözlemin `hata` alanıdır.
pub async fn gozlemle(hedef: &str, zaman_asimi: Duration) -> TlsGozlemi {
    let simdi = Local::now().fixed_offset();
    let mut g = TlsGozlemi {
        hedef: hedef.to_string(),
        zaman: simdi,
        hata: None,
        protokol: None,
        sifre_takimi: None,
        bitis: None,
        konu: None,
        yayinci: None,
        adlar: Vec::new(),
        ad_uyuyor: false,
    };
    if let Err(h) = el_sikis(hedef, zaman_asimi, &mut g).await {
        g.hata = Some(h);
    }
    g
}

async fn el_sikis(hedef: &str, zaman_asimi: Duration, g: &mut TlsGozlemi) -> Result<(), String> {
    let (host, port) = hedef_coz(hedef)?;
    let saglayici = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let inceleyici = Arc::new(Inceleyici {
        saglayici: saglayici.clone(),
        sertifika: Mutex::new(None),
    });
    let ayar = rustls::ClientConfig::builder_with_provider(saglayici)
        .with_safe_default_protocol_versions()
        .map_err(|h| h.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(inceleyici.clone())
        .with_no_client_auth();
    let ad = ServerName::try_from(host.clone()).map_err(|_| format!("geçersiz sunucu adı: {host}"))?;

    let tcp = tokio::time::timeout(zaman_asimi, tokio::net::TcpStream::connect((host.as_str(), port)))
        .await
        .map_err(|_| String::from("bağlantı zaman aşımı"))?
        .map_err(|h| format!("bağlanılamadı: {h}"))?;
    let baglayici = tokio_rustls::TlsConnector::from(Arc::new(ayar));
    let akim = tokio::time::timeout(zaman_asimi, baglayici.connect(ad, tcp))
        .await
        .map_err(|_| String::from("el sıkışma zaman aşımı"))?
        .map_err(|h| format!("el sıkışma başarısız (sunucu TLS 1.2+ ve güçlü şifre takımı sunmuyor olabilir): {h}"))?;
    let (_, baglanti) = akim.get_ref();
    g.protokol = baglanti.protocol_version().map(|p| format!("{p:?}"));
    g.sifre_takimi = baglanti.negotiated_cipher_suite().map(|s| format!("{:?}", s.suite()));

    let der = inceleyici
        .sertifika
        .lock()
        .ok()
        .and_then(|s| s.clone())
        .ok_or_else(|| String::from("sunucu sertifika göndermedi"))?;
    sertifikayi_isle(&der, &host, g)
}

/// Uç sertifikadan bitiş tarihi, konu, yayıncı ve adlar; ad uyumu.
fn sertifikayi_isle(der: &[u8], host: &str, g: &mut TlsGozlemi) -> Result<(), String> {
    let (_, sertifika) = x509_parser::parse_x509_certificate(der).map_err(|h| format!("sertifika çözülemedi: {h}"))?;
    let bitis = Utc
        .timestamp_opt(sertifika.validity().not_after.timestamp(), 0)
        .single()
        .ok_or_else(|| String::from("sertifika bitiş tarihi geçersiz"))?;
    g.bitis = Some(bitis.with_timezone(&Local).fixed_offset());
    g.konu = Some(sertifika.subject().to_string());
    g.yayinci = Some(sertifika.issuer().to_string());
    if let Ok(Some(san)) = sertifika.subject_alternative_name() {
        for ad in &san.value.general_names {
            match ad {
                x509_parser::extensions::GeneralName::DNSName(d) => g.adlar.push(d.to_string()),
                x509_parser::extensions::GeneralName::IPAddress(b) => {
                    if let Some(ip) = ip_baytlari(b) {
                        g.adlar.push(ip.to_string());
                    }
                }
                _ => {}
            }
        }
    }
    g.ad_uyuyor = g.adlar.iter().any(|ad| ad_uyar(ad, host));
    Ok(())
}

fn ip_baytlari(b: &[u8]) -> Option<IpAddr> {
    match b.len() {
        4 => <[u8; 4]>::try_from(b).ok().map(IpAddr::from),
        16 => <[u8; 16]>::try_from(b).ok().map(IpAddr::from),
        _ => None,
    }
}

/// Sertifika adı host'a uyuyor mu: tam eşleşme ya da tek etiketlik joker ("*.ornek.com" → "a.ornek.com").
fn ad_uyar(ad: &str, host: &str) -> bool {
    let (ad, host) = (ad.to_ascii_lowercase(), host.to_ascii_lowercase());
    if ad == host {
        return true;
    }
    match ad.strip_prefix("*.") {
        Some(kok) => host
            .split_once('.')
            .is_some_and(|(ilk, kalan)| !ilk.is_empty() && kalan == kok),
        None => false,
    }
}

/// Önceden toplanmış TLS gözlemlerini veren kaynak (bağlantılar async; `Kaynak::oku` senkron).
pub struct TlsKaynagi {
    gozlemler: Vec<TlsGozlemi>,
}

impl TlsKaynagi {
    pub async fn topla(hedefler: &[String], zaman_asimi: Duration) -> TlsKaynagi {
        let mut gozlemler = Vec::new();
        for h in hedefler {
            gozlemler.push(gozlemle(h, zaman_asimi).await);
        }
        TlsKaynagi { gozlemler }
    }
}

impl Kaynak for TlsKaynagi {
    fn ad(&self) -> &'static str {
        "tls"
    }

    fn oku(&mut self) -> Result<Vec<crate::olay_kaydi::KaynakOlayi>, String> {
        Ok(self
            .gozlemler
            .drain(..)
            .map(|g| crate::olay_kaydi::KaynakOlayi {
                konum: crate::olay_kaydi::Konum::tls(&g.hedef, &g.zaman),
                olay: SahipliOlay::Tls(g),
            })
            .collect())
    }
}

/// TLS gözlemlerinden alarm: süresi dolmuş / dolmak üzere sertifika, ad uyuşmazlığı, el sıkışma hatası.
pub struct TlsDedektoru {
    uyari_gun: i64,
}

impl TlsDedektoru {
    pub fn new(uyari_gun: i64) -> Self {
        TlsDedektoru { uyari_gun }
    }

    fn bulgular(&self, g: &TlsGozlemi) -> Vec<String> {
        let mut b = Vec::new();
        if let Some(h) = &g.hata {
            b.push(format!("bağlantı/el sıkışma: {h}"));
            return b;
        }
        match g.bitis_durumu() {
            Some(BitisDurumu::Doldu(once)) => b.push(format!("sertifikanın süresi doldu ({} önce)", sure_metni(once))),
            Some(BitisDurumu::Kaldi(kalan)) if kalan <= TimeDelta::days(self.uyari_gun) => b.push(format!(
                "sertifika {} içinde doluyor (uyarı eşiği {} gün)",
                sure_metni(kalan),
                self.uyari_gun
            )),
            Some(BitisDurumu::Kaldi(_)) => {}
            None => b.push(String::from("sertifika bitiş tarihi okunamadı")),
        }
        if !g.ad_uyuyor {
            b.push(format!("bağlanılan ad sertifikadaki adlarla uyuşmuyor ({:?})", g.adlar));
        }
        b
    }
}

impl OlayDedektoru for TlsDedektoru {
    fn dedektor_adi(&self) -> &'static str {
        "tls"
    }

    fn katman(&self) -> Katman {
        Katman::L6
    }

    fn isle_olay(&mut self, olay: &Olay) -> Option<Alarm> {
        let Olay::Tls(g) = olay else { return None };
        let bulgular = self.bulgular(g);
        if bulgular.is_empty() {
            return None;
        }
        let mut kanit = vec![format!(
            "kural: sertifika süresi dolmuş/{} gün içinde doluyor, ad uyuşmuyor ya da el sıkışma başarısız",
            self.uyari_gun
        )];
        kanit.extend(tls_ozeti(g));
        Some(Alarm {
            tur: "tls_sertifika",
            ip: guvenli_ozet(&g.hedef),
            zaman: g.zaman,
            aciklama: format!("{}: {}", guvenli_ozet(&g.hedef), bulgular.join("; ")),
            ek: crate::detectors::AlarmEki::default(),
            kanit,
        })
    }
}

impl TlsKaynagi {
    pub fn gozlemler(&self) -> &[TlsGozlemi] {
        &self.gozlemler
    }
}

/// `--tls-denetle HEDEF[,HEDEF...]`: rapor + alarmlar (yalnızca konsola; olay veritabanı ve Telegram yok).
pub async fn calistir(hedefler: &str, ayarlar: &crate::ayarlar::Ayarlar) -> Result<(), String> {
    let liste: Vec<String> = hedefler
        .split(',')
        .map(|h| h.trim().to_string())
        .filter(|h| !h.is_empty())
        .collect();
    if liste.is_empty() || liste.len() > 50 {
        return Err(String::from("--tls-denetle: 1-50 hedef (host:port, virgülle ayrılmış)"));
    }
    for h in &liste {
        hedef_coz(h)?;
    }
    let mut kaynak = TlsKaynagi::topla(&liste, Duration::from_secs(ayarlar.tls.zaman_asimi_sn)).await;
    for g in kaynak.gozlemler() {
        println!("TLS: {}", guvenli_ozet(&g.hedef));
        match &g.hata {
            Some(h) => println!("  hata: {}", crate::alert::kontrol_kacir(h)),
            None => {
                for s in tls_ozeti(g).iter().skip(1) {
                    println!("  {}", crate::alert::kontrol_kacir(s));
                }
            }
        }
    }
    println!("\nAlarmlar (uyarı eşiği {} gün):", ayarlar.tls.uyari_gun);
    let mut isleyici = crate::isleyici::Isleyici::new(ayarlar, vec![Box::new(crate::alert::KonsolKanali)]);
    isleyici.kaynaktan_isle(&mut kaynak, false)?;
    let adet = isleyici
        .durum
        .alarm_sayilari
        .lock()
        .map(|m| m.get("tls").copied().unwrap_or(0))
        .unwrap_or(0);
    if adet == 0 {
        println!("  yok");
    }
    Ok(())
}

/// Gözlemin okunabilir satırları (rapor ve kanıt).
pub fn tls_ozeti(g: &TlsGozlemi) -> Vec<String> {
    let yok = || String::from("-");
    vec![
        format!("hedef: {}", guvenli_ozet(&g.hedef)),
        format!(
            "protokol: {}, şifre takımı: {}",
            g.protokol.clone().unwrap_or_else(yok),
            g.sifre_takimi.clone().unwrap_or_else(yok)
        ),
        format!(
            "bitiş: {} ({})",
            g.bitis
                .map(|b| b.format("%Y-%m-%d %H:%M").to_string())
                .unwrap_or_else(yok),
            match g.bitis_durumu() {
                Some(BitisDurumu::Doldu(once)) => format!("süresi doldu, {} önce", sure_metni(once)),
                Some(BitisDurumu::Kaldi(kalan)) => format!("kalan {}", sure_metni(kalan)),
                None => yok(),
            }
        ),
        format!("konu: {}", guvenli_ozet(&g.konu.clone().unwrap_or_else(yok))),
        format!("yayıncı: {}", guvenli_ozet(&g.yayinci.clone().unwrap_or_else(yok))),
        format!(
            "adlar: {} (ad uyuyor: {})",
            guvenli_ozet(&g.adlar.join(", ")),
            if g.ad_uyuyor { "evet" } else { "hayır" }
        ),
    ]
}

#[cfg(test)]
mod testler {
    use super::*;
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    use tokio::io::AsyncWriteExt;

    /// Yerel (127.0.0.1) test sunucusu: `gun` gün sonra (eksi: önce) biten kendinden imzalı sertifika.
    /// Bir bağlantıyı kabul edip el sıkışmayı bitirir. Dönüş: "127.0.0.1:port".
    async fn yerel_sunucu(adlar: Vec<String>, gun: i64) -> String {
        let anahtar = rcgen::KeyPair::generate().unwrap();
        let mut p = rcgen::CertificateParams::new(adlar).unwrap();
        let bitis = Utc::now() + chrono::TimeDelta::days(gun);
        let baslangic = bitis - chrono::TimeDelta::days(400);
        let tarih = |t: DateTime<Utc>| {
            use chrono::Datelike;
            rcgen::date_time_ymd(t.year(), t.month() as u8, t.day() as u8)
        };
        p.not_before = tarih(baslangic);
        p.not_after = tarih(bitis);
        let sertifika = p.self_signed(&anahtar).unwrap();
        let ayar = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![sertifika.der().clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(anahtar.serialize_der())),
            )
            .unwrap();
        let dinleyici = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let adres = dinleyici.local_addr().unwrap();
        let kabul = tokio_rustls::TlsAcceptor::from(Arc::new(ayar));
        tokio::spawn(async move {
            if let Ok((tcp, _)) = dinleyici.accept().await {
                if let Ok(mut akim) = kabul.accept(tcp).await {
                    let _ = akim.shutdown().await;
                }
            }
        });
        format!("127.0.0.1:{}", adres.port())
    }

    fn sure() -> Duration {
        Duration::from_secs(5)
    }

    #[tokio::test]
    async fn gecerli_yerel_sertifika_okunur() {
        let hedef = yerel_sunucu(vec!["localhost".into(), "127.0.0.1".into()], 90).await;
        let g = gozlemle(&hedef, sure()).await;
        assert_eq!(g.hata, None);
        assert_eq!(g.protokol.as_deref(), Some("TLSv1_3"));
        assert!(g.sifre_takimi.is_some());
        let Some(BitisDurumu::Kaldi(kalan)) = g.bitis_durumu() else {
            panic!("geçerli sertifika dolmuş görünüyor")
        };
        assert!((88..=90).contains(&kalan.num_days()), "kalan {kalan}");
        assert!(g.adlar.contains(&String::from("127.0.0.1")));
        assert!(g.ad_uyuyor);
        assert!(
            TlsDedektoru::new(14).isle_olay(&Olay::Tls(&g)).is_none(),
            "sağlıklı sertifika alarm vermez"
        );
    }

    #[tokio::test]
    async fn yakinda_dolan_ve_dolmus_sertifika_alarm() {
        let mut d = TlsDedektoru::new(14);
        let g = gozlemle(&yerel_sunucu(vec!["127.0.0.1".into()], 5).await, sure()).await;
        let a = d.isle_olay(&Olay::Tls(&g)).expect("5 gün kala alarm");
        assert_eq!(a.tur, "tls_sertifika");
        assert!(a.aciklama.contains("gün içinde doluyor"), "{}", a.aciklama);

        let g = gozlemle(&yerel_sunucu(vec!["127.0.0.1".into()], -3).await, sure()).await;
        let a = d.isle_olay(&Olay::Tls(&g)).expect("süresi dolmuş sertifika alarm");
        assert!(a.aciklama.contains("süresi"), "{}", a.aciklama);
    }

    #[tokio::test]
    async fn ad_uyusmazligi_alarm() {
        let g = gozlemle(&yerel_sunucu(vec!["baska.example".into()], 90).await, sure()).await;
        assert!(!g.ad_uyuyor);
        let a = TlsDedektoru::new(14).isle_olay(&Olay::Tls(&g)).unwrap();
        assert!(a.aciklama.contains("uyuşmuyor"), "{}", a.aciklama);
    }

    #[tokio::test]
    async fn baglanti_hatasi_panik_yapmaz() {
        // Dinlenmeyen yerel port: hata alanı dolu, panik yok.
        let dinleyici = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = dinleyici.local_addr().unwrap().port();
        drop(dinleyici);
        let g = gozlemle(&format!("127.0.0.1:{port}"), sure()).await;
        assert!(g.hata.is_some());
        assert!(TlsDedektoru::new(14).isle_olay(&Olay::Tls(&g)).is_some());
        // Geçersiz hedef biçimleri.
        for kotu in ["127.0.0.1", "127.0.0.1:99999", ":443", "a b:443", "x\u{1b}:443"] {
            assert!(gozlemle(kotu, sure()).await.hata.is_some(), "{kotu:?}");
        }
    }

    #[test]
    fn ad_eslestirme() {
        assert!(ad_uyar("*.ornek.com", "www.ornek.com"));
        assert!(!ad_uyar("*.ornek.com", "a.b.ornek.com"));
        assert!(!ad_uyar("*.ornek.com", "ornek.com"));
        assert!(ad_uyar("WWW.Ornek.com", "www.ornek.com"));
        assert_eq!(hedef_coz("[::1]:8443").unwrap(), (String::from("::1"), 8443));
    }

    /// Ağsız gözlem: bitiş = gözlem zamanı + `fark`.
    fn bitisli(fark: chrono::TimeDelta) -> TlsGozlemi {
        let zaman = DateTime::parse_from_rfc3339("2026-11-29T12:00:00+03:00").unwrap();
        TlsGozlemi {
            hedef: String::from("127.0.0.1:443"),
            zaman,
            hata: None,
            protokol: Some(String::from("TLSv1_3")),
            sifre_takimi: Some(String::from("TLS13_AES_128_GCM_SHA256")),
            bitis: Some(zaman + fark),
            konu: None,
            yayinci: None,
            adlar: vec![String::from("127.0.0.1")],
            ad_uyuyor: true,
        }
    }

    fn aciklama(fark: chrono::TimeDelta) -> String {
        TlsDedektoru::new(14)
            .isle_olay(&Olay::Tls(&bitisli(fark)))
            .map(|a| a.aciklama)
            .unwrap_or_default()
    }

    #[test]
    fn bitis_karari_anla_verilir_gun_yalniz_gosterim() {
        use chrono::TimeDelta;
        // Birkaç saat önce dolan: "0 gün içinde doluyor" DEĞİL, süresi doldu.
        let a = aciklama(-TimeDelta::hours(5));
        assert!(a.contains("süresi doldu") && a.contains("5 saat önce"), "{a}");
        let a = aciklama(-TimeDelta::days(3));
        assert!(a.contains("süresi doldu") && a.contains("3 gün önce"), "{a}");
        // 23 saat kalan: yakında doluyor, dolmuş değil.
        let a = aciklama(TimeDelta::hours(23));
        assert!(a.contains("23 saat içinde doluyor") && !a.contains("doldu"), "{a}");
        // Sınır: bitiş anı = gözlem anı → doldu; 1 sn kala → doluyor.
        assert!(aciklama(TimeDelta::zero()).contains("süresi doldu"));
        let a = aciklama(TimeDelta::seconds(1));
        assert!(a.contains("doluyor") && !a.contains("doldu"), "{a}");
        // Uyarı eşiği (14 gün) dışında alarm yok.
        assert_eq!(aciklama(TimeDelta::days(15)), "");
    }
}
