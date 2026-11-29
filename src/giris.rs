// Panel girişi: tek kullanıcı, şifre ile.
//
// - Şifrenin kendisi saklanmaz; Argon2id hash'i `panel-sifre.hash` dosyasında durur.
// - Dosya yoksa ilk açılışta rastgele güçlü bir şifre üretilir ve SADECE bir kez terminale yazılır.
// - Oturumlar bellekte tutulur (guard yeniden başlarsa tekrar giriş gerekir), 12 saat geçerli.
//   Açık canlı akışlar (SSE) oturuma bağlıdır: oturum kapanınca ya da süresi dolunca biter (`oturum_izi`).
// - Kaba kuvvete karşı: 5 dakikada 5 yanlış denemeden sonra giriş geçici olarak kilitlenir.

use argon2::password_hash::phc::PasswordHash;
use argon2::password_hash::{PasswordHasher, PasswordVerifier};
use argon2::Argon2;
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const CEREZ_ADI: &str = "guard_oturum";
const OTURUM_SURESI: Duration = Duration::from_secs(12 * 60 * 60);
const KILIT_PENCERESI: Duration = Duration::from_secs(5 * 60);
const KILIT_DENEME: usize = 5;
const EN_KISA_SIFRE: usize = 10;

/// Karıştırılabilen karakterler (I, O, 0, 1) çıkarıldı. Tam 32 karakter: 256'yı tam böler,
/// bu yüzden `bayt % 32` her karaktere eşit şans verir (modulo yanlılığı yok).
const SIFRE_ALFABESI: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

#[derive(Debug, PartialEq)]
pub enum GirisHatasi {
    YanlisSifre,
    Kilitli { kalan_sn: u64 },
    Sunucu(String),
}

pub struct GirisYoneticisi {
    sifre_yolu: PathBuf,
    sifre_hash: Mutex<String>,
    /// Oturum anahtarı -> bitiş zamanı + iptal sinyali
    oturumlar: Mutex<HashMap<String, Oturum>>,
    /// Son KILIT_PENCERESI içindeki şifre denemeleri. Deneme, şifre doğrulanmadan ÖNCE buraya
    /// yazılır (başarılı olursa silinir); böylece paralel istekler kilidi aşamaz.
    basarisizlar: Mutex<VecDeque<Instant>>,
    /// Aynı anda çalışan Argon2 doğrulaması sınırı (her biri ~19 MiB bellek ve CPU harcar).
    dogrulama: tokio::sync::Semaphore,
    /// Oturum süresi (üretimde OTURUM_SURESI; testte kısaltılabilir).
    oturum_suresi: Mutex<Duration>,
}

/// Aynı anda en fazla bu kadar şifre doğrulaması.
const ESZAMANLI_DOGRULAMA: usize = 2;

/// Bir oturum. `iptal` hiçbir zaman değer göndermez: oturum haritadan çıkınca (çıkış, şifre değişimi,
/// süresi dolanların temizliği) Sender düşer ve bu oturuma bağlı açık akışlar `changed()` hatasıyla biter.
struct Oturum {
    bitis: Instant,
    iptal: tokio::sync::watch::Sender<()>,
}

/// Açık bir akışın bağlı olduğu oturum: iptal sinyali ve bitiş anı (süre dolunca da akış biter).
pub struct OturumIzi {
    pub iptal: tokio::sync::watch::Receiver<()>,
    pub bitis: Instant,
}

impl GirisYoneticisi {
    /// Hash dosyasını okur; yoksa yeni şifre üretir. İkinci değer: yeni üretilen şifre (varsa).
    pub fn yukle_ya_da_olustur(yol: &Path) -> io::Result<(Self, Option<String>)> {
        let (hash, yeni) = match fs::read_to_string(yol) {
            Ok(h) if !h.trim().is_empty() => (h.trim().to_string(), None),
            Ok(_) => return Err(io::Error::other(format!("{} boş", yol.display()))),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let sifre = yeni_sifre_uret(yol)?;
                (fs::read_to_string(yol)?.trim().to_string(), Some(sifre))
            }
            Err(e) => return Err(e),
        };
        Ok((
            GirisYoneticisi {
                sifre_yolu: yol.to_path_buf(),
                sifre_hash: Mutex::new(hash),
                oturumlar: Mutex::new(HashMap::new()),
                basarisizlar: Mutex::new(VecDeque::new()),
                dogrulama: tokio::sync::Semaphore::new(ESZAMANLI_DOGRULAMA),
                oturum_suresi: Mutex::new(OTURUM_SURESI),
            },
            yeni,
        ))
    }

    /// Şifreyi doğrular; doğruysa yeni oturum anahtarı döner.
    pub async fn giris_yap(&self, sifre: String) -> Result<String, GirisHatasi> {
        if !self.sifreyi_dene(sifre).await? {
            return Err(GirisHatasi::YanlisSifre);
        }
        let anahtar = rastgele_anahtar();
        if let Ok(mut o) = self.oturumlar.lock() {
            let simdi = Instant::now();
            o.retain(|_, ot| ot.bitis > simdi);
            let sure = self.oturum_suresi.lock().map(|s| *s).unwrap_or(OTURUM_SURESI);
            let (iptal, _) = tokio::sync::watch::channel(());
            o.insert(
                anahtar.clone(),
                Oturum {
                    bitis: simdi + sure,
                    iptal,
                },
            );
        }
        Ok(anahtar)
    }

    /// Kilit kontrolü + deneme kaydı + Argon2 doğrulaması. Doğruysa denemeler sıfırlanır.
    /// Giriş ve şifre değiştirme aynı sayacı paylaşır.
    async fn sifreyi_dene(&self, sifre: String) -> Result<bool, GirisHatasi> {
        self.deneme_ayir()?;
        let _izin = self
            .dogrulama
            .acquire()
            .await
            .map_err(|_| GirisHatasi::Sunucu("doğrulama kapalı".into()))?;
        let hash = self
            .sifre_hash
            .lock()
            .map_err(|_| GirisHatasi::Sunucu("kilit".into()))?
            .clone();
        // Argon2 bilerek yavaştır; async iş parçacığını bloklamamak için ayrı thread'de.
        let dogru = tokio::task::spawn_blocking(move || sifre_dogru_mu(&sifre, &hash))
            .await
            .unwrap_or(false);
        if dogru {
            if let Ok(mut b) = self.basarisizlar.lock() {
                b.clear();
            }
        }
        Ok(dogru)
    }

    /// Kilitli değilse bu denemeyi (henüz sonucu belli olmadan) kaydeder.
    /// Kontrol ve kayıt aynı kilit altında: arada başka bir istek araya giremez.
    fn deneme_ayir(&self) -> Result<(), GirisHatasi> {
        let mut b = self
            .basarisizlar
            .lock()
            .map_err(|_| GirisHatasi::Sunucu("kilit".into()))?;
        let simdi = Instant::now();
        while b.front().is_some_and(|t| simdi.duration_since(*t) > KILIT_PENCERESI) {
            b.pop_front();
        }
        if b.len() >= KILIT_DENEME {
            let gecen = b.front().map(|ilk| simdi.duration_since(*ilk)).unwrap_or_default();
            let kalan = KILIT_PENCERESI.saturating_sub(gecen);
            return Err(GirisHatasi::Kilitli {
                kalan_sn: kalan.as_secs() + 1,
            });
        }
        b.push_back(simdi);
        Ok(())
    }

    /// Testler için: yeni oturumların süresini kısaltır.
    #[cfg(test)]
    pub fn oturum_suresi_ayarla(&self, sure: Duration) {
        if let Ok(mut s) = self.oturum_suresi.lock() {
            *s = sure;
        }
    }

    pub fn oturum_gecerli(&self, anahtar: &str) -> bool {
        self.oturumlar
            .lock()
            .map(|o| o.get(anahtar).is_some_and(|ot| ot.bitis > Instant::now()))
            .unwrap_or(false)
    }

    /// Geçerli oturumun izi: açık akışlar (SSE) buna bağlanır; oturum kapanınca ya da süresi
    /// dolunca akış biter. Oturum geçersizse None.
    pub fn oturum_izi(&self, anahtar: &str) -> Option<OturumIzi> {
        let o = self.oturumlar.lock().ok()?;
        let ot = o.get(anahtar).filter(|ot| ot.bitis > Instant::now())?;
        Some(OturumIzi {
            iptal: ot.iptal.subscribe(),
            bitis: ot.bitis,
        })
    }

    pub fn cikis(&self, anahtar: &str) {
        if let Ok(mut o) = self.oturumlar.lock() {
            o.remove(anahtar);
        }
    }

    /// Şifreyi değiştirir; bu oturum dışındaki bütün oturumları kapatır.
    pub async fn sifre_degistir(&self, eski: String, yeni: String, bu_oturum: &str) -> Result<(), String> {
        if yeni.chars().count() < EN_KISA_SIFRE {
            return Err(format!("Yeni şifre en az {EN_KISA_SIFRE} karakter olmalı."));
        }
        if yeni.len() > 256 {
            return Err("Yeni şifre çok uzun.".to_string());
        }
        match self.sifreyi_dene(eski).await {
            Ok(true) => {}
            Ok(false) => return Err("Mevcut şifre hatalı.".to_string()),
            Err(GirisHatasi::Kilitli { kalan_sn }) => {
                return Err(format!("Çok fazla hatalı deneme. {kalan_sn} sn sonra tekrar deneyin."))
            }
            Err(h) => return Err(format!("{h:?}")),
        }
        let yeni_hash = tokio::task::spawn_blocking(move || sifre_hashle(&yeni))
            .await
            .map_err(|e| e.to_string())??;
        hash_dosyasina_yaz(&self.sifre_yolu, &yeni_hash).map_err(|e| e.to_string())?;
        if let Ok(mut h) = self.sifre_hash.lock() {
            *h = yeni_hash;
        }
        if let Ok(mut o) = self.oturumlar.lock() {
            o.retain(|anahtar, _| anahtar == bu_oturum);
        }
        Ok(())
    }
}

/// Yeni rastgele şifre üretir, hash'ini dosyaya yazar ve şifreyi döner.
pub fn yeni_sifre_uret(yol: &Path) -> io::Result<String> {
    let sifre = rastgele_sifre();
    let hash = sifre_hashle(&sifre).map_err(io::Error::other)?;
    hash_dosyasina_yaz(yol, &hash)?;
    Ok(sifre)
}

fn hash_dosyasina_yaz(yol: &Path, hash: &str) -> io::Result<()> {
    let gecici = yol.with_extension("hash.tmp");
    fs::write(&gecici, hash)?;
    fs::rename(&gecici, yol)
}

/// 20 karakter, 4'erli gruplar: ABCD-EFGH-... (yaklaşık 100 bit rastgelelik).
fn rastgele_sifre() -> String {
    let baytlar: [u8; 20] = rand::random();
    let mut sifre = String::new();
    for (i, b) in baytlar.iter().enumerate() {
        if i > 0 && i.is_multiple_of(4) {
            sifre.push('-');
        }
        sifre.push(SIFRE_ALFABESI[(*b % 32) as usize] as char);
    }
    sifre
}

fn rastgele_anahtar() -> String {
    let baytlar: [u8; 32] = rand::random();
    baytlar.iter().map(|b| format!("{b:02x}")).collect()
}

fn sifre_hashle(sifre: &str) -> Result<String, String> {
    Argon2::default()
        .hash_password(sifre.as_bytes())
        .map(|h| h.to_string())
        .map_err(|e| e.to_string())
}

fn sifre_dogru_mu(sifre: &str, hash: &str) -> bool {
    match PasswordHash::new(hash) {
        Ok(h) => Argon2::default().verify_password(sifre.as_bytes(), &h).is_ok(),
        Err(_) => false,
    }
}

/// "Cookie: a=1; guard_oturum=abc" başlığından oturum anahtarını çıkarır.
pub fn cerezden_anahtar(cerez_basligi: &str) -> Option<String> {
    cerez_basligi.split(';').find_map(|parca| {
        let (ad, deger) = parca.trim().split_once('=')?;
        (ad == CEREZ_ADI && deger.len() == 64 && deger.chars().all(|c| c.is_ascii_hexdigit()))
            .then(|| deger.to_string())
    })
}

pub fn oturum_cerezi(anahtar: &str) -> String {
    format!(
        "{CEREZ_ADI}={anahtar}; HttpOnly; SameSite=Strict; Path=/; Max-Age={}",
        OTURUM_SURESI.as_secs()
    )
}

pub fn cerez_sil() -> String {
    format!("{CEREZ_ADI}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0")
}

#[cfg(test)]
mod testler {
    use super::*;

    fn gecici_yol(ad: &str) -> PathBuf {
        let yol = std::env::temp_dir().join(format!("pg-giris-{}-{ad}.hash", std::process::id()));
        let _ = fs::remove_file(&yol);
        yol
    }

    #[test]
    fn sifre_bicimi() {
        let s = rastgele_sifre();
        assert_eq!(s.len(), 24); // 20 karakter + 4 tire
        assert!(s.split('-').all(|g| g.len() == 4));
        assert!(s.chars().all(|c| c == '-' || SIFRE_ALFABESI.contains(&(c as u8))));
        assert_ne!(s, rastgele_sifre());
    }

    #[tokio::test]
    async fn ilk_acilista_sifre_uretilir_ve_giris_calisir() {
        let yol = gecici_yol("ilk");
        let (g, yeni) = GirisYoneticisi::yukle_ya_da_olustur(&yol).unwrap();
        let sifre = yeni.expect("ilk açılışta şifre üretilmeli");
        // Dosyada şifrenin kendisi değil, hash'i var.
        let icerik = fs::read_to_string(&yol).unwrap();
        assert!(icerik.starts_with("$argon2id$") && !icerik.contains(&sifre));

        assert_eq!(g.giris_yap("yanlis".into()).await, Err(GirisHatasi::YanlisSifre));
        let anahtar = g.giris_yap(sifre).await.unwrap();
        assert!(g.oturum_gecerli(&anahtar));
        g.cikis(&anahtar);
        assert!(!g.oturum_gecerli(&anahtar));

        // İkinci açılışta yeni şifre üretilmez.
        let (_, yeni) = GirisYoneticisi::yukle_ya_da_olustur(&yol).unwrap();
        assert!(yeni.is_none());
        let _ = fs::remove_file(&yol);
    }

    #[tokio::test]
    async fn bes_yanlis_denemeden_sonra_kilit() {
        let yol = gecici_yol("kilit");
        let (g, sifre) = GirisYoneticisi::yukle_ya_da_olustur(&yol).unwrap();
        for _ in 0..KILIT_DENEME {
            assert_eq!(g.giris_yap("yanlis".into()).await, Err(GirisHatasi::YanlisSifre));
        }
        // Doğru şifre bile kilit süresince reddedilir.
        assert!(matches!(
            g.giris_yap(sifre.unwrap()).await,
            Err(GirisHatasi::Kilitli { .. })
        ));
        let _ = fs::remove_file(&yol);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn paralel_denemeler_kilidi_asamaz() {
        let yol = gecici_yol("paralel");
        let (g, _) = GirisYoneticisi::yukle_ya_da_olustur(&yol).unwrap();
        let g = std::sync::Arc::new(g);
        let mut gorevler = tokio::task::JoinSet::new();
        for _ in 0..20 {
            let g = g.clone();
            gorevler.spawn(async move { g.giris_yap("yanlis".into()).await });
        }
        let mut denenen = 0;
        while let Some(sonuc) = gorevler.join_next().await {
            if sonuc.unwrap() == Err(GirisHatasi::YanlisSifre) {
                denenen += 1;
            }
        }
        // Şifre gerçekten en fazla KILIT_DENEME kez denenmiş olmalı, gerisi kilide takılmalı.
        assert!(denenen <= KILIT_DENEME, "{denenen} deneme kilide takılmadı");
        let _ = fs::remove_file(&yol);
    }

    #[tokio::test]
    async fn sifre_degistirme_de_kilide_tabi() {
        let yol = gecici_yol("degistir-kilit");
        let (g, sifre) = GirisYoneticisi::yukle_ya_da_olustur(&yol).unwrap();
        let sifre = sifre.unwrap();
        let a = g.giris_yap(sifre.clone()).await.unwrap();
        for _ in 0..KILIT_DENEME {
            assert!(g
                .sifre_degistir("yanlis".into(), "yeni-uzun-sifre".into(), &a)
                .await
                .is_err());
        }
        // Doğru mevcut şifre bile kilit süresince kabul edilmez; şifre değişmemiş olmalı.
        assert!(g
            .sifre_degistir(sifre.clone(), "yeni-uzun-sifre".into(), &a)
            .await
            .is_err());
        assert!(matches!(g.giris_yap(sifre).await, Err(GirisHatasi::Kilitli { .. })));
        let _ = fs::remove_file(&yol);
    }

    #[tokio::test]
    async fn sifre_degisince_diger_oturumlar_kapanir() {
        let yol = gecici_yol("degistir");
        let (g, sifre) = GirisYoneticisi::yukle_ya_da_olustur(&yol).unwrap();
        let sifre = sifre.unwrap();
        let a = g.giris_yap(sifre.clone()).await.unwrap();
        let b = g.giris_yap(sifre.clone()).await.unwrap();

        assert!(g.sifre_degistir(sifre.clone(), "kisa".into(), &a).await.is_err());
        assert!(g
            .sifre_degistir("yanlis".into(), "yeni-uzun-sifre".into(), &a)
            .await
            .is_err());
        g.sifre_degistir(sifre.clone(), "yeni-uzun-sifre".into(), &a)
            .await
            .unwrap();

        assert!(g.oturum_gecerli(&a));
        assert!(!g.oturum_gecerli(&b));
        assert_eq!(g.giris_yap(sifre).await, Err(GirisHatasi::YanlisSifre));
        assert!(g.giris_yap("yeni-uzun-sifre".into()).await.is_ok());
        let _ = fs::remove_file(&yol);
    }

    #[test]
    fn cerez_okuma() {
        let anahtar = rastgele_anahtar();
        assert_eq!(
            cerezden_anahtar(&format!("tema=koyu; {CEREZ_ADI}={anahtar}")),
            Some(anahtar)
        );
        assert_eq!(cerezden_anahtar(&format!("{CEREZ_ADI}=' OR 1=1")), None);
    }
}
