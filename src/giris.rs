// Panel girişi: kullanıcı adı + şifre, iki rol (Faz 8.14).
//
// - Kullanıcılar ayar dosyasının yanındaki `panel-kullanicilar.json`'da: ad, rol, şifrenin Argon2id hash'i.
//   Şifrenin kendisi saklanmaz; yeni kullanıcı ve sıfırlamada rastgele şifre üretilir, SADECE bir kez gösterilir.
// - İlk yönetici yerelden oluşturulur (`--kullanici-ekle AD --rol yonetici`). Eski tek şifreli kurulumda
//   `panel-sifre.hash` ilk açılışta aynı şifreyle `yonetici` kullanıcısına taşınır (eski dosyaya dokunulmaz).
// - Oturumlar bellekte tutulur (guard yeniden başlarsa tekrar giriş gerekir), 12 saat geçerli.
//   Açık canlı akışlar (SSE) oturuma bağlıdır: oturum kapanınca ya da süresi dolunca biter (`oturum_izi`).
//   Oturum, açıldığı andaki rol ve şifreye bağlıdır: kullanıcı silinince, rolü ya da şifresi değişince kapanır.
// - Dosya tek doğru kaynaktır: guard çalışırken CLI'nin yaptığı değişiklik `tazele` ile görülür.
// - Kaba kuvvete karşı: 5 dakikada aynı ada 5, toplam 20 yanlış denemeden sonra giriş geçici kilitlenir.
//   Olmayan kullanıcıda da Argon2 çalışır ve aynı hata döner (hangi adların var olduğu anlaşılmasın).

use argon2::password_hash::phc::PasswordHash;
use argon2::password_hash::{PasswordHasher, PasswordVerifier};
use argon2::Argon2;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

pub const CEREZ_ADI: &str = "guard_oturum";
const OTURUM_SURESI: Duration = Duration::from_secs(12 * 60 * 60);
const KILIT_PENCERESI: Duration = Duration::from_secs(5 * 60);
/// Aynı kullanıcı adına pencere içinde en çok bu kadar deneme.
const KILIT_DENEME: usize = 5;
/// Bütün adlara toplam: ad değiştirerek sınırsız deneme yapılamasın.
const KILIT_TOPLAM: usize = 20;
const EN_KISA_SIFRE: usize = 10;
/// Eski tek şifreli kurulumdan taşınan kullanıcının adı.
pub const TASINAN_AD: &str = "yonetici";

/// Karıştırılabilen karakterler (I, O, 0, 1) çıkarıldı. Tam 32 karakter: 256'yı tam böler,
/// bu yüzden `bayt % 32` her karaktere eşit şans verir (modulo yanlılığı yok).
const SIFRE_ALFABESI: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Rol {
    Analist,
    Yonetici,
}

impl Rol {
    pub fn ad(self) -> &'static str {
        match self {
            Rol::Analist => "analist",
            Rol::Yonetici => "yonetici",
        }
    }

    pub fn addan(s: &str) -> Option<Rol> {
        [Rol::Analist, Rol::Yonetici].into_iter().find(|r| r.ad() == s)
    }
}

/// Dosyadaki bir kullanıcı. `Debug` bilerek yok: hash hata metnine karışmasın.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Kullanici {
    ad: String,
    rol: Rol,
    hash: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KullaniciDosyasi {
    surum: u32,
    kullanicilar: Vec<Kullanici>,
}

/// Oturumu açan kişi: yetki denetimi ve denetim kaydı bunu kullanır.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Kimlik {
    pub ad: String,
    pub rol: Rol,
}

#[derive(Debug, PartialEq)]
pub enum GirisHatasi {
    /// Kullanıcı yok ya da şifre yanlış (ikisi ayırt edilmez).
    Hatali,
    Kilitli {
        kalan_sn: u64,
    },
    Sunucu(String),
}

pub struct GirisYoneticisi {
    yol: PathBuf,
    kullanicilar: Mutex<Vec<Kullanici>>,
    /// Oturum anahtarı -> sahibi, bitiş zamanı, iptal sinyali. Kilit sırası: önce `kullanicilar`, sonra bu.
    oturumlar: Mutex<HashMap<String, Oturum>>,
    /// Son KILIT_PENCERESI içindeki şifre denemeleri (zaman, ad). Deneme, şifre doğrulanmadan ÖNCE buraya
    /// yazılır (başarılı olursa o adın denemeleri silinir); böylece paralel istekler kilidi aşamaz.
    denemeler: Mutex<VecDeque<(Instant, String)>>,
    /// Olmayan kullanıcıda doğrulanan hash: cevap süresi kullanıcının varlığını ele vermesin.
    bos_hash: String,
    /// Aynı anda çalışan Argon2 doğrulaması sınırı (her biri ~19 MiB bellek ve CPU harcar).
    dogrulama: tokio::sync::Semaphore,
    /// Oturum süresi (üretimde OTURUM_SURESI; testte kısaltılabilir).
    oturum_suresi: Mutex<Duration>,
}

/// Aynı anda en fazla bu kadar şifre doğrulaması.
const ESZAMANLI_DOGRULAMA: usize = 2;

/// Bir oturum. `iptal` hiçbir zaman değer göndermez: oturum haritadan çıkınca (çıkış, kullanıcının silinmesi,
/// rol ya da şifre değişimi, süresi dolanların temizliği) Sender düşer ve bu oturuma bağlı açık akışlar
/// `changed()` hatasıyla biter.
struct Oturum {
    kimlik: Kimlik,
    /// Oturum açılırken geçerli olan şifre hash'i.
    hash: String,
    bitis: Instant,
    iptal: tokio::sync::watch::Sender<()>,
}

/// Açık bir akışın bağlı olduğu oturum: iptal sinyali ve bitiş anı (süre dolunca da akış biter).
pub struct OturumIzi {
    pub iptal: tokio::sync::watch::Receiver<()>,
    pub bitis: Instant,
}

impl GirisYoneticisi {
    /// Kullanıcı dosyasını okur; yoksa eski tek şifreli kurulumdan (`eski_hash`) taşır. İkisi de yoksa
    /// `NotFound`. İkinci değer: bu açılışta taşıma yapıldı mı.
    pub fn yukle(yol: &Path, eski_hash: &Path) -> io::Result<(Self, bool)> {
        let (kullanicilar, tasindi) = oku_ya_da_tasi(yol, eski_hash)?;
        Ok((
            GirisYoneticisi {
                yol: yol.to_path_buf(),
                kullanicilar: Mutex::new(kullanicilar),
                oturumlar: Mutex::new(HashMap::new()),
                denemeler: Mutex::new(VecDeque::new()),
                bos_hash: sifre_hashle(&rastgele_sifre()).map_err(io::Error::other)?,
                dogrulama: tokio::sync::Semaphore::new(ESZAMANLI_DOGRULAMA),
                oturum_suresi: Mutex::new(OTURUM_SURESI),
            },
            tasindi,
        ))
    }

    fn kilitle(&self) -> Result<MutexGuard<'_, Vec<Kullanici>>, String> {
        self.kullanicilar.lock().map_err(|_| String::from("kullanıcı kilidi"))
    }

    /// Dosyayı yeniden okur (CLI guard çalışırken değiştirmiş olabilir) ve artık geçerli olmayan oturumları
    /// kapatır. Dosya okunamazsa eldeki liste kalır.
    pub fn tazele(&self) -> Result<(), String> {
        let mut k = self.kilitle()?;
        let yeni = oku(&self.yol).map_err(|h| format!("{}: {h}", self.yol.display()))?;
        self.oturumlari_ayikla(&yeni);
        *k = yeni;
        Ok(())
    }

    /// Kullanıcısı silinen, rolü ya da şifresi değişen oturumları kapatır.
    fn oturumlari_ayikla(&self, guncel: &[Kullanici]) {
        if let Ok(mut o) = self.oturumlar.lock() {
            o.retain(|_, ot| {
                guncel
                    .iter()
                    .any(|k| k.ad == ot.kimlik.ad && k.rol == ot.kimlik.rol && k.hash == ot.hash)
            });
        }
    }

    /// Kullanıcı listesini değiştirir: dosyanın güncel hali okunur, `islem` uygulanır, en az bir yönetici
    /// kaldığı denetlenir, istek denetim kaydına yazılır (`denetle`, 8.15), dosya yazılır, etkilenen oturumlar
    /// kapatılır. Denetim kaydı yazılamazsa değişiklik YAPILMAZ. Sonucu çağıran kaydeder.
    fn degistir(
        &self,
        islem: impl FnOnce(&mut Vec<Kullanici>) -> Result<(), String>,
        denetle: impl FnOnce() -> Result<(), String>,
    ) -> Result<(), String> {
        let mut k = self.kilitle()?;
        let mut yeni = oku(&self.yol).map_err(|h| format!("{}: {h}", self.yol.display()))?;
        islem(&mut yeni)?;
        yonetici_kalmali(&yeni)?;
        denetle()?;
        yaz(&self.yol, &yeni).map_err(|h| format!("{}: {h}", self.yol.display()))?;
        self.oturumlari_ayikla(&yeni);
        *k = yeni;
        Ok(())
    }

    /// Kullanıcı adını ve şifreyi doğrular; doğruysa yeni oturum anahtarı ve kimlik döner.
    pub async fn giris_yap(&self, ad: &str, sifre: String) -> Result<(String, Kimlik), GirisHatasi> {
        let ad = ad_duzelt(ad);
        let _ = self.tazele();
        let Some(hash) = self.sifreyi_dene(&ad, sifre).await? else {
            return Err(GirisHatasi::Hatali);
        };
        // Doğrulama sürerken kullanıcı silinmiş ya da değişmiş olabilir: liste kilidi altında yeniden bakılır,
        // oturum aynı kilit altında açılır.
        let k = self.kilitle().map_err(GirisHatasi::Sunucu)?;
        let Some(kullanici) = k.iter().find(|k| k.ad == ad && k.hash == hash) else {
            return Err(GirisHatasi::Hatali);
        };
        let kimlik = Kimlik { ad, rol: kullanici.rol };
        let anahtar = rastgele_anahtar();
        let simdi = Instant::now();
        let sure = self.oturum_suresi.lock().map(|s| *s).unwrap_or(OTURUM_SURESI);
        let mut o = self.oturumlar.lock().map_err(|_| GirisHatasi::Sunucu("kilit".into()))?;
        o.retain(|_, ot| ot.bitis > simdi);
        o.insert(
            anahtar.clone(),
            Oturum {
                kimlik: kimlik.clone(),
                hash,
                bitis: simdi + sure,
                iptal: tokio::sync::watch::channel(()).0,
            },
        );
        Ok((anahtar, kimlik))
    }

    /// Kilit kontrolü + deneme kaydı + Argon2 doğrulaması. Doğruysa doğrulanan hash döner ve o adın
    /// denemeleri sıfırlanır. Giriş ve şifre değiştirme aynı sayacı paylaşır.
    async fn sifreyi_dene(&self, ad: &str, sifre: String) -> Result<Option<String>, GirisHatasi> {
        self.deneme_ayir(ad)?;
        let _izin = self
            .dogrulama
            .acquire()
            .await
            .map_err(|_| GirisHatasi::Sunucu("doğrulama kapalı".into()))?;
        let kayitli = self
            .kilitle()
            .map_err(GirisHatasi::Sunucu)?
            .iter()
            .find(|k| k.ad == ad)
            .map(|k| k.hash.clone());
        let denenecek = kayitli.clone().unwrap_or_else(|| self.bos_hash.clone());
        // Argon2 bilerek yavaştır; async iş parçacığını bloklamamak için ayrı thread'de.
        let dogru = tokio::task::spawn_blocking(move || sifre_dogru_mu(&sifre, &denenecek))
            .await
            .unwrap_or(false);
        let sonuc = kayitli.filter(|_| dogru);
        if sonuc.is_some() {
            if let Ok(mut d) = self.denemeler.lock() {
                d.retain(|(_, a)| a != ad);
            }
        }
        Ok(sonuc)
    }

    /// Kilitli değilse bu denemeyi (henüz sonucu belli olmadan) kaydeder.
    /// Kontrol ve kayıt aynı kilit altında: arada başka bir istek araya giremez.
    fn deneme_ayir(&self, ad: &str) -> Result<(), GirisHatasi> {
        let mut d = self.denemeler.lock().map_err(|_| GirisHatasi::Sunucu("kilit".into()))?;
        let simdi = Instant::now();
        while d
            .front()
            .is_some_and(|(t, _)| simdi.duration_since(*t) > KILIT_PENCERESI)
        {
            d.pop_front();
        }
        let bu_ad: Vec<Instant> = d.iter().filter(|(_, a)| a == ad).map(|(t, _)| *t).collect();
        let kilit_basi = if bu_ad.len() >= KILIT_DENEME {
            bu_ad.first().copied()
        } else if d.len() >= KILIT_TOPLAM {
            d.front().map(|(t, _)| *t)
        } else {
            None
        };
        if let Some(ilk) = kilit_basi {
            let kalan = KILIT_PENCERESI.saturating_sub(simdi.duration_since(ilk));
            return Err(GirisHatasi::Kilitli {
                kalan_sn: kalan.as_secs() + 1,
            });
        }
        d.push_back((simdi, ad.to_string()));
        Ok(())
    }

    /// Testler için: yeni oturumların süresini kısaltır.
    #[cfg(test)]
    pub fn oturum_suresi_ayarla(&self, sure: Duration) {
        if let Ok(mut s) = self.oturum_suresi.lock() {
            *s = sure;
        }
    }

    /// Geçerli oturumun sahibi; oturum yoksa ya da süresi dolduysa None.
    pub fn oturum_kimligi(&self, anahtar: &str) -> Option<Kimlik> {
        let o = self.oturumlar.lock().ok()?;
        let ot = o.get(anahtar).filter(|ot| ot.bitis > Instant::now())?;
        Some(ot.kimlik.clone())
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

    /// Kullanıcının kendi şifresini değiştirmesi; bu oturum dışındaki oturumlarını kapatır.
    pub async fn sifre_degistir(
        &self,
        ad: &str,
        eski: String,
        yeni: String,
        bu_oturum: &str,
        denetle: impl FnOnce() -> Result<(), String>,
    ) -> Result<(), String> {
        if yeni.chars().count() < EN_KISA_SIFRE {
            return Err(format!("Yeni şifre en az {EN_KISA_SIFRE} karakter olmalı."));
        }
        if yeni.len() > 256 {
            return Err("Yeni şifre çok uzun.".to_string());
        }
        let eski_hash = match self.sifreyi_dene(ad, eski).await {
            Ok(Some(h)) => h,
            Ok(None) => return Err("Mevcut şifre hatalı.".to_string()),
            Err(GirisHatasi::Kilitli { kalan_sn }) => {
                return Err(format!("Çok fazla hatalı deneme. {kalan_sn} sn sonra tekrar deneyin."))
            }
            Err(h) => return Err(format!("{h:?}")),
        };
        let yeni_hash = tokio::task::spawn_blocking(move || sifre_hashle(&yeni))
            .await
            .map_err(|e| e.to_string())??;
        let degisiklik = |l: &mut Vec<Kullanici>| {
            let k = bul(l, ad)?;
            // Araya giren bir sıfırlama bu değişiklikle ezilmesin.
            if k.hash != eski_hash {
                return Err(String::from("Şifre bu sırada değiştirilmiş; yeniden giriş yapın."));
            }
            k.hash = yeni_hash.clone();
            Ok(())
        };
        // Bu oturum yeni hash'e bağlanır; yoksa değişiklik onu da kapatırdı. Dosya yazılamazsa bu oturum da
        // kapanır (yeniden giriş gerekir), şifre eskisi kalır.
        self.degistir(degisiklik, || {
            denetle()?;
            if let Ok(mut o) = self.oturumlar.lock() {
                if let Some(ot) = o.get_mut(bu_oturum).filter(|ot| ot.kimlik.ad == ad) {
                    ot.hash = yeni_hash.clone();
                }
            }
            Ok(())
        })
    }

    /// Kayıtlı kullanıcı adının yazılı hali; kayıtlı değilse None (denetim kaydına ham girdi yazılmasın).
    pub fn kayitli_ad(&self, ad: &str) -> Option<String> {
        let ad = ad_duzelt(ad);
        self.kilitle().ok()?.iter().any(|k| k.ad == ad).then_some(ad)
    }

    /// Kullanıcılar (hash'siz).
    pub fn listele(&self) -> Vec<Kimlik> {
        let _ = self.tazele();
        let Ok(k) = self.kilitle() else {
            return Vec::new();
        };
        k.iter()
            .map(|k| Kimlik {
                ad: k.ad.clone(),
                rol: k.rol,
            })
            .collect()
    }

    /// Yeni kullanıcı; üretilen şifre bir kez döner.
    pub async fn kullanici_ekle(
        &self,
        ad: &str,
        rol: Rol,
        denetle: impl FnOnce() -> Result<(), String>,
    ) -> Result<String, String> {
        let (sifre, hash) = sifre_ve_hash().await?;
        self.degistir(|l| listeye_ekle(l, ad, rol, hash), denetle)?;
        Ok(sifre)
    }

    /// Yeni rastgele şifre verir; kullanıcının bütün oturumları kapanır.
    pub async fn sifre_sifirla(
        &self,
        ad: &str,
        denetle: impl FnOnce() -> Result<(), String>,
    ) -> Result<String, String> {
        let (sifre, hash) = sifre_ve_hash().await?;
        let islem = |l: &mut Vec<Kullanici>| {
            bul(l, ad)?.hash = hash;
            Ok(())
        };
        self.degistir(islem, denetle)?;
        Ok(sifre)
    }

    pub fn rol_degistir(&self, ad: &str, rol: Rol, denetle: impl FnOnce() -> Result<(), String>) -> Result<(), String> {
        let islem = |l: &mut Vec<Kullanici>| {
            bul(l, ad)?.rol = rol;
            Ok(())
        };
        self.degistir(islem, denetle)
    }

    pub fn kullanici_sil(&self, ad: &str, denetle: impl FnOnce() -> Result<(), String>) -> Result<(), String> {
        let islem = |l: &mut Vec<Kullanici>| {
            bul(l, ad)?;
            l.retain(|k| k.ad != ad);
            Ok(())
        };
        self.degistir(islem, denetle)
    }
}

/// `--kullanici-ekle`: yerelden kullanıcı oluşturur (ilk yönetici dahil). Üretilen şifreyi döner.
pub fn yerelden_ekle(
    yol: &Path,
    eski_hash: &Path,
    ad: &str,
    rol: Rol,
    denetle: impl FnOnce() -> Result<(), String>,
) -> Result<String, String> {
    let mut l = match oku_ya_da_tasi(yol, eski_hash) {
        Ok((l, _)) => l,
        Err(h) if h.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(h) => return Err(h.to_string()),
    };
    let sifre = rastgele_sifre();
    listeye_ekle(&mut l, ad, rol, sifre_hashle(&sifre)?)?;
    yonetici_kalmali(&l)?;
    denetle()?;
    yaz(yol, &l).map_err(|h| h.to_string())?;
    Ok(sifre)
}

/// `--kullanici-sifirla`: kullanıcıya yerelden yeni şifre verir.
pub fn yerelden_sifirla(
    yol: &Path,
    eski_hash: &Path,
    ad: &str,
    denetle: impl FnOnce() -> Result<(), String>,
) -> Result<String, String> {
    let (mut l, _) = oku_ya_da_tasi(yol, eski_hash).map_err(|h| match h.kind() {
        io::ErrorKind::NotFound => String::from("henüz kullanıcı yok (--kullanici-ekle AD --rol yonetici)"),
        _ => h.to_string(),
    })?;
    let sifre = rastgele_sifre();
    bul(&mut l, &ad_duzelt(ad))?.hash = sifre_hashle(&sifre)?;
    denetle()?;
    yaz(yol, &l).map_err(|h| h.to_string())?;
    Ok(sifre)
}

fn bul<'a>(l: &'a mut [Kullanici], ad: &str) -> Result<&'a mut Kullanici, String> {
    l.iter_mut()
        .find(|k| k.ad == ad)
        .ok_or_else(|| String::from("Kullanıcı bulunamadı."))
}

fn listeye_ekle(l: &mut Vec<Kullanici>, ad: &str, rol: Rol, hash: String) -> Result<(), String> {
    let ad = ad_duzelt(ad);
    if !ad_gecerli(&ad) {
        return Err(String::from(
            "Kullanıcı adı 2-32 karakter olmalı; harfle başlamalı; yalnızca a-z, 0-9, nokta, tire, alt çizgi.",
        ));
    }
    if l.iter().any(|k| k.ad == ad) {
        return Err(format!("Kullanıcı zaten var: {ad}"));
    }
    l.push(Kullanici { ad, rol, hash });
    Ok(())
}

fn yonetici_kalmali(l: &[Kullanici]) -> Result<(), String> {
    if l.iter().any(|k| k.rol == Rol::Yonetici) {
        Ok(())
    } else {
        Err(String::from("En az bir yönetici olmalı."))
    }
}

fn ad_duzelt(ad: &str) -> String {
    ad.trim().to_ascii_lowercase()
}

fn ad_gecerli(ad: &str) -> bool {
    (2..=32).contains(&ad.len())
        && ad.starts_with(|c: char| c.is_ascii_lowercase())
        && ad
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '-' | '_'))
}

/// Kullanıcı dosyasını okur ve denetler. Hata metni dosya içeriği (hash) taşımaz.
fn oku(yol: &Path) -> io::Result<Vec<Kullanici>> {
    let metin = fs::read_to_string(yol)?;
    let d: KullaniciDosyasi = serde_json::from_str(&metin).map_err(|h| {
        io::Error::other(format!(
            "kullanıcı dosyası çözülemedi (satır {}, sütun {})",
            h.line(),
            h.column()
        ))
    })?;
    if d.surum != 1 {
        return Err(io::Error::other("kullanıcı dosyasının sürümü bilinmiyor"));
    }
    for (i, k) in d.kullanicilar.iter().enumerate() {
        let tekrar = d.kullanicilar.iter().take(i).any(|o| o.ad == k.ad);
        if !ad_gecerli(&k.ad) || tekrar || PasswordHash::new(&k.hash).is_err() {
            return Err(io::Error::other(format!(
                "kullanıcı dosyasında {}. kayıt geçersiz",
                i + 1
            )));
        }
    }
    yonetici_kalmali(&d.kullanicilar).map_err(io::Error::other)?;
    Ok(d.kullanicilar)
}

/// Dosya yoksa eski tek şifrenin hash'ini `yonetici` kullanıcısı olarak taşır. İkinci değer: taşındı mı.
fn oku_ya_da_tasi(yol: &Path, eski_hash: &Path) -> io::Result<(Vec<Kullanici>, bool)> {
    match oku(yol) {
        Err(h) if h.kind() == io::ErrorKind::NotFound => {}
        sonuc => return sonuc.map(|l| (l, false)),
    }
    let hash = fs::read_to_string(eski_hash)?.trim().to_string();
    if PasswordHash::new(&hash).is_err() {
        return Err(io::Error::other(format!("{} geçersiz", eski_hash.display())));
    }
    let l = vec![Kullanici {
        ad: TASINAN_AD.to_string(),
        rol: Rol::Yonetici,
        hash,
    }];
    yaz(yol, &l)?;
    Ok((l, true))
}

fn yaz(yol: &Path, l: &[Kullanici]) -> io::Result<()> {
    let metin = serde_json::to_string_pretty(&KullaniciDosyasi {
        surum: 1,
        kullanicilar: l.to_vec(),
    })
    .map_err(io::Error::other)?;
    let gecici = yol.with_extension("json.tmp");
    fs::write(&gecici, metin)?;
    fs::rename(&gecici, yol)
}

async fn sifre_ve_hash() -> Result<(String, String), String> {
    tokio::task::spawn_blocking(|| {
        let sifre = rastgele_sifre();
        sifre_hashle(&sifre).map(|h| (sifre, h))
    })
    .await
    .map_err(|e| e.to_string())?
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

    fn iz() -> Result<(), String> {
        Ok(())
    }

    struct Ortam {
        dizin: PathBuf,
        yol: PathBuf,
        eski: PathBuf,
    }

    impl Ortam {
        fn yeni(ad: &str) -> Self {
            let dizin = std::env::temp_dir().join(format!("pg-giris-{}-{ad}", std::process::id()));
            let _ = fs::remove_dir_all(&dizin);
            fs::create_dir_all(&dizin).unwrap();
            Ortam {
                yol: dizin.join("panel-kullanicilar.json"),
                eski: dizin.join("panel-sifre.hash"),
                dizin,
            }
        }

        /// Yöneticisi `ayse` olan kurulum: (giriş, ayse'nin şifresi).
        fn kur(&self) -> (GirisYoneticisi, String) {
            let sifre = yerelden_ekle(&self.yol, &self.eski, "ayse", Rol::Yonetici, iz).unwrap();
            (GirisYoneticisi::yukle(&self.yol, &self.eski).unwrap().0, sifre)
        }
    }

    impl Drop for Ortam {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dizin);
        }
    }

    async fn gir(g: &GirisYoneticisi, ad: &str, sifre: &str) -> Result<String, GirisHatasi> {
        g.giris_yap(ad, sifre.to_string()).await.map(|(a, _)| a)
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
    async fn yerelden_eklenen_yonetici_girer() {
        let o = Ortam::yeni("ilk");
        // Hiç kullanıcı ve eski şifre yok: panel kurulamaz; ilk kullanıcı yönetici olmalı.
        assert_eq!(
            GirisYoneticisi::yukle(&o.yol, &o.eski).err().map(|h| h.kind()),
            Some(io::ErrorKind::NotFound)
        );
        assert!(yerelden_ekle(&o.yol, &o.eski, "ali", Rol::Analist, iz).is_err());
        assert!(!o.yol.exists());
        let (g, sifre) = o.kur();
        let icerik = fs::read_to_string(&o.yol).unwrap();
        assert!(icerik.contains("$argon2id$") && !icerik.contains(&sifre));

        assert_eq!(gir(&g, "ayse", "yanlis").await, Err(GirisHatasi::Hatali));
        // Olmayan kullanıcı aynı hatayı alır.
        assert_eq!(gir(&g, "yok", &sifre).await, Err(GirisHatasi::Hatali));
        let (anahtar, kimlik) = g.giris_yap(" AYSE ", sifre).await.unwrap();
        assert_eq!((kimlik.ad.as_str(), kimlik.rol), ("ayse", Rol::Yonetici));
        assert_eq!(g.oturum_kimligi(&anahtar), Some(kimlik));
        g.cikis(&anahtar);
        assert_eq!(g.oturum_kimligi(&anahtar), None);
    }

    /// Eski tek şifreli kurulum: aynı şifre `yonetici` adıyla çalışır, eski dosya yerinde kalır.
    #[tokio::test]
    async fn eski_tek_sifre_tasinir() {
        let o = Ortam::yeni("goc");
        fs::write(&o.eski, sifre_hashle("eski-panel-sifresi").unwrap()).unwrap();
        let (g, tasindi) = GirisYoneticisi::yukle(&o.yol, &o.eski).unwrap();
        assert!(tasindi && o.eski.exists());
        assert!(gir(&g, TASINAN_AD, "eski-panel-sifresi").await.is_ok());
        assert!(
            !GirisYoneticisi::yukle(&o.yol, &o.eski).unwrap().1,
            "ikinci açılışta taşınmaz"
        );

        // Taşımadan önce CLI ile kullanıcı eklenirse eski şifre kaybolmaz.
        fs::remove_file(&o.yol).unwrap();
        yerelden_ekle(&o.yol, &o.eski, "ali", Rol::Analist, iz).unwrap();
        let (g, _) = GirisYoneticisi::yukle(&o.yol, &o.eski).unwrap();
        assert_eq!(g.listele().len(), 2);
    }

    #[test]
    fn ad_kurallari_ve_bozuk_dosya() {
        for ad in ["a", "1ali", "ali veli", "ali:x", "çağla", "../x", &"a".repeat(33)] {
            assert!(!ad_gecerli(ad), "{ad}");
        }
        assert!(ad_gecerli("ali.veli-2_x"));
        let o = Ortam::yeni("bozuk");
        fs::write(
            &o.yol,
            r#"{"surum":1,"kullanicilar":[{"ad":"ali","rol":"yonetici","hash":"gizli"}]}"#,
        )
        .unwrap();
        fs::write(&o.eski, sifre_hashle("eski-panel-sifresi").unwrap()).unwrap();
        // Bozuk dosya eski şifreye DÜŞMEZ ve hata içeriği göstermez.
        let h = GirisYoneticisi::yukle(&o.yol, &o.eski).err().unwrap().to_string();
        assert!(h.contains("geçersiz") && !h.contains("gizli"), "{h}");
    }

    #[tokio::test]
    async fn bes_yanlis_denemeden_sonra_yalniz_o_ad_kilitlenir() {
        let o = Ortam::yeni("kilit");
        let (g, sifre) = o.kur();
        let ali = g.kullanici_ekle("ali", Rol::Analist, iz).await.unwrap();
        for _ in 0..KILIT_DENEME {
            assert_eq!(gir(&g, "ayse", "yanlis").await, Err(GirisHatasi::Hatali));
        }
        // Doğru şifre bile kilit süresince reddedilir.
        assert!(matches!(
            gir(&g, "ayse", &sifre).await,
            Err(GirisHatasi::Kilitli { .. })
        ));
        // Başka kullanıcı etkilenmez; onun girişi de ayse'nin kilidini açmaz.
        assert!(gir(&g, "ali", &ali).await.is_ok());
        assert!(matches!(
            gir(&g, "ayse", &sifre).await,
            Err(GirisHatasi::Kilitli { .. })
        ));
    }

    /// Her denemede ad değiştirerek sınır aşılamaz.
    #[tokio::test]
    async fn toplam_deneme_siniri() {
        let o = Ortam::yeni("toplam");
        let (g, sifre) = o.kur();
        for i in 0..KILIT_TOPLAM {
            assert_eq!(gir(&g, &format!("ad{i}"), "yanlis").await, Err(GirisHatasi::Hatali));
        }
        assert!(matches!(
            gir(&g, "ayse", &sifre).await,
            Err(GirisHatasi::Kilitli { .. })
        ));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn paralel_denemeler_kilidi_asamaz() {
        let o = Ortam::yeni("paralel");
        let g = std::sync::Arc::new(o.kur().0);
        let mut gorevler = tokio::task::JoinSet::new();
        for _ in 0..20 {
            let g = g.clone();
            gorevler.spawn(async move { gir(&g, "ayse", "yanlis").await });
        }
        let mut denenen = 0;
        while let Some(sonuc) = gorevler.join_next().await {
            if sonuc.unwrap() == Err(GirisHatasi::Hatali) {
                denenen += 1;
            }
        }
        // Şifre gerçekten en fazla KILIT_DENEME kez denenmiş olmalı, gerisi kilide takılmalı.
        assert!(denenen <= KILIT_DENEME, "{denenen} deneme kilide takılmadı");
    }

    #[tokio::test]
    async fn sifre_degistirme_de_kilide_tabi() {
        let o = Ortam::yeni("degistir-kilit");
        let (g, sifre) = o.kur();
        let a = gir(&g, "ayse", &sifre).await.unwrap();
        for _ in 0..KILIT_DENEME {
            assert!(g
                .sifre_degistir("ayse", "yanlis".into(), "yeni-uzun-sifre".into(), &a, iz)
                .await
                .is_err());
        }
        // Doğru mevcut şifre bile kilit süresince kabul edilmez; şifre değişmemiş olmalı.
        assert!(g
            .sifre_degistir("ayse", sifre.clone(), "yeni-uzun-sifre".into(), &a, iz)
            .await
            .is_err());
        assert!(matches!(
            gir(&g, "ayse", &sifre).await,
            Err(GirisHatasi::Kilitli { .. })
        ));
    }

    #[tokio::test]
    async fn sifre_degisince_yalniz_o_kullanicinin_diger_oturumlari_kapanir() {
        let o = Ortam::yeni("degistir");
        let (g, sifre) = o.kur();
        let ali = g.kullanici_ekle("ali", Rol::Analist, iz).await.unwrap();
        let a = gir(&g, "ayse", &sifre).await.unwrap();
        let b = gir(&g, "ayse", &sifre).await.unwrap();
        let c = gir(&g, "ali", &ali).await.unwrap();

        assert!(g
            .sifre_degistir("ayse", sifre.clone(), "kisa".into(), &a, iz)
            .await
            .is_err());
        g.sifre_degistir("ayse", sifre.clone(), "yeni-uzun-sifre".into(), &a, iz)
            .await
            .unwrap();

        assert!(g.oturum_kimligi(&a).is_some());
        assert!(g.oturum_kimligi(&b).is_none());
        assert!(g.oturum_kimligi(&c).is_some());
        assert_eq!(gir(&g, "ayse", &sifre).await, Err(GirisHatasi::Hatali));
        assert!(gir(&g, "ayse", "yeni-uzun-sifre").await.is_ok());
    }

    #[tokio::test]
    async fn silme_rol_ve_sifirlama_oturumu_kapatir() {
        let o = Ortam::yeni("yonetim");
        let (g, sifre) = o.kur();
        let y = gir(&g, "ayse", &sifre).await.unwrap();
        let s = g.kullanici_ekle("ali", Rol::Yonetici, iz).await.unwrap();
        assert!(
            g.kullanici_ekle("Ali", Rol::Analist, iz).await.is_err(),
            "aynı ad ikinci kez"
        );

        let a = gir(&g, "ali", &s).await.unwrap();
        g.rol_degistir("ali", Rol::Analist, iz).unwrap();
        assert!(g.oturum_kimligi(&a).is_none(), "rolü düşen oturum açık kaldı");

        let a = gir(&g, "ali", &s).await.unwrap();
        let s2 = g.sifre_sifirla("ali", iz).await.unwrap();
        assert!(g.oturum_kimligi(&a).is_none(), "şifresi sıfırlanan oturum açık kaldı");
        assert_eq!(gir(&g, "ali", &s).await, Err(GirisHatasi::Hatali));

        let a = gir(&g, "ali", &s2).await.unwrap();
        g.kullanici_sil("ali", iz).unwrap();
        assert!(
            g.oturum_kimligi(&a).is_none(),
            "silinen kullanıcının oturumu açık kaldı"
        );
        assert!(g.oturum_kimligi(&y).is_some());

        // Son yönetici silinemez, rolü düşürülemez.
        assert!(g.kullanici_sil("ayse", iz).is_err());
        assert!(g.rol_degistir("ayse", Rol::Analist, iz).is_err());
        assert!(g.oturum_kimligi(&y).is_some());
    }

    /// Guard çalışırken CLI'nin yaptığı değişiklik görülür ve panelin sonraki yazması onu ezmez.
    #[tokio::test]
    async fn cli_degisikligi_gorulur_ve_ezilmez() {
        let o = Ortam::yeni("cli");
        let (g, sifre) = o.kur();
        let y = gir(&g, "ayse", &sifre).await.unwrap();
        let ali = yerelden_ekle(&o.yol, &o.eski, "ali", Rol::Analist, iz).unwrap();
        g.kullanici_ekle("veli", Rol::Analist, iz).await.unwrap();
        assert!(gir(&g, "ali", &ali).await.is_ok());
        assert_eq!(g.listele().len(), 3);
        yerelden_sifirla(&o.yol, &o.eski, "ayse", iz).unwrap();
        g.tazele().unwrap();
        assert!(g.oturum_kimligi(&y).is_none(), "CLI'de sıfırlanan oturum açık kaldı");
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
