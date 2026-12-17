// Canlı log takibi (`tail -f` benzeri), tokio ile async.
//
// Dosyanın sonuna yeni satır eklendikçe okur. Veri yoksa kısa süre bekler;
// beklerken iş parçacığını (thread) bloklamaz, tokio başka işleri (ör. Ctrl+C) dinleyebilir.
//
// Satır uzunluğu OKURKEN sınırlanır (satir.rs, Faz 7.10): `MAKS_SATIR`'dan uzun satırın kalanı yeni satıra kadar
// atlanır ve `uzun_satir` sayacı artar; tamamlanmış dev bir satır bile belleğe alınmaz.
// Geri çağırım bir future döner: alıcı yavaşsa (sınırlı kanal doluysa) okuma bekler (geri basınç), satır düşmez.

use crate::kaynak_sagligi::KaynakSagligi;
use crate::olay_kaydi::{DosyaParmakIzi, Konum};
use crate::satir::{SatirOkuyucu, Sonuc, MAKS_SATIR};
use same_file::Handle;
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::fs::{self, File};
use tokio::io::{AsyncBufReadExt, AsyncSeekExt, BufReader, SeekFrom};
use tokio::time::sleep;

/// Takibin nereden başlayacağı.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Baslangic {
    /// Yalnızca bundan sonra eklenen satırlar.
    Son,
    /// Dosyanın başından.
    Bastan,
    /// Kayıtlı konumdan (8.12): o konumdaki satır zaten işlenmiştir, sonrakinden devam. Konum bu dosyaya ait
    /// değilse (parmak izi farklı: rotasyon) ya da geçersizse baştan.
    Devam(String),
}

impl From<bool> for Baslangic {
    fn from(bastan: bool) -> Self {
        if bastan {
            Baslangic::Bastan
        } else {
            Baslangic::Son
        }
    }
}

/// Okunan dosyanın durumu: parmak izi ve (devam ederken) atlanacak son satır başı.
struct DosyaDurumu {
    parmak: Option<DosyaParmakIzi>,
    /// Bu bayta kadar (dahil) başlayan satırlar zaten işlenmiştir (8.12).
    atla_kadar: Option<u64>,
}

/// Kayıtlı konum (`dosya:<parmak>:<bayt>`) bu dosyaya aitse bayt konumu.
fn devam_noktasi(konum: &str, parmak: Option<DosyaParmakIzi>, boyut: u64) -> Option<u64> {
    let mut p = konum.strip_prefix("dosya:")?.rsplitn(2, ':');
    let bayt: u64 = p.next()?.parse().ok()?;
    let kayitli = p.next()?;
    (parmak?.to_string() == kayitli && bayt <= boyut).then_some(bayt)
}

/// Yeni veri yokken iki kontrol arasındaki bekleme.
const BEKLEME: Duration = Duration::from_millis(250);
/// Açılamayan kaynaklar için yeniden deneme aralığı.
pub const YENIDEN_DENEME: Duration = Duration::from_secs(5);
/// Boşta bu kadar turda bir erişim kontrolü (dosyayı yeniden açmayı dene; izin kaldırıldı mı, 8.13).
const ERISIM_KONTROLU_TUR: u32 = 8;

/// Kaynak sağlığı bildirimi: kayıt ve kaynak adı (8.13).
pub type SaglikBildirimi = Option<(std::sync::Arc<KaynakSagligi>, String)>;

/// `yol`daki dosyayı takip eder, her tam satır için `her_satir`ı çağırır (ve bekler).
/// `Son` ile var olan dosyanın eski satırları atlanır. Atlanan uzun satırlar `uzun_satir`a sayılır.
/// Her satırla dosyadaki konumu (parmak izi + satır başı baytı) verilir: kalıcı olay kimliği (8.2).
/// Açılışta eksik dosya için de takip sürer.
#[cfg(test)]
pub async fn takip_et<F, G>(
    yol: &Path,
    baslangic: impl Into<Baslangic>,
    uzun_satir: &AtomicU64,
    her_satir: F,
) -> io::Result<()>
where
    F: FnMut(String, Konum) -> G,
    G: std::future::Future<Output = ()>,
{
    takip_et_saglikli(yol, baslangic, uzun_satir, None, her_satir).await
}

/// `takip_et`, kaynak sağlığı bildirimiyle (8.13): erişim kontrolü (dosya var mı, açılabiliyor mu) ve okuma
/// hataları `saglik`a yazılır. Takip sırasında dosya silinir, izni kaldırılır ya da okuma hatası olursa görev
/// bitmez: bekler, yeniden açar. Geri gelen dosya aynıysa (parmak izi aynı, boyu yetiyor) kaldığı yerden sürer.
pub async fn takip_et_saglikli<F, G>(
    yol: &Path,
    baslangic: impl Into<Baslangic>,
    uzun_satir: &AtomicU64,
    saglik: SaglikBildirimi,
    mut her_satir: F,
) -> io::Result<()>
where
    F: FnMut(String, Konum) -> G,
    G: std::future::Future<Output = ()>,
{
    let bildir = |s: Bildirim| {
        if let Some((k, ad)) = &saglik {
            match s {
                Bildirim::Okundu => k.okundu(ad),
                Bildirim::Erisim => k.erisim_tamam(ad),
                Bildirim::Hata(tur) => k.hata(ad, &format!("{tur:?}")),
            }
        }
    };
    let mut bos_tur: u32 = 0;
    let mut baslangic = baslangic.into();
    let (mut okuyucu, mut kimlik) = ilk_acilis(yol, &mut baslangic, &bildir).await;
    let mut d = DosyaDurumu {
        parmak: parmak_izi_oku(yol).await,
        atla_kadar: None,
    };
    let mut konum: u64 = match baslangic {
        Baslangic::Bastan => 0,
        Baslangic::Son => okuyucu.seek(SeekFrom::End(0)).await?,
        Baslangic::Devam(k) => {
            let boyut = fs::metadata(yol).await?.len();
            match devam_noktasi(&k, d.parmak, boyut) {
                Some(bayt) => {
                    d.atla_kadar = Some(bayt);
                    okuyucu.seek(SeekFrom::Start(bayt)).await?
                }
                None => {
                    eprintln!(
                        "Bilgi: {}: kayıtlı okuma konumu bu dosyaya ait değil (döndürülmüş ya da değişmiş); baştan okunuyor",
                        yol.display()
                    );
                    0
                }
            }
        }
    };
    let mut satir = SatirOkuyucu::default();
    satir.konumdan_basla(konum);
    bildir(Bildirim::Erisim);

    loop {
        // Okuma hatası görevi bitirmez (8.13): bildir, bekle, yeniden aç (aynı dosyaysa kaldığı yerden).
        if let Err(h) = okuyucu.fill_buf().await {
            bildir(Bildirim::Hata(h.kind()));
            sleep(BEKLEME * 4).await;
            if let Ok((o, k)) = ac(yol).await {
                (okuyucu, kimlik) = (o, k);
                konum = yeniden_konumlan(&mut okuyucu, yol, &mut d, konum).await;
                satir.konumdan_basla(konum);
            }
            continue;
        }
        let veri = match okuyucu.fill_buf().await {
            Ok(v) => v,
            Err(_) => continue,
        };

        if veri.is_empty() {
            // Dosyanın sonundayız: yeni veri gelmesini bekle. Yarım satır (nginx yazarken yakaladık)
            // tamponda kalır, devamı gelince tamamlanır.
            sleep(BEKLEME).await;

            // Log rotation iki şekilde olur:
            // - copytruncate: aynı dosya kırpılır -> boyutu okuduğumuz yerden küçük olur.
            // - create: dosya yeniden adlandırılır (access.log -> access.log.1), yerine yenisi
            //   açılır -> yoldaki dosya artık açık tuttuğumuz dosya değildir.
            // Dosya o an yoksa (rotation tam ortasında) sadece beklemeye devam et.
            let yoldaki = match fs::metadata(yol).await {
                Ok(m) => m,
                Err(h) => {
                    // Dosya yok (silindi ya da rotasyonun ortası) ya da erişilemiyor: bildir, beklemeye devam.
                    bildir(Bildirim::Hata(h.kind()));
                    continue;
                }
            };
            bos_tur = bos_tur.wrapping_add(1);
            // Kopyala-kırp için boyut, yeniden adlandırıp yerine koyma için kimlik (boyutu ne olursa olsun).
            if yoldaki.len() < konum || yer_degisti(yol, kimlik.as_ref()).await {
                // Yeni dosyaya geçmeden önce eski dosyaya son anda yazılmış satırları oku.
                loop {
                    let veri = okuyucu.fill_buf().await?;
                    if veri.is_empty() {
                        break;
                    }
                    let b = satir.besle(veri);
                    okuyucu.consume(b.tuketilen);
                    konum += b.tuketilen as u64;
                    // Yol artık yeni dosyayı gösterebilir: parmak izi tembel hesaplanmaz.
                    satir_isle(
                        &mut satir,
                        b.sonuc,
                        b.uzun_basladi,
                        uzun_satir,
                        &mut d,
                        None,
                        &mut her_satir,
                    )
                    .await;
                }
                match satir.bitir() {
                    Some(crate::satir::Okunan::Satir(s)) => {
                        her_satir(s, Konum::dosya(d.parmak, satir.son_satir_basi())).await
                    }
                    Some(crate::satir::Okunan::Uzun) | None => {}
                }
                match ac(yol).await {
                    Ok((o, k)) => {
                        (okuyucu, kimlik) = (o, k);
                        d.atla_kadar = None;
                        konum = yeniden_konumlan(&mut okuyucu, yol, &mut d, konum).await;
                        satir.konumdan_basla(konum);
                        bildir(Bildirim::Erisim);
                    }
                    // Yeni dosya açılamıyor (izin): bildir, sonraki turda yeniden denenir.
                    Err(h) => bildir(Bildirim::Hata(h.kind())),
                }
            } else if bos_tur.is_multiple_of(ERISIM_KONTROLU_TUR) {
                // Erişim kontrolü: açık tanıtıcıdan okumak sürse de dosya yeniden açılabiliyor mu (izin, 8.13).
                match File::open(yol).await {
                    Ok(_) => bildir(Bildirim::Erisim),
                    Err(h) => bildir(Bildirim::Hata(h.kind())),
                }
            }
            continue;
        }

        let b = satir.besle(veri);
        okuyucu.consume(b.tuketilen);
        konum += b.tuketilen as u64;
        bildir(Bildirim::Okundu);
        satir_isle(
            &mut satir,
            b.sonuc,
            b.uzun_basladi,
            uzun_satir,
            &mut d,
            Some(yol),
            &mut her_satir,
        )
        .await;
    }
}

/// Yalnızca ilk denemede bulunmayan dosyanın bütün satırları yenidir. İzin hatasıyla başlayan
/// takipte dosya daha sonra kaybolsa bile geçmişi okuma. Kayıtlı konumu her durumda koru.
async fn ilk_acilis(
    yol: &Path,
    baslangic: &mut Baslangic,
    bildir: impl Fn(Bildirim),
) -> (BufReader<File>, Option<Handle>) {
    let mut ilk = true;
    loop {
        match ac(yol).await {
            Ok(dosya) => return dosya,
            Err(h) => {
                if ilk {
                    if h.kind() == io::ErrorKind::NotFound && *baslangic == Baslangic::Son {
                        *baslangic = Baslangic::Bastan;
                    }
                    let ad = crate::alert::kontrol_kacir(&yol.to_string_lossy());
                    eprintln!("Uyarı: {ad} açılamıyor ({:?}), yeniden denenecek", h.kind());
                    ilk = false;
                }
                bildir(Bildirim::Hata(h.kind()));
                sleep(YENIDEN_DENEME).await;
            }
        }
    }
}

/// Sağlık bildirimi türü.
enum Bildirim {
    Okundu,
    Erisim,
    Hata(io::ErrorKind),
}

/// Yeniden açılan dosyada nereden devam edileceği: aynı dosya geri geldiyse (parmak izi aynı, boyu yetiyor) kaldığı
/// yer (`konum`), değilse (yeni dosya, kırpılmış) baş. Parmak izi ve okuyucu konumu güncellenir.
async fn yeniden_konumlan(okuyucu: &mut BufReader<File>, yol: &Path, d: &mut DosyaDurumu, konum: u64) -> u64 {
    let yeni = parmak_izi_oku(yol).await;
    let boy = fs::metadata(yol).await.map(|m| m.len()).unwrap_or(0);
    let ayni = yeni.is_some() && yeni == d.parmak && boy >= konum;
    d.parmak = yeni;
    if ayni && okuyucu.seek(SeekFrom::Start(konum)).await.is_ok() {
        konum
    } else {
        0
    }
}

/// Bir besleme adımının sonucunu uygular: tamamlanan satırı verir, aşılan sınırı sayar.
/// `tembel_yol`: parmak izi henüz yoksa (ilk satır yarımdı) bu yoldan yeniden hesaplanır.
async fn satir_isle<F: FnMut(String, Konum) -> G, G: std::future::Future<Output = ()>>(
    satir: &mut SatirOkuyucu,
    sonuc: Sonuc,
    uzun_basladi: bool,
    uzun_satir: &AtomicU64,
    d: &mut DosyaDurumu,
    tembel_yol: Option<&Path>,
    her_satir: &mut F,
) {
    if uzun_basladi {
        uzun_satir.fetch_add(1, Ordering::Relaxed);
        eprintln!("Uyarı: {MAKS_SATIR} bayttan uzun satır atlandı");
    }
    if sonuc == Sonuc::Satir {
        if let Some(sinir) = d.atla_kadar {
            if satir.son_satir_basi() <= sinir {
                let _ = satir.al();
                return;
            }
            d.atla_kadar = None;
        }
        if let (None, Some(yol)) = (d.parmak, tembel_yol) {
            d.parmak = parmak_izi_oku(yol).await;
        }
        let konum = Konum::dosya(d.parmak, satir.son_satir_basi());
        her_satir(satir.al(), konum).await;
    }
}

/// Dosyanın parmak izi (8.2). Okunamazsa ya da ilk satır yarımsa `None` (konumda `-` görünür).
async fn parmak_izi_oku(yol: &Path) -> Option<DosyaParmakIzi> {
    let yol = yol.to_path_buf();
    tokio::task::spawn_blocking(move || DosyaParmakIzi::dosyadan(&yol))
        .await
        .ok()
        .and_then(Result::ok)
        .flatten()
}

/// Dosyayı açar ve kimliğini alır. Kimlik (`same_file::Handle`, 7.13): Unix'te aygıt + inode (önceki
/// davranışla aynı), Windows'ta birim seri numarası + dosya dizini. Oluşturulma zamanına (`created()`)
/// BAKILMAZ: NTFS "dosya sistemi tünellemesi" aynı adla hızla yeniden oluşturulan dosyaya eski oluşturma
/// zamanını verebilir. Kimlik alınamazsa (beklenmez) yalnızca boyut kontrolü kalır.
async fn ac(yol: &Path) -> io::Result<(BufReader<File>, Option<Handle>)> {
    let std_dosya = std::fs::File::open(yol)?;
    let kimlik = std_dosya.try_clone().and_then(Handle::from_file).ok();
    Ok((BufReader::new(File::from_std(std_dosya)), kimlik))
}

/// Yoldaki dosya, açık tuttuğumuz dosyadan farklı mı (yeniden adlandırıp yerine yenisini koyma).
async fn yer_degisti(yol: &Path, acik: Option<&Handle>) -> bool {
    let Some(acik) = acik else {
        return false;
    };
    let yol = yol.to_path_buf();
    match tokio::task::spawn_blocking(move || Handle::from_path(yol)).await {
        Ok(Ok(yoldaki)) => yoldaki != *acik,
        // Dosya o an yok ya da açılamıyor (değişimin tam ortası): bir sonraki turda yeniden bakılır.
        _ => false,
    }
}

#[cfg(test)]
mod testler {
    use super::*;
    use std::path::PathBuf;
    use tokio::io::AsyncWriteExt;
    use tokio::time::timeout;

    /// Her test için ayrı geçici dosya yolu.
    fn gecici_dosya(ad: &str) -> PathBuf {
        std::env::temp_dir().join(format!("portfoy-guard-test-{}-{ad}.log", std::process::id()))
    }

    async fn ekle(yol: &Path, metin: &[u8]) {
        let mut dosya = fs::OpenOptions::new().append(true).open(yol).await.unwrap();
        dosya.write_all(metin).await.unwrap();
        dosya.flush().await.unwrap();
    }

    /// Takibi `sure` boyunca çalıştırır; bu sırada `yazici` dosyaya ekleme yapar.
    async fn calistir(yol: &Path, bastan: bool, yazici: impl std::future::Future<Output = ()>) -> Vec<String> {
        calistir_sayacli(yol, bastan, yazici).await.0
    }

    /// Okunan satırlar ve atlanan uzun satır sayısı.
    async fn calistir_sayacli(
        yol: &Path,
        bastan: bool,
        yazici: impl std::future::Future<Output = ()>,
    ) -> (Vec<String>, u64) {
        let mut satirlar = Vec::new();
        let uzun = AtomicU64::new(0);
        let takip = takip_et(yol, bastan, &uzun, |s: String, _konum| {
            satirlar.push(s);
            async {}
        });
        // İkisini aynı anda yürüt; takip hiç bitmediği için zaman aşımıyla keseriz.
        let _ = timeout(Duration::from_millis(1500), async { tokio::join!(takip, yazici) }).await;
        (satirlar, uzun.load(Ordering::Relaxed))
    }

    #[tokio::test]
    async fn sonradan_eklenen_satirlar_okunur() {
        let yol = gecici_dosya("ekleme");
        fs::write(&yol, "eski satir\n").await.unwrap();

        let satirlar = calistir(&yol, false, async {
            sleep(Duration::from_millis(300)).await;
            ekle(&yol, b"yeni 1\nyeni 2\n").await;
        })
        .await;

        // "eski satir" atlanmalı: bastan = false.
        assert_eq!(satirlar, vec!["yeni 1", "yeni 2"]);
        let _ = fs::remove_file(&yol).await;
    }

    #[tokio::test]
    async fn yarim_satir_tamamlaninca_tek_satir_olur() {
        let yol = gecici_dosya("yarim");
        fs::write(&yol, "").await.unwrap();

        let satirlar = calistir(&yol, true, async {
            ekle(&yol, b"203.0.113.45 - - [yar").await;
            sleep(Duration::from_millis(400)).await;
            ekle(&yol, b"im]\r\n").await;
        })
        .await;

        assert_eq!(satirlar, vec!["203.0.113.45 - - [yarim]"]);
        let _ = fs::remove_file(&yol).await;
    }

    #[tokio::test]
    async fn gecersiz_utf8_programi_durdurmaz() {
        let yol = gecici_dosya("utf8");
        fs::write(&yol, b"once\n\xff\xfe bozuk\nsonra\n").await.unwrap();

        let satirlar = calistir(&yol, true, async {}).await;

        assert_eq!(satirlar, vec!["once", "\u{fffd}\u{fffd} bozuk", "sonra"]);
        let _ = fs::remove_file(&yol).await;
    }

    #[tokio::test]
    async fn kirpilan_dosya_bastan_okunur() {
        let yol = gecici_dosya("kirpma");
        fs::write(&yol, "uzun eski satir 1\nuzun eski satir 2\n").await.unwrap();

        let satirlar = calistir(&yol, false, async {
            sleep(Duration::from_millis(300)).await;
            // Log rotation: dosya boşaltılıp yeniden yazılıyor.
            fs::write(&yol, "yeni\n").await.unwrap();
        })
        .await;

        assert_eq!(satirlar, vec!["yeni"]);
        let _ = fs::remove_file(&yol).await;
    }

    #[tokio::test]
    async fn yeniden_adlandirilan_dosya_takip_edilir() {
        let yol = gecici_dosya("rotate");
        let eski_ad = yol.with_extension("log.1");
        let _ = fs::remove_file(&eski_ad).await;
        fs::write(&yol, "baslangicta var olan uzun bir satir\n").await.unwrap();

        let satirlar = calistir(&yol, false, async {
            sleep(Duration::from_millis(300)).await;
            // nginx eski dosyaya son bir satır yazar...
            ekle(&yol, b"rotation oncesi son satir\n").await;
            // ...logrotate (create modu) dosyayı yeniden adlandırıp yerine yenisini açar...
            fs::rename(&yol, &eski_ad).await.unwrap();
            fs::write(&yol, "").await.unwrap();
            sleep(Duration::from_millis(400)).await;
            // ...nginx artık yeni dosyaya yazar.
            ekle(&yol, b"yeni dosyada\n").await;
        })
        .await;

        assert_eq!(satirlar, vec!["rotation oncesi son satir", "yeni dosyada"]);
        let _ = fs::remove_file(&yol).await;
        let _ = fs::remove_file(&eski_ad).await;
    }

    #[tokio::test]
    async fn tamamlanmis_dev_satir_atlanir_sonrakiler_okunur() {
        let yol = gecici_dosya("dev");
        let mut veri = b"once\n".to_vec();
        veri.extend(std::iter::repeat_n(b'x', 10 * 1024 * 1024));
        veri.extend_from_slice(b"\nsonra\n");
        fs::write(&yol, &veri).await.unwrap();

        let (satirlar, uzun) = calistir_sayacli(&yol, true, async {}).await;

        assert_eq!(satirlar, vec!["once", "sonra"], "dev satır belleğe alınıp verildi");
        assert_eq!(uzun, 1);
        let _ = fs::remove_file(&yol).await;
    }

    /// Eski dosya yeniden adlandırılıp yerine `yeni_icerik`le yeni dosya konur; sonra yeni dosyaya eklenir.
    async fn degisim_senaryosu(ad: &str, yeni_icerik: &'static [u8]) -> Vec<String> {
        let yol = gecici_dosya(ad);
        let eski_ad = yol.with_extension("log.1");
        let _ = fs::remove_file(&eski_ad).await;
        fs::write(&yol, "eski-1\n").await.unwrap();

        let satirlar = calistir(&yol, true, async {
            sleep(Duration::from_millis(400)).await;
            fs::rename(&yol, &eski_ad).await.unwrap();
            fs::write(&yol, yeni_icerik).await.unwrap();
            sleep(Duration::from_millis(500)).await;
            ekle(&yol, b"yeni-son\n").await;
        })
        .await;
        let _ = fs::remove_file(&yol).await;
        let _ = fs::remove_file(&eski_ad).await;
        satirlar
    }

    /// Okuma konumuna (7 bayt) EŞİT boyutlu yeni dosya: boyut kontrolü bunu göremez.
    #[tokio::test]
    async fn esit_boyutlu_yeni_dosyaya_gecilir() {
        let satirlar = degisim_senaryosu("esit", b"yeni-1\n").await;
        assert_eq!(satirlar, vec!["eski-1", "yeni-1", "yeni-son"]);
    }

    /// Okuma konumundan BÜYÜK yeni dosya.
    #[tokio::test]
    async fn buyuk_yeni_dosyaya_gecilir() {
        let satirlar = degisim_senaryosu("buyuk", b"yeni-1\nyeni-2\nyeni-3\n").await;
        assert_eq!(satirlar, vec!["eski-1", "yeni-1", "yeni-2", "yeni-3", "yeni-son"]);
    }

    /// Normal eklemede dosya yeniden açılmaz: her satır bir kez gelir (yeniden açılsa baştan okunurdu).
    #[tokio::test]
    async fn normal_eklemede_yeniden_acilmaz() {
        let yol = gecici_dosya("ekleme-tekrar");
        fs::write(&yol, "a\n").await.unwrap();
        let satirlar = calistir(&yol, true, async {
            for s in [&b"b\n"[..], b"c\n", b"d\n"] {
                sleep(Duration::from_millis(300)).await;
                ekle(&yol, s).await;
            }
        })
        .await;
        assert_eq!(satirlar, vec!["a", "b", "c", "d"]);
        let _ = fs::remove_file(&yol).await;
    }

    /// İlk satırları konumlarıyla okur (baştan, 1,5 sn).
    async fn konumlu(yol: &Path, baslangic: Baslangic) -> Vec<(String, String)> {
        let mut satirlar = Vec::new();
        let uzun = AtomicU64::new(0);
        let takip = takip_et(yol, baslangic, &uzun, |s: String, k: Konum| {
            satirlar.push((s, k.metin().to_string()));
            async {}
        });
        let _ = timeout(Duration::from_millis(1500), takip).await;
        satirlar
    }

    /// 8.12: kayıtlı konumdan devam: o konumdaki (zaten işlenmiş) satır atlanır, sonrası okunur. Kayıtlı konum
    /// başka dosyaya aitse (rotasyon: parmak izi farklı) dosya baştan okunur.
    #[tokio::test]
    async fn kayitli_konumdan_devam() {
        let yol = gecici_dosya("devam");
        fs::write(&yol, "bir\niki\nuc\ndort\n").await.unwrap();
        let hepsi = konumlu(&yol, Baslangic::Bastan).await;
        assert_eq!(hepsi.len(), 4);
        let ikinci = hepsi[1].1.clone();
        let devam: Vec<String> = konumlu(&yol, Baslangic::Devam(ikinci.clone()))
            .await
            .into_iter()
            .map(|s| s.0)
            .collect();
        assert_eq!(devam, ["uc", "dort"]);
        // Aynı konumlar (kimlikler) korunur.
        assert_eq!(konumlu(&yol, Baslangic::Devam(ikinci.clone())).await[0].1, hepsi[2].1);
        // Başka dosya (ilk satır farklı → parmak izi farklı): baştan.
        fs::write(&yol, "yeni bir\nyeni iki\n").await.unwrap();
        let yeni: Vec<String> = konumlu(&yol, Baslangic::Devam(ikinci))
            .await
            .into_iter()
            .map(|s| s.0)
            .collect();
        assert_eq!(yeni, ["yeni bir", "yeni iki"]);
        // Bozuk ya da dosya boyunu aşan konum: baştan.
        let bas: Vec<String> = konumlu(&yol, Baslangic::Devam(String::from("dosya:zz:x")))
            .await
            .into_iter()
            .map(|s| s.0)
            .collect();
        assert_eq!(bas, ["yeni bir", "yeni iki"]);
        let _ = fs::remove_file(&yol).await;
    }

    /// 8.13 kabulü: takip sırasında dosya silinince kaynak "okunamıyor" olur; aynı içerikle geri gelince
    /// okuma kaldığı yerden sürer (eski satırlar ikinci kez verilmez) ve uyarı kapanır.
    #[tokio::test]
    async fn silinip_geri_gelen_dosya_kaldigi_yerden() {
        use crate::kaynak_sagligi::KaynakSagligi;
        let yol = gecici_dosya("silinen");
        fs::write(&yol, "bir\niki\n").await.unwrap();
        let saglik = std::sync::Arc::new(KaynakSagligi::default());
        let mut satirlar = Vec::new();
        let uzun = AtomicU64::new(0);
        let gozlem = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let takip = takip_et_saglikli(
            &yol,
            Baslangic::Bastan,
            &uzun,
            Some((saglik.clone(), String::from("log"))),
            |s: String, _k| {
                satirlar.push(s);
                async {}
            },
        );
        let yazici = {
            let (yol, saglik, gozlem) = (yol.clone(), saglik.clone(), gozlem.clone());
            async move {
                sleep(Duration::from_millis(600)).await;
                fs::remove_file(&yol).await.unwrap();
                sleep(Duration::from_millis(1200)).await;
                let durum = |s: &KaynakSagligi| s.ozet(chrono::Local::now().fixed_offset())[0].durum;
                gozlem.lock().unwrap().push(durum(&saglik));
                fs::write(&yol, "bir\niki\nuc\n").await.unwrap();
                sleep(Duration::from_millis(3000)).await;
                gozlem.lock().unwrap().push(durum(&saglik));
            }
        };
        let _ = timeout(Duration::from_millis(5500), async { tokio::join!(takip, yazici) }).await;
        assert_eq!(*gozlem.lock().unwrap(), ["okunamıyor", "sağlıklı"]);
        assert_eq!(
            satirlar,
            ["bir", "iki", "uc"],
            "kaldığı yerden: eski satırlar tekrar verilmez"
        );
        let _ = fs::remove_file(&yol).await;
    }

    /// 8.13 kabulü (Unix: izin bitleri): okuma izni kaldırılınca "okunamıyor" (açık tanıtıcıdan okuma
    /// sürer), izin geri verilince uyarı kapanır.
    #[cfg(unix)]
    #[tokio::test]
    async fn izni_kaldirilan_dosya() {
        use crate::kaynak_sagligi::KaynakSagligi;
        use std::os::unix::fs::PermissionsExt;
        let yol = gecici_dosya("izin");
        fs::write(&yol, "bir\n").await.unwrap();
        let saglik = std::sync::Arc::new(KaynakSagligi::default());
        let mut satirlar = Vec::new();
        let uzun = AtomicU64::new(0);
        let gozlem = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let takip = takip_et_saglikli(
            &yol,
            Baslangic::Bastan,
            &uzun,
            Some((saglik.clone(), String::from("log"))),
            |s: String, _k| {
                satirlar.push(s);
                async {}
            },
        );
        let yazici = {
            let (yol, saglik, gozlem) = (yol.clone(), saglik.clone(), gozlem.clone());
            async move {
                sleep(Duration::from_millis(300)).await;
                std::fs::set_permissions(&yol, std::fs::Permissions::from_mode(0o000)).unwrap();
                sleep(Duration::from_millis(2500)).await;
                let durum = |s: &KaynakSagligi| s.ozet(chrono::Local::now().fixed_offset())[0].durum;
                gozlem.lock().unwrap().push(durum(&saglik));
                std::fs::set_permissions(&yol, std::fs::Permissions::from_mode(0o644)).unwrap();
                ekle(&yol, b"iki\n").await;
                sleep(Duration::from_millis(2500)).await;
                gozlem.lock().unwrap().push(durum(&saglik));
            }
        };
        let _ = timeout(Duration::from_millis(6000), async { tokio::join!(takip, yazici) }).await;
        // root izin bitlerini aşar: o ortamda ilk gözlem "sağlıklı" olur, test anlamsız.
        if kok_kullanici() {
            return;
        }
        assert_eq!(*gozlem.lock().unwrap(), ["okunamıyor", "sağlıklı"]);
        assert_eq!(satirlar, ["bir", "iki"]);
        let _ = fs::remove_file(&yol).await;
    }

    #[cfg(unix)]
    fn kok_kullanici() -> bool {
        std::env::var("USER").is_ok_and(|u| u == "root")
    }
}
