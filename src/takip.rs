// Canlı log takibi (`tail -f` benzeri), tokio ile async.
//
// Dosyanın sonuna yeni satır eklendikçe okur. Veri yoksa kısa süre bekler;
// beklerken iş parçacığını (thread) bloklamaz, tokio başka işleri (ör. Ctrl+C) dinleyebilir.
//
// Satır uzunluğu OKURKEN sınırlanır (satir.rs, Faz 7.10): `MAKS_SATIR`'dan uzun satırın kalanı yeni satıra kadar
// atlanır ve `uzun_satir` sayacı artar; tamamlanmış dev bir satır bile belleğe alınmaz.
// Geri çağırım bir future döner: alıcı yavaşsa (sınırlı kanal doluysa) okuma bekler (geri basınç), satır düşmez.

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

/// Yeni veri yokken iki kontrol arasındaki bekleme.
const BEKLEME: Duration = Duration::from_millis(250);

/// `yol`daki dosyayı takip eder, her tam satır için `her_satir`ı çağırır (ve bekler).
/// `bastan` false ise sadece bundan sonra eklenen satırları okur. Atlanan uzun satırlar `uzun_satir`a sayılır.
/// Her satırla dosyadaki konumu (parmak izi + satır başı baytı) verilir: kalıcı olay kimliği (8.2).
/// Normalde hiç bitmez; sadece dosya açılamazsa / okunamazsa `Err` döner.
pub async fn takip_et<F, G>(yol: &Path, bastan: bool, uzun_satir: &AtomicU64, mut her_satir: F) -> io::Result<()>
where
    F: FnMut(String, Konum) -> G,
    G: std::future::Future<Output = ()>,
{
    let (mut okuyucu, mut kimlik) = ac(yol).await?;
    let mut konum: u64 = if bastan {
        0
    } else {
        okuyucu.seek(SeekFrom::End(0)).await?
    };
    let mut parmak = parmak_izi_oku(yol).await;
    let mut satir = SatirOkuyucu::default();
    satir.konumdan_basla(konum);

    loop {
        let veri = okuyucu.fill_buf().await?;

        if veri.is_empty() {
            // Dosyanın sonundayız: yeni veri gelmesini bekle. Yarım satır (nginx yazarken yakaladık)
            // tamponda kalır, devamı gelince tamamlanır.
            sleep(BEKLEME).await;

            // Log rotation iki şekilde olur:
            // - copytruncate: aynı dosya kırpılır -> boyutu okuduğumuz yerden küçük olur.
            // - create: dosya yeniden adlandırılır (access.log -> access.log.1), yerine yenisi
            //   açılır -> yoldaki dosya artık açık tuttuğumuz dosya değildir.
            // Dosya o an yoksa (rotation tam ortasında) sadece beklemeye devam et.
            let Ok(yoldaki) = fs::metadata(yol).await else {
                continue;
            };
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
                    // Yol artık yeni dosyayı gösterebilir: parmak izi tembel hesaplanmaz.
                    satir_isle(
                        &mut satir,
                        b.sonuc,
                        b.uzun_basladi,
                        uzun_satir,
                        &mut parmak,
                        None,
                        &mut her_satir,
                    )
                    .await;
                }
                match satir.bitir() {
                    Some(crate::satir::Okunan::Satir(s)) => {
                        her_satir(s, Konum::dosya(parmak, satir.son_satir_basi())).await
                    }
                    Some(crate::satir::Okunan::Uzun) | None => {}
                }
                (okuyucu, kimlik) = ac(yol).await?;
                konum = 0;
                satir.konumdan_basla(0);
                parmak = parmak_izi_oku(yol).await;
            }
            continue;
        }

        let b = satir.besle(veri);
        okuyucu.consume(b.tuketilen);
        konum += b.tuketilen as u64;
        satir_isle(
            &mut satir,
            b.sonuc,
            b.uzun_basladi,
            uzun_satir,
            &mut parmak,
            Some(yol),
            &mut her_satir,
        )
        .await;
    }
}

/// Bir besleme adımının sonucunu uygular: tamamlanan satırı verir, aşılan sınırı sayar.
/// `tembel_yol`: parmak izi henüz yoksa (ilk satır yarımdı) bu yoldan yeniden hesaplanır.
async fn satir_isle<F: FnMut(String, Konum) -> G, G: std::future::Future<Output = ()>>(
    satir: &mut SatirOkuyucu,
    sonuc: Sonuc,
    uzun_basladi: bool,
    uzun_satir: &AtomicU64,
    parmak: &mut Option<DosyaParmakIzi>,
    tembel_yol: Option<&Path>,
    her_satir: &mut F,
) {
    if uzun_basladi {
        uzun_satir.fetch_add(1, Ordering::Relaxed);
        eprintln!("Uyarı: {MAKS_SATIR} bayttan uzun satır atlandı");
    }
    if sonuc == Sonuc::Satir {
        if let (None, Some(yol)) = (*parmak, tembel_yol) {
            *parmak = parmak_izi_oku(yol).await;
        }
        let konum = Konum::dosya(*parmak, satir.son_satir_basi());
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
}
