// Canlı log takibi (`tail -f` benzeri), tokio ile async.
//
// Dosyanın sonuna yeni satır eklendikçe okur. Veri yoksa kısa süre bekler;
// beklerken iş parçacığını (thread) bloklamaz, tokio başka işleri (ör. Ctrl+C) dinleyebilir.

use std::io;
use std::path::Path;
use std::time::Duration;
use tokio::fs::{self, File};
use tokio::io::{AsyncBufReadExt, AsyncSeekExt, BufReader, SeekFrom};
use tokio::time::sleep;

/// Yeni veri yokken iki kontrol arasındaki bekleme.
const BEKLEME: Duration = Duration::from_millis(250);

/// Tek satır için üst sınır. Sonu gelmeyen dev bir "satır" belleği doldurmasın.
const MAKS_SATIR: usize = 64 * 1024;

/// `yol`daki dosyayı takip eder, her tam satır için `her_satir`ı çağırır.
/// `bastan` false ise sadece bundan sonra eklenen satırları okur.
/// Normalde hiç bitmez; sadece dosya açılamazsa / okunamazsa `Err` döner.
pub async fn takip_et<F>(yol: &Path, bastan: bool, mut her_satir: F) -> io::Result<()>
where
    F: FnMut(&str),
{
    let mut okuyucu = BufReader::new(File::open(yol).await?);
    let mut konum: u64 = if bastan {
        0
    } else {
        okuyucu.seek(SeekFrom::End(0)).await?
    };
    let mut tampon: Vec<u8> = Vec::new();

    loop {
        let okunan = okuyucu.read_until(b'\n', &mut tampon).await?;

        if okunan == 0 {
            // Dosyanın sonundayız: yeni veri gelmesini bekle.
            sleep(BEKLEME).await;

            // Log rotation iki şekilde olur:
            // - copytruncate: aynı dosya kırpılır -> boyutu okuduğumuz yerden küçük olur.
            // - create: dosya yeniden adlandırılır (access.log -> access.log.1), yerine yenisi
            //   açılır -> yoldaki dosya artık açık tuttuğumuz dosya değildir.
            // Dosya o an yoksa (rotation tam ortasında) sadece beklemeye devam et.
            let Ok(yoldaki) = fs::metadata(yol).await else {
                continue;
            };
            let acik = okuyucu.get_ref().metadata().await.ok();
            let yer_degisti = match (acik.as_ref().and_then(dosya_kimligi), dosya_kimligi(&yoldaki)) {
                (Some(a), Some(b)) => a != b,
                // Kimlik bilgisi olmayan sistemlerde (Windows) boyut kontrolüne güveniriz.
                _ => false,
            };
            if yer_degisti || yoldaki.len() < konum {
                // Yeni dosyaya geçmeden önce eski dosyaya son anda yazılmış satırları oku.
                loop {
                    let n = okuyucu.read_until(b'\n', &mut tampon).await?;
                    if n == 0 {
                        break;
                    }
                    if tampon.last() == Some(&b'\n') {
                        satiri_ver(&mut tampon, &mut her_satir);
                    }
                }
                if !tampon.is_empty() {
                    satiri_ver(&mut tampon, &mut her_satir);
                }
                okuyucu = BufReader::new(File::open(yol).await?);
                konum = 0;
            }
            continue;
        }

        konum += okunan as u64;

        // Satırın sonu henüz yazılmadıysa (nginx yazarken yakaladık), devamını bekle.
        if tampon.last() != Some(&b'\n') {
            if tampon.len() > MAKS_SATIR {
                eprintln!("Uyarı: {MAKS_SATIR} bayttan uzun satır atıldı");
                tampon.clear();
            }
            continue;
        }

        satiri_ver(&mut tampon, &mut her_satir);
    }
}

/// Tampondaki satırı geri çağırıma verir ve tamponu boşaltır.
fn satiri_ver<F: FnMut(&str)>(tampon: &mut Vec<u8>, her_satir: &mut F) {
    // Geçersiz UTF-8 baytlar programı durdurmasın: � ile değiştir.
    let satir = String::from_utf8_lossy(tampon);
    her_satir(satir.trim_end_matches(['\r', '\n']));
    tampon.clear();
}

/// Dosyanın kimliği (aygıt + inode). Aynı yoldaki dosya değişti mi diye bakmak için.
#[cfg(unix)]
fn dosya_kimligi(bilgi: &std::fs::Metadata) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    Some((bilgi.dev(), bilgi.ino()))
}

/// Windows'ta kararlı (stable) Rust bu bilgiyi vermiyor; boyut kontrolü yeterli oluyor,
/// çünkü yeni açılan log dosyası neredeyse her zaman eskisinden küçüktür.
#[cfg(not(unix))]
fn dosya_kimligi(_bilgi: &std::fs::Metadata) -> Option<(u64, u64)> {
    None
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
        let mut satirlar = Vec::new();
        let takip = takip_et(yol, bastan, |s| satirlar.push(s.to_string()));
        // İkisini aynı anda yürüt; takip hiç bitmediği için zaman aşımıyla keseriz.
        let _ = timeout(Duration::from_millis(1500), async {
            tokio::join!(takip, yazici)
        })
        .await;
        satirlar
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
}
