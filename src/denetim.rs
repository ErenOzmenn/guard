//! Denetim kaydı doğrulaması: zincir ve çapa (Faz 7.1, 7.8).
//!
//! - `denetle`: olay veritabanını SALT-OKUNUR açar (dosya yoksa oluşturmaz, göç yapmaz), zinciri ve çapaları
//!   AYRI AYRI doğrular. CLI (`--dogrula`) ve panel aynı fonksiyonu kullanır: "sağlam" kelimesi iki yerde
//!   aynı kapsamı söyler.
//! - `--capa-yaz`: zincirin şu anki halini çapa dosyasına ekler (veritabanına yazmaz).
//! - `DenetimOnbellegi` + `arka_plan_calistir`: panel için doğrulama tek bir arka plan görevinde periyodik
//!   çalışır, sonuç önbellekte durur; istekler önbellekten cevaplanır, elle tetikleme yığılmaz.

use crate::capa;
use crate::storage::OlayDeposu;
use chrono::Local;
use serde::Serialize;
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Zincir durumu.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ZincirDurumu {
    /// "saglam", "bozuk" ya da "hata" (veritabanı yok/açılamadı/göç gerekli).
    pub durum: &'static str,
    pub kayit_sayisi: i64,
    pub ilk_bozuk_id: Option<i64>,
    /// Bozukluk nedeni ya da hata mesajı.
    pub neden: Option<String>,
    pub son_hash: String,
}

/// Çapa durumu.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct CapaDurumu {
    /// "saglam", "bozuk", "yok" (sondan silme denetlenemiyor) ya da "hata" (dosya okunamadı).
    pub durum: &'static str,
    pub capa_sayisi: usize,
    pub sorun: Option<String>,
    pub dosya: String,
}

/// Bir doğrulamanın sonucu: zincir ve çapa ayrı, ne zaman ve ne kadar sürdüğü.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct DenetimSonucu {
    pub zincir: ZincirDurumu,
    /// Analist eylemlerinin zinciri (8.15).
    pub eylem: ZincirDurumu,
    pub capa: CapaDurumu,
    pub zaman: String,
    pub sure_ms: u128,
}

impl DenetimSonucu {
    /// CLI çıkış kodu: zincir ya da çapa bozuk/hatalıysa 1. Çapa yoksa 0 (ama açıkça "yok" denir).
    pub fn cikis_kodu(&self) -> i32 {
        let zincir_iyi = self.zincir.durum == "saglam" && self.eylem.durum == "saglam";
        let capa_iyi = matches!(self.capa.durum, "saglam" | "yok");
        if zincir_iyi && capa_iyi {
            0
        } else {
            1
        }
    }
}

/// Zinciri ve çapaları salt-okunur doğrular. Hiçbir dosyayı değiştirmez.
pub fn denetle(db: &Path, capa_dosyasi: &Path) -> DenetimSonucu {
    let baslama = Instant::now();
    let dosya = capa_dosyasi.display().to_string();
    let (zincir, eylem, capa) = match OlayDeposu::salt_okunur_ac(db) {
        Err(h) => (
            zincir_hatasi(h.clone()),
            zincir_hatasi(h),
            CapaDurumu {
                durum: "hata",
                capa_sayisi: 0,
                sorun: Some(String::from("veritabanı açılamadığı için denetlenmedi")),
                dosya,
            },
        ),
        Ok(depo) => (
            zincir_durumu(depo.zinciri_dogrula()),
            zincir_durumu(depo.eylem_zincirini_dogrula()),
            capa_durumu(&depo, capa_dosyasi, dosya),
        ),
    };
    DenetimSonucu {
        zincir,
        eylem,
        capa,
        zaman: Local::now().to_rfc3339(),
        sure_ms: baslama.elapsed().as_millis(),
    }
}

fn zincir_hatasi(neden: String) -> ZincirDurumu {
    ZincirDurumu {
        durum: "hata",
        kayit_sayisi: 0,
        ilk_bozuk_id: None,
        neden: Some(neden),
        son_hash: String::new(),
    }
}

fn zincir_durumu(rapor: rusqlite::Result<crate::storage::ZincirRaporu>) -> ZincirDurumu {
    match rapor {
        Ok(r) => ZincirDurumu {
            durum: if r.saglam { "saglam" } else { "bozuk" },
            kayit_sayisi: r.kayit_sayisi,
            ilk_bozuk_id: r.ilk_bozuk_id,
            neden: r.neden,
            son_hash: r.son_hash,
        },
        Err(h) => zincir_hatasi(format!("zincir okunamadı: {h}")),
    }
}

fn capa_durumu(depo: &OlayDeposu, yol: &Path, dosya: String) -> CapaDurumu {
    let durum = |durum, capa_sayisi, sorun| CapaDurumu {
        durum,
        capa_sayisi,
        sorun,
        dosya: dosya.clone(),
    };
    let capalar = match capa::capalari_oku(yol) {
        Ok(c) => c,
        Err(h) => return durum("hata", 0, Some(format!("çapa dosyası: {h}"))),
    };
    if capalar.is_empty() {
        return durum("yok", 0, Some(String::from("sondan silme denetlenemiyor (--capa-yaz)")));
    }
    match capa::capa_dogrula(depo, &capalar) {
        Ok(r) if r.saglam => durum("saglam", r.capa_sayisi, None),
        Ok(r) => durum("bozuk", r.capa_sayisi, r.sorun),
        Err(h) => durum("hata", capalar.len(), Some(format!("çapa doğrulanamadı: {h}"))),
    }
}

/// `--dogrula`: zinciri ve çapaları doğrular, sonucu `cikti`ya yazar. Çıkış kodu: 0 sağlam, 1 bozuk/hata.
pub fn dogrula_komutu(db: &Path, capa_dosyasi: &Path, cikti: &mut dyn Write) -> i32 {
    let s = denetle(db, capa_dosyasi);
    let z = &s.zincir;
    let _ = match z.durum {
        "saglam" if z.kayit_sayisi == 0 => writeln!(
            cikti,
            // Hata değil (yeni kurulum), ama "sağlam" kelimesinin bir şey kanıtlamadığı açıkça söylensin.
            "Denetim zinciri SAĞLAM ama BOŞ: 0 kayıt ({}); doğrulanacak alarm yok",
            db.display()
        ),
        "saglam" => writeln!(
            cikti,
            "Denetim zinciri SAĞLAM: {} kayıt ({})\nSon hash: {}",
            z.kayit_sayisi,
            db.display(),
            z.son_hash
        ),
        "bozuk" => writeln!(
            cikti,
            "Denetim zinciri BOZUK: kayıt #{} -> {}",
            z.ilk_bozuk_id.unwrap_or(0),
            z.neden.clone().unwrap_or_default()
        ),
        _ => writeln!(cikti, "Hata: {}", z.neden.clone().unwrap_or_default()),
    };
    if z.durum != "hata" {
        let e = &s.eylem;
        let _ = match e.durum {
            "saglam" => writeln!(cikti, "Eylem zinciri SAĞLAM: {} kayıt", e.kayit_sayisi),
            "bozuk" => writeln!(
                cikti,
                "Eylem zinciri BOZUK: kayıt #{} -> {}",
                e.ilk_bozuk_id.unwrap_or(0),
                e.neden.clone().unwrap_or_default()
            ),
            _ => writeln!(cikti, "Hata: eylem zinciri: {}", e.neden.clone().unwrap_or_default()),
        };
        let c = &s.capa;
        let _ = match c.durum {
            "saglam" => writeln!(cikti, "Çapalar SAĞLAM: {} çapa ({})", c.capa_sayisi, c.dosya),
            "bozuk" => writeln!(cikti, "Çapa FARKI: {}", c.sorun.clone().unwrap_or_default()),
            "yok" => writeln!(cikti, "Çapa yok ({}): sondan silme denetlenemedi (--capa-yaz)", c.dosya),
            _ => writeln!(cikti, "Hata: {}", c.sorun.clone().unwrap_or_default()),
        };
    }
    s.cikis_kodu()
}

/// `--capa-yaz`: zincirin şu anki halini çapa dosyasına ekler (veritabanına yazmaz). 0 başarı, 1 hata.
pub fn capa_yaz_komutu(db: &Path, capa_dosyasi: &Path, cikti: &mut dyn Write) -> i32 {
    let depo = match OlayDeposu::salt_okunur_ac(db) {
        Ok(d) => d,
        Err(h) => {
            let _ = writeln!(cikti, "Hata: {h}");
            return 1;
        }
    };
    match capa::gerekirse_capa_ekle(&depo, capa_dosyasi) {
        Ok(Some(c)) => {
            let _ = writeln!(
                cikti,
                "Çapa eklendi ({}): kayıt #{} {}",
                capa_dosyasi.display(),
                c.son_id,
                c.son_hash
            );
            0
        }
        Ok(None) => {
            let _ = writeln!(cikti, "Çapa güncel ya da zincir boş ({})", capa_dosyasi.display());
            0
        }
        Err(h) => {
            let _ = writeln!(cikti, "Hata: {h}");
            1
        }
    }
}

/// Panelin periyodik doğrulama aralığı. Tam zincir taraması kayıt sayısıyla büyür; sekme sayısından bağımsız
/// tek görev. "Şimdi doğrula" düğmesi beklemeden tetikler.
pub const DENETIM_ARALIGI: Duration = Duration::from_secs(5 * 60);

/// Son doğrulama sonucu ve tetikleme durumu (panel ile arka plan görevi arasında paylaşılır).
#[derive(Default)]
pub struct DenetimOnbellegi {
    son: Mutex<Option<DenetimSonucu>>,
    /// Doğrulama bekliyor ya da çalışıyor: bu sırada gelen tetiklemeler yok sayılır (yığılma yok).
    mesgul: AtomicBool,
    tetik: tokio::sync::Notify,
    /// Bu süreçte tamamlanan doğrulama sayısı (görünürlük ve test).
    pub calisma_sayisi: AtomicU64,
}

impl DenetimOnbellegi {
    pub fn son(&self) -> Option<DenetimSonucu> {
        self.son.lock().ok().and_then(|s| s.clone())
    }

    pub fn dogrulaniyor(&self) -> bool {
        self.mesgul.load(Ordering::SeqCst)
    }

    /// Bir doğrulama ister. Zaten bekleyen ya da çalışan varsa hiçbir şey yapmaz ve false döner.
    pub fn tetikle(&self) -> bool {
        let yeni = self
            .mesgul
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok();
        if yeni {
            self.tetik.notify_one();
        }
        yeni
    }
}

/// Arka plan görevi: başlangıçta bir kez, sonra `aralik`ta bir ya da tetiklenince doğrular. Doğrulama
/// SQLite'ı bloklayarak okuduğu için `spawn_blocking`'de çalışır.
pub async fn arka_plan_calistir(
    onbellek: Arc<DenetimOnbellegi>,
    dogrulayici: Arc<dyn Fn() -> DenetimSonucu + Send + Sync>,
    aralik: Duration,
) {
    loop {
        onbellek.mesgul.store(true, Ordering::SeqCst);
        let d = dogrulayici.clone();
        if let Ok(sonuc) = tokio::task::spawn_blocking(move || d()).await {
            if let Ok(mut son) = onbellek.son.lock() {
                *son = Some(sonuc);
            }
        }
        onbellek.calisma_sayisi.fetch_add(1, Ordering::SeqCst);
        onbellek.mesgul.store(false, Ordering::SeqCst);
        tokio::select! {
            _ = tokio::time::sleep(aralik) => {}
            _ = onbellek.tetik.notified() => {}
        }
    }
}

#[cfg(test)]
mod testler {
    use super::*;
    use crate::detectors::Alarm;
    use chrono::DateTime;
    use rusqlite::Connection;
    use std::fs;
    use std::path::PathBuf;

    fn gecici(ad: &str) -> PathBuf {
        let yol = std::env::temp_dir().join(format!("pg-denetim-{}-{ad}", std::process::id()));
        let _ = fs::remove_file(&yol);
        yol
    }

    fn alarm(sn: u32) -> Alarm {
        Alarm {
            tur: "brute_force",
            ip: String::from("203.0.113.9"),
            zaman: DateTime::parse_from_rfc3339(&format!("2026-11-29T10:00:{sn:02}+03:00")).unwrap(),
            aciklama: format!("kayıt {sn}"),
            ek: crate::detectors::AlarmEki::default(),
            kanit: Vec::new(),
        }
    }

    fn calistir(f: fn(&Path, &Path, &mut dyn Write) -> i32, db: &Path, capa: &Path) -> (i32, String) {
        let mut cikti = Vec::new();
        let kod = f(db, capa, &mut cikti);
        (kod, String::from_utf8_lossy(&cikti).into_owned())
    }

    #[test]
    fn olmayan_yol_hata_verir_ve_dosya_olusmaz() {
        let db = gecici("yok.db");
        let capa = gecici("yok.capa");
        let (kod, metin) = calistir(dogrula_komutu, &db, &capa);
        assert_ne!(kod, 0, "{metin}");
        assert!(metin.contains("yok"), "{metin}");
        assert!(!db.exists(), "--dogrula veritabanı oluşturdu");

        let (kod, metin) = calistir(capa_yaz_komutu, &db, &capa);
        assert_ne!(kod, 0, "{metin}");
        assert!(!db.exists(), "--capa-yaz veritabanı oluşturdu");
        assert!(!capa.exists());
    }

    #[test]
    fn dogrulama_dosyayi_degistirmez() {
        let db = gecici("degismez.db");
        let capa = gecici("degismez.capa");
        {
            let depo = OlayDeposu::ac(&db).unwrap();
            for sn in 1..=3 {
                depo.kaydet(&alarm(sn)).unwrap();
            }
        }
        assert_eq!(calistir(capa_yaz_komutu, &db, &capa).0, 0);
        let once = fs::read(&db).unwrap();
        let once_zaman = fs::metadata(&db).unwrap().modified().unwrap();
        let (kod, metin) = calistir(dogrula_komutu, &db, &capa);
        assert_eq!(kod, 0, "{metin}");
        assert!(metin.contains("SAĞLAM: 3 kayıt"), "{metin}");
        assert!(metin.contains("Çapalar SAĞLAM"), "{metin}");
        assert_eq!(fs::read(&db).unwrap(), once);
        assert_eq!(fs::metadata(&db).unwrap().modified().unwrap(), once_zaman);
        let _ = fs::remove_file(&db);
        let _ = fs::remove_file(&capa);
    }

    #[test]
    fn kurcalanmis_kayit_salt_okunur_acilista_da_yakalanir() {
        let db = gecici("kurcalanmis.db");
        let capa = gecici("kurcalanmis.capa");
        {
            let depo = OlayDeposu::ac(&db).unwrap();
            for sn in 1..=3 {
                depo.kaydet(&alarm(sn)).unwrap();
            }
        }
        {
            let saldirgan = Connection::open(&db).unwrap();
            saldirgan
                .execute_batch(
                    "DROP TRIGGER alarmlar_degistirilemez;
                     UPDATE alarmlar SET ip = '192.0.2.200' WHERE id = 2;",
                )
                .unwrap();
        }
        let (kod, metin) = calistir(dogrula_komutu, &db, &capa);
        assert_eq!(kod, 1, "{metin}");
        assert!(metin.contains("BOZUK: kayıt #2"), "{metin}");
        let _ = fs::remove_file(&db);
    }

    #[test]
    fn bos_gecerli_sema_acikca_bos_der() {
        let db = gecici("bos.db");
        let capa = gecici("bos.capa");
        drop(OlayDeposu::ac(&db).unwrap());
        let (kod, metin) = calistir(dogrula_komutu, &db, &capa);
        assert_eq!(kod, 0, "{metin}");
        assert!(metin.contains("BOŞ: 0 kayıt"), "{metin}");
        let _ = fs::remove_file(&db);
    }

    #[test]
    fn eski_sema_goc_gerekli_der() {
        let db = gecici("eski.db");
        let capa = gecici("eski.capa");
        {
            let b = Connection::open(&db).unwrap();
            b.execute_batch(
                "CREATE TABLE alarmlar (id INTEGER PRIMARY KEY AUTOINCREMENT, tur TEXT NOT NULL,
                   ip TEXT NOT NULL, zaman TEXT NOT NULL, aciklama TEXT NOT NULL,
                   kaydedilme TEXT NOT NULL DEFAULT (datetime('now')), UNIQUE (tur, ip, zaman));",
            )
            .unwrap();
        }
        let once = fs::read(&db).unwrap();
        let (kod, metin) = calistir(dogrula_komutu, &db, &capa);
        assert_eq!(kod, 1, "{metin}");
        assert!(metin.contains("göç gerekli"), "{metin}");
        assert_eq!(fs::read(&db).unwrap(), once, "salt-okunur açılış şemayı göç ettirdi");
        let _ = fs::remove_file(&db);
    }

    /// 3 kayıtlı olay veritabanı (yazılabilir açılışla kurulur).
    fn uc_kayitli(ad: &str) -> PathBuf {
        let db = gecici(ad);
        let depo = OlayDeposu::ac(&db).unwrap();
        for sn in 1..=3 {
            depo.kaydet(&alarm(sn)).unwrap();
        }
        db
    }

    #[test]
    fn capa_yokken_saglam_sayilmaz() {
        let db = uc_kayitli("capasiz.db");
        let s = denetle(&db, &gecici("capasiz.capa"));
        assert_eq!(s.zincir.durum, "saglam");
        assert_eq!(s.capa.durum, "yok");
        assert!(s.capa.sorun.unwrap().contains("sondan silme denetlenemiyor"));
        let _ = fs::remove_file(&db);
    }

    #[test]
    fn capa_farkinda_zincir_saglam_capa_bozuk() {
        let db = uc_kayitli("capa-fark.db");
        let capa = gecici("capa-fark.capa");
        crate::capa::capa_ekle(
            &capa,
            &crate::capa::Capa {
                zaman: String::from("2026-11-29T10:00:00+03:00"),
                kayit_sayisi: 3,
                son_id: 3,
                son_hash: "f".repeat(64),
                eylem: None,
            },
        )
        .unwrap();
        let s = denetle(&db, &capa);
        assert_eq!(s.zincir.durum, "saglam");
        assert_eq!(s.capa.durum, "bozuk");
        assert_eq!(s.cikis_kodu(), 1);
        let _ = fs::remove_file(&db);
        let _ = fs::remove_file(&capa);
    }

    #[tokio::test]
    async fn eszamanli_tetiklemeler_tek_dogrulama_calistirir() {
        let onbellek = Arc::new(DenetimOnbellegi::default());
        let sayac = Arc::new(AtomicU64::new(0));
        let s2 = sayac.clone();
        // Yavaş doğrulayıcı: tetiklemeler doğrulama sürerken gelsin.
        let dogrulayici: Arc<dyn Fn() -> DenetimSonucu + Send + Sync> = Arc::new(move || {
            s2.fetch_add(1, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(200));
            denetle(Path::new("yok.db"), Path::new("yok.capa"))
        });
        tokio::spawn(arka_plan_calistir(
            onbellek.clone(),
            dogrulayici,
            Duration::from_secs(3600),
        ));
        // Başlangıç doğrulaması bitsin.
        while onbellek.son().is_none() || onbellek.dogrulaniyor() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(sayac.load(Ordering::SeqCst), 1);

        let gorevler: Vec<_> = (0..10)
            .map(|_| {
                let o = onbellek.clone();
                tokio::spawn(async move { o.tetikle() })
            })
            .collect();
        let mut kabul = 0;
        for g in gorevler {
            if g.await.unwrap() {
                kabul += 1;
            }
        }
        assert_eq!(kabul, 1, "yalnızca bir tetikleme kabul edilmeli");
        tokio::time::sleep(Duration::from_millis(50)).await;
        while onbellek.dogrulaniyor() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            sayac.load(Ordering::SeqCst),
            2,
            "10 tetikleme tek doğrulama çalıştırmalı"
        );
        assert_eq!(onbellek.calisma_sayisi.load(Ordering::SeqCst), 2);
    }
}
