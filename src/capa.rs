//! Hash çapası (Faz 4.3): denetim kaydının son durumunu veritabanının DIŞINA yazmak.
//!
//! Hash zinciri araya müdahaleyi yakalar ama dosyaya yazabilen biri (a) sondaki kayıtları silerse ya da
//! (b) kurcaladığı noktadan sona kadar zinciri yeniden hesaplarsa kalan zincir tutarlı görünür
//! (bkz. docs/guvenlik-inceleme.md O6). Çapa, zincirin belirli anlardaki halini (kayıt sayısı, son kaydın
//! kimliği ve hash'i) ayrı bir yere yazar. `--dogrula`, her çapadaki kaydın veritabanında AYNI hash'le hâlâ
//! durduğunu denetler: sondan silme (kayıt yok) ve yeniden yazma (hash farklı) böylece görünür.
//!
//! Çapa ancak saldırganın ulaşamadığı yerde koruma sağlar: aynı diskte, aynı yetkiyle yazılabilen bir
//! dosyayı saldırgan da düzenleyebilir. Bu yüzden dosya yolu ayarlanabilir (ağ paylaşımı, yalnızca-ekle
//! depolama, başka makine) ve isteğe bağlı olarak son hash Telegram'a gönderilebilir (geçmiş mesajları
//! saldırgan değiştiremez; doğrulama elle karşılaştırmadır).

use crate::ayarlar::CapaAyarlari;
use crate::storage::OlayDeposu;
use chrono::Local;
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// Bir çapa: zincirin bir andaki hali.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Capa {
    pub zaman: String,
    pub kayit_sayisi: i64,
    pub son_id: i64,
    pub son_hash: String,
}

/// Çapa dosyasının yolu: ayarda verilmişse o, değilse veritabanının yanında `<db>.capa`.
pub fn capa_yolu(db: &Path, a: &CapaAyarlari) -> PathBuf {
    let ayarli = a.dosya.trim();
    if ayarli.is_empty() {
        db.with_extension("capa")
    } else {
        PathBuf::from(ayarli)
    }
}

/// Zincirin şu anki halinden çapa (zincir boşsa None).
pub fn capa_al(depo: &OlayDeposu) -> rusqlite::Result<Option<Capa>> {
    let Some((son_id, son_hash)) = depo.son_kayit()? else {
        return Ok(None);
    };
    Ok(Some(Capa {
        zaman: Local::now().to_rfc3339(),
        kayit_sayisi: depo.alarm_sayisi()?,
        son_id,
        son_hash,
    }))
}

/// Çapayı dosyaya bir satır olarak EKLER (JSON Lines; dosya yoksa oluşturur, var olanı değiştirmez).
pub fn capa_ekle(yol: &Path, capa: &Capa) -> io::Result<()> {
    let satir = serde_json::to_string(capa).map_err(io::Error::other)?;
    let mut dosya = OpenOptions::new().create(true).append(true).open(yol)?;
    writeln!(dosya, "{satir}")?;
    dosya.sync_all()
}

/// Çapa dosyasını okur. Dosya yoksa boş liste. Bozuk satır hata (çapa dosyası da kurcalanmış olabilir).
pub fn capalari_oku(yol: &Path) -> Result<Vec<Capa>, String> {
    let metin = match fs::read_to_string(yol) {
        Ok(m) => m,
        Err(h) if h.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(h) => return Err(format!("{}: {h}", yol.display())),
    };
    let mut capalar = Vec::new();
    for (i, satir) in metin.lines().enumerate().filter(|(_, s)| !s.trim().is_empty()) {
        let c: Capa =
            serde_json::from_str(satir).map_err(|h| format!("{} satır {}: çözülemedi ({h})", yol.display(), i + 1))?;
        if c.son_hash.len() != 64 || !c.son_hash.chars().all(|h| h.is_ascii_hexdigit()) {
            return Err(format!("{} satır {}: geçersiz hash", yol.display(), i + 1));
        }
        capalar.push(c);
    }
    Ok(capalar)
}

/// Çapa doğrulama sonucu.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CapaRaporu {
    pub capa_sayisi: usize,
    pub saglam: bool,
    /// İlk tutarsızlığın açıklaması.
    pub sorun: Option<String>,
}

/// Her çapadaki kaydın veritabanında aynı hash'le durduğunu ve kayıt sayısının azalmadığını denetler.
pub fn capa_dogrula(depo: &OlayDeposu, capalar: &[Capa]) -> rusqlite::Result<CapaRaporu> {
    let simdiki_sayi = depo.alarm_sayisi()?;
    for c in capalar {
        let sorun = match depo.kayit_hash(c.son_id)? {
            None => Some(format!(
                "çapadaki kayıt #{} ({}) veritabanında YOK: sondan silinmiş olabilir",
                c.son_id, c.zaman
            )),
            Some(h) if h != c.son_hash => Some(format!(
                "kayıt #{} hash'i çapadakinden farklı ({}): zincir yeniden yazılmış olabilir",
                c.son_id, c.zaman
            )),
            Some(_) if simdiki_sayi < c.kayit_sayisi => Some(format!(
                "kayıt sayısı azaldı: çapada {} ({}), şimdi {simdiki_sayi}",
                c.kayit_sayisi, c.zaman
            )),
            Some(_) => None,
        };
        if let Some(s) = sorun {
            return Ok(CapaRaporu {
                capa_sayisi: capalar.len(),
                saglam: false,
                sorun: Some(s),
            });
        }
    }
    Ok(CapaRaporu {
        capa_sayisi: capalar.len(),
        saglam: true,
        sorun: None,
    })
}

/// Son çapadan beri zincir ilerlediyse yeni çapa ekler. Dönüş: eklenen çapa.
pub fn gerekirse_capa_ekle(depo: &OlayDeposu, yol: &Path) -> Result<Option<Capa>, String> {
    let Some(yeni) = capa_al(depo).map_err(|h| h.to_string())? else {
        return Ok(None);
    };
    let son = capalari_oku(yol)?.pop();
    if son.is_some_and(|s| s.son_id == yeni.son_id && s.son_hash == yeni.son_hash) {
        return Ok(None);
    }
    capa_ekle(yol, &yeni).map_err(|h| format!("{}: {h}", yol.display()))?;
    Ok(Some(yeni))
}

#[cfg(test)]
mod testler {
    use super::*;
    use crate::detectors::Alarm;
    use chrono::DateTime;
    use rusqlite::Connection;

    fn gecici(ad: &str) -> PathBuf {
        let yol = std::env::temp_dir().join(format!("pg-capa-{}-{ad}", std::process::id()));
        let _ = fs::remove_file(&yol);
        yol
    }

    fn alarm(sn: u32) -> Alarm {
        Alarm {
            tur: "brute_force",
            ip: String::from("203.0.113.1"),
            zaman: DateTime::parse_from_rfc3339(&format!("2026-11-29T10:00:{sn:02}+03:00")).unwrap(),
            aciklama: format!("kayıt {sn}"),
            kanit: Vec::new(),
        }
    }

    /// Dosyada 3 kayıtlı depo + çapa; sonra saldırganın yaptığı gibi tetikleyicileri kaldıran ayrı bağlantı.
    fn hazirla(ad: &str) -> (PathBuf, PathBuf, Connection) {
        let db = gecici(&format!("{ad}.db"));
        let capa = gecici(&format!("{ad}.capa"));
        {
            let depo = OlayDeposu::ac(&db).unwrap();
            for sn in 1..=3 {
                depo.kaydet(&alarm(sn)).unwrap();
            }
            assert!(gerekirse_capa_ekle(&depo, &capa).unwrap().is_some());
            // Zincir ilerlemediyse ikinci çapa eklenmez.
            assert!(gerekirse_capa_ekle(&depo, &capa).unwrap().is_none());
        }
        let saldirgan = Connection::open(&db).unwrap();
        saldirgan
            .execute_batch("DROP TRIGGER alarmlar_silinemez; DROP TRIGGER alarmlar_degistirilemez;")
            .unwrap();
        (db, capa, saldirgan)
    }

    fn temizle(db: &Path, capa: &Path) {
        let _ = fs::remove_file(db);
        let _ = fs::remove_file(capa);
    }

    #[test]
    fn saglam_zincir_ve_capa() {
        let (db, capa, saldirgan) = hazirla("saglam");
        drop(saldirgan);
        let depo = OlayDeposu::ac(&db).unwrap();
        depo.kaydet(&alarm(4)).unwrap(); // çapadan sonra büyümek sorun değil
        let r = capa_dogrula(&depo, &capalari_oku(&capa).unwrap()).unwrap();
        assert!(r.saglam, "{r:?}");
        assert_eq!(r.capa_sayisi, 1);
        drop(depo);
        temizle(&db, &capa);
    }

    #[test]
    fn sondan_silme_zincirde_gorunmez_capada_gorunur() {
        let (db, capa, saldirgan) = hazirla("sondan");
        saldirgan.execute("DELETE FROM alarmlar WHERE id = 3", []).unwrap();
        drop(saldirgan);
        let depo = OlayDeposu::ac(&db).unwrap();
        // Zincirin kendisi tutarlı görünür (bilinen sınır, O6)...
        assert!(depo.zinciri_dogrula().unwrap().saglam);
        // ...ama çapa farkı yakalar.
        let r = capa_dogrula(&depo, &capalari_oku(&capa).unwrap()).unwrap();
        assert!(!r.saglam);
        assert!(r.sorun.unwrap().contains("YOK: sondan silinmiş"));
        drop(depo);
        temizle(&db, &capa);
    }

    #[test]
    fn yeniden_yazilan_zincir_capada_gorunur() {
        let (db, capa, saldirgan) = hazirla("yeniden");
        // Saldırgan 3. kaydın içeriğini değiştirip hash'ini yeniden hesaplar (zincir yine tutarlı).
        let onceki: String = saldirgan
            .query_row("SELECT onceki_hash FROM alarmlar WHERE id = 3", [], |s| s.get(0))
            .unwrap();
        let z: String = saldirgan
            .query_row("SELECT zaman FROM alarmlar WHERE id = 3", [], |s| s.get(0))
            .unwrap();
        let veri = serde_json::json!([onceki, "brute_force", "203.0.113.1", z, "zararsız"]).to_string();
        let yeni: String = {
            use sha2::{Digest, Sha256};
            Sha256::digest(veri.as_bytes())
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect()
        };
        saldirgan
            .execute(
                "UPDATE alarmlar SET aciklama = 'zararsız', hash = ?1 WHERE id = 3",
                [&yeni],
            )
            .unwrap();
        drop(saldirgan);
        let depo = OlayDeposu::ac(&db).unwrap();
        assert!(
            depo.zinciri_dogrula().unwrap().saglam,
            "zincir yeniden hesaplanınca tutarlı görünür"
        );
        let r = capa_dogrula(&depo, &capalari_oku(&capa).unwrap()).unwrap();
        assert!(r.sorun.unwrap().contains("hash'i çapadakinden farklı"));
        drop(depo);
        temizle(&db, &capa);
    }

    #[test]
    fn bozuk_capa_dosyasi_hata_verir() {
        let yol = gecici("bozuk.capa");
        fs::write(&yol, "{bozuk json\n").unwrap();
        assert!(capalari_oku(&yol).is_err());
        fs::write(&yol, r#"{"zaman":"x","kayit_sayisi":1,"son_id":1,"son_hash":"kisa"}"#).unwrap();
        assert!(capalari_oku(&yol).is_err());
        let _ = fs::remove_file(&yol);
        assert_eq!(capalari_oku(&gecici("olmayan.capa")).unwrap(), Vec::new());
    }
}
