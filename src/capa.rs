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
    /// Eylem zincirinin (8.15) aynı andaki hali; eski çapalarda ve eylem yokken yok.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eylem: Option<ZincirUcu>,
}

/// Bir zincirin ucu: kayıt sayısı, son kaydın kimliği ve hash'i.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ZincirUcu {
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

/// Zincirlerin şu anki halinden çapa (ikisi de boşsa None). Henüz alarm yoksa alarm kısmı `son_id` 0'dır.
pub fn capa_al(depo: &OlayDeposu) -> rusqlite::Result<Option<Capa>> {
    let eylem = depo.son_eylem()?.map(|(kayit_sayisi, son_id, son_hash)| ZincirUcu {
        kayit_sayisi,
        son_id,
        son_hash,
    });
    let (son_id, son_hash) = match depo.son_kayit()? {
        Some(s) => s,
        None if eylem.is_some() => (0, "0".repeat(64)),
        None => return Ok(None),
    };
    Ok(Some(Capa {
        zaman: Local::now().to_rfc3339(),
        kayit_sayisi: depo.alarm_sayisi()?,
        son_id,
        son_hash,
        eylem,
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
        let gecerli = |h: &str| h.len() == 64 && h.chars().all(|k| k.is_ascii_hexdigit());
        if !gecerli(&c.son_hash) || c.eylem.as_ref().is_some_and(|e| !gecerli(&e.son_hash)) {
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
    let alarm_sayisi = depo.alarm_sayisi()?;
    let eylem_sayisi = depo.son_eylem()?.map_or(0, |(n, _, _)| n);
    for c in capalar {
        // son_id 0: çapa alınırken henüz alarm yoktu (yalnızca eylem zinciri çapalandı).
        let alarm_sorunu = if c.son_id == 0 {
            None
        } else {
            uc_sorunu(
                "kayıt",
                (c.kayit_sayisi, c.son_id, &c.son_hash),
                &c.zaman,
                depo.kayit_hash(c.son_id)?,
                alarm_sayisi,
            )
        };
        let eylem_sorunu = match &c.eylem {
            Some(e) => uc_sorunu(
                "eylem kaydı",
                (e.kayit_sayisi, e.son_id, &e.son_hash),
                &c.zaman,
                depo.eylem_hash(e.son_id)?,
                eylem_sayisi,
            ),
            None => None,
        };
        if let Some(s) = alarm_sorunu.or(eylem_sorunu) {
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

/// Çapadaki zincir ucu (kayıt sayısı, id, hash) ile veritabanının şimdiki hali arasındaki fark.
fn uc_sorunu(
    ad: &str,
    (sayi, id, hash): (i64, i64, &str),
    zaman: &str,
    simdiki_hash: Option<String>,
    simdiki_sayi: i64,
) -> Option<String> {
    match simdiki_hash {
        None => Some(format!(
            "çapadaki {ad} #{id} ({zaman}) veritabanında YOK: sondan silinmiş olabilir"
        )),
        Some(h) if h != hash => Some(format!(
            "{ad} #{id} hash'i çapadakinden farklı ({zaman}): zincir yeniden yazılmış olabilir"
        )),
        Some(_) if simdiki_sayi < sayi => Some(format!(
            "{ad} sayısı azaldı: çapada {sayi} ({zaman}), şimdi {simdiki_sayi}"
        )),
        Some(_) => None,
    }
}

/// Son çapadan beri zincirlerden biri ilerlediyse yeni çapa ekler. Dönüş: eklenen çapa.
pub fn gerekirse_capa_ekle(depo: &OlayDeposu, yol: &Path) -> Result<Option<Capa>, String> {
    let Some(yeni) = capa_al(depo).map_err(|h| h.to_string())? else {
        return Ok(None);
    };
    let son = capalari_oku(yol)?.pop();
    if son.is_some_and(|s| s.son_id == yeni.son_id && s.son_hash == yeni.son_hash && s.eylem == yeni.eylem) {
        return Ok(None);
    }
    capa_ekle(yol, &yeni).map_err(|h| format!("{}: {h}", yol.display()))?;
    Ok(Some(yeni))
}

/// Telegram'a gidecek çapa mesajı (düz metin; tam hash, elle karşılaştırma için).
pub fn capa_mesaji(c: &Capa) -> String {
    let eylem = c.eylem.as_ref().map_or(String::new(), |e| {
        format!(
            "Eylem #{} (toplam {})\nEylem hash: {}\n",
            e.son_id, e.kayit_sayisi, e.son_hash
        )
    });
    format!(
        "🔗 portfoy-guard denetim çapası\nKayıt #{} (toplam {})\nZaman: {}\nHash: {}\n{eylem}\
         Doğrulama: --dogrula çıktısındaki 'Son hash' ya da olaylar.capa ile karşılaştırın.",
        c.son_id, c.kayit_sayisi, c.zaman, c.son_hash
    )
}

/// Çapa Telegram'a da gönderilmeli mi: çapa ve Telegram ayarları açık, sohbet kimliği ve token var.
pub fn telegram_gonderilmeli(a: &crate::ayarlar::Ayarlar, token_var: bool) -> bool {
    a.capa.telegram && a.telegram.aktif && !a.telegram.chat_id.trim().is_empty() && token_var
}

/// Canlı modda periyodik çapa görevi. Ayarlar her turda yeniden okunur (panelden değişiklik uygulanır).
/// Başlangıçta bir kez, sonra `aralik_dk`'da bir: zincir ilerlediyse dosyaya ekler, istenirse Telegram'a yollar.
pub fn periyodik_baslat(
    db: PathBuf,
    ayarlar: tokio::sync::watch::Receiver<crate::ayarlar::Ayarlar>,
    telegram: crate::telegram::TelegramIstemci,
) {
    tokio::spawn(async move {
        loop {
            let a = ayarlar.borrow().clone();
            if a.capa.aktif {
                let yol = capa_yolu(&db, &a.capa);
                let db2 = db.clone();
                // SQLite ve dosya yazımı bloklayıcı: async iş parçacığını bekletmesin.
                let sonuc = tokio::task::spawn_blocking(move || {
                    let depo = OlayDeposu::ac(&db2).map_err(|h| h.to_string())?;
                    gerekirse_capa_ekle(&depo, &yol)
                })
                .await
                .map_err(|h| h.to_string())
                .and_then(|s| s);
                match sonuc {
                    Ok(Some(c)) => {
                        if telegram_gonderilmeli(&a, telegram.token_var()) {
                            if let Err(h) = telegram.mesaj_gonder(a.telegram.chat_id.trim(), &capa_mesaji(&c)).await {
                                eprintln!("Uyarı: çapa Telegram'a gönderilemedi: {h}");
                            }
                        }
                    }
                    Ok(None) => {}
                    Err(h) => eprintln!("Uyarı: çapa yazılamadı: {h}"),
                }
            }
            tokio::time::sleep(std::time::Duration::from_secs(a.capa.aralik_dk.max(1) * 60)).await;
        }
    });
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
            ek: crate::detectors::AlarmEki::default(),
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
        let _ = (onceki, z);
        saldirgan
            .execute("UPDATE alarmlar SET aciklama = 'zararsız' WHERE id = 3", [])
            .unwrap();
        let yeni = crate::storage::satiri_yeniden_hashle(&saldirgan, 3);
        saldirgan
            .execute("UPDATE alarmlar SET hash = ?1 WHERE id = 3", [&yeni])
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

    /// 8.15: çapa eylem zincirini de kapsar (hiç alarm yokken de); sondan silme ve tablonun düşürülmesi görünür.
    #[test]
    fn eylem_zinciri_de_capalanir() {
        let (db, capa) = (gecici("eylem.db"), gecici("eylem.capa"));
        let depo = OlayDeposu::ac(&db).unwrap();
        let e = crate::eylem::Eylem {
            kullanici: "ayse",
            eylem: "giris",
            ..Default::default()
        };
        depo.eylem_kaydet(&e).unwrap();
        assert!(gerekirse_capa_ekle(&depo, &capa).unwrap().is_some());
        assert!(gerekirse_capa_ekle(&depo, &capa).unwrap().is_none());
        depo.eylem_kaydet(&e).unwrap();
        assert!(
            gerekirse_capa_ekle(&depo, &capa).unwrap().is_some(),
            "yalnız eylem ilerledi"
        );
        let capalar = capalari_oku(&capa).unwrap();
        assert!(capa_dogrula(&depo, &capalar).unwrap().saglam);

        depo.baglanti
            .execute_batch("DROP TRIGGER eylemler_silinemez; DELETE FROM eylemler WHERE id = 2;")
            .unwrap();
        assert!(
            depo.eylem_zincirini_dogrula().unwrap().saglam,
            "zincir tek başına görmez"
        );
        let r = capa_dogrula(&depo, &capalar).unwrap();
        assert!(r.sorun.unwrap().contains("eylem kaydı #2"));
        depo.baglanti.execute_batch("DROP TABLE eylemler;").unwrap();
        assert!(!capa_dogrula(&depo, &capalar).unwrap().saglam);
        drop(depo);
        temizle(&db, &capa);
    }

    #[test]
    fn telegram_capasi_varsayilanda_kapali_ve_mesaj_bicimi() {
        let mut a = crate::ayarlar::Ayarlar::default();
        assert!(!telegram_gonderilmeli(&a, true), "varsayılan kapalı");
        a.capa.telegram = true;
        assert!(
            !telegram_gonderilmeli(&a, true),
            "Telegram kanalı kapalıyken gönderilmez"
        );
        a.telegram.aktif = true;
        a.telegram.chat_id = "123".into();
        assert!(telegram_gonderilmeli(&a, true));
        assert!(!telegram_gonderilmeli(&a, false), "token yoksa gönderilmez");
        let c = Capa {
            zaman: "2026-11-29T10:00:00+03:00".into(),
            kayit_sayisi: 7,
            son_id: 7,
            son_hash: "a".repeat(64),
            eylem: None,
        };
        let m = capa_mesaji(&c);
        assert!(m.contains(&"a".repeat(64)) && m.contains("Kayıt #7"));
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
