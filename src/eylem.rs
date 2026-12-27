// Analist eylemlerinin denetim kaydı (Faz 8.15): kim, ne zaman, hangi nesneye, ne yaptı, sonucu ne oldu.
//
// Alarm veritabanında (olaylar.db) AYRI bir tablo ve AYRI bir hash zinciri: alarmlarla karışmaz, alarm zincirinin
// biçimi değişmez. Her kayıt bir öncekinin hash'ini taşır; silme ve değiştirme tetikleyicilerle de reddedilir.
// Çapa (capa.rs) ve `--dogrula` iki zinciri de kapsar.
//
// Serbest metin (not) zincire yalnızca SHA-256 özetiyle girer, kendisi `eylem_notlari` tablosunda durur;
// doğrulama metnin özete uyduğunu da denetler.
//
// Şifre ve oturum anahtarı buraya YAZILMAZ. Başarısız girişte kayıtlı olmayan ad da yazılmaz (kullanıcı
// şifresini yanlışlıkla ad alanına yazmış olabilir): `BILINMEYEN`.

use crate::storage::{onaltilik_ozet, OlayDeposu, ZincirRaporu};
use chrono::Local;
use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};
use serde::Serialize;
use serde_json::Value;

/// İşlemden önce yazılan istek (8F.7). Arkasından sonuç gelmemişse işlemin yapılıp yapılmadığı bilinmiyor.
pub const ISTENDI: &str = "istendi";
pub const BASARILI: &str = "basarili";
pub const BASARISIZ: &str = "basarisiz";
/// Yetki denetiminin geri çevirdiği istek.
pub const REDDEDILDI: &str = "reddedildi";

/// Komut satırından yapılan işlemlerin yapanı (`:` kullanıcı adında geçemez, karışmaz).
pub const YEREL: &str = "yerel:cli";
/// Başarısız girişte kayıtlı olmayan ad.
pub const BILINMEYEN: &str = "(bilinmeyen)";

const MAKS_NESNE: usize = 200;
const MAKS_AYRINTI: usize = 2000;

/// Yazılacak eylem.
#[derive(Debug, Clone, Default)]
pub struct Eylem<'a> {
    pub kullanici: &'a str,
    pub rol: &'a str,
    /// Sabit adlar: giris, cikis, sifre_degistir, ayar_degistir, kullanici_ekle, kullanici_sil, ...
    pub eylem: &'a str,
    /// Üzerinde işlem yapılan şey (kullanıcı adı, "ayarlar", "alarm:12", istek yolu).
    pub nesne: &'a str,
    pub sonuc: &'a str,
    pub ayrinti: &'a str,
    /// Serbest metin (vaka notu, 8.18): zincire özeti girer.
    pub not_metni: Option<&'a str>,
}

/// Kayıtlı eylem (panelde listelenir).
#[derive(Debug, Serialize, PartialEq)]
pub struct EylemKaydi {
    pub id: i64,
    pub zaman: String,
    pub kullanici: String,
    pub rol: String,
    pub eylem: String,
    pub nesne: String,
    pub sonuc: String,
    pub ayrinti: String,
    #[serde(rename = "not")]
    pub not_metni: Option<String>,
}

impl<'a> Eylem<'a> {
    /// Giriş yapmış kullanıcının notsuz eylemi.
    pub fn kisi(
        kim: &'a crate::giris::Kimlik,
        eylem: &'a str,
        nesne: &'a str,
        sonuc: &'a str,
        ayrinti: &'a str,
    ) -> Self {
        Eylem {
            kullanici: &kim.ad,
            rol: kim.rol.ad(),
            eylem,
            nesne,
            sonuc,
            ayrinti,
            not_metni: None,
        }
    }
}

/// Tabloları ve tetikleyicileri kurar (veritabanı yazılabilir açılırken).
pub fn tablolari_kur(b: &Connection) -> rusqlite::Result<()> {
    b.execute_batch(
        "CREATE TABLE IF NOT EXISTS eylemler (
             id          INTEGER PRIMARY KEY AUTOINCREMENT,
             zaman       TEXT NOT NULL,
             kullanici   TEXT NOT NULL,
             rol         TEXT NOT NULL,
             eylem       TEXT NOT NULL,
             nesne       TEXT NOT NULL,
             sonuc       TEXT NOT NULL,
             ayrinti     TEXT NOT NULL,
             not_ozeti   TEXT,
             onceki_hash TEXT NOT NULL,
             hash        TEXT NOT NULL
         );
         CREATE TABLE IF NOT EXISTS eylem_notlari (
             eylem_id INTEGER PRIMARY KEY,
             metin    TEXT NOT NULL
         );
         CREATE TRIGGER IF NOT EXISTS eylemler_silinemez BEFORE DELETE ON eylemler
         BEGIN SELECT RAISE(ABORT, 'denetim kaydı: eylemler silinemez'); END;
         CREATE TRIGGER IF NOT EXISTS eylemler_degistirilemez BEFORE UPDATE ON eylemler
         BEGIN SELECT RAISE(ABORT, 'denetim kaydı: eylemler değiştirilemez'); END;
         CREATE TRIGGER IF NOT EXISTS eylem_notlari_silinemez BEFORE DELETE ON eylem_notlari
         BEGIN SELECT RAISE(ABORT, 'denetim kaydı: eylem notu silinemez'); END;
         CREATE TRIGGER IF NOT EXISTS eylem_notlari_degistirilemez BEFORE UPDATE ON eylem_notlari
         BEGIN SELECT RAISE(ABORT, 'denetim kaydı: eylem notu değiştirilemez'); END;",
    )
}

fn baslangic_hash() -> String {
    "0".repeat(64)
}

/// Kaydın hash'i: alanlar JSON dizisi olarak (iki farklı kayıt aynı metne dönüşemez). Baştaki etiket, bir alarm
/// kaydının hash'inin eylem kaydı yerine geçmesini önler.
fn eylem_hash(onceki: &str, alanlar: &[&str; 7], not_ozeti: Option<&str>) -> String {
    onaltilik_ozet(&serde_json::json!(["eylem1", onceki, alanlar, not_ozeti]).to_string())
}

/// Denetim karakterleri boşluğa çevrilir, uzunluk sınırlanır (istek yolu gibi dışarıdan gelen metin).
fn temizle(s: &str, sinir: usize) -> String {
    let mut t: String = s
        .chars()
        .take(sinir)
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    if s.chars().nth(sinir).is_some() {
        t.push('…');
    }
    t
}

/// Eylemi zincirin sonuna ekler. `OlayDeposu::yazma_islemi` içinde çağrılmalı (kilit alınmamışsa iki yazıcı aynı
/// önceki hash'e bağlanabilir); değişikliğin kendisiyle aynı işlemde yazılırsa ikisi ya birlikte olur ya hiç.
pub fn eylem_ekle(islem: &Transaction, e: &Eylem) -> rusqlite::Result<i64> {
    let onceki: String = islem
        .query_row("SELECT hash FROM eylemler ORDER BY id DESC LIMIT 1", [], |s| s.get(0))
        .optional()?
        .unwrap_or_else(baslangic_hash);
    let zaman = Local::now().to_rfc3339();
    let (nesne, ayrinti) = (temizle(e.nesne, MAKS_NESNE), temizle(e.ayrinti, MAKS_AYRINTI));
    let not_ozeti = e.not_metni.map(onaltilik_ozet);
    let hash = eylem_hash(
        &onceki,
        &[&zaman, e.kullanici, e.rol, e.eylem, &nesne, e.sonuc, &ayrinti],
        not_ozeti.as_deref(),
    );
    islem.execute(
        "INSERT INTO eylemler (zaman, kullanici, rol, eylem, nesne, sonuc, ayrinti, not_ozeti, onceki_hash, hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            zaman,
            e.kullanici,
            e.rol,
            e.eylem,
            nesne,
            e.sonuc,
            ayrinti,
            not_ozeti,
            onceki,
            hash
        ],
    )?;
    let id = islem.last_insert_rowid();
    if let Some(metin) = e.not_metni {
        islem.execute(
            "INSERT INTO eylem_notlari (eylem_id, metin) VALUES (?1, ?2)",
            params![id, metin],
        )?;
    }
    Ok(id)
}

impl OlayDeposu {
    /// Yazma kilidini baştan alan işlem: "oku, karar ver, yaz" sırasında başka yazıcı (alarm kaydı, CLI) araya
    /// giremez. `commit` çağrılmazsa geri alınır.
    pub fn yazma_islemi(&self) -> rusqlite::Result<Transaction<'_>> {
        Transaction::new_unchecked(&self.baglanti, TransactionBehavior::Immediate)
    }

    /// Tek başına bir eylem kaydı yazar.
    pub fn eylem_kaydet(&self, e: &Eylem) -> rusqlite::Result<i64> {
        let islem = self.yazma_islemi()?;
        let id = eylem_ekle(&islem, e)?;
        islem.commit()?;
        Ok(id)
    }

    /// Son eylemler, en yeniden eskiye.
    pub fn eylemleri_listele(&self, limit: i64) -> rusqlite::Result<Vec<EylemKaydi>> {
        let mut sorgu = self.baglanti.prepare(
            "SELECT e.id, e.zaman, e.kullanici, e.rol, e.eylem, e.nesne, e.sonuc, e.ayrinti, n.metin
               FROM eylemler e LEFT JOIN eylem_notlari n ON n.eylem_id = e.id
              ORDER BY e.id DESC LIMIT ?1",
        )?;
        let satirlar = sorgu.query_map([limit], |s| {
            Ok(EylemKaydi {
                id: s.get(0)?,
                zaman: s.get(1)?,
                kullanici: s.get(2)?,
                rol: s.get(3)?,
                eylem: s.get(4)?,
                nesne: s.get(5)?,
                sonuc: s.get(6)?,
                ayrinti: s.get(7)?,
                not_metni: s.get(8)?,
            })
        })?;
        satirlar.collect()
    }

    /// 8.15 öncesinden kalan dosya salt-okunur açıldığında tablo yoktur: boş zincir sayılır. (Tablo sonradan
    /// silinmişse bunu çapa yakalar.)
    fn eylem_tablosu_var(&self) -> rusqlite::Result<bool> {
        self.baglanti.query_row(
            "SELECT COUNT(*) = 2 FROM sqlite_master WHERE type = 'table' AND name IN ('eylemler', 'eylem_notlari')",
            [],
            |s| s.get(0),
        )
    }

    /// Eylem zincirini ve notların özetlerini baştan sona doğrular.
    pub fn eylem_zincirini_dogrula(&self) -> rusqlite::Result<ZincirRaporu> {
        let mut rapor = ZincirRaporu {
            kayit_sayisi: 0,
            saglam: true,
            ilk_bozuk_id: None,
            neden: None,
            son_hash: baslangic_hash(),
        };
        if !self.eylem_tablosu_var()? {
            return Ok(rapor);
        }
        let mut sorgu = self.baglanti.prepare(
            "SELECT e.id, e.zaman, e.kullanici, e.rol, e.eylem, e.nesne, e.sonuc, e.ayrinti, e.not_ozeti,
                    e.onceki_hash, e.hash, n.metin
               FROM eylemler e LEFT JOIN eylem_notlari n ON n.eylem_id = e.id ORDER BY e.id",
        )?;
        let mut satirlar = sorgu.query([])?;
        while let Some(s) = satirlar.next()? {
            rapor.kayit_sayisi += 1;
            let mut alan: [String; 7] = Default::default();
            for (i, a) in alan.iter_mut().enumerate() {
                *a = s.get(i + 1)?;
            }
            let not_ozeti: Option<String> = s.get(8)?;
            let (onceki, hash): (String, String) = (s.get(9)?, s.get(10)?);
            let metin: Option<String> = s.get(11)?;
            let sorun = if onceki != rapor.son_hash {
                Some("zincir kopuk: bu kayıttan önceki kayıt silinmiş ya da değiştirilmiş")
            } else if eylem_hash(&onceki, &alan.each_ref().map(String::as_str), not_ozeti.as_deref()) != hash {
                Some("kayıt içeriği değiştirilmiş (hash uyuşmuyor)")
            } else if metin.as_deref().map(onaltilik_ozet) != not_ozeti {
                Some("not silinmiş ya da değiştirilmiş (özet uyuşmuyor)")
            } else {
                None
            };
            if let Some(neden) = sorun {
                rapor.saglam = false;
                rapor.ilk_bozuk_id = Some(s.get(0)?);
                rapor.neden = Some(neden.to_string());
                rapor.son_hash = String::new();
                return Ok(rapor);
            }
            rapor.son_hash = hash;
        }
        Ok(rapor)
    }

    /// Eylem zincirinin son kaydı ve kayıt sayısı: (sayı, id, hash). Boşsa None.
    pub fn son_eylem(&self) -> rusqlite::Result<Option<(i64, i64, String)>> {
        if !self.eylem_tablosu_var()? {
            return Ok(None);
        }
        self.baglanti
            .query_row(
                "SELECT (SELECT COUNT(*) FROM eylemler), id, hash FROM eylemler ORDER BY id DESC LIMIT 1",
                [],
                |s| Ok((s.get(0)?, s.get(1)?, s.get(2)?)),
            )
            .optional()
    }

    /// Verilen eylem kaydının hash'i (kayıt ya da tablo yoksa None).
    pub fn eylem_hash(&self, id: i64) -> rusqlite::Result<Option<String>> {
        if !self.eylem_tablosu_var()? {
            return Ok(None);
        }
        self.baglanti
            .query_row("SELECT hash FROM eylemler WHERE id = ?1", [id], |s| s.get(0))
            .optional()
    }
}

/// İki ayarın farkı, okunur metin: `brute_force.esik: 5 → 12; ...`. Uzun değerler kısaltılır; Telegram sohbet
/// kimliği yazılmaz (kişiye ait).
pub fn ayar_farki(eski: &Value, yeni: &Value) -> String {
    let mut farklar = Vec::new();
    fark_topla("", eski, yeni, &mut farklar);
    if farklar.is_empty() {
        return String::from("değişiklik yok");
    }
    farklar.join("; ")
}

fn fark_topla(yol: &str, eski: &Value, yeni: &Value, farklar: &mut Vec<String>) {
    if eski == yeni {
        return;
    }
    if let (Value::Object(e), Value::Object(y)) = (eski, yeni) {
        let adlar: std::collections::BTreeSet<&String> = e.keys().chain(y.keys()).collect();
        for ad in adlar {
            let alt = if yol.is_empty() {
                ad.clone()
            } else {
                format!("{yol}.{ad}")
            };
            let deger = |o: &serde_json::Map<String, Value>| o.get(ad).cloned().unwrap_or(Value::Null);
            fark_topla(&alt, &deger(e), &deger(y), farklar);
        }
    } else if yol.ends_with("chat_id") {
        farklar.push(format!("{yol}: değişti"));
    } else {
        let kisa = |d: &Value| temizle(&d.to_string(), 80);
        farklar.push(format!("{yol}: {} → {}", kisa(eski), kisa(yeni)));
    }
}

#[cfg(test)]
mod testler {
    use super::*;
    use serde_json::json;
    use std::path::PathBuf;

    fn gecici(ad: &str) -> PathBuf {
        let yol = std::env::temp_dir().join(format!("pg-eylem-{}-{ad}.db", std::process::id()));
        let _ = std::fs::remove_file(&yol);
        yol
    }

    fn eylem<'a>(kullanici: &'a str, ad: &'a str) -> Eylem<'a> {
        Eylem {
            kullanici,
            rol: "analist",
            eylem: ad,
            nesne: "alarm:1",
            sonuc: BASARILI,
            ..Eylem::default()
        }
    }

    /// Üç kayıtlı depo; ikincisinin notu var.
    fn uc_kayit(ad: &str) -> (PathBuf, OlayDeposu) {
        let yol = gecici(ad);
        let depo = OlayDeposu::ac(&yol).unwrap();
        depo.eylem_kaydet(&eylem("ayse", "giris")).unwrap();
        depo.eylem_kaydet(&Eylem {
            not_metni: Some("ofis IP'si, zararsız"),
            ..eylem("ali", "not")
        })
        .unwrap();
        depo.eylem_kaydet(&eylem("ali", "cikis")).unwrap();
        (yol, depo)
    }

    fn kurcala(depo: &OlayDeposu, sql: &str) -> ZincirRaporu {
        depo.baglanti
            .execute_batch(
                "DROP TRIGGER IF EXISTS eylemler_silinemez; DROP TRIGGER IF EXISTS eylemler_degistirilemez;
                 DROP TRIGGER IF EXISTS eylem_notlari_silinemez; DROP TRIGGER IF EXISTS eylem_notlari_degistirilemez;",
            )
            .unwrap();
        assert!(depo.baglanti.execute(sql, []).unwrap() > 0);
        depo.eylem_zincirini_dogrula().unwrap()
    }

    #[test]
    fn zincir_saglam_ve_tetikleyiciler_korur() {
        let (yol, depo) = uc_kayit("saglam");
        let r = depo.eylem_zincirini_dogrula().unwrap();
        assert!(r.saglam && r.kayit_sayisi == 3, "{r:?}");
        for sql in [
            "DELETE FROM eylemler WHERE id = 3",
            "UPDATE eylemler SET kullanici = 'veli'",
            "DELETE FROM eylem_notlari",
            "UPDATE eylem_notlari SET metin = 'x'",
        ] {
            assert!(depo.baglanti.execute(sql, []).is_err(), "{sql}");
        }
        let l = depo.eylemleri_listele(2).unwrap();
        assert_eq!(l.iter().map(|e| e.id).collect::<Vec<_>>(), [3, 2]);
        assert_eq!(l[1].not_metni.as_deref(), Some("ofis IP'si, zararsız"));
        drop(depo);
        let _ = std::fs::remove_file(yol);
    }

    #[test]
    fn kurcalama_yakalanir() {
        for (ad, sql, bozuk, neden) in [
            (
                "kim",
                "UPDATE eylemler SET kullanici = 'veli' WHERE id = 2",
                2,
                "değiştirilmiş",
            ),
            ("sil", "DELETE FROM eylemler WHERE id = 2", 3, "kopuk"),
            ("not", "UPDATE eylem_notlari SET metin = 'başka'", 2, "not silinmiş"),
            ("notsil", "DELETE FROM eylem_notlari", 2, "not silinmiş"),
            (
                "notekle",
                "INSERT INTO eylem_notlari (eylem_id, metin) VALUES (1, 'sonradan')",
                1,
                "not silinmiş",
            ),
        ] {
            let (yol, depo) = uc_kayit(ad);
            let r = kurcala(&depo, sql);
            assert!(!r.saglam && r.ilk_bozuk_id == Some(bozuk), "{ad}: {r:?}");
            assert!(r.neden.as_deref().unwrap().contains(neden), "{ad}: {r:?}");
            drop(depo);
            let _ = std::fs::remove_file(yol);
        }
    }

    /// Alarm yazıcısı ile eylem yazıcısı aynı dosyaya aynı anda yazar: hiçbir kayıt kaybolmaz, iki zincir de sağlam.
    #[test]
    fn eszamanli_yazicilar_zincirleri_bozmaz() {
        let yol = gecici("eszamanli");
        drop(OlayDeposu::ac(&yol).unwrap());
        let isler: Vec<_> = (0..3)
            .map(|n| {
                let yol = yol.clone();
                std::thread::spawn(move || {
                    let depo = OlayDeposu::ac(&yol).unwrap();
                    for i in 0..15 {
                        if n == 0 {
                            depo.kaydet(&crate::detectors::Alarm {
                                tur: "xss",
                                ip: String::from("203.0.113.5"),
                                zaman: Local::now().fixed_offset(),
                                aciklama: format!("kayıt {i}"),
                                kanit: Vec::new(),
                                ek: crate::detectors::AlarmEki::default(),
                            })
                            .unwrap();
                        } else {
                            depo.eylem_kaydet(&eylem("ali", "deneme")).unwrap();
                        }
                        // SQLite kilidi sıraya koymaz: hiç ara vermeden yazan, bekleyeni kilit süresi dolana dek
                        // aç bırakabilir (yavaş diskte ölçüldü). Gerçek yazıcılar gibi ara ver.
                        std::thread::sleep(std::time::Duration::from_millis(150));
                    }
                })
            })
            .collect();
        for i in isler {
            i.join().unwrap();
        }
        let depo = OlayDeposu::ac(&yol).unwrap();
        let (e, a) = (depo.eylem_zincirini_dogrula().unwrap(), depo.zinciri_dogrula().unwrap());
        assert!(e.saglam && e.kayit_sayisi == 30, "{e:?}");
        assert!(a.saglam && a.kayit_sayisi == 15, "{a:?}");
        drop(depo);
        let _ = std::fs::remove_file(yol);
    }

    #[test]
    fn ayar_farki_okunur_ve_sohbet_kimligini_yazmaz() {
        let eski = json!({ "a": { "esik": 5, "ad": "x" }, "telegram": { "chat_id": "" }, "l": [1] });
        let yeni = json!({ "a": { "esik": 12, "ad": "x" }, "telegram": { "chat_id": "987654" }, "l": [1, 2] });
        assert_eq!(
            ayar_farki(&eski, &yeni),
            "a.esik: 5 → 12; l: [1] → [1,2]; telegram.chat_id: değişti"
        );
        assert_eq!(ayar_farki(&eski, &eski), "değişiklik yok");
    }

    #[test]
    fn disaridan_gelen_metin_temizlenir() {
        assert_eq!(temizle("a\nb\u{1b}c", 10), "a b c");
        assert_eq!(temizle("abcdef", 3), "abc…");
    }
}
