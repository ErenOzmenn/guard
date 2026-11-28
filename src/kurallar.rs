//! Kurallar veri olarak (Faz 4.4): tarama dedektörünün kalıpları koddan JSON'a taşındı.
//!
//! Yerleşik kurallar `kurallar/varsayilan.json`'da (programa gömülü). Ayarlarda `tarama.kural_dosyasi`
//! verilirse kurallar oradan okunur: derlemeden kural eklenip çıkarılabilir. Şema:
//!
//! ```json
//! { "surum": 1, "kurallar": [
//!   { "ad": "hassas yol öneki", "tur": "tarama", "alan": "yol", "eslesme": "onek", "degerler": ["/.env"] } ] }
//! ```
//!
//! - `tur`: üretilecek alarm türü: `tarama` ya da `saldiri_araci`
//! - `alan`: `yol` (sorgusuz, iki kez URL-çözülmüş, küçük harf) ya da `user_agent` (küçük harf)
//! - `eslesme`: `onek`, `sonek` ya da `icerir`
//!
//! Hatalı dosya programı durdurmaz: satır/sütun ya da kural numarasıyla açıklayıcı hata döner; ayar
//! doğrulaması bunu kullanır (panelden ya da dosyadan gelen geçersiz kural dosyası reddedilir).

use serde::Deserialize;
use std::fs;
use std::path::Path;

const YERLESIK: &str = include_str!("../kurallar/varsayilan.json");
/// Kural dosyası sınırları (saldırgan ya da hata sonucu dev dosya belleği şişirmesin).
const MAKS_DOSYA: u64 = 1024 * 1024;
const MAKS_KURAL: usize = 200;
const MAKS_DEGER: usize = 2_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Alan {
    Yol,
    UserAgent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Eslesme {
    Onek,
    Sonek,
    Icerir,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Kural {
    pub ad: String,
    /// "tarama" ya da "saldiri_araci" (alarm türü sabit metin olarak).
    pub tur: &'static str,
    pub alan: Alan,
    pub eslesme: Eslesme,
    /// Küçük harfe çevrilmiş değerler.
    pub degerler: Vec<String>,
}

impl Kural {
    /// Metin kurala uyuyorsa eşleşen değer.
    pub fn eslesen<'a>(&'a self, metin: &str) -> Option<&'a str> {
        self.degerler
            .iter()
            .find(|d| match self.eslesme {
                Eslesme::Onek => metin.starts_with(d.as_str()),
                Eslesme::Sonek => metin.ends_with(d.as_str()),
                Eslesme::Icerir => metin.contains(d.as_str()),
            })
            .map(|d| d.as_str())
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct KuralSeti {
    pub kaynak: String,
    pub kurallar: Vec<Kural>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HamDosya {
    surum: u32,
    #[serde(default)]
    #[allow(dead_code)]
    aciklama: String,
    kurallar: Vec<HamKural>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HamKural {
    ad: String,
    tur: String,
    alan: String,
    eslesme: String,
    degerler: Vec<String>,
}

impl KuralSeti {
    /// Yerleşik kurallar. Gömülü dosya bozuksa programcı hatasıdır; test bunu yakalar.
    pub fn yerlesik() -> KuralSeti {
        KuralSeti::coz(YERLESIK, "yerleşik").unwrap_or(KuralSeti {
            kaynak: String::from("yerleşik (bozuk!)"),
            kurallar: Vec::new(),
        })
    }

    /// Ayardaki yol boşsa yerleşik, değilse dosyadan.
    pub fn yukle(yol: &str) -> Result<KuralSeti, String> {
        let yol = yol.trim();
        if yol.is_empty() {
            return Ok(KuralSeti::yerlesik());
        }
        let p = Path::new(yol);
        let boyut = fs::metadata(p).map_err(|h| format!("kural dosyası {yol}: {h}"))?.len();
        if boyut > MAKS_DOSYA {
            return Err(format!(
                "kural dosyası {yol}: çok büyük ({boyut} bayt, en fazla {MAKS_DOSYA})"
            ));
        }
        let metin = fs::read_to_string(p).map_err(|h| format!("kural dosyası {yol}: {h}"))?;
        KuralSeti::coz(&metin, yol)
    }

    /// Metni çözer ve doğrular. Hata mesajı nerede ve neyin yanlış olduğunu söyler.
    pub fn coz(metin: &str, kaynak: &str) -> Result<KuralSeti, String> {
        let ham: HamDosya = serde_json::from_str(metin)
            .map_err(|h| format!("kural dosyası {kaynak}: satır {} sütun {}: {h}", h.line(), h.column()))?;
        if ham.surum != 1 {
            return Err(format!(
                "kural dosyası {kaynak}: desteklenmeyen sürüm {} (1 bekleniyor)",
                ham.surum
            ));
        }
        if ham.kurallar.is_empty() || ham.kurallar.len() > MAKS_KURAL {
            return Err(format!(
                "kural dosyası {kaynak}: 1-{MAKS_KURAL} kural olmalı ({} verildi)",
                ham.kurallar.len()
            ));
        }
        let mut kurallar = Vec::new();
        let mut toplam_deger = 0;
        for (i, k) in ham.kurallar.into_iter().enumerate() {
            let yer = format!("kural dosyası {kaynak}: kural {} ({:?})", i + 1, k.ad);
            let tur = match k.tur.as_str() {
                "tarama" => "tarama",
                "saldiri_araci" => "saldiri_araci",
                diger => return Err(format!("{yer}: bilinmeyen tur {diger:?} (tarama | saldiri_araci)")),
            };
            let alan = match k.alan.as_str() {
                "yol" => Alan::Yol,
                "user_agent" => Alan::UserAgent,
                diger => return Err(format!("{yer}: bilinmeyen alan {diger:?} (yol | user_agent)")),
            };
            let eslesme = match k.eslesme.as_str() {
                "onek" => Eslesme::Onek,
                "sonek" => Eslesme::Sonek,
                "icerir" => Eslesme::Icerir,
                diger => return Err(format!("{yer}: bilinmeyen eslesme {diger:?} (onek | sonek | icerir)")),
            };
            if k.ad.trim().is_empty() || k.ad.len() > 100 {
                return Err(format!("{yer}: ad 1-100 karakter olmalı"));
            }
            if k.degerler.is_empty() {
                return Err(format!("{yer}: degerler boş"));
            }
            // Boş değer her metne uyar (önek/sonek/içerir): her isteği alarm yapar.
            if let Some(d) = k.degerler.iter().find(|d| d.trim().is_empty() || d.len() > 200) {
                return Err(format!(
                    "{yer}: değer 1-200 karakter olmalı (boş değer her isteğe uyar): {d:?}"
                ));
            }
            toplam_deger += k.degerler.len();
            if toplam_deger > MAKS_DEGER {
                return Err(format!(
                    "kural dosyası {kaynak}: toplam değer sayısı {MAKS_DEGER}'i aşıyor"
                ));
            }
            kurallar.push(Kural {
                ad: k.ad,
                tur,
                alan,
                eslesme,
                degerler: k.degerler.iter().map(|d| d.to_lowercase()).collect(),
            });
        }
        Ok(KuralSeti {
            kaynak: kaynak.to_string(),
            kurallar,
        })
    }

    /// Verilen tür ve alan için ilk eşleşen kural ve değer: "hassas yol öneki `/.env`".
    pub fn eslesen(&self, tur: &str, alan: Alan, metin: &str) -> Option<(String, String)> {
        self.kurallar
            .iter()
            .filter(|k| k.tur == tur && k.alan == alan)
            .find_map(|k| k.eslesen(metin).map(|d| (k.ad.clone(), d.to_string())))
    }

    /// Ayar anahtarı için içerik özeti (dosya değişince dedektör yeniden kurulsun).
    pub fn ozet(&self) -> String {
        let mut s = self.kaynak.clone();
        for k in &self.kurallar {
            s.push('|');
            s.push_str(&k.ad);
            s.push_str(&k.degerler.join(","));
        }
        s
    }
}

#[cfg(test)]
mod testler {
    use super::*;

    #[test]
    fn yerlesik_dosya_gecerli_ve_eski_listelerle_ayni() {
        let k = KuralSeti::coz(YERLESIK, "yerleşik").expect("gömülü kural dosyası geçerli olmalı");
        assert_eq!(k.kurallar.len(), 4);
        let say = |tur: &str| {
            k.kurallar
                .iter()
                .filter(|r| r.tur == tur)
                .map(|r| r.degerler.len())
                .sum::<usize>()
        };
        // Faz 4.4 öncesi koddaki sabitler: 26 yol + 8 uzantı + 2 atlama; 18 araç.
        assert_eq!(say("tarama"), 36);
        assert_eq!(say("saldiri_araci"), 18);
        assert_eq!(
            k.eslesen("tarama", Alan::Yol, "/.env.bak").map(|x| x.1),
            Some(String::from("/.env"))
        );
        assert_eq!(
            k.eslesen("tarama", Alan::Yol, "/site.sql").map(|x| x.0),
            Some(String::from("yedek/döküm uzantısı"))
        );
        assert_eq!(
            k.eslesen("saldiri_araci", Alan::UserAgent, "x sqlmap/1.8").map(|x| x.1),
            Some(String::from("sqlmap"))
        );
        assert_eq!(k.eslesen("tarama", Alan::Yol, "/portfoy"), None);
    }

    #[test]
    fn hatali_dosyalar_aciklayici_hata_verir() {
        let durumlar = [
            ("{ bozuk", "satır 1 sütun"),
            (r#"{"surum":2,"kurallar":[]}"#, "desteklenmeyen sürüm"),
            (r#"{"surum":1,"kurallar":[]}"#, "1-200 kural"),
            (
                r#"{"surum":1,"kurallar":[{"ad":"a","tur":"xss","alan":"yol","eslesme":"onek","degerler":["/x"]}]}"#,
                "bilinmeyen tur",
            ),
            (
                r#"{"surum":1,"kurallar":[{"ad":"a","tur":"tarama","alan":"govde","eslesme":"onek","degerler":["/x"]}]}"#,
                "bilinmeyen alan",
            ),
            (
                r#"{"surum":1,"kurallar":[{"ad":"a","tur":"tarama","alan":"yol","eslesme":"regex","degerler":["/x"]}]}"#,
                "bilinmeyen eslesme",
            ),
            (
                r#"{"surum":1,"kurallar":[{"ad":"a","tur":"tarama","alan":"yol","eslesme":"icerir","degerler":[""]}]}"#,
                "boş değer",
            ),
            (
                r#"{"surum":1,"kurallar":[{"ad":"a","tur":"tarama","alan":"yol","eslesme":"onek","degerler":[]}]}"#,
                "degerler boş",
            ),
            (
                r#"{"surum":1,"kurallar":[{"ad":"a","tur":"tarama","alan":"yol","eslesme":"onek","degerler":["/x"],"fazla":1}]}"#,
                "unknown field",
            ),
        ];
        for (metin, beklenen) in durumlar {
            let h = KuralSeti::coz(metin, "deneme.json").unwrap_err();
            assert!(h.contains(beklenen), "{metin}\n→ {h}");
            assert!(h.starts_with("kural dosyası deneme.json"), "{h}");
        }
        assert!(KuralSeti::yukle("kesinlikle-olmayan-kurallar.json")
            .unwrap_err()
            .contains("kural dosyası"));
    }
}
