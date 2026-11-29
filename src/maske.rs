//! Alarm metinlerinde hassas URL değerlerini maskeleme (Faz 7.3).
//!
//! Alarm açıklaması ve kanıtı olay veritabanına (silinemez), panele ve Telegram'a gider. URL'deki parola
//! sıfırlama anahtarı, token, e-posta gibi değerler bu kanallara girmemeli. Tespit ÖZGÜN yol üzerinde
//! yapılır; maskeleme yalnızca gösterilen metne uygulanır.
//!
//! Gösterilebilenler (izin listesi): yol bölümleri (token benzeri olanlar hariç), sorgu parametre ADLARI,
//! eşleşen kuralın adı ve kısa eşleşen parçası (token benzeri parçaları maskelenmiş). Diğer her şey `***`.

use crate::detectors::injection::guvenli_ozet;

/// Maskelenmiş değerin yerine yazılan metin.
pub const MASKE: &str = "***";

/// Token benzeri parça için en az uzunluk (karakter).
const TOKEN_MIN: usize = 20;

/// Eşleşen parçanın gösterilecek en fazla uzunluğu (karakter).
const PARCA_SINIRI: usize = 40;

/// Token karakter kümesi: hex, base64, base64url, yüzde kodlaması.
fn token_karakteri(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '=' | '+' | '.' | '~' | '%')
}

/// Parça token benzeri mi: en az 20 karakter, yalnızca token karakterleri ve en az bir rakam.
/// Rakam şartı, rakamsız uzun okunur adları (`/portfoy-yonetimi-hakkinda`) korumak için.
/// Rakam içeren uzun bir okunur ad da maskelenebilir: gizliliği okunabilirliğe tercih ediyoruz.
fn token_benzeri(parca: &str) -> bool {
    parca.chars().count() >= TOKEN_MIN
        && parca.chars().all(token_karakteri)
        && parca.chars().any(|c| c.is_ascii_digit())
}

/// İstek yolunu gösterim için maskeler: sorgu parametre DEĞERLERİ `***`, ad kalır (değersiz parametre
/// de `***`: adı yerine değer taşıyabilir); token benzeri yol bölümleri `***`. Parça (`#`) atılır.
pub fn yol_maskele(yol: &str) -> String {
    let yol = yol.split('#').next().unwrap_or("");
    let (yol_kismi, sorgu) = match yol.split_once('?') {
        Some((y, s)) => (y, Some(s)),
        None => (yol, None),
    };
    let mut sonuc: String = yol_kismi
        .split('/')
        .map(|b| if token_benzeri(b) { MASKE } else { b })
        .collect::<Vec<_>>()
        .join("/");
    if let Some(sorgu) = sorgu {
        sonuc.push('?');
        let parametreler: Vec<String> = sorgu
            .split('&')
            .map(|p| match p.split_once('=') {
                Some((ad, "")) => format!("{ad}="),
                Some((ad, _)) => format!("{ad}={MASKE}"),
                None if p.is_empty() => String::new(),
                None => String::from(MASKE),
            })
            .collect();
        sonuc.push_str(&parametreler.join("&"));
    }
    sonuc
}

/// Alarm metnine girecek yol: maskelenmiş, kontrol karakterleri kaçırılmış ve kısaltılmış.
/// Yol içeren her alarm açıklaması/kanıtı bunu kullanır (tek yer).
pub fn yol_ozeti(yol: &str) -> String {
    guvenli_ozet(&yol_maskele(yol))
}

/// Kuralın eşleşen kısa parçası: token benzeri kelimeler `***`, en fazla 40 karakter.
pub fn parca_maskele(parca: &str) -> String {
    let mut sonuc = token_kelimelerini_maskele(parca);
    if sonuc.chars().count() > PARCA_SINIRI {
        sonuc = sonuc.chars().take(PARCA_SINIRI).collect();
        sonuc.push_str("...");
    }
    sonuc
}

/// Ham log satırının gösterimi (`--acikla`): istek satırındaki ve referer'daki URL'ler gibi her `=`
/// sonrası değer (boşluk, `&`, `"` görene kadar) ve token benzeri kelimeler `***`.
pub fn satir_maskele(satir: &str) -> String {
    let mut sonuc = String::new();
    let mut deger_icinde = false;
    for c in satir.chars() {
        if deger_icinde {
            if matches!(c, ' ' | '&' | '"' | '\'' | '#') {
                deger_icinde = false;
                sonuc.push(c);
            }
            continue;
        }
        sonuc.push(c);
        if c == '=' {
            sonuc.push_str(MASKE);
            deger_icinde = true;
        }
    }
    token_kelimelerini_maskele(&sonuc)
}

/// Metindeki token benzeri kelimeleri (token karakterlerinden oluşan kesintisiz parçalar) `***` yapar.
fn token_kelimelerini_maskele(metin: &str) -> String {
    let mut sonuc = String::new();
    let mut kelime = String::new();
    for c in metin.chars() {
        if token_karakteri(c) {
            kelime.push(c);
        } else {
            sonuc.push_str(if token_benzeri(&kelime) { MASKE } else { &kelime });
            kelime.clear();
            sonuc.push(c);
        }
    }
    sonuc.push_str(if token_benzeri(&kelime) { MASKE } else { &kelime });
    sonuc
}

#[cfg(test)]
mod testler {
    use super::*;
    use crate::alert::{AlarmKanali, AlarmToplayici, PanelKanali};
    use crate::ayarlar::Ayarlar;
    use crate::isleyici::Isleyici;
    use crate::storage::{AlarmFiltresi, OlayDeposu};

    const GIZLI: &str = "abc123gizliXYZ";

    /// Büyük/küçük harf duyarsız: dedektörler yolu küçük harfe çeviriyor.
    fn sizdi(metin: &str) -> bool {
        metin.to_lowercase().contains(&GIZLI.to_lowercase())
    }

    /// Alarmın gidebileceği her yerde (açıklama, kanıt, Telegram, panel canlı akış, panel API) gizli değer yok.
    #[test]
    fn sorgu_degeri_hicbir_kanala_sizmaz() {
        let satir = format!(
            "203.0.113.8 - - [29/Nov/2026:10:00:00 +0300] \"GET /sifre-sifirla?token={GIZLI}&q=%27%20or%201%3D1-- HTTP/1.1\" 200 10 \"-\" \"x\""
        );
        let toplayici = AlarmToplayici::default();
        let db = std::env::temp_dir().join(format!("pg-maske-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&db);
        let (yayin, mut alici) = tokio::sync::broadcast::channel(8);
        let kanallar: Vec<Box<dyn AlarmKanali>> = vec![
            Box::new(toplayici.clone()),
            Box::new(OlayDeposu::ac(&db).unwrap()),
            Box::new(PanelKanali { yayin }),
        ];
        let mut isleyici = Isleyici::new(&Ayarlar::default(), kanallar);
        isleyici.satir_isle(&satir);
        drop(isleyici);

        let alarmlar = toplayici.bosalt();
        assert_eq!(alarmlar.len(), 1, "{alarmlar:?}");
        let a = &alarmlar[0];
        assert_eq!(a.tur, "sql_injection");
        assert!(!sizdi(&a.aciklama), "{}", a.aciklama);
        // Kural adı ve saldırı kalıbı görünür kalır.
        assert!(a.aciklama.contains("tirnak + OR karsilastirmasi"), "{}", a.aciklama);
        assert!(a.aciklama.contains("' or 1="), "{}", a.aciklama);
        assert!(a.aciklama.contains("token=***"), "{}", a.aciklama);
        for k in &a.kanit {
            assert!(!sizdi(k), "{k}");
        }
        assert!(!sizdi(&crate::telegram::mesaj_metni(a, 0)));
        let canli = serde_json::to_string(&alici.try_recv().unwrap()).unwrap();
        assert!(!sizdi(&canli), "{canli}");
        let kayitli = OlayDeposu::ac(&db)
            .unwrap()
            .alarmlari_listele(&AlarmFiltresi {
                limit: 10,
                ..Default::default()
            })
            .unwrap();
        let api = serde_json::to_string(&kayitli).unwrap();
        assert!(!sizdi(&api), "{api}");
        // Kanıt da kalıcı (7.9) ve maskeli: API cevabında var, gizli değer yok.
        assert!(api.contains("eşleşen parça"), "{api}");
        let _ = std::fs::remove_file(&db);
    }

    const TOKEN: &str = "9f86d081884c7d659a2feaa0c55ad015";

    /// Yol bölümünde ya da sorguda token taşıyan istekler: tarama, ID tarama, injection alarmlarında ve
    /// `--acikla` çıktısında token yok; alarm türleri yine üretilir.
    #[test]
    fn yol_tasiyan_butun_dedektorlerde_token_yok() {
        let satir = |sn: u32, yol: &str, durum: u16| {
            format!(
                "203.0.113.9 - - [29/Nov/2026:10:{:02}:{:02} +0300] \"GET {yol} HTTP/1.1\" {durum} 10 \"-\" \"x\"",
                sn / 60,
                sn % 60
            )
        };
        let mut satirlar = vec![
            satir(0, &format!("/.git/config?k={GIZLI}"), 404),
            satir(1, &format!("/belge/{TOKEN}?q=<script>"), 200),
        ];
        for id in 1..=20 {
            satirlar.push(satir(10 + id, &format!("/hesap/{TOKEN}?id={id}&t={GIZLI}"), 403));
        }
        let toplayici = AlarmToplayici::default();
        let mut isleyici = Isleyici::new(&Ayarlar::default(), vec![Box::new(toplayici.clone())]);
        for s in &satirlar {
            isleyici.satir_isle(s);
        }
        let alarmlar = toplayici.bosalt();
        let turler: Vec<&str> = alarmlar.iter().map(|a| a.tur).collect();
        for beklenen in ["tarama", "xss", "id_tarama"] {
            assert!(turler.contains(&beklenen), "{beklenen} yok: {turler:?}");
        }
        for a in &alarmlar {
            let metin = format!("{} {}", a.aciklama, a.kanit.join(" "));
            assert!(!sizdi(&metin) && !metin.contains(TOKEN), "{}: {metin}", a.tur);
        }
        let acik = crate::acikla::acikla_metni(&satirlar[..21], &satirlar[21], &Ayarlar::default());
        assert!(!sizdi(&acik) && !acik.contains(TOKEN), "{acik}");
        assert!(acik.contains("→ ALARM id_tarama"), "{acik}");
    }

    #[test]
    fn yol_maskeleme_kurallari() {
        assert_eq!(yol_maskele("/arama?q=x&sayfa=2"), "/arama?q=***&sayfa=***");
        assert_eq!(yol_maskele("/a?bos=&tek"), "/a?bos=&***");
        assert_eq!(yol_maskele("/portfoy"), "/portfoy");
        assert_eq!(yol_maskele("/a?"), "/a?");
        assert_eq!(yol_maskele("/x?a=1#parca"), "/x?a=***");
        // Token benzeri yol bölümü (hex, base64url).
        assert_eq!(
            yol_maskele("/sifirla/9f86d081884c7d659a2feaa0c55ad015/onay"),
            "/sifirla/***/onay"
        );
        assert_eq!(yol_maskele("/t/eyJhbGciOiJIUzI1NiJ9-abc_DEF"), "/t/***");
        // Rakamsız uzun okunur ad ve kısa bölümler korunur.
        assert_eq!(
            yol_maskele("/portfoy-yonetimi-hakkinda-bilgiler"),
            "/portfoy-yonetimi-hakkinda-bilgiler"
        );
        assert_eq!(yol_maskele("/islemler/42"), "/islemler/42");
        // Hassas yol taraması görünür kalır.
        assert_eq!(yol_maskele("/../../etc/passwd"), "/../../etc/passwd");
    }

    #[test]
    fn parca_ve_satir_maskeleme() {
        assert_eq!(parca_maskele("' or 1="), "' or 1=");
        assert_eq!(parca_maskele("x 9f86d081884c7d659a2feaa0c55ad015 y"), "x *** y");
        assert_eq!(parca_maskele(&"a".repeat(60)).chars().count(), PARCA_SINIRI + 3);
        let s = satir_maskele(&format!(
            "192.0.2.1 - - [x] \"GET /r?token={GIZLI}&e=a%40b.example HTTP/1.1\" 200 1 \"https://ornek.test/?ref=1\" \"ua\""
        ));
        assert!(!sizdi(&s), "{s}");
        assert!(!s.contains("a%40b"), "{s}");
        assert!(s.contains("GET /r?token=***&e=*** HTTP/1.1"), "{s}");
    }
}
