//! Satır sınırlı okuma (Faz 7.10): satır uzunluğu OKURKEN sınırlanır.
//!
//! `read_until` satırın sonunu görene kadar her şeyi belleğe alır: tamamlanmış 10 MB'lık tek bir satır 10 MB
//! bellek demektir. Burada veri parça parça beslenir; satır `MAKS_SATIR`'ı aşınca tampon boşaltılır, satırın
//! kalanı yeni satıra kadar ATLANIR ve sayılır. Tampon hiçbir zaman `MAKS_SATIR`'ı aşmaz.
//!
//! Çekirdek (`besle`) G/Ç yapmaz; senkron okuyucular (`sonraki`) ve canlı takip (`takip.rs`, async) aynı
//! çekirdeği kullanır.

use std::io::{self, BufRead};

/// Tek satır için üst sınır (bayt).
pub const MAKS_SATIR: usize = 64 * 1024;

/// Bir besleme adımının sonucu.
#[derive(Debug, PartialEq)]
pub enum Sonuc {
    /// Satır henüz bitmedi (devam bekleniyor).
    Yok,
    /// Bir satır tamamlandı: `al()` ile alınır.
    Satir,
    /// Sınırı aşan bir satır bitti (içeriği atıldı).
    UzunBitti,
}

#[derive(Debug, PartialEq)]
pub struct Besleme {
    /// Verilen parçadan tüketilen bayt sayısı (en çok ilk yeni satır karakterine kadar).
    pub tuketilen: usize,
    pub sonuc: Sonuc,
    /// Bu adımda bir satır sınırı aştı (bir kez sayılır; satır bitmemiş olabilir).
    pub uzun_basladi: bool,
}

/// Senkron okuyucunun verdiği satır.
#[derive(Debug, PartialEq)]
pub enum Okunan {
    Satir(String),
    /// Sınırı aşıp atlanan satır (sıra korunur: etiketli değerlendirmede satır numaraları kaymasın).
    Uzun,
}

#[derive(Default)]
pub struct SatirOkuyucu {
    tampon: Vec<u8>,
    atliyor: bool,
    /// Bu okuyucunun atladığı uzun satır sayısı.
    pub uzun_satir: u64,
    /// Akışta tüketilen toplam bayt (başlangıç konumu dahil).
    okunan: u64,
    /// Şu anki (bitmemiş) satırın başlangıç konumu.
    bas: u64,
    /// Son tamamlanan satırın başlangıç konumu (kalıcı olay kimliği, 8.2).
    son_satir_basi: u64,
}

impl SatirOkuyucu {
    /// Parçayı (en çok ilk `\n`'e kadar) işler.
    pub fn besle(&mut self, veri: &[u8]) -> Besleme {
        let (parca, satir_bitti) = match veri.iter().position(|b| *b == b'\n') {
            Some(i) => (&veri[..=i], true),
            None => (veri, false),
        };
        let mut uzun_basladi = false;
        if !self.atliyor {
            // Satır sonu karakteri sınıra sayılmaz.
            let icerik = parca.len() - usize::from(satir_bitti);
            if self.tampon.len() + icerik > MAKS_SATIR {
                self.atliyor = true;
                uzun_basladi = true;
                self.uzun_satir += 1;
                self.tampon.clear();
            } else {
                self.tampon.extend_from_slice(parca);
            }
        }
        let sonuc = match (satir_bitti, self.atliyor) {
            (false, _) => Sonuc::Yok,
            (true, false) => Sonuc::Satir,
            (true, true) => {
                self.atliyor = false;
                Sonuc::UzunBitti
            }
        };
        self.okunan += parca.len() as u64;
        if satir_bitti {
            self.son_satir_basi = self.bas;
            self.bas = self.okunan;
        }
        Besleme {
            tuketilen: parca.len(),
            sonuc,
            uzun_basladi,
        }
    }

    /// Akışın dosyadaki başlangıç konumu (ör. takip dosya sonundan başlıyorsa). Konumlar bundan sayılır.
    pub fn konumdan_basla(&mut self, konum: u64) {
        self.okunan = konum;
        self.bas = konum;
        self.son_satir_basi = konum;
    }

    /// Son tamamlanan satırın (ya da `bitir`in verdiği son satırın) dosyadaki başlangıç baytı.
    pub fn son_satir_basi(&self) -> u64 {
        self.son_satir_basi
    }

    /// Tamamlanan satırı (sondaki `\r\n` atılmış, geçersiz UTF-8 � ile) verir, tamponu boşaltır.
    pub fn al(&mut self) -> String {
        let satir = String::from_utf8_lossy(&self.tampon)
            .trim_end_matches(['\r', '\n'])
            .to_string();
        self.tampon.clear();
        satir
    }

    /// Dosya sonu: yeni satır karakteriyle bitmeyen son satır (varsa) ya da yarım kalan uzun satır.
    pub fn bitir(&mut self) -> Option<Okunan> {
        self.son_satir_basi = self.bas;
        self.bas = self.okunan;
        if self.atliyor {
            self.atliyor = false;
            return Some(Okunan::Uzun);
        }
        (!self.tampon.is_empty()).then(|| Okunan::Satir(self.al()))
    }

    /// Senkron okuma: bir sonraki satır (dosya sonunda None).
    pub fn sonraki<R: BufRead>(&mut self, okuyucu: &mut R) -> io::Result<Option<Okunan>> {
        loop {
            let veri = okuyucu.fill_buf()?;
            if veri.is_empty() {
                return Ok(self.bitir());
            }
            let b = self.besle(veri);
            okuyucu.consume(b.tuketilen);
            match b.sonuc {
                Sonuc::Yok => {}
                Sonuc::Satir => return Ok(Some(Okunan::Satir(self.al()))),
                Sonuc::UzunBitti => return Ok(Some(Okunan::Uzun)),
            }
        }
    }

    /// Tamponun ayrılmış kapasitesi (bellek sınırı testi için).
    #[cfg(test)]
    pub fn kapasite(&self) -> usize {
        self.tampon.capacity()
    }
}

#[cfg(test)]
mod testler {
    use super::*;
    use std::io::{BufReader, Cursor, Read};

    /// 10 MB'lık tek satır + normal satırlar; küçük parçalarla (8 KiB) okunur.
    #[test]
    fn dev_satir_bellegi_sisirmez_sonraki_satirlar_okunur() {
        let mut veri = b"once\n".to_vec();
        veri.extend(std::iter::repeat_n(b'x', 10 * 1024 * 1024));
        veri.extend_from_slice(b"\nsonra 1\r\nsonra 2");
        let mut okuyucu = BufReader::with_capacity(8 * 1024, Cursor::new(veri));
        let mut s = SatirOkuyucu::default();
        let mut cikti = Vec::new();
        let mut en_buyuk = 0;
        while let Some(o) = s.sonraki(&mut okuyucu).unwrap() {
            en_buyuk = en_buyuk.max(s.kapasite());
            cikti.push(o);
        }
        assert_eq!(
            cikti,
            vec![
                Okunan::Satir("once".into()),
                Okunan::Uzun,
                Okunan::Satir("sonra 1".into()),
                Okunan::Satir("sonra 2".into()),
            ]
        );
        assert_eq!(s.uzun_satir, 1);
        assert!(en_buyuk <= 2 * MAKS_SATIR, "tampon {en_buyuk} bayta büyüdü");
    }

    #[test]
    fn sinira_tam_esit_satir_kabul_sinir_arti_bir_atlanir() {
        let mut veri = vec![b'a'; MAKS_SATIR];
        veri.push(b'\n');
        veri.extend(vec![b'b'; MAKS_SATIR + 1]);
        veri.push(b'\n');
        let mut okuyucu = Cursor::new(veri);
        let mut s = SatirOkuyucu::default();
        assert_eq!(
            s.sonraki(&mut okuyucu).unwrap(),
            Some(Okunan::Satir("a".repeat(MAKS_SATIR)))
        );
        assert_eq!(s.sonraki(&mut okuyucu).unwrap(), Some(Okunan::Uzun));
        assert_eq!(s.sonraki(&mut okuyucu).unwrap(), None);
        assert_eq!(s.uzun_satir, 1);
    }

    #[test]
    fn dosya_sonunda_yarim_uzun_satir_bir_kez_sayilir() {
        let mut veri = b"a\n".to_vec();
        veri.extend(vec![b'z'; MAKS_SATIR * 3]);
        let mut okuyucu = Cursor::new(veri).take(u64::MAX);
        let mut okuyucu = BufReader::new(&mut okuyucu);
        let mut s = SatirOkuyucu::default();
        assert_eq!(s.sonraki(&mut okuyucu).unwrap(), Some(Okunan::Satir("a".into())));
        assert_eq!(s.sonraki(&mut okuyucu).unwrap(), Some(Okunan::Uzun));
        assert_eq!(s.sonraki(&mut okuyucu).unwrap(), None);
        assert_eq!(s.uzun_satir, 1);
    }

    #[test]
    fn satir_baslangic_konumlari() {
        let veri = b"ab\r\nccc\n\nson";
        let mut okuyucu = BufReader::with_capacity(2, Cursor::new(&veri[..]));
        let mut o = SatirOkuyucu::default();
        let mut konumlar = Vec::new();
        while let Some(s) = o.sonraki(&mut okuyucu).unwrap() {
            konumlar.push((s, o.son_satir_basi()));
        }
        assert_eq!(
            konumlar,
            vec![
                (Okunan::Satir("ab".into()), 0),
                (Okunan::Satir("ccc".into()), 4),
                (Okunan::Satir(String::new()), 8),
                (Okunan::Satir("son".into()), 9),
            ]
        );
        // Başlangıç konumu verilirse ona göre sayılır.
        let mut o = SatirOkuyucu::default();
        o.konumdan_basla(100);
        let mut okuyucu = Cursor::new(&b"x\ny\n"[..]);
        o.sonraki(&mut okuyucu).unwrap();
        o.sonraki(&mut okuyucu).unwrap();
        assert_eq!(o.son_satir_basi(), 102);
    }
}
