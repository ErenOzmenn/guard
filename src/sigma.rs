//! Sigma kurallarının küçük bir alt kümesi (Faz 5.4; tasarım: docs/tasarim-sigma.md).
//!
//! `category: webserver` kurallarını combined log kaydına uygular. Desteklenmeyen her öğe kuralın
//! tamamını açık bir nedenle reddeder; yarım anlaşılan kural çalıştırılmaz.

use crate::detectors::injection::guvenli_ozet;
use crate::parser::LogKaydi;
use regex::{Regex, RegexBuilder};
use std::borrow::Cow;
use std::fs;
use std::path::{Path, PathBuf};
use yaml_rust2::parser::Parser as YamlAyristirici;
use yaml_rust2::{Event, Yaml, YamlLoader};

/// Kural dosyası en çok bu kadar bayt.
pub const MAKS_DOSYA: usize = 256 * 1024;
/// Dizinde en çok bu kadar kural dosyası.
pub const MAKS_KURAL_DOSYASI: usize = 200;
const MAKS_DERINLIK: usize = 16;
const MAKS_OLAY: usize = 50_000;
const MAKS_KOSUL: usize = 2_000;
const MAKS_PARANTEZ: usize = 64;
const MAKS_ARAMA: usize = 100;
const MAKS_DEGER: usize = 1_000;
const REGEX_SINIRI: usize = 1 << 20;

/// Desteklenen log alanları (taksonomi `webserver` adları).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Alan {
    Ip,
    Metot,
    UriStem,
    UriQuery,
    Uri,
    Durum,
    UserAgent,
}

impl Alan {
    fn coz(ad: &str) -> Option<Alan> {
        Some(match ad {
            "c-ip" => Alan::Ip,
            "cs-method" => Alan::Metot,
            "cs-uri-stem" => Alan::UriStem,
            "cs-uri-query" => Alan::UriQuery,
            "c-uri" => Alan::Uri,
            "sc-status" => Alan::Durum,
            "cs-user-agent" | "c-useragent" => Alan::UserAgent,
            _ => return None,
        })
    }

    fn deger<'a>(&self, k: &'a LogKaydi) -> Cow<'a, str> {
        match self {
            Alan::Ip => Cow::Borrowed(&k.ip),
            Alan::Metot => Cow::Borrowed(&k.metot),
            Alan::UriStem => Cow::Borrowed(k.yol.split('?').next().unwrap_or("")),
            Alan::UriQuery => Cow::Borrowed(k.yol.split_once('?').map(|(_, s)| s).unwrap_or("")),
            Alan::Uri => Cow::Borrowed(&k.yol),
            Alan::Durum => Cow::Owned(k.durum.to_string()),
            Alan::UserAgent => Cow::Borrowed(&k.user_agent),
        }
    }
}

/// Joker desenin bir karakteri: belirli harf ya da `?`.
#[derive(Debug, Clone, PartialEq)]
enum Parca {
    Harf(char),
    Herhangi,
}

/// Joker deseni: `*` ile ayrılmış, her biri sabit uzunluklu parçalar.
#[derive(Debug, Clone)]
struct Joker {
    parcalar: Vec<Vec<Parca>>,
    /// Desende hiç `*` var mı (yoksa tam eşleşme).
    yildizli: bool,
    /// `*` ile başlıyor / bitiyor mu.
    bas: bool,
    son: bool,
}

impl Joker {
    /// Sigma değerinden kurar (şartnamedeki kaçışlar: `\*`, `\?` düz karakter; `\\` tek ters bölü).
    fn kur(deger: &str) -> Joker {
        let mut parcalar: Vec<Vec<Parca>> = vec![Vec::new()];
        let mut k = deger.chars().peekable();
        let (mut ilk, mut son_yildiz) = (true, false);
        let mut bas = false;
        while let Some(c) = k.next() {
            let parca = match c {
                '*' => None,
                '?' => Some(Parca::Herhangi),
                '\\' => match k.peek().copied() {
                    Some(d @ ('*' | '?' | '\\')) => {
                        k.next();
                        Some(Parca::Harf(d))
                    }
                    _ => Some(Parca::Harf('\\')),
                },
                c => Some(Parca::Harf(c)),
            };
            match parca {
                None => {
                    if ilk {
                        bas = true;
                    }
                    parcalar.push(Vec::new());
                    son_yildiz = true;
                }
                Some(p) => {
                    if let Some(s) = parcalar.last_mut() {
                        s.push(p);
                    }
                    son_yildiz = false;
                }
            }
            ilk = false;
        }
        let yildizli = parcalar.len() > 1;
        if yildizli {
            // Boş parçalar (baştaki/sondaki/ardışık `*`) eşleşmeyi etkilemez; yerleri bas/son'da.
            parcalar.retain(|p| !p.is_empty());
        }
        Joker {
            parcalar,
            yildizli,
            bas,
            son: son_yildiz,
        }
    }

    /// `*` ile sarar (contains/startswith/endswith).
    fn sar(mut self, bas: bool, son: bool) -> Joker {
        if bas || son {
            self.yildizli = true;
            self.bas |= bas;
            self.son |= son;
        }
        self
    }

    /// Açgözlü en soldaki eşleşme: parçalar sabit uzunluklu olduğundan tam joker eşleşmesiyle aynı sonuç,
    /// süre metin uzunluğu × desen uzunluğuyla sınırlı.
    fn eslesir(&self, metin: &[char]) -> bool {
        if !self.yildizli {
            let tek = self.parcalar.first().map(Vec::as_slice).unwrap_or(&[]);
            return metin.len() == tek.len() && burada(metin, 0, tek);
        }
        let mut konum = 0;
        let mut kalan: &[Vec<Parca>] = &self.parcalar;
        if !self.bas {
            let Some((ilk, geri)) = kalan.split_first() else {
                return true;
            };
            if !burada(metin, 0, ilk) {
                return false;
            }
            konum = ilk.len();
            kalan = geri;
        }
        let (orta, sonuncu) = match (self.son, kalan.split_last()) {
            (false, Some((s, o))) => (o, Some(s)),
            _ => (kalan, None),
        };
        for p in orta {
            match (konum..=metin.len().saturating_sub(p.len())).find(|i| burada(metin, *i, p)) {
                Some(i) => konum = i + p.len(),
                None => return false,
            }
        }
        match sonuncu {
            None => true,
            Some(s) => metin.len() >= konum + s.len() && burada(metin, metin.len() - s.len(), s),
        }
    }
}

/// `parca` metnin `i` konumunda eşleşiyor mu.
fn burada(metin: &[char], i: usize, parca: &[Parca]) -> bool {
    metin.get(i..i + parca.len()).is_some_and(|dilim| {
        dilim.iter().zip(parca).all(|(c, p)| match p {
            Parca::Herhangi => true,
            Parca::Harf(h) => c == h,
        })
    })
}

#[derive(Debug, Clone)]
enum Desen {
    Joker(Joker),
    Regex(Regex),
}

#[derive(Debug, Clone)]
struct AlanKosulu {
    alan: Alan,
    desenler: Vec<Desen>,
    hepsi: bool,
    harfe_duyarli: bool,
}

/// Bir log kaydının alanlarının karakter dizileri, satır başına bir kez hesaplanır (bütün kurallar paylaşır).
/// İndeks: alan sırası × 2 + (harfe duyarlı ise 1).
#[derive(Default)]
pub struct AlanOnbellegi {
    dizi: [Option<Vec<char>>; 14],
}

impl Alan {
    fn sira(&self) -> usize {
        match self {
            Alan::Ip => 0,
            Alan::Metot => 1,
            Alan::UriStem => 2,
            Alan::UriQuery => 3,
            Alan::Uri => 4,
            Alan::Durum => 5,
            Alan::UserAgent => 6,
        }
    }
}

impl AlanOnbellegi {
    fn harfler(&mut self, alan: Alan, harfe_duyarli: bool, k: &LogKaydi) -> &[char] {
        let i = alan.sira() * 2 + usize::from(harfe_duyarli);
        // `sira` < 7 olduğundan indeks her zaman geçerli; yine de `get_mut` ile panik yok.
        match self.dizi.get_mut(i) {
            Some(yer) => yer.get_or_insert_with(|| {
                let ham = alan.deger(k);
                if harfe_duyarli {
                    ham.chars().collect()
                } else {
                    ham.to_lowercase().chars().collect()
                }
            }),
            None => &[],
        }
    }
}

impl AlanKosulu {
    fn eslesir(&self, k: &LogKaydi, o: &mut AlanOnbellegi) -> bool {
        let mut tek = |d: &Desen| -> bool {
            match d {
                Desen::Regex(r) => r.is_match(&self.alan.deger(k)),
                Desen::Joker(j) => j.eslesir(o.harfler(self.alan, self.harfe_duyarli, k)),
            }
        };
        if self.hepsi {
            self.desenler.iter().all(&mut tek)
        } else {
            self.desenler.iter().any(&mut tek)
        }
    }
}

/// Bir arama: VEYA ile bağlı haritalar; her haritada alanlar VE.
type Arama = Vec<Vec<AlanKosulu>>;

#[derive(Debug, Clone)]
enum Ifade {
    Ad(usize),
    Ve(Box<Ifade>, Box<Ifade>),
    Veya(Box<Ifade>, Box<Ifade>),
    Degil(Box<Ifade>),
    BiriVar(Vec<usize>),
    Hepsi(Vec<usize>),
}

impl Ifade {
    fn degerlendir(&self, sonuclar: &[bool]) -> bool {
        let al = |i: &usize| sonuclar.get(*i).copied().unwrap_or(false);
        match self {
            Ifade::Ad(i) => al(i),
            Ifade::Ve(a, b) => a.degerlendir(sonuclar) && b.degerlendir(sonuclar),
            Ifade::Veya(a, b) => a.degerlendir(sonuclar) || b.degerlendir(sonuclar),
            Ifade::Degil(a) => !a.degerlendir(sonuclar),
            Ifade::BiriVar(l) => l.iter().any(al),
            Ifade::Hepsi(l) => l.iter().all(al),
        }
    }
}

/// Yüklenmiş bir Sigma kuralı.
#[derive(Debug, Clone)]
pub struct SigmaKurali {
    pub baslik: String,
    pub kimlik: Option<String>,
    pub seviye: Option<String>,
    /// `tags` içindeki ilk ATT&CK teknik etiketi (`attack.t1190` → `T1190`), alarm alanı (8.5).
    pub teknik: Option<String>,
    /// Hata ve kanıt mesajlarında görünen kaynak (dosya adı).
    pub kaynak: String,
    pub kosul_metni: String,
    aramalar: Vec<(String, Arama)>,
    kosul: Ifade,
}

impl SigmaKurali {
    /// Kayıt kurala uyuyorsa doğru çıkan arama adları (kanıt için, tanım sırasıyla), uymuyorsa `None`.
    #[cfg(test)]
    pub fn eslesir(&self, kayit: &LogKaydi) -> Option<Vec<String>> {
        self.eslesir_onbellekle(kayit, &mut AlanOnbellegi::default())
    }

    /// `eslesir`; aynı satırı birden çok kurala uygularken alan dönüşümleri `o` ile paylaşılır.
    pub fn eslesir_onbellekle(&self, kayit: &LogKaydi, o: &mut AlanOnbellegi) -> Option<Vec<String>> {
        let sonuclar: Vec<bool> = self
            .aramalar
            .iter()
            .map(|(_, arama)| arama.iter().any(|harita| harita.iter().all(|k| k.eslesir(kayit, o))))
            .collect();
        if !self.kosul.degerlendir(&sonuclar) {
            return None;
        }
        Some(
            self.aramalar
                .iter()
                .zip(&sonuclar)
                .filter(|(_, s)| **s)
                .map(|((ad, _), _)| ad.clone())
                .collect(),
        )
    }
}

/// YAML olay akışını ayrıştırmadan önce denetler: takma ad, çok belge, aşırı iç içelik, olay sayısı.
/// `yaml-rust2` takma adı kopyalayarak açtığından takma adlı küçük bir dosya dev ağaca dönüşebilir.
fn yaml_on_kontrol(metin: &str) -> Result<(), String> {
    if metin.len() > MAKS_DOSYA {
        return Err(format!("dosya çok büyük ({} bayt, en çok {MAKS_DOSYA})", metin.len()));
    }
    let mut a = YamlAyristirici::new_from_str(metin);
    let (mut derinlik, mut olay, mut belge) = (0usize, 0usize, 0usize);
    loop {
        let (e, _) = a.next_token().map_err(|h| format!("YAML okunamadı: {h}"))?;
        olay += 1;
        if olay > MAKS_OLAY {
            return Err(format!("YAML çok büyük (en çok {MAKS_OLAY} öğe)"));
        }
        match e {
            Event::StreamEnd => return Ok(()),
            Event::DocumentStart => {
                belge += 1;
                if belge > 1 {
                    return Err(String::from("birden çok belge (---) desteklenmiyor"));
                }
            }
            Event::Alias(_) => return Err(String::from("YAML takma ad (*ad) desteklenmiyor")),
            Event::SequenceStart(..) | Event::MappingStart(..) => {
                derinlik += 1;
                if derinlik > MAKS_DERINLIK {
                    return Err(format!("YAML çok iç içe (en çok {MAKS_DERINLIK} düzey)"));
                }
            }
            Event::SequenceEnd | Event::MappingEnd => derinlik = derinlik.saturating_sub(1),
            _ => {}
        }
    }
}

fn alt<'a>(y: &'a Yaml, anahtar: &str) -> Option<&'a Yaml> {
    match y {
        Yaml::Hash(h) => h.get(&Yaml::String(anahtar.to_string())),
        _ => None,
    }
}

/// Skaler değeri metne çevirir (sayı ve mantıksal değer metin olarak karşılaştırılır).
fn skaler(y: &Yaml, yer: &str) -> Result<String, String> {
    match y {
        Yaml::String(s) | Yaml::Real(s) => Ok(s.clone()),
        Yaml::Integer(i) => Ok(i.to_string()),
        Yaml::Boolean(b) => Ok(b.to_string()),
        Yaml::Null => Err(format!("{yer}: null değer desteklenmiyor")),
        _ => Err(format!("{yer}: değer metin, sayı ya da bunların listesi olmalı")),
    }
}

/// `alan|değiştirici|...: değer(ler)` -> alan koşulu.
fn alan_kosulu(anahtar: &str, deger: &Yaml, arama: &str) -> Result<AlanKosulu, String> {
    let mut bolumler = anahtar.split('|');
    let alan_adi = bolumler.next().unwrap_or("");
    let alan = Alan::coz(alan_adi).ok_or_else(|| {
        format!(
            "{arama}: alan {alan_adi:?} desteklenmiyor (desteklenenler: c-ip, cs-method, cs-uri-stem, \
             cs-uri-query, c-uri, sc-status, cs-user-agent, c-useragent)"
        )
    })?;
    let (mut tur, mut hepsi, mut harfe_duyarli) = (None::<&str>, false, false);
    let (mut re_i, mut re_m, mut re_s) = (false, false, false);
    for d in bolumler {
        match d {
            "contains" | "startswith" | "endswith" | "re" => {
                if tur.is_some() {
                    return Err(format!("{arama}: {anahtar:?}: tek bir eşleşme değiştiricisi olabilir"));
                }
                tur = Some(d);
            }
            "i" if tur == Some("re") => re_i = true,
            "m" if tur == Some("re") => re_m = true,
            "s" if tur == Some("re") => re_s = true,
            "all" => hepsi = true,
            "cased" => harfe_duyarli = true,
            diger => return Err(format!("{arama}: değiştirici {diger:?} desteklenmiyor ({anahtar:?})")),
        }
    }
    if harfe_duyarli && tur == Some("re") {
        return Err(format!("{arama}: cased ile re birlikte kullanılamaz"));
    }
    let degerler: Vec<String> = match deger {
        Yaml::Array(l) => {
            if l.len() > MAKS_DEGER {
                return Err(format!("{arama}: {anahtar:?} en çok {MAKS_DEGER} değer"));
            }
            l.iter().map(|y| skaler(y, arama)).collect::<Result<_, _>>()?
        }
        y => vec![skaler(y, arama)?],
    };
    if degerler.is_empty() {
        return Err(format!("{arama}: {anahtar:?} boş liste"));
    }
    if hepsi && degerler.len() < 2 {
        return Err(format!("{arama}: all yalnızca birden çok değerli listeyle kullanılır"));
    }
    let mut desenler = Vec::new();
    for v in degerler {
        if tur == Some("re") {
            let r = RegexBuilder::new(&v)
                .case_insensitive(re_i)
                .multi_line(re_m)
                .dot_matches_new_line(re_s)
                .size_limit(REGEX_SINIRI)
                .build()
                .map_err(|h| format!("{arama}: re deseni geçersiz: {h}"))?;
            desenler.push(Desen::Regex(r));
            continue;
        }
        let v = if harfe_duyarli { v } else { v.to_lowercase() };
        let j = Joker::kur(&v);
        let j = match tur {
            Some("contains") => j.sar(true, true),
            Some("startswith") => j.sar(false, true),
            Some("endswith") => j.sar(true, false),
            _ => j,
        };
        desenler.push(Desen::Joker(j));
    }
    Ok(AlanKosulu {
        alan,
        desenler,
        hepsi,
        harfe_duyarli,
    })
}

fn harita_oku(h: &yaml_rust2::yaml::Hash, arama: &str) -> Result<Vec<AlanKosulu>, String> {
    if h.is_empty() {
        return Err(format!("{arama}: boş arama"));
    }
    h.iter()
        .map(|(a, d)| {
            let a = a.as_str().ok_or_else(|| format!("{arama}: alan adı metin olmalı"))?;
            alan_kosulu(a, d, arama)
        })
        .collect()
}

fn arama_oku(ad: &str, y: &Yaml) -> Result<Arama, String> {
    match y {
        Yaml::Hash(h) => Ok(vec![harita_oku(h, ad)?]),
        Yaml::Array(l) if !l.is_empty() && l.iter().all(|e| matches!(e, Yaml::Hash(_))) => l
            .iter()
            .map(|e| match e {
                Yaml::Hash(h) => harita_oku(h, ad),
                _ => Err(format!("{ad}: harita bekleniyordu")),
            })
            .collect(),
        Yaml::Array(_) => Err(format!(
            "{ad}: alansız anahtar kelime listesi desteklenmiyor (alan: değer haritası kullanın)"
        )),
        _ => Err(format!("{ad}: arama bir harita ya da harita listesi olmalı")),
    }
}

// ---------------------------------------------------------------------------------------------
// Koşul ayrıştırıcı: or < and < not < "x of" < parantez (şartnamedeki öncelik)

#[derive(Debug, Clone, PartialEq)]
enum Belirtec {
    Ac,
    Kapa,
    Ve,
    Veya,
    Degil,
    Bir,
    Tum,
    Of,
    Them,
    Ad(String),
}

fn sozcuk(kelime: &str) -> Result<Belirtec, String> {
    Ok(match kelime.to_ascii_lowercase().as_str() {
        "and" => Belirtec::Ve,
        "or" => Belirtec::Veya,
        "not" => Belirtec::Degil,
        "1" => Belirtec::Bir,
        "all" => Belirtec::Tum,
        "of" => Belirtec::Of,
        "them" => Belirtec::Them,
        _ if kelime
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '*' | '.')) =>
        {
            Belirtec::Ad(kelime.to_string())
        }
        _ => return Err(format!("koşulda geçersiz sözcük {kelime:?}")),
    })
}

fn kosul_belirtecleri(metin: &str) -> Result<Vec<Belirtec>, String> {
    if metin.contains('|') {
        return Err(String::from("koşulda boru (|, ör. count()) desteklenmiyor"));
    }
    let mut sonuc = Vec::new();
    let mut kelime = String::new();
    for c in metin.chars() {
        if c == '(' || c == ')' || c.is_whitespace() {
            if !kelime.is_empty() {
                sonuc.push(sozcuk(&kelime)?);
                kelime.clear();
            }
            match c {
                '(' => sonuc.push(Belirtec::Ac),
                ')' => sonuc.push(Belirtec::Kapa),
                _ => {}
            }
        } else {
            kelime.push(c);
        }
    }
    if !kelime.is_empty() {
        sonuc.push(sozcuk(&kelime)?);
    }
    Ok(sonuc)
}

struct KosulAyristirici<'a> {
    b: Vec<Belirtec>,
    i: usize,
    adlar: &'a [String],
    derinlik: usize,
}

impl KosulAyristirici<'_> {
    fn sonraki(&self) -> Option<&Belirtec> {
        self.b.get(self.i)
    }

    fn al(&mut self) -> Option<Belirtec> {
        let b = self.b.get(self.i).cloned();
        self.i += 1;
        b
    }

    fn veya(&mut self) -> Result<Ifade, String> {
        let mut sol = self.ve()?;
        while self.sonraki() == Some(&Belirtec::Veya) {
            self.i += 1;
            sol = Ifade::Veya(Box::new(sol), Box::new(self.ve()?));
        }
        Ok(sol)
    }

    fn ve(&mut self) -> Result<Ifade, String> {
        let mut sol = self.degil()?;
        while self.sonraki() == Some(&Belirtec::Ve) {
            self.i += 1;
            sol = Ifade::Ve(Box::new(sol), Box::new(self.degil()?));
        }
        Ok(sol)
    }

    /// `not` ve parantez özyinelemesi derinlik sınırlı (yığın taşması yok).
    fn degil(&mut self) -> Result<Ifade, String> {
        self.derinlik += 1;
        if self.derinlik > MAKS_PARANTEZ {
            return Err(format!("koşul çok derin (en çok {MAKS_PARANTEZ} düzey)"));
        }
        let sonuc = if self.sonraki() == Some(&Belirtec::Degil) {
            self.i += 1;
            Ifade::Degil(Box::new(self.degil()?))
        } else {
            self.birincil()?
        };
        self.derinlik -= 1;
        Ok(sonuc)
    }

    fn birincil(&mut self) -> Result<Ifade, String> {
        match self.al() {
            Some(Belirtec::Ac) => {
                let ic = self.veya()?;
                if self.al() != Some(Belirtec::Kapa) {
                    return Err(String::from("koşulda kapanmayan parantez"));
                }
                Ok(ic)
            }
            Some(n @ (Belirtec::Bir | Belirtec::Tum)) => {
                if self.al() != Some(Belirtec::Of) {
                    return Err(String::from("koşulda '1'/'all' sonrası 'of' bekleniyordu"));
                }
                let secilen = match self.al() {
                    Some(Belirtec::Them) => {
                        let l: Vec<usize> = (0..self.adlar.len())
                            .filter(|i| self.adlar.get(*i).is_some_and(|a| !a.starts_with('_')))
                            .collect();
                        if l.is_empty() {
                            return Err(String::from("koşuldaki 'them' için arama yok"));
                        }
                        l
                    }
                    Some(Belirtec::Ad(desen)) => {
                        // Desende yalnızca `*` joker; ad karşılaştırması harfe duyarlı.
                        let j = Joker::kur(&desen.replace('?', "\\?"));
                        let l: Vec<usize> = (0..self.adlar.len())
                            .filter(|i| {
                                self.adlar
                                    .get(*i)
                                    .is_some_and(|a| j.eslesir(&a.chars().collect::<Vec<char>>()))
                            })
                            .collect();
                        if l.is_empty() {
                            return Err(format!("koşuldaki {desen:?} hiçbir aramaya uymuyor"));
                        }
                        l
                    }
                    _ => return Err(String::from("koşulda 'of' sonrası arama adı ya da 'them' bekleniyordu")),
                };
                Ok(if n == Belirtec::Bir {
                    Ifade::BiriVar(secilen)
                } else {
                    Ifade::Hepsi(secilen)
                })
            }
            Some(Belirtec::Ad(ad)) => self
                .adlar
                .iter()
                .position(|a| *a == ad)
                .map(Ifade::Ad)
                .ok_or_else(|| format!("koşuldaki {ad:?} tanımlı bir arama değil")),
            _ => Err(String::from("koşul eksik ya da geçersiz")),
        }
    }
}

fn kosul_ayristir(metin: &str, adlar: &[String]) -> Result<Ifade, String> {
    if metin.chars().count() > MAKS_KOSUL {
        return Err(format!("koşul çok uzun (en çok {MAKS_KOSUL} karakter)"));
    }
    let mut a = KosulAyristirici {
        b: kosul_belirtecleri(metin)?,
        i: 0,
        adlar,
        derinlik: 0,
    };
    let ifade = a.veya()?;
    if a.i < a.b.len() {
        return Err(String::from("koşulun sonunda fazla sözcük var"));
    }
    Ok(ifade)
}

/// İsteğe bağlı kısa metin alanı (en çok 256 karakter); başka tipte değer hata.
fn metin_al(k: &Yaml, anahtar: &str) -> Result<Option<String>, String> {
    match alt(k, anahtar) {
        None => Ok(None),
        // Sayı olarak yazılmış kimlik (ör. `id: 1234`) metne çevrilir.
        Some(y @ (Yaml::String(_) | Yaml::Integer(_) | Yaml::Real(_))) => match skaler(y, anahtar) {
            Ok(s) if !s.trim().is_empty() && s.chars().count() <= 256 => Ok(Some(s)),
            _ => Err(format!("{anahtar} 1-256 karakterlik metin olmalı")),
        },
        Some(_) => Err(format!("{anahtar} 1-256 karakterlik metin olmalı")),
    }
}

/// `tags` listesindeki ilk ATT&CK teknik etiketi: `attack.t1190` ya da `attack.t1110.001` → `T1190`,
/// `T1110.001`. Taktik etiketleri (`attack.initial-access`) ve biçimi uymayanlar atlanır; `tags` yoksa `None`.
fn teknik_etiketi(k: &Yaml) -> Option<String> {
    let Some(Yaml::Array(etiketler)) = alt(k, "tags") else {
        return None;
    };
    etiketler.iter().filter_map(Yaml::as_str).find_map(|e| {
        let t = e.strip_prefix("attack.t")?;
        let (ana, alt_no) = match t.split_once('.') {
            Some((a, b)) => (a, Some(b)),
            None => (t, None),
        };
        let gecerli = |s: &str, n: usize| s.len() == n && s.chars().all(|c| c.is_ascii_digit());
        if !gecerli(ana, 4) || alt_no.is_some_and(|b| !gecerli(b, 3)) {
            return None;
        }
        Some(match alt_no {
            Some(b) => format!("T{ana}.{b}"),
            None => format!("T{ana}"),
        })
    })
}

/// YAML metninden kural okur. `kaynak`: hata mesajlarında dosya adı.
pub fn kural_oku(metin: &str, kaynak: &str) -> Result<SigmaKurali, String> {
    kural_oku_ic(metin, kaynak).map_err(|h| format!("{kaynak}: {h}"))
}

fn kural_oku_ic(metin: &str, kaynak: &str) -> Result<SigmaKurali, String> {
    yaml_on_kontrol(metin)?;
    let belgeler = YamlLoader::load_from_str(metin).map_err(|h| format!("YAML okunamadı: {h}"))?;
    let k = belgeler.first().ok_or("boş dosya")?;
    if !matches!(k, Yaml::Hash(_)) {
        return Err(String::from("kural bir YAML haritası olmalı"));
    }
    let baslik = metin_al(k, "title")?.ok_or("title zorunlu")?;
    let logsource = alt(k, "logsource").ok_or("logsource zorunlu")?;
    match alt(logsource, "category").and_then(Yaml::as_str) {
        Some(c) if c.eq_ignore_ascii_case("webserver") => {}
        _ => return Err(String::from("yalnızca logsource category: webserver desteklenir")),
    }
    let tespit = match alt(k, "detection") {
        Some(Yaml::Hash(h)) => h,
        _ => return Err(String::from("detection zorunlu ve bir harita olmalı")),
    };
    let mut aramalar: Vec<(String, Arama)> = Vec::new();
    let mut kosul_y = None;
    for (a, d) in tespit {
        let a = a.as_str().ok_or("detection anahtarları metin olmalı")?;
        match a {
            "condition" => kosul_y = Some(d),
            "timeframe" => return Err(String::from("timeframe desteklenmiyor")),
            ad => {
                if aramalar.len() >= MAKS_ARAMA {
                    return Err(format!("en çok {MAKS_ARAMA} arama"));
                }
                aramalar.push((ad.to_string(), arama_oku(ad, d)?));
            }
        }
    }
    let kosullar: Vec<&str> = match kosul_y {
        Some(Yaml::String(s)) => vec![s.as_str()],
        Some(Yaml::Array(l)) if !l.is_empty() => l
            .iter()
            .map(|y| y.as_str().ok_or("condition listesi metinlerden oluşmalı"))
            .collect::<Result<_, _>>()?,
        _ => return Err(String::from("detection.condition zorunlu (metin ya da metin listesi)")),
    };
    let adlar: Vec<String> = aramalar.iter().map(|(a, _)| a.clone()).collect();
    let mut kosul: Option<Ifade> = None;
    for k in &kosullar {
        let i = kosul_ayristir(k, &adlar)?;
        kosul = Some(match kosul {
            None => i,
            Some(onceki) => Ifade::Veya(Box::new(onceki), Box::new(i)),
        });
    }
    Ok(SigmaKurali {
        baslik,
        kimlik: metin_al(k, "id")?,
        seviye: metin_al(k, "level")?,
        teknik: teknik_etiketi(k),
        kaynak: kaynak.to_string(),
        kosul_metni: kosullar.join(" VEYA "),
        aramalar,
        kosul: kosul.ok_or("condition boş")?,
    })
}

/// Dizin yükleme sonucu.
#[derive(Debug, Default)]
pub struct DizinSonucu {
    pub kurallar: Vec<SigmaKurali>,
    /// (dosya, neden)
    pub reddedilenler: Vec<(String, String)>,
}

/// Dizindeki `.yml` / `.yaml` dosyalarını ada göre sıralı yükler. Dizin okunamazsa ya da dosya sayısı
/// sınırı aşılırsa hata; tek tek kural hataları `reddedilenler`'de.
pub fn dizin_yukle(dizin: &Path) -> Result<DizinSonucu, String> {
    let girdiler = fs::read_dir(dizin).map_err(|h| format!("Sigma kural dizini {}: {h}", dizin.display()))?;
    let mut dosyalar: Vec<PathBuf> = Vec::new();
    for g in girdiler {
        let yol = g
            .map_err(|h| format!("Sigma kural dizini {}: {h}", dizin.display()))?
            .path();
        let uzanti = yol.extension().and_then(|u| u.to_str()).map(str::to_ascii_lowercase);
        if yol.is_file() && matches!(uzanti.as_deref(), Some("yml") | Some("yaml")) {
            dosyalar.push(yol);
            if dosyalar.len() > MAKS_KURAL_DOSYASI {
                return Err(format!(
                    "Sigma kural dizini {}: en çok {MAKS_KURAL_DOSYASI} kural dosyası",
                    dizin.display()
                ));
            }
        }
    }
    dosyalar.sort();
    let mut s = DizinSonucu::default();
    for yol in dosyalar {
        let ad = yol
            .file_name()
            .map(|a| a.to_string_lossy().into_owned())
            .unwrap_or_default();
        let sonuc = match fs::metadata(&yol) {
            Ok(m) if m.len() > MAKS_DOSYA as u64 => Err(format!("{ad}: dosya çok büyük (en çok {MAKS_DOSYA} bayt)")),
            Ok(_) => fs::read_to_string(&yol)
                .map_err(|h| format!("{ad}: okunamadı: {h}"))
                .and_then(|m| kural_oku(&m, &ad)),
            Err(h) => Err(format!("{ad}: {h}")),
        };
        match sonuc {
            Ok(k) => s.kurallar.push(k),
            Err(h) => s.reddedilenler.push((ad, h)),
        }
    }
    Ok(s)
}

/// Terminal için: kontrol karakterleri (kaçış dizileri) `?` olur, kısaltma yok.
fn kontrolsuz(metin: &str) -> String {
    metin.chars().map(|c| if c.is_control() { '?' } else { c }).collect()
}

/// `--sigma-kontrol DIZIN`: her kural dosyası için kabul ya da ret nedeni. Reddedilen varsa hata (çıkış 1).
pub fn kontrol_komutu(dizin: &Path) -> Result<(), String> {
    let s = dizin_yukle(dizin)?;
    for k in &s.kurallar {
        println!(
            "yüklendi    {}: {} [{}]",
            guvenli_ozet(&k.kaynak),
            guvenli_ozet(&k.baslik),
            guvenli_ozet(k.seviye.as_deref().unwrap_or("-"))
        );
    }
    for (_, neden) in &s.reddedilenler {
        println!("reddedildi  {}", kontrolsuz(neden));
    }
    println!(
        "{} kural yüklendi, {} reddedildi ({})",
        s.kurallar.len(),
        s.reddedilenler.len(),
        dizin.display()
    );
    if s.reddedilenler.is_empty() {
        Ok(())
    } else {
        Err(format!("{} Sigma kuralı reddedildi", s.reddedilenler.len()))
    }
}

#[cfg(test)]
mod testler {
    use super::*;
    use chrono::DateTime;

    fn kayit(metot: &str, yol: &str, durum: u16, ua: &str) -> LogKaydi {
        LogKaydi {
            ip: String::from("203.0.113.9"),
            zaman: DateTime::parse_from_rfc3339("2026-11-29T10:00:00+03:00").unwrap(),
            metot: metot.to_string(),
            yol: yol.to_string(),
            durum,
            user_agent: ua.to_string(),
            oturum: None,
        }
    }

    fn get(yol: &str) -> LogKaydi {
        kayit("GET", yol, 200, "Mozilla/5.0")
    }

    /// `detection` bölümünü saran küçük kural.
    fn kural(detection: &str) -> Result<SigmaKurali, String> {
        let girintili: String = detection.lines().map(|s| format!("  {s}\n")).collect();
        kural_oku(
            &format!(
                "title: Deneme\nid: 1234\nlevel: high\nlogsource:\n  category: webserver\ndetection:\n{girintili}"
            ),
            "deneme.yml",
        )
    }

    fn uyar(k: &SigmaKurali, kayit: &LogKaydi) -> bool {
        k.eslesir(kayit).is_some()
    }

    #[test]
    fn basit_contains_buyuk_kucuk_harf_duyarsiz() {
        let k = kural("sel:\n  cs-uri-query|contains: 'union select'\ncondition: sel").unwrap();
        assert_eq!(k.baslik, "Deneme");
        assert_eq!(k.seviye.as_deref(), Some("high"));
        assert_eq!(k.kimlik.as_deref(), Some("1234"));
        assert!(uyar(&k, &get("/a?id=1 UNION SELECT x")));
        assert!(!uyar(&k, &get("/union select")), "yol kısmı sorgu değil");
        assert!(!uyar(&k, &get("/a?id=1")));
        assert_eq!(k.eslesir(&get("/a?q=union select")), Some(vec![String::from("sel")]));
    }

    #[test]
    fn joker_ve_kacis() {
        let k = kural("sel:\n  cs-uri-stem: '/admin*'\ncondition: sel").unwrap();
        assert!(uyar(&k, &get("/admin")));
        assert!(uyar(&k, &get("/ADMIN/panel?x=1")));
        assert!(!uyar(&k, &get("/x/admin")));
        let k = kural("sel:\n  cs-uri-stem: '/a?c'\ncondition: sel").unwrap();
        assert!(uyar(&k, &get("/abc")));
        assert!(!uyar(&k, &get("/ac")));
        assert!(!uyar(&k, &get("/abbc")));
        // Kaçış: \* ve \? düz karakter; düz değer tam eşleşme. (`?` yolda sorguyu başlattığı için c-uri.)
        let k = kural("sel:\n  c-uri: '/a\\*b\\?'\ncondition: sel").unwrap();
        assert!(uyar(&k, &get("/a*b?")));
        assert!(!uyar(&k, &get("/axxb?")));
        // \\* : düz ters bölü + joker.
        let k = kural("sel:\n  cs-uri-stem: '/x\\\\*'\ncondition: sel").unwrap();
        assert!(uyar(&k, &get("/x\\anything")));
        assert!(!uyar(&k, &get("/xanything")));
        // Tam eşleşme (joker yoksa): parça yetmez.
        let k = kural("sel:\n  cs-method: post\ncondition: sel").unwrap();
        assert!(uyar(&k, &kayit("POST", "/", 200, "x")));
        assert!(!uyar(&k, &kayit("POSTX", "/", 200, "x")));
    }

    #[test]
    fn startswith_endswith_contains_jokerle_birlesir() {
        let k = kural("sel:\n  cs-uri-stem|endswith: '.php'\ncondition: sel").unwrap();
        assert!(uyar(&k, &get("/wp-login.PHP")));
        assert!(!uyar(&k, &get("/wp-login.php5")));
        let k = kural("sel:\n  cs-user-agent|startswith: 'sqlmap/'\ncondition: sel").unwrap();
        assert!(uyar(&k, &kayit("GET", "/", 200, "sqlmap/1.8#stable")));
        assert!(!uyar(&k, &kayit("GET", "/", 200, "x sqlmap/1.8")));
        let k = kural("sel:\n  c-useragent|contains: 'nikto'\ncondition: sel").unwrap();
        assert!(uyar(&k, &kayit("GET", "/", 200, "Mozilla (Nikto/2.5)")));
        let k = kural("sel:\n  c-uri|contains: '/etc/*passwd'\ncondition: sel").unwrap();
        assert!(uyar(&k, &get("/x?f=../../etc/x/passwd")));
    }

    #[test]
    fn listeler_veya_all_ve_harita_ve_harita_listesi_veya() {
        let k = kural("sel:\n  cs-uri-stem:\n    - /a\n    - /b\ncondition: sel").unwrap();
        assert!(uyar(&k, &get("/b")));
        assert!(!uyar(&k, &get("/c")));
        let k = kural("sel:\n  c-uri|contains|all:\n    - foo\n    - bar\ncondition: sel").unwrap();
        assert!(uyar(&k, &get("/bar?foo")));
        assert!(!uyar(&k, &get("/bar")));
        let k = kural("sel:\n  cs-method: POST\n  cs-uri-stem: /giris\ncondition: sel").unwrap();
        assert!(uyar(&k, &kayit("POST", "/giris", 401, "x")));
        assert!(!uyar(&k, &kayit("GET", "/giris", 200, "x")));
        let k = kural("sel:\n  - cs-method: PUT\n  - cs-uri-stem: /x\ncondition: sel").unwrap();
        assert!(uyar(&k, &kayit("PUT", "/y", 200, "x")));
        assert!(uyar(&k, &get("/x")));
        assert!(!uyar(&k, &get("/y")));
    }

    #[test]
    fn sayi_ve_durum_kodu() {
        let k = kural("sel:\n  sc-status: 404\n  cs-uri-stem|endswith: '.bak'\ncondition: sel").unwrap();
        assert!(uyar(&k, &kayit("GET", "/db.bak", 404, "x")));
        assert!(!uyar(&k, &kayit("GET", "/db.bak", 200, "x")));
        let k = kural("sel:\n  sc-status:\n    - 401\n    - '403'\ncondition: sel").unwrap();
        assert!(uyar(&k, &kayit("GET", "/", 403, "x")));
        let k = kural("sel:\n  c-ip|startswith: '203.0.113.'\ncondition: sel").unwrap();
        assert!(uyar(&k, &get("/")));
    }

    #[test]
    fn kosul_operatorleri_ve_oncelik() {
        let d = "a:\n  cs-uri-stem: /a\nb:\n  cs-method: POST\nc:\n  sc-status: 500\n";
        let k = kural(&format!("{d}condition: a or b and c")).unwrap();
        assert!(uyar(&k, &get("/a")), "or en zayıf: a tek başına yeter");
        assert!(!uyar(&k, &kayit("POST", "/x", 200, "u")));
        assert!(uyar(&k, &kayit("POST", "/x", 500, "u")));
        let k = kural(&format!("{d}condition: (a or b) and not c")).unwrap();
        assert!(uyar(&k, &get("/a")));
        assert!(!uyar(&k, &kayit("GET", "/a", 500, "u")));
        let k = kural(&format!("{d}condition: not a and not b")).unwrap();
        assert!(uyar(&k, &get("/z")));
        assert!(!uyar(&k, &get("/a")));
        // Kanıt: koşulda doğru çıkan aramalar.
        let k = kural(&format!("{d}condition: a or b")).unwrap();
        assert_eq!(
            k.eslesir(&kayit("POST", "/a", 200, "u")),
            Some(vec!["a".into(), "b".into()])
        );
    }

    #[test]
    fn x_of_desen_ve_them() {
        let d = "sel_a:\n  cs-uri-stem: /a\nsel_b:\n  cs-method: POST\n_gizli:\n  sc-status: 200\n";
        let k = kural(&format!("{d}condition: 1 of sel_*")).unwrap();
        assert!(uyar(&k, &kayit("POST", "/z", 500, "u")));
        assert!(!uyar(&k, &kayit("GET", "/z", 500, "u")));
        let k = kural(&format!("{d}condition: all of sel_*")).unwrap();
        assert!(uyar(&k, &kayit("POST", "/a", 500, "u")));
        assert!(!uyar(&k, &get("/a")));
        // them: _ ile başlayan dahil değil.
        let k = kural(&format!("{d}condition: 1 of them")).unwrap();
        assert!(!uyar(&k, &get("/z")), "_gizli (200) them'e girmemeli");
        let k = kural(&format!("{d}condition: all of them")).unwrap();
        assert!(uyar(&k, &kayit("POST", "/a", 500, "u")));
        // Koşul listesi: VEYA.
        let k = kural(&format!("{d}condition:\n  - sel_a\n  - sel_b")).unwrap();
        assert!(uyar(&k, &kayit("POST", "/z", 500, "u")));
    }

    #[test]
    fn regex_ve_cased() {
        let k = kural("sel:\n  cs-uri-query|re: 'id=[0-9]+ OR'\ncondition: sel").unwrap();
        assert!(uyar(&k, &get("/x?id=12 OR 1")));
        assert!(!uyar(&k, &get("/x?id=12 or 1")), "re büyük/küçük harf duyarlı");
        let k = kural("sel:\n  cs-uri-query|re|i: 'id=[0-9]+ or'\ncondition: sel").unwrap();
        assert!(uyar(&k, &get("/x?id=12 OR 1")));
        let k = kural("sel:\n  cs-uri-stem|cased: /Admin\ncondition: sel").unwrap();
        assert!(uyar(&k, &get("/Admin")));
        assert!(!uyar(&k, &get("/admin")));
    }

    fn reddedilir(metin: &str, beklenen: &str) {
        match kural_oku(metin, "k.yml") {
            Ok(_) => panic!("kabul edildi, beklenen ret: {beklenen}\n{metin}"),
            Err(h) => assert!(h.contains(beklenen), "hata {h:?}, beklenen parça {beklenen:?}"),
        }
    }

    const BAS: &str = "title: T\nlogsource:\n  category: webserver\n";

    #[test]
    fn desteklenmeyenler_nedeniyle_reddedilir() {
        let d = |govde: &str| format!("{BAS}detection:\n{govde}");
        reddedilir(&d("  sel:\n    cs-referer: x\n  condition: sel"), "cs-referer");
        reddedilir(&d("  sel:\n    c-uri|base64: x\n  condition: sel"), "base64");
        reddedilir(&d("  sel:\n    c-uri|windash: x\n  condition: sel"), "windash");
        reddedilir(&d("  sel:\n    c-uri: x\n  condition: sel | count() > 5"), "|");
        reddedilir(&d("  sel:\n    c-uri: null\n  condition: sel"), "null");
        reddedilir(&d("  sel:\n    - foo\n    - bar\n  condition: sel"), "anahtar kelime");
        reddedilir(&d("  sel:\n    c-uri: x\n  condition: sel and yok"), "yok");
        reddedilir(&d("  sel:\n    c-uri: x\n  condition: 1 of filtre_*"), "filtre_*");
        reddedilir(&d("  sel:\n    c-uri: x\n  condition: sel and"), "koşul");
        reddedilir(&d("  sel:\n    c-uri: x\n  condition: (sel"), "koşul");
        reddedilir(&d("  sel:\n    c-uri|all: x\n  condition: sel"), "all");
        reddedilir(&d("  sel:\n    c-uri:\n      a: b\n  condition: sel"), "değer");
        reddedilir(&d("  sel:\n    c-uri|re: '('\n  condition: sel"), "re");
        reddedilir(&d("  sel:\n    c-uri: x"), "condition");
        reddedilir(
            "logsource:\n  category: webserver\ndetection:\n  s:\n    c-uri: x\n  condition: s",
            "title",
        );
        reddedilir(
            "title: T\nlogsource:\n  category: proxy\ndetection:\n  s:\n    c-uri: x\n  condition: s",
            "webserver",
        );
        reddedilir("title: T\ndetection:\n  s:\n    c-uri: x\n  condition: s", "logsource");
    }

    #[test]
    fn takma_ad_cok_belge_derinlik_ve_boyut_reddedilir() {
        reddedilir(
            &format!("{BAS}x: &a [1, 2]\ny: *a\ndetection:\n  s:\n    c-uri: x\n  condition: s"),
            "takma ad",
        );
        reddedilir(
            &format!("{BAS}detection:\n  s:\n    c-uri: x\n  condition: s\n---\n{BAS}"),
            "birden çok belge",
        );
        let derin = format!("{BAS}x: {}{}\n", "[".repeat(40), "]".repeat(40));
        reddedilir(&derin, "iç içe");
        let parantez = format!(
            "{BAS}detection:\n  s:\n    c-uri: x\n  condition: {}s{}",
            "(".repeat(100),
            ")".repeat(100)
        );
        reddedilir(&parantez, "derin");
        let buyuk = format!("{BAS}aciklama: '{}'\n", "a".repeat(MAKS_DOSYA + 1));
        reddedilir(&buyuk, "büyük");
    }

    #[test]
    fn bozuk_yaml_panik_yapmaz() {
        for metin in [
            "",
            ":",
            "- - -",
            "title: [",
            "title: 'açık",
            "\t\tx",
            "a: b: c",
            "? ? ?",
            "%YAML 9.9\n---\n",
            "title: T\nlogsource: 5\ndetection: 5",
            "title: [1]\nlogsource: {category: webserver}\ndetection: {}",
            "!!binary x",
            "&a x",
            "*b",
        ] {
            assert!(kural_oku(metin, "k.yml").is_err(), "{metin:?}");
        }
    }

    #[test]
    fn uzun_satirda_cok_jokerli_desen_hizli() {
        let k = kural("sel:\n  c-uri: '*a*a*a*a*a*a*a*a*b'\ncondition: sel").unwrap();
        let yol = format!("/{}", "a".repeat(64 * 1024));
        let basla = std::time::Instant::now();
        assert!(!uyar(&k, &get(&yol)));
        assert!(
            basla.elapsed() < std::time::Duration::from_millis(500),
            "{:?}",
            basla.elapsed()
        );
        assert!(uyar(&k, &get(&format!("{yol}b"))));
    }

    /// Referans: özyinelemeli, üstel ama doğru joker eşleşmesi (yalnızca kısa testlerde).
    fn referans(desen: &[Option<Parca>], metin: &[char]) -> bool {
        match desen.split_first() {
            None => metin.is_empty(),
            Some((None, geri)) => (0..=metin.len()).any(|i| referans(geri, &metin[i..])),
            Some((Some(p), geri)) => {
                !metin.is_empty() && burada(metin, 0, std::slice::from_ref(p)) && referans(geri, &metin[1..])
            }
        }
    }

    #[test]
    fn joker_eslesmesi_referansla_ayni() {
        let mut r = crate::uretec::Rastgele::new(55);
        let harf = |r: &mut crate::uretec::Rastgele| ['a', 'b', 'c'][r.aralik(0, 2) as usize];
        for _ in 0..20_000 {
            let mut desen_metni = String::new();
            let mut desen: Vec<Option<Parca>> = Vec::new();
            for _ in 0..r.aralik(0, 6) {
                match r.aralik(0, 4) {
                    0 => {
                        desen_metni.push('*');
                        desen.push(None);
                    }
                    1 => {
                        desen_metni.push('?');
                        desen.push(Some(Parca::Herhangi));
                    }
                    _ => {
                        let h = harf(&mut r);
                        desen_metni.push(h);
                        desen.push(Some(Parca::Harf(h)));
                    }
                }
            }
            let metin: Vec<char> = (0..r.aralik(0, 7)).map(|_| harf(&mut r)).collect();
            assert_eq!(
                Joker::kur(&desen_metni).eslesir(&metin),
                referans(&desen, &metin),
                "desen {desen_metni:?} metin {:?}",
                metin.iter().collect::<String>()
            );
        }
    }

    #[test]
    fn ornek_kurallar_yuklenir() {
        let s = dizin_yukle(&Path::new(env!("CARGO_MANIFEST_DIR")).join("kurallar/sigma")).unwrap();
        assert!(s.reddedilenler.is_empty(), "{:?}", s.reddedilenler);
        assert_eq!(s.kurallar.len(), 4);
        let k = s.kurallar.iter().find(|k| k.kaynak == "hassas-dosya.yml").unwrap();
        assert!(k.eslesir(&get("/.env")).is_some());
        assert!(k.eslesir(&get("/saglik/.env")).is_none(), "filtre");
        assert!(k.eslesir(&get("/yedek/db.SQL")).is_some());
    }

    #[test]
    fn attack_teknik_etiketi_okunur() {
        let k = kural_oku(
            "title: T\ntags:\n  - attack.initial-access\n  - attack.t1110.001\n  - attack.t1190\nlogsource:\n  category: webserver\ndetection:\n  s:\n    c-uri: x\n  condition: s\n",
            "k.yml",
        )
        .unwrap();
        assert_eq!(k.teknik.as_deref(), Some("T1110.001"));
        let k = kural("s:\n  c-uri: x\ncondition: s").unwrap();
        assert_eq!(k.teknik, None);
        let k = kural_oku(
            "title: T\ntags: [attack.t11, attack.tabcd, attack.t1190.1]\nlogsource:\n  category: webserver\ndetection:\n  s:\n    c-uri: x\n  condition: s\n",
            "k.yml",
        )
        .unwrap();
        assert_eq!(k.teknik, None, "biçimi uymayan etiket");
    }
}
