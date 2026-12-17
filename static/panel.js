// Portföy Guard paneli.
// GÜVENLİK: Alarm açıklamaları ve IP'ler saldırganın gönderdiği metni içerebilir.
// Bu yüzden veriler sayfaya HER ZAMAN textContent ile yazılır, asla innerHTML ile.
"use strict";

const $ = (secici) => document.querySelector(secici);

/** Yeni bir DOM öğesi; metin varsa textContent ile (HTML olarak işlenmez). */
function ogeYap(etiket, sinif, metin) {
  const e = document.createElement(etiket);
  if (sinif) e.className = sinif;
  if (metin !== undefined && metin !== null) e.textContent = String(metin);
  return e;
}

/** API isteği. Değiştiren isteklerde CSRF koruması için özel başlık gönderilir. */
async function api(yol, secenekler = {}) {
  const basliklar = { "Accept": "application/json" };
  if (secenekler.govde !== undefined) basliklar["Content-Type"] = "application/json";
  if (secenekler.metot && secenekler.metot !== "GET") basliklar["X-Guard-Istegi"] = "1";
  const cevap = await fetch(yol, {
    method: secenekler.metot || "GET",
    headers: basliklar,
    body: secenekler.govde !== undefined ? JSON.stringify(secenekler.govde) : undefined,
  });
  if (cevap.status === 401) {
    // Oturum bitmiş ya da hiç yok: giriş sayfasına.
    location.href = "/giris";
    throw Object.assign(new Error("Giriş gerekli."), { hatalar: ["Giriş gerekli."] });
  }
  let veri = null;
  try { veri = await cevap.json(); } catch (_) { /* JSON olmayan cevap */ }
  if (!cevap.ok) {
    const hatalar = (veri && veri.hatalar) || [`İstek başarısız (${cevap.status})`];
    throw Object.assign(new Error(hatalar.join(" ")), { hatalar });
  }
  return veri;
}

const TUR_RENK = {
  brute_force: "var(--c-brute)",
  sql_injection: "var(--c-sql)",
  xss: "var(--c-xss)",
  tarama: "var(--c-tarama)",
  saldiri_araci: "var(--c-arac)",
  cok_404: "var(--c-404)",
  dagitik_giris: "var(--c-dagitik)",
  oturum_ele_gecirme: "var(--c-oturum)",
  id_tarama: "var(--c-idor)",
  hesap_riski: "var(--c-hesap)",
  sigma: "var(--c-sigma)",
};

function turEtiketi(tur) {
  return ogeYap("span", `tur tur-${/^[a-z_]+$/.test(tur) ? tur : "diger"}`, tur);
}

/** "2026-11-27T16:49:30+03:00" -> "2026-11-27 16:49:30" */
function zamanYaz(z) {
  return String(z || "").replace("T", " ").slice(0, 19);
}

function sureYaz(sn) {
  const g = Math.floor(sn / 86400), s = Math.floor((sn % 86400) / 3600), d = Math.floor((sn % 3600) / 60);
  if (g) return `${g}g ${s}s`;
  if (s) return `${s}s ${d}dk`;
  return `${d}dk ${sn % 60}sn`;
}

/* ---------------- Sekmeler ---------------- */

function sekmeAc(ad) {
  document.querySelectorAll(".sekme").forEach((b) => b.classList.toggle("etkin", b.dataset.sekme === ad));
  document.querySelectorAll(".bolum").forEach((b) => b.classList.toggle("etkin", b.id === ad));
  if (ad === "alarmlar") alarmlariYukle();
  if (ad === "zincirler") zincirleriYukle();
  if (ad === "ayarlar" && !ayarDurumu.yuklendi) ayarlariYukle();
  history.replaceState(null, "", `#${ad}`);
}

/* ---------------- Genel ---------------- */

async function durumuYenile() {
  let d;
  try { d = await api("/api/durum"); } catch (_) { return; }

  $("#k-yeni").textContent = d.yeni_alarm;
  $("#k-gecerli").textContent = d.gecerli.toLocaleString("tr-TR");
  // Sessiz kayıp yok (7.10): bozuk satırlar ve sınırı aşıp atlanan uzun satırlar görünür.
  const kayiplar = [];
  if (d.bozuk) kayiplar.push(`${d.bozuk} bozuk satır atlandı`);
  if (d.uzun_satir) kayiplar.push(`${d.uzun_satir} uzun satır (64 KiB üstü) atlandı`);
  $("#k-bozuk").textContent = kayiplar.join(" · ");
  const toplam24 = d.ozet_24s.reduce((t, o) => t + o.adet, 0);
  $("#k-24s").textContent = toplam24;
  $("#k-sure").textContent = sureYaz(d.calisma_suresi_sn);
  $("#k-son-satir").textContent = d.son_satir ? `son satır ${d.son_satir.slice(11)}` : "henüz satır yok";

  const rozet = $("#yeni-rozet");
  rozet.textContent = d.yeni_alarm;
  rozet.classList.toggle("gizli", !d.yeni_alarm);
  document.title = d.yeni_alarm ? `(${d.yeni_alarm}) Portföy Guard` : "Portföy Guard";

  // Tür dağılımı
  const kap = $("#tur-dagilimi");
  kap.replaceChildren();
  if (!d.ozet_24s.length) {
    kap.append(ogeYap("p", "bos", "Son 24 saatte alarm yok."));
  } else {
    const enCok = Math.max(...d.ozet_24s.map((o) => o.adet));
    for (const o of d.ozet_24s) {
      const satir = ogeYap("div", "dagilim-satir");
      const cubuk = ogeYap("div", "cubuk");
      const dolgu = ogeYap("span");
      dolgu.style.width = `${Math.max(4, (o.adet / enCok) * 100)}%`;
      dolgu.style.background = TUR_RENK[o.tur] || "var(--soluk)";
      cubuk.append(dolgu);
      satir.append(turEtiketi(o.tur), cubuk, ogeYap("span", "dagilim-sayi", o.adet));
      kap.append(satir);
    }
  }

  // Kaynaklar
  kaynakYaz("#kay-log-durum", "#kay-log", d.kaynaklar.log_durumu, d.kaynaklar.log_yolu);
  kaynakYaz("#kay-db-durum", "#kay-db", d.kaynaklar.site_db_durumu, d.kaynaklar.site_db || "(ayarlanmadı)");
  // Kuyruk taşmasıyla atılan Telegram mesajları da görünür (7.10).
  kaynakYaz("#kay-tg-durum", null,
    d.kaynaklar.telegram_durumu + (d.telegram_dusen ? ` · kuyruk taştı: ${d.telegram_dusen} mesaj atıldı` : ""), "");

  saglikYaz(d.kaynak_sagligi || []);

  // Beyaz liste: hangi kural kaç satırı dedektörlerden geçirmeden atladı (görünürlük).
  const beyaz = Object.entries(d.beyaz_liste || {});
  const toplam = beyaz.reduce((t, [, n]) => t + n, 0);
  $("#beyaz-durum").textContent = beyaz.length ? `${toplam} satır atlandı` : "eşleşme yok";
  $("#beyaz-ayrinti").textContent = beyaz.map(([kural, n]) => `${kural}: ${n}`).join(" · ");
}

/** Kaynak sağlığı tablosu (8.13). Bütün değerler textContent ile (kaynak adı ayardan gelir). */
function saglikYaz(kaynaklar) {
  const govde = $("#saglik-satirlari");
  govde.replaceChildren();
  if (!kaynaklar.length) {
    const tr = ogeYap("tr");
    const td = ogeYap("td", "bos", "Henüz kaynak yok.");
    td.colSpan = 6;
    tr.append(td);
    govde.append(tr);
    return;
  }
  const sinif = { "sağlıklı": "iyi", "sessiz": "uyari", "okunamıyor": "kotu" };
  for (const k of kaynaklar) {
    const tr = ogeYap("tr");
    const hata = k.son_hata ? `${k.son_hata} (${k.son_hata_zamani})` : "–";
    tr.append(
      ogeYap("td", "", k.ad),
      ogeYap("td", "durum " + (sinif[k.durum] || "kapali"), k.durum),
      ogeYap("td", "", k.son_olay || "henüz yok"),
      ogeYap("td", "", (k.olay_sn * 60).toFixed(1)),
      ogeYap("td", "", k.ayristirma_hatasi),
      ogeYap("td", "", hata),
    );
    govde.append(tr);
  }
}

function kaynakYaz(durumSecici, yolSecici, durum, yol) {
  const e = $(durumSecici);
  durum = durum || "–";
  e.textContent = durum;
  const iyi = durum.startsWith("izleniyor") || durum.startsWith("çalışıyor");
  e.className = "durum " + (durum.startsWith("hata") ? "kotu" : iyi ? "iyi" : "kapali");
  if (yolSecici) $(yolSecici).textContent = yol;
}

/// "Neden bu alarm": dedektörün kanıtı (kural, sayılar, eşikler; maskelenmiş). Yalnızca textContent.
/// Kanıt yoksa null.
function kanitOgesi(kanit) {
  if (!Array.isArray(kanit) || !kanit.length) return null;
  const ayrinti = ogeYap("details", "kanit");
  ayrinti.append(ogeYap("summary", "", "Neden?"));
  const ul = ogeYap("ul");
  for (const k of kanit) ul.append(ogeYap("li", "", String(k)));
  ayrinti.append(ul);
  return ayrinti;
}

function canliAlarmEkle(a) {
  const liste = $("#canli-liste");
  liste.querySelector(".bos")?.remove();
  const li = ogeYap("li", "yeni");
  const metin = ogeYap("span", "metin-acik", a.aciklama);
  const kanit = kanitOgesi(a.kanit);
  if (kanit) metin.append(kanit);
  li.append(ogeYap("span", "zaman", a.zaman), turEtiketi(a.tur), ogeYap("span", "ip", a.ip), metin);
  liste.prepend(li);
  while (liste.children.length > 30) liste.lastElementChild.remove();
}

function canliBaglan() {
  const durum = $("#baglanti");
  const metin = durum.querySelector(".metin");
  const kaynak = new EventSource("/api/canli");
  kaynak.addEventListener("open", () => {
    durum.className = "baglanti canli";
    metin.textContent = "Canlı";
  });
  kaynak.addEventListener("error", () => {
    // EventSource kendisi yeniden bağlanmayı dener. Sunucu akışı oturum kapandığı için bitirdiyse
    // yeniden bağlanma 401 alır ve EventSource tamamen kapanır: durum isteği giriş sayfasına yönlendirir.
    durum.className = "baglanti kopuk";
    metin.textContent = "Bağlantı yok";
    if (kaynak.readyState === EventSource.CLOSED) durumuYenile();
  });
  kaynak.addEventListener("alarm", (olay) => {
    let a;
    try { a = JSON.parse(olay.data); } catch (_) { return; }
    canliAlarmEkle(a);
    durumuYenile();
    if ($("#alarmlar").classList.contains("etkin")) alarmlariYukle();
  });
}

/* ---------------- Alarmlar ---------------- */

async function alarmlariYukle() {
  const form = new FormData($("#filtre"));
  const sorgu = new URLSearchParams();
  for (const [ad, deger] of form) if (String(deger).trim()) sorgu.set(ad, String(deger).trim());
  sorgu.set("limit", "200");

  let liste;
  try { liste = await api(`/api/alarmlar?${sorgu}`); } catch (h) { return; }

  const govde = $("#alarm-tablo");
  govde.replaceChildren();
  $("#alarm-bos").classList.toggle("gizli", liste.length > 0);

  for (const a of liste) {
    const tr = ogeYap("tr", a.durum === "incelendi" ? "incelendi" : "");
    const turHucre = ogeYap("td");
    turHucre.append(turEtiketi(a.tur));
    const durumHucre = ogeYap("td");
    const dugme = ogeYap("button", "kucuk", a.durum === "yeni" ? "İncelendi yap" : "Yeniye al");
    dugme.type = "button";
    dugme.addEventListener("click", async () => {
      dugme.disabled = true;
      try {
        await api(`/api/alarmlar/${encodeURIComponent(a.id)}/durum`, {
          metot: "POST",
          govde: { durum: a.durum === "yeni" ? "incelendi" : "yeni" },
        });
      } finally {
        alarmlariYukle();
        durumuYenile();
      }
    });
    durumHucre.append(dugme);
    // Ayrıntı (8.7): kural, kanıt ve dayanak olaylar satırın altında açılır.
    const ayrintiDugme = ogeYap("button", "kucuk", "Ayrıntı");
    ayrintiDugme.type = "button";
    ayrintiDugme.addEventListener("click", () => alarmAyrintisiAcKapa(a.id, tr, ayrintiDugme));
    durumHucre.append(ayrintiDugme);
    // Kalıcı kanıt (zincir dışı tablo). Kanıt tablosundan önce yazılmış ya da kanıtsız alarmda "kanıt yok".
    const aciklamaHucre = ogeYap("td", "metin-acik", a.aciklama);
    const kanit = kanitOgesi(a.kanit);
    aciklamaHucre.append(kanit || ogeYap("span", "kanit-yok", "kanıt yok"));
    tr.append(
      ogeYap("td", "zaman", zamanYaz(a.zaman)),
      turHucre,
      ogeYap("td", "ip", a.ip),
      aciklamaHucre,
      durumHucre,
    );
    govde.append(tr);
  }
}

/* ---------------- Alarm ayrıntısı (Faz 8.7) ---------------- */

/** Dayanak / ilişkili olay listesi tablosu. Bütün metin textContent ile (saldırgan metni HTML olmaz). */
function olayTablosu(olaylar) {
  const tablo = ogeYap("table", "tablo olay-tablo");
  const bas = ogeYap("tr");
  for (const b of ["Zaman", "Eylem", "Sonuç", "IP", "Kullanıcı", "Ayrıntı", "Kimlik"]) bas.append(ogeYap("th", "", b));
  const thead = ogeYap("thead");
  thead.append(bas);
  const govde = ogeYap("tbody");
  for (const o of olaylar) {
    const tr = ogeYap("tr");
    if (o.durum) {
      const td = ogeYap("td", "soluk", `${o.durum}`);
      td.colSpan = 6;
      tr.append(td, ogeYap("td", "kimlik", o.kimlik));
    } else {
      const ayrinti = o.ayrinti || {};
      const ozet = [ayrinti.metot, ayrinti.yol, ayrinti.durum].filter((x) => x !== undefined && x !== null).join(" ");
      tr.append(
        ogeYap("td", "zaman", zamanYaz(o.zaman)),
        ogeYap("td", "", o.eylem),
        ogeYap("td", o.sonuc === "basarisiz" ? "sonuc-basarisiz" : "", o.sonuc),
        ogeYap("td", "ip", o.kaynak_ip || "-"),
        ogeYap("td", "", o.kullanici || "-"),
        ogeYap("td", "metin-acik", ozet || JSON.stringify(ayrinti)),
        ogeYap("td", "kimlik", o.kimlik),
      );
    }
    govde.append(tr);
  }
  tablo.append(thead, govde);
  return tablo;
}

async function alarmAyrintisiAcKapa(id, tr, dugme) {
  const acik = tr.nextElementSibling;
  if (acik && acik.classList.contains("ayrinti-satiri")) {
    acik.remove();
    dugme.textContent = "Ayrıntı";
    return;
  }
  let r;
  try { r = await api(`/api/alarmlar/${encodeURIComponent(id)}`); } catch (h) { return; }
  const satir = ogeYap("tr", "ayrinti-satiri");
  const hucre = ogeYap("td");
  hucre.colSpan = 5;
  const a = r.alarm;
  const ust = ogeYap("div", "ayrinti-ust");
  ust.append(
    ogeYap("span", `seviye seviye-${/^[a-z]+$/.test(a.seviye || "") ? a.seviye : "yok"}`, `seviye: ${a.seviye || "-"}`),
    ogeYap("span", "soluk", `kural: ${a.kural || "-"}`),
    ogeYap("span", "soluk", `teknik: ${a.teknik || "-"}`),
    ogeYap("span", "soluk", `kayıt sürümü ${a.surum}`),
  );
  hucre.append(ust);
  const dayanakBaslik = r.ham_depo === "acik"
    ? `Dayanak olaylar: ${r.dayanak.length} gösteriliyor, toplam ${a.dayanak_toplam} (ilki alarmı tetikleyen)`
    : `Dayanak olaylar: ham depo ${r.ham_depo}`;
  hucre.append(ogeYap("h4", "", dayanakBaslik));
  if (r.dayanak.length) hucre.append(olayTablosu(r.dayanak));
  if (r.ayni_hesap.length) {
    hucre.append(ogeYap("h4", "", "Aynı hesabın kayıtları (alarmdan 60 dk önce - 5 dk sonra)"));
    hucre.append(olayTablosu(r.ayni_hesap));
  }
  if (r.ayni_ip_iliskili_olabilir.length) {
    hucre.append(ogeYap("h4", "", "Aynı IP — ilişkili olabilir (paylaşılan IP farklı kişiler olabilir)"));
    hucre.append(olayTablosu(r.ayni_ip_iliskili_olabilir));
  }
  satir.append(hucre);
  tr.after(satir);
  dugme.textContent = "Kapat";
}

/* ---------------- Ayarlar ---------------- */

// Formdaki her alan: ayarlar.json'daki yolu, etiketi, türü ve açıklaması.
const AYAR_SEMASI = [
  {
    baslik: "Kaynaklar",
    aciklama: "Guard'ın izlediği dosyalar.",
    alanlar: [
      { yol: "kaynaklar.log_yolu", ad: "Erişim logu", tip: "metin", genis: true, yardim: "nginx combined biçiminde log dosyası." },
      { yol: "kaynaklar.site_db", ad: "Site veritabanı", tip: "metin", genis: true, yardim: "Boş bırakılırsa hesap analizi yapılmaz. Salt-okunur açılır." },
      { yol: "kaynaklar.site_db_kontrol_sn", ad: "Veritabanı kontrol aralığı (sn)", tip: "sayi", min: 1, max: 3600 },
    ],
  },
  {
    baslik: "Brute force",
    aciklama: "Aynı IP'den kısa sürede çok sayıda başarısız istek (401/403).",
    alanlar: [
      { yol: "brute_force.aktif", ad: "Açık", tip: "onay" },
      // Sınırlar ve yardım metni kod sabitinden: /api/ayar-sinirlari (sinirlariUygula).
      { yol: "brute_force.esik", ad: "Deneme sayısı", tip: "sayi" },
      { yol: "brute_force.pencere_sn", ad: "Zaman penceresi (sn)", tip: "sayi", min: 1, max: 86400, yardim: "…bu kadar saniye içinde olursa alarm." },
    ],
  },
  {
    baslik: "Injection",
    aciklama: "İstek adresinde saldırı kalıpları (URL kodlaması çözülerek).",
    alanlar: [
      { yol: "injection.sql", ad: "SQL injection kuralları", tip: "onay" },
      { yol: "injection.xss", ad: "XSS kuralları", tip: "onay" },
    ],
  },
  {
    baslik: "Tarama ve keşif",
    aciklama: "Saldırganın saldırı öncesi siteyi yoklaması.",
    alanlar: [
      { yol: "tarama.hassas_yol", ad: "Hassas yol denemeleri", tip: "onay", yardim: "/.env, /.git, /wp-admin, yedek dosyaları (.sql, .bak), ../ ile dizin atlama." },
      { yol: "tarama.saldiri_araci", ad: "Saldırı aracı user-agent'ları", tip: "onay", yardim: "sqlmap, hydra, nikto, nmap, gobuster, nuclei…" },
      { yol: "tarama.cok_404", ad: "Kısa sürede çok sayıda 404", tip: "onay" },
      // Sınırlar ve yardım metni kod sabitinden: /api/ayar-sinirlari (sinirlariUygula).
      { yol: "tarama.esik_404", ad: "404 sayısı", tip: "sayi" },
      { yol: "tarama.pencere_404_sn", ad: "404 penceresi (sn)", tip: "sayi", min: 1, max: 86400 },
      { yol: "tarama.tekrar_sn", ad: "Aynı IP için tekrar alarm aralığı (sn)", tip: "sayi", min: 0, max: 86400, yardim: "Bu süre içinde aynı IP'den aynı türde ikinci alarm verilmez." },
    ],
  },
  {
    baslik: "Dağıtık giriş saldırıları",
    aciklama: "Tek tek IP'lere değil, giriş ucunun toplamına bakar: çok IP'den az sayıda deneme (credential stuffing) ve tek IP'den yavaş ama ısrarlı denemeler.",
    alanlar: [
      { yol: "populasyon.aktif", ad: "Açık", tip: "onay" },
      { yol: "populasyon.pencere_dk", ad: "Pencere (dk)", tip: "sayi", min: 1, max: 1440 },
      { yol: "populasyon.min_basarisiz", ad: "En az başarısız giriş", tip: "sayi", min: 2, max: 100000, yardim: "Pencerede bundan az başarısız giriş varsa alarm yok." },
      { yol: "populasyon.min_ip", ad: "En az farklı IP", tip: "sayi", min: 2, max: 100000, yardim: "Tek IP'den gelen denemeler brute force kuralının işi." },
      { yol: "populasyon.sapma_k", ad: "Baz çizgi sapma katsayısı", tip: "sayi", min: 0, max: 100, adim: 0.1, yardim: "Başarısız giriş sayısı, öğrenilen ortalamanın bu kadar standart sapma üstünde olmalı." },
      { yol: "populasyon.min_yeni_ip_orani", ad: "En az yeni IP oranı (0-1)", tip: "sayi", min: 0, max: 1, adim: 0.05, yardim: "Siteyi önceden gezmemiş IP'lerin oranı. Toplu şifre unutmayı saldırıdan ayırır." },
      { yol: "populasyon.en_fazla_basari_orani", ad: "En fazla başarı oranı (0-1)", tip: "sayi", min: 0, max: 1, adim: 0.05 },
      { yol: "populasyon.yavas_pencere_dk", ad: "Yavaş deneme penceresi (dk)", tip: "sayi", min: 1, max: 1440 },
      { yol: "populasyon.yavas_esik", ad: "Yavaş deneme eşiği (0 = kapalı)", tip: "sayi", min: 0, max: 10000, yardim: "Bir IP bu pencerede bu kadar başarısız deneme yaparsa (en az 10 dk'ya yayılmış) alarm." },
      { yol: "populasyon.tekrar_dk", ad: "Tekrar alarm aralığı (dk)", tip: "sayi", min: 0, max: 1440 },
      { yol: "populasyon.giris_yollari", ad: "Giriş yolları", tip: "liste", genis: true, yardim: "Virgülle ayrılmış; POST istekleri giriş denemesi sayılır. Örn. /api/login, /giris" },
    ],
  },
  {
    baslik: "Oturum ele geçirme",
    aciklama: "Log satırında oturum özeti alanı (\"oturum=...\") gerekir. Aynı oturum kısa sürede farklı kaynaktan kullanılırsa ya da çıkıştan sonra yeniden görülürse alarm.",
    alanlar: [
      { yol: "oturum.aktif", ad: "Açık", tip: "onay" },
      { yol: "oturum.pencere_dk", ad: "Pencere (dk)", tip: "sayi", min: 1, max: 1440 },
      { yol: "oturum.ua_degisimi_gerekli", ad: "Kaynakla birlikte tarayıcı da değişmeli", tip: "onay", yardim: "Açıkken mobil ağ geçişi alarm vermez. Kapatırsan yalnızca IP değişimi yeter (daha hassas, daha çok yanlış alarm)." },
      { yol: "oturum.cikis_yollari", ad: "Çıkış yolları", tip: "liste", genis: true, yardim: "Virgülle ayrılmış. Örn. /cikis, /logout" },
      { yol: "oturum.tekrar_dk", ad: "Tekrar alarm aralığı (dk)", tip: "sayi", min: 0, max: 1440 },
    ],
  },
  {
    baslik: "ID tarama (IDOR)",
    aciklama: "Aynı kaynak (oturum ya da IP) kısa sürede çok sayıda farklı ID isterse ve ya çoğu reddedilirse ya da ID'ler ardışıksa alarm. Ardışıklık kuralı, site açığa sahip olup 200 döndürse bile çalışır.",
    alanlar: [
      { yol: "id_tarama.aktif", ad: "Açık", tip: "onay" },
      { yol: "id_tarama.pencere_sn", ad: "Pencere (sn)", tip: "sayi", min: 10, max: 86400 },
      // Sınırlar kod sabitinden: /api/ayar-sinirlari (sinirlariUygula).
      { yol: "id_tarama.esik_farkli_id", ad: "En az farklı ID", tip: "sayi" },
      { yol: "id_tarama.min_hata_orani", ad: "En az red oranı (0-1)", tip: "sayi", min: 0, max: 1, adim: 0.05, yardim: "401/403/404 oranı." },
      { yol: "id_tarama.min_sirali_oran", ad: "En az ardışık ID oranı (0-1)", tip: "sayi", min: 0, max: 1, adim: 0.05 },
      { yol: "id_tarama.param_adlari", ad: "ID parametreleri", tip: "liste", genis: true, yardim: "Virgülle ayrılmış sorgu parametresi adları. Örn. id, islem_id" },
      { yol: "id_tarama.tekrar_dk", ad: "Tekrar alarm aralığı (dk)", tip: "sayi", min: 0, max: 1440 },
    ],
  },
  {
    baslik: "Beyaz liste",    aciklama: "Eşleşen satırlar hiçbir dedektöre gitmez (alarm üretmez), ama kaç satır atlandığı Genel sekmesinde görünür. Geniş kurallar (ör. '/' ya da 'Mozilla') her şeyi körleştirir; user-agent kolayca taklit edilir.",
    alanlar: [
      { yol: "beyaz_liste.ipler", ad: "IP / CIDR", tip: "liste", genis: true, yardim: "Virgülle ayrılmış. Örn. 192.0.2.10, 198.51.100.0/24, 2001:db8::/32" },
      { yol: "beyaz_liste.yol_onekleri", ad: "Yol önekleri", tip: "liste", genis: true, yardim: "Örn. /saglik, /metrics (sorgu hariç, büyük/küçük harf duyarsız)" },
      { yol: "beyaz_liste.user_agentlar", ad: "User-agent içinde geçen", tip: "liste", genis: true, yardim: "En az 3 karakter. Örn. UptimeRobot" },
    ],
  },
  {
    baslik: "Sigma kuralları",
    aciklama: "Sigma (YAML) kurallarının web sunucusu alt kümesi. Kural dizini yalnızca ayarlar.json'dan (sigma.kural_dizini) verilir; kuralları denetlemek için: portfoy-guard --sigma-kontrol DIZIN.",
    alanlar: [
      { yol: "sigma.aktif", ad: "Açık", tip: "onay" },
      { yol: "sigma.tekrar_sn", ad: "Tekrar alarm aralığı (sn)", tip: "sayi", min: 0, max: 86400, yardim: "Aynı kural ve kaynak için bu süre içinde ikinci alarm verilmez." },
    ],
  },
  {
    baslik: "Hesap riski",
    aciklama: "Site veritabanındaki olaylardan kullanıcı başına risk skoru. Etkenlerin puanları toplanır; eşiği geçince alarm.",
    alanlar: [
      { yol: "hesap.aktif", ad: "Açık", tip: "onay" },
      { yol: "hesap.esik", ad: "Alarm eşiği (puan)", tip: "sayi", min: 1, max: 10000 },
      { yol: "hesap.pencere_dk", ad: "Skor penceresi (dk)", tip: "sayi", min: 1, max: 10080, yardim: "Bundan eski etkenler skora sayılmaz." },
      { yol: "hesap.yukselme", ad: "Tekrar alarm için artış (puan)", tip: "sayi", min: 0, max: 10000, yardim: "Alarmdan sonra skor bu kadar artarsa 'risk yükseldi' alarmı." },
      { yol: "hesap.giris_penceresi_dk", ad: "Giriş penceresi (dk)", tip: "sayi", min: 1, max: 10080, yardim: "Başarısız denemeler ve farklı IP'lerden girişler için 'kısa süre'." },
      { yol: "hesap.sifre_sonrasi_dk", ad: "Şifre sonrası süre (dk)", tip: "sayi", min: 1, max: 10080 },
      { yol: "hesap.hacim_carpani", ad: "Olağan dışı hacim çarpanı", tip: "sayi", min: 1, max: 1000, adim: 0.1, yardim: "İşlem, kullanıcının medyan işleminin bu katıysa olağan dışı." },
      { yol: "hesap.min_gecmis", ad: "Kıyas için en az işlem", tip: "sayi", min: 1, max: 1000 },
      { altBaslik: "Etken puanları (0 = kapalı)" },
      { yol: "hesap.puanlar.basarisiz_sonrasi_giris", ad: "Başarısız denemeler sonrası giriş", tip: "sayi", min: 0, max: 1000 },
      { yol: "hesap.puanlar.yeni_ip", ad: "Daha önce görülmemiş IP", tip: "sayi", min: 0, max: 1000 },
      { yol: "hesap.puanlar.eszamanli_ip", ad: "Farklı IP'lerden yakın giriş", tip: "sayi", min: 0, max: 1000 },
      { yol: "hesap.puanlar.sifre_degisikligi", ad: "Şifre değişikliği", tip: "sayi", min: 0, max: 1000 },
      { yol: "hesap.puanlar.buyuk_islem", ad: "Olağan dışı büyük işlem", tip: "sayi", min: 0, max: 1000 },
      { yol: "hesap.puanlar.sifre_sonrasi_buyuk_islem", ad: "Şifre sonrası büyük işlem", tip: "sayi", min: 0, max: 1000 },
    ],
  },
  {
    baslik: "Telegram bildirimleri",
    aciklama: "Alarmlar telefonuna anında gelsin. Bot token'ı güvenlik için burada değil, .env dosyasında durur (TELEGRAM_BOT_TOKEN).",
    telegramAraclari: true,
    alanlar: [
      { yol: "telegram.aktif", ad: "Açık", tip: "onay" },
      { yol: "telegram.chat_id", ad: "Sohbet kimliği (chat id)", tip: "metin", genis: true, yardim: "Bota Telegram'da bir mesaj yaz, sonra aşağıdaki \"Sohbetleri bul\" ile seç." },
      { yol: "telegram.turler", ad: "Gönderilecek alarm türleri", tip: "turler" },
      { yol: "telegram.dakikada_en_fazla", ad: "Dakikada en fazla mesaj", tip: "sayi", min: 1, max: 60, yardim: "Fazlası gönderilmez; sayısı bir sonraki mesajda bildirilir." },
    ],
  },
  {
    baslik: "Panel",
    alanlar: [
      { yol: "panel.port", ad: "Port", tip: "sayi", min: 1024, max: 65535, yardim: "Değişiklik guard yeniden başlatılınca geçerli olur." },
    ],
  },
];

const ayarDurumu = { yuklendi: false, son: null };

const yoldanOku = (nesne, yol) => yol.split(".").reduce((o, k) => (o == null ? undefined : o[k]), nesne);
function yolaYaz(nesne, yol, deger) {
  const parcalar = yol.split(".");
  const son = parcalar.pop();
  const hedef = parcalar.reduce((o, k) => (o[k] ??= {}), nesne);
  hedef[son] = deger;
}

function ayarFormunuKur() {
  const form = $("#ayar-formu");
  form.replaceChildren();
  for (const grup of AYAR_SEMASI) {
    const fs = ogeYap("fieldset", "ayar-grubu");
    fs.append(ogeYap("legend", "", grup.baslik));
    if (grup.aciklama) fs.append(ogeYap("p", "grup-aciklama", grup.aciklama));
    for (const alan of grup.alanlar) {
      if (alan.altBaslik) { fs.append(ogeYap("div", "alan-alt-baslik", alan.altBaslik)); continue; }
      if (alan.tip === "turler") { fs.append(turSecimiYap(alan)); continue; }
      const satir = ogeYap("label", alan.genis ? "alan genis" : "alan");
      const girdi = ogeYap("input");
      girdi.name = alan.yol;
      girdi.dataset.tip = alan.tip;
      if (alan.tip === "onay") girdi.type = "checkbox";
      else if (alan.tip === "sayi") {
        girdi.type = "number";
        if (alan.min !== undefined) girdi.min = alan.min;
        if (alan.max !== undefined) girdi.max = alan.max;
        girdi.step = alan.adim || 1;
        girdi.required = true;
      } else {
        girdi.type = "text";
        girdi.spellcheck = false;
        girdi.autocomplete = "off";
      }
      satir.append(ogeYap("span", "alan-ad", alan.ad), girdi);
      if (alan.yardim) satir.append(ogeYap("span", "alan-yardim", alan.yardim));
      fs.append(satir);
    }
    if (grup.telegramAraclari) fs.append(telegramAraclariYap());
    form.append(fs);
  }
}

const ALARM_TURLERI = ["brute_force", "sql_injection", "xss", "tarama", "saldiri_araci", "cok_404", "dagitik_giris", "oturum_ele_gecirme", "id_tarama", "hesap_riski", "sigma"];

/** Alarm türü onay kutuları. Ayarda boş liste "hepsi" demek. */
function turSecimiYap(alan) {
  const kap = ogeYap("div", "alan genis");
  kap.append(ogeYap("span", "alan-ad", alan.ad));
  const kutular = ogeYap("div", "tur-secimi");
  for (const tur of ALARM_TURLERI) {
    const etiket = ogeYap("label", "tur-kutu");
    const girdi = ogeYap("input");
    girdi.type = "checkbox";
    girdi.dataset.turListesi = alan.yol;
    girdi.value = tur;
    etiket.append(girdi, turEtiketi(tur));
    kutular.append(etiket);
  }
  kap.append(kutular);
  return kap;
}

function telegramAraclariYap() {
  const kap = ogeYap("div", "tg-araclar");
  const dugmeler = ogeYap("div", "tg-dugmeler");
  const bul = ogeYap("button", "", "Sohbetleri bul");
  bul.type = "button";
  const test = ogeYap("button", "", "Test bildirimi gönder");
  test.type = "button";
  dugmeler.append(bul, test);
  const sonuc = ogeYap("div", "tg-sonuc mesaj");
  sonuc.setAttribute("role", "status");
  kap.append(dugmeler, sonuc);

  bul.addEventListener("click", async () => {
    bul.disabled = true;
    sonuc.className = "tg-sonuc mesaj";
    sonuc.textContent = "Telegram'a soruluyor…";
    try {
      const liste = await api("/api/telegram/sohbetler", { metot: "POST", govde: {} });
      sonuc.replaceChildren();
      if (!liste.length) {
        sonuc.textContent = "Sohbet bulunamadı. Telegram'da bota bir mesaj yazıp tekrar dene.";
        return;
      }
      sonuc.append(ogeYap("span", "", "Seçmek için tıkla:"));
      for (const s of liste) {
        const secim = ogeYap("button", "kucuk tg-sohbet", `${s.ad} (${s.tur}) · ${s.chat_id}`);
        secim.type = "button";
        secim.addEventListener("click", () => {
          $('#ayar-formu input[name="telegram.chat_id"]').value = s.chat_id;
          sonuc.className = "tg-sonuc mesaj basari";
          sonuc.textContent = `Sohbet kimliği ${s.chat_id} yazıldı. Kaydetmeyi unutma.`;
        });
        sonuc.append(secim);
      }
    } catch (h) {
      sonuc.className = "tg-sonuc mesaj hata";
      sonuc.textContent = h.message;
    } finally {
      bul.disabled = false;
    }
  });

  test.addEventListener("click", async () => {
    const chatId = $('#ayar-formu input[name="telegram.chat_id"]').value.trim();
    test.disabled = true;
    sonuc.className = "tg-sonuc mesaj";
    sonuc.textContent = "Gönderiliyor…";
    try {
      await api("/api/telegram/test", { metot: "POST", govde: { chat_id: chatId } });
      sonuc.className = "tg-sonuc mesaj basari";
      sonuc.textContent = "Test mesajı gönderildi. Telegram'ı kontrol et.";
    } catch (h) {
      sonuc.className = "tg-sonuc mesaj hata";
      sonuc.textContent = h.message;
    } finally {
      test.disabled = false;
    }
  });
  return kap;
}

function formuDoldur(ayarlar) {
  for (const girdi of $("#ayar-formu").querySelectorAll("input")) {
    if (girdi.dataset.turListesi) {
      const secili = yoldanOku(ayarlar, girdi.dataset.turListesi) || [];
      girdi.checked = secili.length === 0 || secili.includes(girdi.value);
      continue;
    }
    const deger = yoldanOku(ayarlar, girdi.name);
    if (girdi.type === "checkbox") girdi.checked = !!deger;
    else if (girdi.dataset.tip === "liste") girdi.value = (deger || []).join(", ");
    else girdi.value = deger ?? "";
  }
}

function formdanOku() {
  // Formda olmayan alanlar kaybolmasın diye son yüklenen ayarların kopyası üzerine yazılır.
  const ayarlar = structuredClone(ayarDurumu.son);
  const turListeleri = {};
  for (const girdi of $("#ayar-formu").querySelectorAll("input")) {
    if (girdi.dataset.turListesi) {
      const liste = (turListeleri[girdi.dataset.turListesi] ??= []);
      if (girdi.checked) liste.push(girdi.value);
      continue;
    }
    let deger;
    if (girdi.type === "checkbox") deger = girdi.checked;
    else if (girdi.dataset.tip === "sayi") deger = Number(girdi.value);
    else if (girdi.dataset.tip === "liste") deger = girdi.value.split(",").map((s) => s.trim()).filter(Boolean);
    else deger = girdi.value.trim();
    yolaYaz(ayarlar, girdi.name, deger);
  }
  for (const [yol, liste] of Object.entries(turListeleri)) {
    if (!liste.length) throw new Error("En az bir alarm türü seçilmeli.");
    // Hepsi seçiliyse boş liste kaydedilir: ileride eklenecek yeni türler de otomatik gelsin.
    yolaYaz(ayarlar, yol, liste.length === ALARM_TURLERI.length ? [] : liste);
  }
  return ayarlar;
}

function mesajGoster(tur, baslik, liste = []) {
  const m = $("#ayar-mesaj");
  m.className = `mesaj ${tur}`;
  m.replaceChildren(ogeYap("span", "", baslik));
  if (liste.length) {
    const ul = ogeYap("ul");
    for (const s of liste) ul.append(ogeYap("li", "", s));
    m.append(ul);
  }
}

/// Koddan türeyen sınırları (ör. ID tarama eşiği ≤ bellek sınırı) form alanlarına uygular.
async function sinirlariUygula() {
  const sinirlar = await api("/api/ayar-sinirlari");
  for (const [yol, s] of Object.entries(sinirlar)) {
    const girdi = $("#ayar-formu").querySelector(`input[name="${CSS.escape(yol)}"]`);
    if (!girdi) continue;
    if (s.min !== undefined) girdi.min = s.min;
    if (s.max !== undefined) girdi.max = s.max;
    if (s.yardim) {
      let yardim = girdi.parentElement.querySelector(".alan-yardim");
      if (!yardim) {
        yardim = ogeYap("span", "alan-yardim");
        girdi.parentElement.append(yardim);
      }
      yardim.textContent = s.yardim;
    }
  }
}

async function ayarlariYukle() {
  try {
    await sinirlariUygula();
    ayarDurumu.son = await api("/api/ayarlar");
    ayarDurumu.yuklendi = true;
    formuDoldur(ayarDurumu.son);
    $("#ayar-mesaj").replaceChildren();
  } catch (h) {
    mesajGoster("hata", "Ayarlar yüklenemedi.", h.hatalar || []);
  }
}

async function ayarlariKaydet() {
  const form = $("#ayar-formu");
  if (!form.reportValidity()) return;
  const dugme = $("#ayar-kaydet");
  dugme.disabled = true;
  try {
    const cevap = await api("/api/ayarlar", { metot: "PUT", govde: formdanOku() });
    ayarDurumu.son = cevap.ayarlar;
    formuDoldur(cevap.ayarlar);
    mesajGoster("basari", "Kaydedildi ve uygulandı.", cevap.uyarilar || []);
    durumuYenile();
  } catch (h) {
    mesajGoster("hata", "Kaydedilemedi:", h.hatalar || [h.message]);
  } finally {
    dugme.disabled = false;
  }
}

/* ---------------- Denetim kaydı ---------------- */

/// Bir durum satırını yazar (metin + renk sınıfı + ayrıntı).
function durumYaz(durumOge, ayrintiOge, metin, sinif, ayrinti) {
  durumOge.textContent = metin;
  durumOge.className = `durum ${sinif}`;
  if (ayrintiOge) {
    ayrintiOge.textContent = ayrinti || "";
    ayrintiOge.title = ayrinti || "";
  }
}

/// Denetim durumu sunucudaki tek arka plan doğrulamasının önbelleğinden okunur (istek doğrulama
/// çalıştırmaz). Zincir ve çapa AYRI gösterilir: çapa yoksa sondan silme denetlenemez, "sağlam" denmez.
async function denetimiYenile() {
  const zDurum = $("#denetim-durum"), zAyrinti = $("#denetim-ayrinti");
  const cDurum = $("#capa-durum"), cAyrinti = $("#capa-ayrinti");
  const zaman = $("#denetim-zaman");
  try {
    const r = await api("/api/denetim");
    const s = r.sonuc;
    if (!s) {
      durumYaz(zDurum, zAyrinti, "doğrulanıyor…", "kapali", "");
      durumYaz(cDurum, cAyrinti, "doğrulanıyor…", "kapali", "");
      zaman.textContent = "";
      return;
    }
    const z = s.zincir;
    if (z.durum === "saglam" && z.kayit_sayisi === 0) {
      // CLI ile aynı: boş zincirde "sağlam" bir şey kanıtlamaz.
      durumYaz(zDurum, zAyrinti, "sağlam ama boş (0 kayıt)", "kapali", "doğrulanacak alarm yok");
    } else if (z.durum === "saglam") {
      durumYaz(zDurum, zAyrinti, `sağlam (${z.kayit_sayisi} kayıt)`, "iyi",
        z.son_hash ? `son hash ${z.son_hash.slice(0, 16)}…` : "");
      zAyrinti.title = z.son_hash || "";
    } else if (z.durum === "bozuk") {
      durumYaz(zDurum, zAyrinti, `BOZUK: kayıt #${z.ilk_bozuk_id}`, "kotu", z.neden);
    } else {
      durumYaz(zDurum, zAyrinti, "doğrulanamadı", "kotu", z.neden);
    }
    const e = s.eylem;
    const eylemMetni = {
      saglam: [`sağlam (${e.kayit_sayisi} kayıt)`, e.kayit_sayisi ? "iyi" : "kapali"],
      bozuk: [`BOZUK: kayıt #${e.ilk_bozuk_id}`, "kotu"],
    }[e.durum] || ["doğrulanamadı", "kotu"];
    durumYaz($("#eylem-durum"), $("#eylem-ayrinti"), eylemMetni[0], eylemMetni[1], e.neden);
    const c = s.capa;
    const capaMetni = {
      saglam: [`sağlam (${c.capa_sayisi} çapa)`, "iyi"],
      bozuk: ["BOZUK", "kotu"],
      yok: ["yok: sondan silme denetlenemiyor", "uyari"],
      hata: ["okunamadı", "kotu"],
    }[c.durum] || [c.durum, "kotu"];
    durumYaz(cDurum, cAyrinti, capaMetni[0], capaMetni[1], c.sorun || c.dosya);
    const ne = new Date(s.zaman);
    zaman.textContent = `${isNaN(ne) ? s.zaman : ne.toLocaleString("tr-TR")} (${s.sure_ms} ms)` +
      (r.dogrulaniyor ? " · yeniden doğrulanıyor…" : "");
  } catch (h) {
    durumYaz(zDurum, zAyrinti, "okunamadı", "kotu", h.message);
  }
}

/// "Şimdi doğrula": sunucudaki doğrulamayı tetikler (zaten sürüyorsa yok sayılır), sonra sonucu okur.
async function denetimiTetikle() {
  const dugme = $("#denetim-dogrula");
  dugme.disabled = true;
  try {
    await api("/api/denetim/dogrula", { metot: "POST", govde: {} });
    for (let i = 0; i < 50; i++) {
      await new Promise((t) => setTimeout(t, 200));
      const r = await api("/api/denetim");
      if (!r.dogrulaniyor) break;
    }
  } catch (_) {
    // Hata durumu denetimiYenile'de gösterilir.
  } finally {
    dugme.disabled = false;
    denetimiYenile();
  }
}

/* ---------------- Oturum ---------------- */

async function cikisYap() {
  try { await api("/api/cikis", { metot: "POST", govde: {} }); } catch (_) { /* yine de çık */ }
  location.href = "/giris";
}

async function sifreDegistir(olay) {
  olay.preventDefault();
  const form = olay.target;
  const mesaj = $("#sifre-mesaj");
  const v = Object.fromEntries(new FormData(form));
  if (v.yeni !== v.tekrar) {
    mesaj.className = "mesaj hata";
    mesaj.textContent = "Yeni şifreler aynı değil.";
    return;
  }
  try {
    await api("/api/sifre", { metot: "POST", govde: { eski: v.eski, yeni: v.yeni } });
    form.reset();
    mesaj.className = "mesaj basari";
    mesaj.textContent = "Şifre değiştirildi. Diğer oturumlar kapatıldı.";
  } catch (h) {
    mesaj.className = "mesaj hata";
    mesaj.textContent = h.message;
  }
}

/* ---------------- Kullanıcılar ve roller (8.14) ---------------- */

/** Arayüzü role göre sadeleştirir. Yetki denetimi SUNUCUDADIR; burası yalnızca çalışmayacak düğmeleri gizler. */
async function benYukle() {
  let ben;
  try { ben = await api("/api/ben"); } catch (_) { return; }
  const yonetici = ben.rol === "yonetici";
  $("#ben").textContent = `${ben.ad} (${ben.rol})`;
  document.querySelectorAll(".yalniz-yonetici").forEach((e) => e.classList.toggle("gizli", !yonetici));
  $("#analist-notu").classList.toggle("gizli", yonetici);
  $("#ayar-formu").inert = !yonetici;
  if (yonetici) { kullanicilariYukle(); eylemleriYukle(); }
}

/** Analist eylemleri (8.15). Bütün değerler textContent ile. */
async function eylemleriYukle() {
  let liste;
  try { liste = await api("/api/eylemler"); } catch (_) { return; }
  $("#eylem-satirlari").replaceChildren(...liste.map((e) => {
    const tr = ogeYap("tr");
    const sinif = { basarili: "iyi", basarisiz: "uyari", reddedildi: "kotu" }[e.sonuc] || "kapali";
    const kim = e.rol === "-" ? e.kullanici : `${e.kullanici} (${e.rol})`;
    const sonuc = ogeYap("td");
    sonuc.append(ogeYap("span", `durum ${sinif}`, e.sonuc));
    tr.append(ogeYap("td", "", zamanYaz(e.zaman)), ogeYap("td", "", kim), ogeYap("td", "", e.eylem),
      ogeYap("td", "", e.nesne), sonuc, ogeYap("td", "", e.ayrinti));
    return tr;
  }));
}

function kullaniciMesaji(sinif, metin) {
  const m = $("#kullanici-mesaj");
  m.className = `mesaj ${sinif}`;
  m.textContent = metin;
}

/** Kullanıcı isteği gönderir, sonucu ve (varsa) bir kez gösterilen şifreyi yazar, listeyi yeniler. */
async function kullaniciIstegi(yol, metot, govde, basari) {
  try {
    const r = await api(yol, { metot, govde });
    kullaniciMesaji("basari", r.sifre ? `${basari} Şifre (bir daha gösterilmez): ${r.sifre}` : basari);
  } catch (h) {
    kullaniciMesaji("hata", h.message);
  }
  await Promise.all([kullanicilariYukle(), eylemleriYukle()]);
}

async function kullanicilariYukle() {
  let liste;
  try { liste = await api("/api/kullanicilar"); } catch (_) { return; }
  $("#kullanici-satirlari").replaceChildren(...liste.map((k) => {
    const yol = `/api/kullanicilar/${encodeURIComponent(k.ad)}`;
    const tr = ogeYap("tr");
    const islem = ogeYap("td");
    const digerRol = k.rol === "yonetici" ? "analist" : "yonetici";
    const dugme = (metin, soru, calistir) => {
      const b = ogeYap("button", "kucuk", metin);
      b.type = "button";
      b.addEventListener("click", () => { if (confirm(soru)) calistir(); });
      islem.append(b, " ");
    };
    dugme(`Rolü ${digerRol} yap`, `${k.ad}: rol ${digerRol} olsun mu? Oturumları kapanır.`,
      () => kullaniciIstegi(`${yol}/rol`, "POST", { rol: digerRol }, `${k.ad} artık ${digerRol}.`));
    dugme("Şifreyi sıfırla", `${k.ad}: yeni şifre üretilsin mi? Oturumları kapanır.`,
      () => kullaniciIstegi(`${yol}/sifre-sifirla`, "POST", {}, `${k.ad} için yeni şifre üretildi.`));
    dugme("Sil", `${k.ad} silinsin mi?`,
      () => kullaniciIstegi(yol, "DELETE", {}, `${k.ad} silindi.`));
    tr.append(ogeYap("td", "", k.ad), ogeYap("td", "", k.rol), islem);
    return tr;
  }));
}

async function kullaniciEkle(olay) {
  olay.preventDefault();
  const v = Object.fromEntries(new FormData(olay.target));
  await kullaniciIstegi("/api/kullanicilar", "POST", { ad: v.ad, rol: v.rol }, `${v.ad} eklendi.`);
  olay.target.reset();
}

/* ---------------- Zincirler (Faz 5.3) ---------------- */

const ASAMALAR = [
  ["kesif", "keşif"],
  ["ilk_erisim", "ilk erişim"],
  ["kimlik_erisimi", "kimlik bilgisi erişimi"],
  ["etki", "etki"],
];

async function zincirleriYukle() {
  let r;
  try { r = await api("/api/zincirler"); } catch (h) {
    $("#zincir-ozet").textContent = h.message;
    return;
  }
  $("#zincir-bosluk").textContent = String(r.bosluk_dk);
  const okunamayan = r.okunamayan ? `, zamanı okunamayan ${r.okunamayan} kayıt atlandı` : "";
  $("#zincir-ozet").textContent =
    `Son ${r.degerlendirilen} alarm değerlendirildi (sınır ${r.sinir})${okunamayan}; ${r.zincirler.length} zincir.`;
  const liste = $("#zincir-liste");
  liste.replaceChildren();
  $("#zincir-bos").classList.toggle("gizli", r.zincirler.length > 0);

  for (const z of r.zincirler) {
    const kart = ogeYap("article", "zincir");
    const baslik = ogeYap("div", "zincir-baslik");
    baslik.append(
      ogeYap("span", "zincir-kaynak", z.kaynak),
      ogeYap("span", "soluk", `${zamanYaz(z.baslangic)} → ${zamanYaz(z.bitis)}`),
      ogeYap("span", "soluk", `${z.alarm_sayisi} alarm`),
    );
    if (z.ilerleyen) {
      const rozet = ogeYap("span", "ilerleyen", "ilerleyen");
      rozet.title = "Aşamalar keşiften etkiye doğru sırayla görüldü";
      baslik.append(rozet);
    }
    const serit = ogeYap("div", "asama-serit");
    const gorulen = new Set(z.asamalar);
    ASAMALAR.forEach(([kod, ad], i) => {
      serit.append(ogeYap("div", gorulen.has(kod) ? "asama gorulen" : "asama", `${i + 1}. ${ad}`));
    });
    const adimlar = ogeYap("ol", "adimlar");
    for (const a of z.adimlar) {
      const li = ogeYap("li");
      li.append(
        ogeYap("span", "zaman", zamanYaz(a.zaman)),
        turEtiketi(a.tur),
        Object.assign(ogeYap("span", "adim-asama", a.asama_adi), { title: `MITRE ATT&CK (yaklaşık): ${a.attack_taktigi}` }),
      );
      if (a.id !== null && a.id !== undefined) li.append(ogeYap("span", "soluk", `#${a.id}`));
      adimlar.append(li);
    }
    if (z.atlanan_adim > 0) adimlar.append(ogeYap("li", "soluk", `… ${z.atlanan_adim} adım daha`));
    kart.append(baslik, serit, adimlar);
    liste.append(kart);
  }
}

/* ---------------- Başlangıç ---------------- */

document.addEventListener("DOMContentLoaded", () => {
  $("#cikis").addEventListener("click", cikisYap);
  $("#sifre-formu").addEventListener("submit", sifreDegistir);
  $("#kullanici-formu").addEventListener("submit", kullaniciEkle);
  $("#eylem-yenile").addEventListener("click", eylemleriYukle);
  benYukle();
  $("#denetim-dogrula").addEventListener("click", denetimiTetikle);
  denetimiYenile();
  setInterval(denetimiYenile, 60000);
  document.querySelectorAll(".sekme").forEach((b) => b.addEventListener("click", () => sekmeAc(b.dataset.sekme)));
  $("#filtre").addEventListener("submit", (o) => { o.preventDefault(); alarmlariYukle(); });
  $("#filtre").addEventListener("change", () => alarmlariYukle());
  $("#ayar-kaydet").addEventListener("click", ayarlariKaydet);
  $("#zincir-yenile").addEventListener("click", zincirleriYukle);
  $("#ayar-geri").addEventListener("click", () => {
    if (ayarDurumu.son) { formuDoldur(ayarDurumu.son); mesajGoster("", "Değişiklikler geri alındı."); }
  });

  ayarFormunuKur();
  durumuYenile();
  setInterval(durumuYenile, 5000);
  canliBaglan();

  const baslangic = location.hash.slice(1);
  sekmeAc(["genel", "alarmlar", "zincirler", "ayarlar"].includes(baslangic) ? baslangic : "genel");
});
