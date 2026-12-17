// Bütün ekranların ortak yapı taşları.
// GÜVENLİK: Alarm açıklamaları, IP'ler ve olay alanları saldırganın gönderdiği metni içerebilir.
// Bu yüzden veriler sayfaya HER ZAMAN textContent ile yazılır, asla innerHTML ile.

export const $ = (secici) => document.querySelector(secici);

/** Yeni bir DOM öğesi; metin varsa textContent ile (HTML olarak işlenmez). */
export function ogeYap(etiket, sinif, metin) {
  const e = document.createElement(etiket);
  if (sinif) e.className = sinif;
  if (metin !== undefined && metin !== null) e.textContent = String(metin);
  return e;
}

/** Düğme. Tıklama işlemi bitene kadar kapalı kalır (çift istek olmasın). */
export function dugme(metin, islem, sinif = "kucuk") {
  const b = ogeYap("button", sinif, metin);
  b.type = "button";
  b.addEventListener("click", async () => {
    b.disabled = true;
    try { await islem(b); } finally { b.disabled = false; }
  });
  return b;
}

/** Form mesaj alanına sonucu yazar. Sınıf: "basari", "hata" ya da "". */
export function mesajYaz(oge, sinif, metin) {
  oge.className = `mesaj ${sinif}`;
  oge.textContent = metin;
}

export const ALARM_TURLERI = ["brute_force", "sql_injection", "xss", "tarama", "saldiri_araci", "cok_404", "dagitik_giris", "oturum_ele_gecirme", "id_tarama", "hesap_riski", "hesap_giris", "sigma", "tls_sertifika", "kaynak_sagligi"];

export const TUR_RENK = {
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
  hesap_giris: "var(--c-hesap)",
  tls_sertifika: "var(--c-oturum)",
  kaynak_sagligi: "var(--c-404)",
};

export function turEtiketi(tur) {
  return ogeYap("span", `tur tur-${/^[a-z_]+$/.test(tur) ? tur : "diger"}`, tur);
}

/**
 * RFC 3339 zamanı, bu bilgisayarın saat diliminde "2026-11-27 16:49:30" olarak yazar. Kaynaklar farklı dilimle
 * yazabilir (web logu +03:00, JSON kaynağı UTC): metni olduğu gibi göstermek aynı ekranda saatleri karıştırırdı.
 */
export function zamanYaz(z) {
  const metin = String(z || "");
  const t = /T.*(Z|[+-]\d\d:\d\d)$/.test(metin) ? new Date(metin) : null;
  if (!t || isNaN(t)) return metin.replace("T", " ").slice(0, 19);
  return t.toLocaleString("sv-SE");
}

/** Olayın yaşı: "12 dk", "3 sa", "2 gün". */
export function yasYaz(z) {
  const dk = Math.floor((Date.now() - new Date(z)) / 60000);
  if (isNaN(dk)) return "?";
  if (dk < 1) return "şimdi";
  if (dk < 60) return `${dk} dk`;
  if (dk < 48 * 60) return `${Math.floor(dk / 60)} sa`;
  return `${Math.floor(dk / 1440)} gün`;
}

export function sureYaz(sn) {
  const g = Math.floor(sn / 86400), s = Math.floor((sn % 86400) / 3600), d = Math.floor((sn % 3600) / 60);
  if (g) return `${g}g ${s}s`;
  if (s) return `${s}s ${d}dk`;
  return `${d}dk ${sn % 60}sn`;
}

const SEVIYE_SIMGE = { kritik: "▲▲", yuksek: "▲", orta: "◆", dusuk: "▼", bilgi: "●" };
const SEVIYE_AD = { kritik: "kritik", yuksek: "yüksek", orta: "orta", dusuk: "düşük", bilgi: "bilgi" };

/** Seviye: simge + metin (yalnızca renkle anlatılmaz). */
export function seviyeEtiketi(seviye) {
  const bilinen = Object.hasOwn(SEVIYE_AD, seviye || "");
  const e = ogeYap("span", `seviye seviye-${bilinen ? seviye : "yok"}`);
  const simge = ogeYap("span", "seviye-simge", bilinen ? SEVIYE_SIMGE[seviye] : "–");
  simge.setAttribute("aria-hidden", "true");
  e.append(simge, " ", bilinen ? SEVIYE_AD[seviye] : "seviye yok");
  return e;
}

// Bir durum satırını yazar (metin + renk sınıfı + ayrıntı).
export function durumYaz(durumOge, ayrintiOge, metin, sinif, ayrinti) {
  durumOge.textContent = metin;
  durumOge.className = `durum ${sinif}`;
  if (ayrintiOge) {
    ayrintiOge.textContent = ayrinti || "";
    ayrintiOge.title = ayrinti || "";
  }
}

// "Neden bu alarm": dedektörün kanıtı (kural, sayılar, eşikler; maskelenmiş). Yalnızca textContent.
// Kanıt yoksa null.
export function kanitOgesi(kanit) {
  if (!Array.isArray(kanit) || !kanit.length) return null;
  const ayrinti = ogeYap("details", "kanit");
  ayrinti.append(ogeYap("summary", "", "Neden?"));
  const ul = ogeYap("ul");
  for (const k of kanit) ul.append(ogeYap("li", "", String(k)));
  ayrinti.append(ul);
  return ayrinti;
}

/**
 * Olay listesi tablosu. Bütün metin textContent ile (saldırgan metni HTML olmaz). `daralt` verilirse (olay araması)
 * IP ve kullanıcı tıklanabilir olur, kaynak sütunu eklenir.
 */
export function olayTablosu(olaylar, daralt = null) {
  const deger = (metin, alanlar) => (daralt && metin ? dugme(metin, () => daralt(alanlar), "bag") : metin || "-");
  const tablo = ogeYap("table", "tablo olay-tablo");
  const bas = ogeYap("tr");
  for (const b of ["Zaman", ...(daralt ? ["Uygulama"] : []), "Eylem", "Sonuç", "IP", "Kullanıcı", "Ayrıntı", "Kimlik"]) bas.append(ogeYap("th", "", b));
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
      const ip = ogeYap("td", "ip"), kullanici = ogeYap("td");
      ip.append(deger(o.kaynak_ip, { ip: o.kaynak_ip }));
      // Aynı ad iki uygulamada ayrı hesaptır: kullanıcıya daraltırken uygulaması da seçilir.
      kullanici.append(deger(o.kullanici, { kullanici: o.kullanici, uygulama: o.uygulama }));
      tr.append(ogeYap("td", "zaman", zamanYaz(o.zaman)));
      if (daralt) tr.append(ogeYap("td", "", o.uygulama));
      tr.append(
        ogeYap("td", "", o.eylem),
        ogeYap("td", o.sonuc === "basarisiz" ? "sonuc-basarisiz" : "", o.sonuc),
        ip,
        kullanici,
        ogeYap("td", "metin-acik", ozet || JSON.stringify(ayrinti)),
        ogeYap("td", "kimlik", o.kimlik),
      );
    }
    govde.append(tr);
  }
  tablo.append(thead, govde);
  return tablo;
}

/** Tablo satırı. Hücreler: [sütun adı, metin ya da öğe, sınıf]. Sütun adı telefonda (kart görünümü) yazılır. */
export function satirYap(hucreler, sinif = "") {
  const tr = ogeYap("tr", sinif);
  for (const [ad, icerik, hucreSinifi] of hucreler) {
    const td = ogeYap("td", hucreSinifi || "");
    if (ad) td.dataset.ad = ad;
    td.append(icerik instanceof Node ? icerik : String(icerik ?? "–"));
    tr.append(td);
  }
  return tr;
}
