// Ayarlar ekranının yönetici bölümleri: kullanıcılar (8.14) ve eylem kaydı (8.15).
import { $, mesajYaz, ogeYap, zamanYaz } from "./ortak.js";
import { api } from "./api.js";

export function kur() {
  $("#kullanici-formu").addEventListener("submit", kullaniciEkle);
  $("#eylem-yenile").addEventListener("click", eylemleriYukle);
}

export function ac() {
  kullanicilariYukle();
  eylemleriYukle();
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

/** Kullanıcı isteği gönderir, sonucu ve (varsa) bir kez gösterilen şifreyi yazar, listeyi yeniler. */
async function kullaniciIstegi(yol, metot, govde, basari) {
  try {
    const r = await api(yol, { metot, govde });
    const sifre = r.sifre ? ` Şifre (bir daha gösterilmez): ${r.sifre}` : "";
    mesajYaz($("#kullanici-mesaj"), "basari", `${basari}${sifre}${r.uyari ? ` ${r.uyari}` : ""}`);
  } catch (h) {
    mesajYaz($("#kullanici-mesaj"), "hata", h.message);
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
