// Vakalar ekranı (8.18): #vakalar liste, #vakalar/12 vaka ayrıntısı.
import { $, kanitOgesi, mesajYaz, ogeYap, olayTablosu, satirYap, seviyeEtiketi, turEtiketi, yasYaz, zamanYaz } from "./ortak.js";
import { api } from "./api.js";
import { durumuYenile } from "./durum.js";

// Durum: simge + metin (yalnızca renkle anlatılmaz).
const DURUM = {
  yeni: ["○ yeni", "uyari"],
  arastiriliyor: ["◐ araştırılıyor", "bilgi"],
  cozuldu: ["✓ çözüldü", "iyi"],
  yanlis_pozitif: ["✕ yanlış pozitif", "kapali"],
};
const EYLEM = {
  vaka_ac: "vakayı açtı",
  vaka_alarm_ekle: "alarm ekledi",
  vaka_ustlen: "üstlendi",
  vaka_devret: "devretti",
  vaka_not: "not yazdı",
  vaka_kapat: "kapattı",
  vaka_kaniti_sil: "kanıtı sildi",
};

let ben = null;
// Açık vakanın son okunan hali. Atama isteği "ekranda gördüğüm kişi" (beklenen) olarak bunu gönderir.
let vaka = null;

export function kur(kim) {
  ben = kim;
  $("#vaka-kapali").addEventListener("change", listeyiAc);
  $("#vaka-yeni-formu").addEventListener("submit", async (o) => {
    o.preventDefault();
    try {
      const r = await api("/api/vakalar", { metot: "POST", govde: { baslik: o.target.baslik.value } });
      o.target.reset();
      mesajYaz($("#vaka-liste-mesaj"), "", "");
      location.hash = `#vakalar/${r.id}`;
    } catch (h) { mesajYaz($("#vaka-liste-mesaj"), "hata", h.message); }
  });
  $("#vaka-ustlen").addEventListener("click", () => ata(ben.ad));
  $("#vaka-devret-formu").addEventListener("submit", (o) => { o.preventDefault(); ata(o.target.kime.value); });
  formuBagla("#vaka-not-formu", "not", (f) => ({ metin: f.metin.value }), "Not eklendi.");
  formuBagla("#vaka-kapat-formu", "kapat", (f) => ({ sonuc: f.sonuc.value, gerekce: f.gerekce.value }), "Vaka kapatıldı.");
}

export async function ac(parametre) {
  const id = /^\d+$/.test(parametre || "") ? parametre : null;
  $("#vaka-listesi").classList.toggle("gizli", id !== null);
  $("#vaka-ayrinti").classList.toggle("gizli", id === null);
  if (id === null) { vaka = null; await listeyiAc(); return; }
  if (!vaka || String(vaka.id) !== id) {
    // Başka vakaya geçildi: önceki vakaya yazılmış yarım not yanlış vakaya gitmesin.
    vaka = null;
    for (const f of ["#vaka-not-formu", "#vaka-kapat-formu"]) $(f).reset();
    mesajYaz($("#vaka-mesaj"), "", "");
    $("#vaka-icerik").classList.add("gizli");
  }
  await vakayiYukle(id);
}

/** Başka biri değişiklik yapınca: açık form alanlarına dokunmadan içeriği yeniler. */
export async function yenile() {
  if (vaka) await vakayiYukle(vaka.id);
  else if ($("#vaka-ayrinti").classList.contains("gizli")) await listeyiAc();
}

async function listeyiAc() {
  const kapali = $("#vaka-kapali").checked;
  let liste;
  try { liste = await api(`/api/vakalar?kapali=${kapali}`); } catch (h) {
    mesajYaz($("#vaka-liste-mesaj"), "hata", h.message);
    return;
  }
  $("#vaka-bos").classList.toggle("gizli", liste.length > 0);
  $("#vaka-bos").textContent = kapali ? "Kapalı vaka yok." : "Açık vaka yok. Alarm kuyruğundan ya da yukarıdan vaka açabilirsin.";
  $("#vaka-satirlari").replaceChildren(...liste.map((v) => {
    const ad = ogeYap("a", "metin-acik", `#${v.id} ${v.baslik}`);
    ad.href = `#vakalar/${v.id}`;
    const yas = ogeYap("span", "zaman", yasYaz(v.kapanis || v.acilis));
    yas.title = zamanYaz(v.kapanis || v.acilis);
    return satirYap([
      ["Seviye", v.alarm_sayisi ? seviyeEtiketi(v.seviye) : "–"],
      ["", ad],
      ["Durum", durumOgesi(v.durum)],
      ["Alarm", v.alarm_sayisi],
      [kapali ? "Kapanış" : "Yaş", yas],
      ["Atanan", v.atanan || "–", v.atanan === ben.ad ? "bende" : ""],
    ]);
  }));
}

function durumOgesi(durum) {
  const [metin, sinif] = Object.hasOwn(DURUM, durum) ? DURUM[durum] : [durum, "kapali"];
  return ogeYap("span", `durum ${sinif}`, metin);
}

async function vakayiYukle(id) {
  let r;
  try { r = await api(`/api/vakalar/${encodeURIComponent(id)}`); } catch (h) {
    mesajYaz($("#vaka-mesaj"), "hata", h.message);
    return;
  }
  // Cevap gelene kadar başka ekrana ya da vakaya geçilmiş olabilir.
  if (location.hash !== `#vakalar/${id}`) return;
  vaka = r.vaka;
  $("#vaka-icerik").classList.remove("gizli");
  $("#vaka-baslik").textContent = `#${vaka.id} ${vaka.baslik}`;
  const ust = [durumOgesi(vaka.durum)];
  if (vaka.alarm_sayisi) ust.push(seviyeEtiketi(vaka.seviye));
  ust.push(
    ogeYap("span", "soluk", `atanan: ${vaka.atanan || "–"}`),
    ogeYap("span", "soluk", `açan: ${vaka.acan}, ${zamanYaz(vaka.acilis)}`),
  );
  if (vaka.kapanis) ust.push(ogeYap("span", "soluk", `kapanış: ${zamanYaz(vaka.kapanis)}`));
  $("#vaka-ust").replaceChildren(...ust);

  const acik = !vaka.kapanis;
  const kapatabilir = acik && vaka.atanan && (vaka.atanan === ben.ad || ben.rol === "yonetici");
  $("#vaka-islemler").classList.toggle("gizli", !acik);
  $("#vaka-ustlen").classList.toggle("gizli", vaka.atanan === ben.ad);
  $("#vaka-ustlen").textContent = vaka.atanan ? "Devral" : "Üstlen";
  $("#vaka-kapat-formu").classList.toggle("gizli", !kapatabilir);
  $("#vaka-kapat-ipucu").classList.toggle("gizli", !acik || Boolean(kapatabilir));
  if (acik) await ekibiYaz();

  $("#vaka-alarmlari").replaceChildren(...r.alarmlar.map((a) => {
    const bilgi = ogeYap("div");
    bilgi.append(turEtiketi(a.tur), ogeYap("div", "metin-acik", a.aciklama));
    const kanit = kanitOgesi(a.kanit);
    if (kanit) bilgi.append(kanit);
    return satirYap([["Seviye", seviyeEtiketi(a.seviye)], ["", bilgi], ["IP", a.ip, "ip"],
      ["Zaman", zamanYaz(a.zaman), "zaman"], ["Alarm", `#${a.id}`]]);
  }));
  $("#vaka-alarm-bos").classList.toggle("gizli", r.alarmlar.length > 0);
  $("#vaka-kanitlari").replaceChildren(r.kanit.length
    ? olayTablosu(r.kanit)
    : ogeYap("p", "bos", "Kopyalanmış kanıt olayı yok (alarm eklenmemiş ya da saklama süresi dolmuş)."));
  $("#vaka-gecmisi").replaceChildren(...r.gecmis.map((g) => {
    const li = ogeYap("li");
    li.append(ogeYap("span", "zaman", zamanYaz(g.zaman)), ogeYap("strong", "", g.kullanici),
      ogeYap("span", "", Object.hasOwn(EYLEM, g.eylem) ? EYLEM[g.eylem] : g.eylem));
    const sonuc = g.eylem === "vaka_kapat" ? durumOgesi(g.ayrinti) : ogeYap("span", "soluk metin-acik", g.ayrinti);
    if (g.ayrinti) li.append(sonuc);
    if (g.not) li.append(ogeYap("p", "vaka-notu", g.not));
    return li;
  }));
}

/** Devretme listesi. Seçim, ekran yenilenirken korunur. */
async function ekibiYaz() {
  let ekip;
  try { ekip = await api("/api/ekip"); } catch (_) { return; }
  const secim = $("#vaka-devret-formu").kime;
  const onceki = secim.value;
  const adaylar = ekip.filter((ad) => ad !== ben.ad && ad !== vaka?.atanan);
  secim.replaceChildren(...adaylar.map((ad) => new Option(ad, ad)));
  if (adaylar.includes(onceki)) secim.value = onceki;
  $("#vaka-devret-formu").classList.toggle("gizli", !adaylar.length);
}

/** Açık vakaya istek gönderir; başarısız olsa da (başkası değiştirmiş olabilir) güncel hali yeniden okur. */
async function istek(yol, govde, basari) {
  if (!vaka) return false;
  const id = vaka.id;
  let tamam = false;
  try {
    await api(`/api/vakalar/${encodeURIComponent(id)}/${yol}`, { metot: "POST", govde });
    mesajYaz($("#vaka-mesaj"), "basari", basari);
    tamam = true;
  } catch (h) { mesajYaz($("#vaka-mesaj"), "hata", h.message); }
  await Promise.all([vakayiYukle(id), durumuYenile()]);
  return tamam;
}

function ata(kime) {
  return istek("ata", { kime, beklenen: vaka && vaka.atanan }, kime === ben.ad ? "Vaka sende." : `Vaka ${kime} kullanıcısına devredildi.`);
}

function formuBagla(secici, yol, govde, basari) {
  $(secici).addEventListener("submit", async (o) => {
    o.preventDefault();
    const form = o.target;
    const b = form.querySelector("button[type=submit]");
    b.disabled = true;
    try { if (await istek(yol, govde(form), basari)) form.reset(); } finally { b.disabled = false; }
  });
}
