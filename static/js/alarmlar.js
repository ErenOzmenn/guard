// Alarmlar ekranı: özet kartları, alarm kuyruğu (8.17) ve alarm ayrıntısı.
import { $, ALARM_TURLERI, dugme, kanitOgesi, mesajYaz, ogeYap, olayTablosu, satirYap, seviyeEtiketi, sureYaz, turEtiketi, TUR_RENK, yasYaz, zamanYaz } from "./ortak.js";
import { api } from "./api.js";
import { durumDinle, durumuYenile } from "./durum.js";
import { vakayaEkle } from "./vaka_sec.js";

let ben = null;

export function kur(kim) {
  ben = kim;
  $("#filtre").tur.append(...ALARM_TURLERI.map((t) => new Option(t, t)));
  $("#filtre").addEventListener("submit", (o) => { o.preventDefault(); ac(); });
  $("#filtre").addEventListener("change", () => ac());
  durumDinle(ozetYaz);
}

function ozetYaz(d) {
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
}

// Ekran açıkken listeyi yenilerken açılmış ayrıntılar kapanmasın: alarm numarası -> ayrıntı satırı.
const acikAyrintilar = new Map();
// Bu oturumda görülen en büyük alarm numarası: daha yenisi gelince satır kısa süre vurgulanır.
let gorulenSon = null;

export async function ac() {
  const form = new FormData($("#filtre"));
  const sorgu = new URLSearchParams({ limit: "200" });
  for (const [ad, deger] of form) if (String(deger).trim()) sorgu.set(ad, String(deger).trim());

  let liste;
  try { liste = await api(`/api/alarmlar?${sorgu}`); } catch (h) { hataYaz(h); return; }
  $("#alarm-bos").classList.toggle("gizli", liste.length > 0);
  $("#alarm-sira").classList.toggle("gizli", sorgu.get("durum") !== "yeni");

  const satirlar = [];
  for (const a of liste) {
    const tr = alarmSatiri(a);
    if (gorulenSon !== null && a.id > gorulenSon) tr.classList.add("yeni-satir");
    satirlar.push(tr);
    if (acikAyrintilar.has(a.id)) satirlar.push(acikAyrintilar.get(a.id));
  }
  $("#alarm-tablo").replaceChildren(...satirlar);
  gorulenSon = Math.max(gorulenSon ?? 0, ...liste.map((a) => a.id));
}

export const yenile = ac;

function hataYaz(h) {
  mesajYaz($("#alarm-mesaj"), h ? "hata" : "", h ? h.message : "");
}

/** Alarmın kimi/neyi ilgilendirdiği: hesap varsa hesap (uygulama/kullanıcı), altında IP. */
function varlikOgesi(a) {
  const kap = ogeYap("div");
  const hesap = a.varliklar && a.varliklar.hesap;
  if (Array.isArray(hesap)) kap.append(ogeYap("div", "varlik-hesap", hesap.join("/")));
  if (a.ip && a.ip !== "-") kap.append(ogeYap("div", "ip", a.ip));
  if (!kap.childNodes.length) kap.append("–");
  return kap;
}

/** Yeni vaka için başlık önerisi: tür ve ilgili hesap ya da IP (saldırganın yazdığı metin başlığa girmez). */
function vakaBasligi(a) {
  const hesap = a.varliklar && a.varliklar.hesap;
  return `${a.tur}: ${Array.isArray(hesap) ? hesap.join("/") : a.ip}`;
}

function alarmSatiri(a) {
  const tur = ogeYap("div");
  tur.append(turEtiketi(a.tur), ogeYap("div", "metin-acik", a.aciklama));
  const kanit = kanitOgesi(a.kanit);
  tur.append(kanit || ogeYap("span", "kanit-yok", "kanıt yok"));

  const yas = ogeYap("span", "zaman", yasYaz(a.zaman));
  yas.title = zamanYaz(a.zaman);

  const islem = ogeYap("div", "islemler");
  // İşlemden sonra liste yeniden okunur: 409 (başkası üstlenmiş) durumunda da güncel sahibi görünür.
  const istek = (metin, yol, govde = {}) => dugme(metin, async () => {
    try {
      await api(`/api/alarmlar/${encodeURIComponent(a.id)}/${yol}`, { metot: "POST", govde });
      hataYaz(null);
    } catch (h) { hataYaz(h); }
    await Promise.all([ac(), durumuYenile()]);
  });
  if (a.durum === "yeni" && !a.ustlenen && !a.vaka) islem.append(istek("Üstlen", "ustlen"));
  if (a.ustlenen && (a.ustlenen === ben.ad || ben.rol === "yonetici")) islem.append(istek("Bırak", "birak"));
  if (a.vaka) {
    const bag = ogeYap("a", "dugme-bag", `Vaka #${a.vaka}`);
    bag.href = `#vakalar/${a.vaka}`;
    islem.append(bag);
  } else {
    islem.append(dugme("Vakaya ekle", () => vakayaEkle([a.id], vakaBasligi(a))));
  }
  islem.append(dugme(acikAyrintilar.has(a.id) ? "Kapat" : "Ayrıntı", (b) => ayrintiAcKapa(a.id, b)));
  islem.append(istek(a.durum === "yeni" ? "İncelendi yap" : "Yeniye al", "durum",
    { durum: a.durum === "yeni" ? "incelendi" : "yeni" }));

  return satirYap([
    ["Seviye", seviyeEtiketi(a.seviye)],
    ["", tur],
    ["Varlık", varlikOgesi(a)],
    ["Yaş", yas],
    ["Üstlenen", a.ustlenen || "–", a.ustlenen === ben.ad ? "bende" : ""],
    ["", islem],
  ], a.durum === "incelendi" ? "incelendi" : "");
}

/** Alarm ayrıntısı (8.7): kural, dayanak olaylar, aynı hesabın ve aynı IP'nin kayıtları. */
async function ayrintiAcKapa(id, b) {
  if (acikAyrintilar.has(id)) {
    acikAyrintilar.get(id).remove();
    acikAyrintilar.delete(id);
    b.textContent = "Ayrıntı";
    return;
  }
  let r;
  try { r = await api(`/api/alarmlar/${encodeURIComponent(id)}`); } catch (h) { hataYaz(h); return; }
  const a = r.alarm;
  const hucre = ogeYap("td");
  hucre.colSpan = 6;
  const ust = ogeYap("div", "ayrinti-ust");
  ust.append(
    ogeYap("span", "soluk", `alarm #${a.id}`),
    ogeYap("span", "soluk", zamanYaz(a.zaman)),
    ogeYap("span", "soluk", `kural: ${a.kural || "-"}`),
    ogeYap("span", "soluk", `teknik: ${a.teknik || "-"}`),
    ogeYap("span", "soluk", `kayıt sürümü ${a.surum}`),
  );
  hucre.append(ust);
  hucre.append(ogeYap("h4", "", r.ham_depo === "acik"
    ? `Dayanak olaylar: ${r.dayanak.length} gösteriliyor, toplam ${a.dayanak_toplam} (ilki alarmı tetikleyen)`
    : `Dayanak olaylar: ham depo ${r.ham_depo === "acilamadi" ? "açılamadı" : r.ham_depo}`));
  if (r.dayanak.length) hucre.append(olayTablosu(r.dayanak));
  if (r.ayni_hesap.length) {
    hucre.append(ogeYap("h4", "", "Aynı hesabın kayıtları (alarmdan 60 dk önce - 5 dk sonra)"), olayTablosu(r.ayni_hesap));
  }
  if (r.ayni_ip_iliskili_olabilir.length) {
    hucre.append(ogeYap("h4", "", "Aynı IP — ilişkili olabilir (paylaşılan IP farklı kişiler olabilir)"),
      olayTablosu(r.ayni_ip_iliskili_olabilir));
  }
  const satir = ogeYap("tr", "ayrinti-satiri");
  satir.append(hucre);
  acikAyrintilar.set(id, satir);
  b.closest("tr")?.after(satir);
  b.textContent = "Kapat";
}
