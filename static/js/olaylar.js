// Olaylar ekranı (8.19b): ham depoda filtreli arama. Serbest sorgu yok; sunucu yalnızca bu filtreleri kabul eder.
import { $, mesajYaz, olayTablosu } from "./ortak.js";
import { api } from "./api.js";

// Arka arkaya aramalarda geç gelen eski cevap yenisinin üstüne yazmasın.
let sonArama = 0;

export function kur() {
  const form = $("#olay-formu");
  form.addEventListener("submit", (o) => { o.preventDefault(); ara(); });
  form.aralik.addEventListener("change", ozelAralikGoster);
  form.addEventListener("reset", () => setTimeout(ozelAralikGoster));
}

export function ac() {
  ozelAralikGoster();
}

function ozelAralikGoster() {
  const form = $("#olay-formu");
  const ozel = form.aralik.value === "ozel";
  for (const e of document.querySelectorAll(".olay-ozel")) e.classList.toggle("gizli", !ozel);
  form.bas.required = form.bitis.required = ozel;
}

/** Formdaki aralık: hazır seçenek "şu andan N saat geriye", özel ise iki yerel zaman. */
function aralik(form) {
  if (form.aralik.value === "ozel") return [new Date(form.bas.value), new Date(form.bitis.value)];
  const simdi = new Date();
  return [new Date(simdi - Number(form.aralik.value) * 3600000), simdi];
}

async function ara() {
  const form = $("#olay-formu");
  const no = ++sonArama;
  const [bas, bitis] = aralik(form);
  if (isNaN(bas) || isNaN(bitis)) { mesajYaz($("#olay-mesaj"), "hata", "Başlangıç ve bitiş zamanını seç."); return; }
  const sorgu = new URLSearchParams({ bas: bas.toISOString(), bitis: bitis.toISOString() });
  for (const ad of ["ip", "uygulama", "kullanici", "eylem", "sonuc"]) {
    const deger = form[ad].value.trim();
    if (deger) sorgu.set(ad, deger);
  }
  mesajYaz($("#olay-mesaj"), "", "Aranıyor…");
  let r;
  try { r = await api(`/api/olaylar?${sorgu}`); } catch (h) {
    if (no !== sonArama) return;
    mesajYaz($("#olay-mesaj"), "hata", h.message);
    $("#olay-sonuc").replaceChildren();
    return;
  }
  if (no !== sonArama) return;
  mesajYaz($("#olay-mesaj"), r.kesildi ? "uyari" : "", r.kesildi
    ? `En yeni ${r.olaylar.length} olay gösteriliyor; daha eskileri var. Aralığı ya da filtreyi daralt.`
    : `${r.olaylar.length} olay.`);
  $("#olay-sonuc").replaceChildren(...(r.olaylar.length ? [olayTablosu(r.olaylar, daralt)] : []));
  // Gelen eylem adları öneri olur (olay sözlüğünü ezbere bilmek gerekmesin).
  const oneriler = $("#olay-eylemleri");
  const bilinen = new Set([...oneriler.children].map((o) => o.value));
  for (const o of r.olaylar) if (!bilinen.has(o.eylem)) { bilinen.add(o.eylem); oneriler.append(new Option(o.eylem, o.eylem)); }
}

/** Sonuçtaki IP ya da kullanıcıya tıklanınca aramayı ona daraltır. */
function daralt(alanlar) {
  const form = $("#olay-formu");
  for (const [ad, deger] of Object.entries(alanlar)) form[ad].value = deger;
  ara();
}
