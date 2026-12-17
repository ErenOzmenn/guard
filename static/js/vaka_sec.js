// "Vakaya ekle" penceresi (8.18): alarm kuyruğundan ve zincir ekranından açılır.
import { $, mesajYaz } from "./ortak.js";
import { api } from "./api.js";

let secilen = [];

export function kur() {
  $("#vaka-sec-formu").addEventListener("submit", gonder);
  $("#vaka-sec-formu").vaka.addEventListener("change", baslikGoster);
  $("#vaka-sec-iptal").addEventListener("click", () => $("#vaka-sec").close());
}

/** Alarmları yeni ya da açık bir vakaya eklemek için pencereyi açar; sonunda o vakanın ekranına gider. */
export async function vakayaEkle(alarmIdler, baslikOnerisi) {
  secilen = alarmIdler;
  const form = $("#vaka-sec-formu");
  mesajYaz($("#vaka-sec-mesaj"), "", "");
  $("#vaka-sec-ozet").textContent = `${alarmIdler.length} alarm: ${alarmIdler.map((i) => `#${i}`).join(", ")}`;
  form.baslik.value = baslikOnerisi.slice(0, 200);
  form.vaka.replaceChildren(new Option("Yeni vaka aç", ""));
  baslikGoster();
  $("#vaka-sec").showModal();
  try {
    const acik = await api("/api/vakalar");
    form.vaka.append(...acik.map((v) => new Option(`#${v.id} ${v.baslik}`, v.id)));
  } catch (h) { mesajYaz($("#vaka-sec-mesaj"), "hata", h.message); }
}

function baslikGoster() {
  const form = $("#vaka-sec-formu");
  $("#vaka-sec-baslik").classList.toggle("gizli", form.vaka.value !== "");
  form.baslik.required = form.vaka.value === "";
}

async function gonder(olay) {
  olay.preventDefault();
  const form = $("#vaka-sec-formu");
  const dugme = olay.submitter;
  if (dugme) dugme.disabled = true;
  try {
    let id = form.vaka.value;
    if (id) await api(`/api/vakalar/${encodeURIComponent(id)}/alarmlar`, { metot: "POST", govde: { alarmlar: secilen } });
    else id = (await api("/api/vakalar", { metot: "POST", govde: { baslik: form.baslik.value, alarmlar: secilen } })).id;
    $("#vaka-sec").close();
    location.hash = `#vakalar/${id}`;
  } catch (h) {
    mesajYaz($("#vaka-sec-mesaj"), "hata", h.message);
  } finally {
    if (dugme) dugme.disabled = false;
  }
}
