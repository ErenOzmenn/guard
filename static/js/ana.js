// Panelin giriş noktası: ekranları kurar, adresteki # ile ekran seçer, canlı akışa bağlanır.
import { $ } from "./ortak.js";
import { api } from "./api.js";
import { durumDinle, durumuYenile } from "./durum.js";
import { canliBaglan } from "./canli.js";
import * as alarmlar from "./alarmlar.js";
import * as vakaSec from "./vaka_sec.js";
import * as vakalar from "./vakalar.js";
import * as zincirler from "./zincirler.js";
import * as olaylar from "./olaylar.js";
import * as kaynaklar from "./kaynaklar.js";
import * as ayarlar from "./ayarlar.js";
import * as hesabim from "./hesabim.js";

// Her ekran modülü kur() (bir kez) ve ac(parametre) (her açılışta) verir. Bölümün id'si ekranın adıdır.
const EKRANLAR = { alarmlar, vakalar, zincirler, olaylar, kaynaklar, ayarlar, hesabim };

let ben = null;
let etkinEkran = "alarmlar";

/** "#vakalar/12" -> ekran "vakalar", parametre "12". Bilinmeyen ya da role kapalı ekran: alarmlar. */
function ekraniAc() {
  let [ad, parametre] = location.hash.slice(1).split("/");
  if (!Object.hasOwn(EKRANLAR, ad) || (ad === "ayarlar" && ben.rol !== "yonetici")) {
    [ad, parametre] = ["alarmlar", undefined];
  }
  document.querySelectorAll(".menu a, #ben").forEach((a) => {
    const etkin = a.getAttribute("href") === `#${ad}`;
    a.classList.toggle("etkin", etkin);
    if (etkin) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current");
  });
  if (!document.getElementById(ad).classList.contains("etkin")) window.scrollTo(0, 0);
  document.querySelectorAll(".bolum").forEach((b) => b.classList.toggle("etkin", b.id === ad));
  etkinEkran = ad;
  EKRANLAR[ad].ac(parametre);
}

/** Başka bir kullanıcı da bir şey değiştirmiş olabilir: yeni eylem kaydı görülünce açık ekran yenilenir. */
let sonEylem = null;
function degisiklikVarsaYenile(d) {
  if (sonEylem !== null && d.son_eylem !== sonEylem) EKRANLAR[etkinEkran].yenile?.();
  sonEylem = d.son_eylem;
}

async function cikisYap() {
  try { await api("/api/cikis", { metot: "POST", govde: {} }); } catch (_) { /* yine de çık */ }
  location.href = "/giris";
}

async function basla() {
  ben = await api("/api/ben");
  $("#ben").textContent = `${ben.ad} (${ben.rol})`;
  // Yalnızca çalışmayacak bölümleri gizler: yetki denetimi SUNUCUDADIR.
  document.querySelectorAll(".yalniz-yonetici").forEach((e) => e.classList.toggle("gizli", ben.rol !== "yonetici"));
  $("#cikis").addEventListener("click", cikisYap);
  for (const e of Object.values(EKRANLAR)) e.kur(ben);
  vakaSec.kur();
  window.addEventListener("hashchange", ekraniAc);
  durumDinle(degisiklikVarsaYenile);
  ekraniAc();
  durumuYenile();
  setInterval(durumuYenile, 5000);
  canliBaglan(() => {
    durumuYenile();
    if (etkinEkran === "alarmlar") alarmlar.yenile();
  });
}

basla();
