// Hesabım ekranı: kişinin kendi şifresi.
import { $, mesajYaz } from "./ortak.js";
import { api } from "./api.js";

export function kur() {
  $("#sifre-formu").addEventListener("submit", sifreDegistir);
}

export function ac() {}

async function sifreDegistir(olay) {
  olay.preventDefault();
  const form = olay.target;
  const mesaj = $("#sifre-mesaj");
  const v = Object.fromEntries(new FormData(form));
  if (v.yeni !== v.tekrar) {
    mesajYaz(mesaj, "hata", "Yeni şifreler aynı değil.");
    return;
  }
  try {
    const r = await api("/api/sifre", { metot: "POST", govde: { eski: v.eski, yeni: v.yeni } });
    form.reset();
    mesajYaz(mesaj, "basari", `Şifre değiştirildi. Diğer oturumların kapatıldı.${r.uyari ? ` ${r.uyari}` : ""}`);
  } catch (h) {
    mesajYaz(mesaj, "hata", h.message);
  }
}
