"use strict";

document.addEventListener("DOMContentLoaded", () => {
  const form = document.getElementById("giris-formu");
  const mesaj = document.getElementById("giris-mesaj");
  const dugme = form.querySelector("button");

  form.addEventListener("submit", async (olay) => {
    olay.preventDefault();
    mesaj.textContent = "";
    dugme.disabled = true;
    try {
      const cevap = await fetch("/api/giris", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Guard-Istegi": "1" },
        body: JSON.stringify({
          kullanici: document.getElementById("kullanici").value,
          sifre: document.getElementById("sifre").value,
        }),
      });
      if (cevap.ok) {
        location.href = "/";
        return;
      }
      let veri = null;
      try { veri = await cevap.json(); } catch (_) { /* yok */ }
      mesaj.textContent = (veri && veri.hatalar && veri.hatalar.join(" ")) || "Giriş başarısız.";
      document.getElementById("sifre").select();
    } catch (_) {
      mesaj.textContent = "Sunucuya ulaşılamadı.";
    } finally {
      dugme.disabled = false;
    }
  });
});
