// Canlı alarm akışı (Server-Sent Events).
import { $ } from "./ortak.js";
import { durumuYenile } from "./durum.js";

/** Akışa bağlanır; her alarmda `alarmGelince(alarm)` çağrılır. */
export function canliBaglan(alarmGelince) {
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
    alarmGelince(a);
  });
}
