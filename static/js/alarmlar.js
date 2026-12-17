// Alarmlar ekranı: özet kartları, alarm listesi ve alarm ayrıntısı.
import { $, ogeYap, olayTablosu, kanitOgesi, seviyeEtiketi, sureYaz, turEtiketi, TUR_RENK, zamanYaz } from "./ortak.js";
import { api } from "./api.js";
import { durumDinle, durumuYenile } from "./durum.js";

export function kur() {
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

export async function ac() {
  const form = new FormData($("#filtre"));
  const sorgu = new URLSearchParams();
  for (const [ad, deger] of form) if (String(deger).trim()) sorgu.set(ad, String(deger).trim());
  sorgu.set("limit", "200");

  let liste;
  try { liste = await api(`/api/alarmlar?${sorgu}`); } catch (h) { return; }

  const govde = $("#alarm-tablo");
  govde.replaceChildren();
  $("#alarm-bos").classList.toggle("gizli", liste.length > 0);

  for (const a of liste) {
    const tr = ogeYap("tr", a.durum === "incelendi" ? "incelendi" : "");
    const turHucre = ogeYap("td");
    turHucre.append(turEtiketi(a.tur));
    const durumHucre = ogeYap("td");
    const dugme = ogeYap("button", "kucuk", a.durum === "yeni" ? "İncelendi yap" : "Yeniye al");
    dugme.type = "button";
    dugme.addEventListener("click", async () => {
      dugme.disabled = true;
      try {
        await api(`/api/alarmlar/${encodeURIComponent(a.id)}/durum`, {
          metot: "POST",
          govde: { durum: a.durum === "yeni" ? "incelendi" : "yeni" },
        });
      } finally {
        ac();
        durumuYenile();
      }
    });
    durumHucre.append(dugme);
    // Ayrıntı (8.7): kural, kanıt ve dayanak olaylar satırın altında açılır.
    const ayrintiDugme = ogeYap("button", "kucuk", "Ayrıntı");
    ayrintiDugme.type = "button";
    ayrintiDugme.addEventListener("click", () => alarmAyrintisiAcKapa(a.id, tr, ayrintiDugme));
    durumHucre.append(ayrintiDugme);
    // Kalıcı kanıt (zincir dışı tablo). Kanıt tablosundan önce yazılmış ya da kanıtsız alarmda "kanıt yok".
    const aciklamaHucre = ogeYap("td", "metin-acik", a.aciklama);
    const kanit = kanitOgesi(a.kanit);
    aciklamaHucre.append(kanit || ogeYap("span", "kanit-yok", "kanıt yok"));
    tr.append(
      ogeYap("td", "zaman", zamanYaz(a.zaman)),
      turHucre,
      ogeYap("td", "ip", a.ip),
      aciklamaHucre,
      durumHucre,
    );
    govde.append(tr);
  }
}

async function alarmAyrintisiAcKapa(id, tr, dugme) {
  const acik = tr.nextElementSibling;
  if (acik && acik.classList.contains("ayrinti-satiri")) {
    acik.remove();
    dugme.textContent = "Ayrıntı";
    return;
  }
  let r;
  try { r = await api(`/api/alarmlar/${encodeURIComponent(id)}`); } catch (h) { return; }
  const satir = ogeYap("tr", "ayrinti-satiri");
  const hucre = ogeYap("td");
  hucre.colSpan = 5;
  const a = r.alarm;
  const ust = ogeYap("div", "ayrinti-ust");
  ust.append(
    seviyeEtiketi(a.seviye),
    ogeYap("span", "soluk", `kural: ${a.kural || "-"}`),
    ogeYap("span", "soluk", `teknik: ${a.teknik || "-"}`),
    ogeYap("span", "soluk", `kayıt sürümü ${a.surum}`),
  );
  hucre.append(ust);
  const dayanakBaslik = r.ham_depo === "acik"
    ? `Dayanak olaylar: ${r.dayanak.length} gösteriliyor, toplam ${a.dayanak_toplam} (ilki alarmı tetikleyen)`
    : `Dayanak olaylar: ham depo ${r.ham_depo}`;
  hucre.append(ogeYap("h4", "", dayanakBaslik));
  if (r.dayanak.length) hucre.append(olayTablosu(r.dayanak));
  if (r.ayni_hesap.length) {
    hucre.append(ogeYap("h4", "", "Aynı hesabın kayıtları (alarmdan 60 dk önce - 5 dk sonra)"));
    hucre.append(olayTablosu(r.ayni_hesap));
  }
  if (r.ayni_ip_iliskili_olabilir.length) {
    hucre.append(ogeYap("h4", "", "Aynı IP — ilişkili olabilir (paylaşılan IP farklı kişiler olabilir)"));
    hucre.append(olayTablosu(r.ayni_ip_iliskili_olabilir));
  }
  satir.append(hucre);
  tr.after(satir);
  dugme.textContent = "Kapat";
}
