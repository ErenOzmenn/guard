// Zincirler ekranı (Faz 5.3).
import { $, dugme, ogeYap, turEtiketi, zamanYaz } from "./ortak.js";
import { api } from "./api.js";
import { vakayaEkle } from "./vaka_sec.js";

const ASAMALAR = [
  ["kesif", "keşif"],
  ["ilk_erisim", "ilk erişim"],
  ["kimlik_erisimi", "kimlik bilgisi erişimi"],
  ["etki", "etki"],
];

export async function ac() {
  let r;
  try { r = await api("/api/zincirler"); } catch (h) {
    $("#zincir-ozet").textContent = h.message;
    return;
  }
  $("#zincir-bosluk").textContent = String(r.bosluk_dk);
  const okunamayan = r.okunamayan ? `, zamanı okunamayan ${r.okunamayan} kayıt atlandı` : "";
  $("#zincir-ozet").textContent =
    `Son ${r.degerlendirilen} alarm değerlendirildi (sınır ${r.sinir})${okunamayan}; ${r.zincirler.length} zincir.`;
  const liste = $("#zincir-liste");
  liste.replaceChildren();
  $("#zincir-bos").classList.toggle("gizli", r.zincirler.length > 0);

  for (const z of r.zincirler) {
    const kart = ogeYap("article", "zincir");
    const baslik = ogeYap("div", "zincir-baslik");
    baslik.append(
      ogeYap("span", "zincir-kaynak", z.hesaplar.length ? z.hesaplar.join(", ") : z.kaynak),
      ogeYap("span", "soluk", `${zamanYaz(z.baslangic)} → ${zamanYaz(z.bitis)}`),
      ogeYap("span", "soluk", `${z.alarm_sayisi} alarm`),
    );
    // Hesap üzerinden bağlanan zincirde hangi IP'lerin birleştiği (IP'ler: alarmların ve denemelerin geldiği).
    if (z.hesaplar.length && z.kaynaklar.length) {
      const kalan = z.kaynak_sayisi - z.kaynaklar.length;
      const ipler = `${z.kaynak_sayisi} IP: ${z.kaynaklar.join(", ")}${kalan > 0 ? ` (+${kalan})` : ""}`;
      kart.append(ogeYap("div", "zincir-ipler", ipler));
    }
    if (z.ilerleyen) {
      const rozet = ogeYap("span", "ilerleyen", "ilerleyen");
      rozet.title = "Aşamalar keşiften etkiye doğru sırayla görüldü";
      baslik.append(rozet);
    }
    // Vaka önerisi (8.18): zincirin henüz vakada olmayan alarmları; vakadakiler bağlantıyla.
    const idler = z.adimlar.map((a) => a.id).filter((id) => id !== null && id !== undefined);
    const bosta = idler.filter((id) => !r.alarm_vakalari[id]);
    for (const v of new Set(idler.map((id) => r.alarm_vakalari[id]).filter(Boolean))) {
      const bag = ogeYap("a", "dugme-bag", `Vaka #${v}`);
      bag.href = `#vakalar/${v}`;
      baslik.append(bag);
    }
    if (bosta.length) {
      baslik.append(dugme(`Vakaya ekle (${bosta.length} alarm)`, () => vakayaEkle(bosta, `Saldırı zinciri: ${z.hesaplar[0] || z.kaynak}`)));
    }
    const serit = ogeYap("div", "asama-serit");
    const gorulen = new Set(z.asamalar);
    ASAMALAR.forEach(([kod, ad], i) => {
      serit.append(ogeYap("div", gorulen.has(kod) ? "asama gorulen" : "asama", `${i + 1}. ${ad}`));
    });
    const adimlar = ogeYap("ol", "adimlar");
    for (const a of z.adimlar) {
      const li = ogeYap("li");
      li.append(
        ogeYap("span", "zaman", zamanYaz(a.zaman)),
        turEtiketi(a.tur),
        Object.assign(ogeYap("span", "adim-asama", a.asama_adi), { title: `MITRE ATT&CK (yaklaşık): ${a.attack_taktigi}` }),
      );
      if (z.kaynak_sayisi > 1) li.append(ogeYap("span", "ip", a.ip));
      if (z.hesaplar.length > 1 && a.hesap) li.append(ogeYap("span", "soluk", a.hesap));
      if (a.id !== null && a.id !== undefined) li.append(ogeYap("span", "soluk", `#${a.id}`));
      adimlar.append(li);
    }
    if (z.atlanan_adim > 0) adimlar.append(ogeYap("li", "soluk", `… ${z.atlanan_adim} adım daha`));
    kart.prepend(baslik);
    kart.append(serit, adimlar);
    liste.append(kart);
  }
}

export const yenile = ac;

export function kur() {
  $("#zincir-yenile").addEventListener("click", () => ac());
}
