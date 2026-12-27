// Kaynaklar ekranı: izlenen kaynaklar, kaynak sağlığı ve denetim kaydının durumu.
import { $, durumYaz, mesajYaz, ogeYap, satirYap, zamanYaz } from "./ortak.js";
import { api } from "./api.js";
import { durumDinle, durumuYenile } from "./durum.js";

export function kur() {
  $("#denetim-dogrula").addEventListener("click", denetimiTetikle);
  durumDinle(kaynaklariYaz);
  setInterval(() => { if ($("#kaynaklar").classList.contains("etkin")) { denetimiYenile(); depoyuYenile(); } }, 60000);
}

export function ac() {
  durumuYenile();
  denetimiYenile();
  depoyuYenile();
}

/** Ham depo (8.19): ayarlanan saklama ile gerçekte tutulan gün ayrı gösterilir; kota erken sildiyse fark buradadır. */
async function depoyuYenile() {
  let r;
  try { r = await api("/api/ham-depo"); } catch (h) { r = { durum: "okunamadi", hata: h.message }; }
  const durum = {
    acik: ["✓ açık", "iyi"],
    acilamadi: ["✕ açılamadı", "kotu"],
    kapali: ["– kapalı: dayanak olaylar ve olay araması çalışmaz", "kapali"],
  }[r.durum] || ["✕ okunamadı", "kotu"];
  durumYaz($("#depo-durum"), $("#depo-hata"), durum[0], durum[1], r.hata);
  const d = r.depo;
  $("#depo-kayit").textContent = d ? d.kayit.toLocaleString("tr-TR") : "–";
  $("#depo-boyut").textContent = d
    ? `${(d.boyut_bayt / 1048576).toLocaleString("tr-TR", { maximumFractionDigits: 1 })} MB (kota ${r.kota_mb} MB)` : "–";
  $("#depo-eski").textContent = d && d.en_eski ? zamanYaz(d.en_eski) : "–";
  $("#depo-gun").textContent = d ? `${d.kalan_gun} gün (ayar: en çok ${r.saklama_gun} gün)` : "–";
}

function kaynaklariYaz(d) {
  mesajYaz($("#kay-bekleyen"), "uyari", (d.kaynaklar.yeniden_baslatma || []).join(" "));
  mesajYaz($("#kay-yazilamayan"), "hata", yazilamayanMetni(d.kayit));
  kaynakYaz("#kay-log-durum", "#kay-log", d.kaynaklar.log_durumu, d.kaynaklar.log_yolu);
  kaynakYaz("#kay-db-durum", "#kay-db", d.kaynaklar.site_db_durumu, d.kaynaklar.site_db || "(ayarlanmadı)");
  // Kuyruk taşmasıyla atılan Telegram mesajları da görünür (7.10).
  kaynakYaz("#kay-tg-durum", null,
    d.kaynaklar.telegram_durumu + (d.telegram_dusen ? ` · kuyruk taştı: ${d.telegram_dusen} mesaj atıldı` : ""), "");

  saglikYaz(d.kaynak_sagligi || []);

  // Beyaz liste: hangi kural kaç satırı dedektörlerden geçirmeden atladı (görünürlük).
  const beyaz = Object.entries(d.beyaz_liste || {});
  const toplam = beyaz.reduce((t, [, n]) => t + n, 0);
  $("#beyaz-durum").textContent = beyaz.length ? `${toplam} satır atlandı` : "eşleşme yok";
  $("#beyaz-ayrinti").textContent = beyaz.map(([kural, n]) => `${kural}: ${n}`).join(" · ");
}

/** Yazılamayan kayıtlar (8F.1): alarm bekliyorsa okuma durmuştur, yalnızca ham olay bekliyorsa tespit sürer. */
function yazilamayanMetni(k) {
  if (!k || !k.son_hata) return "";
  const sonuc = k.alarm
    ? `${k.alarm} alarm kaydedilemedi; yazılana kadar kaynaklardan okuma durdu.`
    : `Ham olay deposuna yazılamıyor; tespit sürüyor, ${k.olay} olay bellekte bekliyor.`;
  return `${sonuc} Bekleme: ${k.bekleme_sn} sn. Son hata: ${k.son_hata}`;
}

/** Kaynak sağlığı tablosu (8.13). Bütün değerler textContent ile (kaynak adı ayardan gelir). */
function saglikYaz(kaynaklar) {
  const govde = $("#saglik-satirlari");
  govde.replaceChildren();
  if (!kaynaklar.length) {
    const tr = ogeYap("tr");
    const td = ogeYap("td", "bos", "Henüz kaynak yok.");
    td.colSpan = 7;
    tr.append(td);
    govde.append(tr);
    return;
  }
  // Simge + metin: sessiz (olay gelmiyor) ile okunamıyor (dosyaya erişilemiyor) yalnızca renkle ayrılmasın.
  const gorunum = { "sağlıklı": ["✓", "iyi"], "sessiz": ["◔", "uyari"], "okunamıyor": ["✕", "kotu"] };
  for (const k of kaynaklar) {
    const [simge, sinif] = gorunum[k.durum] || ["?", "kapali"];
    const hata = k.son_hata ? `${k.son_hata} (${k.son_hata_zamani})` : "–";
    govde.append(satirYap([
      ["Kaynak", k.ad],
      ["Durum", `${simge} ${k.durum}`, `durum ${sinif}`],
      ["Son hata", hata],
      ["Son olay", k.son_olay || "henüz yok"],
      ["Son başarılı okuma", k.son_okuma || "henüz yok"],
      ["Olay/dk", (k.olay_sn * 60).toFixed(1)],
      ["Ayrıştırma hatası", k.ayristirma_hatasi],
    ]));
  }
}

function kaynakYaz(durumSecici, yolSecici, durum, yol) {
  const e = $(durumSecici);
  durum = durum || "–";
  e.textContent = durum;
  const iyi = durum.startsWith("izleniyor") || durum.startsWith("çalışıyor");
  e.className = "durum " + (durum.startsWith("hata") ? "kotu" : iyi ? "iyi" : "kapali");
  if (yolSecici) $(yolSecici).textContent = yol;
}

// Denetim durumu sunucudaki tek arka plan doğrulamasının önbelleğinden okunur (istek doğrulama
// çalıştırmaz). Zincir ve çapa AYRI gösterilir: çapa yoksa sondan silme denetlenemez, "sağlam" denmez.
async function denetimiYenile() {
  const zDurum = $("#denetim-durum"), zAyrinti = $("#denetim-ayrinti");
  const cDurum = $("#capa-durum"), cAyrinti = $("#capa-ayrinti");
  const zaman = $("#denetim-zaman");
  try {
    const r = await api("/api/denetim");
    const s = r.sonuc;
    if (!s) {
      durumYaz(zDurum, zAyrinti, "doğrulanıyor…", "kapali", "");
      durumYaz(cDurum, cAyrinti, "doğrulanıyor…", "kapali", "");
      zaman.textContent = "";
      return;
    }
    const z = s.zincir;
    if (z.durum === "saglam" && z.kayit_sayisi === 0) {
      // CLI ile aynı: boş zincirde "sağlam" bir şey kanıtlamaz.
      durumYaz(zDurum, zAyrinti, "sağlam ama boş (0 kayıt)", "kapali", "doğrulanacak alarm yok");
    } else if (z.durum === "saglam") {
      durumYaz(zDurum, zAyrinti, `sağlam (${z.kayit_sayisi} kayıt)`, "iyi",
        z.son_hash ? `son hash ${z.son_hash.slice(0, 16)}…` : "");
      zAyrinti.title = z.son_hash || "";
    } else if (z.durum === "bozuk") {
      durumYaz(zDurum, zAyrinti, `BOZUK: kayıt #${z.ilk_bozuk_id}`, "kotu", z.neden);
    } else {
      durumYaz(zDurum, zAyrinti, "doğrulanamadı", "kotu", z.neden);
    }
    const e = s.eylem;
    const eylemMetni = {
      saglam: [`sağlam (${e.kayit_sayisi} kayıt)`, e.kayit_sayisi ? "iyi" : "kapali"],
      bozuk: [`BOZUK: kayıt #${e.ilk_bozuk_id}`, "kotu"],
    }[e.durum] || ["doğrulanamadı", "kotu"];
    durumYaz($("#eylem-durum"), $("#eylem-ayrinti"), eylemMetni[0], eylemMetni[1], e.neden);
    const c = s.capa;
    const capaMetni = {
      saglam: [`sağlam (${c.capa_sayisi} çapa)`, "iyi"],
      bozuk: ["BOZUK", "kotu"],
      yok: ["yok: sondan silme denetlenemiyor", "uyari"],
      hata: ["okunamadı", "kotu"],
    }[c.durum] || [c.durum, "kotu"];
    durumYaz(cDurum, cAyrinti, capaMetni[0], capaMetni[1], c.sorun || c.dosya);
    const ne = new Date(s.zaman);
    zaman.textContent = `${isNaN(ne) ? s.zaman : ne.toLocaleString("tr-TR")} (${s.sure_ms} ms)` +
      (r.dogrulaniyor ? " · yeniden doğrulanıyor…" : "");
  } catch (h) {
    durumYaz(zDurum, zAyrinti, "okunamadı", "kotu", h.message);
  }
}

// "Şimdi doğrula": sunucudaki doğrulamayı tetikler (zaten sürüyorsa yok sayılır), sonra sonucu okur.
async function denetimiTetikle() {
  const dugme = $("#denetim-dogrula");
  dugme.disabled = true;
  try {
    await api("/api/denetim/dogrula", { metot: "POST", govde: {} });
    for (let i = 0; i < 50; i++) {
      await new Promise((t) => setTimeout(t, 200));
      const r = await api("/api/denetim");
      if (!r.dogrulaniyor) break;
    }
  } catch (_) {
    // Hata durumu denetimiYenile'de gösterilir.
  } finally {
    dugme.disabled = false;
    denetimiYenile();
  }
}
