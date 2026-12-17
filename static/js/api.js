/** API isteği. Değiştiren isteklerde CSRF koruması için özel başlık gönderilir. */
export async function api(yol, secenekler = {}) {
  const basliklar = { "Accept": "application/json" };
  if (secenekler.govde !== undefined) basliklar["Content-Type"] = "application/json";
  if (secenekler.metot && secenekler.metot !== "GET") basliklar["X-Guard-Istegi"] = "1";
  const cevap = await fetch(yol, {
    method: secenekler.metot || "GET",
    headers: basliklar,
    body: secenekler.govde !== undefined ? JSON.stringify(secenekler.govde) : undefined,
  });
  if (cevap.status === 401) {
    // Oturum bitmiş ya da hiç yok: giriş sayfasına.
    location.href = "/giris";
    throw Object.assign(new Error("Giriş gerekli."), { hatalar: ["Giriş gerekli."] });
  }
  let veri = null;
  try { veri = await cevap.json(); } catch (_) { /* JSON olmayan cevap */ }
  if (!cevap.ok) {
    const hatalar = (veri && veri.hatalar) || [`İstek başarısız (${cevap.status})`];
    throw Object.assign(new Error(hatalar.join(" ")), { hatalar });
  }
  return veri;
}
