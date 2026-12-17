// /api/durum tek yerden sorulur; ilgilenen ekranlar sonucu dinler.
import { api } from "./api.js";

const dinleyiciler = [];

export function durumDinle(f) {
  dinleyiciler.push(f);
}

export async function durumuYenile() {
  let d;
  try { d = await api("/api/durum"); } catch (_) { return; }
  for (const f of dinleyiciler) f(d);
}
