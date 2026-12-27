// Ayarlar ekranı (yalnızca yönetici).
import { $, ALARM_TURLERI, ogeYap, turEtiketi } from "./ortak.js";
import { api } from "./api.js";
import { durumuYenile } from "./durum.js";
import * as kullanicilar from "./kullanicilar.js";

export function kur() {
  ayarFormunuKur();
  $("#ayar-kaydet").addEventListener("click", ayarlariKaydet);
  $("#ayar-geri").addEventListener("click", () => {
    if (ayarDurumu.son) { formuDoldur(ayarDurumu.son); mesajGoster("", "Değişiklikler geri alındı."); }
  });
  kullanicilar.kur();
}

export function ac() {
  if (!ayarDurumu.yuklendi) ayarlariYukle();
  kullanicilar.ac();
}

// Formdaki her alan: ayarlar.json'daki yolu, etiketi, türü ve açıklaması.
const AYAR_SEMASI = [
  {
    baslik: "Kaynaklar",
    aciklama: "Guard'ın izlediği dosyalar.",
    alanlar: [
      { yol: "kaynaklar.log_yolu", ad: "Erişim logu", tip: "metin", genis: true, yardim: "nginx combined biçiminde log dosyası." },
      { yol: "kaynaklar.site_db", ad: "Site veritabanı", tip: "metin", genis: true, yardim: "Boş bırakılırsa hesap analizi yapılmaz. Salt-okunur açılır." },
      { yol: "kaynaklar.site_db_kontrol_sn", ad: "Veritabanı kontrol aralığı (sn)", tip: "sayi", min: 1, max: 3600 },
    ],
  },
  {
    baslik: "Brute force",
    aciklama: "Aynı IP'den kısa sürede çok sayıda başarısız istek (401/403).",
    alanlar: [
      { yol: "brute_force.aktif", ad: "Açık", tip: "onay" },
      // Sınırlar ve yardım metni kod sabitinden: /api/ayar-sinirlari (sinirlariUygula).
      { yol: "brute_force.esik", ad: "Deneme sayısı", tip: "sayi" },
      { yol: "brute_force.pencere_sn", ad: "Zaman penceresi (sn)", tip: "sayi", min: 1, max: 86400, yardim: "…bu kadar saniye içinde olursa alarm." },
    ],
  },
  {
    baslik: "Injection",
    aciklama: "İstek adresinde saldırı kalıpları (URL kodlaması çözülerek).",
    alanlar: [
      { yol: "injection.sql", ad: "SQL injection kuralları", tip: "onay" },
      { yol: "injection.xss", ad: "XSS kuralları", tip: "onay" },
    ],
  },
  {
    baslik: "Tarama ve keşif",
    aciklama: "Saldırganın saldırı öncesi siteyi yoklaması.",
    alanlar: [
      { yol: "tarama.hassas_yol", ad: "Hassas yol denemeleri", tip: "onay", yardim: "/.env, /.git, /wp-admin, yedek dosyaları (.sql, .bak), ../ ile dizin atlama." },
      { yol: "tarama.saldiri_araci", ad: "Saldırı aracı user-agent'ları", tip: "onay", yardim: "sqlmap, hydra, nikto, nmap, gobuster, nuclei…" },
      { yol: "tarama.cok_404", ad: "Kısa sürede çok sayıda 404", tip: "onay" },
      // Sınırlar ve yardım metni kod sabitinden: /api/ayar-sinirlari (sinirlariUygula).
      { yol: "tarama.esik_404", ad: "404 sayısı", tip: "sayi" },
      { yol: "tarama.pencere_404_sn", ad: "404 penceresi (sn)", tip: "sayi", min: 1, max: 86400 },
      { yol: "tarama.tekrar_sn", ad: "Aynı IP için tekrar alarm aralığı (sn)", tip: "sayi", min: 0, max: 86400, yardim: "Bu süre içinde aynı IP'den aynı türde ikinci alarm verilmez." },
    ],
  },
  {
    baslik: "Dağıtık giriş saldırıları",
    aciklama: "Tek tek IP'lere değil, giriş ucunun toplamına bakar: çok IP'den az sayıda deneme (credential stuffing) ve tek IP'den yavaş ama ısrarlı denemeler.",
    alanlar: [
      { yol: "populasyon.aktif", ad: "Açık", tip: "onay" },
      { yol: "populasyon.pencere_dk", ad: "Pencere (dk)", tip: "sayi", min: 1, max: 1440 },
      { yol: "populasyon.min_basarisiz", ad: "En az başarısız giriş", tip: "sayi", min: 2, max: 100000, yardim: "Pencerede bundan az başarısız giriş varsa alarm yok." },
      { yol: "populasyon.min_ip", ad: "En az farklı IP", tip: "sayi", min: 2, max: 100000, yardim: "Tek IP'den gelen denemeler brute force kuralının işi." },
      { yol: "populasyon.sapma_k", ad: "Baz çizgi sapma katsayısı", tip: "sayi", min: 0, max: 100, adim: 0.1, yardim: "Başarısız giriş sayısı, öğrenilen ortalamanın bu kadar standart sapma üstünde olmalı." },
      { yol: "populasyon.min_yeni_ip_orani", ad: "En az yeni IP oranı (0-1)", tip: "sayi", min: 0, max: 1, adim: 0.05, yardim: "Siteyi önceden gezmemiş IP'lerin oranı. Toplu şifre unutmayı saldırıdan ayırır." },
      { yol: "populasyon.en_fazla_basari_orani", ad: "En fazla başarı oranı (0-1)", tip: "sayi", min: 0, max: 1, adim: 0.05 },
      { yol: "populasyon.yavas_pencere_dk", ad: "Yavaş deneme penceresi (dk)", tip: "sayi", min: 1, max: 1440 },
      { yol: "populasyon.yavas_esik", ad: "Yavaş deneme eşiği (0 = kapalı)", tip: "sayi", min: 0, max: 10000, yardim: "Bir IP bu pencerede bu kadar başarısız deneme yaparsa (en az 10 dk'ya yayılmış) alarm." },
      { yol: "populasyon.tekrar_dk", ad: "Tekrar alarm aralığı (dk)", tip: "sayi", min: 0, max: 1440 },
      { yol: "populasyon.giris_yollari", ad: "Giriş yolları", tip: "liste", genis: true, yardim: "Virgülle ayrılmış; POST istekleri giriş denemesi sayılır. Örn. /api/login, /giris" },
    ],
  },
  {
    baslik: "Oturum ele geçirme",
    aciklama: "Log satırında oturum özeti alanı (\"oturum=...\") gerekir. Aynı oturum kısa sürede farklı kaynaktan kullanılırsa ya da çıkıştan sonra yeniden görülürse alarm.",
    alanlar: [
      { yol: "oturum.aktif", ad: "Açık", tip: "onay" },
      { yol: "oturum.pencere_dk", ad: "Pencere (dk)", tip: "sayi", min: 1, max: 1440 },
      { yol: "oturum.ua_degisimi_gerekli", ad: "Kaynakla birlikte tarayıcı da değişmeli", tip: "onay", yardim: "Açıkken mobil ağ geçişi alarm vermez. Kapatırsan yalnızca IP değişimi yeter (daha hassas, daha çok yanlış alarm)." },
      { yol: "oturum.cikis_yollari", ad: "Çıkış yolları", tip: "liste", genis: true, yardim: "Virgülle ayrılmış. Örn. /cikis, /logout" },
      { yol: "oturum.tekrar_dk", ad: "Tekrar alarm aralığı (dk)", tip: "sayi", min: 0, max: 1440 },
    ],
  },
  {
    baslik: "ID tarama (IDOR)",
    aciklama: "Aynı kaynak (oturum ya da IP) kısa sürede çok sayıda farklı ID isterse ve ya çoğu reddedilirse ya da ID'ler ardışıksa alarm. Ardışıklık kuralı, site açığa sahip olup 200 döndürse bile çalışır.",
    alanlar: [
      { yol: "id_tarama.aktif", ad: "Açık", tip: "onay" },
      { yol: "id_tarama.pencere_sn", ad: "Pencere (sn)", tip: "sayi", min: 10, max: 86400 },
      // Sınırlar kod sabitinden: /api/ayar-sinirlari (sinirlariUygula).
      { yol: "id_tarama.esik_farkli_id", ad: "En az farklı ID", tip: "sayi" },
      { yol: "id_tarama.min_hata_orani", ad: "En az red oranı (0-1)", tip: "sayi", min: 0, max: 1, adim: 0.05, yardim: "401/403/404 oranı." },
      { yol: "id_tarama.min_sirali_oran", ad: "En az ardışık ID oranı (0-1)", tip: "sayi", min: 0, max: 1, adim: 0.05 },
      { yol: "id_tarama.param_adlari", ad: "ID parametreleri", tip: "liste", genis: true, yardim: "Virgülle ayrılmış sorgu parametresi adları. Örn. id, islem_id" },
      { yol: "id_tarama.tekrar_dk", ad: "Tekrar alarm aralığı (dk)", tip: "sayi", min: 0, max: 1440 },
    ],
  },
  {
    baslik: "Hesaba şifre tahmini",
    aciklama: "Bir hesapta çok sayıda yanlış şifreden sonra başarılı giriş. Uygulamanın güvenlik logu ya da site veritabanı gerekir.",
    alanlar: [
      { yol: "hesap_giris.aktif", ad: "Açık", tip: "onay" },
      { yol: "hesap_giris.esik", ad: "Yanlış deneme eşiği", tip: "sayi", min: 2, max: 100 },
      { yol: "hesap_giris.pencere_dk", ad: "Pencere (dk)", tip: "sayi", min: 1, max: 1440 },
      { altBaslik: "Yavaş tahmin (seyrek denemeler, sonra tanınmayan IP'den giriş)" },
      { yol: "hesap_giris.yavas_esik", ad: "Ayrı deneme zamanı eşiği", tip: "sayi", min: 2, max: 20, yardim: "2 dakikadan sık denemeler tek zaman sayılır." },
      { yol: "hesap_giris.yavas_pencere_dk", ad: "Yavaş pencere (dk)", tip: "sayi", min: 0, max: 1440, yardim: "0 = kapalı. Uzatmak açılışta geçmişten öğrenmeyi de uzatır." },
    ],
  },
  {
    baslik: "Beyaz liste",    aciklama: "Eşleşen satırlar hiçbir dedektöre gitmez (alarm üretmez), ama kaç satır atlandığı Kaynaklar ekranında görünür. Geniş kurallar (ör. '/' ya da 'Mozilla') her şeyi körleştirir; user-agent kolayca taklit edilir.",
    alanlar: [
      { yol: "beyaz_liste.ipler", ad: "IP / CIDR", tip: "liste", genis: true, yardim: "Virgülle ayrılmış. Örn. 192.0.2.10, 198.51.100.0/24, 2001:db8::/32" },
      { yol: "beyaz_liste.yol_onekleri", ad: "Yol önekleri", tip: "liste", genis: true, yardim: "Örn. /saglik, /metrics (sorgu hariç, büyük/küçük harf duyarsız)" },
      { yol: "beyaz_liste.user_agentlar", ad: "User-agent içinde geçen", tip: "liste", genis: true, yardim: "En az 3 karakter. Örn. UptimeRobot" },
    ],
  },
  {
    baslik: "Sigma kuralları",
    aciklama: "Sigma (YAML) kurallarının web sunucusu alt kümesi. Kural dizini yalnızca ayarlar.json'dan (sigma.kural_dizini) verilir; kuralları denetlemek için: portfoy-guard --sigma-kontrol DIZIN.",
    alanlar: [
      { yol: "sigma.aktif", ad: "Açık", tip: "onay" },
      { yol: "sigma.tekrar_sn", ad: "Tekrar alarm aralığı (sn)", tip: "sayi", min: 0, max: 86400, yardim: "Aynı kural ve kaynak için bu süre içinde ikinci alarm verilmez." },
    ],
  },
  {
    baslik: "Hesap riski",
    aciklama: "Site veritabanındaki olaylardan kullanıcı başına risk skoru. Etkenlerin puanları toplanır; eşiği geçince alarm.",
    alanlar: [
      { yol: "hesap.aktif", ad: "Açık", tip: "onay" },
      { yol: "hesap.esik", ad: "Alarm eşiği (puan)", tip: "sayi", min: 1, max: 10000 },
      { yol: "hesap.pencere_dk", ad: "Skor penceresi (dk)", tip: "sayi", min: 1, max: 10080, yardim: "Bundan eski etkenler skora sayılmaz." },
      { yol: "hesap.yukselme", ad: "Tekrar alarm için artış (puan)", tip: "sayi", min: 0, max: 10000, yardim: "Alarmdan sonra skor bu kadar artarsa 'risk yükseldi' alarmı." },
      { yol: "hesap.giris_penceresi_dk", ad: "Giriş penceresi (dk)", tip: "sayi", min: 1, max: 10080, yardim: "Başarısız denemeler ve farklı IP'lerden girişler için 'kısa süre'." },
      { yol: "hesap.sifre_sonrasi_dk", ad: "Şifre sonrası süre (dk)", tip: "sayi", min: 1, max: 10080 },
      { yol: "hesap.hacim_carpani", ad: "Olağan dışı hacim çarpanı", tip: "sayi", min: 1, max: 1000, adim: 0.1, yardim: "İşlem, kullanıcının medyan işleminin bu katıysa olağan dışı." },
      { yol: "hesap.min_gecmis", ad: "Kıyas için en az işlem", tip: "sayi", min: 1, max: 1000 },
      { altBaslik: "Etken puanları (0 = kapalı)" },
      { yol: "hesap.puanlar.basarisiz_sonrasi_giris", ad: "Başarısız denemeler sonrası giriş", tip: "sayi", min: 0, max: 1000 },
      { yol: "hesap.puanlar.yeni_ip", ad: "Daha önce görülmemiş IP", tip: "sayi", min: 0, max: 1000 },
      { yol: "hesap.puanlar.eszamanli_ip", ad: "Farklı IP'lerden yakın giriş", tip: "sayi", min: 0, max: 1000 },
      { yol: "hesap.puanlar.sifre_degisikligi", ad: "Şifre değişikliği", tip: "sayi", min: 0, max: 1000 },
      { yol: "hesap.puanlar.buyuk_islem", ad: "Olağan dışı büyük işlem", tip: "sayi", min: 0, max: 1000 },
      { yol: "hesap.puanlar.sifre_sonrasi_buyuk_islem", ad: "Şifre sonrası büyük işlem", tip: "sayi", min: 0, max: 1000 },
    ],
  },
  {
    baslik: "Vaka kanıtı",
    aciklama: "Vakaya eklenen alarmların dayanak olayları ayrıca saklanır. Açık vakanın kanıtı silinmez.",
    alanlar: [
      { yol: "vaka.kanit_saklama_gun", ad: "Kapanıştan sonra saklama (gün)", tip: "sayi", min: 1, max: 3650 },
    ],
  },
  {
    baslik: "Telegram bildirimleri",
    aciklama: "Alarmlar telefonuna anında gelsin. Bot token'ı güvenlik için burada değil, .env dosyasında durur (TELEGRAM_BOT_TOKEN).",
    telegramAraclari: true,
    alanlar: [
      { yol: "telegram.aktif", ad: "Açık", tip: "onay" },
      { yol: "telegram.chat_id", ad: "Sohbet kimliği (chat id)", tip: "metin", genis: true, yardim: "Bota Telegram'da bir mesaj yaz, sonra aşağıdaki \"Sohbetleri bul\" ile seç." },
      { yol: "telegram.turler", ad: "Gönderilecek alarm türleri", tip: "turler" },
      { yol: "telegram.dakikada_en_fazla", ad: "Dakikada en fazla mesaj", tip: "sayi", min: 1, max: 60, yardim: "Fazlası gönderilmez; sayısı bir sonraki mesajda bildirilir." },
    ],
  },
  {
    baslik: "Panel",
    alanlar: [
      { yol: "panel.port", ad: "Port", tip: "sayi", min: 1024, max: 65535, yardim: "Değişiklik guard yeniden başlatılınca geçerli olur." },
    ],
  },
];

const ayarDurumu = { yuklendi: false, son: null };

const yoldanOku = (nesne, yol) => yol.split(".").reduce((o, k) => (o == null ? undefined : o[k]), nesne);
function yolaYaz(nesne, yol, deger) {
  const parcalar = yol.split(".");
  const son = parcalar.pop();
  const hedef = parcalar.reduce((o, k) => (o[k] ??= {}), nesne);
  hedef[son] = deger;
}

function ayarFormunuKur() {
  const form = $("#ayar-formu");
  form.replaceChildren();
  for (const grup of AYAR_SEMASI) {
    const fs = ogeYap("fieldset", "ayar-grubu");
    fs.append(ogeYap("legend", "", grup.baslik));
    if (grup.aciklama) fs.append(ogeYap("p", "grup-aciklama", grup.aciklama));
    for (const alan of grup.alanlar) {
      if (alan.altBaslik) { fs.append(ogeYap("div", "alan-alt-baslik", alan.altBaslik)); continue; }
      if (alan.tip === "turler") { fs.append(turSecimiYap(alan)); continue; }
      const satir = ogeYap("label", alan.genis ? "alan genis" : "alan");
      const girdi = ogeYap("input");
      girdi.name = alan.yol;
      girdi.dataset.tip = alan.tip;
      if (alan.tip === "onay") girdi.type = "checkbox";
      else if (alan.tip === "sayi") {
        girdi.type = "number";
        if (alan.min !== undefined) girdi.min = alan.min;
        if (alan.max !== undefined) girdi.max = alan.max;
        girdi.step = alan.adim || 1;
        girdi.required = true;
      } else {
        girdi.type = "text";
        girdi.spellcheck = false;
        girdi.autocomplete = "off";
      }
      satir.append(ogeYap("span", "alan-ad", alan.ad), girdi);
      if (alan.yardim) satir.append(ogeYap("span", "alan-yardim", alan.yardim));
      fs.append(satir);
    }
    if (grup.telegramAraclari) fs.append(telegramAraclariYap());
    form.append(fs);
  }
}

/** Alarm türü onay kutuları. Ayarda boş liste "hepsi" demek. */
function turSecimiYap(alan) {
  const kap = ogeYap("div", "alan genis");
  kap.append(ogeYap("span", "alan-ad", alan.ad));
  const kutular = ogeYap("div", "tur-secimi");
  for (const tur of ALARM_TURLERI) {
    const etiket = ogeYap("label", "tur-kutu");
    const girdi = ogeYap("input");
    girdi.type = "checkbox";
    girdi.dataset.turListesi = alan.yol;
    girdi.value = tur;
    etiket.append(girdi, turEtiketi(tur));
    kutular.append(etiket);
  }
  kap.append(kutular);
  return kap;
}

function telegramAraclariYap() {
  const kap = ogeYap("div", "tg-araclar");
  const dugmeler = ogeYap("div", "tg-dugmeler");
  const bul = ogeYap("button", "", "Sohbetleri bul");
  bul.type = "button";
  const test = ogeYap("button", "", "Test bildirimi gönder");
  test.type = "button";
  dugmeler.append(bul, test);
  const sonuc = ogeYap("div", "tg-sonuc mesaj");
  sonuc.setAttribute("role", "status");
  kap.append(dugmeler, sonuc);

  bul.addEventListener("click", async () => {
    bul.disabled = true;
    sonuc.className = "tg-sonuc mesaj";
    sonuc.textContent = "Telegram'a soruluyor…";
    try {
      const liste = await api("/api/telegram/sohbetler", { metot: "POST", govde: {} });
      sonuc.replaceChildren();
      if (!liste.length) {
        sonuc.textContent = "Sohbet bulunamadı. Telegram'da bota bir mesaj yazıp tekrar dene.";
        return;
      }
      sonuc.append(ogeYap("span", "", "Seçmek için tıkla:"));
      for (const s of liste) {
        const secim = ogeYap("button", "kucuk tg-sohbet", `${s.ad} (${s.tur}) · ${s.chat_id}`);
        secim.type = "button";
        secim.addEventListener("click", () => {
          $('#ayar-formu input[name="telegram.chat_id"]').value = s.chat_id;
          sonuc.className = "tg-sonuc mesaj basari";
          sonuc.textContent = `Sohbet kimliği ${s.chat_id} yazıldı. Kaydetmeyi unutma.`;
        });
        sonuc.append(secim);
      }
    } catch (h) {
      sonuc.className = "tg-sonuc mesaj hata";
      sonuc.textContent = h.message;
    } finally {
      bul.disabled = false;
    }
  });

  test.addEventListener("click", async () => {
    const chatId = $('#ayar-formu input[name="telegram.chat_id"]').value.trim();
    test.disabled = true;
    sonuc.className = "tg-sonuc mesaj";
    sonuc.textContent = "Gönderiliyor…";
    try {
      await api("/api/telegram/test", { metot: "POST", govde: { chat_id: chatId } });
      sonuc.className = "tg-sonuc mesaj basari";
      sonuc.textContent = "Test mesajı gönderildi. Telegram'ı kontrol et.";
    } catch (h) {
      sonuc.className = "tg-sonuc mesaj hata";
      sonuc.textContent = h.message;
    } finally {
      test.disabled = false;
    }
  });
  return kap;
}

function formuDoldur(ayarlar) {
  for (const girdi of $("#ayar-formu").querySelectorAll("input")) {
    if (girdi.dataset.turListesi) {
      const secili = yoldanOku(ayarlar, girdi.dataset.turListesi) || [];
      girdi.checked = secili.length === 0 || secili.includes(girdi.value);
      continue;
    }
    const deger = yoldanOku(ayarlar, girdi.name);
    if (girdi.type === "checkbox") girdi.checked = !!deger;
    else if (girdi.dataset.tip === "liste") girdi.value = (deger || []).join(", ");
    else girdi.value = deger ?? "";
  }
}

function formdanOku() {
  // Formda olmayan alanlar kaybolmasın diye son yüklenen ayarların kopyası üzerine yazılır.
  const ayarlar = structuredClone(ayarDurumu.son);
  const turListeleri = {};
  for (const girdi of $("#ayar-formu").querySelectorAll("input")) {
    if (girdi.dataset.turListesi) {
      const liste = (turListeleri[girdi.dataset.turListesi] ??= []);
      if (girdi.checked) liste.push(girdi.value);
      continue;
    }
    let deger;
    if (girdi.type === "checkbox") deger = girdi.checked;
    else if (girdi.dataset.tip === "sayi") deger = Number(girdi.value);
    else if (girdi.dataset.tip === "liste") deger = girdi.value.split(",").map((s) => s.trim()).filter(Boolean);
    else deger = girdi.value.trim();
    yolaYaz(ayarlar, girdi.name, deger);
  }
  for (const [yol, liste] of Object.entries(turListeleri)) {
    if (!liste.length) throw new Error("En az bir alarm türü seçilmeli.");
    // Hepsi seçiliyse boş liste kaydedilir: ileride eklenecek yeni türler de otomatik gelsin.
    yolaYaz(ayarlar, yol, liste.length === ALARM_TURLERI.length ? [] : liste);
  }
  return ayarlar;
}

function mesajGoster(tur, baslik, liste = []) {
  const m = $("#ayar-mesaj");
  m.className = `mesaj ${tur}`;
  m.replaceChildren(ogeYap("span", "", baslik));
  if (liste.length) {
    const ul = ogeYap("ul");
    for (const s of liste) ul.append(ogeYap("li", "", s));
    m.append(ul);
  }
}

// Koddan türeyen sınırları (ör. ID tarama eşiği ≤ bellek sınırı) form alanlarına uygular.
async function sinirlariUygula() {
  const sinirlar = await api("/api/ayar-sinirlari");
  for (const [yol, s] of Object.entries(sinirlar)) {
    const girdi = $("#ayar-formu").querySelector(`input[name="${CSS.escape(yol)}"]`);
    if (!girdi) continue;
    if (s.min !== undefined) girdi.min = s.min;
    if (s.max !== undefined) girdi.max = s.max;
    if (s.yardim) {
      let yardim = girdi.parentElement.querySelector(".alan-yardim");
      if (!yardim) {
        yardim = ogeYap("span", "alan-yardim");
        girdi.parentElement.append(yardim);
      }
      yardim.textContent = s.yardim;
    }
  }
}

async function ayarlariYukle() {
  try {
    await sinirlariUygula();
    ayarDurumu.son = await api("/api/ayarlar");
    ayarDurumu.yuklendi = true;
    formuDoldur(ayarDurumu.son);
    $("#ayar-mesaj").replaceChildren();
  } catch (h) {
    mesajGoster("hata", "Ayarlar yüklenemedi.", h.hatalar || []);
  }
}

async function ayarlariKaydet() {
  const form = $("#ayar-formu");
  if (!form.reportValidity()) return;
  const dugme = $("#ayar-kaydet");
  dugme.disabled = true;
  try {
    const cevap = await api("/api/ayarlar", { metot: "PUT", govde: formdanOku() });
    ayarDurumu.son = cevap.ayarlar;
    formuDoldur(cevap.ayarlar);
    mesajGoster("basari", "Kaydedildi.", cevap.uyarilar || []);
    durumuYenile();
  } catch (h) {
    mesajGoster("hata", "Kaydedilemedi:", h.hatalar || [h.message]);
  } finally {
    dugme.disabled = false;
  }
}
