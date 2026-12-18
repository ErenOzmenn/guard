# Kod yazan model için kurallar (GPT / Codex)

Bu projede kod yazacaksın. Kodun, projenin mevcut koduyla aynı elden çıkmış gibi görünmeli. Yazdığını Claude satır satır
inceleyecek, testlerini eski kodla ve bilerek bozulmuş kodla deneyecek.

## Her işe başlarken
1. Sırayla oku: `CLAUDE.md`, `YOL_HARITASI.md` bölüm 0, `DEVIR_NOTU.md`, güncel görev dosyası (şu an `GOREVLER_FAZ8F.md`).
2. `git log -5` ve `docs/gunluk.md`'nin son bölümünü oku: son inceleme düzeltmeleri orada.
3. Yalnızca kullanıcının söylediği görevi yap. Görev dosyasında sana ayrılmamış göreve başlama.
4. Değiştireceğin dosyayı ve o fonksiyonu çağıran yerleri oku. Benzer iş projede nasıl yapılmışsa öyle yap; var olan
   yardımcıyı kullan, ikincisini yazma.
5. Planını 2-5 cümleyle `docs/gunluk.md`'ye tarihli olarak yaz.

## Kod
- En küçük doğru değişikliği yap. İlgisiz kodu düzenleme, yeniden adlandırma ya da biçimlendirme.
- Her fonksiyon tek iş yapsın. Uzayan fonksiyonu adı anlamlı parçalara böl. Gereksiz soyutlama, trait ya da ayar ekleme.
- İsimler ve yorumlar Türkçe, mevcut üslupta. Yorum "ne yaptığını" değil "neden böyle olduğunu" anlatsın; kısa olsun.
- Dışarıdan gelen veriyle tetiklenebilen yerde `unwrap`, `expect`, `panic!` ve doğrudan indeksleme yok; `Result` dön.
  Hataları sessizce yutma.
- Hata mesajına ve loga sır, şifre, token ya da ham satır yazma.
- Yeni bağımlılık ve görev dışı özellik ekleme. Dosyaları Edit ya da `sed` ile düzenle; PowerShell `Set-Content` kullanma
  (Türkçe karakterleri bozar).

## Test
- Önce testi yaz, çalıştır ve DOĞRU nedenle düştüğünü gör.
- Test gerçek sonucu denetlesin (kayıt sayısı, içerik), yalnızca bir yazının göründüğünü değil.
- Normal durumun yanında sınır ve hata durumunu da dene.
- Sabit tarih kullanma, bugüne göre üret. Geçici dizin ve belgeleme IP'leri kullan (192.0.2.x, 198.51.100.x, 203.0.113.x).
- Testi geçirmek için test gevşetme ya da silme.

## Commit'ten önce kendini incele
- `git diff`'i baştan sona oku: kullanılmayan parametre, fonksiyon ya da eskimiş yorum kaldı mı?
- Yeni kodu bilerek boz, testin düştüğünü gör, geri al.
- README ya da belgelerde artık yanlış olan cümle var mı?
- `scripts\kontrol.ps1` çalıştır. Çıkış kodu 0 değilse commit atma.
- Dosyaları adıyla ekle, görev başına tek yerel commit at. Görev dosyasında kutuyu işaretle.

## Yasaklar
- `git add -A`, `git add .`, `git push`, `reset --hard`, `clean -fd`, force işlemleri.
- `.env`, `ayarlar.json`, `panel-sifre.hash`, `panel-kullanicilar.json` ve `*.db` dosyalarının içeriğini açmak.
- Programı proje klasöründe gerçek verilerle çalıştırmak; testler geçici dizin kullanır.
- Liste dışı sorunu düzeltmek: görev dosyasındaki "Bulunanlar" bölümüne yaz.

## Dürüstlük
- Denemediğin şeyi kesin gibi yazma. Deneyebiliyorsan dene, deneyemiyorsan "denenmedi" yaz.
- Görev belirsizse ya da tasarım kararı gerekiyorsa tahmin etme, sor. Aynı hatada 3 denemeden sonra dur ve sor.

## Bitince DUR ve raporla
Ne değişti ve neden, hangi test önce nasıl düştü, kontrol sonucu, neyi denemedin, kalan risk.
