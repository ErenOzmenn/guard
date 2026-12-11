# İkinci örnek uygulama (Faz 8.10): portfoy-guard'ın bir uygulamayı yalnızca eşleme dosyasıyla bağlayabildiğini
# göstermek için küçük bir giriş sayfası. Demo siteden bilerek farklı: başka teknoloji (PowerShell HttpListener),
# başka alan adları (@timestamp unix milisaniye, action, actor.name, client.address, host.name).
#
# Yalnızca 127.0.0.1'de dinler. Yönetici yetkisi gerektirmez (http://127.0.0.1:<port>/ kaydı yerel kullanıcıya açık).
# Çalıştırma:  powershell -NoProfile -ExecutionPolicy Bypass -File sunucu.ps1 [-Port 3290] [-Log olaylar.jsonl]
# Demo hesap: admin / ornek-admin-2026 (yalnızca bu örnek için; gerçek sır değil).
#
# LOGA YAZILMAYANLAR: parola ve özeti, oturum belirteci. Olay: {"@timestamp":..,"action":..,"actor":{"name":..},
# "client":{"address":..},"host":{"name":..},"outcome":..}

param(
    [int]$Port = 3290,
    [string]$Log = "olaylar.jsonl"
)

$ErrorActionPreference = 'Stop'
$KULLANICILAR = @{ 'admin' = 'ornek-admin-2026'; 'operator' = 'ornek-operator-2026' }
$oturumlar = @{}
$logYolu = [IO.Path]::GetFullPath((Join-Path (Get-Location) $Log))
$utf8 = New-Object System.Text.UTF8Encoding($false)   # BOM'suz
$rng = [Security.Cryptography.RandomNumberGenerator]::Create()

function Yaz-Olay([string]$eylem, [string]$sonuc, [string]$kullanici, [string]$adres) {
    $olay = [ordered]@{
        '@timestamp' = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
        'action'     = $eylem
        'outcome'    = $sonuc
        'actor'      = @{ 'name' = $kullanici.Substring(0, [Math]::Min(64, $kullanici.Length)) }
        'client'     = @{ 'address' = $adres }
        'host'       = @{ 'name' = 'ornek-uygulama' }
    }
    $satir = (ConvertTo-Json $olay -Compress -Depth 3) + "`n"
    [IO.File]::AppendAllText($logYolu, $satir, $utf8)
}

function Gonder($cevap, [int]$kod, [string]$html, [hashtable]$basliklar = @{}) {
    $cevap.StatusCode = $kod
    foreach ($a in $basliklar.Keys) { $cevap.Headers.Add($a, $basliklar[$a]) }
    $bayt = $utf8.GetBytes("<!doctype html><meta charset=utf-8><title>Örnek</title>$html")
    $cevap.ContentType = 'text/html; charset=utf-8'
    $cevap.OutputStream.Write($bayt, 0, $bayt.Length)
    $cevap.Close()
}

function Form-Oku($istek) {
    $okuyucu = New-Object IO.StreamReader($istek.InputStream, $utf8)
    $govde = $okuyucu.ReadToEnd()
    $alanlar = @{}
    foreach ($parca in $govde.Split('&')) {
        $kv = $parca.Split('=', 2)
        if ($kv.Count -eq 2) { $alanlar[[Uri]::UnescapeDataString($kv[0].Replace('+', ' '))] = [Uri]::UnescapeDataString($kv[1].Replace('+', ' ')) }
    }
    $alanlar
}

$FORM = '<h1>Örnek uygulama</h1><form method=post action=/login><input name=user placeholder=kullanıcı> <input name=pass type=password> <button>Giriş</button></form>'

$dinleyici = New-Object System.Net.HttpListener
$dinleyici.Prefixes.Add("http://127.0.0.1:$Port/")
$dinleyici.Start()
Write-Host "Örnek uygulama: http://127.0.0.1:$Port/  (log: $logYolu, durdurmak için Ctrl+C)"
try {
    while ($dinleyici.IsListening) {
        $baglam = $dinleyici.GetContext()
        $istek = $baglam.Request; $cevap = $baglam.Response
        $adres = $istek.RemoteEndPoint.Address.ToString()
        $yol = $istek.Url.AbsolutePath
        try {
            if ($yol -eq '/' -and $istek.HttpMethod -eq 'GET') {
                Gonder $cevap 200 $FORM
            } elseif ($yol -eq '/login' -and $istek.HttpMethod -eq 'POST') {
                $f = Form-Oku $istek
                $ad = [string]$f['user']; $parola = [string]$f['pass']
                if ($ad -and $KULLANICILAR.ContainsKey($ad) -and $KULLANICILAR[$ad] -ceq $parola) {
                    $bayt = New-Object byte[] 24; $rng.GetBytes($bayt); $belirtec = [Convert]::ToBase64String($bayt)
                    $oturumlar[$belirtec] = $ad
                    Yaz-Olay 'user.login.success' 'success' $ad $adres
                    Gonder $cevap 302 '' @{ 'Location' = '/'; 'Set-Cookie' = "sid=$belirtec; HttpOnly; SameSite=Strict; Path=/" }
                } else {
                    Yaz-Olay 'user.login.failure' 'failure' $ad $adres
                    Gonder $cevap 401 ('<p>Hatalı giriş.</p>' + $FORM)
                }
            } elseif ($yol -eq '/logout') {
                $c = $istek.Cookies['sid']
                if ($c -and $oturumlar.ContainsKey($c.Value)) {
                    Yaz-Olay 'user.logout' 'success' $oturumlar[$c.Value] $adres
                    $oturumlar.Remove($c.Value)
                }
                Gonder $cevap 302 '' @{ 'Location' = '/' }
            } else {
                Gonder $cevap 404 '<p>Bulunamadı.</p>'
            }
        } catch {
            Write-Warning "İstek işlenemedi: $($_.Exception.Message)"
            try { $cevap.Abort() } catch {}
        }
    }
} finally {
    $dinleyici.Stop()
}
