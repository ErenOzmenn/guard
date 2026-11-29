# --degerlendir çıktılarından (uretilen\kiyas\*.md) kıyas CSV'si üretir: docs\kiyas.csv
# Kullanım: powershell -ExecutionPolicy Bypass -File scripts\kiyas-tablosu.ps1 -Tohumlar 42,7,2026,11,99
param([int[]]$Tohumlar = @(42, 7, 2026, 11, 99), [string]$Dizin = "uretilen\kiyas", [string]$Cikti = "docs\kiyas.csv")
Set-Location (Split-Path $PSScriptRoot -Parent)

function Satir([string]$Dosya, [string]$Ad) {
    $s = Get-Content $Dosya -Encoding UTF8 | Where-Object { $_ -like "| $Ad |*" } | Select-Object -First 1
    if (-not $s) { return $null }
    return ($s.Trim('|').Split('|') | ForEach-Object { $_.Trim() })
}

# Matris tablosunda "Herhangi" sütununun yeri (alarm türü sütunları zamanla eklendiği için sabit
# indeks kullanılmaz; gecikme sütunu hemen sonrasıdır).
function HerhangiSutunu([string]$Dosya) {
    $baslik = Satir $Dosya "Bölüm türü"
    if (-not $baslik) { throw "$Dosya içinde matris başlığı yok" }
    return [array]::IndexOf($baslik, "Herhangi")
}

$satirlar = @("tohum,senaryo,bolum,yakalanan_baz,yakalanan_yeni,gecikme_ortanca_sn_yeni,dagitik_alarm,dagitik_precision,dagitik_yp,faz0_dagitik_yp")
foreach ($t in $Tohumlar) {
    $yeni = "$Dizin\yeni-$t.md"; $baz = "$Dizin\baz-$t.md"; $faz0 = "$Dizin\faz0-$t.md"
    $hy = HerhangiSutunu $yeni; $hb = HerhangiSutunu $baz
    $d = Satir $yeni "dagitik_giris"
    $f0 = Satir $faz0 "dagitik_giris"
    foreach ($sen in "stuffing", "spray") {
        $y = Satir $yeni $sen; $b = Satir $baz $sen
        $satirlar += "$t,$sen,$($y[1]),$($b[$hb]),$($y[$hy]),$($y[$hy + 1]),$($d[1]),$($d[2]),$($d[3]),$($f0[3])"
    }
}
$satirlar | Set-Content -Encoding UTF8 $Cikti
Get-Content $Cikti
