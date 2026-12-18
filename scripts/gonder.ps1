# GitHub'a gönderim tek adımda: kısa liste, sır taraması, push. Şüpheli bir şey bulursa push etmeden durur.
# Kullanım:  powershell -ExecutionPolicy Bypass -File scripts\gonder.ps1
# Testleri yeniden çalıştırmaz: her commit zaten kontrol.ps1'den geçmiş olmalı (kırmızıyken commit yok), CI da
# push'tan sonra hepsini yeniden çalıştırır.

$ErrorActionPreference = "Continue"
Set-Location (Split-Path $PSScriptRoot -Parent)

function Dur([string]$neden) {
    Write-Host "`nDURDU: $neden. Push edilmedi." -ForegroundColor Red
    exit 1
}

$dal = git rev-parse --abbrev-ref HEAD
if ($dal -ne "main") { Dur "dal main değil ($dal)" }
if (git status --porcelain) { Dur "commit edilmemiş değişiklik var (git status)" }

git fetch -q origin
if ($LASTEXITCODE -ne 0) { Dur "origin'e ulaşılamadı" }
if (git log --format=%h HEAD..origin/main) { Dur "GitHub'da burada olmayan commit var; önce birleştirilmeli" }
$commitler = @(git log --format="%h %s" origin/main..HEAD)
if ($commitler.Count -eq 0) {
    Write-Host "Gönderilecek commit yok."
    exit 0
}

Write-Host "==> Gidecek commit'ler ($($commitler.Count))" -ForegroundColor Cyan
$commitler | ForEach-Object { "  $_" }
$dosyalar = @(git diff --name-only origin/main..HEAD)
Write-Host "==> Değişen dosyalar ($($dosyalar.Count))" -ForegroundColor Cyan
$dosyalar | ForEach-Object { "  $_" }

# Veri ve sır dosyaları hiç gitmez (silinmeleri de durdurur: o da elle bakılacak bir şey).
$yasakAd = '(\.db|\.db-wal|\.db-shm|\.env|\.hash|\.capa|\.bundle)$|(^|/)(ayarlar\.json|panel-kullanicilar\.json)$'
$yasak = @($dosyalar | Where-Object { $_ -match $yasakAd })
if ($yasak.Count -gt 0) { Dur "veri ya da sır dosyası var: $($yasak -join ', ')" }

# Eklenen satırlarda gerçek IP ve token biçimi. Token'ın kendisi ekrana yazılmaz, yalnızca dosyası.
$izinliIp = '^((192\.0\.2|198\.51\.100|203\.0\.113)\.\d{1,3}|127\.0\.0\.1|0\.0\.0\.0)$'
$tokenBicimi = '\d{8,10}:[A-Za-z0-9_-]{35}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}|-----BEGIN [A-Z ]*PRIVATE KEY|gh[pousr]_[A-Za-z0-9]{30,}'
$suphe = @()
$dosya = ""
foreach ($satir in (git diff -U0 origin/main..HEAD)) {
    if ($satir.StartsWith("+++ ")) {
        $dosya = $satir -replace "^\+\+\+ (b/)?", ""
        continue
    }
    if (-not $satir.StartsWith("+")) { continue }
    foreach ($ip in [regex]::Matches($satir, '\b(?:\d{1,3}\.){3}\d{1,3}\b')) {
        if ($ip.Value -notmatch $izinliIp) { $suphe += "belgeleme dışı IP $($ip.Value) ($dosya)" }
    }
    if ($satir -match $tokenBicimi) { $suphe += "token biçiminde satır ($dosya)" }
}
if ($suphe.Count -gt 0) {
    $suphe | Sort-Object -Unique | ForEach-Object { Write-Host "  $_" -ForegroundColor Yellow }
    Dur "eklenen satırlarda şüpheli içerik"
}

Write-Host "==> Tarama temiz, push ediliyor" -ForegroundColor Cyan
git push -q origin main
if ($LASTEXITCODE -ne 0) { Dur "git push başarısız" }
$adres = (git remote get-url origin) -replace '\.git$', ''
Write-Host "`nGÖNDERİLDİ: $(git rev-parse --short HEAD). CI sonucu: $adres/actions" -ForegroundColor Green
exit 0
