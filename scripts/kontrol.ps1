# Kalite kapıları: commit'ten önce hepsi yeşil olmalı.
# Kullanım:  powershell -ExecutionPolicy Bypass -File scripts\kontrol.ps1
# Gerekli araçlar: cargo-audit, cargo-deny  (cargo install --locked cargo-audit cargo-deny)

$ErrorActionPreference = "Continue"
Set-Location (Split-Path $PSScriptRoot -Parent)

$adimlar = @(
    @{ Ad = "fmt";    Komut = { cargo fmt --all -- --check } },
    @{ Ad = "clippy"; Komut = { cargo clippy --all-targets -- -D warnings } },
    @{ Ad = "test";   Komut = { cargo test } },
    # Bilinen ve deny.toml'da gerekçelendirilmiş uyarılar dışında her uyarı hata.
    @{ Ad = "audit";  Komut = { cargo audit --deny warnings --ignore RUSTSEC-2026-0543 } },
    @{ Ad = "deny";   Komut = { cargo deny check } }
)

$basarisiz = @()
foreach ($adim in $adimlar) {
    Write-Host "==> $($adim.Ad)" -ForegroundColor Cyan
    & $adim.Komut
    if ($LASTEXITCODE -ne 0) {
        Write-Host "XX  $($adim.Ad) başarısız (çıkış kodu $LASTEXITCODE)" -ForegroundColor Red
        $basarisiz += $adim.Ad
    }
}

if ($basarisiz.Count -gt 0) {
    Write-Host "`nKIRMIZI: $($basarisiz -join ', ')" -ForegroundColor Red
    exit 1
}
Write-Host "`nYEŞİL: bütün kontroller geçti" -ForegroundColor Green
exit 0
