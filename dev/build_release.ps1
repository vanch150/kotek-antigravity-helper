#Requires -Version 5.1
param([string]$Version = '')
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch {}
$ErrorActionPreference = 'Stop'

$Root = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($Version)) {
    $vf = Join-Path $Root 'version.txt'
    $Version = if (Test-Path -LiteralPath $vf) { ([string](Get-Content -LiteralPath $vf -TotalCount 1 -Encoding UTF8)).Trim() } else { '0.2.0' }
}
$OutZip = Join-Path (Split-Path -Parent $Root) ("kotek-antigravity-helper-v$($Version.TrimStart('v','V')).zip")
$Stage = Join-Path $env:TEMP ("kotek_agy_stage_" + [Guid]::NewGuid().ToString('N').Substring(0,6))
New-Item -ItemType Directory -Path $Stage -Force | Out-Null

try {
    foreach ($f in @('!_START_ANTIGRAVITY_HELPER.bat', 'antigravity_helper.ps1', 'antigravity_signin.ps1', 'signatures.json', 'version.txt', 'README.md', 'LICENSE')) {
        $src = Join-Path $Root $f
        if (-not (Test-Path -LiteralPath $src -PathType Leaf)) { throw "Для сборки нужен файл $f" }
        Copy-Item -LiteralPath $src -Destination (Join-Path $Stage $f) -Force
    }
    if (Test-Path -LiteralPath $OutZip) { Remove-Item -LiteralPath $OutZip -Force }
    $stageFiles = @(Get-ChildItem -LiteralPath $Stage -Force | ForEach-Object { $_.FullName })
    if ($OutZip -match '[\[\]\*\?]') {
        $tmpZip = Join-Path $env:TEMP ("kotek_agy_out_" + [Guid]::NewGuid().ToString('N').Substring(0,6) + '.zip')
        try {
            Compress-Archive -LiteralPath $stageFiles -DestinationPath $tmpZip -CompressionLevel Optimal
            Move-Item -LiteralPath $tmpZip -Destination $OutZip -Force
        } finally {
            if (Test-Path -LiteralPath $tmpZip) { Remove-Item -LiteralPath $tmpZip -Force -ErrorAction SilentlyContinue }
        }
    } else {
        Compress-Archive -LiteralPath $stageFiles -DestinationPath $OutZip -CompressionLevel Optimal
    }
    $hash = (Get-FileHash -LiteralPath $OutZip -Algorithm SHA256).Hash.ToLowerInvariant()
    Write-Host "[OK] Релизный архив собран: $OutZip" -ForegroundColor Green
    Write-Host "     SHA-256: $hash" -ForegroundColor Cyan
} finally {
    Remove-Item -LiteralPath $Stage -Recurse -Force -ErrorAction SilentlyContinue
}
