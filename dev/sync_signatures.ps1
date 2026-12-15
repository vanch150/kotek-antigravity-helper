#Requires -Version 5.1
param(
    [string]$UpstreamUrl = 'https://raw.githubusercontent.com/QNIX-Dev/eligibility-antigravity-patcher/main/manager.py',
    [string]$ConfedenUrl = 'https://raw.githubusercontent.com/confeden/Antigravity/main/src/patch_binary.rs',
    [string]$LocalManagerPy = '',
    [string]$LocalPatchBinaryRs = ''
)

try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch {}
$ErrorActionPreference = 'Stop'

$Root = Split-Path -Parent $PSScriptRoot
$SigPath = Join-Path $Root 'signatures.json'

function Download-Utf8Text([string]$Url, [string]$UserAgent) {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $wc = New-Object System.Net.WebClient
    $wc.Encoding = [System.Text.Encoding]::UTF8
    $wc.Headers.Add('User-Agent', $UserAgent)
    try { return $wc.DownloadString($Url) } finally { $wc.Dispose() }
}

function Extract-PyBytesLiteral([string]$Source, [string]$VarName, [string]$DefaultVal) {
    $m = [regex]::Match($Source, "(?m)^\s*$([regex]::Escape($VarName))\s*=\s*b""([^""]+)""")
    if (-not $m.Success) { return $DefaultVal }
    return ($m.Groups[1].Value -replace '\\0$', '')
}

# 1. Sync proto_field pair from confeden/Antigravity (with safe defaults)
$protoFind = 'ineligible'
$protoRep  = 'inexigible'
try {
    $rsSrc = ''
    if (-not [string]::IsNullOrWhiteSpace($LocalPatchBinaryRs)) {
        if (Test-Path -LiteralPath $LocalPatchBinaryRs -PathType Leaf) {
            Write-Host "[*] Читаю локальный patch_binary.rs: $LocalPatchBinaryRs" -ForegroundColor Cyan
            $rsSrc = [System.IO.File]::ReadAllText($LocalPatchBinaryRs, [System.Text.Encoding]::UTF8)
        }
    } else {
        Write-Host '[*] Проверяю proto_field в confeden/Antigravity (src/patch_binary.rs)...' -ForegroundColor Cyan
        $rsSrc = Download-Utf8Text $ConfedenUrl 'KotekSigSync/2.0'
    }
    if ($rsSrc) {
        $mf = [regex]::Match($rsSrc, 'fn\s+field_signatures\b[\s\S]{0,400}?let\s+from\s*=\s*"([A-Za-z0-9_]+)"[\s\S]{0,120}?let\s+to\s*=\s*"([A-Za-z0-9_]+)"')
        if ($mf.Success -and $mf.Groups[1].Value.Length -eq $mf.Groups[2].Value.Length -and $mf.Groups[1].Value -ne $mf.Groups[2].Value) {
            $protoFind = $mf.Groups[1].Value
            $protoRep  = $mf.Groups[2].Value
            Write-Host "[OK] confeden proto_field: $protoFind -> $protoRep" -ForegroundColor Green
        }
    }
} catch {
    Write-Host "[!] Онлайн-проверка confeden/Antigravity пропущена — использую $protoFind -> $protoRep" -ForegroundColor Yellow
}

# 2. Sync GoGate symbols & IDE_RE from QNIX-Dev/eligibility-antigravity-patcher
$src = ''
if (-not [string]::IsNullOrWhiteSpace($LocalManagerPy)) {
    if (-not (Test-Path -LiteralPath $LocalManagerPy -PathType Leaf)) { throw 'Локальный manager.py не найден.' }
    Write-Host "[*] Читаю локальный файл: $LocalManagerPy" -ForegroundColor Cyan
    $src = [System.IO.File]::ReadAllText($LocalManagerPy, [System.Text.Encoding]::UTF8)
} else {
    Write-Host '[*] Скачиваю свежий manager.py из QNIX-Dev/eligibility-antigravity-patcher...' -ForegroundColor Cyan
    $src = Download-Utf8Text $UpstreamUrl 'KotekSigSync/2.0'
}

$valSym   = Extract-PyBytesLiteral $src '_VALIDATOR_SYMBOL'       'authclient.(*PersonalAuthValidator).Validate'
$cliSym   = Extract-PyBytesLiteral $src '_CLI_HANDLE_AUTH_SYMBOL' 'backend.(*ServerBackend).handleAuthResult.func1'
$inelSym  = Extract-PyBytesLiteral $src '_CLI_INELIGIBLE_SYMBOL'  'backend.IneligibilityFromResult'

$ideReMatch   = [regex]::Match($src, 'IDE_RE\s*=\s*re\.compile\(rb"([^"]+)"\)')
$ideDoneMatch = [regex]::Match($src, 'IDE_DONE\s*=\s*b"([^"]+)"')
if (-not $ideReMatch.Success -or -not $ideDoneMatch.Success) {
    throw 'Не найдены IDE_RE / IDE_DONE в manager.py'
}

$protoFields = @(
    [ordered]@{
        id                = 'proto-ineligible-rename'
        targets           = @('manager', 'cli', 'extension')
        enabled           = $true
        desc              = "Protobuf/JSON field rename $protoFind -> $protoRep (arch & Go-version independent)"
        find_ascii        = $protoFind
        replace_ascii     = $protoRep
        marker_ascii      = ($protoFind + '_tiers')
        done_marker_ascii = ($protoRep + '_tiers')
    }
)

$goGates = @(
    [ordered]@{
        id      = 'go-validator-x64'
        targets = @('manager', 'extension')
        gate    = 'validator_x64'
        arch    = 'x64'
        enabled = $true
        desc    = 'PersonalAuthValidator.Validate hasValidAuth=true (gopclntab semantic)'
        symbol  = $valSym
    },
    [ordered]@{
        id            = 'go-cli-x64'
        targets       = @('cli')
        gate          = 'cli_x64'
        arch          = 'x64'
        enabled       = $true
        desc          = 'ServerBackend.handleAuthResult.func1 eligibility off (gopclntab semantic)'
        symbol        = $cliSym
        callee_symbol = $inelSym
    }
)

# Preserve backward-compatible pe_hex rules (for v0.4.x clients & legacy fallback) + fresh IDE_RE
$existingRules = @()
if (Test-Path -LiteralPath $SigPath -PathType Leaf) {
    try {
        $oldJson = (Get-Content -LiteralPath $SigPath -Raw -Encoding UTF8 | ConvertFrom-Json)
        if ($null -ne $oldJson.rules) {
            $existingRules = @($oldJson.rules | Where-Object { $_.type -ne 'js_regex' })
        }
    } catch {}
}

$rulesList = New-Object System.Collections.Generic.List[object]
if ($existingRules.Count -gt 0) {
    foreach ($er in $existingRules) {
        $rulesList.Add([ordered]@{
            id      = [string]$er.id
            target  = [string]$er.target
            type    = [string]$er.type
            arch    = [string]$er.arch
            enabled = [bool]$er.enabled
            desc    = [string]$er.desc
            find    = [string]$er.find
            replace = [string]$er.replace
        })
    }
} else {
    $rulesList.Add([ordered]@{
        id      = 'cli-eligibility-x64-1529'
        target  = 'cli'
        type    = 'pe_hex'
        arch    = 'x64'
        enabled = $true
        desc    = 'CLI eligibility screen off (x64, 1.5.29/1.5.30+)'
        find    = '48 85 C9 0F 84 ?? ?? ?? ?? 80 79 08 00 0F 85 ?? ?? ?? ?? 48 89 C8 E8 ?? ?? ?? ?? 48 8B 0C 24 48 89 8C 24 A8 00 00 00 48 8B 4C 24 08 48 89 4C 24 60'
        replace = '48 85 C9 0F 84 ?? ?? ?? ?? 48 85 C9 90 0F 85 ?? ?? ?? ?? 48 89 C8 E8 ?? ?? ?? ?? 48 8B 0C 24 48 89 8C 24 A8 00 00 00 48 8B 4C 24 08 48 89 4C 24 60'
    })
    $rulesList.Add([ordered]@{
        id      = 'manager-eligibility-x64-241'
        target  = 'manager'
        type    = 'pe_hex'
        arch    = 'x64'
        enabled = $true
        desc    = 'Manager language_server hasValidAuth=true (x64, 2.41.1+ rsp+0x88)'
        find    = '80 78 08 00 74 ?? 48 8B 94 24 88 00 00 00 48 89 50 60'
        replace = 'C6 40 08 01 90 90 48 8B 94 24 88 00 00 00 48 89 50 60'
    })
    $rulesList.Add([ordered]@{
        id      = 'extension-hub-x64-241'
        target  = 'extension'
        type    = 'pe_hex'
        arch    = 'x64'
        enabled = $true
        desc    = 'Extension agy --hub hasValidAuth=true (x64, disp32 rsp+0x88)'
        find    = '80 78 08 00 74 ?? 48 8B 94 24 88 00 00 00 48 89 50 60'
        replace = 'C6 40 08 01 90 90 48 8B 94 24 88 00 00 00 48 89 50 60'
    })
}

$rulesList.Add([ordered]@{
    id           = 'ide-eligibility-js'
    target       = 'ide'
    type         = 'js_regex'
    arch         = 'any'
    enabled      = $true
    desc         = 'IDE main.js isGoogleInternal=true'
    find         = $ideReMatch.Groups[1].Value
    replace      = '${1}true'
    done_literal = $ideDoneMatch.Groups[1].Value
})

$newObj = [ordered]@{
    schema_version = 2
    updated_at     = (Get-Date -Format 'yyyy-MM-dd')
    upstream       = 'confeden/Antigravity + QNIX-Dev/eligibility-antigravity-patcher'
    proto_fields   = $protoFields
    go_gates       = $goGates
    rules          = $rulesList.ToArray()
}

$jsonOut = ($newObj | ConvertTo-Json -Depth 6) + "`r`n"
[System.IO.File]::WriteAllText($SigPath, $jsonOut, (New-Object System.Text.UTF8Encoding($false)))
Write-Host "[OK] signatures.json обновлён ($SigPath)" -ForegroundColor Green

if (Get-Command git -ErrorAction SilentlyContinue) {
    Push-Location $Root
    try {
        if (Test-Path -LiteralPath (Join-Path $Root '.git')) {
            Write-Host ""
            & git diff -- signatures.json
            $ans = Read-Host "Закоммитить и запушить обновлённый signatures.json в GitHub? (y/N)"
            if ($ans.Trim().ToLowerInvariant() -eq 'y') {
                & git add signatures.json
                & git commit -m "chore: sync Antigravity signatures ($(Get-Date -Format 'yyyy-MM-dd'))"
                & git push
                Write-Host "[OK] Изменения отправлены на GitHub!" -ForegroundColor Green
            }
        }
    } finally {
        Pop-Location
    }
}
