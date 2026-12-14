#Requires -Version 5.1
param(
    [string]$UpstreamUrl = 'https://raw.githubusercontent.com/QNIX-Dev/eligibility-antigravity-patcher/main/manager.py',
    [string]$LocalManagerPy = ''
)

try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch {}
$ErrorActionPreference = 'Stop'

$Root = Split-Path -Parent $PSScriptRoot
$SigPath = Join-Path $Root 'signatures.json'

function Convert-PyRbToHex([string]$RawExpr) {
    $litMatches = [regex]::Matches($RawExpr, 'r?b(?:"([^"]*)"|''([^'']*)'')')
    $sb = New-Object System.Text.StringBuilder
    foreach ($m in $litMatches) {
        $v = if ($m.Groups[1].Success) { $m.Groups[1].Value } else { $m.Groups[2].Value }
        [void]$sb.Append($v)
    }
    $s = $sb.ToString()
    $toks = New-Object System.Collections.Generic.List[string]
    $i = 0
    while ($i -lt $s.Length) {
        if (($i + 4 -le $s.Length) -and ($s.Substring($i, 2) -eq '\x')) {
            $toks.Add($s.Substring($i + 2, 2).ToUpperInvariant())
            $i += 4
        } elseif ($s[$i] -eq '.') {
            $toks.Add('??')
            $i++
        } else {
            throw "Неподдерживаемый токен в Python-сигнатуре на позиции $i : $($s.Substring($i, [Math]::Min(10, $s.Length - $i)))"
        }
    }
    return ($toks -join ' ')
}

function Try-ExtractGateX64([string]$Source, [string]$GateName) {
    $marker = "$GateName = Gate("
    $start = $Source.IndexOf($marker)
    if ($start -lt 0) { return $null }
    $openIdx = $Source.IndexOf('(', $start)
    $depth = 0
    $endIdx = -1
    $quoteChar = [char]0
    $inComment = $false
    for ($i = $openIdx; $i -lt $Source.Length; $i++) {
        $ch = $Source[$i]
        if ($inComment) {
            if ($ch -eq "`n") { $inComment = $false }
            continue
        }
        if ($quoteChar -ne [char]0) {
            if ($ch -eq '\' -and ($i + 1) -lt $Source.Length) { $i++; continue }
            if ($ch -eq $quoteChar) { $quoteChar = [char]0 }
            continue
        }
        if ($ch -eq '#') { $inComment = $true; continue }
        if ($ch -eq '"' -or $ch -eq "'") { $quoteChar = $ch; continue }
        if ($ch -eq '(') { $depth++ }
        elseif ($ch -eq ')') {
            $depth--
            if ($depth -eq 0) { $endIdx = $i; break }
        }
    }
    if ($endIdx -lt 0) { throw "Несбалансированные скобки в $GateName" }
    $inner = $Source.Substring($openIdx + 1, $endIdx - $openIdx - 1)
    $args = New-Object System.Collections.Generic.List[string]
    $cur = New-Object System.Text.StringBuilder
    $quoteChar = [char]0
    $inComment = $false
    for ($i = 0; $i -lt $inner.Length; $i++) {
        $ch = $inner[$i]
        if ($inComment) {
            if ($ch -eq "`n") { $inComment = $false }
            continue
        }
        if ($quoteChar -ne [char]0) {
            [void]$cur.Append($ch)
            if ($ch -eq '\' -and ($i + 1) -lt $inner.Length) {
                $i++
                [void]$cur.Append($inner[$i])
                continue
            }
            if ($ch -eq $quoteChar) { $quoteChar = [char]0 }
            continue
        }
        if ($ch -eq '#') { $inComment = $true; continue }
        if ($ch -eq '"' -or $ch -eq "'") {
            $quoteChar = $ch
            [void]$cur.Append($ch)
            continue
        }
        if ($ch -eq ',') {
            $args.Add($cur.ToString().Trim())
            [void]$cur.Clear()
        } else {
            [void]$cur.Append($ch)
        }
    }
    if ($cur.Length -gt 0) { $args.Add($cur.ToString().Trim()) }
    return [PSCustomObject]@{
        Find    = (Convert-PyRbToHex $args[0])
        Replace = (Convert-PyRbToHex $args[1])
    }
}

function Extract-GateX64([string]$Source, [string]$GateName) {
    $res = Try-ExtractGateX64 $Source $GateName
    if ($null -eq $res) { throw "Не найден $GateName в manager.py" }
    return $res
}

function Merge-HexPatterns([string]$HexA, [string]$HexB) {
    if ([string]::IsNullOrWhiteSpace($HexB)) { return $HexA }
    if ([string]::IsNullOrWhiteSpace($HexA)) { return $HexB }
    $a = @($HexA.Trim() -split '\s+')
    $b = @($HexB.Trim() -split '\s+')
    if ($a.Count -ne $b.Count) { return $HexB }
    $out = New-Object System.Collections.Generic.List[string]
    for ($i = 0; $i -lt $a.Count; $i++) {
        if ($a[$i] -eq $b[$i]) { $out.Add($a[$i]) } else { $out.Add('??') }
    }
    return ($out -join ' ')
}

function Normalize-AuthValidatorStackDisp([string]$Hex) {
    # Manager 2.38.0+ / agy 1.5.22+ shifted mov rdx,[rsp+0x70] -> [rsp+0x78]; wildcard disp8 so both layouts match
    return [regex]::Replace($Hex, '(?i)\b48 8B 54 24 (?:70|78) 48 89 50 60\b', '48 8B 54 24 ?? 48 89 50 60')
}

if (-not [string]::IsNullOrWhiteSpace($LocalManagerPy)) {
    if (-not (Test-Path -LiteralPath $LocalManagerPy -PathType Leaf)) { throw 'Локальный manager.py не найден.' }
    Write-Host "[*] Читаю локальный файл: $LocalManagerPy" -ForegroundColor Cyan
    $src = [System.IO.File]::ReadAllText($LocalManagerPy, [System.Text.Encoding]::UTF8)
} else {
    Write-Host "[*] Скачиваю свежий manager.py из QNIX-Dev/eligibility-antigravity-patcher..." -ForegroundColor Cyan
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $req = [System.Net.HttpWebRequest]::Create($UpstreamUrl)
    $req.UserAgent = 'KotekSigSync/1.1'
    $req.Timeout = 10000
    $req.ReadWriteTimeout = 10000
    $resp = $null
    $sr = $null
    try {
        $resp = $req.GetResponse()
        $sr = New-Object System.IO.StreamReader($resp.GetResponseStream(), [System.Text.Encoding]::UTF8)
        $src = $sr.ReadToEnd()
    } finally {
        if ($null -ne $sr) { try { $sr.Dispose() } catch {} }
        if ($null -ne $resp) { try { $resp.Close() } catch {} }
    }
}

if ($src -match '(?m)^\s*(?:CLI|MANAGER)_GATE_X64\s*=\s*GoGate\s*\(') {
    throw 'QNIX-Dev перешёл на GoGate. Эти правила нельзя представить в signatures.json версии 2. Локальный файл сохранён без изменений.'
}
$cli    = Extract-GateX64 $src 'CLI_GATE_X64'
$mgr    = Extract-GateX64 $src 'MANAGER_GATE_X64'
$mgr240 = Try-ExtractGateX64 $src 'MANAGER_GATE_X64_240'
$mgr78  = Try-ExtractGateX64 $src 'MANAGER_GATE_X64_78'
$ext    = Try-ExtractGateX64 $src 'EXTENSION_GATE_X64'

$disp32Find = '80 78 08 00 74 ?? 48 8B 94 24 90 00 00 00 48 89 50 60'
$disp32Rep  = 'C6 40 08 01 90 90 48 8B 94 24 90 00 00 00 48 89 50 60'
$disp8Find  = '80 78 08 00 74 ?? 48 8B 54 24 ?? 48 89 50 60'
$disp8Rep   = 'C6 40 08 01 90 90 48 8B 54 24 ?? 48 89 50 60'

if ($null -ne $mgr240) {
    $mgr240Find = $mgr240.Find
    $mgr240Rep  = $mgr240.Replace
    $mgrFind    = Normalize-AuthValidatorStackDisp (Merge-HexPatterns $mgr.Find $(if ($mgr78) { $mgr78.Find } else { '' }))
    $mgrRep     = Normalize-AuthValidatorStackDisp (Merge-HexPatterns $mgr.Replace $(if ($mgr78) { $mgr78.Replace } else { '' }))
} elseif ($mgr.Find -match '(?i)\b48 8B 94 24\b') {
    $mgr240Find = $mgr.Find
    $mgr240Rep  = $mgr.Replace
    $mgrFind    = $disp8Find
    $mgrRep     = $disp8Rep
} else {
    $mgr240Find = $disp32Find
    $mgr240Rep  = $disp32Rep
    $mgrFind    = Normalize-AuthValidatorStackDisp (Merge-HexPatterns $mgr.Find $(if ($mgr78) { $mgr78.Find } else { '' }))
    $mgrRep     = Normalize-AuthValidatorStackDisp (Merge-HexPatterns $mgr.Replace $(if ($mgr78) { $mgr78.Replace } else { '' }))
}

if ($null -ne $ext) {
    $extFind = Normalize-AuthValidatorStackDisp $ext.Find
    $extRep  = Normalize-AuthValidatorStackDisp $ext.Replace
} else {
    $extFind = $mgrFind
    $extRep  = $mgrRep
}

$ideReMatch   = [regex]::Match($src, 'IDE_RE\s*=\s*re\.compile\(rb"([^"]+)"\)')
$ideDoneMatch = [regex]::Match($src, 'IDE_DONE\s*=\s*b"([^"]+)"')
if (-not $ideReMatch.Success -or -not $ideDoneMatch.Success) {
    throw "Не найдены IDE_RE / IDE_DONE в manager.py"
}

$rulesList = New-Object System.Collections.Generic.List[object]
$cli1529Find = '48 85 C9 0F 84 ?? ?? ?? ?? 80 79 08 00 0F 85 ?? ?? ?? ?? 48 89 C8 E8 ?? ?? ?? ?? 48 8B 0C 24 48 89 8C 24 A8 00 00 00 48 8B 4C 24 08 48 89 4C 24 60'
$cli1529Rep  = '48 85 C9 0F 84 ?? ?? ?? ?? 48 85 C9 90 0F 85 ?? ?? ?? ?? 48 89 C8 E8 ?? ?? ?? ?? 48 8B 0C 24 48 89 8C 24 A8 00 00 00 48 8B 4C 24 08 48 89 4C 24 60'
$cli1528Find = '48 85 C9 0F 84 ?? ?? ?? ?? 80 79 08 00 0F 85 ?? ?? ?? ?? 48 89 C8 E8 ?? ?? ?? ?? 48 8B 0C 24 48 89 8C 24 98 00 00 00 48 8B 4C 24 08 48 89 4C 24 58'
$cli1528Rep  = '48 85 C9 0F 84 ?? ?? ?? ?? 48 85 C9 90 0F 85 ?? ?? ?? ?? 48 89 C8 E8 ?? ?? ?? ?? 48 8B 0C 24 48 89 8C 24 98 00 00 00 48 8B 4C 24 08 48 89 4C 24 58'

if ($cli.Find -ne $cli1529Find -and $cli.Find -ne $cli1528Find) {
    $rulesList.Add([ordered]@{
        id      = 'cli-eligibility-x64-latest'
        target  = 'cli'
        type    = 'pe_hex'
        arch    = 'x64'
        enabled = $true
        desc    = 'CLI eligibility screen off (x64, upstream latest)'
        find    = $cli.Find
        replace = $cli.Replace
    })
}
$rulesList.Add([ordered]@{
    id      = 'cli-eligibility-x64-1529'
    target  = 'cli'
    type    = 'pe_hex'
    arch    = 'x64'
    enabled = $true
    desc    = 'CLI eligibility screen off (x64, 1.5.29/1.5.30+)'
    find    = $cli1529Find
    replace = $cli1529Rep
})
$rulesList.Add([ordered]@{
    id      = 'cli-eligibility-x64-1528'
    target  = 'cli'
    type    = 'pe_hex'
    arch    = 'x64'
    enabled = $true
    desc    = 'CLI eligibility screen off (x64, 1.5.28)'
    find    = $cli1528Find
    replace = $cli1528Rep
})
$rulesList.Add([ordered]@{
    id      = 'cli-eligibility-x64'
    target  = 'cli'
    type    = 'pe_hex'
    arch    = 'x64'
    enabled = $true
    desc    = 'CLI eligibility screen off (x64, legacy)'
    find    = '48 85 C9 0F 84 ?? ?? ?? ?? 80 79 08 00 0F 85 ?? ?? ?? ?? 48 89 C8 90 E8 ?? ?? ?? ?? 48 89 84 24 E0 00 00 00 48 89 9C 24 E8 00 00 00 48 89 8C 24 F0 00 00 00'
    replace = '48 85 C9 0F 84 ?? ?? ?? ?? 48 85 C9 90 0F 85 ?? ?? ?? ?? 48 89 C8 90 E8 ?? ?? ?? ?? 48 89 84 24 E0 00 00 00 48 89 9C 24 E8 00 00 00 48 89 8C 24 F0 00 00 00'
})
$rulesList.Add([ordered]@{
    id      = 'manager-eligibility-x64-240'
    target  = 'manager'
    type    = 'pe_hex'
    arch    = 'x64'
    enabled = $true
    desc    = 'Manager language_server hasValidAuth=true (x64, 2.40.0+ rsp+0x90)'
    find    = $mgr240Find
    replace = $mgr240Rep
})
$rulesList.Add([ordered]@{
    id      = 'manager-eligibility-x64'
    target  = 'manager'
    type    = 'pe_hex'
    arch    = 'x64'
    enabled = $true
    desc    = 'Manager language_server hasValidAuth=true (x64, 2.38.0 rsp+0x70/0x78)'
    find    = $mgrFind
    replace = $mgrRep
})
$rulesList.Add([ordered]@{
    id      = 'extension-hub-x64-240'
    target  = 'extension'
    type    = 'pe_hex'
    arch    = 'x64'
    enabled = $true
    desc    = 'Extension agy --hub hasValidAuth=true (x64, disp32 rsp+0x90)'
    find    = $mgr240Find
    replace = $mgr240Rep
})
$rulesList.Add([ordered]@{
    id      = 'extension-hub-x64'
    target  = 'extension'
    type    = 'pe_hex'
    arch    = 'x64'
    enabled = $true
    desc    = 'Extension agy --hub hasValidAuth=true (x64, rsp+0x70/0x78)'
    find    = $extFind
    replace = $extRep
})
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
    upstream       = 'QNIX-Dev/eligibility-antigravity-patcher'
    rules          = $rulesList.ToArray()
}

$jsonOut = (($newObj | ConvertTo-Json -Depth 6) -replace '\r?\n', "`r`n") + "`r`n"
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
                if ($LASTEXITCODE -ne 0) { throw 'git add завершился с ошибкой.' }
                & git commit -m "chore: sync Antigravity signatures ($(Get-Date -Format 'yyyy-MM-dd'))"
                if ($LASTEXITCODE -ne 0) { throw 'git commit завершился с ошибкой.' }
                & git push
                if ($LASTEXITCODE -ne 0) { throw 'git push завершился с ошибкой.' }
                Write-Host "[OK] Изменения отправлены на GitHub!" -ForegroundColor Green
            }
        }
    } finally {
        Pop-Location
    }
}
