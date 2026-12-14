#Requires -Version 5.1
# No raw log lines, browser URLs or CLI output may reach the launcher's log.

function Resolve-AgLanguageServerLog([string]$ExplicitPath = '') {
    if (-not [string]::IsNullOrWhiteSpace($ExplicitPath)) {
        if ([IO.File]::Exists($ExplicitPath)) { return $ExplicitPath }
        return ''
    }
    $cands = @(
        (Join-Path $env:APPDATA 'Antigravity\logs\language_server.log'),
        (Join-Path $env:APPDATA 'Antigravity IDE\logs\language_server.log'),
        (Join-Path $env:USERPROFILE 'scoop\persist\antigravity-ide\data\user-data\logs\language_server.log')
    )
    $best = ''
    $bestTicks = [long]-1
    foreach ($c in $cands) {
        if ([IO.File]::Exists($c)) {
            try {
                $t = [IO.File]::GetLastWriteTimeUtc($c).Ticks
                if ($t -gt $bestTicks) { $bestTicks = $t; $best = $c }
            } catch {
                if (-not $best) { $best = $c }
            }
        }
    }
    return $best
}

function Parse-AgSignInTail([string]$Tail) {
    $result = 'unknown'
    $attempt = ''
    $exchange = $false
    $refusal = ''
    foreach ($line in ($Tail -split '\r?\n')) {
        if ($line -match '\[auth-login\]\s+attempt=(\d+)\s+step=started\b') {
            $attempt = $Matches[1]
            $result = 'pending'
            $exchange = $false
            $refusal = ''
            continue
        }
        if ($line -match 'Plans of the unified session:\s*(\d+) listed\b') {
            $refusal = ''
            if ($Matches[1] -eq '0' -and $line -match 'personal lookup PLAN_SOURCE_STATUS_OK\b[^;]*?refusal="([^"]*)"') {
                $reason = $Matches[1]
                if ($reason -match 'not (?:currently )?available in your location|UNSUPPORTED_LOCATION') { $refusal = 'region' }
                elseif ($reason -match 'verify your account|VALIDATION_REQUIRED') { $refusal = 'verify' }
                else { $refusal = 'no_plans' }
            }
            continue
        }
        if ($line -notmatch '\[auth-login\]\s+attempt=(\d+)\s+') { continue }
        $lineAtt = $Matches[1]
        if ($attempt -and $lineAtt -ne $attempt) {
            if ($line -notmatch '\bdone\b') { continue }
            $attempt = $lineAtt
            $exchange = $false
        } elseif (-not $attempt) {
            $attempt = $lineAtt
        }
        if ($line -match '\bstep=code_exchanged\b') { $exchange = $true }
        if ($line -notmatch '\bdone\b') { continue }
        if ($line -match '\boutcome=success\b') { $result = 'success' }
        elseif ($line -match '\bfailure_kind=(license_required|ineligible)\b') {
            if ($refusal -and ($exchange -or $line -match '\blast_step=code_exchanged\b')) { $result = $refusal }
            else { $result = 'eligibility' }
        } elseif ($line -match '\bfailure_kind=(network|timeout|dns|connection_failed)\b') { $result = 'network' }
        else { $result = 'failed' }
    }
    return $result
}

function Get-AgLastSignIn([string]$Path = '') {
    $logPath = Resolve-AgLanguageServerLog $Path
    if (-not $logPath) { return 'unknown' }
    foreach ($winBytes in @(262144, 2097152)) {
        try {
            $file = [IO.File]::Open($logPath, 'Open', 'Read', ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
            try {
                $len = $file.Length
                $start = [Math]::Max([long]0, $len - [long]$winBytes)
                [void]$file.Seek($start, 'Begin')
                $reader = [IO.StreamReader]::new($file, [Text.Encoding]::UTF8)
                try {
                    if ($start -gt 0) { [void]$reader.ReadLine() }
                    $tail = $reader.ReadToEnd()
                } finally { $reader.Dispose() }
            } finally { $file.Dispose() }
        } catch { return 'unreadable' }

        $res = Parse-AgSignInTail $tail
        if ($res -ne 'unknown' -or $start -eq 0) { return $res }
    }
    return 'unknown'
}

function Write-AgSignInResult([string]$Code, [string]$Source = 'app') {
    $label = if ($Source -eq 'cli') { 'Google CLI' } else { 'Последний вход в Antigravity App' }
    $message = switch ($Code) {
        'region' {
            if ($Source -eq 'cli') { 'Google отклонил вход по региону.' }
            else { 'Google принял вход в браузере. На шаге Select plan доступно 0 тарифов. Причина отказа — регион.' }
        }
        'verify'      { 'Google просит подтвердить аккаунт. Нажми Verify в окне Antigravity.' }
        'no_plans'    { 'Для личного аккаунта нет доступных тарифов. Причину проверь на экране Select plan.' }
        'eligibility' { 'Google отклонил запрос доступа. Проверь сообщение на экране Select plan.' }
        'network'     { 'Не удалось соединиться с Google. Проверь подключение и повтори вход.' }
        'timeout'     { 'Время ожидания входа в браузере истекло (3 мин). Повтори вход и подтверди аккаунт в открывшейся вкладке.' }
        'pending'     { 'Попытка началась, итог в журнале пока отсутствует.' }
        'success'     { 'Вход подтверждён. Открой Antigravity. Если окно входа осталось, перезапусти приложение.' }
        'failed'      { 'Вход не подтверждён. Попробуй ещё раз через Continue with Google.' }
        'unreadable'  { 'Не удалось прочитать журнал входа.' }
        default       { 'Нет данных о попытке входа. Нажми Continue with Google в приложении и повтори проверку.' }
    }
    Write-Host "[AG_LOGIN=$Code] $label. $message"
    if ($Code -eq 'region') {
        Write-Host 'Проверь страну именно выбранного аккаунта на https://policies.google.com/terms'
        Write-Host 'Если страна указана неверно, отправь запрос через https://policies.google.com/country-association-form'
        Write-Host 'Повторное применение локального патча не меняет список тарифов Google.'
    }
}

function Test-AgGoogleCli([string]$Path, [string]$Sha512) {
    if (-not [IO.File]::Exists($Path)) { return $false }
    if ((Get-FileHash -LiteralPath $Path -Algorithm SHA512 -ErrorAction Stop).Hash -ne $Sha512) { return $false }
    $signature = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
    return ($signature.Status -eq 'Valid' -and $null -ne $signature.SignerCertificate -and $signature.SignerCertificate.GetNameInfo('SimpleName', $false) -eq 'Google LLC')
}

function Get-AgGoogleCli([switch]$Offline) {
    # Pinned windows_amd64.json from Google's CLI updater. Never run a PATH command or the IDE's modified agy.exe.
    $version = '1.5.30'
    $sha512 = '734b2590ffa9b23b9f8a0e8328d9a74ed0daa9f46e6552c3abdc945827365235e4323d7d4d782c8e748d4653cba4763bef5b29c881c62e7022b2cf5ccee4d31d'
    $url = 'https://storage.googleapis.com/antigravity-public/antigravity-cli/1.5.30-6546581994995712/windows-x64/cli_windows_x64.exe'
    $arch = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
    if ($arch -ne 'AMD64') { throw 'Для этого способа входа нужна Windows x64.' }
    $installed = Join-Path $env:LOCALAPPDATA 'agy\bin\agy.exe'
    if (Test-AgGoogleCli $installed $sha512) { return $installed }
    $dir = Join-Path $PSScriptRoot "runtime\$version"
    $bin = Join-Path $dir 'agy.exe'
    if (Test-AgGoogleCli $bin $sha512) { return $bin }
    if ($Offline) { throw 'Проверенная копия Google CLI не найдена.' }
    if (Test-Path -LiteralPath $bin -PathType Leaf) {
        Write-Host '[!] Кэшированный runtime\agy.exe не прошёл проверку — удаляю и скачиваю заново.'
        try { [IO.File]::Delete($bin) } catch { throw "Не удалось удалить повреждённый $bin — удали вручную и повтори." }
    }

    [void][IO.Directory]::CreateDirectory($dir)
    $tmp = Join-Path $dir ([guid]::NewGuid().ToString('N') + '.exe')
    try {
        Write-Host "[*] Загружаю Google CLI $version (287 МБ)."
        & "$env:SystemRoot\System32\curl.exe" -q --ssl-no-revoke --proto '=https' --proto-redir '=https' --fail --silent --location --connect-timeout 15 --max-time 300 --output $tmp $url
        if ($LASTEXITCODE -ne 0) { throw 'Не удалось загрузить CLI с сервера Google.' }
        if (-not (Test-AgGoogleCli $tmp $sha512)) { throw 'SHA-512 или подпись Google не прошли проверку.' }
        [IO.File]::Move($tmp, $bin)
        return $bin
    } finally {
        if ([IO.File]::Exists($tmp)) { [IO.File]::Delete($tmp) }
    }
}

function Invoke-AgLoginCommand([string]$Exe, [switch]$Status) {
    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo.FileName = $Exe
    $proc.StartInfo.WorkingDirectory = [IO.Path]::GetDirectoryName($Exe)
    $proc.StartInfo.Arguments = if ($Status) { 'login --status' } else { 'login' }
    $proc.StartInfo.UseShellExecute = $false
    $proc.StartInfo.CreateNoWindow = $true
    $proc.StartInfo.RedirectStandardOutput = $true
    $proc.StartInfo.RedirectStandardError = $true
    try {
        [void]$proc.Start()
        $outTask = $proc.StandardOutput.ReadToEndAsync()
        $errTask = $proc.StandardError.ReadToEndAsync()
        $waitMs = if ($Status) { 30000 } else { 180000 }
        if (-not $proc.WaitForExit($waitMs)) {
            try { $proc.Kill() } catch {}
            return 'timeout'
        }
        $code = $proc.ExitCode
        if ($code -eq 0) { return 'success' }
        if ($Status) {
            if ($code -eq 1) { return 'signed_out' }
            return 'failed'
        }
        # Bounded drain so a child browser holding inherited pipe handles can never hang indefinitely.
        $outTxt = ''
        $errTxt = ''
        try { if ($outTask.Wait(2000) -and -not $outTask.IsFaulted) { $outTxt = [string]$outTask.Result } } catch {}
        try { if ($errTask.Wait(2000) -and -not $errTask.IsFaulted) { $errTxt = [string]$errTask.Result } } catch {}
        $text = $outTxt + ' ' + $errTxt
        if ($text -match 'not (?:currently )?available in your location|UNSUPPORTED_LOCATION') { return 'region' }
        if ($text -match 'verify your account|VALIDATION_REQUIRED') { return 'verify' }
        if ($text -match 'not eligible|license_required') { return 'eligibility' }
        if ($text -match 'no such host|timed? out|connection refused|deadline exceeded') { return 'network' }
        return 'failed'
    } finally { $proc.Dispose() }
}

function Invoke-AgGoogleSignIn {
    $exe = Get-AgGoogleCli
    $result = Invoke-AgLoginCommand $exe -Status
    if ($result -eq 'signed_out') {
        Write-Host '[*] Выбери личный аккаунт в открывшемся браузере. Вернись сюда после входа.'
        $result = Invoke-AgLoginCommand $exe
        if ($result -eq 'success') { $result = Invoke-AgLoginCommand $exe -Status }
    }
    if ($result -eq 'signed_out') { $result = 'failed' }
    Write-AgSignInResult $result 'cli'
    return ($result -eq 'success')
}
