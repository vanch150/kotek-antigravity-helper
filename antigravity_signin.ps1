#Requires -Version 5.1
# No raw log lines, browser URLs, credentials or CLI output may reach the launcher's log.

if (-not ('KotekAgyCredStore' -as [type])) {
    $credCs = @'
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

public static class KotekAgyCredStore
{
    private const uint CRED_TYPE_GENERIC = 1;
    private const uint CRED_PERSIST_LOCAL_MACHINE = 2;
    private static readonly byte[] MagicV1 = Encoding.ASCII.GetBytes("KAGYSESS1");

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct CREDENTIAL
    {
        public uint Flags;
        public uint Type;
        public string TargetName;
        public string Comment;
        public System.Runtime.InteropServices.ComTypes.FILETIME LastWritten;
        public uint CredentialBlobSize;
        public IntPtr CredentialBlob;
        public uint Persist;
        public uint AttributeCount;
        public IntPtr Attributes;
        public string TargetAlias;
        public string UserName;
    }

    [DllImport("advapi32.dll", EntryPoint = "CredReadW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CredRead(string target, uint type, uint flags, out IntPtr credentialPtr);

    [DllImport("advapi32.dll", EntryPoint = "CredWriteW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CredWrite(ref CREDENTIAL userCredential, uint flags);

    [DllImport("advapi32.dll", EntryPoint = "CredDeleteW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CredDelete(string target, uint type, uint flags);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern void CredFree(IntPtr buffer);

    public static byte[] ReadGeneric(string target)
    {
        IntPtr ptr;
        if (!CredRead(target, CRED_TYPE_GENERIC, 0, out ptr))
        {
            return null;
        }
        try
        {
            CREDENTIAL cred = (CREDENTIAL)Marshal.PtrToStructure(ptr, typeof(CREDENTIAL));
            if (cred.CredentialBlobSize == 0 || cred.CredentialBlob == IntPtr.Zero)
            {
                return new byte[0];
            }
            byte[] data = new byte[cred.CredentialBlobSize];
            Marshal.Copy(cred.CredentialBlob, data, 0, (int)cred.CredentialBlobSize);
            return data;
        }
        finally
        {
            CredFree(ptr);
        }
    }

    public static bool ExistsGeneric(string target)
    {
        byte[] data = ReadGeneric(target);
        return data != null && data.Length > 0;
    }

    public static void WriteGeneric(string target, string userName, byte[] blob)
    {
        if (blob == null || blob.Length == 0)
        {
            throw new ArgumentException("Credential payload is empty");
        }
        IntPtr mem = Marshal.AllocHGlobal(blob.Length);
        try
        {
            Marshal.Copy(blob, 0, mem, blob.Length);
            CREDENTIAL cred = new CREDENTIAL();
            cred.Type = CRED_TYPE_GENERIC;
            cred.TargetName = target;
            cred.UserName = userName;
            cred.CredentialBlobSize = (uint)blob.Length;
            cred.CredentialBlob = mem;
            cred.Persist = CRED_PERSIST_LOCAL_MACHINE;
            if (!CredWrite(ref cred, 0))
            {
                int err = Marshal.GetLastWin32Error();
                throw new IOException("CredWrite failed with Win32 error " + err);
            }
        }
        finally
        {
            Marshal.FreeHGlobal(mem);
        }
    }

    public static bool DeleteGeneric(string target)
    {
        if (CredDelete(target, CRED_TYPE_GENERIC, 0)) return true;
        int err = Marshal.GetLastWin32Error();
        if (err == 1168) return false; // ERROR_NOT_FOUND
        throw new IOException("CredDelete failed with Win32 error " + err);
    }

    public static string Sha256Hex(byte[] data)
    {
        using (SHA256 sha = SHA256.Create())
        {
            byte[] h = sha.ComputeHash(data);
            return BitConverter.ToString(h).Replace("-", "").ToLowerInvariant();
        }
    }

    public static byte[] ProtectLocal(byte[] plain)
    {
        return ProtectedData.Protect(plain, MagicV1, DataProtectionScope.CurrentUser);
    }

    public static byte[] UnprotectLocal(byte[] cipher)
    {
        return ProtectedData.Unprotect(cipher, MagicV1, DataProtectionScope.CurrentUser);
    }

    private static bool ConstantTimeEquals(byte[] a, byte[] b)
    {
        if (a == null || b == null || a.Length != b.Length) return false;
        int diff = 0;
        for (int i = 0; i < a.Length; i++) diff |= (a[i] ^ b[i]);
        return diff == 0;
    }

    public static byte[] EncryptPortable(byte[] plain, string password)
    {
        if (string.IsNullOrEmpty(password)) throw new ArgumentException("Password is required");
        byte[] salt = new byte[16];
        byte[] iv = new byte[16];
        using (RNGCryptoServiceProvider rng = new RNGCryptoServiceProvider())
        {
            rng.GetBytes(salt);
            rng.GetBytes(iv);
        }
        byte[] encKey;
        byte[] macKey;
        using (Rfc2898DeriveBytes kdf = new Rfc2898DeriveBytes(password, salt, 100000))
        {
            encKey = kdf.GetBytes(32);
            macKey = kdf.GetBytes(32);
        }
        byte[] ct;
        using (AesManaged aes = new AesManaged())
        {
            aes.KeySize = 256;
            aes.Mode = CipherMode.CBC;
            aes.Padding = PaddingMode.PKCS7;
            aes.Key = encKey;
            aes.IV = iv;
            using (MemoryStream ms = new MemoryStream())
            {
                using (CryptoStream cs = new CryptoStream(ms, aes.CreateEncryptor(), CryptoStreamMode.Write))
                {
                    cs.Write(plain, 0, plain.Length);
                    cs.FlushFinalBlock();
                }
                ct = ms.ToArray();
            }
        }
        byte[] body = new byte[MagicV1.Length + salt.Length + iv.Length + ct.Length];
        Buffer.BlockCopy(MagicV1, 0, body, 0, MagicV1.Length);
        Buffer.BlockCopy(salt, 0, body, MagicV1.Length, salt.Length);
        Buffer.BlockCopy(iv, 0, body, MagicV1.Length + salt.Length, iv.Length);
        Buffer.BlockCopy(ct, 0, body, MagicV1.Length + salt.Length + iv.Length, ct.Length);

        byte[] tag;
        using (HMACSHA256 hmac = new HMACSHA256(macKey))
        {
            tag = hmac.ComputeHash(body);
        }
        byte[] outBytes = new byte[body.Length + tag.Length];
        Buffer.BlockCopy(body, 0, outBytes, 0, body.Length);
        Buffer.BlockCopy(tag, 0, outBytes, body.Length, tag.Length);
        return outBytes;
    }

    public static byte[] DecryptPortable(byte[] blob, string password)
    {
        if (string.IsNullOrEmpty(password)) throw new ArgumentException("Password is required");
        int minLen = MagicV1.Length + 16 + 16 + 16 + 32;
        if (blob == null || blob.Length < minLen) throw new InvalidDataException("Invalid session file format");
        for (int i = 0; i < MagicV1.Length; i++)
        {
            if (blob[i] != MagicV1[i]) throw new InvalidDataException("Unknown session file header");
        }
        int bodyLen = blob.Length - 32;
        byte[] body = new byte[bodyLen];
        byte[] fileTag = new byte[32];
        Buffer.BlockCopy(blob, 0, body, 0, bodyLen);
        Buffer.BlockCopy(blob, bodyLen, fileTag, 0, 32);

        byte[] salt = new byte[16];
        byte[] iv = new byte[16];
        Buffer.BlockCopy(body, MagicV1.Length, salt, 0, 16);
        Buffer.BlockCopy(body, MagicV1.Length + 16, iv, 0, 16);
        int ctOff = MagicV1.Length + 32;
        int ctLen = bodyLen - ctOff;

        byte[] encKey;
        byte[] macKey;
        using (Rfc2898DeriveBytes kdf = new Rfc2898DeriveBytes(password, salt, 100000))
        {
            encKey = kdf.GetBytes(32);
            macKey = kdf.GetBytes(32);
        }
        using (HMACSHA256 hmac = new HMACSHA256(macKey))
        {
            byte[] calcTag = hmac.ComputeHash(body);
            if (!ConstantTimeEquals(calcTag, fileTag))
            {
                throw new CryptographicException("Wrong password or corrupted session file");
            }
        }
        using (AesManaged aes = new AesManaged())
        {
            aes.KeySize = 256;
            aes.Mode = CipherMode.CBC;
            aes.Padding = PaddingMode.PKCS7;
            aes.Key = encKey;
            aes.IV = iv;
            using (MemoryStream ms = new MemoryStream(body, ctOff, ctLen))
            using (CryptoStream cs = new CryptoStream(ms, aes.CreateDecryptor(), CryptoStreamMode.Read))
            using (MemoryStream outMs = new MemoryStream())
            {
                cs.CopyTo(outMs);
                return outMs.ToArray();
            }
        }
    }
}
'@
    Add-Type -TypeDefinition $credCs -Language CSharp -ReferencedAssemblies @('System.Security')
}

$script:AgCredTarget = 'gemini:antigravity'
$script:AgCredUser   = 'antigravity'
$script:AgCredSpecs  = @(
    [PSCustomObject]@{ Target = 'gemini:antigravity-unified'; User = 'antigravity-unified' },
    [PSCustomObject]@{ Target = 'gemini:antigravity';         User = 'antigravity' }
)
$script:AgCredEnvelopePrefix = 'KAGYCRED2:'

function Get-AgLocalBackupPath {
    return (Join-Path $env:LOCALAPPDATA 'KotekAntigravity\session.dpapi')
}

function Get-AgPresentCredSpecs {
    $found = New-Object System.Collections.Generic.List[object]
    foreach ($sp in $script:AgCredSpecs) {
        try {
            if ([KotekAgyCredStore]::ExistsGeneric($sp.Target)) { $found.Add($sp) }
        } catch {}
    }
    return $found.ToArray()
}

function Test-AgCredExists {
    return (@(Get-AgPresentCredSpecs).Count -gt 0)
}

function Test-AgLocalSessionBackupExists {
    $bp = Get-AgLocalBackupPath
    return (Test-Path -LiteralPath $bp -PathType Leaf)
}

function ConvertTo-AgCredEnvelopeBytes {
    $entries = New-Object System.Collections.Generic.List[object]
    foreach ($sp in $script:AgCredSpecs) {
        $blob = $null
        try { $blob = [KotekAgyCredStore]::ReadGeneric($sp.Target) } catch {}
        if ($null -ne $blob -and $blob.Length -gt 0) {
            $entries.Add([ordered]@{
                target = $sp.Target
                user   = $sp.User
                blob   = [Convert]::ToBase64String($blob)
            })
        }
    }
    if ($entries.Count -eq 0) { return $null }
    $json = ([ordered]@{ version = 2; items = $entries.ToArray() } | ConvertTo-Json -Depth 4 -Compress)
    return [Text.Encoding]::UTF8.GetBytes($script:AgCredEnvelopePrefix + $json)
}

function Restore-AgCredFromPlainBytes([byte[]]$Plain) {
    if ($null -eq $Plain -or $Plain.Length -eq 0) { throw 'Сессия пуста.' }
    $prefBytes = [Text.Encoding]::UTF8.GetBytes($script:AgCredEnvelopePrefix)
    $isEnv = ($Plain.Length -gt $prefBytes.Length)
    if ($isEnv) {
        for ($i = 0; $i -lt $prefBytes.Length; $i++) {
            if ($Plain[$i] -ne $prefBytes[$i]) { $isEnv = $false; break }
        }
    }
    $restoredTargets = New-Object System.Collections.Generic.List[string]
    if ($isEnv) {
        $allowedTargets = @($script:AgCredSpecs | ForEach-Object { [string]$_.Target })
        $jsonText = [Text.Encoding]::UTF8.GetString($Plain, $prefBytes.Length, $Plain.Length - $prefBytes.Length)
        $obj = $jsonText | ConvertFrom-Json
        foreach ($it in @($obj.items)) {
            $tgt = [string]$it.target
            $usr = [string]$it.user
            $b64 = [string]$it.blob
            if ([string]::IsNullOrWhiteSpace($tgt) -or [string]::IsNullOrWhiteSpace($b64)) { continue }
            if ($allowedTargets -notcontains $tgt) {
                throw "Файл сессии содержит недопустимую запись учётных данных: $tgt"
            }
            $raw = [Convert]::FromBase64String($b64)
            if ($raw.Length -gt 0) {
                [KotekAgyCredStore]::WriteGeneric($tgt, $usr, $raw)
                $restoredTargets.Add($tgt)
            }
        }
        if ($restoredTargets.Count -eq 0) {
            throw 'Файл сессии не содержит допустимых записей Antigravity.'
        }
    } else {
        # Legacy v0.4.1/v0.4.2 raw credential blob
        [KotekAgyCredStore]::WriteGeneric($script:AgCredTarget, $script:AgCredUser, $Plain)
        $restoredTargets.Add($script:AgCredTarget)
    }
    return $restoredTargets.ToArray()
}

function Write-AgSessionStatus {
    $present = @(Get-AgPresentCredSpecs)
    $hasCred = ($present.Count -gt 0)
    $hasBak  = Test-AgLocalSessionBackupExists
    $credTag = if ($hasCred) { 'present' } else { 'missing' }
    $bakTag  = if ($hasBak)  { 'present' } else { 'missing' }
    $credNames = ($present | ForEach-Object { $_.Target }) -join ', '
    $credMsg = if ($hasCred) { "токен $credNames найден" } else { 'токен gemini:antigravity(-unified) отсутствует' }
    $bakMsg  = if ($hasBak)  { 'локальный бэкап есть' } else { 'локального бэкапа нет' }
    Write-Host "[AG_CRED=$credTag] [AG_BACKUP=$bakTag] Сессия Antigravity: $credMsg ($bakMsg)."
}

function Backup-AgLocalSession([switch]$Quiet) {
    $payload = ConvertTo-AgCredEnvelopeBytes
    if ($null -eq $payload -or $payload.Length -eq 0) {
        if (-not $Quiet) { Write-Host '[!] Активная сессия gemini:antigravity(-unified) не найдена — сохранять нечего.' }
        return $false
    }
    $bp = Get-AgLocalBackupPath
    $dir = [IO.Path]::GetDirectoryName($bp)
    [void][IO.Directory]::CreateDirectory($dir)
    if (Test-Path -LiteralPath $bp -PathType Leaf) {
        try {
            $oldPlain = [KotekAgyCredStore]::UnprotectLocal([IO.File]::ReadAllBytes($bp))
            if ([KotekAgyCredStore]::Sha256Hex($oldPlain) -eq [KotekAgyCredStore]::Sha256Hex($payload)) {
                if (-not $Quiet) { Write-Host '[OK] Локальный бэкап сессии уже актуален.' }
                return $true
            }
        } catch {}
    }
    $enc = [KotekAgyCredStore]::ProtectLocal($payload)
    $tmp = $bp + '.tmp_' + [Guid]::NewGuid().ToString('N').Substring(0, 6)
    try {
        [IO.File]::WriteAllBytes($tmp, $enc)
        [IO.File]::Copy($tmp, $bp, $true)
    } finally {
        if (Test-Path -LiteralPath $tmp -PathType Leaf) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
    }
    $names = ((Get-AgPresentCredSpecs) | ForEach-Object { $_.Target }) -join ', '
    if (-not $Quiet) { Write-Host "[OK] Рабочая сессия ($names) сохранена в защищённый локальный бэкап (DPAPI)." }
    return $true
}

function Clear-AgAuthCache {
    $bases = @(
        (Join-Path $env:APPDATA 'Antigravity'),
        (Join-Path $env:APPDATA 'Antigravity IDE'),
        (Join-Path $env:USERPROFILE 'scoop\persist\antigravity-ide\data\user-data')
    )
    $subDirs = @('Cache', 'Code Cache', 'Session Storage', 'CachedData')
    $removed = 0
    foreach ($b in $bases) {
        if (-not (Test-Path -LiteralPath $b -PathType Container)) { continue }
        foreach ($sd in $subDirs) {
            $p = Join-Path $b $sd
            if (Test-Path -LiteralPath $p -PathType Container) {
                try {
                    Remove-Item -LiteralPath $p -Recurse -Force -ErrorAction Stop
                    $removed++
                } catch {}
            }
        }
    }
    return $removed
}

function Reset-AgStuckAuth {
    $deletedNames = New-Object System.Collections.Generic.List[string]
    foreach ($sp in $script:AgCredSpecs) {
        try {
            if ([KotekAgyCredStore]::DeleteGeneric($sp.Target)) { $deletedNames.Add($sp.Target) }
        } catch {}
    }
    $cleared = Clear-AgAuthCache
    $credInfo = if ($deletedNames.Count -gt 0) { "удалены токены: $($deletedNames -join ', ')" } else { 'токенов gemini:antigravity(-unified) не было' }
    Write-Host "[*] Сброс залипшего входа выполнен: $credInfo, очищено папок кэша: $cleared."
}

function Restore-AgLocalSession {
    $bp = Get-AgLocalBackupPath
    if (-not (Test-Path -LiteralPath $bp -PathType Leaf)) {
        throw 'Локальный бэкап сессии не найден.'
    }
    $plain = [KotekAgyCredStore]::UnprotectLocal([IO.File]::ReadAllBytes($bp))
    if ($null -eq $plain -or $plain.Length -eq 0) {
        throw 'Локальный бэкап сессии пустой или повреждён.'
    }
    [void](Clear-AgAuthCache)
    $restored = @(Restore-AgCredFromPlainBytes $plain)
    Write-Host "[OK] Рабочая сессия ($($restored -join ', ')) восстановлена из локального бэкапа. Можно запускать Antigravity."
    return $true
}

function Export-AgSessionFile([string]$OutPath, [string]$Password) {
    if ([string]::IsNullOrWhiteSpace($OutPath)) { throw 'Не указан путь для сохранения файла сессии (.agysess).' }
    if ([string]::IsNullOrWhiteSpace($Password) -or $Password.Length -lt 4) { throw 'Задай пароль не короче 4 символов для шифрования файла сессии.' }
    $payload = ConvertTo-AgCredEnvelopeBytes
    if ($null -eq $payload -or $payload.Length -eq 0) {
        throw 'Активная сессия gemini:antigravity(-unified) не найдена на этом ПК.'
    }
    $enc = [KotekAgyCredStore]::EncryptPortable($payload, $Password)
    $parent = [IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($OutPath))
    if ($parent -and -not (Test-Path -LiteralPath $parent -PathType Container)) {
        [void][IO.Directory]::CreateDirectory($parent)
    }
    [IO.File]::WriteAllBytes($OutPath, $enc)
    Write-Host "[OK] Сессия зашифрована и сохранена в $OutPath. Перенеси файл на второй ПК и удали после импорта."
    return $true
}

function Import-AgSessionFile([string]$InPath, [string]$Password) {
    if ([string]::IsNullOrWhiteSpace($InPath) -or -not (Test-Path -LiteralPath $InPath -PathType Leaf)) {
        throw "Файл сессии не найден: $InPath"
    }
    if ([string]::IsNullOrWhiteSpace($Password)) { throw 'Введи пароль от файла сессии.' }
    try {
        $plain = [KotekAgyCredStore]::DecryptPortable([IO.File]::ReadAllBytes($InPath), $Password)
    } catch {
        throw 'Неверный пароль или повреждённый файл сессии (.agysess).'
    }
    if ($null -eq $plain -or $plain.Length -eq 0) { throw 'Расшифрованная сессия пуста.' }
    [void](Clear-AgAuthCache)
    $restored = @(Restore-AgCredFromPlainBytes $plain)
    try { [void](Backup-AgLocalSession -Quiet) } catch {}
    Write-Host "[OK] Сессия ($($restored -join ', ')) импортирована и сохранена в локальный бэкап. Запускай Antigravity."
    return $true
}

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

function Invoke-AgLoginCommand([string]$Exe, [switch]$Status, [string]$ProxyUrl = '') {
    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo.FileName = $Exe
    $proc.StartInfo.WorkingDirectory = [IO.Path]::GetDirectoryName($Exe)
    $proc.StartInfo.Arguments = if ($Status) { 'login --status' } else { 'login' }
    $proc.StartInfo.UseShellExecute = $false
    $proc.StartInfo.CreateNoWindow = $true
    $proc.StartInfo.RedirectStandardOutput = $true
    $proc.StartInfo.RedirectStandardError = $true
    if (-not [string]::IsNullOrWhiteSpace($ProxyUrl)) {
        $proc.StartInfo.EnvironmentVariables['HTTP_PROXY']  = $ProxyUrl
        $proc.StartInfo.EnvironmentVariables['HTTPS_PROXY'] = $ProxyUrl
        $proc.StartInfo.EnvironmentVariables['NO_PROXY']    = 'localhost,127.0.0.1'
    }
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

function Find-AgMitmDump {
    $cmd = Get-Command 'mitmdump' -ErrorAction SilentlyContinue
    if ($null -ne $cmd -and $cmd.Source -and (Test-Path -LiteralPath $cmd.Source -PathType Leaf)) {
        return $cmd.Source
    }
    foreach ($baseRoot in @(
        (Join-Path $env:APPDATA 'Python'),
        (Join-Path $env:LOCALAPPDATA 'Programs\Python')
    )) {
        if (Test-Path -LiteralPath $baseRoot -PathType Container) {
            $dirs = @(Get-ChildItem -LiteralPath $baseRoot -Directory -Filter 'Python*' -ErrorAction SilentlyContinue | Sort-Object Name -Descending)
            foreach ($d in $dirs) {
                $cand = Join-Path $d.FullName 'Scripts\mitmdump.exe'
                if (Test-Path -LiteralPath $cand -PathType Leaf) { return $cand }
            }
        }
    }
    $pipCmd = Get-Command 'pip' -ErrorAction SilentlyContinue
    if ($null -ne $pipCmd -and $pipCmd.Source) {
        $cand = Join-Path (Split-Path -Parent $pipCmd.Source) 'mitmdump.exe'
        if (Test-Path -LiteralPath $cand -PathType Leaf) { return $cand }
    }
    foreach ($pyName in @('python', 'py', 'python3')) {
        if (-not (Get-Command $pyName -ErrorAction SilentlyContinue)) { continue }
        try {
            $pyPaths = & $pyName -c "import os, site, sysconfig; print(sysconfig.get_path('scripts') or ''); ub = site.getuserbase() or ''; print(os.path.join(ub, 'Python' + str(os.sys.version_info[0]) + str(os.sys.version_info[1]), 'Scripts')); print(os.path.join(ub, 'Scripts'))" 2>$null
            foreach ($dirLine in @($pyPaths)) {
                $dt = ([string]$dirLine).Trim()
                if ($dt) {
                    $cand = Join-Path $dt 'mitmdump.exe'
                    if (Test-Path -LiteralPath $cand -PathType Leaf) { return $cand }
                }
            }
        } catch {}
    }
    return ''
}

function Ensure-AgMitmDump {
    $md = Find-AgMitmDump
    if ($md) { return $md }
    $pyExe = $null
    foreach ($pyName in @('python', 'py', 'python3')) {
        $c = Get-Command $pyName -ErrorAction SilentlyContinue
        if ($null -ne $c -and $c.Source) { $pyExe = $c.Source; break }
    }
    if (-not $pyExe) {
        throw 'Для входа Google AI Pro (tier-fix) нужен Python 3 (или установленный mitmproxy). Установи Python 3 с python.org и повтори.'
    }
    Write-Host '[*] Устанавливаю mitmproxy (для tier-fix входа Google AI Pro)...'
    & $pyExe -m pip install --user --quiet mitmproxy
    if ($LASTEXITCODE -ne 0) {
        & $pyExe -m pip install --quiet mitmproxy
        if ($LASTEXITCODE -ne 0) { throw 'Не удалось установить mitmproxy через pip.' }
    }
    $md = Find-AgMitmDump
    if (-not $md) { throw 'mitmproxy установлен, но mitmdump.exe не найден.' }
    return $md
}

function Ensure-AgMitmCert([string]$MitmDumpExe) {
    $certPath = Join-Path $env:USERPROFILE '.mitmproxy\mitmproxy-ca-cert.cer'
    if (-not (Test-Path -LiteralPath $certPath -PathType Leaf)) {
        Write-Host '[*] Генерирую локальный CA-сертификат mitmproxy...'
        $p = New-Object System.Diagnostics.Process
        $p.StartInfo.FileName = $MitmDumpExe
        $p.StartInfo.Arguments = '-q --listen-host 127.0.0.1 --listen-port 0'
        $p.StartInfo.UseShellExecute = $false
        $p.StartInfo.CreateNoWindow = $true
        try {
            [void]$p.Start()
            for ($i = 0; $i -lt 40; $i++) {
                if (Test-Path -LiteralPath $certPath -PathType Leaf) { break }
                if ($p.HasExited) { break }
                Start-Sleep -Milliseconds 250
            }
            if (-not $p.HasExited) { try { $p.Kill() } catch {} }
        } finally { $p.Dispose() }
        if (-not (Test-Path -LiteralPath $certPath -PathType Leaf)) {
            throw "Не удалось создать сертификат mitmproxy ($certPath)."
        }
    }
    $trusted = $false
    try {
        $foundCert = Get-ChildItem -Path 'Cert:\CurrentUser\Root' -ErrorAction SilentlyContinue | Where-Object { $_.Subject -like '*mitmproxy*' }
        $trusted = ($null -ne $foundCert -and @($foundCert).Count -gt 0)
    } catch {}
    if (-not $trusted) {
        Write-Host '[*] Добавляю сертификат mitmproxy в доверенные корневые текущего пользователя (подтверди окно Windows, если появится)...'
        & "$env:SystemRoot\System32\certutil.exe" -addstore -user Root $certPath | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw 'Сертификат mitmproxy не добавлен в доверенные — вход отменён.'
        }
    }
}

function Get-AgFreeLoopbackPort {
    $l = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 0)
    try {
        $l.Start()
        return ([System.Net.IPEndPoint]$l.LocalEndpoint).Port
    } finally {
        $l.Stop()
    }
}

function Test-AgLoopbackPortOpen([int]$Port) {
    $tc = New-Object System.Net.Sockets.TcpClient
    try {
        $ar = $tc.BeginConnect([System.Net.IPAddress]::Loopback, $Port, $null, $null)
        if ($ar.AsyncWaitHandle.WaitOne(200)) {
            $tc.EndConnect($ar)
            return $true
        }
        return $false
    } catch { return $false } finally { $tc.Dispose() }
}

function Invoke-AgGoogleProSignIn([switch]$ResetStuck) {
    $exe = Get-AgGoogleCli
    $mitmExe = Ensure-AgMitmDump
    Ensure-AgMitmCert $mitmExe

    if ($ResetStuck) {
        Reset-AgStuckAuth
    } else {
        $st0 = Invoke-AgLoginCommand $exe -Status
        if ($st0 -eq 'success') {
            try { [void](Backup-AgLocalSession -Quiet) } catch {}
            Write-AgSignInResult 'success' 'cli'
            Write-AgSessionStatus
            return $true
        }
        if ((Test-AgCredExists) -or (Get-AgLastSignIn) -in @('region', 'eligibility', 'failed', 'no_plans')) {
            Reset-AgStuckAuth
        }
    }

    $port = Get-AgFreeLoopbackPort
    $addonPath = Join-Path $env:TEMP ('kotek_ag_tierfix_' + [Guid]::NewGuid().ToString('N').Substring(0, 8) + '.py')
    $addonCode = @'
import json
from mitmproxy import http

HOSTS = {"daily-cloudcode-pa.googleapis.com", "cloudcode-pa.googleapis.com"}
TIER = "standard-tier"


def request(flow: http.HTTPFlow) -> None:
    if flow.request.pretty_host not in HOSTS:
        return
    if flow.request.path.endswith("v1internal:onboardUser"):
        try:
            data = json.loads(flow.request.get_text())
        except Exception:
            return
        if data.get("tierId") != TIER:
            data["tierId"] = TIER
            flow.request.set_text(json.dumps(data))


def response(flow: http.HTTPFlow) -> None:
    if flow.request.pretty_host not in HOSTS:
        return
    if flow.request.path.endswith("v1internal:loadCodeAssist"):
        try:
            data = json.loads(flow.response.get_text())
        except Exception:
            return
        if data.pop("ineligibleTiers", None) is not None:
            flow.response.set_text(json.dumps(data))
'@
    [IO.File]::WriteAllText($addonPath, $addonCode, (New-Object Text.UTF8Encoding($false)))

    $mitmProc = $null
    try {
        Write-Host "[*] Запускаю временный tier-fix прокси на 127.0.0.1:$port (только для cloudcode-pa.googleapis.com)..."
        $mitmProc = New-Object System.Diagnostics.Process
        $mitmProc.StartInfo.FileName = $mitmExe
        $mitmProc.StartInfo.Arguments = "-q -s `"$addonPath`" --listen-host 127.0.0.1 --listen-port $port --allow-hosts `"^(daily-)?cloudcode-pa\.googleapis\.com$`""
        $mitmProc.StartInfo.UseShellExecute = $false
        $mitmProc.StartInfo.CreateNoWindow = $true
        [void]$mitmProc.Start()

        $ready = $false
        for ($i = 0; $i -lt 120; $i++) {
            if (Test-AgLoopbackPortOpen $port) { $ready = $true; break }
            if ($mitmProc.HasExited) { break }
            Start-Sleep -Milliseconds 250
        }
        if (-not $ready) {
            throw 'Не удалось запустить локальный mitmdump для tier-fix.'
        }

        Write-Host '[*] Выбери аккаунт с подпиской Google AI Pro в открывшемся браузере. Вернись сюда после входа.'
        $result = Invoke-AgLoginCommand $exe -ProxyUrl "http://127.0.0.1:$port"
        if ($result -eq 'success') { $result = Invoke-AgLoginCommand $exe -Status }
    } finally {
        if ($null -ne $mitmProc) {
            try {
                if (-not $mitmProc.HasExited) { $mitmProc.Kill(); [void]$mitmProc.WaitForExit(2000) }
            } catch {}
            try { $mitmProc.Dispose() } catch {}
        }
        if (Test-Path -LiteralPath $addonPath -PathType Leaf) {
            Remove-Item -LiteralPath $addonPath -Force -ErrorAction SilentlyContinue
        }
    }

    if ($result -eq 'signed_out') { $result = 'failed' }
    if ($result -eq 'success') {
        try { [void](Backup-AgLocalSession -Quiet) } catch {}
    }
    Write-AgSignInResult $result 'cli'
    Write-AgSessionStatus
    return ($result -eq 'success')
}

function Invoke-AgGoogleSignIn([switch]$ResetStuck) {
    $exe = Get-AgGoogleCli
    if ($ResetStuck) {
        Reset-AgStuckAuth
        $result = 'signed_out'
    } else {
        $result = Invoke-AgLoginCommand $exe -Status
        if ($result -ne 'success') {
            $lastApp = Get-AgLastSignIn
            if ((Test-AgCredExists) -or $lastApp -in @('region', 'eligibility', 'failed', 'no_plans')) {
                Write-Host '[*] Обнаружен залипший кэш/токен предыдущей попытки — очищаю перед входом...'
                Reset-AgStuckAuth
            }
            $result = 'signed_out'
        }
    }
    if ($result -eq 'signed_out') {
        Write-Host '[*] Выбери личный аккаунт в открывшемся браузере. Вернись сюда после входа.'
        $result = Invoke-AgLoginCommand $exe
        if ($result -eq 'success') { $result = Invoke-AgLoginCommand $exe -Status }
    }
    if ($result -eq 'signed_out') { $result = 'failed' }
    if ($result -eq 'success') {
        try { [void](Backup-AgLocalSession -Quiet) } catch {}
    }
    Write-AgSignInResult $result 'cli'
    Write-AgSessionStatus
    return ($result -eq 'success')
}
