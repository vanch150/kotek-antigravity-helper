#Requires -Version 5.1
param(
    [ValidateSet('menu', 'status', 'patch', 'restore', 'close', 'diagnose', 'login', 'relogin', 'login-pro', 'backup-session', 'restore-session', 'export-session', 'import-session')]
    [string]$Action = 'menu',
    [ValidateSet('all', 'ide', 'cli', 'manager', 'extension')]
    [string]$Target = 'all',
    [string]$SignaturesPath = '',
    [string]$SignaturesUrl = 'https://raw.githubusercontent.com/vanch150/kotek-antigravity-helper/main/signatures.json',
    [switch]$Offline,
    [switch]$ForceClose,
    [string]$CustomPath = '',
    [string]$SessionFile = '',
    [string]$SessionPassword = ''
)

try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch {}
$ErrorActionPreference = 'Stop'

$script:HelperRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$script:HelperVersion = '0.4.0'
$verTxtPath = Join-Path $script:HelperRoot 'version.txt'
if (Test-Path -LiteralPath $verTxtPath -PathType Leaf) {
    try {
        $vRead = ([string](Get-Content -LiteralPath $verTxtPath -TotalCount 1 -Encoding UTF8)).Trim()
        if ($vRead) { $script:HelperVersion = $vRead }
    } catch {}
}
if ([string]::IsNullOrWhiteSpace($SignaturesPath)) {
    $SignaturesPath = Join-Path $script:HelperRoot 'signatures.json'
}

function Write-Info([string]$Msg) { Write-Host "[*] $Msg" -ForegroundColor Cyan }
function Write-Ok([string]$Msg)   { Write-Host "[OK] $Msg" -ForegroundColor Green }
function Write-Warn([string]$Msg) { Write-Host "[!] $Msg" -ForegroundColor Yellow }
function Write-Err([string]$Msg)  { Write-Host "[X] $Msg" -ForegroundColor Red }

$signInScript = Join-Path $script:HelperRoot 'antigravity_signin.ps1'
$script:HasSignIn = $false
if (Test-Path -LiteralPath $signInScript -PathType Leaf) {
    . $signInScript
    if ((Get-Command Get-AgLastSignIn -ErrorAction SilentlyContinue) -and
        (Get-Command Write-AgSignInResult -ErrorAction SilentlyContinue) -and
        (Get-Command Invoke-AgGoogleSignIn -ErrorAction SilentlyContinue)) {
        $script:HasSignIn = $true
    }
}

function Resolve-AgSessionPassword([string]$Explicit = '') {
    if (-not [string]::IsNullOrWhiteSpace($Explicit)) { return $Explicit }
    $fromEnv = [string]$env:KOTEK_AG_SESS_PASS
    if (-not [string]::IsNullOrWhiteSpace($fromEnv)) {
        $env:KOTEK_AG_SESS_PASS = ''
        return $fromEnv
    }
    return ''
}

function Read-AgPasswordPrompt([string]$PromptText) {
    $sec = Read-Host -Prompt $PromptText -AsSecureString
    $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
    try { return [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr) }
    finally { [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
}

# Fast native C# 5 PE executable-section scanner (single-pass section read, in-place patch & slice verify)
if (-not ('KotekAgyPeScanner' -as [type])) {
    $csCode = @'
using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;

public static class KotekAgyPeScanner
{
    public sealed class ScanResult
    {
        public string Status;
        public int Offset;
        public string Arch;
        public string Error;
    }

    private sealed class ExecSection
    {
        public long FileOffset;
        public byte[] Data;
    }

    private static string GetArch(ushort machine)
    {
        if (machine == 0x8664) return "x64";
        if (machine == 0xAA64) return "arm64";
        if (machine == 0x014C) return "x86";
        return "other";
    }

    public static bool TryValidateHexPair(string findHex, string replaceHex)
    {
        try
        {
            byte[] fb, rb;
            bool[] fm, rm;
            ParseHex(findHex, out fb, out fm);
            ParseHex(replaceHex, out rb, out rm);
            if (fb.Length == 0 || fb.Length != rb.Length) return false;
            for (int i = 0; i < fm.Length; i++) { if (fm[i]) return true; }
            return false;
        }
        catch { return false; }
    }

    private static void ParseHex(string hex, out byte[] bytes, out bool[] mask)
    {
        string[] parts = (hex ?? "").Trim().Split(new char[] { ' ', '\t', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
        bytes = new byte[parts.Length];
        mask = new bool[parts.Length];
        for (int i = 0; i < parts.Length; i++)
        {
            if (parts[i] == "??" || parts[i] == "?")
            {
                bytes[i] = 0;
                mask[i] = false;
            }
            else
            {
                bytes[i] = Convert.ToByte(parts[i], 16);
                mask[i] = true;
            }
        }
    }

    private static int FindInBuffer(byte[] data, long fileOffsetBase, byte[] pat, bool[] mask, List<long> hits)
    {
        int patLen = pat.Length;
        if (patLen == 0 || data.Length < patLen) return 0;
        int end = data.Length - patLen;
        int anchorIdx = -1;
        for (int k = 0; k < patLen; k++)
        {
            if (mask[k]) { anchorIdx = k; break; }
        }
        if (anchorIdx < 0) return 0;
        byte anchorByte = pat[anchorIdx];

        int pos = anchorIdx;
        int maxAnchor = end + anchorIdx;
        while (pos <= maxAnchor)
        {
            int found = Array.IndexOf(data, anchorByte, pos, maxAnchor - pos + 1);
            if (found < 0) break;
            int cand = found - anchorIdx;
            bool ok = true;
            for (int j = 0; j < patLen; j++)
            {
                if (mask[j] && data[cand + j] != pat[j]) { ok = false; break; }
            }
            if (ok)
            {
                hits.Add(fileOffsetBase + cand);
                if (hits.Count > 1) return hits.Count;
            }
            pos = found + 1;
        }
        return hits.Count;
    }

    private static bool ReadExact(FileStream fs, byte[] buf, int count)
    {
        int off = 0;
        while (off < count)
        {
            int r = fs.Read(buf, off, count - off);
            if (r <= 0) return false;
            off += r;
        }
        return true;
    }

    private static string LoadExecSections(string filePath, out string arch, out List<ExecSection> sections, out string errMsg)
    {
        arch = "";
        sections = new List<ExecSection>();
        errMsg = null;
        try
        {
            using (FileStream fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
            {
                long fileLen = fs.Length;
                if (fileLen < 0x40) return "not_pe";
                byte[] dos = new byte[0x40];
                if (!ReadExact(fs, dos, 0x40) || dos[0] != 0x4D || dos[1] != 0x5A) return "not_pe";
                int peOff = BitConverter.ToInt32(dos, 0x3C);
                if (peOff <= 0 || (long)peOff + 24 > fileLen) return "not_pe";

                fs.Seek(peOff, SeekOrigin.Begin);
                byte[] peHdr = new byte[24];
                if (!ReadExact(fs, peHdr, 24) || peHdr[0] != 0x50 || peHdr[1] != 0x45 || peHdr[2] != 0 || peHdr[3] != 0) return "not_pe";

                ushort machine = BitConverter.ToUInt16(peHdr, 4);
                arch = GetArch(machine);
                ushort numSec = BitConverter.ToUInt16(peHdr, 6);
                ushort optSize = BitConverter.ToUInt16(peHdr, 20);
                long secTable = (long)peOff + 24 + optSize;
                if (numSec == 0 || secTable + (long)numSec * 40 > fileLen) return "ok";

                fs.Seek(secTable, SeekOrigin.Begin);
                byte[] secBytes = new byte[numSec * 40];
                if (!ReadExact(fs, secBytes, secBytes.Length)) return "not_pe";

                for (int i = 0; i < numSec; i++)
                {
                    int off = i * 40;
                    uint rawSize = BitConverter.ToUInt32(secBytes, off + 16);
                    uint rawPtr = BitConverter.ToUInt32(secBytes, off + 20);
                    uint chars = BitConverter.ToUInt32(secBytes, off + 36);
                    if ((chars & 0x20000000u) != 0 && rawSize > 0 && rawSize <= (uint)int.MaxValue && (long)rawPtr + (long)rawSize <= fileLen)
                    {
                        byte[] buf = new byte[rawSize];
                        fs.Seek((long)rawPtr, SeekOrigin.Begin);
                        if (ReadExact(fs, buf, (int)rawSize))
                        {
                            ExecSection es = new ExecSection();
                            es.FileOffset = (long)rawPtr;
                            es.Data = buf;
                            sections.Add(es);
                        }
                    }
                }
                return "ok";
            }
        }
        catch (Exception ex)
        {
            errMsg = ex.Message;
            return "error";
        }
    }

    public static string Sha256(string path)
    {
        using (SHA256 sha = SHA256.Create())
        using (FileStream fs = File.OpenRead(path))
        {
            byte[] h = sha.ComputeHash(fs);
            return BitConverter.ToString(h).Replace("-", "").ToLowerInvariant();
        }
    }

    public static ScanResult[] ScanBatch(string filePath, string[] findHexes, string[] replaceHexes, string[] expectedArches)
    {
        int n = findHexes != null ? findHexes.Length : 0;
        ScanResult[] results = new ScanResult[n];
        for (int i = 0; i < n; i++)
        {
            results[i] = new ScanResult();
            results[i].Offset = -1;
        }
        if (n == 0) return results;

        string arch;
        List<ExecSection> sections;
        string loadErr;
        string loadStatus = LoadExecSections(filePath, out arch, out sections, out loadErr);
        if (loadStatus != "ok")
        {
            for (int i = 0; i < n; i++)
            {
                results[i].Status = loadStatus;
                results[i].Error = loadErr;
            }
            return results;
        }

        for (int i = 0; i < n; i++)
        {
            ScanResult res = results[i];
            res.Arch = arch;
            try
            {
                string expArch = (expectedArches != null && i < expectedArches.Length) ? expectedArches[i] : "";
                if (!string.IsNullOrEmpty(expArch) && expArch != "any" && arch != expArch)
                {
                    res.Status = "arch_mismatch";
                    continue;
                }
                byte[] findBytes, repBytes;
                bool[] findMask, repMask;
                ParseHex(findHexes[i], out findBytes, out findMask);
                ParseHex(replaceHexes[i], out repBytes, out repMask);
                if (findBytes.Length != repBytes.Length || findBytes.Length == 0)
                {
                    res.Status = "error";
                    res.Error = "Length mismatch between find and replace patterns";
                    continue;
                }

                List<long> origHits = new List<long>();
                List<long> doneHits = new List<long>();
                for (int s = 0; s < sections.Count; s++)
                {
                    FindInBuffer(sections[s].Data, sections[s].FileOffset, findBytes, findMask, origHits);
                    FindInBuffer(sections[s].Data, sections[s].FileOffset, repBytes, repMask, doneHits);
                    if (origHits.Count > 1 || doneHits.Count > 1 || (origHits.Count > 0 && doneHits.Count > 0)) break;
                }

                if (origHits.Count > 1 || doneHits.Count > 1 || (origHits.Count > 0 && doneHits.Count > 0))
                {
                    res.Status = "ambiguous";
                }
                else if (origHits.Count == 0 && doneHits.Count == 1)
                {
                    res.Status = "already_patched";
                    res.Offset = (int)doneHits[0];
                }
                else if (origHits.Count == 0)
                {
                    res.Status = "no_match";
                }
                else
                {
                    res.Status = "ready";
                    res.Offset = (int)origHits[0];
                }
            }
            catch (Exception ex)
            {
                res.Status = "error";
                res.Error = ex.Message;
            }
        }
        return results;
    }

    public static ScanResult ApplyPatches(string filePath, string backupPath, int[] offsets, string[] findHexes, string[] replaceHexes, bool createBackup)
    {
        ScanResult res = new ScanResult();
        res.Offset = (offsets != null && offsets.Length > 0) ? offsets[0] : -1;
        if (offsets == null || offsets.Length == 0)
        {
            res.Status = "error";
            res.Error = "No patches specified";
            return res;
        }
        bool backupWritten = false;
        try
        {
            if (createBackup)
            {
                File.Copy(filePath, backupPath, true);
                if (Sha256(filePath) != Sha256(backupPath))
                {
                    try { File.Delete(backupPath); } catch { }
                    res.Status = "error";
                    res.Error = "Backup SHA-256 verification failed";
                    return res;
                }
                backupWritten = true;
            }

            List<byte[]> patches = new List<byte[]>(offsets.Length);
            List<bool[]> masks = new List<bool[]>(offsets.Length);

            using (FileStream fs = new FileStream(filePath, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            {
                for (int i = 0; i < offsets.Length; i++)
                {
                    byte[] findBytes, repBytes;
                    bool[] findMask, repMask;
                    ParseHex(findHexes[i], out findBytes, out findMask);
                    ParseHex(replaceHexes[i], out repBytes, out repMask);
                    if (findBytes.Length != repBytes.Length || findBytes.Length == 0)
                    {
                        throw new InvalidOperationException("Length mismatch between find and replace patterns");
                    }
                    long pos = (long)offsets[i];
                    if (pos < 0 || pos + repBytes.Length > fs.Length)
                    {
                        throw new IOException("Patch offset out of file bounds");
                    }
                    byte[] cur = new byte[repBytes.Length];
                    fs.Seek(pos, SeekOrigin.Begin);
                    if (!ReadExact(fs, cur, cur.Length))
                    {
                        throw new IOException("Failed to read target bytes before patch");
                    }
                    for (int j = 0; j < findBytes.Length; j++)
                    {
                        if (findMask[j] && cur[j] != findBytes[j])
                        {
                            throw new IOException("Pre-write verification mismatch at byte " + j);
                        }
                    }
                    for (int j = 0; j < repBytes.Length; j++)
                    {
                        if (repMask[j]) cur[j] = repBytes[j];
                    }
                    patches.Add(cur);
                    masks.Add(repMask);
                }

                for (int i = 0; i < offsets.Length; i++)
                {
                    fs.Seek((long)offsets[i], SeekOrigin.Begin);
                    fs.Write(patches[i], 0, patches[i].Length);
                }
                fs.Flush(true);

                for (int i = 0; i < offsets.Length; i++)
                {
                    byte[] verify = new byte[patches[i].Length];
                    fs.Seek((long)offsets[i], SeekOrigin.Begin);
                    if (!ReadExact(fs, verify, verify.Length))
                    {
                        throw new IOException("Failed to read back patched bytes");
                    }
                    for (int j = 0; j < verify.Length; j++)
                    {
                        if (masks[i][j] && verify[j] != patches[i][j])
                        {
                            throw new IOException("Post-write verification mismatch at byte " + j);
                        }
                    }
                }
            }
            res.Status = "patched";
            return res;
        }
        catch (Exception ex)
        {
            if (backupWritten && File.Exists(backupPath))
            {
                try { File.Copy(backupPath, filePath, true); } catch { }
            }
            res.Status = "error";
            res.Error = ex.Message;
            return res;
        }
    }

    public static ScanResult InspectOrPatch(string filePath, string backupPath, string findHex, string replaceHex, string expectedArch, bool dryRun, bool createBackup)
    {
        ScanResult[] batch = ScanBatch(filePath, new string[] { findHex }, new string[] { replaceHex }, new string[] { expectedArch });
        ScanResult res = batch[0];
        if (dryRun || res.Status != "ready") return res;
        ScanResult pres = ApplyPatches(filePath, backupPath, new int[] { res.Offset }, new string[] { findHex }, new string[] { replaceHex }, createBackup);
        pres.Arch = res.Arch;
        return pres;
    }
}
'@
    Add-Type -TypeDefinition $csCode -Language CSharp
}

function Test-SignaturesSchema($Parsed) {
    if ($null -eq $Parsed -or $null -eq $Parsed.rules) { return $false }
    if ($null -ne $Parsed.schema_version -and [int]$Parsed.schema_version -ne 2) { return $false }
    $enabledRules = @($Parsed.rules | Where-Object { $_.enabled -eq $true })
    if ($enabledRules.Count -eq 0) { return $false }
    foreach ($r in $enabledRules) {
        if ([string]::IsNullOrWhiteSpace([string]$r.id) -or
            [string]::IsNullOrWhiteSpace([string]$r.target) -or
            [string]::IsNullOrWhiteSpace([string]$r.find) -or
            [string]::IsNullOrWhiteSpace([string]$r.replace)) {
            return $false
        }
        if ($r.type -eq 'js_regex') {
            if ([string]::IsNullOrWhiteSpace([string]$r.done_literal)) { return $false }
        } else {
            if (-not [KotekAgyPeScanner]::TryValidateHexPair([string]$r.find, [string]$r.replace)) { return $false }
        }
    }
    return $true
}

function Sync-RemoteSignatures([string]$Url, [string]$LocalPath) {
    if ($Offline -or [string]::IsNullOrWhiteSpace($Url)) { return }
    $resp = $null
    $sr = $null
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        $req = [System.Net.HttpWebRequest]::Create($Url)
        $req.UserAgent = "KotekAntigravityHelper/$script:HelperVersion"
        $req.Timeout = 8000
        $req.ReadWriteTimeout = 8000
        $req.AutomaticDecompression = [System.Net.DecompressionMethods]::GZip -bor [System.Net.DecompressionMethods]::Deflate
        $resp = $req.GetResponse()
        $sr = New-Object System.IO.StreamReader($resp.GetResponseStream(), [System.Text.Encoding]::UTF8)
        $raw = $sr.ReadToEnd()
        $parsed = $raw | ConvertFrom-Json
        if (Test-SignaturesSchema $parsed) {
            $crlf = ($raw -replace '\r?\n', "`r`n")
            if (-not $crlf.EndsWith("`r`n")) { $crlf += "`r`n" }
            $tmpPath = $LocalPath + '.tmp_' + [Guid]::NewGuid().ToString('N').Substring(0, 6)
            try {
                [System.IO.File]::WriteAllText($tmpPath, $crlf, (New-Object System.Text.UTF8Encoding($false)))
                [System.IO.File]::Copy($tmpPath, $LocalPath, $true)
            } finally {
                if (Test-Path -LiteralPath $tmpPath -PathType Leaf) {
                    Remove-Item -LiteralPath $tmpPath -Force -ErrorAction SilentlyContinue
                }
            }
            Write-Ok "Сигнатуры обновлены с GitHub (обновлено: $($parsed.updated_at))"
        } else {
            Write-Warn "Онлайн signatures.json не прошёл проверку схемы — оставлен локальный файл."
        }
    } catch {
        Write-Info "Использую локальный signatures.json (онлайн-проверка пропущена)"
    } finally {
        if ($null -ne $sr) { try { $sr.Dispose() } catch {} }
        if ($null -ne $resp) { try { $resp.Close() } catch {} }
    }
}

$script:CustomTargetPath = ''

function Test-IsAntigravityProcess($Proc) {
    if ($null -eq $Proc) { return $false }
    $pn = [string]$Proc.ProcessName
    if ($pn -like 'Antigravity*' -or $pn -ieq 'agy') { return $true }
    if ($pn -like 'language_server*') {
        $exePath = ''
        try { $exePath = [string]$Proc.MainModule.FileName } catch {}
        if (-not $exePath) {
            $errBefore = $Error.Count
            try {
                $cim = Get-CimInstance -ClassName Win32_Process -Filter ("ProcessId = " + [int]$Proc.Id) -ErrorAction SilentlyContinue
                if ($null -ne $cim -and $cim.ExecutablePath) { $exePath = [string]$cim.ExecutablePath }
            } catch {} finally {
                while ($Error.Count -gt $errBefore) { $Error.RemoveAt(0) }
            }
        }
        if ($exePath) {
            if ($exePath -match '(?i)(Antigravity|[\\/]\.gemini[\\/])') { return $true }
            if ($script:CustomTargetPath -and ([string]::Equals($exePath, $script:CustomTargetPath, [System.StringComparison]::OrdinalIgnoreCase))) { return $true }
        }
    }
    return $false
}

function Test-AntigravityProcessesRunning {
    $found = New-Object System.Collections.Generic.List[string]
    foreach ($p in (Get-Process -ErrorAction SilentlyContinue)) {
        if (Test-IsAntigravityProcess $p) {
            $found.Add("$($p.ProcessName) (PID $($p.Id))")
        }
    }
    return $found.ToArray()
}

function Stop-AntigravityProcesses {
    $softProcs = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -like 'Antigravity*' })
    foreach ($p in $softProcs) {
        try {
            if ($p.MainWindowHandle -ne [IntPtr]::Zero) {
                [void]$p.CloseMainWindow()
            }
        } catch {}
    }
    if ($softProcs.Count -gt 0) {
        for ($w = 0; $w -lt 15; $w++) {
            $stillAg = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -like 'Antigravity*' })
            if ($stillAg.Count -eq 0) { break }
            Start-Sleep -Milliseconds 200
        }
    }
    $tkExe = "$env:SystemRoot\System32\taskkill.exe"
    $hasTk = Test-Path -LiteralPath $tkExe -PathType Leaf
    foreach ($p in (Get-Process -ErrorAction SilentlyContinue)) {
        if (Test-IsAntigravityProcess $p) {
            if ($hasTk) {
                try { & $tkExe /PID ([int]$p.Id) /T /F >$null 2>&1 } catch {}
            }
            try { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } catch {}
        }
    }
    Start-Sleep -Milliseconds 250
    $left = @(Test-AntigravityProcessesRunning)
    if ($left.Count -eq 0) {
        Write-Ok "Все процессы Antigravity закрыты."
        return $true
    }
    Write-Warn "Не удалось закрыть некоторые процессы: $($left -join ', ')"
    return $false
}

function Find-AntigravityLauncherExe {
    $roots = @(Get-AntigravitySearchRoots)
    $exeNames = @('Antigravity.exe', 'Antigravity IDE.exe')
    foreach ($r in $roots) {
        foreach ($en in $exeNames) {
            $p1 = Join-Path $r $en
            if (Test-Path -LiteralPath $p1 -PathType Leaf) { return [System.IO.Path]::GetFullPath($p1) }
        }
        foreach ($sub in (Get-ChildItem -LiteralPath $r -Directory -Filter '*Antigravity*' -ErrorAction SilentlyContinue)) {
            foreach ($en in $exeNames) {
                $p2 = Join-Path $sub.FullName $en
                if (Test-Path -LiteralPath $p2 -PathType Leaf) { return [System.IO.Path]::GetFullPath($p2) }
                $p3 = Join-Path $sub.FullName ("current\$en")
                if (Test-Path -LiteralPath $p3 -PathType Leaf) { return [System.IO.Path]::GetFullPath($p3) }
            }
        }
    }
    foreach ($regRoot in @(
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )) {
        foreach ($item in (Get-ItemProperty -Path $regRoot -ErrorAction SilentlyContinue)) {
            if ($item.DisplayName -and ($item.DisplayName -match '(?i)Antigravity') -and $item.DisplayIcon) {
                $ic = ([string]$item.DisplayIcon).Split(',')[0].Trim().Trim('"')
                if ($ic -match '(?i)Antigravity.*\.exe$' -and (Test-Path -LiteralPath $ic -PathType Leaf)) {
                    return [System.IO.Path]::GetFullPath($ic)
                }
            }
        }
    }
    return ''
}

function Get-AntigravitySearchRoots {
    $roots = New-Object System.Collections.Generic.List[string]
    foreach ($cand in @(
        (Join-Path $env:LOCALAPPDATA 'Programs'),
        $env:LOCALAPPDATA,
        $env:ProgramFiles,
        ${env:ProgramFiles(x86)},
        (Join-Path $env:USERPROFILE 'scoop\apps')
    )) {
        if ($cand -and (Test-Path -LiteralPath $cand -PathType Container)) { $roots.Add($cand) }
    }
    foreach ($regRoot in @(
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )) {
        foreach ($item in (Get-ItemProperty -Path $regRoot -ErrorAction SilentlyContinue)) {
            if ($item.DisplayName -and ($item.DisplayName -match '(?i)Antigravity')) {
                if ($item.InstallLocation -and (Test-Path -LiteralPath $item.InstallLocation -PathType Container)) {
                    $roots.Add($item.InstallLocation)
                }
            }
        }
    }
    return @($roots | Select-Object -Unique)
}

function Find-AntigravityTargets([string]$FilterTarget = 'all', [string]$OverridePath = '') {
    $results = New-Object System.Collections.Generic.List[object]
    $byPath  = @{}

    function Add-Target([string]$Kind, [string]$Path, [string[]]$ExtraKinds = @()) {
        if ([string]::IsNullOrWhiteSpace($Path)) { return }
        if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return }
        $full = [System.IO.Path]::GetFullPath($Path)
        $pathKey = $full.ToLowerInvariant()
        $allKinds = New-Object System.Collections.Generic.List[string]
        $allKinds.Add($Kind)
        foreach ($ek in $ExtraKinds) {
            if ($ek -and -not $allKinds.Contains($ek)) { $allKinds.Add($ek) }
        }
        if ($byPath.ContainsKey($pathKey)) {
            $existing = $byPath[$pathKey]
            foreach ($ak in $allKinds) {
                if (-not ($existing.Kinds -contains $ak)) {
                    $existing.Kinds = @($existing.Kinds) + $ak
                }
            }
            return
        }
        $obj = [PSCustomObject]@{
            Kind   = $Kind
            Kinds  = $allKinds.ToArray()
            Path   = $full
            Backup = ($full + '.agybak')
            HasBak = (Test-Path -LiteralPath ($full + '.agybak') -PathType Leaf)
        }
        $byPath[$pathKey] = $obj
        $results.Add($obj)
    }

    if (-not [string]::IsNullOrWhiteSpace($OverridePath)) {
        try { $script:CustomTargetPath = [System.IO.Path]::GetFullPath($OverridePath) } catch { $script:CustomTargetPath = $OverridePath }
        $k = $FilterTarget
        $extra = @()
        if ($k -eq 'all') {
            $leaf = [System.IO.Path]::GetFileName($OverridePath)
            if ($leaf -like '*.js') { $k = 'ide' }
            elseif ($leaf -like 'language_server*') { $k = 'manager' }
            elseif ($OverridePath -match '(?i)[\\/]\.gemini[\\/]') { $k = 'extension'; $extra = @('cli') }
            else { $k = 'cli'; $extra = @('extension') }
        }
        Add-Target $k $OverridePath $extra
        return $results.ToArray()
    }

    $roots = @(Get-AntigravitySearchRoots)

    if ($FilterTarget -in @('all', 'cli')) {
        $cliExtra = if ($FilterTarget -eq 'all') { @('extension') } else { @() }
        $cmd = Get-Command 'agy.exe' -ErrorAction SilentlyContinue
        if ($null -ne $cmd -and $cmd.Source) { Add-Target 'cli' $cmd.Source $cliExtra }
        foreach ($r in $roots) {
            foreach ($pat in @('agy\bin\agy.exe', 'agy\*\bin\agy.exe', 'agy*\agy.exe')) {
                foreach ($f in (Get-ChildItem -Path (Join-Path $r $pat) -File -ErrorAction SilentlyContinue)) {
                    Add-Target 'cli' $f.FullName $cliExtra
                }
            }
        }
    }

    if ($FilterTarget -in @('all', 'extension')) {
        $extExtra = if ($FilterTarget -eq 'all') { @('cli') } else { @() }
        Add-Target 'extension' (Join-Path $env:USERPROFILE '.gemini\bin\agy.exe') $extExtra
    }

    if ($FilterTarget -in @('all', 'manager')) {
        $mgrRelDirs = @(
            'resources\bin',
            'resources\app\extensions\antigravity\bin'
        )
        foreach ($r in $roots) {
            foreach ($relD in $mgrRelDirs) {
                $d1 = Join-Path $r $relD
                if (Test-Path -LiteralPath $d1 -PathType Container) {
                    foreach ($fLs in (Get-ChildItem -LiteralPath $d1 -Filter 'language_server*.exe' -File -ErrorAction SilentlyContinue)) {
                        Add-Target 'manager' $fLs.FullName
                    }
                }
            }
            foreach ($sub in (Get-ChildItem -LiteralPath $r -Directory -Filter '*Antigravity*' -ErrorAction SilentlyContinue)) {
                foreach ($relD in $mgrRelDirs) {
                    foreach ($baseSub in @($sub.FullName, (Join-Path $sub.FullName 'current'))) {
                        $dSub = Join-Path $baseSub $relD
                        if (Test-Path -LiteralPath $dSub -PathType Container) {
                            foreach ($fLs in (Get-ChildItem -LiteralPath $dSub -Filter 'language_server*.exe' -File -ErrorAction SilentlyContinue)) {
                                Add-Target 'manager' $fLs.FullName
                            }
                        }
                    }
                }
            }
        }
    }

    if ($FilterTarget -in @('all', 'ide')) {
        foreach ($r in $roots) {
            Add-Target 'ide' (Join-Path $r 'resources\app\out\main.js')
            foreach ($sub in (Get-ChildItem -LiteralPath $r -Directory -Filter '*Antigravity*' -ErrorAction SilentlyContinue)) {
                Add-Target 'ide' (Join-Path $sub.FullName 'resources\app\out\main.js')
                Add-Target 'ide' (Join-Path $sub.FullName 'current\resources\app\out\main.js')
            }
        }
    }

    return $results.ToArray()
}

function Clear-IdeJsCache {
    $bases = @(
        (Join-Path $env:APPDATA 'Antigravity'),
        (Join-Path $env:APPDATA 'Antigravity IDE'),
        (Join-Path $env:USERPROFILE 'scoop\persist\antigravity-ide\data\user-data')
    )
    foreach ($b in $bases) {
        foreach ($sub in @('CachedData', 'Code Cache\js')) {
            $p = Join-Path $b $sub
            if (Test-Path -LiteralPath $p -PathType Container) {
                Remove-Item -LiteralPath $p -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
    }
}

function Invoke-JsRegexPatch([string]$FilePath, [string]$BackupPath, $Rule, [bool]$DryRun, [bool]$CreateBackup = $true) {
    try {
        $txt = [System.IO.File]::ReadAllText($FilePath, [System.Text.Encoding]::UTF8)
        $origMatches = [regex]::Matches($txt, $Rule.find)
        $doneMatches = [regex]::Matches($txt, [regex]::Escape($Rule.done_literal))

        if ($origMatches.Count -gt 1 -or $doneMatches.Count -gt 1 -or ($origMatches.Count -gt 0 -and $doneMatches.Count -gt 0)) {
            return 'ambiguous'
        }
        if ($origMatches.Count -eq 0 -and $doneMatches.Count -eq 1) { return 'already_patched' }
        if ($origMatches.Count -eq 0) { return 'no_match' }
        if ($DryRun) { return 'ready' }

        if ($CreateBackup) {
            Copy-Item -LiteralPath $FilePath -Destination $BackupPath -Force -ErrorAction Stop
        }
        $newTxt = [regex]::Replace($txt, $Rule.find, $Rule.replace, 1)
        try {
            [System.IO.File]::WriteAllText($FilePath, $newTxt, (New-Object System.Text.UTF8Encoding($false)))
            Clear-IdeJsCache
            return 'patched'
        } catch {
            if (Test-Path -LiteralPath $BackupPath -PathType Leaf) {
                Copy-Item -LiteralPath $BackupPath -Destination $FilePath -Force -ErrorAction SilentlyContinue
            }
            return ('error: ' + $_.Exception.Message)
        }
    } catch {
        return ('error: ' + $_.Exception.Message)
    }
}

function Load-SignatureRules([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "Файл сигнатур не найден: $Path"
    }
    $raw = Get-Content -LiteralPath $Path -Raw -Encoding UTF8
    $json = $raw | ConvertFrom-Json
    return @($json.rules | Where-Object { $_.enabled -eq $true })
}

function Invoke-TargetScan($TargetObj, $AllRules) {
    $kinds = if ($TargetObj.Kinds -and @($TargetObj.Kinds).Count -gt 0) { @($TargetObj.Kinds) } else { @($TargetObj.Kind) }
    $jsRules = New-Object System.Collections.Generic.List[object]
    $peRules = New-Object System.Collections.Generic.List[object]
    foreach ($r in $AllRules) {
        if ($kinds -contains $r.target) {
            if ($r.type -eq 'js_regex') { $jsRules.Add($r) } else { $peRules.Add($r) }
        }
    }

    $scanByRuleId = @{}
    if ($peRules.Count -gt 0) {
        $fArr = New-Object string[] $peRules.Count
        $rArr = New-Object string[] $peRules.Count
        $aArr = New-Object string[] $peRules.Count
        for ($i = 0; $i -lt $peRules.Count; $i++) {
            $fArr[$i] = [string]$peRules[$i].find
            $rArr[$i] = [string]$peRules[$i].replace
            $aArr[$i] = [string]$peRules[$i].arch
        }
        $batchRes = [KotekAgyPeScanner]::ScanBatch($TargetObj.Path, $fArr, $rArr, $aArr)
        for ($i = 0; $i -lt $peRules.Count; $i++) {
            $scanByRuleId[$peRules[$i].id] = [PSCustomObject]@{
                Rule   = $peRules[$i]
                Status = $batchRes[$i].Status
                Offset = $batchRes[$i].Offset
                Error  = $batchRes[$i].Error
            }
        }
    }
    foreach ($jr in $jsRules) {
        $jst = Invoke-JsRegexPatch $TargetObj.Path $TargetObj.Backup $jr $true $false
        $jErr = ''
        if ($jst -like 'error:*') { $jErr = $jst.Substring(7); $jst = 'error' }
        $scanByRuleId[$jr.id] = [PSCustomObject]@{
            Rule   = $jr
            Status = $jst
            Offset = -1
            Error  = $jErr
        }
    }

    $groups = New-Object System.Collections.Generic.List[object]
    foreach ($k in $kinds) {
        $kRules = @($AllRules | Where-Object { $_.target -eq $k })
        if ($kRules.Count -eq 0) { continue }
        $patched = $null; $ready = $null; $ambig = $null; $arch = $null; $err = ''
        foreach ($kr in $kRules) {
            $sr = $scanByRuleId[$kr.id]
            if ($null -eq $sr) { continue }
            if ($sr.Status -eq 'error') {
                if (-not $err) { $err = $sr.Error }
            } elseif ($sr.Status -eq 'already_patched') {
                $patched = $sr; break
            } elseif ($sr.Status -eq 'ready' -and $null -eq $ready) {
                $ready = $sr
            } elseif ($sr.Status -eq 'ambiguous' -and $null -eq $ambig) {
                $ambig = $sr
            } elseif ($sr.Status -eq 'arch_mismatch' -and $null -eq $arch) {
                $arch = $sr
            }
        }
        $groups.Add([PSCustomObject]@{
            Kind    = $k
            Patched = $patched
            Ready   = $ready
            Ambig   = $ambig
            Arch    = $arch
            Error   = $err
        })
    }
    return $groups.ToArray()
}

function Invoke-HelperAction([string]$Act, [string]$Tgt, [string]$Override) {
    if ($Act -eq 'close') {
        return [bool](Stop-AntigravityProcesses)
    }

    if ($Act -in @('diagnose', 'login', 'relogin', 'login-pro', 'backup-session', 'restore-session', 'export-session', 'import-session')) {
        if (-not $script:HasSignIn) {
            Write-Err "Файл antigravity_signin.ps1 не найден или повреждён ($signInScript). Обнови модуль целиком из ZIP."
            return $false
        }
        if ($Act -eq 'diagnose') {
            Write-AgSignInResult (Get-AgLastSignIn)
            if (Test-AgCredExists) { try { [void](Backup-AgLocalSession -Quiet) } catch {} }
            Write-AgSessionStatus
            return $true
        }
        if ($Act -eq 'backup-session') {
            $okBak = Backup-AgLocalSession
            Write-AgSessionStatus
            return $okBak
        }
        if ($Act -eq 'export-session') {
            try {
                $pw = Resolve-AgSessionPassword $SessionPassword
                [void](Export-AgSessionFile $SessionFile $pw)
                return $true
            } catch {
                Write-Err $_.Exception.Message
                return $false
            }
        }
        if ($Act -in @('relogin', 'login-pro', 'restore-session', 'import-session') -or ($Act -eq 'login' -and $ForceClose)) {
            $running = @(Test-AntigravityProcessesRunning)
            if ($running.Count -gt 0 -and $ForceClose) {
                Write-Info 'Закрываю запущенные процессы Antigravity перед операцией с сессией...'
                [void](Stop-AntigravityProcesses)
                $running = @(Test-AntigravityProcessesRunning)
            }
            if ($running.Count -gt 0) {
                Write-Err "Закрой все процессы Antigravity перед операцией (иначе старый токен в памяти перезапишет изменения): $($running -join ', ')"
                return $false
            }
        }
        try {
            if ($Act -eq 'restore-session') {
                [void](Restore-AgLocalSession)
                Write-AgSessionStatus
                return $true
            }
            if ($Act -eq 'import-session') {
                $pw = Resolve-AgSessionPassword $SessionPassword
                [void](Import-AgSessionFile $SessionFile $pw)
                Write-AgSessionStatus
                return $true
            }
            if ($Offline) { throw 'Для входа нужен интернет. Убери параметр -Offline.' }
            if ($Act -eq 'login-pro') {
                return [bool](Invoke-AgGoogleProSignIn -ResetStuck)
            }
            if ($Act -eq 'relogin') {
                return [bool](Invoke-AgGoogleSignIn -ResetStuck)
            }
            return [bool](Invoke-AgGoogleSignIn)
        } catch {
            Write-Err $_.Exception.Message
            return $false
        }
    }

    if ($Act -in @('status','patch') -and $Tgt -in @('all','manager') -and -not $Override -and $script:HasSignIn) {
        Write-AgSignInResult (Get-AgLastSignIn)
        if (Test-AgCredExists) { try { [void](Backup-AgLocalSession -Quiet) } catch {} }
        Write-AgSessionStatus
    }
    $targets = @(Find-AntigravityTargets $Tgt $Override)
    if ($targets.Count -eq 0) {
        Write-Warn "Установленные компоненты Google Antigravity не найдены автоматически."
        Write-Info "Можно указать путь вручную: .\antigravity_helper.ps1 -Action $Act -Target cli -CustomPath 'C:\path\to\agy.exe'"
        return ($Act -eq 'status')
    }

    if ($Act -in @('patch', 'restore')) {
        $running = @(Test-AntigravityProcessesRunning)
        if ($running.Count -gt 0 -and $ForceClose) {
            Write-Info "Закрываю запущенные процессы Antigravity перед операцией..."
            [void](Stop-AntigravityProcesses)
            $running = @(Test-AntigravityProcessesRunning)
        }
        if ($running.Count -gt 0) {
            Write-Err "Закрой все процессы Antigravity перед операцией: $($running -join ', ')"
            return $false
        }
    }

    if ($Act -eq 'restore') {
        $restoreRules = @()
        try { $restoreRules = @(Load-SignatureRules $SignaturesPath) } catch {}
        $restored = 0
        $skippedStale = 0
        $restoreErrs = 0
        foreach ($t in $targets) {
            if (-not (Test-Path -LiteralPath $t.Backup -PathType Leaf)) { continue }
            $groups = @(Invoke-TargetScan $t $restoreRules)
            if ($groups.Count -gt 0) {
                $isPatchedNow = $false
                $isReadyNow   = $false
                foreach ($g in $groups) {
                    if ($null -ne $g.Patched) { $isPatchedNow = $true }
                    if ($null -ne $g.Ready)   { $isReadyNow   = $true }
                }
                if (-not $isPatchedNow) {
                    $skippedStale++
                    if ($isReadyNow) {
                        Remove-Item -LiteralPath $t.Backup -Force -ErrorAction SilentlyContinue
                        Write-Info "[$($t.Kind)] Файл уже оригинальный (обновлён), устаревший .agybak удалён: $($t.Path)"
                    } else {
                        Write-Warn "[$($t.Kind)] Пропущен откат устаревшего .agybak (файл не пропатчен / обновлён до нового билда): $($t.Path)"
                    }
                    continue
                }
            }
            try {
                $bakHash = [KotekAgyPeScanner]::Sha256($t.Backup)
                Copy-Item -LiteralPath $t.Backup -Destination $t.Path -Force
                if ([KotekAgyPeScanner]::Sha256($t.Path) -eq $bakHash) {
                    Remove-Item -LiteralPath $t.Backup -Force
                    if ($t.Kind -eq 'ide') { Clear-IdeJsCache }
                    Write-Ok "Восстановлен [$($t.Kind)]: $($t.Path)"
                    $restored++
                } else {
                    Write-Err "Хэш не совпал после восстановления: $($t.Path)"
                    $restoreErrs++
                }
            } catch {
                Write-Err "Ошибка восстановления [$($t.Kind)] $($t.Path): $($_.Exception.Message)"
                $restoreErrs++
            }
        }
        if ($restored -eq 0 -and $skippedStale -eq 0 -and $restoreErrs -eq 0) { Write-Info "Бэкапы *.agybak не найдены — все файлы оригинальные." }
        return ($restoreErrs -eq 0)
    }

    $rules = @(Load-SignatureRules $SignaturesPath)
    if ($rules.Count -eq 0) {
        Write-Warn "В signatures.json нет активных правил."
        return $false
    }

    $dry = ($Act -eq 'status')
    $hadErrors = $false
    foreach ($t in $targets) {
        $groups = @(Invoke-TargetScan $t $rules)
        if ($groups.Count -eq 0) {
            Write-Info "[$($t.Kind)] $($t.Path) — нет правил в signatures.json"
            continue
        }

        $patchedList = New-Object System.Collections.Generic.List[object]
        $readyList   = New-Object System.Collections.Generic.List[object]
        $ambigList   = New-Object System.Collections.Generic.List[object]
        $archList    = New-Object System.Collections.Generic.List[object]
        $errMsg      = ''

        foreach ($g in $groups) {
            if ($g.Error -and -not $errMsg) { $errMsg = $g.Error }
            if ($null -ne $g.Patched)     { $patchedList.Add($g.Patched) }
            elseif ($null -ne $g.Ready)   { $readyList.Add($g.Ready) }
            elseif ($null -ne $g.Ambig)   { $ambigList.Add($g.Ambig) }
            elseif ($null -ne $g.Arch)    { $archList.Add($g.Arch) }
        }

        $fmtItems = {
            param($List)
            $parts = New-Object System.Collections.Generic.List[string]
            foreach ($it in $List) {
                $offS = if ($it.Offset -ge 0) { (' @ 0x{0:X}' -f $it.Offset) } else { '' }
                $parts.Add("$($it.Rule.id)$offS")
            }
            return ($parts -join ', ')
        }

        if ($readyList.Count -eq 0 -and $patchedList.Count -gt 0) {
            $desc = & $fmtItems $patchedList
            Write-Ok "[$($t.Kind)] $($t.Path) — уже пропатчен ($desc)"
            continue
        }

        if ($readyList.Count -gt 0) {
            $descReady = & $fmtItems $readyList
            if ($dry) {
                $extraDone = if ($patchedList.Count -gt 0) { '; уже: ' + (& $fmtItems $patchedList) } else { '' }
                Write-Info "[$($t.Kind)] $($t.Path) — готов к патчу ($descReady$extraDone)"
                continue
            }

            $hasExistingBak = Test-Path -LiteralPath $t.Backup -PathType Leaf
            # Never overwrite an existing clean .agybak if at least one gate on this binary is already patched!
            $needBackup = ($patchedList.Count -eq 0) -or (-not $hasExistingBak)

            $jsReady = @($readyList | Where-Object { $_.Rule.type -eq 'js_regex' })
            $peReady = @($readyList | Where-Object { $_.Rule.type -ne 'js_regex' })

            if ($jsReady.Count -gt 0) {
                $firstJs = $true
                $jsOk = $true
                foreach ($jr in $jsReady) {
                    $pst = Invoke-JsRegexPatch $t.Path $t.Backup $jr.Rule $false ($needBackup -and $firstJs)
                    $firstJs = $false
                    if ($pst -like 'error:*') {
                        Write-Err "[$($t.Kind)] $($t.Path) — $($pst.Substring(7))"
                        $jsOk = $false; $hadErrors = $true; break
                    } elseif ($pst -ne 'patched') {
                        Write-Warn "[$($t.Kind)] $($t.Path) — статус: $pst"
                        $jsOk = $false; $hadErrors = $true; break
                    }
                }
                if ($jsOk) {
                    $bakNote = if ($needBackup) { ', бэкап .agybak создан' } else { ', сохранён исходный .agybak' }
                    Write-Ok "[$($t.Kind)] $($t.Path) — пропатчен ($descReady)$bakNote"
                }
            } elseif ($peReady.Count -gt 0) {
                $oArr = New-Object int[] $peReady.Count
                $fArr = New-Object string[] $peReady.Count
                $rArr = New-Object string[] $peReady.Count
                for ($i = 0; $i -lt $peReady.Count; $i++) {
                    $oArr[$i] = [int]$peReady[$i].Offset
                    $fArr[$i] = [string]$peReady[$i].Rule.find
                    $rArr[$i] = [string]$peReady[$i].Rule.replace
                }
                $pres = [KotekAgyPeScanner]::ApplyPatches($t.Path, $t.Backup, $oArr, $fArr, $rArr, $needBackup)
                if ($pres.Status -eq 'error') {
                    Write-Err "[$($t.Kind)] $($t.Path) — $($pres.Error)"
                    $hadErrors = $true
                } elseif ($pres.Status -eq 'patched') {
                    $bakNote = if ($needBackup) { ', бэкап .agybak создан' } else { ', сохранён исходный .agybak' }
                    Write-Ok "[$($t.Kind)] $($t.Path) — пропатчен ($descReady)$bakNote"
                } else {
                    Write-Warn "[$($t.Kind)] $($t.Path) — статус: $($pres.Status)"
                    $hadErrors = $true
                }
            }
            continue
        }

        if ($errMsg) {
            Write-Err "[$($t.Kind)] $($t.Path) — $errMsg"
            $hadErrors = $true
        } elseif ($ambigList.Count -gt 0) {
            Write-Warn "[$($t.Kind)] $($t.Path) — неоднозначная сигнатура ($($ambigList[0].Rule.id)), пропущено"
            if (-not $dry) { $hadErrors = $true }
        } elseif ($archList.Count -gt 0) {
            Write-Warn "[$($t.Kind)] $($t.Path) — другая архитектура (нужна $($archList[0].Rule.arch))"
            if (-not $dry) { $hadErrors = $true }
        } else {
            Write-Warn "[$($t.Kind)] $($t.Path) — сигнатура не найдена (вероятно, вышел новый билд Antigravity)"
            if (-not $dry) { $hadErrors = $true }
        }
    }
    return (-not $hadErrors)
}

if ($MyInvocation.InvocationName -ne '.') {
    if ($Action -eq 'patch') {
        Sync-RemoteSignatures $SignaturesUrl $SignaturesPath
    }

    if ($Action -eq 'menu') {
        while ($true) {
            Write-Host ""
            Write-Host "=== Kotek Antigravity Helper (v$script:HelperVersion) ===" -ForegroundColor Cyan
            Write-Host "1. Проверить статус патча и сессии Antigravity"
            Write-Host "2. Применить патч (с бэкапом *.agybak)"
            Write-Host "3. Откатить патч из *.agybak"
            Write-Host "4. Проверить последний вход и токен сессии"
            Write-Host "5. Войти с Google AI Pro (tier-fix — обход Select plan)"
            Write-Host "6. Обычный вход через Google CLI (со сбросом кэша)"
            Write-Host "7. Локальный бэкап сессии (сохранить / восстановить)"
            Write-Host "8. Перенести сессию между ПК (экспорт / импорт .agysess)"
            Write-Host "9. Проверить страну аккаунта / открыть Antigravity Web"
            Write-Host "0. Выход"
            $choice = Read-Host "Выбери действие"
            switch ($choice.Trim()) {
                '1' { [void](Invoke-HelperAction 'status'  $Target $CustomPath) }
                '2' { Sync-RemoteSignatures $SignaturesUrl $SignaturesPath; [void](Invoke-HelperAction 'patch' $Target $CustomPath) }
                '3' { [void](Invoke-HelperAction 'restore' $Target $CustomPath) }
                '4' { [void](Invoke-HelperAction 'diagnose' $Target $CustomPath) }
                '5' { [void](Invoke-HelperAction 'login-pro' $Target $CustomPath) }
                '6' {
                    $ansReset = Read-Host "Сбросить залипший токен и кэш входа перед входом? (Y/n)"
                    if ([string]::IsNullOrWhiteSpace($ansReset) -or $ansReset.Trim().ToLowerInvariant() -ne 'n') {
                        [void](Invoke-HelperAction 'relogin' $Target $CustomPath)
                    } else {
                        [void](Invoke-HelperAction 'login' $Target $CustomPath)
                    }
                }
                '7' {
                    $sub = Read-Host "  [1] Сохранить текущую сессию  [2] Восстановить из локального бэкапа"
                    if ($sub.Trim() -eq '1') { [void](Invoke-HelperAction 'backup-session' $Target $CustomPath) }
                    elseif ($sub.Trim() -eq '2') { [void](Invoke-HelperAction 'restore-session' $Target $CustomPath) }
                }
                '8' {
                    $sub = Read-Host "  [1] Экспорт в файл .agysess (с этого ПК)  [2] Импорт из .agysess (на этот ПК)"
                    if ($sub.Trim() -eq '1') {
                        $defOut = Join-Path ([Environment]::GetFolderPath('Desktop')) 'antigravity_session.agysess'
                        $pIn = Read-Host "  Путь файла (Enter = $defOut)"
                        $SessionFile = if ([string]::IsNullOrWhiteSpace($pIn)) { $defOut } else { $pIn.Trim().Trim('"') }
                        $SessionPassword = Read-AgPasswordPrompt "  Придумай пароль (мин. 4 символа)"
                        [void](Invoke-HelperAction 'export-session' $Target $CustomPath)
                        $SessionPassword = ''
                    } elseif ($sub.Trim() -eq '2') {
                        $pIn = Read-Host "  Путь к файлу .agysess"
                        $SessionFile = $pIn.Trim().Trim('"')
                        $SessionPassword = Read-AgPasswordPrompt "  Пароль от файла .agysess"
                        [void](Invoke-HelperAction 'import-session' $Target $CustomPath)
                        $SessionPassword = ''
                    }
                }
                '9' {
                    $sub = Read-Host "  [1] Проверить страну аккаунта (Google Terms)  [2] Открыть Antigravity Web"
                    if ($sub.Trim() -eq '1') { Start-Process 'https://policies.google.com/terms' }
                    elseif ($sub.Trim() -eq '2') { Start-Process 'https://antigravity.google.com/' }
                }
                '0' { break }
                default { Write-Warn "Неизвестный пункт: $choice" }
            }
            if ($choice.Trim() -eq '0') { break }
        }
    } else {
        $okAct = Invoke-HelperAction $Action $Target $CustomPath
        if (-not $okAct) { exit 1 }
    }
}
