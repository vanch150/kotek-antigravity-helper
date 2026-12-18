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
    [switch]$IncludeCodeGate,
    [string]$CustomPath = '',
    [string]$SessionFile = '',
    [string]$SessionPassword = ''
)

try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch {}
$ErrorActionPreference = 'Stop'

$script:HelperRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$script:HelperVersion = '0.5.0'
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

# Fast native C# 5 PE scanner:
#  1) Universal proto_field rename (same-length ASCII, arch & Go-version independent, atomic write)
#  2) Go 1.20+ gopclntab semantic GoGate fallback (register & stack-offset agnostic)
#  3) Legacy PE executable-section hex scanner (single-pass ScanBatch + in-place ApplyPatches)
if (-not ('KotekAgyPeScannerV5' -as [type])) {
    $csCode = @'
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Security.Cryptography;
using System.Text;

public static class KotekAgyPeScannerV5
{
    public sealed class ScanResult
    {
        public string Status;
        public int Offset;
        public string Arch;
        public string Error;
        public int Count;
        public int PatchedCount;
        public string FindHex;
        public string ReplaceHex;
    }

    private sealed class ExecSection
    {
        public long FileOffset;
        public byte[] Data;
    }

    private sealed class PeSectionInfo
    {
        public string Name;
        public ulong VaStart;
        public ulong VaEnd;
        public long FileOffset;
        public int RawSize;
        public uint Chars;
    }

    private sealed class PeLayout
    {
        public string Arch;
        public bool IsPe64;
        public ulong ImageBase;
        public long TextFileOffset;
        public List<PeSectionInfo> Sections = new List<PeSectionInfo>();

        public long VaToFileOffset(ulong va)
        {
            for (int i = 0; i < Sections.Count; i++)
            {
                PeSectionInfo s = Sections[i];
                if (va >= s.VaStart && va < s.VaEnd)
                {
                    return s.FileOffset + (long)(va - s.VaStart);
                }
            }
            return -1;
        }

        public ulong FileOffsetToVa(long foff)
        {
            for (int i = 0; i < Sections.Count; i++)
            {
                PeSectionInfo s = Sections[i];
                if (foff >= s.FileOffset && foff < s.FileOffset + s.RawSize)
                {
                    return s.VaStart + (ulong)(foff - s.FileOffset);
                }
            }
            return 0;
        }

        public bool IsInExecSection(long start, long end)
        {
            if (start < 0 || end <= start) return false;
            for (int i = 0; i < Sections.Count; i++)
            {
                PeSectionInfo s = Sections[i];
                if ((s.Chars & 0x20000000u) != 0 && start >= s.FileOffset && end <= s.FileOffset + s.RawSize)
                {
                    return true;
                }
            }
            return false;
        }
    }

    private sealed class GoPclntabInfo
    {
        public byte[] SectionData;
        public long SectionFileOffset;
        public int PclnIdx;
        public int NFunc;
        public ulong TextStart;
        public int FnStart;
        public int FnEnd;
        public int FtabOff;
        public int FtabEnd;
        public int FuncNameOff;
        public int PclnTableOff;
        public long TextBase;
    }

    private static readonly int[] X64BaseRegs = new int[] { 0, 1, 2, 3, 6, 7, 8, 9, 10, 11, 14, 15 };
    private static readonly byte[][] X64Nops = new byte[][]
    {
        new byte[] { 0x66, 0x0F, 0x1F, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00 },
        new byte[] { 0x0F, 0x1F, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00 },
        new byte[] { 0x0F, 0x1F, 0x80, 0x00, 0x00, 0x00, 0x00 },
        new byte[] { 0x66, 0x0F, 0x1F, 0x44, 0x00, 0x00 },
        new byte[] { 0x0F, 0x1F, 0x44, 0x00, 0x00 },
        new byte[] { 0x0F, 0x1F, 0x40, 0x00 },
        new byte[] { 0x0F, 0x1F, 0x00 },
        new byte[] { 0x66, 0x90 },
        new byte[] { 0x90 }
    };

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

    public static bool TryValidateAsciiPair(string findAscii, string replaceAscii)
    {
        if (string.IsNullOrEmpty(findAscii) || string.IsNullOrEmpty(replaceAscii)) return false;
        if (findAscii.Length != replaceAscii.Length) return false;
        if (string.Equals(findAscii, replaceAscii, StringComparison.Ordinal)) return false;
        for (int i = 0; i < findAscii.Length; i++)
        {
            char c1 = findAscii[i];
            char c2 = replaceAscii[i];
            if (c1 < 0x20 || c1 > 0x7E || c2 < 0x20 || c2 > 0x7E) return false;
        }
        return true;
    }

    private static string BytesToHex(byte[] data, int offset, int count)
    {
        StringBuilder sb = new StringBuilder(count * 3);
        for (int i = 0; i < count; i++)
        {
            if (i > 0) sb.Append(' ');
            sb.Append(data[offset + i].ToString("X2"));
        }
        return sb.ToString();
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

    private static int FindExact(byte[] data, int start, int end, byte[] needle)
    {
        int nLen = needle.Length;
        if (nLen == 0 || end - start < nLen) return -1;
        byte first = needle[0];
        int lastStart = end - nLen;
        int pos = start;
        while (pos <= lastStart)
        {
            int hit = Array.IndexOf(data, first, pos, lastStart - pos + 1);
            if (hit < 0) return -1;
            bool ok = true;
            for (int j = 1; j < nLen; j++)
            {
                if (data[hit + j] != needle[j]) { ok = false; break; }
            }
            if (ok) return hit;
            pos = hit + 1;
        }
        return -1;
    }

    private static int CountExactInSlice(byte[] data, int start, int len, byte[] needle)
    {
        if (needle == null || needle.Length == 0 || len < needle.Length) return 0;
        int count = 0;
        int end = start + len;
        int pos = start;
        while (pos <= end - needle.Length)
        {
            int hit = FindExact(data, pos, end, needle);
            if (hit < 0) break;
            count++;
            pos = hit + needle.Length;
        }
        return count;
    }

    private static int ReplaceExactInPlace(byte[] data, byte[] from, byte[] to)
    {
        if (from == null || to == null || from.Length == 0 || from.Length != to.Length || data.Length < from.Length) return 0;
        int count = 0;
        int pos = 0;
        while (pos <= data.Length - from.Length)
        {
            int hit = FindExact(data, pos, data.Length, from);
            if (hit < 0) break;
            Buffer.BlockCopy(to, 0, data, hit, to.Length);
            count++;
            pos = hit + from.Length;
        }
        return count;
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

    private static string ParsePeLayout(FileStream fs, out PeLayout layout)
    {
        layout = null;
        long fileLen = fs.Length;
        if (fileLen < 0x40) return "not_pe";
        fs.Seek(0, SeekOrigin.Begin);
        byte[] dos = new byte[0x40];
        if (!ReadExact(fs, dos, 0x40) || dos[0] != 0x4D || dos[1] != 0x5A) return "not_pe";
        int peOff = BitConverter.ToInt32(dos, 0x3C);
        if (peOff <= 0 || (long)peOff + 24 > fileLen) return "not_pe";

        fs.Seek(peOff, SeekOrigin.Begin);
        byte[] peHdr = new byte[24];
        if (!ReadExact(fs, peHdr, 24) || peHdr[0] != 0x50 || peHdr[1] != 0x45 || peHdr[2] != 0 || peHdr[3] != 0) return "not_pe";

        ushort machine = BitConverter.ToUInt16(peHdr, 4);
        ushort numSec = BitConverter.ToUInt16(peHdr, 6);
        ushort optSize = BitConverter.ToUInt16(peHdr, 20);
        long optOff = (long)peOff + 24;
        long secTable = optOff + optSize;
        if (secTable + (long)numSec * 40 > fileLen) return "not_pe";

        PeLayout pl = new PeLayout();
        pl.Arch = GetArch(machine);
        pl.TextFileOffset = -1;

        if (optSize >= 32)
        {
            byte[] optHead = new byte[32];
            fs.Seek(optOff, SeekOrigin.Begin);
            if (ReadExact(fs, optHead, 32))
            {
                ushort magic = BitConverter.ToUInt16(optHead, 0);
                if (magic == 0x20B)
                {
                    pl.IsPe64 = true;
                    pl.ImageBase = BitConverter.ToUInt64(optHead, 24);
                }
            }
        }

        if (numSec > 0)
        {
            fs.Seek(secTable, SeekOrigin.Begin);
            byte[] secBytes = new byte[numSec * 40];
            if (!ReadExact(fs, secBytes, secBytes.Length)) return "not_pe";
            for (int i = 0; i < numSec; i++)
            {
                int off = i * 40;
                int nameLen = 0;
                while (nameLen < 8 && secBytes[off + nameLen] != 0) nameLen++;
                string sName = Encoding.ASCII.GetString(secBytes, off, nameLen);
                uint vaddr = BitConverter.ToUInt32(secBytes, off + 12);
                uint rawSize = BitConverter.ToUInt32(secBytes, off + 16);
                uint rawPtr = BitConverter.ToUInt32(secBytes, off + 20);
                uint chars = BitConverter.ToUInt32(secBytes, off + 36);
                if (rawSize > 0 && rawSize <= (uint)int.MaxValue && (long)rawPtr + (long)rawSize <= fileLen)
                {
                    PeSectionInfo si = new PeSectionInfo();
                    si.Name = sName;
                    si.FileOffset = (long)rawPtr;
                    si.RawSize = (int)rawSize;
                    si.Chars = chars;
                    si.VaStart = pl.ImageBase + (ulong)vaddr;
                    si.VaEnd = si.VaStart + (ulong)rawSize;
                    pl.Sections.Add(si);
                    if (sName == ".text" || (pl.TextFileOffset < 0 && (chars & 0x20000000u) != 0))
                    {
                        pl.TextFileOffset = (long)rawPtr;
                    }
                }
            }
        }
        layout = pl;
        return "ok";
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

    private static void WriteAtomicBytes(string filePath, byte[] data)
    {
        string dir = Path.GetDirectoryName(Path.GetFullPath(filePath));
        string name = Path.GetFileName(filePath);
        string tmp = Path.Combine(dir, name + ".agtmp_" + Process.GetCurrentProcess().Id.ToString() + "_" + Guid.NewGuid().ToString("N").Substring(0, 6));
        try
        {
            using (FileStream fs = new FileStream(tmp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                fs.Write(data, 0, data.Length);
                fs.Flush(true);
            }
            try
            {
                File.Replace(tmp, filePath, null, true);
            }
            catch
            {
                File.Copy(tmp, filePath, true);
                try { File.Delete(tmp); } catch { }
            }
        }
        finally
        {
            if (File.Exists(tmp)) { try { File.Delete(tmp); } catch { } }
        }
    }

    public static ScanResult ScanProtoField(string filePath, string findAscii, string replaceAscii, string markerAscii, string doneMarkerAscii)
    {
        ScanResult res = new ScanResult();
        res.Offset = -1;
        try
        {
            if (!TryValidateAsciiPair(findAscii, replaceAscii))
            {
                res.Status = "error";
                res.Error = "Invalid ASCII proto_field pair";
                return res;
            }
            byte[] findBytes = Encoding.ASCII.GetBytes(findAscii);
            byte[] repBytes = Encoding.ASCII.GetBytes(replaceAscii);
            byte[] markerBytes = string.IsNullOrEmpty(markerAscii) ? new byte[0] : Encoding.ASCII.GetBytes(markerAscii);
            byte[] doneMarkerBytes = string.IsNullOrEmpty(doneMarkerAscii) ? new byte[0] : Encoding.ASCII.GetBytes(doneMarkerAscii);

            using (FileStream fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
            {
                PeLayout layout;
                string peSt = ParsePeLayout(fs, out layout);
                if (peSt != "ok")
                {
                    res.Status = peSt;
                    return res;
                }
                res.Arch = layout.Arch;

                int maxNeedle = findBytes.Length;
                if (markerBytes.Length > maxNeedle) maxNeedle = markerBytes.Length;
                if (doneMarkerBytes.Length > maxNeedle) maxNeedle = doneMarkerBytes.Length;
                int overlap = maxNeedle > 1 ? maxNeedle - 1 : 0;
                const int chunkSize = 1024 * 1024;
                byte[] buf = new byte[chunkSize + overlap];
                int carry = 0;

                int findCount = 0;
                int repCount = 0;
                int markerCount = 0;
                int doneMarkerCount = 0;
                long firstFindOff = -1;
                long firstRepOff = -1;
                long streamPos = 0;

                fs.Seek(0, SeekOrigin.Begin);
                long fileLen = fs.Length;
                while (true)
                {
                    int read = fs.Read(buf, carry, chunkSize);
                    if (read <= 0) break;
                    int total = carry + read;
                    bool isEof = (fs.Position >= fileLen);
                    int processEnd = isEof ? total : (total - overlap);
                    if (processEnd < 0) processEnd = 0;

                    int scanLimit = total;
                    // Count non-overlapping hits whose start < processEnd
                    int p = 0;
                    while (p < processEnd)
                    {
                        int h = FindExact(buf, p, scanLimit, findBytes);
                        if (h < 0 || h >= processEnd) break;
                        if (firstFindOff < 0) firstFindOff = streamPos - carry + h;
                        findCount++;
                        p = h + findBytes.Length;
                    }
                    p = 0;
                    while (p < processEnd)
                    {
                        int h = FindExact(buf, p, scanLimit, repBytes);
                        if (h < 0 || h >= processEnd) break;
                        if (firstRepOff < 0) firstRepOff = streamPos - carry + h;
                        repCount++;
                        p = h + repBytes.Length;
                    }
                    if (markerBytes.Length > 0)
                    {
                        p = 0;
                        while (p < processEnd)
                        {
                            int h = FindExact(buf, p, scanLimit, markerBytes);
                            if (h < 0 || h >= processEnd) break;
                            markerCount++;
                            p = h + markerBytes.Length;
                        }
                    }
                    if (doneMarkerBytes.Length > 0)
                    {
                        p = 0;
                        while (p < processEnd)
                        {
                            int h = FindExact(buf, p, scanLimit, doneMarkerBytes);
                            if (h < 0 || h >= processEnd) break;
                            doneMarkerCount++;
                            p = h + doneMarkerBytes.Length;
                        }
                    }

                    streamPos += read;
                    if (isEof) break;
                    if (overlap > 0 && total >= overlap)
                    {
                        Buffer.BlockCopy(buf, total - overlap, buf, 0, overlap);
                        carry = overlap;
                    }
                    else
                    {
                        carry = 0;
                    }
                }

                if (findCount > 0)
                {
                    if (markerBytes.Length > 0 && markerCount == 0 && doneMarkerCount == 0)
                    {
                        res.Status = "no_match";
                        return res;
                    }
                    res.Status = "ready";
                    res.Count = findCount;
                    res.PatchedCount = repCount;
                    res.Offset = firstFindOff <= int.MaxValue ? (int)firstFindOff : -1;
                    return res;
                }
                if (repCount > 0 && (doneMarkerBytes.Length == 0 || doneMarkerCount > 0))
                {
                    res.Status = "already_patched";
                    res.Count = repCount;
                    res.PatchedCount = repCount;
                    res.Offset = firstRepOff <= int.MaxValue ? (int)firstRepOff : -1;
                    return res;
                }
                res.Status = "no_match";
                return res;
            }
        }
        catch (Exception ex)
        {
            res.Status = "error";
            res.Error = ex.Message;
            return res;
        }
    }

    public static ScanResult ApplyProtoField(string filePath, string backupPath, string findAscii, string replaceAscii, string markerAscii, string doneMarkerAscii, bool createBackup, bool reverse)
    {
        ScanResult res = new ScanResult();
        res.Offset = -1;
        bool backupWritten = false;
        try
        {
            if (!TryValidateAsciiPair(findAscii, replaceAscii))
            {
                res.Status = "error";
                res.Error = "Invalid ASCII proto_field pair";
                return res;
            }
            string srcAscii = reverse ? replaceAscii : findAscii;
            string dstAscii = reverse ? findAscii : replaceAscii;
            byte[] srcBytes = Encoding.ASCII.GetBytes(srcAscii);
            byte[] dstBytes = Encoding.ASCII.GetBytes(dstAscii);
            byte[] reqMarkerA = string.IsNullOrEmpty(markerAscii) ? new byte[0] : Encoding.ASCII.GetBytes(markerAscii);
            byte[] reqMarkerB = string.IsNullOrEmpty(doneMarkerAscii) ? new byte[0] : Encoding.ASCII.GetBytes(doneMarkerAscii);

            byte[] data = File.ReadAllBytes(filePath);
            if (data.Length < 0x40 || data[0] != 0x4D || data[1] != 0x5A)
            {
                res.Status = "not_pe";
                return res;
            }
            int peOff = BitConverter.ToInt32(data, 0x3C);
            if (peOff <= 0 || peOff + 24 > data.Length || data[peOff] != 0x50 || data[peOff + 1] != 0x45 || data[peOff + 2] != 0 || data[peOff + 3] != 0)
            {
                res.Status = "not_pe";
                return res;
            }
            res.Arch = GetArch(BitConverter.ToUInt16(data, peOff + 4));

            if (!reverse && reqMarkerA.Length > 0)
            {
                int mA = CountExactInSlice(data, 0, data.Length, reqMarkerA);
                int mB = reqMarkerB.Length > 0 ? CountExactInSlice(data, 0, data.Length, reqMarkerB) : 0;
                if (mA == 0 && mB == 0)
                {
                    res.Status = "no_match";
                    return res;
                }
            }
            if (reverse && reqMarkerB.Length > 0)
            {
                int mB = CountExactInSlice(data, 0, data.Length, reqMarkerB);
                if (mB == 0)
                {
                    res.Status = "no_match";
                    return res;
                }
            }

            int replaced = ReplaceExactInPlace(data, srcBytes, dstBytes);
            if (replaced == 0)
            {
                int already = CountExactInSlice(data, 0, data.Length, dstBytes);
                res.Status = already > 0 ? "already_patched" : "no_match";
                res.Count = already;
                return res;
            }

            if (createBackup && !string.IsNullOrEmpty(backupPath))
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

            WriteAtomicBytes(filePath, data);

            ScanResult verify = ScanProtoField(filePath, findAscii, replaceAscii, markerAscii, doneMarkerAscii);
            string expectedStatus = reverse ? "ready" : "already_patched";
            if (verify.Status != expectedStatus)
            {
                throw new IOException("Post-write verification failed (status=" + verify.Status + ")");
            }
            res.Status = reverse ? "restored" : "patched";
            res.Count = replaced;
            res.PatchedCount = verify.Count;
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

    private static bool ValidatePclntabHeader(byte[] data, int idx, int limit, out int nfunc, out ulong textStart, out int fnOff, out int cuOff, out int pclnOff)
    {
        nfunc = 0; textStart = 0; fnOff = 0; cuOff = 0; pclnOff = 0;
        if (idx < 0 || idx + 72 > limit) return false;
        ulong nf = BitConverter.ToUInt64(data, idx + 8);
        ulong ts = BitConverter.ToUInt64(data, idx + 24);
        ulong fno = BitConverter.ToUInt64(data, idx + 32);
        ulong cuo = BitConverter.ToUInt64(data, idx + 40);
        ulong fio = BitConverter.ToUInt64(data, idx + 48);
        ulong pco = BitConverter.ToUInt64(data, idx + 56);
        ulong plo = BitConverter.ToUInt64(data, idx + 64);

        if (nf < 1 || nf > 10000000UL) return false;
        if (!(0x48UL <= fno && fno < cuo && cuo <= fio && fio <= pco && pco <= plo)) return false;
        if (plo > (ulong)int.MaxValue || cuo > (ulong)int.MaxValue) return false;

        long ftabOff = (long)idx + (long)plo;
        long ftabEnd = ftabOff + ((long)nf + 1L) * 8L;
        if (ftabEnd > limit) return false;

        uint firstEntry = BitConverter.ToUInt32(data, (int)ftabOff);
        uint lastEntry = BitConverter.ToUInt32(data, (int)(ftabOff + ((long)nf - 1L) * 8L));
        uint endEntry = BitConverter.ToUInt32(data, (int)(ftabOff + (long)nf * 8L));
        if (firstEntry > lastEntry || lastEntry >= endEntry) return false;

        nfunc = (int)nf;
        textStart = ts;
        fnOff = (int)fno;
        cuOff = (int)cuo;
        pclnOff = (int)plo;
        return true;
    }

    private static long ResolveGoTextBase(FileStream fs, PeLayout layout, GoPclntabInfo pcln)
    {
        if (pcln.TextStart != 0)
        {
            long mapped = layout.VaToFileOffset(pcln.TextStart);
            if (mapped >= 0) return mapped;
        }
        ulong pclnVa = layout.FileOffsetToVa(pcln.SectionFileOffset + pcln.PclnIdx);
        if (pclnVa != 0)
        {
            byte[] needle = BitConverter.GetBytes(pclnVa);
            ulong expFnVa = pclnVa + (ulong)pcln.FuncNameOff;
            ulong expPclnVa = pclnVa + (ulong)pcln.PclnTableOff;
            string[] dataNames = new string[] { ".go.module", ".noptrdata", ".data" };
            for (int d = 0; d < dataNames.Length; d++)
            {
                for (int s = 0; s < layout.Sections.Count; s++)
                {
                    PeSectionInfo sec = layout.Sections[s];
                    if (sec.Name != dataNames[d] || sec.RawSize < 192) continue;
                    byte[] sBuf = new byte[sec.RawSize];
                    fs.Seek(sec.FileOffset, SeekOrigin.Begin);
                    if (!ReadExact(fs, sBuf, sec.RawSize)) continue;
                    int pos = 0;
                    int limit = sBuf.Length - 184;
                    while (pos <= limit - 8)
                    {
                        int hit = FindExact(sBuf, pos, limit, needle);
                        if (hit < 0) break;
                        if (hit + 192 <= sBuf.Length)
                        {
                            ulong v1 = BitConverter.ToUInt64(sBuf, hit + 8);
                            ulong v13 = BitConverter.ToUInt64(sBuf, hit + 13 * 8);
                            if (v1 == expFnVa && v13 == expPclnVa)
                            {
                                ulong v22 = BitConverter.ToUInt64(sBuf, hit + 22 * 8);
                                long textOff = layout.VaToFileOffset(v22);
                                if (textOff >= 0) return textOff;
                            }
                        }
                        pos = hit + 8;
                    }
                }
            }
        }
        return layout.TextFileOffset;
    }

    private static GoPclntabInfo ParseGoPclntabX64(FileStream fs, PeLayout layout)
    {
        if (!layout.IsPe64 || layout.Arch != "x64") return null;
        byte[] magic = new byte[] { 0xF1, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x01, 0x08 };
        string[] candNames = new string[] { ".gopclntab", ".lrodata", ".rdata", ".rodata" };
        List<PeSectionInfo> cands = new List<PeSectionInfo>();
        for (int c = 0; c < candNames.Length; c++)
        {
            for (int s = 0; s < layout.Sections.Count; s++)
            {
                if (layout.Sections[s].Name == candNames[c]) cands.Add(layout.Sections[s]);
            }
        }

        for (int i = 0; i < cands.Count; i++)
        {
            PeSectionInfo sec = cands[i];
            if (sec.RawSize < 72) continue;
            byte[] buf = new byte[sec.RawSize];
            fs.Seek(sec.FileOffset, SeekOrigin.Begin);
            if (!ReadExact(fs, buf, sec.RawSize)) continue;

            int pos = 0;
            while (pos + 72 <= buf.Length)
            {
                int hit = FindExact(buf, pos, buf.Length, magic);
                if (hit < 0) break;
                int nf, fno, cuo, plo;
                ulong ts;
                if (ValidatePclntabHeader(buf, hit, buf.Length, out nf, out ts, out fno, out cuo, out plo))
                {
                    GoPclntabInfo info = new GoPclntabInfo();
                    info.SectionData = buf;
                    info.SectionFileOffset = sec.FileOffset;
                    info.PclnIdx = hit;
                    info.NFunc = nf;
                    info.TextStart = ts;
                    info.FuncNameOff = fno;
                    info.PclnTableOff = plo;
                    info.FnStart = hit + fno;
                    info.FnEnd = hit + cuo;
                    info.FtabOff = hit + plo;
                    info.FtabEnd = info.FtabOff + (nf + 1) * 8;
                    info.TextBase = ResolveGoTextBase(fs, layout, info);
                    return info;
                }
                pos = hit + 8;
            }
        }
        return null;
    }

    private static bool LookupGoNameOffset(GoPclntabInfo pcln, int nameOff, out long funcStart, out long funcEnd)
    {
        funcStart = -1; funcEnd = -1;
        if (pcln.TextBase < 0) return false;
        byte[] needle = BitConverter.GetBytes((uint)nameOff);
        byte[] d = pcln.SectionData;
        int pos = pcln.FtabEnd;
        while (pos < d.Length)
        {
            int hit = FindExact(d, pos, d.Length, needle);
            if (hit < 0) return false;
            if (hit >= pcln.FtabEnd + 4)
            {
                int fiPos = hit - 4;
                uint fiOff = (uint)(fiPos - pcln.FtabOff);
                uint entryOff = BitConverter.ToUInt32(d, fiPos);
                int lo = 0;
                int hi = pcln.NFunc - 1;
                while (lo <= hi)
                {
                    int mid = lo + ((hi - lo) >> 1);
                    uint e = BitConverter.ToUInt32(d, pcln.FtabOff + mid * 8);
                    if (e < entryOff) lo = mid + 1;
                    else if (e > entryOff) hi = mid - 1;
                    else
                    {
                        uint fo = BitConverter.ToUInt32(d, pcln.FtabOff + mid * 8 + 4);
                        if (fo == fiOff)
                        {
                            uint nextEntry = BitConverter.ToUInt32(d, pcln.FtabOff + (mid + 1) * 8);
                            funcStart = pcln.TextBase + (long)entryOff;
                            funcEnd = pcln.TextBase + (long)nextEntry;
                            return true;
                        }
                        break;
                    }
                }
            }
            pos = hit + 1;
        }
        return false;
    }

    private static string FindGoFunction(GoPclntabInfo pcln, PeLayout layout, string suffixStr, out long funcStart, out long funcEnd)
    {
        funcStart = -1; funcEnd = -1;
        byte[] suffix = Encoding.UTF8.GetBytes(suffixStr + "\0");
        byte[] d = pcln.SectionData;
        int hits = 0;
        long foundStart = -1;
        long foundEnd = -1;
        int pos = pcln.FnStart;
        while (pos < pcln.FnEnd)
        {
            int hit = FindExact(d, pos, pcln.FnEnd, suffix);
            if (hit < 0) break;
            if (hit == pcln.FnStart || d[hit - 1] == 0 || d[hit - 1] == 47)
            {
                int ns = hit - 1;
                while (ns >= pcln.FnStart && d[ns] != 0) ns--;
                int nameStart = (ns < pcln.FnStart) ? pcln.FnStart : (ns + 1);
                long bs, be;
                if (LookupGoNameOffset(pcln, nameStart - pcln.FnStart, out bs, out be))
                {
                    hits++;
                    foundStart = bs;
                    foundEnd = be;
                    if (hits > 1) return "ambiguous";
                }
            }
            pos = hit + 1;
        }
        if (hits == 0) return "no_match";
        if (!layout.IsInExecSection(foundStart, foundEnd)) return "no_match";
        funcStart = foundStart;
        funcEnd = foundEnd;
        return "ok";
    }

    private static bool IsBaseReg(int reg)
    {
        for (int i = 0; i < X64BaseRegs.Length; i++)
        {
            if (X64BaseRegs[i] == reg) return true;
        }
        return false;
    }

    private static bool ReadX64Jcc(byte[] buf, int pos, byte shortOp, byte nearOp2, out int nextPos, out int targetPos)
    {
        nextPos = 0; targetPos = 0;
        if (pos + 2 <= buf.Length && buf[pos] == shortOp)
        {
            sbyte rel = unchecked((sbyte)buf[pos + 1]);
            nextPos = pos + 2;
            targetPos = nextPos + rel;
            return true;
        }
        if (pos + 6 <= buf.Length && buf[pos] == 0x0F && buf[pos + 1] == nearOp2)
        {
            int rel = BitConverter.ToInt32(buf, pos + 2);
            nextPos = pos + 6;
            targetPos = nextPos + rel;
            return true;
        }
        return false;
    }

    private static int SkipX64Nops(byte[] buf, int pos, int maxBytes)
    {
        int limit = Math.Min(buf.Length, pos + maxBytes);
        while (pos < limit)
        {
            bool matched = false;
            for (int n = 0; n < X64Nops.Length; n++)
            {
                byte[] nop = X64Nops[n];
                if (pos + nop.Length <= limit)
                {
                    bool eq = true;
                    for (int k = 0; k < nop.Length; k++)
                    {
                        if (buf[pos + k] != nop[k]) { eq = false; break; }
                    }
                    if (eq)
                    {
                        pos += nop.Length;
                        matched = true;
                        break;
                    }
                }
            }
            if (!matched) break;
        }
        return pos;
    }

    private static int MatchX64TokenAttach(byte[] code, int pos, int baseReg)
    {
        if (pos + 8 > code.Length) return -1;
        byte rex = code[pos];
        if ((rex != 0x48 && rex != 0x4C) || code[pos + 1] != 0x8B) return -1;
        byte modrm = code[pos + 2];
        int mod = modrm >> 6;
        if (mod == 3 || (modrm & 7) != 4 || code[pos + 3] != 0x24) return -1;
        int dispLen = (mod == 0) ? 0 : ((mod == 1) ? 1 : 4);
        int tmpReg = ((modrm >> 3) & 7) + (rex == 0x4C ? 8 : 0);
        int storePos = pos + 4 + dispLen;
        if (storePos + 4 > code.Length) return -1;
        byte storeRex = (byte)(0x48 | (tmpReg >= 8 ? 4 : 0) | (baseReg >= 8 ? 1 : 0));
        byte storeModrm = (byte)(0x40 | ((tmpReg & 7) << 3) | (baseReg & 7));
        if (code[storePos] == storeRex && code[storePos + 1] == 0x89 && code[storePos + 2] == storeModrm && code[storePos + 3] == 0x60)
        {
            return storePos + 4;
        }
        return -1;
    }

    private static ScanResult ScanValidatorX64Code(byte[] code, long funcStart)
    {
        ScanResult res = new ScanResult();
        res.Offset = -1;
        res.Arch = "x64";
        int hits = 0;
        int limit = code.Length;
        for (int pos = 0; pos < limit - 12; pos++)
        {
            byte op, modrm;
            int immOff, prefixLen, regHi;
            if (code[pos] == 0x41 && pos + 5 <= limit && (code[pos + 1] == 0x80 || code[pos + 1] == 0xC6))
            {
                op = code[pos + 1];
                modrm = code[pos + 2];
                immOff = pos + 3;
                prefixLen = 5;
                regHi = 8;
            }
            else if ((code[pos] == 0x80 || code[pos] == 0xC6) && pos + 4 <= limit)
            {
                op = code[pos];
                modrm = code[pos + 1];
                immOff = pos + 2;
                prefixLen = 4;
                regHi = 0;
            }
            else continue;

            int low = modrm & 7;
            int reg = low + regHi;
            if (!IsBaseReg(reg)) continue;

            if (op == 0x80 && (modrm & 0xF8) == 0x78 && code[immOff] == 0x08 && code[immOff + 1] == 0x00)
            {
                int afterJcc, jeTarget;
                if (!ReadX64Jcc(code, pos + prefixLen, 0x74, 0x84, out afterJcc, out jeTarget)) continue;
                int afterStore = MatchX64TokenAttach(code, afterJcc, reg);
                if (afterStore < 0 || !(afterStore <= jeTarget && jeTarget < limit)) continue;
                int jumpLen = afterJcc - (pos + prefixLen);
                byte[] fix = new byte[prefixLen + jumpLen];
                if (regHi != 0)
                {
                    fix[0] = 0x41; fix[1] = 0xC6; fix[2] = (byte)(0x40 | low); fix[3] = 0x08; fix[4] = 0x01;
                }
                else
                {
                    fix[0] = 0xC6; fix[1] = (byte)(0x40 | low); fix[2] = 0x08; fix[3] = 0x01;
                }
                for (int k = prefixLen; k < fix.Length; k++) fix[k] = 0x90;

                hits++;
                if (hits > 1) { res.Status = "ambiguous"; res.Offset = -1; return res; }
                res.Status = "ready";
                res.Offset = (int)(funcStart + pos);
                res.FindHex = BytesToHex(code, pos, fix.Length);
                res.ReplaceHex = BytesToHex(fix, 0, fix.Length);
            }
            else if (op == 0xC6 && (modrm & 0xF8) == 0x40 && code[immOff] == 0x08 && code[immOff + 1] == 0x01)
            {
                int[] jLens = new int[] { 2, 6 };
                for (int ji = 0; ji < jLens.Length; ji++)
                {
                    int jLen = jLens[ji];
                    int afterNops = pos + prefixLen + jLen;
                    if (afterNops > limit) continue;
                    bool allNops = true;
                    for (int k = pos + prefixLen; k < afterNops; k++)
                    {
                        if (code[k] != 0x90) { allNops = false; break; }
                    }
                    if (!allNops) continue;
                    if (MatchX64TokenAttach(code, afterNops, reg) >= 0)
                    {
                        hits++;
                        if (hits > 1) { res.Status = "ambiguous"; res.Offset = -1; return res; }
                        res.Status = "already_patched";
                        res.Offset = (int)(funcStart + pos);
                        break;
                    }
                }
            }
        }
        if (hits == 0) res.Status = "no_match";
        return res;
    }

    private static ScanResult ScanCliX64Code(byte[] code, long funcStart, long ineligOff)
    {
        ScanResult res = new ScanResult();
        res.Offset = -1;
        res.Arch = "x64";
        int hits = 0;
        int limit = code.Length;
        for (int pos = 0; pos < limit - 12; pos++)
        {
            byte rex = code[pos];
            if ((rex != 0x48 && rex != 0x4D) || code[pos + 1] != 0x85) continue;
            byte modrm = code[pos + 2];
            if ((modrm & 0xC0) != 0xC0) continue;
            int low = modrm & 7;
            if (((modrm >> 3) & 7) != low) continue;
            int reg = low + (rex == 0x4D ? 8 : 0);
            if (!IsBaseReg(reg)) continue;

            int cmpPos, jeTarget;
            if (!ReadX64Jcc(code, pos + 3, 0x74, 0x84, out cmpPos, out jeTarget)) continue;

            byte[] cmpBytes, fixBytes, movToRax;
            if (reg < 8)
            {
                cmpBytes = new byte[] { 0x80, (byte)(0x78 | reg), 0x08, 0x00 };
                fixBytes = new byte[] { 0x48, 0x85, modrm, 0x90 };
                movToRax = (reg == 0) ? new byte[0] : new byte[] { 0x48, 0x89, (byte)(0xC0 | (reg << 3)) };
            }
            else
            {
                cmpBytes = new byte[] { 0x41, 0x80, (byte)(0x78 | low), 0x08, 0x00 };
                fixBytes = new byte[] { 0x4D, 0x85, modrm, 0x90, 0x90 };
                movToRax = new byte[] { 0x4C, 0x89, (byte)(0xC0 | (low << 3)) };
            }
            if (cmpPos + cmpBytes.Length > limit) continue;

            bool isUnpatched = true;
            bool isPatched = true;
            for (int k = 0; k < cmpBytes.Length; k++)
            {
                if (code[cmpPos + k] != cmpBytes[k]) isUnpatched = false;
                if (code[cmpPos + k] != fixBytes[k]) isPatched = false;
            }
            if (!isUnpatched && !isPatched) continue;

            int afterJne, jneTarget;
            if (!ReadX64Jcc(code, cmpPos + cmpBytes.Length, 0x75, 0x85, out afterJne, out jneTarget)) continue;
            if (jneTarget != jeTarget || !(afterJne < jeTarget && jeTarget < limit)) continue;

            int p = afterJne;
            if (movToRax.Length > 0)
            {
                if (p + movToRax.Length > limit) continue;
                bool movOk = true;
                for (int k = 0; k < movToRax.Length; k++)
                {
                    if (code[p + k] != movToRax[k]) { movOk = false; break; }
                }
                if (!movOk) continue;
                p += movToRax.Length;
            }
            p = SkipX64Nops(code, p, 16);
            if (p + 5 > limit || code[p] != 0xE8) continue;
            int callRel = BitConverter.ToInt32(code, p + 1);
            if (funcStart + p + 5 + callRel != ineligOff) continue;

            hits++;
            if (hits > 1) { res.Status = "ambiguous"; res.Offset = -1; return res; }
            res.Status = isUnpatched ? "ready" : "already_patched";
            res.Offset = (int)(funcStart + cmpPos);
            if (isUnpatched)
            {
                res.FindHex = BytesToHex(cmpBytes, 0, cmpBytes.Length);
                res.ReplaceHex = BytesToHex(fixBytes, 0, fixBytes.Length);
            }
        }
        if (hits == 0) res.Status = "no_match";
        return res;
    }

    public static ScanResult ScanGoGate(string filePath, string gateKind, string symbolSuffix, string calleeSuffix, string expectedArch)
    {
        ScanResult res = new ScanResult();
        res.Offset = -1;
        try
        {
            using (FileStream fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
            {
                PeLayout layout;
                string peSt = ParsePeLayout(fs, out layout);
                if (peSt != "ok") { res.Status = peSt; return res; }
                res.Arch = layout.Arch;
                if (!string.IsNullOrEmpty(expectedArch) && expectedArch != "any" && layout.Arch != expectedArch)
                {
                    res.Status = "arch_mismatch";
                    return res;
                }
                GoPclntabInfo pcln = ParseGoPclntabX64(fs, layout);
                if (pcln == null) { res.Status = "no_match"; return res; }

                long fStart, fEnd;
                string fSt = FindGoFunction(pcln, layout, symbolSuffix, out fStart, out fEnd);
                if (fSt != "ok") { res.Status = fSt; return res; }
                long fLen = fEnd - fStart;
                if (fLen <= 0 || fLen > 4 * 1024 * 1024) { res.Status = "no_match"; return res; }

                byte[] code = new byte[(int)fLen];
                fs.Seek(fStart, SeekOrigin.Begin);
                if (!ReadExact(fs, code, code.Length)) { res.Status = "error"; res.Error = "Failed to read Go function bytes"; return res; }

                if (gateKind == "validator_x64")
                {
                    return ScanValidatorX64Code(code, fStart);
                }
                if (gateKind == "cli_x64")
                {
                    long cStart, cEnd;
                    string cSt = FindGoFunction(pcln, layout, calleeSuffix, out cStart, out cEnd);
                    if (cSt != "ok") { res.Status = cSt; return res; }
                    return ScanCliX64Code(code, fStart, cStart);
                }
                res.Status = "error";
                res.Error = "Unknown GoGate kind: " + gateKind;
                return res;
            }
        }
        catch (Exception ex)
        {
            res.Status = "error";
            res.Error = ex.Message;
            return res;
        }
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
                PeLayout layout;
                string peSt = ParsePeLayout(fs, out layout);
                if (peSt != "ok") return peSt;
                arch = layout.Arch;
                for (int i = 0; i < layout.Sections.Count; i++)
                {
                    PeSectionInfo s = layout.Sections[i];
                    if ((s.Chars & 0x20000000u) != 0 && s.RawSize > 0)
                    {
                        byte[] buf = new byte[s.RawSize];
                        fs.Seek(s.FileOffset, SeekOrigin.Begin);
                        if (ReadExact(fs, buf, s.RawSize))
                        {
                            ExecSection es = new ExecSection();
                            es.FileOffset = s.FileOffset;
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
            if (-not [KotekAgyPeScannerV5]::TryValidateHexPair([string]$r.find, [string]$r.replace)) { return $false }
        }
    }
    if ($null -ne $Parsed.PSObject.Properties['proto_fields'] -and $null -ne $Parsed.proto_fields) {
        foreach ($pf in @($Parsed.proto_fields | Where-Object { $_.enabled -eq $true })) {
            if ([string]::IsNullOrWhiteSpace([string]$pf.id)) { return $false }
            if (-not [KotekAgyPeScannerV5]::TryValidateAsciiPair([string]$pf.find_ascii, [string]$pf.replace_ascii)) { return $false }
            if (-not [string]::IsNullOrWhiteSpace([string]$pf.marker_ascii)) {
                if (-not [KotekAgyPeScannerV5]::TryValidateAsciiPair([string]$pf.marker_ascii, [string]$pf.done_marker_ascii)) { return $false }
            }
        }
    }
    if ($null -ne $Parsed.PSObject.Properties['go_gates'] -and $null -ne $Parsed.go_gates) {
        foreach ($gg in @($Parsed.go_gates | Where-Object { $_.enabled -eq $true })) {
            if ([string]::IsNullOrWhiteSpace([string]$gg.id) -or [string]::IsNullOrWhiteSpace([string]$gg.symbol)) { return $false }
            if ($gg.gate -notin @('validator_x64', 'cli_x64')) { return $false }
            if ($gg.gate -eq 'cli_x64' -and [string]::IsNullOrWhiteSpace([string]$gg.callee_symbol)) { return $false }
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

function Test-IsNewDesktopMainJs([string]$Content) {
    if ([string]::IsNullOrEmpty($Content)) { return $false }
    $modular = ($Content.Contains('./languageServer') -and $Content.Contains('./ipcHandlers'))
    $hasLegacy = ($Content.Contains('resetIsTierGCPTos') -or
                  $Content.Contains('_handleAuthErrorResponse') -or
                  $Content.Contains('"SET_INELIGIBLE"'))
    return ($modular -and (-not $hasLegacy))
}

function Invoke-JsRegexPatch([string]$FilePath, [string]$BackupPath, $Rule, [bool]$DryRun, [bool]$CreateBackup = $true) {
    try {
        $txt = [System.IO.File]::ReadAllText($FilePath, [System.Text.Encoding]::UTF8)
        if (Test-IsNewDesktopMainJs $txt) { return 'not_needed_v24' }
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
        $newTxt = ([regex]::new($Rule.find)).Replace($txt, $Rule.replace, 1)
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

function Load-SignatureConfig([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "Файл сигнатур не найден: $Path"
    }
    $raw = Get-Content -LiteralPath $Path -Raw -Encoding UTF8
    $json = $raw | ConvertFrom-Json
    $protoFields = @()
    if ($null -ne $json.PSObject.Properties['proto_fields'] -and $null -ne $json.proto_fields) {
        $protoFields = @($json.proto_fields | Where-Object { $_.enabled -eq $true })
    }
    if ($protoFields.Count -eq 0) {
        # Built-in fallback if running against an older signatures.json without proto_fields
        $protoFields = @(
            [PSCustomObject]@{
                id                = 'proto-ineligible-rename'
                targets           = @('manager', 'cli', 'extension')
                enabled           = $true
                find_ascii        = 'ineligible'
                replace_ascii     = 'inexigible'
                marker_ascii      = 'ineligible_tiers'
                done_marker_ascii = 'inexigible_tiers'
            }
        )
    }
    $goGates = @()
    if ($null -ne $json.PSObject.Properties['go_gates'] -and $null -ne $json.go_gates) {
        $goGates = @($json.go_gates | Where-Object { $_.enabled -eq $true })
    }
    if ($goGates.Count -eq 0) {
        $goGates = @(
            [PSCustomObject]@{
                id      = 'go-validator-x64'
                targets = @('manager', 'extension')
                gate    = 'validator_x64'
                arch    = 'x64'
                enabled = $true
                symbol  = 'authclient.(*PersonalAuthValidator).Validate'
            },
            [PSCustomObject]@{
                id            = 'go-cli-x64'
                targets       = @('cli')
                gate          = 'cli_x64'
                arch          = 'x64'
                enabled       = $true
                symbol        = 'backend.(*ServerBackend).handleAuthResult.func1'
                callee_symbol = 'backend.IneligibilityFromResult'
            }
        )
    }
    return [PSCustomObject]@{
        ProtoFields = $protoFields
        GoGates     = $goGates
        Rules       = @($json.rules | Where-Object { $_.enabled -eq $true })
    }
}

function Load-SignatureRules([string]$Path) {
    return (Load-SignatureConfig $Path).Rules
}

function Test-RuleMatchesKinds($RuleTargets, [string[]]$Kinds) {
    foreach ($k in $Kinds) {
        if ($RuleTargets -contains $k) { return $true }
    }
    return $false
}

function Invoke-CodeGateScan($TargetObj, $SigCfg) {
    $kinds = if ($TargetObj.Kinds -and @($TargetObj.Kinds).Count -gt 0) { @($TargetObj.Kinds) } else { @($TargetObj.Kind) }
    $groups = New-Object System.Collections.Generic.List[object]

    # 1) Try semantic GoGate (gopclntab) per kind first
    $unresolvedKinds = New-Object System.Collections.Generic.List[string]
    foreach ($k in $kinds) {
        if ($k -eq 'ide') { $unresolvedKinds.Add($k); continue }
        $kGates = @($SigCfg.GoGates | Where-Object { $_.targets -contains $k })
        if ($kGates.Count -eq 0) { $unresolvedKinds.Add($k); continue }
        $patched = $null; $ready = $null; $ambig = $null; $arch = $null; $err = ''
        foreach ($gg in $kGates) {
            $callee = if ($null -ne $gg.PSObject.Properties['callee_symbol']) { [string]$gg.callee_symbol } else { '' }
            $gRes = [KotekAgyPeScannerV5]::ScanGoGate($TargetObj.Path, [string]$gg.gate, [string]$gg.symbol, $callee, [string]$gg.arch)
            $ruleWrap = [PSCustomObject]@{
                id      = [string]$gg.id
                target  = $k
                type    = 'go_gate'
                arch    = [string]$gg.arch
                find    = [string]$gRes.FindHex
                replace = [string]$gRes.ReplaceHex
            }
            $item = [PSCustomObject]@{
                Rule   = $ruleWrap
                Status = $gRes.Status
                Offset = $gRes.Offset
                Error  = $gRes.Error
            }
            if ($gRes.Status -eq 'error') { if (-not $err) { $err = $gRes.Error } }
            elseif ($gRes.Status -eq 'already_patched') { $patched = $item; break }
            elseif ($gRes.Status -eq 'ready' -and $null -eq $ready) { $ready = $item }
            elseif ($gRes.Status -eq 'ambiguous' -and $null -eq $ambig) { $ambig = $item }
            elseif ($gRes.Status -eq 'arch_mismatch' -and $null -eq $arch) { $arch = $item }
        }
        if ($null -ne $patched -or $null -ne $ready -or $null -ne $ambig -or $err) {
            $groups.Add([PSCustomObject]@{
                Kind    = $k
                Patched = $patched
                Ready   = $ready
                Ambig   = $ambig
                Arch    = $arch
                Error   = $err
            })
        } else {
            $unresolvedKinds.Add($k)
        }
    }

    # 2) Legacy pe_hex / js_regex fallback for any unresolved kinds
    if ($unresolvedKinds.Count -gt 0) {
        $jsRules = New-Object System.Collections.Generic.List[object]
        $peRules = New-Object System.Collections.Generic.List[object]
        foreach ($r in $SigCfg.Rules) {
            if ($unresolvedKinds -contains $r.target) {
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
            $batchRes = [KotekAgyPeScannerV5]::ScanBatch($TargetObj.Path, $fArr, $rArr, $aArr)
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
        foreach ($k in $unresolvedKinds) {
            $kRules = @($SigCfg.Rules | Where-Object { $_.target -eq $k })
            if ($kRules.Count -eq 0) { continue }
            $patched = $null; $ready = $null; $ambig = $null; $arch = $null; $notNeeded = $false; $err = ''
            foreach ($kr in $kRules) {
                $sr = $scanByRuleId[$kr.id]
                if ($null -eq $sr) { continue }
                if ($sr.Status -eq 'error') { if (-not $err) { $err = $sr.Error } }
                elseif ($sr.Status -eq 'not_needed_v24') { $notNeeded = $true; break }
                elseif ($sr.Status -eq 'already_patched') { $patched = $sr; break }
                elseif ($sr.Status -eq 'ready' -and $null -eq $ready) { $ready = $sr }
                elseif ($sr.Status -eq 'ambiguous' -and $null -eq $ambig) { $ambig = $sr }
                elseif ($sr.Status -eq 'arch_mismatch' -and $null -eq $arch) { $arch = $sr }
            }
            $groups.Add([PSCustomObject]@{
                Kind      = $k
                Patched   = $patched
                Ready     = $ready
                Ambig     = $ambig
                Arch      = $arch
                NotNeeded = $notNeeded
                Error     = $err
            })
        }
    }
    return $groups.ToArray()
}

function Invoke-ProtoFieldScan($TargetObj, $SigCfg) {
    $kinds = if ($TargetObj.Kinds -and @($TargetObj.Kinds).Count -gt 0) { @($TargetObj.Kinds) } else { @($TargetObj.Kind) }
    if ($TargetObj.Kind -eq 'ide') { return $null }
    foreach ($pf in $SigCfg.ProtoFields) {
        if (-not (Test-RuleMatchesKinds $pf.targets $kinds)) { continue }
        $mA = if ($null -ne $pf.PSObject.Properties['marker_ascii']) { [string]$pf.marker_ascii } else { '' }
        $mB = if ($null -ne $pf.PSObject.Properties['done_marker_ascii']) { [string]$pf.done_marker_ascii } else { '' }
        $pRes = [KotekAgyPeScannerV5]::ScanProtoField($TargetObj.Path, [string]$pf.find_ascii, [string]$pf.replace_ascii, $mA, $mB)
        if ($pRes.Status -in @('ready', 'already_patched', 'error')) {
            return [PSCustomObject]@{
                Rule         = $pf
                Status       = $pRes.Status
                Count        = $pRes.Count
                PatchedCount = $pRes.PatchedCount
                Offset       = $pRes.Offset
                Arch         = $pRes.Arch
                Error        = $pRes.Error
            }
        }
    }
    return $null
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
            $lastSignIn = Get-AgLastSignIn
            Write-AgSignInResult $lastSignIn
            if ((Test-AgCredExists) -and ($lastSignIn -eq 'success' -or -not (Test-AgLocalSessionBackupExists))) {
                try { [void](Backup-AgLocalSession -Quiet) } catch {}
            }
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
        $lastSignIn = Get-AgLastSignIn
        Write-AgSignInResult $lastSignIn
        if ((Test-AgCredExists) -and ($lastSignIn -eq 'success' -or -not (Test-AgLocalSessionBackupExists))) {
            try { [void](Backup-AgLocalSession -Quiet) } catch {}
        }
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

    $sigCfg = Load-SignatureConfig $SignaturesPath

    if ($Act -eq 'restore') {
        $restored = 0
        $skippedStale = 0
        $restoreErrs = 0
        foreach ($t in $targets) {
            $hasBak = Test-Path -LiteralPath $t.Backup -PathType Leaf
            $pfScan = Invoke-ProtoFieldScan $t $sigCfg
            $groups = @(Invoke-CodeGateScan $t $sigCfg)

            $isPatchedNow = ($null -ne $pfScan -and $pfScan.Status -eq 'already_patched')
            $isReadyNow   = ($null -ne $pfScan -and $pfScan.Status -eq 'ready')
            foreach ($g in $groups) {
                if ($null -ne $g.Patched) { $isPatchedNow = $true }
                if ($null -ne $g.Ready)   { $isReadyNow   = $true }
            }

            if ($hasBak) {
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
                try {
                    $bakHash = [KotekAgyPeScannerV5]::Sha256($t.Backup)
                    Copy-Item -LiteralPath $t.Backup -Destination $t.Path -Force
                    if ([KotekAgyPeScannerV5]::Sha256($t.Path) -eq $bakHash) {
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
                continue
            }

            # Reversible proto_field rollback even without .agybak
            if ($null -ne $pfScan -and $pfScan.Status -eq 'already_patched') {
                $pfRule = $pfScan.Rule
                $mA = if ($null -ne $pfRule.PSObject.Properties['marker_ascii']) { [string]$pfRule.marker_ascii } else { '' }
                $mB = if ($null -ne $pfRule.PSObject.Properties['done_marker_ascii']) { [string]$pfRule.done_marker_ascii } else { '' }
                $rRes = [KotekAgyPeScannerV5]::ApplyProtoField($t.Path, '', [string]$pfRule.find_ascii, [string]$pfRule.replace_ascii, $mA, $mB, $false, $true)
                if ($rRes.Status -eq 'restored') {
                    Write-Ok "Восстановлен [$($t.Kind)] (обратная замена $($pfRule.id), $($rRes.Count) мест): $($t.Path)"
                    $restored++
                } else {
                    Write-Err "Ошибка обратного отката [$($t.Kind)] $($t.Path): $($rRes.Error)"
                    $restoreErrs++
                }
            }
        }
        if ($restored -eq 0 -and $skippedStale -eq 0 -and $restoreErrs -eq 0) { Write-Info "Бэкапы *.agybak и активные proto-патчи не найдены — все файлы оригинальные." }
        return ($restoreErrs -eq 0)
    }

    $dry = ($Act -eq 'status')
    $hadErrors = $false

    $fmtItems = {
        param($List)
        $parts = New-Object System.Collections.Generic.List[string]
        foreach ($it in $List) {
            $offS = if ($it.Offset -ge 0) { (' @ 0x{0:X}' -f $it.Offset) } else { '' }
            $parts.Add("$($it.Rule.id)$offS")
        }
        return ($parts -join ', ')
    }

    foreach ($t in $targets) {
        $pfScan = Invoke-ProtoFieldScan $t $sigCfg

        # 1) Primary universal path for Go binaries: proto_field rename (ineligible -> inexigible)
        if ($null -ne $pfScan -and (-not $IncludeCodeGate)) {
            if ($pfScan.Status -eq 'error') {
                Write-Err "[$($t.Kind)] $($t.Path) — $($pfScan.Error)"
                $hadErrors = $true
                continue
            }
            if ($pfScan.Status -eq 'already_patched') {
                Write-Ok "[$($t.Kind)] $($t.Path) — уже пропатчен ($($pfScan.Rule.id), $($pfScan.Count) мест)"
                continue
            }
            if ($pfScan.Status -eq 'ready') {
                if ($dry) {
                    Write-Info "[$($t.Kind)] $($t.Path) — готов к патчу ($($pfScan.Rule.id), $($pfScan.Count) мест)"
                    continue
                }
                $hasExistingBak = Test-Path -LiteralPath $t.Backup -PathType Leaf
                $needBackup = ($pfScan.PatchedCount -eq 0) -or (-not $hasExistingBak)
                $pfRule = $pfScan.Rule
                $mA = if ($null -ne $pfRule.PSObject.Properties['marker_ascii']) { [string]$pfRule.marker_ascii } else { '' }
                $mB = if ($null -ne $pfRule.PSObject.Properties['done_marker_ascii']) { [string]$pfRule.done_marker_ascii } else { '' }
                $pres = [KotekAgyPeScannerV5]::ApplyProtoField($t.Path, $t.Backup, [string]$pfRule.find_ascii, [string]$pfRule.replace_ascii, $mA, $mB, $needBackup, $false)
                if ($pres.Status -eq 'patched') {
                    $bakNote = if ($needBackup) { ', бэкап .agybak создан' } else { ', сохранён исходный .agybak' }
                    Write-Ok "[$($t.Kind)] $($t.Path) — пропатчен ($($pfRule.id), $($pres.Count) мест)$bakNote"
                } elseif ($pres.Status -eq 'error') {
                    Write-Err "[$($t.Kind)] $($t.Path) — $($pres.Error)"
                    $hadErrors = $true
                } else {
                    Write-Warn "[$($t.Kind)] $($t.Path) — статус: $($pres.Status)"
                    $hadErrors = $true
                }
                continue
            }
        }

        # 2) Semantic GoGate (gopclntab) + legacy pe_hex / js_regex path (also runs if -IncludeCodeGate)
        $protoHandledBak = $false
        $protoNote = ''
        if ($null -ne $pfScan -and $IncludeCodeGate) {
            if ($pfScan.Status -eq 'already_patched') {
                $protoNote = "$($pfScan.Rule.id) ($($pfScan.Count))"
            } elseif ($pfScan.Status -eq 'ready' -and (-not $dry)) {
                $hasExistingBak = Test-Path -LiteralPath $t.Backup -PathType Leaf
                $needBakPf = ($pfScan.PatchedCount -eq 0) -or (-not $hasExistingBak)
                $pfRule = $pfScan.Rule
                $mA = if ($null -ne $pfRule.PSObject.Properties['marker_ascii']) { [string]$pfRule.marker_ascii } else { '' }
                $mB = if ($null -ne $pfRule.PSObject.Properties['done_marker_ascii']) { [string]$pfRule.done_marker_ascii } else { '' }
                $pfRes = [KotekAgyPeScannerV5]::ApplyProtoField($t.Path, $t.Backup, [string]$pfRule.find_ascii, [string]$pfRule.replace_ascii, $mA, $mB, $needBakPf, $false)
                if ($pfRes.Status -eq 'patched') {
                    $protoHandledBak = $true
                    $protoNote = "$($pfRule.id) ($($pfRes.Count))"
                } else {
                    Write-Err "[$($t.Kind)] $($t.Path) — $($pfRes.Error)"
                    $hadErrors = $true
                    continue
                }
            }
        }

        $groups = @(Invoke-CodeGateScan $t $sigCfg)
        if ($groups.Count -eq 0) {
            Write-Info "[$($t.Kind)] $($t.Path) — нет правил в signatures.json"
            continue
        }

        $patchedList = New-Object System.Collections.Generic.List[object]
        $readyList   = New-Object System.Collections.Generic.List[object]
        $ambigList   = New-Object System.Collections.Generic.List[object]
        $archList    = New-Object System.Collections.Generic.List[object]
        $notNeededCount = 0
        $errMsg      = ''

        foreach ($g in $groups) {
            if ($g.Error -and -not $errMsg) { $errMsg = $g.Error }
            if ($null -ne $g.PSObject.Properties['NotNeeded'] -and $g.NotNeeded) { $notNeededCount++ }
            elseif ($null -ne $g.Patched)     { $patchedList.Add($g.Patched) }
            elseif ($null -ne $g.Ready)       { $readyList.Add($g.Ready) }
            elseif ($null -ne $g.Ambig)       { $ambigList.Add($g.Ambig) }
            elseif ($null -ne $g.Arch)        { $archList.Add($g.Arch) }
        }

        if ($notNeededCount -gt 0 -and $readyList.Count -eq 0 -and $patchedList.Count -eq 0 -and -not $errMsg) {
            Write-Ok "[$($t.Kind)] $($t.Path) — архитектура v2.4+ (JS-патч не требуется, auth в language_server)"
            continue
        }

        if ($readyList.Count -eq 0 -and $patchedList.Count -gt 0) {
            $desc = & $fmtItems $patchedList
            if ($protoNote) { $desc = "$protoNote + $desc" }
            if ($dry -and $null -ne $pfScan -and $pfScan.Status -eq 'ready') {
                Write-Info "[$($t.Kind)] $($t.Path) — готов к патчу ($($pfScan.Rule.id), $($pfScan.Count) мест; уже: $desc)"
            } else {
                Write-Ok "[$($t.Kind)] $($t.Path) — уже пропатчен ($desc)"
            }
            continue
        }

        if ($readyList.Count -gt 0) {
            $descReady = & $fmtItems $readyList
            if ($dry) {
                $pfPrefix = if ($null -ne $pfScan -and $pfScan.Status -eq 'ready') { "$($pfScan.Rule.id) ($($pfScan.Count)), " } else { '' }
                $extraDone = if ($patchedList.Count -gt 0) { '; уже: ' + (& $fmtItems $patchedList) } else { '' }
                Write-Info "[$($t.Kind)] $($t.Path) — готов к патчу ($pfPrefix$descReady$extraDone)"
                continue
            }

            $hasExistingBak = Test-Path -LiteralPath $t.Backup -PathType Leaf
            $needBackup = (-not $protoHandledBak) -and (($patchedList.Count -eq 0) -or (-not $hasExistingBak))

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
                $pres = [KotekAgyPeScannerV5]::ApplyPatches($t.Path, $t.Backup, $oArr, $fArr, $rArr, $needBackup)
                if ($pres.Status -eq 'error') {
                    Write-Err "[$($t.Kind)] $($t.Path) — $($pres.Error)"
                    $hadErrors = $true
                } elseif ($pres.Status -eq 'patched') {
                    $bakNote = if ($needBackup -or $protoHandledBak) { ', бэкап .agybak создан' } else { ', сохранён исходный .agybak' }
                    $fullDesc = if ($protoNote) { "$protoNote + $descReady" } else { $descReady }
                    Write-Ok "[$($t.Kind)] $($t.Path) — пропатчен ($fullDesc)$bakNote"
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
            Write-Host "3. Откатить патч (из *.agybak или обратной заменой)"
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
