<#
.SYNOPSIS
  Writes known files, streams, timestamps and deletions to three blank disks
  (NTFS, exFAT, FAT32), records what Windows itself reports about them, and
  images the disks. The output is the sample for
  tests/crosscheck_knownfs.py.

.DESCRIPTION
  Run with Windows PowerShell 5.1, elevated, ONLY on a throwaway virtual
  machine, with three blank virtual disks attached for this (256 MB for
  NTFS, 160 MB each for exFAT and FAT32). It refuses a disk that already has
  a partition table. See README.md.

  For each disk, in order:
    1. Partitions it, fills it with a stale pattern and formats it again, so
       clusters a file never wrote hold something other than zeros.
    2. Writes the files. Every one's content is made from a random marker.
    3. Takes the disk offline and brings it back read-only, and records from
       Windows each file about to be deleted: content hash, times, file
       number, streams, and which clusters it is in.
    4. Deletes some, writes new files over the space, then deletes the rest.
    5. Takes the disk offline and back read-only again and records every
       file left. Reading cannot change the disk after this.
    6. Takes it offline and copies the whole disk to an image file.

  Nothing is sent anywhere. The time zone is changed while files are written
  (exFAT stores the offset) and put back.

.PARAMETER Out
  Folder for the output (created).

.PARAMETER Disks
  The three disk numbers (Get-Disk), in the order NTFS, exFAT, FAT32.
#>
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Out, [Parameter(Mandatory)][int[]]$Disks)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
if ($Disks.Count -ne 3) { throw 'Give -Disks, three disk numbers: NTFS, exFAT, FAT32.' }
foreach ($n in $Disks) {
    if ((Get-Disk -Number $n).PartitionStyle -ne 'RAW') { throw "Disk $n is not blank." }
}
New-Item -ItemType Directory -Force -Path $Out | Out-Null
$Out = (Resolve-Path -LiteralPath $Out).Path

Add-Type -AssemblyName Microsoft.VisualBasic
Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32.SafeHandles;

public static class KFS {
    const uint GR = 0x80000000, GW = 0x40000000, RA = 0x80, WA = 0x100;
    const uint BACKUP = 0x02000000, REPARSE = 0x00200000;
    [DllImport("kernel32", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern SafeFileHandle CreateFileW(string n, uint a, uint s, IntPtr p, uint d, uint f, IntPtr t);
    [DllImport("kernel32", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool CreateDirectoryW(string n, IntPtr p);
    [DllImport("kernel32", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool RemoveDirectoryW(string n);
    [DllImport("kernel32", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool DeleteFileW(string n);
    [DllImport("kernel32", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool CreateHardLinkW(string n, string old, IntPtr p);
    [DllImport("kernel32", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool SetFileAttributesW(string n, uint a);
    [DllImport("kernel32", SetLastError = true)]
    static extern bool DeviceIoControl(SafeFileHandle h, uint c, byte[] i, int il, byte[] o, int ol, out int r, IntPtr v);
    [DllImport("kernel32", SetLastError = true)]
    static extern bool GetFileInformationByHandle(SafeFileHandle h, byte[] b);
    [DllImport("kernel32", SetLastError = true)]
    static extern bool GetFileInformationByHandleEx(SafeFileHandle h, int c, byte[] b, int l);
    [DllImport("kernel32", SetLastError = true)]
    static extern bool SetFileInformationByHandle(SafeFileHandle h, int c, byte[] b, int l);
    [DllImport("kernel32", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern IntPtr FindFirstFileW(string n, out FD d);
    [DllImport("kernel32", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool FindNextFileW(IntPtr h, out FD d);
    [DllImport("kernel32", SetLastError = true)] static extern bool FindClose(IntPtr h);
    [DllImport("kernel32", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern IntPtr FindFirstStreamW(string n, int l, out SD d, int f);
    [DllImport("kernel32", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool FindNextStreamW(IntPtr h, out SD d);
    [DllImport("kernel32")] public static extern uint GetOEMCP();

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct FD {
        public uint attr; public uint c0, c1, a0, a1, w0, w1; public uint sh, sl, tag, r1;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string name;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 14)] public string alt;
    }
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct SD {
        public long size;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 296)] public string name;
    }

    static SafeFileHandle Open(string p, uint access, uint disp, uint flags) {
        var h = CreateFileW(p, access, 7, IntPtr.Zero, disp, flags, IntPtr.Zero);
        if (h.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error(), "open " + p);
        return h;
    }
    static void Ok(bool r, string what) {
        if (!r) throw new Win32Exception(Marshal.GetLastWin32Error(), what);
    }
    static byte[] Ioctl(SafeFileHandle h, uint code, byte[] inp, int outLen, out int err) {
        byte[] o = new byte[outLen]; int r;
        bool ok = DeviceIoControl(h, code, inp, inp == null ? 0 : inp.Length, o, outLen, out r, IntPtr.Zero);
        err = ok ? 0 : Marshal.GetLastWin32Error();
        Array.Resize(ref o, r); return o;
    }

    public static void Dir(string p) { Ok(CreateDirectoryW(p, IntPtr.Zero), "mkdir " + p); }
    public static void Del(string p) { Ok(DeleteFileW(p), "delete " + p); }
    public static void RmDir(string p) { Ok(RemoveDirectoryW(p), "rmdir " + p); }
    public static void Link(string p, string old) { Ok(CreateHardLinkW(p, old, IntPtr.Zero), "link " + p); }
    public static void Attr(string p, uint a) { Ok(SetFileAttributesW(p, a), "attr " + p); }

    // Written through, so clusters are taken in the order of the calls.
    public static void Write(string p, byte[] data, bool append) {
        using (var h = Open(p, GW, append ? 4u : 2u, 0x80000000u))
        using (var f = new FileStream(h, FileAccess.Write, 1)) {
            if (append) f.Seek(0, SeekOrigin.End);
            f.Write(data, 0, data.Length); f.Flush(true);
        }
    }
    public static void WriteAt(string p, long at, byte[] data) {
        using (var h = Open(p, GW, 4, 0)) using (var f = new FileStream(h, FileAccess.Write, 1)) {
            f.Seek(at, SeekOrigin.Begin); f.Write(data, 0, data.Length); f.Flush(true);
        }
    }
    public static void SetLength(string p, long n) {
        using (var h = Open(p, GW | GR, 4, 0)) using (var f = new FileStream(h, FileAccess.ReadWrite, 1)) f.SetLength(n);
    }
    public static void Sparse(string p) {
        int e; using (var h = Open(p, GW, 4, 0)) { Ioctl(h, 0x900C4, null, 0, out e); if (e != 0) throw new Win32Exception(e); }
    }
    // FILETIMEs: created, accessed, modified, changed (0 leaves one alone).
    public static void Times(string p, long c, long a, long m, long ch) {
        byte[] b = new byte[40];
        BitConverter.GetBytes(c).CopyTo(b, 0); BitConverter.GetBytes(a).CopyTo(b, 8);
        BitConverter.GetBytes(m).CopyTo(b, 16); BitConverter.GetBytes(ch).CopyTo(b, 24);
        using (var h = Open(p, RA | WA, 3, BACKUP | REPARSE)) Ok(SetFileInformationByHandle(h, 0, b, 40), "times " + p);
    }
    static string Hash(string p) {
        using (var h = Open(p, GR, 3, 0)) using (var f = new FileStream(h, FileAccess.Read, 1 << 16))
        using (var s = SHA256.Create()) return BitConverter.ToString(s.ComputeHash(f)).Replace("-", "").ToLower();
    }

    static Dictionary<string, object> Info(string root, string rel) {
        string p = root + rel;
        var o = new Dictionary<string, object>();
        o["path"] = rel;
        FD fd; IntPtr fh = FindFirstFileW(p, out fd);
        if (fh == new IntPtr(-1)) throw new Win32Exception(Marshal.GetLastWin32Error(), "find " + p);
        FindClose(fh);
        o["short_name"] = fd.alt;
        bool dir = (fd.attr & 0x10) != 0, rp = (fd.attr & 0x400) != 0;
        o["dir"] = dir; o["attributes"] = fd.attr;
        o["reparse_tag"] = rp ? fd.tag : 0u;
        using (var h = Open(p, RA, 3, BACKUP | REPARSE)) {
            byte[] b = new byte[52]; Ok(GetFileInformationByHandle(h, b), "info " + p);
            byte[] t = new byte[40]; Ok(GetFileInformationByHandleEx(h, 0, t, 40), "basic " + p);
            o["size"] = ((long)BitConverter.ToUInt32(b, 32) << 32) | BitConverter.ToUInt32(b, 36);
            o["links"] = BitConverter.ToUInt32(b, 40);
            ulong id = ((ulong)BitConverter.ToUInt32(b, 44) << 32) | BitConverter.ToUInt32(b, 48);
            o["file_id"] = id.ToString();
            o["created"] = BitConverter.ToInt64(t, 0); o["accessed"] = BitConverter.ToInt64(t, 8);
            o["modified"] = BitConverter.ToInt64(t, 16); o["changed"] = BitConverter.ToInt64(t, 24);
            o["extents"] = Extents(h);
        }
        var streams = new List<object>();
        SD sd; IntPtr sh = FindFirstStreamW(p, 0, out sd, 0);
        if (sh != new IntPtr(-1)) {
            do {
                string n = sd.name.Substring(1, sd.name.Length - 7);   // ":name:$DATA"
                if (n == "") continue;
                var s = new Dictionary<string, object>();
                s["name"] = n; s["size"] = sd.size;
                streams.Add(s);
            } while (FindNextStreamW(sh, out sd));
            FindClose(sh);
        }
        o["streams"] = streams;
        return o;
    }
    // The content as Windows returns it; a link is not followed. After
    // everything else has been recorded: reading moves the last access time
    // Windows reports, also where it cannot write it to the disk.
    static void Hashes(string root, List<object> files) {
        foreach (Dictionary<string, object> o in files) {
            string p = root + (string)o["path"];
            o["sha256"] = (bool)o["dir"] || (uint)o["reparse_tag"] != 0 ? null : Hash(p);
            foreach (Dictionary<string, object> s in (List<object>)o["streams"]) s["sha256"] = Hash(p + ":" + (string)s["name"]);
        }
    }
    public static List<object> Record(string root, string[] rels) {
        var o = new List<object>();
        foreach (string r in rels) o.Add(Info(root, r));
        Hashes(root, o); return o;
    }
    public static List<object> All(string root) { var o = Walk(root, ""); Hashes(root, o); return o; }
    static List<object> Extents(SafeFileHandle h) {
        var o = new List<object>(); long vcn = 0; int e;
        do {
            byte[] r = Ioctl(h, 0x90073, BitConverter.GetBytes(vcn), 1 << 16, out e);
            if (r.Length < 16) break;                  // resident, or none
            int n = BitConverter.ToInt32(r, 0); long at = BitConverter.ToInt64(r, 8);
            for (int i = 0; i < n; i++) {
                long next = BitConverter.ToInt64(r, 16 + i * 16), lcn = BitConverter.ToInt64(r, 24 + i * 16);
                o.Add(new long[] { at, next - at, lcn }); at = next;
            }
            vcn = at;
        } while (e == 234);
        return o;
    }
    static List<object> Walk(string root, string rel) {
        var o = new List<object>(); var names = new List<string>(); FD fd;
        IntPtr h = FindFirstFileW(root + rel + "\\*", out fd);
        if (h == new IntPtr(-1)) {
            if (Marshal.GetLastWin32Error() == 2) return o;
            throw new Win32Exception(Marshal.GetLastWin32Error(), "list " + root + rel);
        }
        var dirs = new HashSet<string>();
        do {
            if (fd.name == "." || fd.name == "..") continue;
            names.Add(fd.name);
            if ((fd.attr & 0x410) == 0x10) dirs.Add(fd.name);
        } while (FindNextFileW(h, out fd));
        FindClose(h);
        foreach (string n in names) {
            // Windows keeps this one to itself.
            if (rel == "" && n == "System Volume Information") continue;
            o.Add(Info(root, rel + "\\" + n));
            if (dirs.Contains(n)) o.AddRange(Walk(root, rel + "\\" + n));
        }
        return o;
    }
    // Where cluster 0 of the retrieval pointers is, in sectors from the volume's start.
    public static long PointerBase(string volume) {
        int e; using (var h = Open(volume, GR, 3, 0)) {
            byte[] r = Ioctl(h, 0x90234, null, 8, out e);
            if (e != 0) throw new Win32Exception(e);
            return BitConverter.ToInt64(r, 0);
        }
    }
    public static string Image(int disk, long size, string dest) {
        using (var h = Open("\\\\.\\PhysicalDrive" + disk, GR, 3, 0))
        using (var f = new FileStream(h, FileAccess.Read, 1)) using (var w = File.Create(dest))
        using (var s = SHA256.Create()) {
            byte[] b = new byte[1 << 20];
            while (size > 0) {
                int n = f.Read(b, 0, (int)Math.Min(b.Length, size));
                if (n <= 0) throw new IOException("disk ended early");
                w.Write(b, 0, n); s.TransformBlock(b, 0, n, null, 0); size -= n;
            }
            s.TransformFinalBlock(b, 0, 0);
            return BitConverter.ToString(s.Hash).Replace("-", "").ToLower();
        }
    }
    // Blocks of 4 KiB that each say whose they are, so any one is placed.
    public static byte[] Pattern(string label, int size) {
        byte[] o = new byte[size];
        for (int at = 0, n = 0; at < size; at += 4096, n++) {
            byte[] s = Encoding.ASCII.GetBytes((label + " block " + n + " ").PadRight(128, '.'));
            for (int i = at; i < Math.Min(size, at + 4096); i++) o[i] = s[(i - at) % 128];
        }
        return o;
    }
}
'@

$rng = [Security.Cryptography.RandomNumberGenerator]::Create()
function Random([int]$n) { $b = New-Object byte[] $n; $rng.GetBytes($b); , $b }
$M = ((Random 8) | ForEach-Object { $_.ToString('x2') }) -join ''
Write-Host "Marker: $M"
function Text([string]$name, [int]$size) { , [KFS]::Pattern("STRATA-FS $M $name", $size) }
function U([int[]]$codes) { ($codes | ForEach-Object { [char]::ConvertFromUtf32($_) }) -join '' }
function Ticks([string]$iso) { [datetime]::Parse($iso, [Globalization.CultureInfo]::InvariantCulture, 'AdjustToUniversal').ToFileTimeUtc() }

$skipped = New-Object Collections.ArrayList
function Attempt([string]$what, [scriptblock]$do) {
    try { & $do } catch { [void]$skipped.Add("${what}: $($_.Exception.Message)"); Write-Host "skipped $what : $($_.Exception.Message)" }
}
function Native([string]$what) { if ($LASTEXITCODE -ne 0) { throw "$what exited with $LASTEXITCODE" } }

# Offline and back, so nothing is only in the cache; read-only for a record.
function Remount([int]$n, [bool]$readOnly) {
    Set-Disk -Number $n -IsOffline $true
    Set-Disk -Number $n -IsReadOnly $readOnly
    Set-Disk -Number $n -IsOffline $false
    $deadline = (Get-Date).AddSeconds(30)
    while (-not (Test-Path "$($script:letter):\")) {
        if ((Get-Date) -gt $deadline) { throw "Volume $($script:letter): did not come back." }
        Start-Sleep -Milliseconds 200
    }
}
function Prepare([int]$n, [string]$style, [string]$fs, [int]$cluster) {
    Set-Disk -Number $n -IsOffline $false; Set-Disk -Number $n -IsReadOnly $false
    Initialize-Disk -Number $n -PartitionStyle $style
    $size = (Get-Disk -Number $n).LargestFreeExtent
    $p = New-Partition -DiskNumber $n -UseMaximumSize -AssignDriveLetter
    $script:letter = $p.DriveLetter
    $script:part = $p
    Format-Volume -DriveLetter $letter -FileSystem $fs -AllocationUnitSize $cluster -Force -Confirm:$false | Out-Null
    $stale = [KFS]::Pattern("STRATA-STALE $M", 4194304)
    try { while ($true) { [KFS]::Write("\\?\${letter}:\stale", $stale, $true) } } catch { }
    Format-Volume -DriveLetter $letter -FileSystem $fs -AllocationUnitSize $cluster -NewFileSystemLabel "KNOWN$fs" -Force -Confirm:$false | Out-Null
    $script:R = "\\?\${letter}:"
}
function Finish([int]$n, [string]$fs, $deleted, $recycled) {
    Remount $n $true
    $v = Get-Volume -DriveLetter $letter
    $tz = [TimeZoneInfo]::Local
    $t = [ordered]@{
        filesystem = $fs; image = "$($fs.ToLower()).raw"; label = $v.FileSystemLabel
        partition_offset = [int64]$part.Offset; cluster_size = [int64]$v.AllocationUnitSize
        pointer_base_sectors = [KFS]::PointerBase("\\.\${letter}:")
        size = [int64]$v.Size; free = [int64]$v.SizeRemaining
        time_zone = $tz.Id; bias_minutes = [int]$tz.GetUtcOffset([datetime]::UtcNow).TotalMinutes
        files = [KFS]::All($R); deleted = $deleted; recycled = $recycled
    }
    if ($fs -eq 'NTFS') {
        Attempt 'change journal' { $t.usn = @(fsutil usn readjournal "${letter}:" csv); Native 'fsutil usn' }
    }
    Set-Disk -Number $n -IsOffline $true
    $d = Get-Disk -Number $n
    $t.image_size = [int64]$d.Size
    $t.image_sha256 = [KFS]::Image($n, $d.Size, (Join-Path $Out $t.image))
    $t
}
# Records files (from a read-only mount), then deletes them.
function Take([int]$n, [string[]]$rels) {
    Remount $n $true
    $rec = @([KFS]::Record($R, $rels) | ForEach-Object { $_ })
    Remount $n $false
    $rec
}

# What all three file systems get.
function Common {
    [KFS]::Dir("$R\files"); [KFS]::Dir("$R\names"); [KFS]::Dir("$R\times"); [KFS]::Dir("$R\gone")
    [KFS]::Write("$R\files\empty.bin", (New-Object byte[] 0), $false)
    [KFS]::Write("$R\files\small.txt", (Text 'small' 300), $false)
    [KFS]::Write("$R\files\random.bin", (Random 100001), $false)
    [KFS]::Write("$R\files\exact-clusters.bin", (Random 32768), $false)
    # Two files written in turns, so each is in many pieces.
    foreach ($i in 0..39) {
        [KFS]::Write("$R\files\pieces-a.bin", (Text "pieces-a $i" 8192), $true)
        [KFS]::Write("$R\files\pieces-b.bin", (Text "pieces-b $i" 8192), $true)
    }
    # Longer than what was written to it: the rest reads as zeros.
    [KFS]::Write("$R\files\short-valid.bin", (Text 'short-valid' 5000), $false)
    [KFS]::SetLength("$R\files\short-valid.bin", 60000)
    foreach ($a in @(1, 'read-only'), @(2, 'hidden'), @(4, 'system')) {
        [KFS]::Write("$R\files\$($a[1]).txt", (Text $a[1] 200), $false)
        [KFS]::Attr("$R\files\$($a[1]).txt", $a[0])
    }
    [KFS]::Dir("$R\many")
    foreach ($i in 1..300) { [KFS]::Write("$R\many\file number $i.txt", (Text "many $i" 60), $false) }

    $names = @(
        'lower.txt', 'UPPER.TXT', 'Mixed.Txt', 'lower.TXT', 'noext', '.dotfile', 'two.dots.tar.gz',
        'longfilename one.txt', 'longfilename two.txt', 'longfilename three.txt', 'plus+sign[1].txt',
        ((U 0xC9) + 'T' + (U 0xC9) + '.TXT'),                       # short name, OEM code page
        ('caf' + (U 0xE9) + ' composed.txt'), ('cafe' + (U 0x301) + ' combining.txt'),
        ((U 0x65E5, 0x672C, 0x8A9E) + '.txt'), ((U 0x43F, 0x440, 0x438, 0x432, 0x435, 0x442) + '.txt'),
        ((U 0x645, 0x631, 0x62D, 0x628, 0x627) + '.txt'), ((U 0x1F512, 0x1F5FA) + ' emoji.txt'),
        ('L' * 251 + '.txt'), ((U 0x754C) * 251 + '.txt'))
    foreach ($n in $names) { [KFS]::Write("$R\names\$n", (Text "name $($names.IndexOf($n))" 120), $false) }
    $deep = '\names'
    foreach ($i in 1..12) { $deep += "\a rather long folder name, level $i of twelve"; [KFS]::Dir("$R$deep") }
    [KFS]::Write("$R$deep\bottom.txt", (Text 'bottom' 500), $false)

    $times = [ordered]@{
        'plain'    = '2001-02-03T04:05:06.1234567Z', '2002-03-04T05:06:07.2345678Z', '2003-04-05T06:07:08.3456789Z'
        'odd'      = '2015-07-31T23:59:59.9900000Z', '2015-07-31T12:00:00.0000000Z', '2015-07-31T23:59:59.5000000Z'
        'dst'      = '2026-07-01T00:00:01.0000000Z', '2026-07-01T00:00:01.0000000Z', '2026-01-01T00:00:01.0000000Z'
        'early'    = '1980-01-03T00:00:00.0000000Z', '1980-01-03T00:00:00.0000000Z', '1980-01-03T00:00:02.0000000Z'
        'late'     = '2107-12-30T10:00:00.0000000Z', '2107-12-30T10:00:00.0000000Z', '2107-12-30T10:00:58.0000000Z'
        'backward' = '2030-01-01T00:00:00.0000000Z', '1999-12-31T23:59:59.0000000Z', '1999-12-31T23:59:58.0000000Z'
    }
    foreach ($k in $times.Keys) {
        [KFS]::Write("$R\times\$k.txt", (Text "time $k" 100), $false)
        $v = $times[$k]
        [KFS]::Times("$R\times\$k.txt", (Ticks $v[0]), (Ticks $v[1]), (Ticks $v[2]), 0)
    }

    # To be deleted: 'a' names before new files are written, 'b' names last.
    foreach ($s in 'a', 'b') {
        [KFS]::Write("$R\gone\$s-tiny.txt", (Text "$s-tiny" 200), $false)
        [KFS]::Write("$R\gone\$s-whole.bin", (Random 70000), $false)
        [KFS]::Write("$R\gone\$s, a long name that is deleted.bin", (Random 20000), $false)
        [KFS]::Write("$R\gone\$s-$(U 0x65E5, 0x672C).txt", (Text "$s-uni" 5000), $false)
        [KFS]::Dir("$R\gone\$s-folder"); [KFS]::Dir("$R\gone\$s-folder\inner")
        [KFS]::Write("$R\gone\$s-folder\inside.bin", (Random 9000), $false)
        [KFS]::Write("$R\gone\$s-folder\inner\deeper.bin", (Random 9000), $false)
    }
    foreach ($i in 0..9) {
        [KFS]::Write("$R\gone\b-pieces.bin", (Text "b-pieces $i" 8192), $true)
        [KFS]::Write("$R\files\between.bin", (Text "between $i" 8192), $true)
    }
}
$goneFiles = { param($s) "\gone\$s-tiny.txt", "\gone\$s-whole.bin", "\gone\$s, a long name that is deleted.bin",
    "\gone\$s-$(U 0x65E5, 0x672C).txt", "\gone\$s-folder\inside.bin", "\gone\$s-folder\inner\deeper.bin" }
$goneDirs = { param($s) "\gone\$s-folder\inner", "\gone\$s-folder" }
function Remove-Known([string[]]$files, [string[]]$dirs) {
    foreach ($f in $files) { [KFS]::Del($R + $f) }
    foreach ($d in $dirs) { [KFS]::RmDir($R + $d) }
}
# Both rounds of deletions; $more is deleted in the last.
function Deletions([int]$n, [string[]]$more) {
    $rec = @(Take $n (@(& $goneFiles 'a') + @(& $goneDirs 'a')))
    Remove-Known (& $goneFiles 'a') (& $goneDirs 'a')
    [KFS]::Dir("$R\after")
    foreach ($i in 1..4) { [KFS]::Write("$R\after\new $i.bin", (Random 30000), $false) }
    $files = @(& $goneFiles 'b') + '\gone\b-pieces.bin' + $more
    $rec += @(Take $n ($files + @(& $goneDirs 'b')))
    Remove-Known $files (& $goneDirs 'b')
    $rec
}

function Do-Ntfs([int]$n) {
    Prepare $n 'GPT' 'NTFS' 4096
    fsutil usn createjournal m=8388608 a=1048576 "${letter}:" | Out-Null; Native 'fsutil usn createjournal'
    Common
    # Alternate data streams: small, large, on a folder, with an odd name.
    [KFS]::Dir("$R\streams"); [KFS]::Dir("$R\streams\folder")
    [KFS]::Write("$R\streams\host.txt", (Text 'host' 100), $false)
    [KFS]::Write("$R\streams\host.txt:Zone.Identifier", [Text.Encoding]::ASCII.GetBytes("[ZoneTransfer]`r`nZoneId=3`r`nHostUrl=https://example.com/$M`r`n"), $false)
    [KFS]::Write("$R\streams\host.txt:large", (Random 90000), $false)
    [KFS]::Write("$R\streams\host.txt:$(U 0x96A0) hidden", (Text 'odd stream' 700), $false)
    [KFS]::Write("$R\streams\empty-host.txt", (New-Object byte[] 0), $false)
    [KFS]::Write("$R\streams\empty-host.txt:only", (Text 'only' 6000), $false)
    [KFS]::Write("$R\streams\folder:on-folder", (Text 'on-folder' 900), $false)

    # NTFS compression: compressible, not compressible, and both in turns.
    [KFS]::Dir("$R\compressed")
    $mixed = New-Object IO.MemoryStream
    foreach ($i in 0..9) {
        $b = Text "mixed $i" 65536; $mixed.Write($b, 0, $b.Length)
        $b = Random 40000; $mixed.Write($b, 0, $b.Length)
        $b = New-Object byte[] 70000; $mixed.Write($b, 0, $b.Length)
    }
    $kinds = [ordered]@{ 'text.txt' = (Text 'text' 300000); 'random.bin' = (Random 200000)
                         'mixed.bin' = $mixed.ToArray(); 'tiny.txt' = (Text 'tiny' 100) }
    foreach ($k in $kinds.Keys) { [KFS]::Write("$R\compressed\$k", $kinds[$k], $false) }
    [KFS]::Write("$R\compressed\text.txt:stream", (Text 'compressed stream' 150000), $false)
    compact /c "/s:${letter}:\compressed" | Out-Null; Native 'compact'
    [KFS]::Write("$R\compressed\b-gone.txt", (Text 'compressed gone' 250000), $false)

    # Compact OS compression (what "compact /exe" and Windows itself use).
    [KFS]::Dir("$R\compact-os")
    # What x86 code looks like to LZX, which changes the target after each E8.
    $calls = New-Object IO.MemoryStream
    foreach ($i in 0..9999) {
        $b = [byte[]](0x55, 0x8B, 0xEC, 0xE8) + [BitConverter]::GetBytes([int](($i * 7919) % 60000 - 30000)) + [byte[]](0x5D, 0xC3)
        $calls.Write($b, 0, $b.Length)
    }
    $kinds['calls.bin'] = $calls.ToArray()
    foreach ($alg in 'XPRESS4K', 'XPRESS8K', 'XPRESS16K', 'LZX') {
        foreach ($k in 'text.txt', 'mixed.bin', 'calls.bin') {
            $p = "${letter}:\compact-os\$alg-$k"
            [KFS]::Write("\\?\$p", $kinds[$k], $false)
            Attempt "compact /exe:$alg" { compact /c "/exe:$alg" $p | Out-Null; Native 'compact' }
        }
    }

    # Sparse, one with enough pieces to need more than one file record.
    [KFS]::Dir("$R\sparse")
    foreach ($s in 'few', 'many') { [KFS]::Write("$R\sparse\$s.bin", (New-Object byte[] 0), $false); [KFS]::Sparse("$R\sparse\$s.bin") }
    [KFS]::WriteAt("$R\sparse\few.bin", 1048576, (Text 'few' 70000))
    [KFS]::WriteAt("$R\sparse\few.bin", 9000000, (Random 3000))
    [KFS]::SetLength("$R\sparse\few.bin", 20000000)
    foreach ($i in 0..799) { [KFS]::WriteAt("$R\sparse\many.bin", 131072 * $i, (Text "many $i" 4096)) }

    # Links, a case-sensitive folder, names only NTFS allows, EFS.
    [KFS]::Dir("$R\links"); [KFS]::Dir("$R\links\other")
    [KFS]::Write("$R\links\first name.bin", (Random 12000), $false)
    [KFS]::Link("$R\links\other\second name.bin", "$R\links\first name.bin")
    [KFS]::Link("$R\links\third name.bin", "$R\links\first name.bin")
    # More names than one file record holds.
    [KFS]::Write("$R\links\many names.bin", (Random 5000), $false)
    foreach ($i in 1..20) { [KFS]::Link("$R\links\other\one more name for the same file, number $i.bin", "$R\links\many names.bin") }
    cmd /c mklink "${letter}:\links\symlink.txt" "..\files\small.txt" | Out-Null; Native 'mklink'
    cmd /c mklink /J "${letter}:\links\junction" "${letter}:\files" | Out-Null; Native 'mklink /J'
    Attempt 'case-sensitive folder' {
        [KFS]::Dir("$R\case"); fsutil file setCaseSensitiveInfo "${letter}:\case" enable | Out-Null; Native 'fsutil'
        [KFS]::Write("$R\case\Same.txt", (Text 'Same' 100), $false); [KFS]::Write("$R\case\same.txt", (Text 'same' 100), $false)
    }
    foreach ($x in 'trailing dot.', 'trailing space ', 'CON', 'nul.txt') { [KFS]::Write("$R\names\$x", (Text "odd $x" 90), $false) }
    Attempt 'EFS' {
        [KFS]::Write("$R\files\efs.txt", (Text 'efs' 9000), $false)
        [IO.File]::Encrypt("${letter}:\files\efs.txt")
    }
    # The change time apart from the rest, to 100 ns.
    [KFS]::Write("$R\times\changed.txt", (Text 'changed' 100), $false)
    [KFS]::Times("$R\times\changed.txt", (Ticks '2011-01-01T00:00:00.0000001Z'), (Ticks '2012-01-01T00:00:00.0000010Z'),
        (Ticks '2013-01-01T00:00:00.9999999Z'), (Ticks '2014-01-01T01:02:03.4567891Z'))
    [KFS]::Times("$R\times", (Ticks '2009-09-09T09:09:09.9090909Z'), 0, 0, 0)
    [KFS]::Write("$R\gone\b-streams.txt", (Text 'b-streams' 100), $false)
    [KFS]::Write("$R\gone\b-streams.txt:kept", (Random 8000), $false)
    [KFS]::Write("$R\files\to-recycle.bin", (Random 15000), $false)

    $rec = Deletions $n @('\compressed\b-gone.txt', '\gone\b-streams.txt')
    $was = [KFS]::Record($R, @('\files\to-recycle.bin'))[0]
    $before = [datetime]::UtcNow.ToFileTimeUtc()
    [Microsoft.VisualBasic.FileIO.FileSystem]::DeleteFile("${letter}:\files\to-recycle.bin", 'OnlyErrorDialogs', 'SendToRecycleBin')
    $bin = @([ordered]@{ original = "${letter}:\files\to-recycle.bin"; size = $was.size; sha256 = $was.sha256
                         after = $before; before = [datetime]::UtcNow.ToFileTimeUtc() })
    Finish $n 'NTFS' $rec $bin
}
function Do-Exfat([int]$n) {
    Prepare $n 'MBR' 'exFAT' 4096
    Common
    # Written in other time zones: exFAT keeps the offset with each time.
    foreach ($z in 'Newfoundland Standard Time', 'Nepal Standard Time', 'UTC') {
        tzutil /s $z; [TimeZoneInfo]::ClearCachedData()
        [KFS]::Write("$R\times\in $z.txt", (Text $z 100), $false)
        [KFS]::Times("$R\times\in $z.txt", (Ticks '2020-02-29T12:34:56.7800000Z'), (Ticks '2020-03-01T01:02:04Z'), (Ticks '2020-02-29T23:30:01.2300000Z'), 0)
    }
    tzutil /s $zone; [TimeZoneInfo]::ClearCachedData()
    Finish $n 'exFAT' (Deletions $n @()) @()
}
function Do-Fat32([int]$n) {
    Prepare $n 'MBR' 'FAT32' 1024
    # Past cluster 65,536 first: Windows clears the upper half of a deleted
    # file's first cluster number, which only matters up there.
    [KFS]::Write("$R\low-gone.bin", (Random 30000), $false)
    $block = [KFS]::Pattern("STRATA-FS $M filler", 4194304)
    foreach ($i in 1..17) { [KFS]::Write("$R\filler.bin", $block, $true) }
    Common
    Finish $n 'FAT32' (Deletions $n @('\low-gone.bin')) @()
}

$zone = [TimeZoneInfo]::Local.Id
$volumes = @()
try {
    foreach ($job in @('Do-Ntfs', $Disks[0]), @('Do-Exfat', $Disks[1]), @('Do-Fat32', $Disks[2])) {
        Write-Host "$(Get-Date -Format T) $($job[0])"
        $volumes += , (& $job[0] $job[1])
    }
} finally { tzutil /s $zone }

$os = Get-CimInstance Win32_OperatingSystem
$truth = [ordered]@{
    tool = 'tests/knownstate/filesystems.ps1'; marker = $M; finished = [datetime]::UtcNow.ToString('o')
    os = [ordered]@{ caption = $os.Caption; version = $os.Version; build = $os.BuildNumber
                     revision = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').UBR }
    oem_code_page = [KFS]::GetOEMCP(); skipped = @($skipped); volumes = $volumes
}
[IO.File]::WriteAllText((Join-Path $Out 'ground-truth.json'), ($truth | ConvertTo-Json -Depth 8 -Compress), (New-Object Text.UTF8Encoding $false))
Write-Host "$(Get-Date -Format T) Done. Output in ${Out}:"
Get-ChildItem -LiteralPath $Out | Format-Table Name, Length -AutoSize | Out-Host
