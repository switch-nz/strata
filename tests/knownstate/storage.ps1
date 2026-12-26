<#
.SYNOPSIS
  Makes dynamic disks, and an NTFS volume whose power is cut while files are
  changing, on Windows 11. Records what Windows reads from them.

.DESCRIPTION
  Run with Windows PowerShell 5.1, elevated, on a throwaway virtual machine
  with blank disks of 256 MB attached: they are all written over. One phase a
  run (see tests/knownstate/README.md):

  Dynamic   four blank disks, made dynamic in the style given as -Style. Makes
            simple, extended, spanned, striped and mirrored volumes, with NTFS
            and files, and reads each whole. Writes dynamic-mbr.json or
            dynamic-gpt.json, then keeps the volumes locked until the
            machine's power is cut.
  LogWrite  one blank disk. Makes, renames, moves, changes and deletes files,
            without ever flushing the volume, until the machine's power is cut.
            Each step is written to steps.jsonl on drive C: when it begins and
            when it is done.
  LogRead   a copy of that disk, after the power was cut. Windows has replayed
            its log by now. Writes ntfslog.json: what is there.
#>
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Out, [Parameter(Mandatory)][ValidateSet('Dynamic', 'LogWrite', 'LogRead')][string]$Phase, [ValidateSet('mbr', 'gpt')][string]$Style = 'mbr')
$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'
'started'
New-Item -ItemType Directory -Force $Out | Out-Null

Add-Type -TypeDefinition @'
using System; using System.Collections.Generic; using System.IO; using System.Runtime.InteropServices;
using System.Security.Cryptography; using System.Threading; using Microsoft.Win32.SafeHandles;
public static class Known {
  [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
  static extern SafeFileHandle CreateFile(string n, uint access, uint share, IntPtr sec, uint how, uint flags, IntPtr t);
  [DllImport("kernel32.dll", SetLastError=true)]
  static extern bool DeviceIoControl(SafeFileHandle h, uint code, IntPtr i, int il, byte[] o, int ol, out int got, IntPtr ov);
  [DllImport("kernel32.dll", SetLastError=true)]
  static extern bool ReadFile(SafeFileHandle h, byte[] b, int n, out int got, IntPtr ov);
  static Exception Err(string s) { return new IOException(s + ": error " + Marshal.GetLastWin32Error()); }
  static string Hex(byte[] b) { return BitConverter.ToString(b).Replace("-", "").ToLower(); }
  // Where a volume lies: "disk number,offset,length" for each piece.
  public static string[] Extents(string volume) {
    using (SafeFileHandle h = CreateFile(volume, 0, 3, IntPtr.Zero, 3, 0, IntPtr.Zero)) {
      if (h.IsInvalid) throw Err("open " + volume);
      int got; byte[] o = new byte[4096]; List<string> r = new List<string>();
      if (!DeviceIoControl(h, 0x00560000, IntPtr.Zero, 0, o, o.Length, out got, IntPtr.Zero)) throw Err("extents");
      for (int i = 0; i < BitConverter.ToInt32(o, 0); i++) r.Add(BitConverter.ToInt32(o, 8 + 24 * i) + "," + BitConverter.ToInt64(o, 16 + 24 * i) + "," + BitConverter.ToInt64(o, 24 + 24 * i));
      return r.ToArray();
    }
  }
  // Locks and dismounts a volume, then reads all of it: whether it could be
  // locked, its size, the hash of the whole, then the hash of each MiB. It
  // stays locked until this process ends: Windows would mount it again, and
  // write to it, as soon as anything looked at it.
  static List<SafeFileHandle> held = new List<SafeFileHandle>();
  public static string[] Raw(string volume) {
    SafeFileHandle h = CreateFile(volume, 0xC0000000, 3, IntPtr.Zero, 3, 0, IntPtr.Zero); held.Add(h); {
      if (h.IsInvalid) throw Err("open " + volume);
      int got; byte[] o = new byte[8]; bool locked = false;
      // Without this, NTFS does not let the last sector be read.
      if (!DeviceIoControl(h, 0x00090083, IntPtr.Zero, 0, null, 0, out got, IntPtr.Zero)) throw Err("read to the end");
      for (int i = 0; i < 20 && !locked; i++) { locked = DeviceIoControl(h, 0x00090018, IntPtr.Zero, 0, null, 0, out got, IntPtr.Zero); if (!locked) Thread.Sleep(500); }
      if (!DeviceIoControl(h, 0x00090020, IntPtr.Zero, 0, null, 0, out got, IntPtr.Zero)) throw Err("dismount");
      if (!DeviceIoControl(h, 0x0007405C, IntPtr.Zero, 0, o, 8, out got, IntPtr.Zero)) throw Err("length");
      long size = BitConverter.ToInt64(o, 0), at = 0; byte[] b = new byte[1 << 20]; List<string> r = new List<string>();
      using (SHA256 all = SHA256.Create()) using (SHA256 one = SHA256.Create()) {
        while (at < size) {
          int want = (int)Math.Min(b.Length, size - at);
          if (!ReadFile(h, b, want, out got, IntPtr.Zero)) throw Err("read at " + at);
          if (got != want) throw new IOException("short read at " + at);
          all.TransformBlock(b, 0, got, null, 0); r.Add(Hex(one.ComputeHash(b, 0, got))); at += got;
        }
        all.TransformFinalBlock(b, 0, 0); r.Insert(0, Hex(all.Hash)); r.Insert(0, size.ToString()); r.Insert(0, locked.ToString());
      }
      return r.ToArray();
    }
  }
}
'@

function Disk-Part([string]$text) {
    $f = "$env:TEMP\storage-dp.txt"; $text | Set-Content $f -Encoding ascii
    $o = @(diskpart /s $f | ForEach-Object { "$_".TrimEnd() } | Where-Object { $_ -and $_ -notmatch '^(Microsoft DiskPart|Copyright|On computer)' })
    if ($LASTEXITCODE) { throw "diskpart: $(($o | Select-Object -Last 3) -join ' ')" }
    Start-Sleep 1; $o
}
function Fill([string]$path, [int]$seed, [int]$n) { $b = New-Object byte[] $n; (New-Object Random $seed).NextBytes($b); [IO.File]::WriteAllBytes($path, $b) }
# Times are FILETIME numbers, UTC, read from each item itself.
function Read-Files([string]$root) {
    # Windows refuses this one folder even to an administrator.
    $all = @(Get-ChildItem $root -Recurse -Force -ErrorAction SilentlyContinue -ErrorVariable bad)
    if ($bad | Where-Object { "$_" -notmatch 'System Volume Information' }) { throw "$bad" }
    @($all | Where-Object { $_.FullName -notmatch 'System Volume Information|\$RECYCLE' } | Sort-Object FullName | ForEach-Object {
        $_.Refresh(); $e = [ordered]@{ path = $_.FullName.Substring(2).Replace('\', '/'); dir = $_.PSIsContainer; created = $_.CreationTimeUtc.ToFileTimeUtc(); modified = $_.LastWriteTimeUtc.ToFileTimeUtc() }
        if (-not $_.PSIsContainer) { $e.size = $_.Length; $e.sha256 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLower() }; $e })
}
function Save($t, [string]$name) { [IO.File]::WriteAllText("$Out\$name", (ConvertTo-Json $t -Depth 7), (New-Object Text.UTF8Encoding $false)) }
function Get-Blank([int]$count) {
    $b = @(Get-Disk | Where-Object { $_.Size -eq 256MB -and $_.PartitionStyle -eq 'RAW' } | Sort-Object Number)
    if ($b.Count -ne $count) { throw "$($b.Count) blank disks of 256 MB, not $count" }
    $b
}
$t = [ordered]@{ made = [DateTime]::UtcNow.ToString('o'); build = [Environment]::OSVersion.Version.ToString() }

if ($Phase -eq 'Dynamic') {
    Remove-Item "$Out\dynamic-$Style.json" -ErrorAction SilentlyContinue
    $disks = Get-Blank 4; $k = @($disks | ForEach-Object Number)
    $t.style = $Style; $t.block = 1048576
    $t.disks = @($disks | ForEach-Object { [ordered]@{ number = $_.Number; serial = "$($_.SerialNumber)".Trim(); size = $_.Size } })
    foreach ($n in $k) {
        try { [void](Disk-Part "select disk $n`nonline disk noerr`nattributes disk clear readonly noerr") } catch {}
        [void](Disk-Part "select disk $n`nconvert $Style`nconvert dynamic")
    }
    $t.volumes = @(); $t.refused = @()
    function New-Volume([string]$name, [string]$letter, [string]$create) {
        try { [void](Disk-Part "$create`nformat fs=ntfs quick label=$($name.ToUpper())`nassign letter=$letter") }
        catch { $script:t.refused += [ordered]@{ name = $name; command = $create; error = "$_" }; "refused: ${name}: $_"; return }
        New-Item -ItemType Directory "${letter}:\folder" | Out-Null
        $seed = 100 * [int][char]$letter
        Fill "${letter}:\small.bin" ($seed + 1) 700
        Fill "${letter}:\folder\middle.bin" ($seed + 2) 300000
        Fill "${letter}:\large.bin" ($seed + 3) 25000000
        $script:t.volumes += [ordered]@{ name = $name; letter = $letter; made_with = $create }
    }
    New-Volume simple M "create volume simple size=60 disk=$($k[0])"
    New-Volume extended N "create volume simple size=40 disk=$($k[0])"
    New-Volume spanned O "create volume simple size=50 disk=$($k[1])"
    New-Volume striped P "create volume stripe size=40 disk=$($k[1]),$($k[2]),$($k[3])"
    New-Volume mirrored R "create volume mirror size=50 disk=$($k[0]),$($k[3])"
    # Extended after others were made, so that the pieces do not touch.
    foreach ($x in @('N', $k[0], 30), @('O', $k[2], 40)) {
        [void](Disk-Part "select volume $($x[0])`nextend size=$($x[2]) disk=$($x[1])"); Fill "$($x[0]):\later.bin" (100 * [int][char]$x[0] + 4) 32000000
    }
    $t.list = Disk-Part "list disk`nlist volume"
    $t.disk_detail = @(foreach ($n in $k) { , @(Disk-Part "select disk $n`ndetail disk") })
    foreach ($v in $t.volumes) {
        $l = $v.letter; $v.detail = @(Disk-Part "select volume $l`ndetail volume")
        $v.extents = @([Known]::Extents("\\.\${l}:") | ForEach-Object { $p = $_.Split(','); [ordered]@{ disk = [int]$p[0]; offset = [long]$p[1]; length = [long]$p[2] } })
        $v.files = Read-Files "${l}:\"; Write-VolumeCache $l
    }
    foreach ($v in $t.volumes) {
        $x = [Known]::Raw("\\.\$($v.letter):"); $v.locked = $x[0] -eq 'True'; $v.size = [long]$x[1]; $v.sha256 = $x[2]; $v.blocks = @($x | Select-Object -Skip 3)
        "$($v.name): $($v.size) bytes, locked $($v.locked), extents $(($v.extents | ForEach-Object { "$($_.disk)@$($_.offset)+$($_.length)" }) -join ' '), $($v.sha256)"
    }
    Save $t "dynamic-$Style.json"; 'done: copy the record out, then cut the power'
    while ($true) { Start-Sleep 60 }
}

if ($Phase -eq 'LogWrite') {
    $n = (Get-Blank 1)[0].Number
    try { [void](Disk-Part "select disk $n`nonline disk noerr`nattributes disk clear readonly noerr") } catch {}
    [void](Disk-Part "select disk $n`nconvert mbr`ncreate partition primary`nformat fs=ntfs quick label=NTFSLOG`nassign letter=L")
    1..6 | ForEach-Object { New-Item -ItemType Directory "L:\dir$_" | Out-Null }
    1..60 | ForEach-Object { Fill "L:\dir$(1 + $_ % 6)\first$_.bin" $_ (500 * $_) }
    Write-VolumeCache L
    $log = New-Object IO.FileStream "$Out\steps.jsonl", 'Create', 'Write', 'Read', 4096, 'WriteThrough'
    function Note($e) { $b = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json $e -Compress) + "`n"); $log.Write($b, 0, $b.Length); $log.Flush($true) }
    function Step([string]$do, [string]$path, $more, [scriptblock]$act) {
        $script:i++; $e = [ordered]@{ step = $script:i; state = 'begin'; at = [DateTime]::UtcNow.ToFileTimeUtc(); do = $do; path = $path }
        if ($more) { foreach ($q in $more.Keys) { $e[$q] = $more[$q] } }
        Note $e; & $act; Note ([ordered]@{ step = $script:i; state = 'done'; at = [DateTime]::UtcNow.ToFileTimeUtc() })
    }
    Note ([ordered]@{ step = 0; state = 'settled'; at = [DateTime]::UtcNow.ToFileTimeUtc(); files = (Read-Files 'L:\') })
    $script:i = 0; $c = 0
    while ($true) {
        $c++; $a = "dir$(1 + $c % 6)"; $b = "dir$(1 + ($c + 2) % 6)"; $size = 200 + ($c * 7919) % 60000
        Step 'create' "/$a/new$c.bin" @{ seed = 5000 + $c; size = $size } { Fill "L:\$a\new$c.bin" (5000 + $c) $size }
        Step 'rename' "/$a/new$c.bin" @{ to = "/$a/renamed$c with a longer name.bin" } { [IO.File]::Move("L:\$a\new$c.bin", "L:\$a\renamed$c with a longer name.bin") }
        if ($c % 2) { Step 'move' "/$a/renamed$c with a longer name.bin" @{ to = "/$b/moved$c.bin" } { [IO.File]::Move("L:\$a\renamed$c with a longer name.bin", "L:\$b\moved$c.bin") } }
        if ($c % 3 -eq 0) { Step 'append' "/dir1/growing.bin" @{ seed = 9000 + $c; size = 5000 } { $d = New-Object byte[] 5000; (New-Object Random (9000 + $c)).NextBytes($d); $f = New-Object IO.FileStream 'L:\dir1\growing.bin', 'Append'; $f.Write($d, 0, 5000); $f.Close() } }
        if ($c % 4 -eq 0) { $o = "dir$(1 + ($c / 4) % 6)\first$($c / 4).bin"; if ($c / 4 -le 60) { Step 'delete' "/$($o.Replace('\', '/'))" $null { [IO.File]::Delete("L:\$o") } } }
        if ($c % 10 -eq 0) { Step 'folder' "/made$c" $null { New-Item -ItemType Directory "L:\made$c" | Out-Null } }
        Start-Sleep -Milliseconds 60
    }
}

if ($Phase -eq 'LogRead') {
    $v = Get-Volume -FileSystemLabel NTFSLOG
    if (-not $v.DriveLetter) { Get-Partition -Volume $v | Set-Partition -NewDriveLetter L; $l = 'L' } else { $l = "$($v.DriveLetter)" }
    $t.files = Read-Files "${l}:\"
    $t.volume = @(fsutil fsinfo ntfsinfo "${l}:" | ForEach-Object { "$_".Trim() } | Where-Object { $_ })
    $t.dirty = "$(fsutil dirty query "${l}:")".Trim()
    $t.steps = @(Get-Content "$Out\steps.jsonl" -Encoding UTF8 | ForEach-Object { try { ConvertFrom-Json $_ } catch { [ordered]@{ torn = "$_" } } })
    Write-VolumeCache $l
    Save $t 'ntfslog.json'; "$(@($t.files).Count) files and folders; $(@($t.steps).Count) records of steps; $($t.dirty)"; 'done'
}
