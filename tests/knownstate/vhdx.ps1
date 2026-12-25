<#
.SYNOPSIS
  Makes Hyper-V disks (VHDX) on Windows 11: a chain of three, and copies of a
  disk taken while it was being written to. Records what Windows reads from
  each.

.DESCRIPTION
  Run with Windows PowerShell 5.1, elevated, on a throwaway virtual machine.
  Takes about 10 minutes, and 6 GB on drive C:. It makes shadow copies of C:.

  Writes to the folder given as -Out:
    chain-0.vhdx        a dynamic disk, 256 MB
    chain-1.vhdx        a differencing disk on chain-0
    chain-2.vhdx        a differencing disk on chain-1
    inuse-N.vhdx        copies of another dynamic disk, 512 MB in blocks of
                        1 MB, taken from shadow copies of C: while files were
                        being written to it
    vhdx.json           for each: the SHA-256 of the file itself, and of the
                        whole disk and each MiB of it as Windows reads
                        \\.\PhysicalDriveN

  The in-use copies are kept as they were copied: Windows only ever opens
  duplicates. One duplicate is attached read-only, and one for writing with
  the disk offline, so that nothing is mounted from it.
#>
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Out, [int]$Copies = 5)
$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'
'started'
if (Test-Path $Out) { throw "$Out is there already" }
New-Item -ItemType Directory -Force $Out | Out-Null
$work = "$Out-work"; New-Item -ItemType Directory -Force $work | Out-Null

Add-Type -TypeDefinition @'
using System; using System.Collections.Generic; using System.IO; using System.Runtime.InteropServices;
using System.Security.Cryptography; using Microsoft.Win32.SafeHandles;
public static class Known {
  [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
  static extern SafeFileHandle CreateFile(string n, uint access, uint share, IntPtr sec, uint how, uint flags, IntPtr t);
  [DllImport("kernel32.dll", SetLastError=true)]
  static extern bool DeviceIoControl(SafeFileHandle h, uint code, IntPtr i, int il, byte[] o, int ol, out int got, IntPtr ov);
  [DllImport("kernel32.dll", SetLastError=true)]
  static extern bool ReadFile(SafeFileHandle h, byte[] b, int n, out int got, IntPtr ov);
  [StructLayout(LayoutKind.Sequential)] struct Kind { public uint Device; public Guid Vendor; }
  [StructLayout(LayoutKind.Explicit, Size=56)] struct Make {
    [FieldOffset(0)] public int Version; [FieldOffset(8)] public Guid Id; [FieldOffset(24)] public ulong Size;
    [FieldOffset(32)] public uint Block; [FieldOffset(36)] public uint Sector; [FieldOffset(40)] public IntPtr Parent; [FieldOffset(48)] public IntPtr Source; }
  [DllImport("virtdisk.dll", CharSet=CharSet.Unicode)]
  static extern int CreateVirtualDisk(ref Kind k, string path, uint access, IntPtr sd, uint flags, uint provider, ref Make m, IntPtr ov, out SafeFileHandle h);
  static Exception Err(string s) { return new IOException(s + ": error " + Marshal.GetLastWin32Error()); }
  static string Hex(byte[] b) { return BitConverter.ToString(b).Replace("-", "").ToLower(); }
  // diskpart cannot choose the block size.
  public static void Create(string path, ulong size, uint block) {
    Kind k = new Kind(); k.Device = 3; k.Vendor = new Guid("EC984AEC-A0F9-47e9-901F-71415A66345B");
    Make m = new Make(); m.Version = 1; m.Id = Guid.NewGuid(); m.Size = size; m.Block = block; m.Sector = 512; SafeFileHandle h;
    int e = CreateVirtualDisk(ref k, path, 0x003f0000, IntPtr.Zero, 0, 0, ref m, IntPtr.Zero, out h);
    if (e != 0) throw new IOException("CreateVirtualDisk: error " + e); h.Close();
  }
  // The size, the hash of the whole device, then the hash of each MiB.
  public static string[] Raw(string device) {
    using (SafeFileHandle h = CreateFile(device, 0x80000000, 3, IntPtr.Zero, 3, 0, IntPtr.Zero)) {
      if (h.IsInvalid) throw Err("open " + device);
      int got; byte[] o = new byte[8];
      if (!DeviceIoControl(h, 0x0007405C, IntPtr.Zero, 0, o, 8, out got, IntPtr.Zero)) throw Err("length");
      long size = BitConverter.ToInt64(o, 0), at = 0; byte[] b = new byte[1 << 20]; List<string> r = new List<string>();
      using (SHA256 all = SHA256.Create()) using (SHA256 one = SHA256.Create()) {
        while (at < size) {
          int want = (int)Math.Min(b.Length, size - at);
          if (!ReadFile(h, b, want, out got, IntPtr.Zero)) throw Err("read at " + at);
          if (got != want) throw new IOException("short read at " + at);
          all.TransformBlock(b, 0, got, null, 0); r.Add(Hex(one.ComputeHash(b, 0, got))); at += got;
        }
        all.TransformFinalBlock(b, 0, 0); r.Insert(0, Hex(all.Hash)); r.Insert(0, size.ToString());
      }
      return r.ToArray();
    }
  }
}
'@

function Disk-Part([string]$text) {
    $f = "$env:TEMP\vhdx-dp.txt"; $text | Set-Content $f -Encoding ascii
    $o = diskpart /s $f; if ($LASTEXITCODE) { throw "diskpart: $(($o | Where-Object { "$_".Trim() } | Select-Object -Last 3) -join ' ')" }; Start-Sleep 2
}
function Hash([string]$path) { (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLower() }
function Fill([string]$path, [int]$seed, [int]$n) { $b = New-Object byte[] $n; (New-Object Random $seed).NextBytes($b); [IO.File]::WriteAllBytes($path, $b) }
function Use-Letter([string]$path) {
    $k = (Get-DiskImage -ImagePath $path).Number
    if ((Get-Disk -Number $k).IsOffline) { Set-Disk -Number $k -IsOffline $false; Start-Sleep 2 }
    $q = Get-Partition -DiskNumber $k | Where-Object Type -ne 'Reserved' | Select-Object -First 1
    if ("$($q.DriveLetter)" -ne 'W') { $q | Set-Partition -NewDriveLetter W; Start-Sleep 1 }
}
function Read-Files { @(Get-ChildItem W:\ -Recurse -File | Where-Object { $_.FullName -notmatch 'System Volume Information|\$RECYCLE' } | Sort-Object FullName | ForEach-Object { [ordered]@{ path = $_.FullName.Substring(2).Replace('\', '/'); size = $_.Length; sha256 = Hash $_.FullName } }) }
# What Windows reads from the disk in a file: attached, hashed whole, detached.
function Read-Disk([string]$path, [string]$how) {
    $e = [ordered]@{ attached = $true }
    try { Disk-Part "select vdisk file=`"$path`"`nattach vdisk $how" } catch { $e.attached = $false; $e.error = "$_"; return $e }
    try {
        $k = (Get-DiskImage -ImagePath $path).Number; $e.offline = (Get-Disk -Number $k).IsOffline
        $x = [Known]::Raw("\\.\PhysicalDrive$k"); $e.size = [long]$x[0]; $e.sha256 = $x[1]; $e.blocks = @($x | Select-Object -Skip 2)
    } finally { Disk-Part "select vdisk file=`"$path`"`ndetach vdisk" }
    $e
}
$t = [ordered]@{ made = [DateTime]::UtcNow.ToString('o'); build = [Environment]::OSVersion.Version.ToString(); block = 1048576 }

# ---- The chain ---------------------------------------------------------------
$c = 0..2 | ForEach-Object { "$Out\chain-$_.vhdx" }
Disk-Part "create vdisk file=$($c[0]) maximum=256 type=expandable`nselect vdisk file=$($c[0])`nattach vdisk`ncreate partition primary`nformat fs=ntfs quick label=CHAIN`nassign letter=W"
New-Item -ItemType Directory W:\folder | Out-Null
foreach ($i in 1..5) { Fill "W:\folder\base$i.bin" $i (400000 * $i) }
Fill W:\large.bin 10 20000000
$files = @(, (Read-Files)); Write-VolumeCache W; Disk-Part "select vdisk file=$($c[0])`ndetach vdisk"

Disk-Part "create vdisk file=$($c[1]) parent=$($c[0])`nselect vdisk file=$($c[1])`nattach vdisk"; Use-Letter $c[1]
Fill W:\folder\child1.bin 21 3000000
Remove-Item W:\folder\base2.bin
$h = [IO.File]::OpenWrite('W:\large.bin'); foreach ($i in 0..9) { $h.Position = 1900000 * $i + 777; $h.Write([byte[]](1..200), 0, 200) }; $h.Close()
$files += , (Read-Files); Write-VolumeCache W; Disk-Part "select vdisk file=$($c[1])`ndetach vdisk"

Disk-Part "create vdisk file=$($c[2]) parent=$($c[1])`nselect vdisk file=$($c[2])`nattach vdisk"; Use-Letter $c[2]
Fill W:\folder\child2.bin 31 5000000
Fill W:\folder\base3.bin 32 1200000
Remove-Item W:\folder\child1.bin
$h = [IO.File]::OpenWrite('W:\large.bin'); $h.Position = 12345678; $h.Write([byte[]](200..1), 0, 200); $h.Close()
$files += , (Read-Files); Write-VolumeCache W; Disk-Part "select vdisk file=$($c[2])`ndetach vdisk"
'chain made'

# ---- Copies of a disk in use -------------------------------------------------
$busy = "$work\busy.vhdx"; [Known]::Create($busy, 512MB, 1MB)
Disk-Part "select vdisk file=$busy`nattach vdisk`ncreate partition primary`nformat fs=ntfs quick label=BUSY`nassign letter=W"
@'
# Each file takes a new block of the disk: 64 KiB of data, then zeros.
$n = 0; $rnd = New-Object Random 5
while (-not (Test-Path "$PSScriptRoot\stop") -and $n -lt 440) {
    $n++; $b = New-Object byte[] 1048576; $d = New-Object byte[] 65536; $rnd.NextBytes($d); [Array]::Copy($d, $b, 65536)
    $f = New-Object IO.FileStream "W:\w$n.bin", 'Create', 'Write', 'None', 4096, 'WriteThrough'; $f.Write($b, 0, $b.Length); $f.Flush($true); $f.Close()
    "$n" | Set-Content "$PSScriptRoot\count"; Start-Sleep -Milliseconds 150
}
'@ | Set-Content "$work\writer.ps1" -Encoding ascii
$writer = Start-Process powershell.exe "-NoProfile -ExecutionPolicy Bypass -File `"$work\writer.ps1`"" -WindowStyle Hidden -PassThru
$began = Get-Date; while (-not (Test-Path "$work\count") -and ((Get-Date) - $began).TotalSeconds -lt 60) { Start-Sleep -Milliseconds 200 }
$shadows = @(); $link = "$work\link"
foreach ($i in 1..$Copies) {
    $before = "$(Get-Content "$work\count")"
    $made = Invoke-CimMethod -ClassName Win32_ShadowCopy -MethodName Create -Arguments @{ Volume = 'C:\'; Context = 'ClientAccessible' }
    if ($made.ReturnValue) { throw "shadow copy not made: $($made.ReturnValue)" }
    $s = Get-CimInstance Win32_ShadowCopy | Where-Object ID -eq $made.ShadowID
    $shadows += [ordered]@{ name = "inuse-$i"; device = $s.DeviceObject; taken = $s.InstallDate.ToUniversalTime().ToString('o'); written_before = [int]$before; written_after = [int](Get-Content "$work\count") }
}
$t.writing_during_all = -not $writer.HasExited
'' | Set-Content "$work\stop"; $writer.WaitForExit(30000) | Out-Null
Write-VolumeCache W; Disk-Part "select vdisk file=$busy`ndetach vdisk"
foreach ($s in $shadows) {
    cmd /c mklink /d $link "$($s.device)\" | Out-Null
    Copy-Item ($link + $busy.Substring(2)) "$Out\$($s.name).vhdx"; cmd /c rmdir $link
}
"copies taken; still writing at the last: $($t.writing_during_all); files written: $(($shadows | ForEach-Object { "$($_.written_before)-$($_.written_after)" }) -join ', ')"
Get-CimInstance Win32_ShadowCopy | Remove-CimInstance

# ---- What Windows reads ------------------------------------------------------
# Disks attached from here on stay offline, so that no volume is mounted.
Disk-Part 'san policy=OfflineAll'
$t.chain = @(foreach ($i in 0..2) {
    $e = [ordered]@{ name = "chain-$i"; parent = $(if ($i) { "chain-$($i - 1)" }); length = (Get-Item $c[$i]).Length; file_sha256 = Hash $c[$i]; files = $files[$i] }
    $e.read_only = Read-Disk $c[$i] 'readonly'; $e
})
foreach ($e in $t.chain) { if ((Hash "$Out\$($e.name).vhdx") -ne $e.file_sha256) { throw "$($e.name) was changed by reading it" } }
$t.in_use = @(foreach ($s in $shadows) {
    $p = "$Out\$($s.name).vhdx"; $s.Remove('device'); $s.length = (Get-Item $p).Length; $s.file_sha256 = Hash $p
    $q = "$work\spare.vhdx"
    Copy-Item $p $q; $s.read_only = Read-Disk $q 'readonly'; $s.changed_by_read_only = (Hash $q) -ne $s.file_sha256; Remove-Item $q
    Copy-Item $p $q; $s.for_writing = Read-Disk $q ''; Remove-Item $q
    if ((Hash $p) -ne $s.file_sha256) { throw "$($s.name) was changed" }
    $s
})
Disk-Part 'san policy=OnlineAll'
[IO.File]::WriteAllText("$Out\vhdx.json", (ConvertTo-Json $t -Depth 7), (New-Object Text.UTF8Encoding $false))
foreach ($e in $t.chain) { "$($e.name): $($e.length) bytes, $(@($e.files).Count) files, attached $($e.read_only.attached), offline $($e.read_only.offline), $($e.read_only.size) $($e.read_only.sha256)" }
foreach ($e in $t.in_use) { "$($e.name): $($e.length) bytes; read-only $($e.read_only.attached) $($e.read_only.sha256) $($e.read_only.error); for writing $($e.for_writing.attached) offline $($e.for_writing.offline) $($e.for_writing.sha256)" }
Remove-Item -Recurse -Force $work
'done'
