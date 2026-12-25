<#
.SYNOPSIS
  Makes an NTFS volume with five shadow copies on Windows 11, deletes the
  oldest after the third, and records what Windows itself reads from each.

.DESCRIPTION
  Run with Windows PowerShell 5.1, elevated, on a throwaway virtual machine.
  Takes a few minutes, and 2.5 GB in the folder given as -Out.

  Writes to that folder:
    shadow.vhd          the disk, 1 GB, detached
    shadow.json         the shadow copies, the files in each, and what was
                        done between them
    raw-N.sha256        the SHA-256 (32 bytes, not text) of every 16 KiB of
                        shadow copy N's device, in order; the last may be of
                        a shorter piece
    used-N.bin          the clusters in use in shadow copy N, a bit each

  shadow.json also lists, under "again_raw", the blocks that read differently
  once the disk has been detached and attached again.

  Everything about a shadow copy is read from
  \\?\GLOBALROOT\Device\HarddiskVolumeShadowCopyN, after the last change to
  the volume. The files are also read from the live volume just before each
  shadow copy is made, and the script fails if the two differ.
#>
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Out)
$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'
'started'
if (Test-Path $Out) { throw "$Out is there already" }
New-Item -ItemType Directory -Force $Out | Out-Null
$vhd = "$Out\shadow.vhd"; $L = 'Q'; $Drive = "${L}:"

Add-Type -TypeDefinition @'
using System; using System.IO; using System.Runtime.InteropServices;
using System.Security.Cryptography; using Microsoft.Win32.SafeHandles;
public static class Known {
  [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
  static extern SafeFileHandle CreateFile(string n, uint access, uint share, IntPtr sec, uint how, uint flags, IntPtr t);
  [DllImport("kernel32.dll", SetLastError=true)]
  static extern bool DeviceIoControl(SafeFileHandle h, uint code, IntPtr i, int il, byte[] o, int ol, out int got, IntPtr ov);
  [DllImport("kernel32.dll", SetLastError=true)]
  static extern bool ReadFile(SafeFileHandle h, byte[] b, int n, out int got, IntPtr ov);
  static Exception Err(string s) { return new IOException(s + ": error " + Marshal.GetLastWin32Error()); }
  static string Hex(byte[] b) { return BitConverter.ToString(b).Replace("-", "").ToLower(); }
  // Reads a whole device; writes the hash of each 16 KiB to a file.
  public static string[] Raw(string device, string to) {
    using (SafeFileHandle h = CreateFile(device, 0x80000000, 3, IntPtr.Zero, 3, 0, IntPtr.Zero)) {
      if (h.IsInvalid) throw Err("open " + device);
      int got; byte[] o = new byte[8];
      // Without this, the file system ends reads one sector early.
      if (!DeviceIoControl(h, 0x00090083, IntPtr.Zero, 0, null, 0, out got, IntPtr.Zero)) throw Err("extended");
      if (!DeviceIoControl(h, 0x0007405C, IntPtr.Zero, 0, o, 8, out got, IntPtr.Zero)) throw Err("length");
      long size = BitConverter.ToInt64(o, 0), at = 0; byte[] b = new byte[1 << 20];
      using (SHA256 all = SHA256.Create()) using (SHA256 one = SHA256.Create()) using (FileStream f = File.Create(to)) {
        while (at < size) {
          int want = (int)Math.Min(b.Length, size - at);
          if (!ReadFile(h, b, want, out got, IntPtr.Zero)) throw Err("read at " + at);
          if (got != want) throw new IOException("short read at " + at);
          all.TransformBlock(b, 0, got, null, 0);
          for (int i = 0; i < got; i += 16384) { byte[] d = one.ComputeHash(b, i, Math.Min(16384, got - i)); f.Write(d, 0, d.Length); }
          at += got;
        }
        all.TransformFinalBlock(b, 0, 0);
        return new string[] { size.ToString(), Hex(all.Hash) };
      }
    }
  }
  // The file system's own map of clusters in use, a bit each, lowest first.
  public static void Bitmap(string device, string to) {
    using (SafeFileHandle h = CreateFile(device, 0x80000000, 3, IntPtr.Zero, 3, 0, IntPtr.Zero)) {
      if (h.IsInvalid) throw Err("open " + device);
      IntPtr from = Marshal.AllocHGlobal(8); Marshal.WriteInt64(from, 0);
      byte[] o = new byte[1 << 20]; int got;
      bool ok = DeviceIoControl(h, 0x0009006F, from, 8, o, o.Length, out got, IntPtr.Zero); Marshal.FreeHGlobal(from);
      if (!ok) throw Err("bitmap");
      byte[] b = new byte[got - 16]; Array.Copy(o, 16, b, 0, b.Length); File.WriteAllBytes(to, b);
    }
  }
  // The blocks whose hashes differ, as "first-last" ranges.
  public static string[] Differ(string a, string b) {
    byte[] x = File.ReadAllBytes(a), y = File.ReadAllBytes(b); var o = new System.Collections.Generic.List<string>(); int from = -1, n = x.Length / 32;
    if (x.Length != y.Length) throw new IOException("lengths differ");
    for (int i = 0; i <= n; i++) {
      bool d = false; if (i < n) for (int k = 0; k < 32; k++) if (x[i * 32 + k] != y[i * 32 + k]) { d = true; break; }
      if (d && from < 0) from = i; if (!d && from >= 0) { o.Add(from + "-" + (i - 1)); from = -1; }
    }
    return o.ToArray();
  }
  static byte[] Fill(int seed, int n) { byte[] b = new byte[n]; new Random(seed).NextBytes(b); return b; }
  // Writes into the file as it is, so that its clusters are written over.
  public static void Over(string path, long at, int seed, int n) {
    using (FileStream f = new FileStream(path, FileMode.OpenOrCreate, FileAccess.Write, FileShare.Read)) {
      f.Position = at < 0 ? f.Length : at; byte[] b = Fill(seed, n); f.Write(b, 0, n); f.Flush(true);
    }
  }
  public static string Hash(string path) {
    using (SHA256 s = SHA256.Create()) using (FileStream f = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete)) return Hex(s.ComputeHash(f));
  }
}
'@

function Disk-Part([string]$text) {
    $f = "$env:TEMP\shadow-dp.txt"; $text | Set-Content $f -Encoding ascii
    $o = diskpart /s $f; if ($LASTEXITCODE) { throw "diskpart: $o" }; Start-Sleep 2
}
# Every file and folder under a root. Times are FILETIME numbers, UTC.
function Read-Files([string]$root) {
    $root = $root.TrimEnd('\')
    $todo = New-Object Collections.Queue; $todo.Enqueue("$root\")
    while ($todo.Count) {
        foreach ($i in (New-Object IO.DirectoryInfo $todo.Dequeue()).GetFileSystemInfos() | Sort-Object Name) {
            if ($i.Name -in 'System Volume Information', '$RECYCLE.BIN') { continue }
            # The listing's times come from the parent folder's index, which lags.
            $i.Refresh()
            $dir = [bool]($i.Attributes -band [IO.FileAttributes]::Directory)
            $e = [ordered]@{ path = $i.FullName.Substring($root.Length).Replace('\', '/'); dir = $dir
                created = $i.CreationTimeUtc.ToFileTimeUtc(); modified = $i.LastWriteTimeUtc.ToFileTimeUtc()
                accessed = $i.LastAccessTimeUtc.ToFileTimeUtc(); attributes = [int]$i.Attributes }
            if ($dir) { $todo.Enqueue($i.FullName) } else { $e.size = $i.Length; $e.sha256 = [Known]::Hash($i.FullName) }
            $e
        }
    }
}
function Short($files) { $files | ForEach-Object { "$($_.path)|$($_.created)|$($_.modified)|$($_.size)|$($_.sha256)" } | Sort-Object }
function Get-Shadows { @(Get-CimInstance Win32_ShadowCopy | Where-Object VolumeName -eq $script:volume) }

$t = [ordered]@{ made = [DateTime]::UtcNow.ToString('o'); build = [Environment]::OSVersion.Version.ToString(); block = 16384 }
$steps = New-Object Collections.ArrayList
function Step([string]$what) { [void]$steps.Add([ordered]@{ at = [DateTime]::UtcNow.ToString('o'); what = $what }); $what }
$live = @{}; $order = New-Object Collections.ArrayList

function New-Shadow {
    Write-VolumeCache $L
    $before = @(Read-Files "$Drive\")
    foreach ($try in 1..6) {
        $r = Invoke-CimMethod -ClassName Win32_ShadowCopy -MethodName Create -Arguments @{ Volume = "$Drive\"; Context = 'ClientAccessible' }
        if (-not $r.ReturnValue) { break }; "create returned $($r.ReturnValue)"; Start-Sleep 10
    }
    if ($r.ReturnValue) { throw "shadow copy not made: $($r.ReturnValue)" }
    $live[$r.ShadowID] = $before; [void]$order.Add($r.ShadowID)
    Step "made shadow copy $($order.Count): $($r.ShadowID)"
    Start-Sleep 3
}

# ---- The volume --------------------------------------------------------------
Disk-Part "create vdisk file=$vhd maximum=1024 type=fixed`nselect vdisk file=$vhd`nattach vdisk`ncreate partition primary`nformat fs=ntfs quick label=SHADOW`nassign letter=$L"
$p = Get-Partition -DriveLetter $L; $t.partition = $p.Offset; $t.size = $p.Size
$volume = (Get-CimInstance Win32_Volume -Filter "DriveLetter='$Drive'").DeviceID

'docs', 'docs\deep', 'gone', 'gaps' | ForEach-Object { New-Item -ItemType Directory "$Drive\$_" | Out-Null }
[Known]::Over("$Drive\whole.bin", 0, 1, 40MB)
[Known]::Over("$Drive\large.bin", 0, 2, 64MB)
foreach ($i in 1..12) { [Known]::Over("$Drive\docs\file$i.bin", 0, 100 + $i, 3000 * $i * $i) }
foreach ($i in 1..4) { [Known]::Over("$Drive\docs\deep\small$i.txt", 0, 200 + $i, 150 * $i) }
foreach ($i in 1..4) { [Known]::Over("$Drive\gone\gone$i.bin", 0, 300 + $i, 90000 * $i) }
# Files written in turns, so that defrag has something to put together.
foreach ($i in 1..40) { foreach ($k in 1..6) { [Known]::Over("$Drive\gaps\part$k.bin", -1, 1000 * $k + $i, 80000) } }
Step 'files made'
New-Shadow
# Room for all five; the default limit is a small part of the volume. It can
# only be changed once there is a shadow copy.
$o = vssadmin resize shadowstorage /for=$Drive /on=$Drive /maxsize=500MB; if ($LASTEXITCODE) { throw "resize: $o" }

[Known]::Over("$Drive\whole.bin", 0, 11, 40MB)
foreach ($i in 0..24) { [Known]::Over("$Drive\large.bin", 2500000 * $i + 777, 400 + $i, 100) }
[Known]::Over("$Drive\docs\file3.bin", 0, 12, 5000)
[Known]::Over("$Drive\docs\file4.bin", -1, 13, 70000)
Rename-Item "$Drive\docs\file5.bin" 'renamed5.bin'
Move-Item "$Drive\docs\file6.bin" "$Drive\docs\deep\file6.bin"
Remove-Item "$Drive\gone\gone1.bin"
Remove-Item "$Drive\gaps\part2.bin", "$Drive\gaps\part4.bin"
Step 'whole.bin written over whole, 25 edits of 100 bytes in large.bin, file3 changed, file4 appended to, file5 renamed, file6 moved, gone1, part2 and part4 deleted'
New-Shadow

[Known]::Over("$Drive\large.bin", 30000000, 21, 3)
[Known]::Over("$Drive\docs\file3.bin", 9000, 22, 9000)
[Known]::Over("$Drive\docs\new1.bin", 0, 23, 250000)
Remove-Item "$Drive\gone\gone2.bin"
Write-VolumeCache $L
function Read-Extents { $x = @{}; Get-ChildItem "$Drive\" -Recurse -File | ForEach-Object { $x[$_.FullName] = (fsutil file queryextents $_.FullName) -join ';' }; $x }
$was = Read-Extents
$t.defrag = @(defrag $Drive /D /U /V) + @(defrag $Drive /X /U /V) | Where-Object { "$_".Trim() }
$now = Read-Extents
$moved = @($was.Keys | Where-Object { $was[$_] -ne $now[$_] } | Sort-Object)
if (-not $moved) { throw 'defrag moved nothing' }
Step "3 bytes changed in large.bin, file3 changed, new1 made, gone2 deleted; then defrag /D and /X moved clusters of $($moved.Count) files: $($moved -join ', ')"
New-Shadow

Get-Shadows | Where-Object ID -eq $order[0] | Remove-CimInstance
Step 'deleted shadow copy 1'
[Known]::Over("$Drive\whole.bin", 10MB, 31, 20MB)
[Known]::Over("$Drive\large.bin", 2500777, 32, 100)
[Known]::Over("$Drive\docs\file4.bin", -1, 33, 40000)
Rename-Item "$Drive\docs\renamed5.bin" 'again5.bin'
Remove-Item "$Drive\gone\gone3.bin"
Step 'half of whole.bin written over, one edit in large.bin, file4 appended to, file5 renamed again, gone3 deleted'
New-Shadow

[Known]::Over("$Drive\large.bin", 50000000, 41, 300000)
Move-Item "$Drive\docs\deep\file6.bin" "$Drive\file6.bin"
Remove-Item "$Drive\docs\file7.bin"
[Known]::Over("$Drive\docs\file7.bin", 0, 42, 147000)
Remove-Item -Recurse "$Drive\docs\deep"
Step '300,000 bytes changed in large.bin, file6 moved again, file7 deleted and made anew, folder docs/deep deleted'
New-Shadow

[Known]::Over("$Drive\whole.bin", 0, 51, 40MB)
foreach ($i in 0..9) { [Known]::Over("$Drive\large.bin", 6000000 * $i + 123, 500 + $i, 100) }
[Known]::Over("$Drive\docs\new2.bin", 0, 52, 500000)
Remove-Item "$Drive\docs\new1.bin", "$Drive\gone\gone4.bin"
Rename-Item "$Drive\docs" 'papers'
Step 'whole.bin written over whole, 10 edits in large.bin, new2 made, new1 and gone4 deleted, folder docs renamed papers'
Write-VolumeCache $L; Start-Sleep 5

# ---- What Windows reads ------------------------------------------------------
$t.vssadmin = @(vssadmin list shadows /for=$Drive) + @(vssadmin list shadowstorage /for=$Drive)
$found = Get-Shadows; if ($found.Count -ne 4) { throw "$($found.Count) shadow copies are left, not 4" }
$link = "$env:TEMP\shadow-link"
$t.snapshots = @(foreach ($id in $order) {
    $s = $found | Where-Object ID -eq $id; $n = $order.IndexOf($id) + 1
    if (-not $s) { [ordered]@{ number = $n; id = $id; deleted = $true }; continue }
    $e = [ordered]@{ number = $n; id = $id; deleted = $false; set_id = $s.SetID
        created = $s.InstallDate.ToUniversalTime().ToString('o'); created_filetime = $s.InstallDate.ToFileTimeUtc()
        device = $s.DeviceObject; volume = $s.VolumeName; provider = $s.ProviderID; state = $s.State; count = $s.Count
        originating_machine = $s.OriginatingMachine; service_machine = $s.ServiceMachine }
    foreach ($a in 'Persistent', 'ClientAccessible', 'NoAutoRelease', 'NoWriters', 'Transportable', 'NotSurfaced', 'HardwareAssisted', 'Differential', 'Plex', 'Imported', 'ExposedRemotely', 'ExposedLocally') { $e[$a] = $s.$a }
    cmd /c mklink /d $link "$($s.DeviceObject)\" | Out-Null
    $e.files = @(Read-Files $link)
    cmd /c rmdir $link
    $odd = @(Compare-Object (Short $live[$id]) (Short $e.files) | ForEach-Object { "$($_.SideIndicator) $($_.InputObject)" })
    if ($odd) { throw "shadow copy $n does not hold the files that were live:`n$($odd -join "`n")" }
    $e
})
$t.live = @(Read-Files "$Drive\")
$t.steps = $steps
Write-VolumeCache $L; Start-Sleep 5
# Last, because a block that no shadow copy keeps reads as the volume is now.
foreach ($e in $t.snapshots | Where-Object { -not $_.deleted }) {
    [Known]::Bitmap($e.device, "$Out\used-$($e.number).bin")
    $raw = [Known]::Raw($e.device, "$Out\raw-$($e.number).sha256")
    $e.raw_size = [long]$raw[0]; $e.raw_sha256 = $raw[1]
    "shadow copy $($e.number): $(@($e.files).Count) files and folders, $($raw[0]) bytes"
}
Disk-Part "select vdisk file=$vhd`ndetach vdisk"

# On a copy, so that the disk stays as it was read: are they still there when
# the disk is attached again?
Copy-Item $vhd "$Out\again.vhd"
Disk-Part "select vdisk file=$Out\again.vhd`nattach vdisk"; Start-Sleep 5
$t.again = @(Get-CimInstance Win32_ShadowCopy | ForEach-Object ID | Sort-Object)
$t.again_raw = [ordered]@{}
foreach ($e in $t.snapshots | Where-Object { -not $_.deleted }) {
    $s = Get-CimInstance Win32_ShadowCopy | Where-Object ID -eq $e.id
    if (-not $s) { continue }
    [void][Known]::Raw($s.DeviceObject, "$Out\again.sha256")
    $t.again_raw["$($e.number)"] = @([Known]::Differ("$Out\raw-$($e.number).sha256", "$Out\again.sha256"))
}
Disk-Part "select vdisk file=$Out\again.vhd`ndetach vdisk"
Remove-Item "$Out\again.vhd", "$Out\again.sha256" -ErrorAction SilentlyContinue
"attached again: $($t.again.Count) shadow copies; ranges of blocks that read differently: $(@($t.again_raw.Values | ForEach-Object { @($_).Count }) -join ', ')"
[IO.File]::WriteAllText("$Out\shadow.json", (ConvertTo-Json $t -Depth 6), (New-Object Text.UTF8Encoding $false))
'done'
