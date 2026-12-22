<#
.SYNOPSIS
  Puts a throwaway Windows machine into a known state, records what Windows
  itself reports about that state, and captures its memory. The output is the
  sample for tests/crosscheck_knownstate.py, which checks what Strata reads
  from the memory image against what the machine said was true.

.DESCRIPTION
  Run with Windows PowerShell 5.1 (powershell.exe, built into Windows 10 and
  11), elevated, ONLY on a throwaway virtual machine made for this: it creates files,
  registry keys, processes and loopback network connections, and its memory
  image will hold everything else on the machine too.

  What it does, in order:
    1. Makes a random marker (16 hex digits) that names everything below, so
       nothing found in memory can have come from anywhere else.
    2. Files: C:\StrataKnown\<marker>\ with three files of known content and
       SHA-256; one is held open by a helper process for the capture.
    3. Registry: HKCU\Software\StrataKnown\<marker> with a string, a DWORD
       and a binary value.
    4. Processes: three helper processes with known names, command lines,
       working folder, an environment variable, and parent/child relations:
         strata-known-parent-<m>.exe   (small helper compiled here; parent)
           strata-known-child-<m>.exe  (the same helper; child)
         notepad.exe opening one of the marker files
    5. Network: a TCP listener on 127.0.0.1:<port> in the parent helper and
       an established connection to it from the child helper; a UDP socket
       bound by the child.
    6. Memory: the child allocates one private read-write-execute region and
       writes a known 64-byte pattern into it (what Strata reports as possible
       injected code), and one read-write region with a marker string.
    7. Records ground truth from Windows: every process (PID, parent, name,
       command line, creation time), the helpers' loaded modules, TCP/UDP
       endpoints, the registry values, file hashes, the OS build, the
       kernel's file version, boot time, and the clock before and after the
       capture.
    8. Captures memory with WinPmem (you supply winpmem_mini_x64*.exe; see
       README.md) to <out>\memory.mem.
    9. Stops the helpers, writes ground-truth.json, and the SHA-256 of every
       output file to SHA256SUMS.txt.

  With -Hibernate, the machine hibernates at the end instead, with the
  helpers still running, so hiberfil.sys and pagefile.sys on its disk go
  with memory.mem and the record. A third helper then also fills -PagedMB of
  memory with numbered pages and gives them up, so that many are moved to
  the page file. Take the two files from the disk while the machine is off.

  Nothing is sent anywhere. Everything it creates is under C:\StrataKnown,
  HKCU\Software\StrataKnown and <out>; -Cleanup removes the first two.

.PARAMETER WinPmem
  Path to WinPmem (winpmem_mini_x64_rc2.exe or later) on this machine.

.PARAMETER Out
  Folder for the output (created). Needs free space a little over the RAM size.

.PARAMETER Hibernate
  Hibernate at the end, leaving the helpers running (see above). Turn
  hibernation on first (powercfg /h on; powercfg /h /size 100).

.PARAMETER PagedMB
  With -Hibernate, how much memory the third helper fills.

.PARAMETER Cleanup
  Remove C:\StrataKnown and HKCU\Software\StrataKnown and exit.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File capture.ps1 -WinPmem C:\tools\winpmem_mini_x64_rc2.exe -Out D:\known
#>
[CmdletBinding()]
param(
    [string]$WinPmem,
    [string]$Out,
    [switch]$Hibernate,
    [int]$PagedMB = 1536,
    [switch]$Cleanup
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2

$Root = 'C:\StrataKnown'
$RegRoot = 'HKCU:\Software\StrataKnown'

if ($Cleanup) {
    Remove-Item -Recurse -Force $Root -ErrorAction SilentlyContinue
    Remove-Item -Recurse -Force $RegRoot -ErrorAction SilentlyContinue
    Write-Host 'Removed C:\StrataKnown and HKCU\Software\StrataKnown.'
    exit 0
}

if (-not $WinPmem -or -not (Test-Path -LiteralPath $WinPmem -PathType Leaf)) {
    throw 'Give -WinPmem, the path of winpmem_mini_x64*.exe (see README.md).'
}
if (-not $Out) { throw 'Give -Out, a folder for the output.' }
$principal = New-Object Security.Principal.WindowsPrincipal(
    [Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run from an elevated PowerShell (WinPmem loads a driver).'
}

New-Item -ItemType Directory -Force -Path $Out | Out-Null
$Out = (Resolve-Path -LiteralPath $Out).Path

function Hex([byte[]]$b) { ($b | ForEach-Object { $_.ToString('x2') }) -join '' }
function Sha256File([string]$p) { (Get-FileHash -Algorithm SHA256 -LiteralPath $p).Hash.ToLower() }
function IsoTime($t) { if ($t) { ([datetime]$t).ToUniversalTime().ToString('o') } else { $null } }

# 1. The marker.
$rng = [Security.Cryptography.RandomNumberGenerator]::Create()
$buf = New-Object byte[] 8
$rng.GetBytes($buf)
$M = Hex $buf
Write-Host "Marker: $M"
$port = 40000 + ([BitConverter]::ToUInt16($buf, 0) % 20000)

# 2. Files.
$dir = Join-Path $Root $M
New-Item -ItemType Directory -Force -Path $dir | Out-Null
$files = @()
$texts = @{
    "known-$M-a.txt" = "Strata known-state file A, marker $M.`r`n" * 50
    "known-$M-b.txt" = "Strata known-state file B, marker $M.`r`n" * 2000
}
foreach ($name in $texts.Keys) {
    $p = Join-Path $dir $name
    [IO.File]::WriteAllText($p, $texts[$name], [Text.Encoding]::ASCII)
}
$binName = "known-$M-c.bin"
$bin = New-Object byte[] 65536
$rng.GetBytes($bin)
[IO.File]::WriteAllBytes((Join-Path $dir $binName), $bin)
foreach ($f in Get-ChildItem -LiteralPath $dir -File) {
    $files += [ordered]@{ path = $f.FullName; size = $f.Length; sha256 = Sha256File $f.FullName }
}

# 3. Registry.
$key = Join-Path $RegRoot $M
New-Item -Force -Path $key | Out-Null
New-ItemProperty -Force -Path $key -Name 'KnownString' -PropertyType String -Value "marker $M" | Out-Null
New-ItemProperty -Force -Path $key -Name 'KnownDword' -PropertyType DWord -Value 0x5354524B | Out-Null
New-ItemProperty -Force -Path $key -Name 'KnownBinary' -PropertyType Binary -Value $buf | Out-Null

# 4-6. Helper processes: one small C# program, compiled here by Windows
# PowerShell into two executables with marker names, so the image names are
# unique. Run as "parent" it listens on TCP, starts the child with a known
# command line and environment, and accepts its connection; run as "child"
# it allocates the two known regions, holds a file open, connects to the
# parent and binds a UDP socket. Both wait until the stop file appears.
$helperSource = @'
using System;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

public static class StrataKnownHelper {
    [DllImport("kernel32.dll")]
    static extern IntPtr VirtualAlloc(IntPtr a, UIntPtr s, uint t, uint p);

    [DllImport("psapi.dll")]
    static extern bool EmptyWorkingSet(IntPtr process);

    // Page n: "STRATA-PAGE-<marker>-<n>" padded to 64 bytes with '#', then
    // to 2,048 bytes a xorshift64 sequence started from n + 1 (little-endian
    // 64-bit values), then zeros. Any page found anywhere can be checked.
    static void Fill(IntPtr at, string m, int pages) {
        byte[] page = new byte[4096];
        for (int n = 0; n < pages; n++) {
            Encoding.ASCII.GetBytes(("STRATA-PAGE-" + m + "-" + n).PadRight(64, '#')).CopyTo(page, 0);
            ulong x = (ulong)n + 1;
            for (int i = 64; i < 2048; i += 8) {
                x ^= x << 13; x ^= x >> 7; x ^= x << 17;
                for (int k = 0; k < 8; k++) page[i + k] = (byte)(x >> (8 * k));
            }
            Marshal.Copy(page, 0, new IntPtr(at.ToInt64() + 4096L * n), 4096);
        }
    }

    static void Wait(string stop) { while (!File.Exists(stop)) Thread.Sleep(500); }

    public static int Main(string[] args) {
        // args: role marker dir port [child exe]
        string role = args[0], m = args[1], dir = args[2];
        int port = int.Parse(args[3]);
        string stop = Path.Combine(dir, "stop");
        if (role == "parent") {
            var l = new TcpListener(IPAddress.Loopback, port);
            l.Start();
            var psi = new ProcessStartInfo(args[4],
                "child " + m + " \"" + dir + "\" " + port + " --known-marker=" + m);
            psi.UseShellExecute = false;
            psi.WorkingDirectory = dir;
            psi.EnvironmentVariables["STRATA_KNOWN_CHILD"] = m + "-child";
            var child = Process.Start(psi);
            var conn = l.AcceptTcpClient();
            File.WriteAllText(Path.Combine(dir, "ready"), child.Id.ToString());
            Wait(stop);
            GC.KeepAlive(conn);
            return 0;
        }
        if (role == "pager") {
            int pages = int.Parse(args[4]) * 256;
            IntPtr at = VirtualAlloc(IntPtr.Zero, (UIntPtr)(4096UL * (ulong)pages), 0x3000, 0x04);
            if (at == IntPtr.Zero) return 1;
            Fill(at, m, pages);
            EmptyWorkingSet(Process.GetCurrentProcess().Handle);
            File.WriteAllText(Path.Combine(dir, "pager.json"), string.Format(
                "{{\"base\": \"0x{0:X}\", \"pages\": {1}}}", at.ToInt64(), pages));
            Wait(stop);
            return 0;
        }
        IntPtr rwx = VirtualAlloc(IntPtr.Zero, (UIntPtr)65536, 0x3000, 0x40);
        byte[] pat = Encoding.ASCII.GetBytes(("STRATA-RWX-" + m + "-").PadRight(64, '#'));
        Marshal.Copy(pat, 0, rwx, 64);
        IntPtr rw = VirtualAlloc(IntPtr.Zero, (UIntPtr)65536, 0x3000, 0x04);
        byte[] s = Encoding.Unicode.GetBytes("STRATA-RW-" + m);
        Marshal.Copy(s, 0, rw, s.Length);
        var fh = File.Open(Path.Combine(dir, "known-" + m + "-c.bin"), FileMode.Open,
                           FileAccess.Read, FileShare.Read);
        var c = new TcpClient();
        c.Connect(IPAddress.Loopback, port);
        var u = new UdpClient(new IPEndPoint(IPAddress.Loopback, port + 1));
        File.WriteAllText(Path.Combine(dir, "child.json"), string.Format(
            "{{\"rwx\": \"0x{0:X}\", \"rw\": \"0x{1:X}\", \"local_port\": {2}}}",
            rwx.ToInt64(), rw.ToInt64(), ((IPEndPoint)c.Client.LocalEndPoint).Port));
        Wait(stop);
        GC.KeepAlive(fh); GC.KeepAlive(u); GC.KeepAlive(c);
        return 0;
    }
}
'@
if ($PSVersionTable.PSEdition -eq 'Core') {
    throw 'Run with Windows PowerShell (powershell.exe), which can compile the helper.'
}
$parentExe = Join-Path $dir "strata-known-parent-$M.exe"
$childExe = Join-Path $dir "strata-known-child-$M.exe"
Add-Type -TypeDefinition $helperSource -OutputAssembly $parentExe -OutputType ConsoleApplication
Copy-Item -LiteralPath $parentExe -Destination $childExe
$ready = Join-Path $dir 'ready'
$stop = Join-Path $dir 'stop'

$env:STRATA_KNOWN = $M
$parent = Start-Process -PassThru -WindowStyle Hidden -FilePath $parentExe -WorkingDirectory $dir `
    -ArgumentList 'parent', $M, "`"$dir`"", $port, "`"$childExe`""
$note = Start-Process -PassThru -FilePath 'notepad.exe' -ArgumentList (Join-Path $dir "known-$M-a.txt")

$deadline = (Get-Date).AddSeconds(60)
while (-not ((Test-Path $ready) -and (Test-Path (Join-Path $dir 'child.json')))) {
    if ((Get-Date) -gt $deadline) { throw 'The helper processes did not start within 60 seconds.' }
    Start-Sleep -Milliseconds 300
}
$pager = $null
if ($Hibernate) {
    $pagerExe = Join-Path $dir "strata-known-pager-$M.exe"
    Copy-Item -LiteralPath $parentExe -Destination $pagerExe
    $pagerProc = Start-Process -PassThru -WindowStyle Hidden -FilePath $pagerExe -WorkingDirectory $dir `
        -ArgumentList 'pager', $M, "`"$dir`"", $port, $PagedMB
    $pagerFile = Join-Path $dir 'pager.json'
    $deadline = (Get-Date).AddSeconds(180)
    while (-not (Test-Path $pagerFile)) {
        if ($pagerProc.HasExited -or (Get-Date) -gt $deadline) { throw 'The page helper did not finish.' }
        Start-Sleep -Milliseconds 300
    }
    Start-Sleep -Seconds 20  # let Windows write the pages out
    $got = Get-Content $pagerFile -Raw | ConvertFrom-Json
    $pager = [ordered]@{ pid = $pagerProc.Id; image = $pagerExe; base = $got.base; pages = $got.pages }
}
Start-Sleep -Seconds 3      # let the connection and regions settle
$childPid = [int](Get-Content $ready)
$child = Get-Content (Join-Path $dir 'child.json') -Raw | ConvertFrom-Json

# 7. Ground truth, from Windows.
function Procs {
    Get-CimInstance Win32_Process | ForEach-Object {
        [ordered]@{
            pid = [int]$_.ProcessId; ppid = [int]$_.ParentProcessId; name = $_.Name
            command_line = $_.CommandLine; executable = $_.ExecutablePath
            created = IsoTime $_.CreationDate; threads = [int]$_.ThreadCount
        }
    }
}
function Modules([int]$id) {
    try {
        (Get-Process -Id $id).Modules | ForEach-Object {
            [ordered]@{ base = ('0x{0:X}' -f $_.BaseAddress.ToInt64()); size = $_.ModuleMemorySize
                        name = $_.ModuleName; path = $_.FileName }
        }
    } catch { @() }
}
function Net {
    $tcp = Get-NetTCPConnection | ForEach-Object {
        [ordered]@{ protocol = 'TCP'; local_address = $_.LocalAddress; local_port = [int]$_.LocalPort
                    remote_address = $_.RemoteAddress; remote_port = [int]$_.RemotePort
                    state = "$($_.State)"; pid = [int]$_.OwningProcess; created = IsoTime $_.CreationTime }
    }
    $udp = Get-NetUDPEndpoint | ForEach-Object {
        [ordered]@{ protocol = 'UDP'; local_address = $_.LocalAddress; local_port = [int]$_.LocalPort
                    pid = [int]$_.OwningProcess; created = IsoTime $_.CreationTime }
    }
    @($tcp) + @($udp)
}

$os = Get-CimInstance Win32_OperatingSystem
$kernel = Get-Item (Join-Path $env:SystemRoot 'System32\ntoskrnl.exe')
$before = (Get-Date).ToUniversalTime().ToString('o')
$procsBefore = @(Procs)
$netBefore = @(Net)

# 8. Capture.
# .mem: the extension Strata (and other tools) take for a raw memory image.
$image = Join-Path $Out 'memory.mem'
Write-Host "Capturing memory to $image ..."
Remove-Item -LiteralPath $image -ErrorAction SilentlyContinue
& $WinPmem $image | Out-Host
# winpmem_mini returns 1 when it has written the image, but also when its
# driver did not load, so the exit code alone does not say: the image must
# also be at least as large as the memory Windows reports.
$code = $LASTEXITCODE
$size = if (Test-Path -LiteralPath $image) { (Get-Item -LiteralPath $image).Length } else { 0 }
$need = [int64]$os.TotalVisibleMemorySize * 1KB
if ($code -notin 0, 1 -or $size -lt $need) {
    throw "WinPmem exited with $code and wrote $size bytes (at least $need expected)."
}
$after = (Get-Date).ToUniversalTime().ToString('o')
$procsAfter = @(Procs)
$netAfter = @(Net)

$truth = [ordered]@{
    tool = 'tests/knownstate/capture.ps1'
    marker = $M
    capture = [ordered]@{ started = $before; finished = $after; tool = (Split-Path -Leaf $WinPmem)
                          tool_sha256 = Sha256File $WinPmem }
    os = [ordered]@{ caption = $os.Caption; version = $os.Version; build = $os.BuildNumber
                     architecture = $os.OSArchitecture; boot = IsoTime $os.LastBootUpTime
                     memory_kb = [int64]$os.TotalVisibleMemorySize
                     ntoskrnl_version = $kernel.VersionInfo.FileVersionRaw.ToString()
                     ntoskrnl_sha256 = Sha256File $kernel.FullName }
    helpers = [ordered]@{
        parent = [ordered]@{ pid = $parent.Id; image = $parentExe; working_dir = $dir
                             environment = [ordered]@{ STRATA_KNOWN = $M } }
        child = [ordered]@{ pid = $childPid; image = $childExe; working_dir = $dir
                            environment = [ordered]@{ STRATA_KNOWN = $M; STRATA_KNOWN_CHILD = "$M-child" }
                            rwx_region = $child.rwx; rwx_pattern = "STRATA-RWX-$M-".PadRight(64, '#')
                            rw_region = $child.rw; rw_string_utf16 = "STRATA-RW-$M"
                            open_file = (Join-Path $dir $binName) }
        notepad = [ordered]@{ pid = $note.Id; file = (Join-Path $dir "known-$M-a.txt") }
        tcp = [ordered]@{ listen_port = $port; child_local_port = [int]$child.local_port }
        udp_port = $port + 1
        pager = $pager
    }
    page_files = @(Get-CimInstance Win32_PageFileUsage | ForEach-Object {
        [ordered]@{ path = $_.Name; allocated_mb = [int]$_.AllocatedBaseSize; used_mb = [int]$_.CurrentUsage } })
    memory_compression = [bool](Get-MMAgent).MemoryCompression
    modules = [ordered]@{ parent = @(Modules $parent.Id); child = @(Modules $childPid) }
    files = $files
    registry = [ordered]@{ key = "HKCU\Software\StrataKnown\$M"
                           user_sid = ([Security.Principal.WindowsIdentity]::GetCurrent()).User.Value
                           values = [ordered]@{ KnownString = "marker $M"; KnownDword = 0x5354524B
                                                KnownBinary = (Hex $buf) } }
    processes_before = $procsBefore
    processes_after = $procsAfter
    network_before = $netBefore
    network_after = $netAfter
}

# 9. Stop the helpers and write the results.
if (-not $Hibernate) {
    Set-Content -LiteralPath $stop -Value 'stop'
    Start-Sleep -Seconds 2
    Stop-Process -Id $note.Id -ErrorAction SilentlyContinue
}
$truth | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $Out 'ground-truth.json') -Encoding UTF8
# Hashing the image takes minutes, in which the machine would move on from
# it, so before hibernating only the record is hashed.
$skip = @('SHA256SUMS.txt') + $(if ($Hibernate) { 'memory.mem' })
Get-ChildItem -LiteralPath $Out -File | Where-Object Name -notin $skip | ForEach-Object {
    "{0}  {1}" -f (Sha256File $_.FullName), $_.Name
} | Set-Content -LiteralPath (Join-Path $Out 'SHA256SUMS.txt') -Encoding ASCII

Write-Host ''
Write-Host "Done. Marker $M. Output in ${Out}:"
Get-ChildItem -LiteralPath $Out | Format-Table Name, Length -AutoSize | Out-Host
Write-Host 'Upload memory.mem (compressed), ground-truth.json and SHA256SUMS.txt; see README.md.'
if ($Hibernate) {
    Write-Host 'Hibernating. Take hiberfil.sys and pagefile.sys from the disk before starting the machine again.'
    & shutdown.exe /h
    if ($LASTEXITCODE -ne 0) { throw "shutdown /h exited with $LASTEXITCODE." }
}
