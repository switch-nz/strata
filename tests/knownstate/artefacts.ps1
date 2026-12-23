<#
.SYNOPSIS
  Does a fixed list of things on a throwaway Windows machine the way a person
  would, and records what was done and when, and what Windows itself says
  about it. The output goes with the artefact files taken from the machine's
  disk afterwards to make the sample for tests/crosscheck_knownartefacts.py.

.DESCRIPTION
  Run with Windows PowerShell 5.1, elevated, in the desktop session of the
  machine's user, ONLY on a throwaway virtual machine: it opens windows and
  types into them, changes the audit policy, adds an account, and the files
  taken afterwards hold the machine's whole registry and event logs. Leave the mouse and keyboard
  alone while it runs (about seven minutes).

  Everything is named after a random marker. What it does:
    1. Runs small programs compiled here a known number of times. Each
       writes down its own start time, as Windows gives it.
    2. Opens a program and documents from Explorer windows (select, Enter),
       types commands into the Run dialog and folders into Explorer's
       address bar, and walks through folders.
    3. Makes shortcuts, and has Windows read them back.
    4. Waits for a USB disk to be plugged in, twice, and opens files on it.
       A blank one is formatted.
    5. Visits pages in Edge from a web server of its own on this machine,
       which logs every request: typed, by link, with a cookie, a download.
    6. Writes event log entries, installs a service, a scheduled task and an
       account, fails a logon, clears a log.
    7. Adds start-up programs and an installed program to the registry.
    8. Records what Windows reports: every event in every log as XML, the
       registry values concerned, USB devices, accounts, the system.
  Nothing is sent anywhere.

.PARAMETER Out
  Folder for the record (created).

.PARAMETER UsbWait
  Seconds to wait for the USB disk each time. The script says when: it also
  writes "usb-in" or "usb-out" to the file <Out>\want.txt. 0 leaves it out.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File artefacts.ps1 -Out C:\knownart
#>
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Out, [int]$UsbWait = 180,
      [int]$Port = 8137)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
Add-Type -AssemblyName System.Windows.Forms

$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run this elevated.' }
if ((Get-Process -Id $PID).SessionId -eq 0) { throw 'Run this in a desktop session.' }

$m = -join ((1..8) | ForEach-Object { '{0:x2}' -f (Get-Random -Maximum 256) })
$root = "C:\StrataKnown\$m"
$bin = "$root\bin"; $docs = "$root\docs"
New-Item -ItemType Directory -Force $Out, $bin, $docs | Out-Null
$actions = New-Object Collections.ArrayList
$uni = "$([char]0x65E5)$([char]0x672C)-$([char]0xE9)"

function Now { [DateTime]::UtcNow.ToFileTimeUtc() }
# Does one thing and records it: what, with which details, from when to when.
function Act([string]$what, [Collections.IDictionary]$with, [scriptblock]$do) {
    $a = [ordered]@{ what = $what; from = Now }
    foreach ($k in $with.Keys) { $a[$k] = $with[$k] }
    try { & $do | Out-Null; $a.ok = $true } catch { $a.ok = $false; $a.error = "$_" }
    $a.to = Now
    [void]$actions.Add([pscustomobject]$a)
    "{0} {1} {2}" -f $what, $(if ($a.ok) { 'ok' } else { "FAILED: $($a.error)" }), (($with.Values | ForEach-Object { $x = "$_"; $x.Substring(0, [Math]::Min(120, $x.Length)) }) -join ' | ')
}
function Wait-For([scriptblock]$test, [int]$seconds, [string]$why) {
    $t = Get-Date
    while (-not (& $test)) {
        if (((Get-Date) - $t).TotalSeconds -gt $seconds) { throw "Waited $seconds s for $why" }
        Start-Sleep -Milliseconds 300
    }
}

Add-Type @'
using System; using System.Runtime.InteropServices; using System.Text;
public static class KnownWin {
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
    [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] public static extern void keybd_event(byte k, byte s, uint f, UIntPtr e);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern int GetWindowText(IntPtr h, StringBuilder s, int n);
    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern bool LogonUser(string u, string d, string p, int t, int q, out IntPtr h);
    // Windows lets a program change the front window just after a key press.
    public static bool Front(IntPtr h) {
        keybd_event(0x87, 0, 0, UIntPtr.Zero); keybd_event(0x87, 0, 2, UIntPtr.Zero);
        SetForegroundWindow(h); System.Threading.Thread.Sleep(400);
        return GetForegroundWindow() == h;
    }
    public static string Title() { var s = new StringBuilder(512); GetWindowText(GetForegroundWindow(), s, 512); return s.ToString(); }
}
'@
function Type-Keys([string]$text) {
    # SendKeys gives + ^ % ~ ( ) { } [ ] a meaning of their own.
    [Windows.Forms.SendKeys]::SendWait(($text -replace '([+^%~(){}\[\]])', '{$1}'))
}
function Press([string]$keys) { [Windows.Forms.SendKeys]::SendWait($keys) }

$shell = New-Object -ComObject Shell.Application
$wsh = New-Object -ComObject WScript.Shell
function Get-ExplorerWindow([string]$path) {
    $shell.Windows() | Where-Object {
        try { $_.Document.Folder.Self.Path -eq $path } catch { $false } } | Select-Object -First 1
}
function Open-Folder([string]$path) {
    $shell.Open($path)
    Wait-For { Get-ExplorerWindow $path } 30 "a window on $path"
    Start-Sleep 2
    Get-ExplorerWindow $path
}
# Selects a file in an Explorer window and presses Enter.
function Open-Item($win, [string]$name) {
    if (-not [KnownWin]::Front([IntPtr][int64]$win.HWND)) { throw "could not bring Explorer to the front, '$([KnownWin]::Title())' is" }
    $item = $win.Document.Folder.Items() | Where-Object { $_.Path -like "*\$name" }
    if (-not $item) { throw "$name is not in the window" }
    $win.Document.SelectItem($item, 29)
    Start-Sleep -Milliseconds 700
    Press '{ENTER}'
}

# Runs a program the way a person's double-click does: from the desktop's own
# Explorer. Windows keeps no prefetch file for one started from a background
# task, and this script may well be one.
function Run-From-Desktop([string]$exe, [string]$arguments) {
    $h = 0
    $desk = $shell.Windows().FindWindowSW(0, 0, 8, [ref]$h, 1)
    $before = @(Get-Content -LiteralPath "$bin\runs.log" -EA SilentlyContinue).Count
    $desk.Document.Application.ShellExecute($exe, $arguments, $bin, 'open', 1)
    Wait-For { @(Get-Content -LiteralPath "$bin\runs.log" -EA SilentlyContinue).Count -gt $before } 30 "$exe to start"
    Start-Sleep -Milliseconds 1700
}

"marker $m"
# Not UTC, so that a time wrongly taken for local time, or the other way
# round, shows.
Set-TimeZone 'Newfoundland Standard Time'
[TimeZoneInfo]::ClearCachedData()
$shell.MinimizeAll(); Start-Sleep 1
$started = Now
auditpol /set /subcategory:"{0CCE922B-69AE-11D9-BED3-505054503030}" /success:enable | Out-Null       # process creation
auditpol /set /subcategory:"{0CCE9215-69AE-11D9-BED3-505054503030}" /success:enable /failure:enable | Out-Null  # logon
auditpol /set /subcategory:"{0CCE9235-69AE-11D9-BED3-505054503030}" /success:enable | Out-Null       # accounts
auditpol /set /subcategory:"{0CCE9227-69AE-11D9-BED3-505054503030}" /success:enable | Out-Null       # tasks
New-Item -Force 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' |
    New-ItemProperty -Name ProcessCreationIncludeCmdLine_Enabled -Value 1 -PropertyType DWord -Force | Out-Null
wevtutil sl Microsoft-Windows-TaskScheduler/Operational /e:true

# ---- 1. Programs run a known number of times -------------------------------
$code = @'
using System; using System.Diagnostics; using System.IO; using System.Threading;
public static class P { public static void Main(string[] a) {
    var p = Process.GetCurrentProcess(); var exe = p.MainModule.FileName;
    var dir = Path.GetDirectoryName(exe);
    using (var mu = new Mutex(false, "StrataKnownRuns")) { mu.WaitOne();
        File.AppendAllText(Path.Combine(dir, "runs.log"),
            p.StartTime.ToFileTimeUtc() + "\t" + p.Id + "\t" + exe + "\t" + Environment.CommandLine + "\r\n", System.Text.Encoding.UTF8);
        mu.ReleaseMutex(); }
    var d = Path.Combine(dir, "read-by-" + Path.GetFileNameWithoutExtension(exe) + ".dat");
    if (File.Exists(d)) File.ReadAllBytes(d);
    Thread.Sleep(1200); } }
'@
Add-Type -TypeDefinition $code -OutputAssembly "$root\one.exe" -OutputType WindowsApplication
$runs = [ordered]@{ "one-$m.exe" = 1; "three-$m.exe" = 3; "eleven-$m.exe" = 11
                    "a-name-far-longer-than-prefetch-keeps-$m.exe" = 2; "gone-$m.exe" = 2; "$uni-$m.exe" = 2 }
foreach ($n in @($runs.Keys) + "ui-$m.exe", "usb-$m.exe") {
    Copy-Item "$root\one.exe" "$bin\$n"
    # Its own bytes, so its own SHA-1.
    [IO.File]::AppendAllText("$bin\$n", $n)
    [IO.File]::WriteAllText("$bin\read-by-$([IO.Path]::GetFileNameWithoutExtension($n)).dat", "read by $n`r`n" * 300)
}
Remove-Item "$root\one.exe"
# A viewer for documents of its own two kinds: Notepad is an app from the
# Store now, and does not open on a machine that has been kept offline.
$code = $code -replace 'Thread.Sleep\(1200\);', 'var f = new System.Windows.Forms.Form(); f.Text = "Viewer " + (a.Length > 0 ? a[0] : ""); if (a.Length > 0 && File.Exists(a[0])) File.ReadAllBytes(a[0]); var t = new System.Windows.Forms.Timer(); t.Interval = 2500; t.Tick += delegate { f.Close(); }; t.Start(); System.Windows.Forms.Application.Run(f);' -replace 'class P', 'class V'
Add-Type -TypeDefinition $code -OutputAssembly "$bin\viewer-$m.exe" -OutputType WindowsApplication -ReferencedAssemblies System.Windows.Forms
foreach ($x in 'knw', 'kn2') {
    New-Item "HKCU:\Software\Classes\.$x" -Value "known.$x" -Force | Out-Null
    New-Item "HKCU:\Software\Classes\known.$x\shell\open\command" -Value "`"$bin\viewer-$m.exe`" `"%1`"" -Force | Out-Null
}
$programs = foreach ($f in Get-ChildItem $bin -Filter *.exe) {
    [ordered]@{ path = $f.FullName; size = $f.Length; modified = $f.LastWriteTimeUtc.ToFileTimeUtc(); sha1 = (Get-FileHash $f.FullName -Algorithm SHA1).Hash.ToLower() }
}
foreach ($n in $runs.Keys) {
    foreach ($i in 1..$runs[$n]) { Act 'run' @{ path = "$bin\$n"; number = $i } { Run-From-Desktop "$bin\$n" "run-$i" } }
}

# ---- 2. Explorer, the Run dialog, documents --------------------------------
$names = "first-$m.knw", "second-$m.knw", "$uni-$m.knw", "third-$m.kn2"
foreach ($n in $names) { [IO.File]::WriteAllText("$docs\$n", "Strata known document $n`r`n" * 20) }
New-Item -ItemType Directory -Force "$docs\inner-$m\deeper-$m", "$docs\typed-$m" | Out-Null
[IO.File]::WriteAllText("$docs\inner-$m\deeper-$m\deep-$m.txt", "deep`r`n")

$w = Open-Folder $bin
foreach ($i in 1..4) { Act 'explorer-run' @{ path = "$bin\ui-$m.exe"; number = $i } { Open-Item $w "ui-$m.exe"; Start-Sleep 3 } }
$w.Quit(); Start-Sleep 1

$w = Open-Folder $docs
foreach ($n in $names) { Act 'explorer-open' @{ path = "$docs\$n" } { Open-Item $w $n; Start-Sleep 6 } }
foreach ($p in "$docs\inner-$m", "$docs\inner-$m\deeper-$m") {
    Act 'explorer-folder' @{ path = $p } { Open-Item $w (Split-Path $p -Leaf); Wait-For { Get-ExplorerWindow $p } 15 "a window on $p"; Start-Sleep 2 }
}
Act 'explorer-typed' @{ path = "$docs\typed-$m" } {
    $x = Get-ExplorerWindow "$docs\inner-$m\deeper-$m"
    if (-not [KnownWin]::Front([IntPtr][int64]$x.HWND)) { throw 'not in front' }
    Press '^l'; Start-Sleep 1; Type-Keys "$docs\typed-$m"; Start-Sleep 1; Press '{ENTER}'
    Wait-For { Get-ExplorerWindow "$docs\typed-$m" } 15 'the typed folder'
    Start-Sleep 2
}
$share = "known$($m.Substring(0, 6))"
New-SmbShare -Name $share -Path $docs -FullAccess $env:USERNAME | Out-Null
Act 'explorer-folder' @{ path = "\\localhost\$share\inner-$m"; share = $share } { Open-Folder "\\localhost\$share\inner-$m" }
$shell.Windows() | ForEach-Object { try { $_.Quit() } catch { } }
Remove-SmbShare -Name $share -Force

function Run-Dialog([string]$command) {
    $shell.FileRun(); Start-Sleep 2
    if ([KnownWin]::Title() -ne 'Run') { throw "the Run dialog is not in front, '$([KnownWin]::Title())' is" }
    Type-Keys $command; Start-Sleep 1; Press '{ENTER}'
}
foreach ($c in "$bin\viewer-$m.exe `"$docs\first-$m.knw`"", "$bin\ui-$m.exe from-run", "cmd /c exit $(Get-Random -Maximum 9)") {
    Act 'run-dialog' @{ command = $c } { Run-Dialog $c; Start-Sleep 6 }
}

# ---- 3. Shortcuts, as Windows makes and reads them --------------------------
function New-Known-Link([string]$file, [string]$target, [string]$arguments = '', [string]$folder = '', [string]$about = '', [int]$show = 1, [string]$icon = '', [string]$key = '') {
    Act 'shortcut' @{ path = $file; target = $target } {
        $l = $wsh.CreateShortcut("$root\links\link.lnk")
        $l.TargetPath = $target; $l.Arguments = $arguments; $l.WorkingDirectory = $folder; $l.Description = $about; $l.WindowStyle = $show
        if ($icon) { $l.IconLocation = $icon }; if ($key) { $l.Hotkey = $key }
        $l.Save(); Move-Item "$root\links\link.lnk" $file
    }
}
New-Item -ItemType Directory -Force "$root\links" | Out-Null
$lk = "$root\links"
New-Known-Link "$lk\full-$m.lnk" "$bin\one-$m.exe" "--with `"two words`" $m" $docs "A description, $m" 7 '%SystemRoot%\System32\shell32.dll,13' 'CTRL+ALT+K'
New-Known-Link "$lk\folder-$m.lnk" "$docs\inner-$m"
New-Known-Link "$lk\share-$m.lnk" "\\localhost\C`$\StrataKnown\$m\docs\first-$m.knw"
New-Known-Link "$lk\bare-$m.lnk" 'C:\Windows\System32\notepad.exe'
# WScript.Shell cannot give a target outside the ANSI code page; the shell can.
Act 'shortcut' @{ path = "$lk\unicode-$m.lnk"; target = "$docs\$uni-$m.knw" } {
    $wsh.CreateShortcut("$lk\u.lnk") | ForEach-Object { $_.TargetPath = "$docs\first-$m.knw"; $_.Save() }
    $o = $shell.Namespace($lk).ParseName('u.lnk').GetLink; $o.Path = "$docs\$uni-$m.knw"; $o.Save()
    Move-Item "$lk\u.lnk" "$lk\unicode-$m.lnk"
}

# ---- 4. A USB disk ----------------------------------------------------------
$usb = New-Object Collections.ArrayList
function Get-UsbDisk { Get-Disk -EA SilentlyContinue | Where-Object BusType -eq 'USB' | Select-Object -First 1 }
if ($UsbWait) {
    foreach ($time in 1, 2) {
        Set-Content "$Out\want.txt" 'usb-in'
        "Plug the USB disk in now ($time of 2)."
        Act 'usb-in' @{ number = $time } { Wait-For { Get-UsbDisk } $UsbWait 'a USB disk' }
        $d = Get-UsbDisk
        if (-not $d) { break }
        if ($d.PartitionStyle -eq 'RAW') {
            Initialize-Disk -Number $d.Number -PartitionStyle MBR
            $v = New-Partition -DiskNumber $d.Number -UseMaximumSize -AssignDriveLetter | Format-Volume -FileSystem FAT32 -NewFileSystemLabel 'KNOWNUSB' -Confirm:$false
        }
        Wait-For { (Get-Partition -DiskNumber $d.Number -EA SilentlyContinue).DriveLetter | Where-Object { $_ -match '[A-Z]' } } 30 'its drive letter'
        $L = "$((Get-Partition -DiskNumber $d.Number).DriveLetter | Where-Object { $_ -match '[A-Z]' } | Select-Object -First 1):"
        New-Item -ItemType Directory -Force "$L\on-usb-$m" | Out-Null
        $doc = "$L\on-usb-$m\usb-$time-$m.knw"
        [IO.File]::WriteAllText($doc, "On the USB disk, time $time.`r`n")
        if ($time -eq 1) { Copy-Item "$bin\usb-$m.exe" "$L\on-usb-$m\" }
        Start-Sleep 2
        $w = Open-Folder "$L\on-usb-$m"
        Act 'explorer-open' @{ path = $doc; usb = $true } { Open-Item $w "usb-$time-$m.knw"; Start-Sleep 6 }
        if ($time -eq 1) { Act 'explorer-run' @{ path = "$L\on-usb-$m\usb-$m.exe"; number = 1; usb = $true } { Open-Item $w "usb-$m.exe"; Start-Sleep 4 } }
        if ($time -eq 1) { New-Known-Link "$lk\usb-$m.lnk" $doc }
        $vol = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$L'"
        $pnp = Get-PnpDevice -PresentOnly | Where-Object InstanceId -like 'USBSTOR\*'
        [void]$usb.Add([ordered]@{ letter = $L; serial = $d.SerialNumber; model = $d.Model; size = $d.Size; signature = $d.Signature
            volume_serial = $vol.VolumeSerialNumber; label = $vol.VolumeName
            devices = @($pnp | ForEach-Object { [ordered]@{ id = $_.InstanceId; name = $_.FriendlyName } }) })
        try { $w.Quit() } catch { }
        Get-Process "usb-$m" -EA SilentlyContinue | Stop-Process
        Set-Content "$Out\want.txt" 'usb-out'
        "Take the USB disk out now ($time of 2)."
        Act 'usb-out' @{ number = $time } { Wait-For { -not (Get-UsbDisk) } $UsbWait 'the USB disk to go' }
        Start-Sleep 3
    }
    Set-Content "$Out\want.txt" 'nothing'
}

# ---- 5. Edge, and a web server that logs what it is asked for ---------------
$served = [Collections.ArrayList]::Synchronized((New-Object Collections.ArrayList))
$http = New-Object Net.HttpListener
$http.Prefixes.Add("http://localhost:$Port/"); $http.Start()
$rs = [runspacefactory]::CreateRunspace(); $rs.Open()
foreach ($k in 'http', 'served', 'm') { $rs.SessionStateProxy.SetVariable($k, (Get-Variable $k -ValueOnly)) }
$ps = [powershell]::Create(); $ps.Runspace = $rs
[void]$ps.AddScript({
    while ($http.IsListening) {
        try { $c = $http.GetContext() } catch { break }
        $p = $c.Request.Url.AbsolutePath
        [void]$served.Add([pscustomobject]@{ time = [DateTime]::UtcNow.ToFileTimeUtc(); url = $c.Request.Url.AbsoluteUri; referer = "$($c.Request.UrlReferrer)"; cookie = $c.Request.Headers['Cookie'] })
        $r = $c.Response; $body = ''
        if ($p -like '*/start.html') {
            $r.AppendHeader('Set-Cookie', "known-$m=value-$m; Max-Age=8640000; Path=/")
            $r.AppendHeader('Set-Cookie', "session-$m=1; Path=/")
            $body = "<title>Start $m</title><h1>Start</h1><a id=a href='linked.html?q=$m'>next</a><script>setTimeout(function(){document.getElementById('a').click()},4000)</script>"
        } elseif ($p -like '*/linked.html') {
            $body = "<title>Linked $m $([char]0x65E5)$([char]0x672C)</title><h1>Linked</h1><a id=a href='known-$m.zip' download>file</a><script>setTimeout(function(){document.getElementById('a').click()},3000)</script>"
        } elseif ($p -like '*/typed.html') { $body = "<title>Typed $m</title><h1>Typed</h1>"
        } elseif ($p -like '*/moved.html') { $r.StatusCode = 302; $r.RedirectLocation = 'arrived.html'
        } elseif ($p -like '*/arrived.html') { $body = "<title>Arrived $m</title><h1>Arrived</h1>"
        } elseif ($p -like '*.zip') {
            $r.ContentType = 'application/zip'; $b = New-Object byte[] 54321; $b[0] = 0x50; $b[1] = 0x4B; $b[2] = 5; $b[3] = 6
            $r.ContentLength64 = $b.Length; $r.OutputStream.Write($b, 0, $b.Length)
        } else { $r.StatusCode = 404 }
        if ($body) { $b = [Text.Encoding]::UTF8.GetBytes('<!doctype html><meta charset=utf-8>' + $body); $r.ContentType = 'text/html; charset=utf-8'; $r.OutputStream.Write($b, 0, $b.Length) }
        $r.Close()
    }
})
[void]$ps.BeginInvoke()
$base = "http://localhost:$Port/$m"
function Get-Asked([string]$leaf) { @($served.ToArray() | Where-Object { $_.url -like "*/$leaf*" }).Count }
function Edge-Window { Get-Process msedge -EA SilentlyContinue | Where-Object { $_.MainWindowHandle -ne 0 } | Select-Object -First 1 }
function Edge-Type([string]$url) {
    if (-not [KnownWin]::Front((Edge-Window).MainWindowHandle)) { throw "Edge is not in front, '$([KnownWin]::Title())' is" }
    Press '^l'; Start-Sleep 1; Type-Keys $url; Start-Sleep 1; Press '{DELETE}{ENTER}'
}
reg add HKLM\SOFTWARE\Policies\Microsoft\Edge /v HideFirstRunExperience /t REG_DWORD /d 1 /f | Out-Null
Act 'browse' @{ url = "$base/start.html"; how = 'command' } { Run-Dialog "msedge $base/start.html"; Wait-For { Get-Asked 'start.html' } 60 'Edge to ask for the page' }
Act 'browse' @{ url = "$base/linked.html?q=$m"; how = 'link' } { Wait-For { Get-Asked 'linked.html' } 30 'the link' }
Act 'download' @{ url = "$base/known-$m.zip"; bytes = 54321 } { Wait-For { Get-Asked "known-$m.zip" } 30 'the download'; Start-Sleep 6 }
Act 'browse' @{ url = "$base/typed.html"; how = 'typed' } { Edge-Type "$base/typed.html"; Wait-For { Get-Asked 'typed.html' } 20 'the typed page'; Start-Sleep 4 }
Act 'browse' @{ url = "$base/moved.html"; how = 'typed' } { Edge-Type "$base/moved.html"; Wait-For { Get-Asked 'arrived.html' } 20 'the page moved to'; Start-Sleep 4 }
Act 'browse' @{ url = "$base/typed.html"; how = 'typed' } { $n = Get-Asked 'typed.html'; Edge-Type "$base/typed.html"; Wait-For { (Get-Asked 'typed.html') -gt $n } 20 'the typed page again'; Start-Sleep 6 }
Act 'close-edge' @{} { Get-Process msedge | Where-Object { $_.MainWindowHandle -ne 0 } | ForEach-Object { [void]$_.CloseMainWindow() }; Start-Sleep 6; Get-Process msedge -EA SilentlyContinue | Stop-Process -Force }
$http.Stop()

# ---- 6. Event logs ----------------------------------------------------------
$log = "StrataKnown-$($m.Substring(0, 6))"; $log2 = "Cleared-$($m.Substring(0, 6))"
New-EventLog -LogName $log -Source "known-src-$m"
New-EventLog -LogName $log2 -Source "known-cleared-$m"
foreach ($i in 1..12) {
    $kind = 'Information', 'Warning', 'Error' | Select-Object -Index ($i % 3)
    $text = "Known entry $i $m $uni <tag> & `"quotes`"" + $(if ($i -eq 12) { ' long' * 3000 })
    Act 'event' @{ log = $log; source = "known-src-$m"; id = 1000 + $i; kind = $kind; text = $text } {
        Write-EventLog -LogName $log -Source "known-src-$m" -EventId (1000 + $i) -EntryType $kind -Message $text -RawData ([byte[]](1..$i)) }
}
Write-EventLog -LogName $log2 -Source "known-cleared-$m" -EventId 1 -Message 'about to be cleared'
Act 'log-cleared' @{ log = $log2 } { wevtutil cl $log2; if ($LASTEXITCODE) { throw "wevtutil $LASTEXITCODE" } }
Act 'service' @{ name = "known-svc-$m"; path = "$bin\one-$m.exe" } { sc.exe create "known-svc-$m" binPath= "$bin\one-$m.exe" start= demand; if ($LASTEXITCODE) { throw "sc $LASTEXITCODE" } }
sc.exe delete "known-svc-$m" | Out-Null
Act 'task' @{ name = "known-task-$m" } { Register-ScheduledTask -TaskName "known-task-$m" -Action (New-ScheduledTaskAction -Execute "$bin\three-$m.exe" -Argument 'from-task') }
Act 'task-run' @{ name = "known-task-$m"; path = "$bin\three-$m.exe" } { Start-ScheduledTask "known-task-$m"; Start-Sleep 5 }
Unregister-ScheduledTask "known-task-$m" -Confirm:$false
$user = "k$($m.Substring(0, 10))"
Act 'account' @{ user = $user } { New-LocalUser $user -Password (ConvertTo-SecureString "Kn0wn-$m!" -AsPlainText -Force) -Description "known $m" }
Act 'logon-failed' @{ user = $user } { $h = [IntPtr]::Zero; if ([KnownWin]::LogonUser($user, '.', 'wrong', 2, 0, [ref]$h)) { throw 'it worked' } }
Act 'logon' @{ user = $user } { $h = [IntPtr]::Zero; if (-not [KnownWin]::LogonUser($user, '.', "Kn0wn-$m!", 2, 0, [ref]$h)) { throw "error $([Runtime.InteropServices.Marshal]::GetLastWin32Error())" } }

# ---- 7. Start-up programs and an installed program --------------------------
$cv = 'Software\Microsoft\Windows\CurrentVersion'
New-Item "HKCU:\$cv\Run" -Force -EA SilentlyContinue | Out-Null
Act 'autorun' @{ hive = 'user'; name = "known-run-$m"; command = "$bin\one-$m.exe /user" } { Set-ItemProperty "HKCU:\$cv\Run" "known-run-$m" "$bin\one-$m.exe /user" }
Act 'autorun' @{ hive = 'machine'; name = "known-run-$m"; command = "%SystemRoot%\known-$m.exe" } { New-ItemProperty "HKLM:\$cv\Run" "known-run-$m" -Value "%SystemRoot%\known-$m.exe" -PropertyType ExpandString }
Act 'autorun' @{ hive = 'machine32'; name = "known-run32-$m"; command = "$bin\one-$m.exe /32" } { New-Item 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run' -EA SilentlyContinue; Set-ItemProperty 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run' "known-run32-$m" "$bin\one-$m.exe /32" }
Act 'installed' @{ hive = 'machine'; name = "Known program $m $uni" } { $k = New-Item "HKLM:\$cv\Uninstall\known-$m"; $k | Set-ItemProperty -Name DisplayName -Value "Known program $m $uni"; $k | Set-ItemProperty -Name DisplayVersion -Value '1.2.3'; $k | Set-ItemProperty -Name Publisher -Value 'Strata known'; $k | Set-ItemProperty -Name InstallDate -Value (Get-Date -Format yyyyMMdd) }
Act 'installed' @{ hive = 'user'; name = "Known user program $m" } { $k = New-Item "HKCU:\$cv\Uninstall\known-$m" -Force; $k | Set-ItemProperty -Name DisplayName -Value "Known user program $m" }
Act 'delete-program' @{ path = "$bin\gone-$m.exe" } { Remove-Item "$bin\gone-$m.exe" }

# ---- 8. What Windows says ---------------------------------------------------
"recording"
function Hex([byte[]]$b) { if ($null -eq $b) { '' } else { [BitConverter]::ToString($b).Replace('-', '') } }
# A key and everything below it: names, types, data, and when it was written.
Add-Type @'
using System; using System.Runtime.InteropServices; using Microsoft.Win32.SafeHandles;
public static class KnownReg { [DllImport("advapi32.dll")] static extern int RegQueryInfoKey(SafeRegistryHandle h, IntPtr a, IntPtr b, IntPtr c, IntPtr d, IntPtr e, IntPtr f, IntPtr g, IntPtr i, IntPtr j, IntPtr k, out long w);
  public static long Written(SafeRegistryHandle h) { long w; RegQueryInfoKey(h, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out w); return w; } }
'@
function Read-Key($hive, [string]$path, [int]$depth = 9) {
    $k = $hive.OpenSubKey($path); if (-not $k) { return $null }
    $vals = @(foreach ($n in $k.GetValueNames()) {
        $t = "$($k.GetValueKind($n))"; $v = $k.GetValue($n, $null, 'DoNotExpandEnvironmentNames')
        [ordered]@{ name = $n; type = $t; data = $(if ($v -is [byte[]]) { Hex $v } else { $v }) } })
    $subs = @(if ($depth) { foreach ($s in $k.GetSubKeyNames()) { try { $x = Read-Key $hive "$path\$s" ($depth - 1); if ($x) { $x } } catch { } } })
    [ordered]@{ key = $path; written = [KnownReg]::Written($k.Handle); values = $vals; subkeys = $subs }
}
$cu = [Microsoft.Win32.Registry]::CurrentUser; $lm = [Microsoft.Win32.Registry]::LocalMachine
$cs = 'ControlSet{0:d3}' -f $lm.OpenSubKey('SYSTEM\Select').GetValue('Current')
$ex = "$cv\Explorer"
$registry = [ordered]@{
    runmru = Read-Key $cu "$ex\RunMRU"; typedpaths = Read-Key $cu "$ex\TypedPaths"; recentdocs = Read-Key $cu "$ex\RecentDocs"
    userassist = Read-Key $cu "$ex\UserAssist"; user_run = Read-Key $cu "$cv\Run"; user_uninstall = Read-Key $cu "$cv\Uninstall"
    run = Read-Key $lm "SOFTWARE\Microsoft\Windows\CurrentVersion\Run"; run32 = Read-Key $lm 'SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'
    runonce = Read-Key $lm 'SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'
    uninstall = Read-Key $lm 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'; uninstall32 = Read-Key $lm 'SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'
    networks = Read-Key $lm 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles'; mounted = Read-Key $lm 'SYSTEM\MountedDevices'
    usbstor = Read-Key $lm "SYSTEM\$cs\Enum\USBSTOR" 2; version = Read-Key $lm 'SOFTWARE\Microsoft\Windows NT\CurrentVersion' 0
}
$devices = @(Get-PnpDevice -EA SilentlyContinue | Where-Object InstanceId -like 'USBSTOR\*' | ForEach-Object {
    $o = [ordered]@{ id = $_.InstanceId; name = $_.FriendlyName }
    foreach ($p in 'InstallDate', 'FirstInstallDate', 'LastArrivalDate', 'LastRemovalDate') {
        $v = (Get-PnpDeviceProperty -InstanceId $_.InstanceId -KeyName "DEVPKEY_Device_$p" -EA SilentlyContinue).Data
        $o[$p] = $(if ($v -is [datetime]) { $v.ToFileTimeUtc() } else { $null })
    }
    $o })
$accounts = @(Get-LocalUser | ForEach-Object { [ordered]@{ user = $_.Name; sid = "$($_.SID)"; enabled = $_.Enabled
    last_logon = $(if ($_.LastLogon) { $_.LastLogon.ToFileTimeUtc() }); password_set = $(if ($_.PasswordLastSet) { $_.PasswordLastSet.ToFileTimeUtc() }) } })
$recent = [Environment]::GetFolderPath('Recent')
$links = @(foreach ($f in @(Get-ChildItem $lk -Filter *.lnk) + @(Get-ChildItem $recent -Filter *.lnk)) {
    $s = $shell.Namespace($f.DirectoryName).ParseName($f.Name).GetLink; $x = $wsh.CreateShortcut($f.FullName)
    $icon = ''; try { $i = $s.GetIconLocation([ref]$icon) } catch { $i = $null }
    $t = $(if ($s.Path) { Get-Item -LiteralPath $s.Path -EA SilentlyContinue })
    [ordered]@{ path = $f.FullName; written = $f.LastWriteTimeUtc.ToFileTimeUtc(); target = "$($s.Path)"; arguments = "$($s.Arguments)"; folder = "$($s.WorkingDirectory)"; about = "$($s.Description)"; show = $s.ShowCommand
        hotkey = $s.Hotkey; icon = $x.IconLocation; is_dir = [bool]$t.PSIsContainer
        size = $t.Length; created = $(if ($t) { $t.CreationTimeUtc.ToFileTimeUtc() }); modified = $(if ($t) { $t.LastWriteTimeUtc.ToFileTimeUtc() }) }
})
$files = @(Get-ChildItem $root -Recurse | ForEach-Object { [ordered]@{ path = $_.FullName; size = $_.Length; created = $_.CreationTimeUtc.ToFileTimeUtc(); modified = $_.LastWriteTimeUtc.ToFileTimeUtc() } })
$os = Get-CimInstance Win32_OperatingSystem
$vc = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='C:'"

# Every event Windows can read, a line of XML each, a file a log.
New-Item -ItemType Directory -Force "$Out\events" | Out-Null
$logs = @(foreach ($l in Get-WinEvent -ListLog * -EA SilentlyContinue | Where-Object { $_.RecordCount -and $_.LogType -in 'Administrative', 'Operational' }) {
    $name = [IO.Path]::GetFileName([Environment]::ExpandEnvironmentVariables($l.LogFilePath))
    $sw = New-Object IO.StreamWriter("$Out\events\$name.xml", $false, (New-Object Text.UTF8Encoding $false)); $n = 0
    try {
        $r = New-Object Diagnostics.Eventing.Reader.EventLogReader((New-Object Diagnostics.Eventing.Reader.EventLogQuery($l.LogName, 'LogName')))
        while ($e = $r.ReadEvent()) { $sw.WriteLine(($e.ToXml() -replace "`r", '&#13;' -replace "`n", '&#10;')); $n++; $e.Dispose() }
        $r.Dispose()
    } catch { "log $($l.LogName): $_" | Out-Host }
    $sw.Close()
    [ordered]@{ log = $l.LogName; file = $name; read = $n }
})

[ordered]@{
    made_by = 'tests/knownstate/artefacts.ps1'; marker = $m; started = $started; recorded = Now
    system = [ordered]@{ caption = $os.Caption; version = $os.Version; ubr = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').UBR
        computer = $env:COMPUTERNAME; user = $env:USERNAME; sid = "$($me.Identity.User)"; zone = (Get-TimeZone).Id
        bias_minutes = [int][TimeZoneInfo]::Local.GetUtcOffset([DateTime]::Now).TotalMinutes
        installed = $os.InstallDate.ToFileTimeUtc(); booted = $os.LastBootUpTime.ToFileTimeUtc(); control_set = $cs
        c_serial = $vc.VolumeSerialNumber; c_label = $vc.VolumeName; edge = (Get-Item 'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe' -EA SilentlyContinue).VersionInfo.ProductVersion }
    actions = $actions; runs = @(Get-ChildItem $bin, "$bin" -Filter runs.log | Select-Object -First 1 | ForEach-Object { [IO.File]::ReadAllLines($_.FullName) })
    programs = @($programs); served = @($served); usb = $usb; devices = $devices; registry = $registry; accounts = $accounts
    links = $links; files = $files; logs = $logs
} | ConvertTo-Json -Depth 24 -Compress | ForEach-Object { [IO.File]::WriteAllText("$Out\ground-truth.json", $_, (New-Object Text.UTF8Encoding $false)) }
$bad = @($actions | Where-Object { -not $_.ok })
"done: $($actions.Count) actions, $($bad.Count) failed. Shut the machine down now (shutdown /s /t 0), and do not start it again before taking its disk."
if ($bad) { exit 2 }
