<#
.SYNOPSIS
  Visits pages in Chrome and Firefox on a throwaway Windows 11 machine, and
  records what its own web server was asked for. The output goes with the
  files taken from the machine's disk afterwards to make the sample for
  tests/crosscheck_knownbrowsers.py.

.DESCRIPTION
  Run with Windows PowerShell 5.1, elevated, in the desktop session of the
  machine's user, ONLY on a throwaway virtual machine: it installs both
  browsers from the installers given, unless they are there, and changes the
  time zone. It needs no network. Nothing may set the machine's clock while
  it runs: Chrome takes the time from the clock only now and then and counts
  on from there. With VirtualBox, set
  VBoxInternal/Devices/VMMDev/0/Config/GetHostTimeDisabled to 1. The server's
  log has the time from a steady counter too, which shows whether it held.

  In each browser it opens a page, follows a link, downloads a file, types
  addresses, is moved on by the server, sends a form and opens a page in a
  private window. Firefox first shows a window about its terms of use, over
  which no address can be typed. Its pages are therefore opened with the Run
  dialog, behind that window. -TypeInFirefox accepts the terms, with the
  policy Firefox has for it, and types the addresses: give it only if whoever
  runs this accepts them. Chrome is closed the usual way. Firefox is stopped while it
  is running, so that its newest history is still in the -wal file.
#>
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Out, [string]$Chrome, [string]$Firefox, [int]$Port = 8765,
      [switch]$TypeInFirefox)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
Add-Type -AssemblyName System.Windows.Forms
New-Item -ItemType Directory -Force $Out | Out-Null
$m = -join ((1..5) | ForEach-Object { '{0:x2}' -f (Get-Random -Maximum 256) })
$actions = New-Object Collections.ArrayList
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

function Run-Dialog([string]$command) {
    $shell.FileRun(); Start-Sleep 2
    if ([KnownWin]::Title() -ne 'Run') { throw "the Run dialog is not in front, '$([KnownWin]::Title())' is" }
    Type-Keys $command; Start-Sleep 1; Press '{ENTER}'
}
$shell = New-Object -ComObject Shell.Application
"marker $m"
Set-TimeZone 'Newfoundland Standard Time'
[TimeZoneInfo]::ClearCachedData()
$chromeExe = 'C:\Program Files\Google\Chrome\Application\chrome.exe'
$firefoxExe = 'C:\Program Files\Mozilla Firefox\firefox.exe'
foreach ($i in @(@($chromeExe, $Chrome), @($firefoxExe, $Firefox))) {
    if (Test-Path -LiteralPath $i[0]) { continue }
    $p = Start-Process msiexec.exe -ArgumentList '/i', "`"$($i[1])`"", '/qn', '/norestart' -Wait -PassThru
    if ($p.ExitCode -notin 0, 3010) { throw "installing $($i[1]) ended with $($p.ExitCode)" }
}
reg add HKLM\SOFTWARE\Policies\Google\Chrome /v DefaultBrowserSettingEnabled /t REG_DWORD /d 0 /f | Out-Null
reg add HKLM\SOFTWARE\Policies\Google\Chrome /v MetricsReportingEnabled /t REG_DWORD /d 0 /f | Out-Null
reg add HKLM\SOFTWARE\Policies\Mozilla\Firefox /v DontCheckDefaultBrowser /t REG_DWORD /d 1 /f | Out-Null
reg add HKLM\SOFTWARE\Policies\Mozilla\Firefox /v DisableTelemetry /t REG_DWORD /d 1 /f | Out-Null
if ($TypeInFirefox) { reg add HKLM\SOFTWARE\Policies\Mozilla\Firefox /v SkipTermsOfUse /t REG_DWORD /d 1 /f | Out-Null }
$shell.MinimizeAll(); Start-Sleep 1
$started = Now

# ---- A web server that logs what it is asked for ----------------------------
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
        [void]$served.Add([pscustomobject]@{ time = [DateTime]::UtcNow.ToFileTimeUtc(); steady = [Diagnostics.Stopwatch]::GetTimestamp(); url = $c.Request.Url.AbsoluteUri; agent = $c.Request.UserAgent })
        $r = $c.Response; $body = ''
        $click = { param($to, $ms) "<a id=a href='$to'>next</a><script>setTimeout(function(){document.getElementById('a').click()},$ms)</script>" }
        if ($p -like '*/start.html') {
            $r.AppendHeader('Set-Cookie', "known-$m=value-$m; Max-Age=8640000; Path=/")
            $r.AppendHeader('Set-Cookie', "session-$m=1; Path=/")
            $body = "<title>Start $m</title><h1>Start</h1>" + (& $click "linked.html?q=$m" 4000)
        } elseif ($p -like '*/linked.html') { $body = "<title>Linked $m $([char]0x65E5)$([char]0x672C)</title><h1>Linked</h1>" + (& $click "known-$m.zip' download='" 3000)
        } elseif ($p -like '*/typed.html') { $body = "<title>Typed $m</title><h1>Typed</h1>"
        } elseif ($p -like '*/private.html') { $body = "<title>Private $m</title><h1>Private</h1>"
        } elseif ($p -like '*/moved.html') { $r.StatusCode = 302; $r.RedirectLocation = 'arrived.html'
        } elseif ($p -like '*/arrived.html') { $body = "<title>Arrived $m</title><h1>Arrived</h1>"
        } elseif ($p -like '*/form.html') { $body = "<title>Form $m</title><form id=f action=found.html><input name=word value=$m></form><script>setTimeout(function(){document.getElementById('f').submit()},3000)</script>"
        } elseif ($p -like '*/found.html') { $body = "<title>Found $m</title><h1>Found</h1>"
        } elseif ($p -like '*.zip') {
            $r.ContentType = 'application/zip'; $b = New-Object byte[] 54321; $b[0] = 0x50; $b[1] = 0x4B; $b[2] = 5; $b[3] = 6
            $r.ContentLength64 = $b.Length; $r.OutputStream.Write($b, 0, $b.Length)
        } else { $r.StatusCode = 404 }
        if ($body) { $b = [Text.Encoding]::UTF8.GetBytes('<!doctype html><meta charset=utf-8>' + $body); $r.ContentType = 'text/html; charset=utf-8'; $r.OutputStream.Write($b, 0, $b.Length) }
        $r.Close()
    }
})
[void]$ps.BeginInvoke()
function Get-Asked([string]$leaf) { @($served.ToArray() | Where-Object { $_.url -like "*/$name/$leaf*" }).Count }
function Get-Window { Get-Process $name -EA SilentlyContinue | Where-Object { $_.MainWindowHandle -ne 0 } | Select-Object -First 1 }
function Type-Address([string]$url) {
    if (-not [KnownWin]::Front((Get-Window).MainWindowHandle)) { throw "$name is not in front, '$([KnownWin]::Title())' is" }
    Press '^l'; Start-Sleep 1; Type-Keys $url; Start-Sleep 1; Press '{DELETE}{ENTER}'
}

# Opens an address the way that is open to us.
function Go([string]$url) {
    if ($typed -eq 'typed') { Type-Address $url } else { Run-Dialog "$name $url" }
}

# ---- The same in each browser -----------------------------------------------
foreach ($name in 'chrome', 'firefox') {
    $base = "http://localhost:$Port/$m/$name"
    $first = $(if ($name -eq 'chrome') { 'chrome --no-first-run' } else { 'firefox' })
    $private = $(if ($name -eq 'chrome') { 'chrome --incognito' } else { 'firefox -private-window' })
    $typed = $(if ($name -eq 'chrome' -or $TypeInFirefox) { 'typed' } else { 'command' })
    Act 'browse' @{ browser = $name; url = "$base/start.html"; how = 'command' } { Run-Dialog "$first $base/start.html"; Wait-For { Get-Asked 'start.html' } 90 "$name to ask for the page" }
    Act 'browse' @{ browser = $name; url = "$base/linked.html?q=$m"; how = 'link' } { Wait-For { Get-Asked 'linked.html' } 30 'the link' }
    Act 'download' @{ browser = $name; url = "$base/known-$m.zip"; bytes = 54321 } { Wait-For { Get-Asked "known-$m.zip" } 30 'the download'; Start-Sleep 8 }
    Act 'browse' @{ browser = $name; url = "$base/typed.html"; how = $typed } { Go "$base/typed.html"; Wait-For { Get-Asked 'typed.html' } 20 'the typed page'; Start-Sleep 4 }
    Act 'browse' @{ browser = $name; url = "$base/moved.html"; how = $typed } { Go "$base/moved.html"; Wait-For { Get-Asked 'arrived.html' } 20 'the page moved to'; Start-Sleep 4 }
    Act 'browse' @{ browser = $name; url = "$base/form.html"; how = $typed } { Go "$base/form.html"; Wait-For { Get-Asked 'form.html' } 20 'the form' }
    Act 'browse' @{ browser = $name; url = "$base/found.html?word=$m"; how = 'form' } { Wait-For { Get-Asked 'found.html' } 20 'the form to be sent'; Start-Sleep 4 }
    Act 'browse' @{ browser = $name; url = "$base/typed.html"; how = $typed } { $n = Get-Asked 'typed.html'; Go "$base/typed.html"; Wait-For { (Get-Asked 'typed.html') -gt $n } 20 'the typed page again'; Start-Sleep 4 }
    Act 'private' @{ browser = $name; url = "$base/private.html" } { Run-Dialog "$private $base/private.html"; Wait-For { Get-Asked 'private.html' } 40 'the private page'; Start-Sleep 35 }
    if ($name -eq 'chrome') {
        Act 'close' @{ browser = $name } {
            1..4 | ForEach-Object { Get-Process $name -EA SilentlyContinue | Where-Object { $_.MainWindowHandle -ne 0 } | ForEach-Object { [void]$_.CloseMainWindow() }; Start-Sleep 3 }
            Get-Process $name -EA SilentlyContinue | Stop-Process -Force
        }
    } else { Act 'stop' @{ browser = $name } { Get-Process $name | Stop-Process -Force -EA SilentlyContinue; Start-Sleep 2 } }
}
$http.Stop()
$truth = [ordered]@{
    marker = $m; steady_per_second = [Diagnostics.Stopwatch]::Frequency; started = $started; ended = Now
    system = [ordered]@{ user = $env:USERNAME; build = [Environment]::OSVersion.Version.ToString()
        chrome = (Get-Item $chromeExe).VersionInfo.ProductVersion; firefox = (Get-Item $firefoxExe).VersionInfo.ProductVersion }
    actions = $actions.ToArray(); served = $served.ToArray() }
[IO.File]::WriteAllText("$Out\browsers.json", (ConvertTo-Json $truth -Depth 6), (New-Object Text.UTF8Encoding $false))
$bad = @($actions | Where-Object { -not $_.ok }).Count
"$($actions.Count) actions, $bad failed"
exit $bad
