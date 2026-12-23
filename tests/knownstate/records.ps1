<#
.SYNOPSIS
  Makes scheduled tasks, SRUM records and Windows Search entries on a
  throwaway Windows 11 machine, and records what Windows says of them. The
  output goes with the files taken from the machine's disk afterwards to make
  the sample for tests/crosscheck_knownrecords.py.

.DESCRIPTION
  Run with Windows PowerShell 5.1, elevated, in the desktop session of the
  machine's user, ONLY on a throwaway virtual machine: it changes registered
  tasks behind Windows' back and stops Windows Search. In two phases, with a
  shutdown after each, because Windows writes SRUM out when it shuts down:

    1. Registers tasks with every kind of trigger, runs some, disables, hides
       and deletes some. Runs programs that read, write, compute, stay in
       front and send a known amount. Writes documents and waits until
       Windows Search has them.
    2. Has Windows export SRUM, lists every task, and asks Windows Search for
       every item. Then takes the security descriptor of one task, the file
       of another and changes that of a third, stops Windows Search and
       deletes a document.

  For the programs that send, the machine needs a network card with the
  address given; nothing has to be at the other end (UDP to a neighbour set
  by hand), and it should not be a real network.
#>
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Out,
      [Parameter(Mandatory)][ValidateSet(1, 2)][int]$Phase,
      [string]$Address = '10.99.0.2', [string]$To = '10.99.0.3')
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$utc = { param($d) if ($d -and $d.Year -gt 1980) { $d.ToUniversalTime().ToString('o') } }
function Save($name, $what) {
    [IO.File]::WriteAllText("$Out\$name.json", (ConvertTo-Json $what -Depth 8),
                            (New-Object Text.UTF8Encoding $false))
}
$sm = New-Object -ComObject Shell.Application

if ($Phase -eq 1) {
    $m = -join ((1..4) | ForEach-Object { '{0:x2}' -f (Get-Random -Maximum 256) })
    New-Item -ItemType Directory -Force $Out | Out-Null
    $bin = "C:\StrataRecords\$m"; New-Item -ItemType Directory -Force $bin | Out-Null
    $uni = "$([char]0x65E5)$([char]0x672C)-$([char]0xE9)"
    $facts = [ordered]@{ marker = $m; bin = $bin; user = "$env:COMPUTERNAME\$env:USERNAME" }

    # --- documents first, to give the indexer the time ---
    $docs = "$([Environment]::GetFolderPath('MyDocuments'))\Records $m"
    New-Item -ItemType Directory -Force $docs | Out-Null
    $facts.docs = $docs
    $texts = [ordered]@{
        'kept.txt' = "Kept document $m about herons."
        'gone.txt' = "Deleted document $m about kingfishers."
        "$uni.txt" = "Named in other letters $m, $uni."
        'a 100% #1 + done.txt' = "A name with signs $m."
        'page.htm' = "<html><head><title>Page title $m</title></head><body>Body $m</body></html>"
        'long.txt' = ("words of $m " * 4000)
    }
    foreach ($k in $texts.Keys) { [IO.File]::WriteAllText("$docs\$k", $texts[$k], [Text.Encoding]::UTF8) }

    # --- tasks ---
    $x = {
        param($name, $triggers, $settings = '', $exec = '', $extra = '')
        if (-not $exec) { $exec = "<Exec><Command>C:\Windows\System32\cmd.exe</Command><Arguments>/c exit 7</Arguments><WorkingDirectory>C:\Windows</WorkingDirectory></Exec>" }
        $xml = "<?xml version=`"1.0`" encoding=`"UTF-16`"?><Task version=`"1.2`" xmlns=`"http://schemas.microsoft.com/windows/2004/02/mit/task`"><RegistrationInfo><Author>Strata test</Author><Description>$name $m $uni</Description></RegistrationInfo><Triggers>$triggers</Triggers><Principals><Principal id=`"Author`">$extra</Principal></Principals><Settings><AllowStartOnDemand>true</AllowStartOnDemand><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>$settings</Settings><Actions Context=`"Author`">$exec</Actions></Task>"
        Register-ScheduledTask -TaskPath "\StrataRecords\$m\" -TaskName $name -Xml $xml | Out-Null
    }
    $sys = '<UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel>'
    $at = '<StartBoundary>2031-03-04T05:06:07</StartBoundary>'
    & $x 'once' "<TimeTrigger>$at</TimeTrigger>" '' '' $sys
    & $x 'repeats' "<TimeTrigger><Repetition><Interval>PT17M</Interval><Duration>PT5H</Duration></Repetition>$at</TimeTrigger>" '' '' $sys
    & $x 'daily' "<CalendarTrigger>$at<ScheduleByDay><DaysInterval>3</DaysInterval></ScheduleByDay></CalendarTrigger>" '' '' $sys
    & $x 'weekly' "<CalendarTrigger>$at<ScheduleByWeek><DaysOfWeek><Monday /><Friday /></DaysOfWeek><WeeksInterval>2</WeeksInterval></ScheduleByWeek></CalendarTrigger>" '' '' $sys
    & $x 'monthly' "<CalendarTrigger>$at<ScheduleByMonth><DaysOfMonth><Day>1</Day><Day>15</Day></DaysOfMonth><Months><January /><July /></Months></ScheduleByMonth></CalendarTrigger>" '' '' $sys
    & $x 'boot' '<BootTrigger><Delay>PT30S</Delay></BootTrigger>' '' '' $sys
    & $x 'logon' '<LogonTrigger><Enabled>true</Enabled></LogonTrigger><RegistrationTrigger />' '<Hidden>true</Hidden>' '' $sys
    & $x 'event' '<EventTrigger><Subscription>&lt;QueryList&gt;&lt;Query Id="0"&gt;&lt;Select Path="Application"&gt;*[System[EventID=31337]]&lt;/Select&gt;&lt;/Query&gt;&lt;/QueryList&gt;</Subscription></EventTrigger>' '' '' $sys
    & $x "named $uni" '<IdleTrigger />' '' "<Exec><Command>notepad.exe</Command></Exec><Exec><Command>%windir%\system32\calc.exe</Command><Arguments>&quot;$uni&quot; &amp; more</Arguments></Exec>" $sys
    & $x 'component' "<TimeTrigger>$at</TimeTrigger>" '' '<ComHandler><ClassId>{12345678-1234-1234-1234-1234567890AB}</ClassId><Data>some data</Data></ComHandler>' $sys
    & $x 'disabled' "<TimeTrigger>$at</TimeTrigger>" '<Enabled>false</Enabled>' '' $sys
    & $x 'as user' "<TimeTrigger>$at</TimeTrigger>" '' '' "<UserId>$env:COMPUTERNAME\$env:USERNAME</UserId><LogonType>InteractiveToken</LogonType>"
    foreach ($n in 'removed', 'no descriptor', 'changed file', 'no file') { & $x $n "<TimeTrigger>$at</TimeTrigger>" '' '' $sys }
    foreach ($n in 'once', 'as user', 'no descriptor') { Start-ScheduledTask -TaskPath "\StrataRecords\$m\" -TaskName $n; Start-Sleep 2 }
    Unregister-ScheduledTask -TaskPath "\StrataRecords\$m\" -TaskName 'removed' -Confirm:$false
    $facts.v1 = "$(& schtasks.exe /create /tn "v1-$m" /tr 'C:\Windows\System32\cmd.exe /c ver' /sc weekly /d TUE /st 04:05 /ru SYSTEM /v1 /f 2>&1)"

    # --- programs whose use is known ---
    $code = @'
using System; using System.IO; using System.Net; using System.Net.Sockets;
using System.Diagnostics; using System.Runtime.InteropServices; using System.Windows.Forms;
class P {
  [StructLayout(LayoutKind.Sequential)] struct IO { public ulong ro, wo, oo, rb, wb, ob; }
  [DllImport("kernel32")] static extern bool GetProcessIoCounters(IntPtr h, out IO c);
  [DllImport("kernel32")] static extern bool QueryProcessCycleTime(IntPtr h, out ulong c);
  [STAThread] static void Main(string[] a) {
    string log = AppDomain.CurrentDomain.BaseDirectory + "\\" + a[0] + ".log"; long n = 0;
    var t0 = DateTime.UtcNow;
    if (a[0] == "write") {
      var b = new byte[1 << 20]; new Random(1).NextBytes(b);
      string f = AppDomain.CurrentDomain.BaseDirectory + "\\data.bin";
      using (var s = new FileStream(f, FileMode.Create, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
        for (int i = 0; i < 48; i++) { s.Write(b, 0, b.Length); n += b.Length; }
    } else if (a[0] == "send") {
      var u = new UdpClient(); var b = new byte[1400]; u.Connect(a[1], 9999);
      for (int i = 0; i < 12000; i++) { try { n += u.Send(b, b.Length); } catch (SocketException) {} if (i % 20 == 0) System.Threading.Thread.Sleep(2); }
    } else if (a[0] == "busy") {
      while ((DateTime.UtcNow - t0).TotalSeconds < 20) n++;
    } else {
      var f = new Form { Text = "Strata in front", TopMost = true, WindowState = FormWindowState.Maximized };
      long front = 0; var w = Stopwatch.StartNew(); long last = 0;
      var tm = new Timer { Interval = 200 };
      tm.Tick += (s, e) => { long now = w.ElapsedMilliseconds; if (Form.ActiveForm == f) front += now - last; last = now; if (now > 90000) f.Close(); };
      f.Shown += (s, e) => { f.Activate(); tm.Start(); }; Application.Run(f); n = front;
    }
    IO c; ulong cy; var h = Process.GetCurrentProcess(); GetProcessIoCounters(h.Handle, out c); QueryProcessCycleTime(h.Handle, out cy);
    File.WriteAllText(log, String.Format("{{\"what\":\"{0}\",\"amount\":{1},\"read\":{2},\"written\":{3},\"cycles\":{4},\"cpu_seconds\":{5},\"started\":\"{6:o}\",\"ended\":\"{7:o}\"}}",
      a[0], n, c.rb, c.wb, cy, h.TotalProcessorTime.TotalSeconds.ToString(System.Globalization.CultureInfo.InvariantCulture), t0, DateTime.UtcNow));
  }
}
'@
    Add-Type -TypeDefinition $code -OutputAssembly "$bin\base.exe" -OutputType WindowsApplication -ReferencedAssemblies System.Windows.Forms, System.Drawing, System
    $card = Get-NetAdapter -Physical | Where-Object Status -eq 'Up' | Select-Object -First 1
    if ($card) {
        New-NetIPAddress -InterfaceIndex $card.ifIndex -IPAddress $Address -PrefixLength 24 | Out-Null
        New-NetNeighbor -InterfaceIndex $card.ifIndex -IPAddress $To -LinkLayerAddress '02-00-00-00-00-99' -State Permanent | Out-Null
        Start-Sleep 5
    }
    $facts.programs = @(foreach ($k in 'write', 'send', 'busy', 'front') {
        if ($k -eq 'send' -and -not $card) { continue }
        $exe = "$bin\rec-$k.exe"; Copy-Item "$bin\base.exe" $exe
        $sm.ShellExecute($exe, "$k $To", $bin, 'open', 1)    # through Explorer
        $t = Get-Date
        while (-not (Test-Path "$bin\$k.log") -and ((Get-Date) - $t).TotalSeconds -lt 150) { Start-Sleep 1 }
        Start-Sleep 1
        Get-Content "$bin\$k.log" -Raw | ConvertFrom-Json
    })

    # --- until the documents are indexed ---
    $t = Get-Date
    do {
        Start-Sleep 5; $n = 0
        try {
            $c = New-Object Data.OleDb.OleDbConnection "Provider=Search.CollatorDSO;Extended Properties='Application=Windows'"
            $c.Open(); $q = $c.CreateCommand()
            $q.CommandText = "SELECT System.ItemUrl FROM SystemIndex WHERE CONTAINS('`"$m`"')"
            $r = $q.ExecuteReader(); while ($r.Read()) { $n++ }; $c.Close()
        } catch { "search: $_" }
    } until ($n -ge $texts.Count -or ((Get-Date) - $t).TotalSeconds -gt 240)
    "documents found by their text: $n"
    $facts.indexed = $n
    Save 'facts' $facts
    exit
}

$facts = Get-Content "$Out\facts.json" -Raw -Encoding UTF8 | ConvertFrom-Json
$m = $facts.marker; $dir = "\StrataRecords\$m\"
$facts | Add-Member exported ((Get-Date).ToUniversalTime().ToString('o'))
foreach ($f in 'csv', 'xml') {
    & powercfg.exe /srumutil /output "$Out\srum.$f" "/$f" 2>&1 | Out-String
}

# --- what Windows says of every task ---
$svc = New-Object -ComObject Schedule.Service; $svc.Connect()
function Walk($folder) {
    foreach ($t in $folder.GetTasks(1)) {
        [ordered]@{ path = $t.Path; enabled = $t.Enabled; state = $t.State
            last_run = (& $utc $t.LastRunTime); result = $t.LastTaskResult
            hidden = $t.Definition.Settings.Hidden; user = $t.Definition.Principal.UserId
            group = $t.Definition.Principal.GroupId; author = $t.Definition.RegistrationInfo.Author
            triggers = @($t.Definition.Triggers | ForEach-Object { $_.Type })
            actions = @($t.Definition.Actions | ForEach-Object {
                if ($_.Type -eq 0) { [ordered]@{ command = $_.Path; arguments = $_.Arguments; folder = $_.WorkingDirectory } }
                else { [ordered]@{ type = $_.Type; clsid = $_.ClassId; data = $_.Data } } }) }
    }
    foreach ($f in $folder.GetFolders(0)) { Walk $f }
}
Save 'tasks' @(Walk $svc.GetFolder('\'))

# --- what Windows Search says of every item ---
$cols = 'System.ItemUrl', 'System.ItemPathDisplay', 'System.ItemNameDisplay', 'System.Size', 'System.DateModified', 'System.DateCreated', 'System.Search.GatherTime', 'System.Kind', 'System.Title', 'System.FileOwner', 'System.Search.AutoSummary', 'System.ItemTypeText'
$c = New-Object Data.OleDb.OleDbConnection "Provider=Search.CollatorDSO;Extended Properties='Application=Windows'"
$c.Open(); $q = $c.CreateCommand(); $q.CommandText = "SELECT $($cols -join ', ') FROM SystemIndex"
$r = $q.ExecuteReader()
$items = @(while ($r.Read()) {
    $o = [ordered]@{}
    for ($i = 0; $i -lt $cols.Count; $i++) {
        $v = $r.GetValue($i)
        if ($v -is [DBNull]) { continue }
        if ($v -is [DateTime]) { $v = [DateTime]::SpecifyKind($v, 'Utc').ToString('o') }
        elseif ($v -is [Array]) { $v = $v -join '; ' }
        $o[$cols[$i]] = $v
    }
    $o
})
$c.Close(); Save 'search' $items

# --- behind Windows' back, so that Strata has something to find ---
Stop-Service WSearch -Force
Set-Service WSearch -StartupType Disabled
Remove-Item "$($facts.docs)\gone.txt"
$do = @"
Remove-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\StrataRecords\$m\no descriptor' SD
Remove-Item 'C:\Windows\System32\Tasks\StrataRecords\$m\no file'
`$p = 'C:\Windows\System32\Tasks\StrataRecords\$m\changed file'
[IO.File]::WriteAllText(`$p, [IO.File]::ReadAllText(`$p).Replace('exit 7', 'exit 8'), [Text.Encoding]::Unicode)
'done' | Set-Content '$Out\behind.txt'
"@
[IO.File]::WriteAllText("$Out\behind.ps1", $do, [Text.Encoding]::Unicode)
$a = New-ScheduledTaskAction -Execute powershell.exe -Argument "-NoProfile -ExecutionPolicy Bypass -File $Out\behind.ps1"
Register-ScheduledTask -TaskName "behind-$m" -Action $a -User SYSTEM -RunLevel Highest | Out-Null
Start-ScheduledTask "behind-$m"
$t = Get-Date
while (-not (Test-Path "$Out\behind.txt") -and ((Get-Date) - $t).TotalSeconds -lt 60) { Start-Sleep 1 }
Unregister-ScheduledTask "behind-$m" -Confirm:$false
$facts | Add-Member behind (Test-Path "$Out\behind.txt")
$facts | Add-Member ended ((Get-Date).ToUniversalTime().ToString('o'))
Save 'facts' $facts
