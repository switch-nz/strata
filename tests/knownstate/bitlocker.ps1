<#
.SYNOPSIS
  Makes BitLocker volumes of every kind that need no server, on a throwaway
  Windows 11 machine, and records what Windows reads from each once it is
  unlocked. The output is the sample for tests/crosscheck_knownbitlocker.py.

.DESCRIPTION
  Run with Windows PowerShell 5.1, elevated, ONLY on a throwaway virtual
  machine with Windows Pro, Enterprise or Education. Every key in it is made
  for this and is written down next to the volumes.

  Each volume is on a virtual disk file of its own (VHD, fixed size). Files
  are written before BitLocker is turned on, some of them deleted, and more
  after. Then the disk is attached again read-only, unlocked, and read from
  start to end as Windows shows it, with a SHA-256 for each MiB.
#>
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Out, [string]$Only)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
if (Test-Path $Out) { Remove-Item -Recurse -Force $Out }
New-Item -ItemType Directory -Force $Out | Out-Null
$ns = 'root\cimv2\Security\MicrosoftVolumeEncryption'
$m = -join ((1..5) | ForEach-Object { '{0:x2}' -f (Get-Random -Maximum 256) })
$sha = [Security.Cryptography.SHA256]::Create()
function Hex([byte[]]$b) { [BitConverter]::ToString($b).Replace('-', '').ToLower() }
Add-Type @'
using System; using System.IO; using System.Runtime.InteropServices; using Microsoft.Win32.SafeHandles;
public static class RawVolume {
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern SafeFileHandle CreateFile(string n, uint a, uint s, IntPtr p, uint c, uint f, IntPtr t);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool DeviceIoControl(SafeFileHandle h, uint c, IntPtr i, int il, byte[] o, int ol, out int got, IntPtr v);
    public static long Length;
    public static FileStream Open(string name) {
        var h = CreateFile(name, 0x80000000, 7, IntPtr.Zero, 3, 0, IntPtr.Zero);
        if (h.IsInvalid) throw new System.ComponentModel.Win32Exception();
        int got; var b = new byte[8];
        // FSCTL_ALLOW_EXTENDED_DASD_IO: also what lies behind the file system
        DeviceIoControl(h, 0x90083, IntPtr.Zero, 0, null, 0, out got, IntPtr.Zero);
        // IOCTL_DISK_GET_LENGTH_INFO
        if (!DeviceIoControl(h, 0x7405C, IntPtr.Zero, 0, b, 8, out got, IntPtr.Zero)) throw new System.ComponentModel.Win32Exception();
        Length = BitConverter.ToInt64(b, 0);
        // A small buffer: Windows refuses to read past the end of a volume.
        return new FileStream(h, FileAccess.Read, 512, false);
    }
}
'@
function Disk-Part([string]$file, [string[]]$lines) {
    $t = "$env:TEMP\known-dp.txt"
    @("select vdisk file=`"$file`"") + $lines | Set-Content $t -Encoding ascii
    $r = diskpart /s $t
    if ($LASTEXITCODE) { throw "diskpart: $($r -join ' ')" }
}
function Get-Vol { Get-CimInstance -Namespace $ns -ClassName Win32_EncryptableVolume -Filter "DriveLetter='P:'" }
function Bde([string]$name, [Collections.IDictionary]$with = @{}) {
    $r = Invoke-CimMethod -InputObject (Get-Vol) -MethodName $name -Arguments $with
    if ($r.ReturnValue) { throw ('{0}: 0x{1:X8}' -f $name, $r.ReturnValue) }
    $r
}
function Wait-Conversion([int]$state, [int]$seconds = 400) {
    $t = Get-Date
    do {
        $s = Bde GetConversionStatus @{ PrecisionFactor = [uint32]2 }
        if ($s.ConversionStatus -eq $state) { return }
        Start-Sleep -Milliseconds 300
    } until (((Get-Date) - $t).TotalSeconds -gt $seconds)
    throw "still in state $($s.ConversionStatus), not $state"
}
function Write-Known([string]$name, [int]$size, [int]$seed) {
    $b = New-Object byte[] $size; (New-Object Random $seed).NextBytes($b)
    $head = [Text.Encoding]::ASCII.GetBytes("KNOWN $m $name ")
    [Array]::Copy($head, $b, [Math]::Min($head.Length, $size))
    [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName("P:\$name")) | Out-Null
    [IO.File]::WriteAllBytes("P:\$name", $b)
}

# What each volume is made with. Methods: 3 AES-CBC 128, 4 AES-CBC 256, 6
# XTS-AES 128, 7 XTS-AES 256. Used: only the space in use is encrypted.
# The two part-way ones have to be large enough to be stopped half way.
$kinds = @(
    @{ name = 'xts128-used';  fs = 'ntfs';  mb = 96; method = 6; used = $true;  keys = 'number', 'word' }
    @{ name = 'xts256-file';  fs = 'ntfs';  mb = 72; method = 7; used = $true;  keys = 'number', 'file' }
    @{ name = 'cbc128-fat32'; fs = 'fat32'; mb = 72; method = 3; used = $true;  keys = 'number', 'word' }
    @{ name = 'cbc256-exfat'; fs = 'exfat'; mb = 72; method = 4; used = $false; keys = 'number', 'word' }
    @{ name = 'long-word';    fs = 'ntfs';  mb = 72; method = 6; used = $true;  keys = 'number', 'word'; word = "Longer $([char]0xE9)$([char]0x65E5) pass phrase, with signs ;`"' 0123456789" }
    @{ name = 'suspended';    fs = 'ntfs';  mb = 72; method = 6; used = $true;  keys = 'number', 'word'; after = 'suspend' }
    @{ name = 'part-way';     fs = 'ntfs';  mb = 400; method = 7; used = $false; keys = 'number', 'word'; after = 'pause' }
    @{ name = 'turned-off';   fs = 'ntfs';  mb = 72; method = 6; used = $true;  keys = 'number', 'word'; after = 'decrypt' }
    @{ name = 'off-part-way'; fs = 'ntfs';  mb = 400; method = 7; used = $false; keys = 'number', 'word'; after = 'decrypt-pause' }
    @{ name = 'new-word';     fs = 'ntfs';  mb = 72; method = 6; used = $true;  keys = 'number', 'word'; after = 'change' }
    @{ name = 'used-then-full'; fs = 'ntfs'; mb = 72; method = 6; used = $true; keys = 'number', 'word'; after = 'wipe' }
)
$volumes = New-Object Collections.ArrayList
foreach ($k in $kinds) {
    if ($Only -and $k.name -notin ($Only -split ',')) { continue }
    $file = "$Out\$($k.name).vhd"
    $v = [ordered]@{ name = $k.name; fs = $k.fs; method = $k.method; used_only = $k.used; after = "$($k.after)"; ok = $false }
    try {
        $t = "$env:TEMP\known-dp.txt"
        "create vdisk file=`"$file`" maximum=$($k.mb) type=fixed" | Set-Content $t -Encoding ascii
        diskpart /s $t | Out-Null
        Disk-Part $file 'attach vdisk', 'create partition primary', "format fs=$($k.fs) quick label=KNOWN", 'assign letter=P'
        Start-Sleep 2
        1..6 | ForEach-Object { Write-Known "before\file$_.bin" (150000 * $_) $_ }
        Write-Known 'before\gone.bin' 2500000 77
        # These compress well, for the sample's sake, and no two blocks are alike.
        if ($k.mb -gt 200) { 1..5 | ForEach-Object { $n = $_
            $w = New-Object IO.StreamWriter "P:\before\big$n.txt"
            foreach ($i in 1..600000) { $w.Write("KNOWN $m big$n line {0:d8} of a file that is long`r`n" -f $i) }; $w.Close() } }
        Write-VolumeCache P
        Remove-Item P:\before\gone.bin
        $word = $(if ($k.word) { $k.word } else { "known-$m-word" })
        if ('number' -in $k.keys) {
            $id = (Bde ProtectKeyWithNumericalPassword @{ FriendlyName = 'known number' }).VolumeKeyProtectorID
            $v.number = (Bde GetKeyProtectorNumericalPassword @{ VolumeKeyProtectorID = $id }).NumericalPassword
        }
        if ('word' -in $k.keys) {
            $id = (Bde ProtectKeyWithPassphrase @{ FriendlyName = 'known word'; PassPhrase = $word }).VolumeKeyProtectorID
            $v.word = $word; $v.word_id = $id
        }
        if ('file' -in $k.keys) {
            $id = (Bde ProtectKeyWithExternalKey @{ FriendlyName = 'known file' }).VolumeKeyProtectorID
            [void](Bde SaveExternalKeyToFile @{ VolumeKeyProtectorID = $id; Path = $Out })
            $v.file = (Bde GetExternalKeyFileName @{ VolumeKeyProtectorID = $id }).FileName
            attrib -h -s "$Out\$($v.file)"
        }
        $flags = $(if ($k.used) { 1 } else { 0 })
        # Windows now and then takes a virtual disk for thin storage, and
        # refuses to encrypt all of it (0x803100A5).
        foreach ($try in 1..6) {
            try { [void](Bde Encrypt @{ EncryptionMethod = [uint32]$k.method; EncryptionFlags = [uint32]$flags }); break }
            catch { if ($try -eq 6 -or "$_" -notmatch '803100A5') { throw }; Start-Sleep 5 }
        }
        if ($k.after -eq 'pause') {
            Start-Sleep -Milliseconds 700
            [void](Bde PauseConversion); Wait-Conversion 4
        } else { Wait-Conversion 1 }
        1..4 | ForEach-Object { Write-Known "after\new$_.bin" (170000 * $_) (100 + $_) }
        Write-Known 'after\gone too.bin' 900000 88
        Write-VolumeCache P
        Remove-Item 'P:\after\gone too.bin'
        switch ($k.after) {
            'suspend' { [void](Bde DisableKeyProtectors) }
            'decrypt' { [void](Bde Decrypt); Wait-Conversion 0 }
            'decrypt-pause' { [void](Bde Decrypt); Start-Sleep -Milliseconds 700; [void](Bde PauseConversion); Wait-Conversion 5 }
            'change' {
                $v.old_word = $word; $v.word = "changed-$m-word"
                [void](Bde ChangePassPhrase @{ VolumeKeyProtectorID = $v.word_id; NewPassPhrase = $v.word })
            }
            'wipe' { manage-bde -wipefreespace P: | Out-Null; Start-Sleep 2; Wait-Conversion 1 }
        }
        Write-VolumeCache P
        $s = Bde GetConversionStatus @{ PrecisionFactor = [uint32]2 }
        $v.conversion = $s.ConversionStatus; $v.percent = $s.EncryptionPercentage / 100; $v.flags = $s.EncryptionFlags
        $v.protection = (Bde GetProtectionStatus).ProtectionStatus
        # Types: 2 a key file, 3 the 48 digits, 8 a password.
        $v.protectors = @(if ($s.ConversionStatus) { (Bde GetKeyProtectors @{ KeyProtectorType = [uint32]0 }).VolumeKeyProtectorID | ForEach-Object {
            [ordered]@{ id = $_; type = (Bde GetKeyProtectorType @{ VolumeKeyProtectorID = $_ }).KeyProtectorType } } })
        $v.version = (Bde GetVersion).Version
        $v.volume_id = (Get-Vol).PersistentVolumeID
        Disk-Part $file 'detach vdisk'
        Start-Sleep 1
        # As it is on the disk now, nothing more is written to it.
        Disk-Part $file 'attach vdisk readonly'
        Start-Sleep 2
        if (-not (Get-Vol)) { Disk-Part $file 'select partition 1', 'assign letter=P'; Start-Sleep 2 }
        $lock = (Bde GetLockStatus).LockStatus; $v.locked = $lock
        if ($lock) { [void](Bde UnlockWithNumericalPassword @{ NumericalPassword = $v.number }) }
        $v.files = @(Get-ChildItem P:\before, P:\after -Recurse -File -Force | ForEach-Object {
            [ordered]@{ path = $_.FullName.Substring(2).Replace('\', '/'); size = $_.Length; sha256 = (Get-FileHash $_.FullName).Hash.ToLower() } })
        $f = [RawVolume]::Open('\\.\P:'); $v.size = [RawVolume]::Length
        $b = New-Object byte[] (1MB); $left = $v.size
        $v.mib = @(while ($left -gt 0) {
            $want = [int][Math]::Min($left, 1MB); $at = 0
            while ($at -lt $want) { $n = $f.Read($b, $at, $want - $at); if ($n -le 0) { throw "read ended with $left left" }; $at += $n }
            Hex $sha.ComputeHash($b, 0, $want); $left -= $want })
        $f.Close()
        $v.partition = (Get-Partition -DriveLetter P).Offset
        $v.ok = $true
    } catch { $v.error = "$_ at $($_.InvocationInfo.ScriptLineNumber)" }
    try { Disk-Part $file 'detach vdisk' } catch { }
    [void]$volumes.Add($v)
    "{0} {1} {2}" -f $k.name, $(if ($v.ok) { 'ok' } else { "FAILED $($v.error)" }), "state $($v.conversion) $($v.percent)% files $(@($v.files).Count)"
}
$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$truth = [ordered]@{ marker = $m; made = [DateTime]::UtcNow.ToString('o'); edition = $cv.EditionID; build = "$($cv.CurrentBuild).$($cv.UBR)"; volumes = $volumes.ToArray() }
[IO.File]::WriteAllText("$Out\bitlocker.json", (ConvertTo-Json $truth -Depth 6), (New-Object Text.UTF8Encoding $false))
exit @($volumes | Where-Object { -not $_.ok }).Count
