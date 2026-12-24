<#
.SYNOPSIS
  Encrypts a throwaway Windows 11 machine's own system drive and makes data
  volumes that the system drive unlocks by itself. The output, with what
  collect_bitlocker_auto.py takes from the machine's disk afterwards, is the
  sample for tests/crosscheck_knownbitlocker.py --auto.

.DESCRIPTION
  Run with Windows PowerShell 5.1, elevated, ONLY on a throwaway virtual
  machine with a TPM: it encrypts drive C:. Take any disc out of the machine
  first, or Windows refuses the TPM. Shut the machine down afterwards, so that
  Windows writes the registry out.

  Records, for each data volume, its keys and the SHA-256 of its files as
  Windows read them. One has automatic unlocking turned off again, and one is
  never set up for it.
#>
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Out)
$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'
if (Test-Path $Out) { Remove-Item -Recurse -Force $Out }
New-Item -ItemType Directory -Force $Out | Out-Null
$ns = 'root\cimv2\Security\MicrosoftVolumeEncryption'
function Bde($l, $name, $with = @{}) {
    $v = Get-CimInstance -Namespace $ns -ClassName Win32_EncryptableVolume -Filter "DriveLetter='$l'"
    $r = Invoke-CimMethod -InputObject $v -MethodName $name -Arguments $with
    if ($r.ReturnValue) { throw ('{0} {1}: 0x{2:X8}' -f $l, $name, $r.ReturnValue) }; $r
}
function Wait-Done($l) { do { Start-Sleep 2; $s = Bde $l GetConversionStatus @{ PrecisionFactor = [uint32]2 } } until ($s.ConversionStatus -eq 1) }
function Disk-Part([string]$text) {
    $f = "$env:TEMP\bde-dp.txt"; $text | Set-Content $f -Encoding ascii
    $o = diskpart /s $f; if ($LASTEXITCODE) { throw "diskpart: $o" }; Start-Sleep 2
}
$t = [ordered]@{ made = [DateTime]::UtcNow.ToString('o') }

# ---- The system drive --------------------------------------------------------
$id = (Bde C: ProtectKeyWithNumericalPassword @{ FriendlyName = 'known number' }).VolumeKeyProtectorID
$sys = [ordered]@{ number = (Bde C: GetKeyProtectorNumericalPassword @{ VolumeKeyProtectorID = $id }).NumericalPassword }
[void](Bde C: ProtectKeyWithTPM @{ FriendlyName = 'known tpm' })
[void](Bde C: Encrypt @{ EncryptionMethod = [uint32]6; EncryptionFlags = [uint32]1 }); Wait-Done C:
$p = Get-Partition -DriveLetter C; $sys.partition = $p.Offset; $sys.size = $p.Size
$t.system = $sys
'C: encrypted'

# ---- The data volumes --------------------------------------------------------
$kinds = @(
    @{ name = 'auto-ntfs';  fs = 'ntfs';  method = 6; auto = 'on' }
    @{ name = 'auto-exfat'; fs = 'exfat'; method = 4; auto = 'on' }
    @{ name = 'auto-off';   fs = 'ntfs';  method = 6; auto = 'off again' }
    @{ name = 'auto-never'; fs = 'ntfs';  method = 7; auto = 'never' }
)
$n = 0
$t.volumes = @(foreach ($k in $kinds) {
    $n++; $f = "$Out\$($k.name).vhd"
    $label = "KNOWN$n"
    Disk-Part "create vdisk file=$f maximum=72 type=fixed`nselect vdisk file=$f`nattach vdisk`ncreate partition primary`nformat fs=$($k.fs) quick label=$label`nassign letter=Q"
    $v = [ordered]@{ name = $k.name; auto = $k.auto; method = $k.method; partition = (Get-Partition -DriveLetter Q).Offset }
    foreach ($i in 1..3) { $b = New-Object byte[] (200000 * $i + $n); (New-Object Random (100 * $n + $i)).NextBytes($b); [IO.File]::WriteAllBytes("Q:\file$i.bin", $b) }
    $id = (Bde Q: ProtectKeyWithNumericalPassword).VolumeKeyProtectorID
    $v.number = (Bde Q: GetKeyProtectorNumericalPassword @{ VolumeKeyProtectorID = $id }).NumericalPassword
    if ($k.auto -ne 'never') { $v.auto_id = (Bde Q: ProtectKeyWithExternalKey @{ FriendlyName = 'known auto' }).VolumeKeyProtectorID }
    [void](Bde Q: Encrypt @{ EncryptionMethod = [uint32]$k.method; EncryptionFlags = [uint32]1 }); Wait-Done Q:
    if ($k.auto -ne 'never') { [void](Bde Q: EnableAutoUnlock @{ VolumeKeyProtectorID = $v.auto_id }) }
    if ($k.auto -eq 'off again') { [void](Bde Q: DisableAutoUnlock) }
    $s = Bde Q: IsAutoUnlockEnabled; $v.enabled = $s.IsAutoUnlockEnabled; $v.enabled_id = $s.VolumeKeyProtectorID
    $v.files = @(Get-ChildItem Q:\*.bin | ForEach-Object { [ordered]@{ path = '/' + $_.Name; size = $_.Length; sha256 = (Get-FileHash $_.FullName).Hash.ToLower() } })
    Write-VolumeCache Q
    Disk-Part "select vdisk file=$f`ndetach vdisk"
    # Windows opens it by itself when it is attached again, if set to.
    Disk-Part "select vdisk file=$f`nattach vdisk"; Start-Sleep 5
    $v.opened = (Bde Q: GetLockStatus).LockStatus -eq 0
    Disk-Part "select vdisk file=$f`ndetach vdisk"
    "$($k.name) enabled $($v.enabled) opened by Windows $($v.opened)"
    $v
}) 
$t.volumes = @($t.volumes | Where-Object { $_ -isnot [string] })
$t.build = [Environment]::OSVersion.Version.ToString()
[IO.File]::WriteAllText("$Out\auto.json", (ConvertTo-Json $t -Depth 6), (New-Object Text.UTF8Encoding $false))
$t.volumes | ForEach-Object { "$($_.name) enabled $($_.enabled) opened by Windows $($_.opened)" }
'done'
