<#
.SYNOPSIS
  Makes UDF volumes (revisions 2.50 and 2.01) on Windows 11 and records what
  Windows reads from them, with two files deleted afterwards.

.DESCRIPTION
  Run with Windows PowerShell 5.1, elevated, on a throwaway virtual machine.
  Takes about a minute, and 200 MB in the folder given as -Out.

  Writes udf-250.vhd, udf-201.vhd and udf.json to that folder. Everything is
  read again after the disk was detached and attached, except the deleted
  files, which were read just before they were deleted.
#>
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Out)
$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'
'started'
if (Test-Path $Out) { throw "$Out is there already" }
New-Item -ItemType Directory -Force $Out | Out-Null
$Drive = 'X:'
function Disk-Part([string]$text) {
    $f = "$env:TEMP\udf-dp.txt"; $text | Set-Content $f -Encoding ascii
    $o = diskpart /s $f; if ($LASTEXITCODE) { throw "diskpart: $o" }; Start-Sleep 2
}
function Fill([string]$path, [int]$seed, [int]$n, [switch]$Append) {
    $b = New-Object byte[] $n; (New-Object Random $seed).NextBytes($b)
    $f = New-Object IO.FileStream $path, $(if ($Append) { 'Append' } else { 'Create' }), 'Write'
    $f.Write($b, 0, $n); $f.Flush($true); $f.Close()
}
function Hash([string]$path) { (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLower() }
# Times are FILETIME numbers, UTC.
function Read-Item($i) {
    $i.Refresh(); $dir = [bool]($i.Attributes -band [IO.FileAttributes]::Directory)
    $e = [ordered]@{ path = $i.FullName.Substring(2).Replace('\', '/'); dir = $dir; attributes = [int]$i.Attributes
        created = $i.CreationTimeUtc.ToFileTimeUtc(); modified = $i.LastWriteTimeUtc.ToFileTimeUtc(); accessed = $i.LastAccessTimeUtc.ToFileTimeUtc() }
    if (-not $dir) {
        $e.size = $i.Length; $e.sha256 = Hash $i.FullName
        $x = fsutil file queryextents $i.FullName 2>&1; $e.extents = @($x | ForEach-Object { "$_".Trim() } | Where-Object { $_ -match '^VCN' })
        $e.streams = @(Get-Item -LiteralPath $i.FullName -Stream * -ErrorAction SilentlyContinue | Where-Object Stream -ne ':$DATA' | ForEach-Object {
            $b = [byte[]](Get-Content -LiteralPath $i.FullName -Stream $_.Stream -Encoding Byte -ReadCount 0)
            [ordered]@{ name = $_.Stream; size = $_.Length; sha256 = [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($b)).Replace('-', '').ToLower() } })
    }
    $e
}
$t = [ordered]@{ made = [DateTime]::UtcNow.ToString('o'); build = [Environment]::OSVersion.Version.ToString() }
$t.volumes = @(foreach ($rev in '2.50', '2.01') {
    $name = 'udf-' + $rev.Replace('.', ''); $vhd = "$Out\$name.vhd"; $v = [ordered]@{ name = $name; revision = $rev }
    Disk-Part "create vdisk file=$vhd maximum=100 type=fixed`nselect vdisk file=$vhd`nattach vdisk`ncreate partition primary`nassign letter=X"
    $v.format = @(cmd /c "format $Drive /FS:UDF /R:$rev /Q /V:KNOWN /Y 2>&1" | ForEach-Object { "$_".Trim() } | Where-Object { $_ })
    if ($LASTEXITCODE) { throw "format: $($v.format)" }
    $p = Get-Partition -DriveLetter X; $v.partition = $p.Offset; $v.size = $p.Size
    'folder', 'folder\inner', 'empty folder' | ForEach-Object { New-Item -ItemType Directory "$Drive\$_" | Out-Null }
    Fill "$Drive\big.bin" 1 12000000
    Fill "$Drive\small.txt" 2 100
    Fill "$Drive\folder\two blocks.bin" 3 5000
    Fill "$Drive\folder\inner\deep.bin" 4 70000
    Fill "$Drive\folder\gone1.bin" 5 40000
    Fill "$Drive\gone2.bin" 6 900000
    Fill "$Drive\streams.txt" 7 300
    Fill "$Drive\$([char]0x014D)$([char]0x4E2D)$([char]0x6587).bin" 8 2048
    [IO.File]::Create("$Drive\empty.txt").Close()
    # Written in turns, so that neither is in one piece.
    foreach ($i in 1..20) { Fill "$Drive\pieces.bin" (100 + $i) 30000 -Append; Fill "$Drive\folder\between.bin" (200 + $i) 30000 -Append }
    try { Set-Content -LiteralPath "$Drive\streams.txt" -Stream 'known' -Value ([byte[]](1..200)) -Encoding Byte; $v.stream = 'written' } catch { $v.stream = "refused: $_" }
    (Get-Item "$Drive\small.txt").LastWriteTimeUtc = [DateTime]::new(2020, 2, 29, 12, 34, 56, [DateTimeKind]::Utc)
    Write-VolumeCache X
    $v.deleted = @(Get-Item "$Drive\folder\gone1.bin", "$Drive\gone2.bin" | ForEach-Object { Read-Item $_ })
    Remove-Item "$Drive\folder\gone1.bin", "$Drive\gone2.bin"
    Write-VolumeCache X
    Disk-Part "select vdisk file=$vhd`ndetach vdisk"
    Disk-Part "select vdisk file=$vhd`nattach vdisk"; Start-Sleep 5
    $w = Get-Volume -DriveLetter X; $v.label = $w.FileSystemLabel; $v.filesystem = $w.FileSystem; $v.free = $w.SizeRemaining; $v.capacity = $w.Size
    $v.files = @(Get-ChildItem "$Drive\" -Recurse -Force | Where-Object { $_.FullName -notmatch 'System Volume Information|\$RECYCLE' } | ForEach-Object { Read-Item $_ })
    Disk-Part "select vdisk file=$vhd`ndetach vdisk"
    $v
})
[IO.File]::WriteAllText("$Out\udf.json", (ConvertTo-Json $t -Depth 7), (New-Object Text.UTF8Encoding $false))
$t.volumes | ForEach-Object { "$($_.name): $($_.filesystem) '$($_.label)', $(@($_.files).Count) files and folders, $(@($_.deleted).Count) deleted, stream $($_.stream)"; $_.files | ForEach-Object { "  $($_.path) $($_.size) $(@($_.extents).Count) $($_.extents | Select-Object -First 1)" } }
'done'
