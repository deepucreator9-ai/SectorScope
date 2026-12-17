[CmdletBinding()]
param(
    [string]$Target,
    [switch]$RebuildTestImage
)

$ErrorActionPreference = 'Stop'

# Compile both C# engines into a single in-memory assembly once per session
if (-not ('SectorScope.NtfsMftEngine' -as [type])) {
    Add-Type -Path @(
        (Join-Path $PSScriptRoot 'src\RawDiskEngine.cs'),
        (Join-Path $PSScriptRoot 'src\NtfsMftEngine.cs')
    )
}

. (Join-Path $PSScriptRoot 'src\PartitionParser.ps1')
. (Join-Path $PSScriptRoot 'src\TestImageBuilder.ps1')
. (Join-Path $PSScriptRoot 'src\RecoveryWorkflows.ps1')

$defaultImg = Join-Path $PSScriptRoot 'test_corrupted.img'
if ($RebuildTestImage -or (-not $Target -and -not (Test-Path $defaultImg))) {
    New-TestDiskImage -Path $defaultImg
}
if (-not $Target) { $Target = $defaultImg }

# --- ANSI Palette (Dark Tactical HUD) ---
$E       = [char]27
$RST     = "$E[0m"
$BOLD    = "$E[1m"
$BG_BAR  = "$E[48;2;20;26;34m"
$BG_BADG = "$E[48;2;16;64;52m"
$BG_ERR  = "$E[48;2;92;24;24m"
$BG_HIT  = "$E[48;2;245;183;66m"
$FG_BLK  = "$E[38;2;12;16;22m"
$FG_CYAN = "$E[38;2;78;205;230m"
$FG_GRN  = "$E[38;2;86;211;140m"
$FG_AMB  = "$E[38;2;245;183;66m"
$FG_RED  = "$E[38;2;245;92;92m"
$FG_MAG  = "$E[38;2;186;138;245m"
$FG_WHT  = "$E[38;2;232;238;245m"
$FG_DIM  = "$E[38;2;92;104;120m"
$FG_NULL = "$E[38;2;54;62;74m"
$FG_SEP  = "$E[38;2;46;58;72m"

function Test-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p  = [Security.Principal.WindowsPrincipal]::new($id)
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Format-ByteSize([long]$Bytes) {
    if ($Bytes -ge 1TB) { return '{0:N2} TB' -f ($Bytes / 1TB) }
    if ($Bytes -ge 1GB) { return '{0:N2} GB' -f ($Bytes / 1GB) }
    if ($Bytes -ge 1MB) { return '{0:N2} MB' -f ($Bytes / 1MB) }
    if ($Bytes -ge 1KB) { return '{0:N1} KB' -f ($Bytes / 1KB) }
    return "$Bytes B"
}

function Get-EntropyTag([double]$Ent) {
    if ($Ent -lt 0.01) { return @{ Label = 'ZERO   '; Color = $FG_DIM } }
    if ($Ent -lt 2.50) { return @{ Label = 'SPARSE '; Color = $FG_CYAN } }
    if ($Ent -lt 6.20) { return @{ Label = 'STRUCT '; Color = $FG_GRN } }
    if ($Ent -lt 7.40) { return @{ Label = 'DENSE  '; Color = $FG_AMB } }
    return @{ Label = 'PACKED!'; Color = $FG_RED }
}

function Convert-SearchQueryToBytes([string]$Query) {
    $q = $Query.Trim()
    if (-not $q) { return $null }

    if ($q.StartsWith('hex:', [StringComparison]::OrdinalIgnoreCase) -or $q.StartsWith('0x', [StringComparison]::OrdinalIgnoreCase)) {
        $hexStr = $q -replace '^(hex:|0x)', '' -replace '[\s\-]', ''
        if (($hexStr.Length % 2) -ne 0 -or $hexStr -notmatch '^[0-9A-Fa-f]+$') {
            throw "Invalid hex byte pattern: '$Query'"
        }
        $bytes = [byte[]]::new($hexStr.Length / 2)
        for ($i = 0; $i -lt $bytes.Length; $i++) {
            $bytes[$i] = [Convert]::ToByte($hexStr.Substring($i * 2, 2), 16)
        }
        return $bytes
    }

    return [System.Text.Encoding]::ASCII.GetBytes($q)
}

function Read-InlinePrompt([string]$PromptText, [int]$Row, [int]$Width) {
    $sb = [System.Text.StringBuilder]::new()
    [Console]::Write("$E[$Row;1H$BG_BAR$FG_AMB$BOLD $PromptText $FG_WHT" + (' ' * [math]::Max(1, $Width - $PromptText.Length - 3)) + "$E[$Row;$($PromptText.Length + 3)H$E[?25h")
    while ($true) {
        $k = [Console]::ReadKey($true)
        if ($k.Key -eq 'Escape') {
            [Console]::Write("$E[?25l$RST")
            return $null
        }
        if ($k.Key -eq 'Enter') {
            [Console]::Write("$E[?25l$RST")
            return $sb.ToString().Trim()
        }
        if ($k.Key -eq 'Backspace') {
            if ($sb.Length -gt 0) {
                $sb.Length -= 1
                [Console]::Write("`b `b")
            }
            continue
        }
        if ($k.KeyChar -ge [char]32 -and $k.KeyChar -le [char]126) {
            [void]$sb.Append($k.KeyChar)
            [Console]::Write($k.KeyChar)
        }
    }
}

function Show-KernelDrivePicker([string]$DefaultImagePath) {
    $choices = [System.Collections.Generic.List[object]]::new()
    $choices.Add([PSCustomObject]@{
        Category = 'IMAGE'
        Path     = $DefaultImagePath
        Size     = if (Test-Path $DefaultImagePath) { Format-ByteSize (Get-Item $DefaultImagePath).Length } else { '4.00 MB' }
        Info     = 'Synthetic Test Disk (Safe / Non-Admin)'
        Status   = 'OK'
    })

    $probed = [SectorScope.DeviceProber]::EnumerateKernelDevices()
    foreach ($d in $probed) {
        $choices.Add([PSCustomObject]@{
            Category = $d.Category
            Path     = $d.DevicePath
            Size     = if ($d.SizeBytes -gt 0) { Format-ByteSize $d.SizeBytes } else { '---' }
            Info     = "$($d.Model) [$($d.BusType) / $($d.SectorSize)B]"
            Status   = $d.StatusNote
        })
    }

    $sel = 0
    while ($true) {
        $h = [math]::Max(18, [Console]::WindowHeight)
        $maxShow = [math]::Max(6, $h - 9)
        $startIdx = [math]::Max(0, $sel - [int]($maxShow / 2))
        if (($startIdx + $maxShow) -gt $choices.Count) {
            $startIdx = [math]::Max(0, $choices.Count - $maxShow)
        }
        $endIdx = [math]::Min($choices.Count - 1, $startIdx + $maxShow - 1)

        $sb = [System.Text.StringBuilder]::new()
        [void]$sb.Append("$E[2J$E[H$BG_BAR$FG_CYAN$BOLD  SECTORSCOPE // KERNEL DEVICE PROBER (BYPASSES WMI / DISK MGR)  $RST`n`n")
        if (-not (Test-IsAdmin)) {
            [void]$sb.Append("  $FG_AMB[!] Not elevated: physical drives & raw volumes require Administrator shell.$RST`n`n")
        } else {
            [void]$sb.Append("  $FG_GRN[ADMIN] Direct QueryDosDeviceW + IOCTL_DISK_GET_LENGTH_INFO active.$RST`n`n")
        }

        for ($i = $startIdx; $i -le $endIdx; $i++) {
            $c = $choices[$i]
            $ptr = if ($i -eq $sel) { "$FG_AMB>$RST" } else { ' ' }
            $rowBg = if ($i -eq $sel) { $BG_BAR } else { '' }
            $stClr = if ($c.Status -eq 'OK') { $FG_GRN } else { $FG_RED }
            $shortPath = if ($c.Path.Length -gt 28) { $c.Path.Substring(0, 25) + '...' } else { $c.Path }
            [void]$sb.Append(("$rowBg $ptr $FG_DIM{0,-8}$RST$rowBg $FG_WHT{1,-28}$RST$rowBg $FG_CYAN{2,10}$RST$rowBg  $stClr{3,-12}$RST$rowBg $FG_DIM{4}$RST$E[K`n" -f `
                $c.Category, $shortPath, $c.Size, $c.Status, $c.Info))
        }

        [void]$sb.Append("`n  $FG_DIM [Up/Dn] Select  [Enter] Open  [M] Type Manual Path (\\.\PhysicalDriveN or .img)  [Esc] Cancel$RST")
        [Console]::Write($sb.ToString())

        $k = [Console]::ReadKey($true)
        switch ($k.Key) {
            'Escape'    { [Console]::Write("$E[2J"); return $null }
            'UpArrow'   { if ($sel -gt 0) { $sel-- } }
            'DownArrow' { if ($sel -lt ($choices.Count - 1)) { $sel++ } }
            'Enter'     { [Console]::Write("$E[2J"); return $choices[$sel].Path }
            'M' {
                [Console]::Write("`n`n  $FG_AMB Enter raw device or image path (e.g. \\.\PhysicalDrive2 or D:\clone.img):$RST`n  > ")
                $manual = Read-ConsoleLineSafe -DefaultValue ''
                [Console]::Write("$E[2J")
                if ($manual) { return $manual }
            }
        }
    }
}

function Show-VbrInspector($VbrInfo) {
    $sb = [System.Text.StringBuilder]::new()
    [void]$sb.Append("$E[2J$E[H$BG_BAR$FG_CYAN$BOLD  SECTORSCOPE // VOLUME BOOT RECORD INSPECTOR  $RST`n`n")
    [void]$sb.Append("  $FG_GRN$BOLD $($VbrInfo.Type)$RST`n")
    [void]$sb.Append("  $FG_SEP" + ('-' * 64) + "$RST`n")

    foreach ($kv in $VbrInfo.Fields.GetEnumerator()) {
        [void]$sb.Append(("  $FG_DIM{0,-20}$RST : $FG_WHT{1}$RST`n" -f $kv.Key, $kv.Value))
    }

    [void]$sb.Append("`n  $FG_SEP" + ('-' * 64) + "$RST`n")
    if ($null -ne $VbrInfo.JumpHintLba) {
        [void]$sb.Append("  $FG_AMB[J]$RST Jump straight to $($VbrInfo.JumpHintLbl) (LBA $($VbrInfo.JumpHintLba))    $FG_DIM[Any other key] Return$RST")
    } else {
        [void]$sb.Append("  $FG_DIM Press any key to return to HUD.$RST")
    }
    [Console]::Write($sb.ToString())

    $k = [Console]::ReadKey($true)
    [Console]::Write("$E[2J")
    if ($k.Key -eq 'J' -and $null -ne $VbrInfo.JumpHintLba) {
        return [long]$VbrInfo.JumpHintLba
    }
    return $null
}

function Show-BadSectorLog([System.Collections.Generic.HashSet[long]]$BadSet, [int]$SectorSize) {
    $sb = [System.Text.StringBuilder]::new()
    [void]$sb.Append("$E[2J$E[H$BG_BAR$FG_CYAN$BOLD  SECTORSCOPE // BAD-SECTOR LOG  $RST`n`n")
    if ($BadSet.Count -eq 0) {
        [void]$sb.Append("  $FG_GRN 0 unreadable sectors encountered in this session.$RST`n")
    } else {
        $sorted = @($BadSet | Sort-Object)
        [void]$sb.Append("  $FG_RED $($sorted.Count) unreadable sector(s) recorded:$RST`n`n")
        $limit = [math]::Min(40, $sorted.Count)
        for ($i = 0; $i -lt $limit; $i++) {
            [void]$sb.Append(("    $FG_AMB LBA {0,-12}$RST $FG_DIM(offset 0x{1:X10})$RST`n" -f $sorted[$i], ($sorted[$i] * $SectorSize)))
        }
        if ($sorted.Count -gt $limit) {
            [void]$sb.Append("    $FG_DIM ... and $($sorted.Count - $limit) more.$RST`n")
        }
    }
    [void]$sb.Append("`n  $FG_DIM Press any key to return to HUD.$RST")
    [Console]::Write($sb.ToString())
    [void][Console]::ReadKey($true)
    [Console]::Write("$E[2J")
}

# --- Main State ---
$reader       = [SectorScope.RawDiskReader]::new($Target)
$layout       = Get-PartitionLayout -Reader $reader
$badSectorLog = [System.Collections.Generic.HashSet[long]]::new()
$currentLba   = 0L
$rowOffset    = 0
$statusMsg    = 'v2.0 Ready (GENERIC_READ). [M] Raw $MFT, [C] Carve+Text, [I] Clone, [D] Kernel Probe.'
$cachedLba    = -1L
$sectorRes    = $null
$sectorEnt    = 0.0
$sectorSigs   = @()

$lastSearchBytes = $null
$lastSearchLabel = ''
$matchOffset     = -1L
$matchLength     = 0

function Invoke-SearchFrom([long]$StartByte, [int]$HudRow, [int]$HudWidth) {
    $cb = [Func[long, long, bool]]{
        param($done, $total)
        if ([Console]::KeyAvailable) {
            $k = [Console]::ReadKey($true)
            if ($k.Key -eq 'Escape') { return $false }
        }
        $pct = if ($total -gt 0) { [math]::Round(($done / $total) * 100, 1) } else { 0 }
        [Console]::Write("$E[$HudRow;1H$BG_BAR$FG_AMB Searching '$lastSearchLabel'... $pct% ([Esc] cancel)" + (' ' * 20) + "$RST")
        return $true
    }
    return $reader.FindPattern($lastSearchBytes, $StartByte, $cb)
}

try {
    [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
    [Console]::Write("$E[?1049h$E[?25l")

    $running = $true
    while ($running) {
        $w = [math]::Max(80, [Console]::WindowWidth)
        $h = [math]::Max(20, [Console]::WindowHeight)

        if ($currentLba -ne $cachedLba) {
            $sectorRes  = $reader.ReadSectors($currentLba, 1)
            if (-not $sectorRes.Success) { [void]$badSectorLog.Add($currentLba) }
            $sectorEnt  = [SectorScope.RawDiskReader]::CalculateEntropy($sectorRes.Data, $sectorRes.BytesRead)
            $sectorSigs = Find-SectorSignatures -Bytes $sectorRes.Data -Length $sectorRes.BytesRead
            $cachedLba  = $currentLba
        }

        $rowsPerSector = [int][math]::Ceiling($reader.SectorSize / 16)
        $hexHeaderRows = 5
        $footerRows    = 2
        $visibleRows   = [math]::Max(4, $h - $hexHeaderRows - $footerRows)
        $maxRowOffset  = [math]::Max(0, $rowsPerSector - $visibleRows)
        if ($rowOffset -gt $maxRowOffset) { $rowOffset = $maxRowOffset }
        if ($rowOffset -lt 0) { $rowOffset = 0 }

        $showSidePanel = ($w -ge 108)
        $sideStartCol  = 78
        $sideWidth     = $w - $sideStartCol - 1

        $frame = [System.Text.StringBuilder]::new(8192)
        [void]$frame.Append("$E[H")

        # --- Row 1: Top HUD Bar ---
        $shortTarget = if ($reader.IsPhysicalDevice) { $reader.TargetPath } else { Split-Path $reader.TargetPath -Leaf }
        $leftHdr = " SECTORSCOPE v2.0  |  $shortTarget  |  $(Format-ByteSize $reader.DiskSize) ($($reader.SectorSize)B/sec) "
        $badBadge = if ($badSectorLog.Count -gt 0) { " [BAD:$($badSectorLog.Count)] " } else { '' }
        $rightBadge = ' [READ-ONLY] '
        $pad1 = [math]::Max(1, $w - $leftHdr.Length - $badBadge.Length - $rightBadge.Length)
        [void]$frame.Append("$BG_BAR$FG_CYAN$BOLD$leftHdr" + (' ' * $pad1))
        if ($badBadge) { [void]$frame.Append("$BG_ERR$FG_WHT$BOLD$badBadge") }
        [void]$frame.Append("$BG_BADG$FG_GRN$BOLD$rightBadge$RST`n")

        # --- Row 2: Telemetry Strip ---
        $byteAddr = $currentLba * $reader.SectorSize
        $entInfo  = Get-EntropyTag $sectorEnt
        $barFill  = [int][math]::Round(($sectorEnt / 8.0) * 10)
        $entBar   = ('#' * $barFill) + ('.' * (10 - $barFill))
        $maxLba   = [math]::Max(0, $reader.TotalSectors - 1)
        $telLine  = (" LBA: {0} / {1}   OFFSET: 0x{2:X10}   ENTROPY: {3:F2} b/B [{4}] {5}" -f `
            $currentLba, $maxLba, $byteAddr, $sectorEnt, $entBar, $entInfo.Label)
        $telPad   = [math]::Max(0, $w - $telLine.Length)
        [void]$frame.Append("$FG_WHT LBA: $FG_CYAN$BOLD$currentLba$RST$FG_DIM / $maxLba$RST   $FG_DIM OFFSET:$RST $FG_WHT$('0x{0:X10}' -f $byteAddr)$RST   $FG_DIM ENTROPY:$RST $($entInfo.Color)$('{0:F2}' -f $sectorEnt) b/B [$entBar] $($entInfo.Label)$RST" + (' ' * $telPad) + "`n")

        # --- Row 3: Separator ---
        [void]$frame.Append("$FG_SEP" + ('-' * $w) + "$RST`n")

        # --- Row 4: Column Headers ---
        $hexColHdr = "  OFFSET   | 00 01 02 03 04 05 06 07  08 09 0A 0B 0C 0D 0E 0F | ASCII"
        if ($showSidePanel) {
            $padHdr = [math]::Max(1, $sideStartCol - $hexColHdr.Length)
            [void]$frame.Append("$FG_DIM$hexColHdr" + (' ' * $padHdr) + "$FG_SEP|$RST $FG_CYAN$BOLD PARTITIONS & SECTOR INTEL$RST$E[K`n")
        } else {
            [void]$frame.Append("$FG_DIM$hexColHdr$RST$E[K`n")
        }

        # --- Right-Side Panel ---
        $sideLines = [System.Collections.Generic.List[string]]::new()
        if ($showSidePanel) {
            $sideLines.Add("$FG_DIM Scheme:$RST $FG_WHT$($layout.Scheme)$RST")
            if ($layout.DiskGuid) {
                $sideLines.Add("$FG_DIM GUID:  $RST $FG_DIM$($layout.DiskGuid.Substring(0, 18))...$RST")
            }
            $sideLines.Add("$FG_SEP" + ('-' * [math]::Max(10, $sideWidth - 1)) + "$RST")

            if ($layout.Partitions.Count -eq 0) {
                $sideLines.Add("$FG_AMB No partitions parsed.$RST")
                $sideLines.Add("$FG_DIM Tip: press [M] for raw `$MFT hunt.$RST")
            } else {
                foreach ($p in $layout.Partitions) {
                    $activeMark = if ($currentLba -ge $p.StartLba -and $currentLba -le $p.EndLba) { "$FG_GRN>" } else { ' ' }
                    $bootMark   = if ($p.Bootable) { '*' } else { ' ' }
                    $pText = "{0}[{1}]{2} {3} ({4}MB)" -f $activeMark, $p.Index, $bootMark, $p.Type, $p.SizeMB
                    if ($pText.Length -gt ($sideWidth + 10)) { $pText = $pText.Substring(0, $sideWidth + 7) + '...' }
                    $sideLines.Add("$FG_WHT$pText$RST")
                    $sideLines.Add("$FG_DIM     LBA $($p.StartLba) .. $($p.EndLba)$RST")
                }
            }

            $sideLines.Add("$FG_SEP" + ('-' * [math]::Max(10, $sideWidth - 1)) + "$RST")
            $sideLines.Add("$FG_CYAN$BOLD SECTOR SIGNATURES$RST")
            if ($sectorSigs.Count -eq 0) {
                $sideLines.Add("$FG_DIM (none detected in this sector)$RST")
            } else {
                foreach ($s in $sectorSigs) {
                    $sideLines.Add("$FG_AMB + $s$RST")
                }
            }

            if ($lastSearchBytes) {
                $sideLines.Add("$FG_SEP" + ('-' * [math]::Max(10, $sideWidth - 1)) + "$RST")
                $sideLines.Add("$FG_DIM Search:$RST $FG_AMB$lastSearchLabel$RST $FG_DIM([N] next)$RST")
            }

            if ($layout.Warnings.Count -gt 0) {
                $sideLines.Add("$FG_SEP" + ('-' * [math]::Max(10, $sideWidth - 1)) + "$RST")
                foreach ($warn in $layout.Warnings) {
                    $sideLines.Add("$FG_RED ! $warn$RST")
                }
            }
        }

        # --- Hex Grid ---
        for ($r = 0; $r -lt $visibleRows; $r++) {
            $secRow = $rowOffset + $r
            $line   = [System.Text.StringBuilder]::new(220)

            if (-not $sectorRes.Success -and $r -eq 0) {
                [void]$line.Append("  $BG_ERR$FG_WHT$BOLD READ ERROR: $($sectorRes.ErrorMessage) $RST")
            }
            elseif ($secRow -lt $rowsPerSector -and $sectorRes.Success) {
                $baseIdx = $secRow * 16
                $absOff  = $byteAddr + $baseIdx
                [void]$line.Append((" $FG_DIM{0:X8}$RST $FG_SEP|$RST " -f $absOff))

                $asciiBuf = [System.Text.StringBuilder]::new(96)
                for ($c = 0; $c -lt 16; $c++) {
                    if ($c -eq 8) { [void]$line.Append(' ') }
                    $idx = $baseIdx + $c
                    if ($idx -lt $sectorRes.BytesRead) {
                        $val = $sectorRes.Data[$idx]
                        $absByte = $byteAddr + $idx
                        $isHit = ($matchOffset -ge 0 -and $absByte -ge $matchOffset -and $absByte -lt ($matchOffset + $matchLength))
                        $ch = if ($val -ge 0x20 -and $val -le 0x7E) { [char]$val } else { '.' }

                        if ($isHit) {
                            [void]$line.Append(("$BG_HIT$FG_BLK$BOLD{0:X2}$RST " -f $val))
                            [void]$asciiBuf.Append("$BG_HIT$FG_BLK$BOLD$ch$RST")
                        }
                        elseif ($val -eq 0x00) {
                            [void]$line.Append("$FG_NULL" + '00 ')
                            [void]$asciiBuf.Append("$FG_NULL.")
                        }
                        elseif ($val -eq 0xFF) {
                            [void]$line.Append("$FG_AMB" + 'FF ')
                            [void]$asciiBuf.Append("$FG_AMB.")
                        }
                        elseif ($val -ge 0x20 -and $val -le 0x7E) {
                            [void]$line.Append(("$FG_CYAN{0:X2} " -f $val))
                            [void]$asciiBuf.Append("$FG_WHT$ch")
                        }
                        else {
                            [void]$line.Append(("$FG_MAG{0:X2} " -f $val))
                            [void]$asciiBuf.Append("$FG_DIM.")
                        }
                    } else {
                        [void]$line.Append('   ')
                        [void]$asciiBuf.Append(' ')
                    }
                }
                [void]$line.Append("$FG_SEP|$RST " + $asciiBuf.ToString() + $RST)
            }

            if ($showSidePanel) {
                [void]$line.Append("$E[$($r + 5);$($sideStartCol)H$FG_SEP|$RST ")
                if ($r -lt $sideLines.Count) {
                    [void]$line.Append($sideLines[$r])
                }
            }

            [void]$frame.Append($line.ToString() + "$E[K`n")
        }

        # --- Footer ---
        [void]$frame.Append("$E[$($h - 1);1H$FG_SEP" + ('-' * $w) + "$RST")
        [void]$frame.Append("$E[$($h - 1);3H $FG_DIM$statusMsg $RST")

        $dock = " [G] Goto [P] Part [/] Find [N] Next [V] VBR [M] Raw MFT [C] Carve+Txt [I] Clone [B] BadLog [D] Devices [Q] Quit "
        if ($dock.Length -gt $w) { $dock = $dock.Substring(0, $w) }
        $dockPad = [math]::Max(0, $w - $dock.Length)
        [void]$frame.Append("$E[$h;1H$BG_BAR$FG_WHT$dock" + (' ' * $dockPad) + $RST)

        [Console]::Write($frame.ToString())

        # --- Input Handling ---
        $key = [Console]::ReadKey($true)

        if ($key.KeyChar -eq '/') {
            $inp = Read-InlinePrompt -PromptText 'Find ASCII (e.g. NTFS) or Hex (e.g. hex:52 49 46 46):' -Row $h -Width $w
            if ($inp) {
                try {
                    $lastSearchBytes = Convert-SearchQueryToBytes $inp
                    $lastSearchLabel = $inp
                    $hit = Invoke-SearchFrom -StartByte ($currentLba * $reader.SectorSize) -HudRow $h -HudWidth $w
                    foreach ($bad in $hit.BadSectors) { [void]$badSectorLog.Add($bad) }
                    if ($hit.Found) {
                        $currentLba  = $hit.Lba
                        $matchOffset = $hit.ByteOffset
                        $matchLength = $lastSearchBytes.Length
                        $hitRow      = [int][math]::Floor($hit.SectorOffset / 16)
                        $rowOffset   = [math]::Max(0, $hitRow - 2)
                        $statusMsg   = "Match at LBA $($hit.Lba) +0x$($hit.SectorOffset.ToString('X3')) (Press [N] for next)."
                    } elseif ($hit.Cancelled) {
                        $statusMsg = 'Search aborted.'
                    } else {
                        $matchOffset = -1L
                        $statusMsg   = "Pattern '$inp' not found from LBA $currentLba to end."
                    }
                } catch {
                    $statusMsg = $_.Exception.Message
                }
            }
            continue
        }

        switch ($key.Key) {
            'Q'      { $running = $false }
            'Escape' { $running = $false }
            'DownArrow' {
                if ($rowOffset -lt $maxRowOffset) { $rowOffset++ }
                elseif ($currentLba -lt ($reader.TotalSectors - 1)) { $currentLba++; $rowOffset = 0 }
            }
            'UpArrow' {
                if ($rowOffset -gt 0) { $rowOffset-- }
                elseif ($currentLba -gt 0) { $currentLba--; $rowOffset = $maxRowOffset }
            }
            'RightArrow' {
                if ($currentLba -lt ($reader.TotalSectors - 1)) { $currentLba++; $rowOffset = 0 }
            }
            'LeftArrow' {
                if ($currentLba -gt 0) { $currentLba--; $rowOffset = 0 }
            }
            'PageDown' {
                $currentLba = [math]::Min([math]::Max(0, $reader.TotalSectors - 1), $currentLba + 16)
                $rowOffset = 0
            }
            'PageUp' {
                $currentLba = [math]::Max(0, $currentLba - 16)
                $rowOffset = 0
            }
            'Home' { $currentLba = 0; $rowOffset = 0 }
            'End'  { $currentLba = [math]::Max(0, $reader.TotalSectors - 1); $rowOffset = 0 }
            'N' {
                if (-not $lastSearchBytes) {
                    $statusMsg = 'No active search. Press [/] first.'
                } else {
                    $nextStart = if ($matchOffset -ge 0) { $matchOffset + 1 } else { ($currentLba * $reader.SectorSize) + 1 }
                    $hit = Invoke-SearchFrom -StartByte $nextStart -HudRow $h -HudWidth $w
                    foreach ($bad in $hit.BadSectors) { [void]$badSectorLog.Add($bad) }
                    if ($hit.Found) {
                        $currentLba  = $hit.Lba
                        $matchOffset = $hit.ByteOffset
                        $matchLength = $lastSearchBytes.Length
                        $hitRow      = [int][math]::Floor($hit.SectorOffset / 16)
                        $rowOffset   = [math]::Max(0, $hitRow - 2)
                        $statusMsg   = "Next match at LBA $($hit.Lba) +0x$($hit.SectorOffset.ToString('X3'))."
                    } elseif ($hit.Cancelled) {
                        $statusMsg = 'Search aborted.'
                    } else {
                        $statusMsg = "No further matches for '$lastSearchLabel'."
                    }
                }
            }
            'V' {
                $vbr = Get-VolumeBootInfo -Bytes $sectorRes.Data -Length $sectorRes.BytesRead -CurrentLba $currentLba
                if (-not $vbr) {
                    $statusMsg = "LBA $currentLba is not an NTFS or FAT32 Volume Boot Record."
                } else {
                    $jumpTarget = Show-VbrInspector -VbrInfo $vbr
                    if ($null -ne $jumpTarget -and $jumpTarget -ge 0 -and $jumpTarget -lt $reader.TotalSectors) {
                        $currentLba = $jumpTarget
                        $rowOffset  = 0
                        $statusMsg  = "Jumped to $($vbr.JumpHintLbl) at LBA $currentLba."
                    }
                }
            }
            'M' {
                $statusMsg = Invoke-MftRecoveryWorkflow -Reader $reader -DefaultOutputRoot $PSScriptRoot -BadSectorLog $badSectorLog
            }
            'C' {
                $statusMsg = Invoke-CarveWorkflow -Reader $reader -DefaultOutputRoot $PSScriptRoot -BadSectorLog $badSectorLog
            }
            'I' {
                $statusMsg = Invoke-CloneWorkflow -Reader $reader -DefaultOutputRoot $PSScriptRoot -BadSectorLog $badSectorLog
            }
            'B' {
                Show-BadSectorLog -BadSet $badSectorLog -SectorSize $reader.SectorSize
            }
            'G' {
                $inp = Read-InlinePrompt -PromptText 'Goto LBA (e.g. 2080) or Hex Byte Offset (e.g. 0x104000):' -Row $h -Width $w
                if ($inp) {
                    try {
                        if ($inp.StartsWith('0x', [StringComparison]::OrdinalIgnoreCase)) {
                            $off = [Convert]::ToInt64($inp.Substring(2), 16)
                            $targetLba = [int64][math]::Floor($off / $reader.SectorSize)
                        } else {
                            $targetLba = [int64]$inp
                        }
                        if ($targetLba -ge 0 -and $targetLba -lt $reader.TotalSectors) {
                            $currentLba = $targetLba
                            $rowOffset  = 0
                            $statusMsg  = "Jumped to LBA $currentLba."
                        } else {
                            $statusMsg = "Out of range (0 .. $($reader.TotalSectors - 1))."
                        }
                    } catch {
                        $statusMsg = "Invalid offset: '$inp'"
                    }
                }
            }
            'P' {
                if ($layout.Partitions.Count -eq 0) {
                    $statusMsg = 'No parsed partitions on this target.'
                } else {
                    $inp = Read-InlinePrompt -PromptText "Jump to Partition # (1..$($layout.Partitions.Count)):" -Row $h -Width $w
                    if ($inp) {
                        $pNum = 0
                        if ([int]::TryParse($inp, [ref]$pNum)) {
                            $match = $layout.Partitions | Where-Object { $_.Index -eq $pNum } | Select-Object -First 1
                            if ($match) {
                                $currentLba = $match.StartLba
                                $rowOffset  = 0
                                $statusMsg  = "Jumped to Partition #$($match.Index) ($($match.Type)) at LBA $currentLba."
                            } else {
                                $statusMsg = "Partition #$pNum not found."
                            }
                        }
                    }
                }
            }
            'D' {
                $newTarget = Show-KernelDrivePicker -DefaultImagePath $defaultImg
                if ($newTarget) {
                    try {
                        $newReader = [SectorScope.RawDiskReader]::new($newTarget)
                        $reader.Dispose()
                        $reader      = $newReader
                        $layout      = Get-PartitionLayout -Reader $reader
                        $currentLba  = 0
                        $rowOffset   = 0
                        $cachedLba   = -1
                        $matchOffset = -1
                        $badSectorLog.Clear()
                        $statusMsg   = "Switched target to $newTarget."
                    } catch {
                        $statusMsg = $_.Exception.Message
                    }
                }
            }
        }
    }
}
finally {
    [Console]::Write("$RST$E[?25h$E[?1049l")
    $reader.Dispose()
}
