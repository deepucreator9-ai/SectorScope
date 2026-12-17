function Get-StructuralCarveSignatures {
    return ,([SectorScope.CarveSignature[]]@(
        [SectorScope.CarveSignature]@{
            Name = 'PNG'; Extension = 'png'; HeaderOffset = 0
            Header = [byte[]]@(0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A)
            Footer = [byte[]]@(0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82)
            FooterExtraBytes = 0; MaxSizeBytes = 25MB; Mode = [SectorScope.CarveMode]::Footer
        },
        [SectorScope.CarveSignature]@{
            Name = 'JPEG'; Extension = 'jpg'; HeaderOffset = 0
            Header = [byte[]]@(0xFF, 0xD8, 0xFF)
            Footer = [byte[]]@(0xFF, 0xD9)
            FooterExtraBytes = 0; MaxSizeBytes = 30MB; Mode = [SectorScope.CarveMode]::Jpeg
        },
        [SectorScope.CarveSignature]@{
            Name = 'GIF'; Extension = 'gif'; HeaderOffset = 0
            Header = [byte[]]@(0x47, 0x49, 0x46, 0x38, 0x39, 0x61)
            Footer = [byte[]]@(0x00, 0x3B)
            FooterExtraBytes = 0; MaxSizeBytes = 20MB; Mode = [SectorScope.CarveMode]::Footer
        },
        [SectorScope.CarveSignature]@{
            Name = 'BMP'; Extension = 'bmp'; HeaderOffset = 0
            Header = [byte[]]@(0x42, 0x4D)
            Footer = $null
            FooterExtraBytes = 0; MaxSizeBytes = 40MB; Mode = [SectorScope.CarveMode]::Bmp
        },
        [SectorScope.CarveSignature]@{
            Name = 'PDF'; Extension = 'pdf'; HeaderOffset = 0
            Header = [byte[]]@(0x25, 0x50, 0x44, 0x46, 0x2D)
            Footer = [byte[]]@(0x25, 0x25, 0x45, 0x4F, 0x46)
            FooterExtraBytes = 0; MaxSizeBytes = 60MB; Mode = [SectorScope.CarveMode]::Footer
        },
        [SectorScope.CarveSignature]@{
            Name = 'ZIP/Office'; Extension = 'zip'; HeaderOffset = 0
            Header = [byte[]]@(0x50, 0x4B, 0x03, 0x04)
            Footer = [byte[]]@(0x50, 0x4B, 0x05, 0x06)
            FooterExtraBytes = 18; MaxSizeBytes = 80MB; Mode = [SectorScope.CarveMode]::Zip
        },
        [SectorScope.CarveSignature]@{
            Name = '7-Zip'; Extension = '7z'; HeaderOffset = 0
            Header = [byte[]]@(0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C)
            Footer = $null
            FooterExtraBytes = 0; MaxSizeBytes = 100MB; Mode = [SectorScope.CarveMode]::SevenZip
        },
        [SectorScope.CarveSignature]@{
            Name = 'RAR5'; Extension = 'rar'; HeaderOffset = 0
            Header = [byte[]]@(0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x01, 0x00)
            Footer = [byte[]]@(0x1D, 0x77, 0x56, 0x51, 0x03, 0x05, 0x04, 0x00)
            FooterExtraBytes = 0; MaxSizeBytes = 100MB; Mode = [SectorScope.CarveMode]::Footer
        },
        [SectorScope.CarveSignature]@{
            Name = 'RIFF'; Extension = 'riff'; HeaderOffset = 0
            Header = [byte[]]@(0x52, 0x49, 0x46, 0x46)
            Footer = $null
            FooterExtraBytes = 0; MaxSizeBytes = 150MB; Mode = [SectorScope.CarveMode]::Riff
        },
        [SectorScope.CarveSignature]@{
            Name = 'MP4/MOV'; Extension = 'mp4'; HeaderOffset = 4
            Header = [byte[]]@(0x66, 0x74, 0x79, 0x70)
            Footer = $null
            FooterExtraBytes = 0; MaxSizeBytes = 250MB; Mode = [SectorScope.CarveMode]::Mp4Box
        },
        [SectorScope.CarveSignature]@{
            Name = 'SQLite'; Extension = 'sqlite'; HeaderOffset = 0
            Header = [byte[]]@(0x53, 0x51, 0x4C, 0x69, 0x74, 0x65, 0x20, 0x66, 0x6F, 0x72, 0x6D, 0x61, 0x74, 0x20, 0x33, 0x00)
            Footer = $null
            FooterExtraBytes = 0; MaxSizeBytes = 100MB; Mode = [SectorScope.CarveMode]::Sqlite
        },
        [SectorScope.CarveSignature]@{
            Name = 'PE/EXE'; Extension = 'exe'; HeaderOffset = 0
            Header = [byte[]]@(0x4D, 0x5A)
            Footer = $null
            FooterExtraBytes = 0; MaxSizeBytes = 40MB; Mode = [SectorScope.CarveMode]::PeExe
        }
    ))
}

function Test-SafeRecoveryDestination {
    param(
        [Parameter(Mandatory)]
        [SectorScope.RawDiskReader]$Reader,
        [Parameter(Mandatory)]
        [string]$OutputPath
    )

    if (-not $Reader.IsPhysicalDevice) {
        return [PSCustomObject]@{ Safe = $true; Reason = 'Image source' }
    }

    if ($Reader.TargetPath -match 'PhysicalDrive(\d+)$') {
        $srcDiskNum = [int]$Matches[1]
        try {
            $fullPath = [System.IO.Path]::GetFullPath($OutputPath)
            $root = [System.IO.Path]::GetPathRoot($fullPath)
            if ($root -match '^([A-Za-z]):') {
                $driveLetter = $Matches[1]
                $part = Get-Partition -DriveLetter $driveLetter -ErrorAction Stop | Select-Object -First 1
                if ($part -and $part.DiskNumber -eq $srcDiskNum) {
                    return [PSCustomObject]@{
                        Safe   = $false
                        Reason = "BLOCKED: '$fullPath' is on PhysicalDrive$srcDiskNum (the exact drive being recovered). Pick a different physical drive."
                    }
                }
            }
        } catch { }
    }

    return [PSCustomObject]@{ Safe = $true; Reason = 'Distinct physical target' }
}

function Read-ConsoleLineSafe {
    param([string]$DefaultValue = '')
    $E = [char]27
    $buf = [System.Text.StringBuilder]::new()
    [Console]::Write("$E[?25h")
    while ($true) {
        $k = [Console]::ReadKey($true)
        if ($k.Key -eq 'Escape') {
            [Console]::Write("$E[?25l`n")
            return $null
        }
        if ($k.Key -eq 'Enter') {
            [Console]::Write("$E[?25l`n")
            $val = $buf.ToString().Trim()
            if (-not $val) { return $DefaultValue }
            return $val
        }
        if ($k.Key -eq 'Backspace') {
            if ($buf.Length -gt 0) {
                $buf.Length -= 1
                [Console]::Write("`b `b")
            }
            continue
        }
        if ($k.KeyChar -ge [char]32 -and $k.KeyChar -le [char]126) {
            [void]$buf.Append($k.KeyChar)
            [Console]::Write($k.KeyChar)
        }
    }
}

function Write-RecoveryManifests {
    param(
        [string]$OutDir,
        [SectorScope.RawDiskReader]$Reader,
        [long]$BytesScanned,
        [AllowEmptyCollection()]
        [object[]]$BadSectors,
        [AllowEmptyCollection()]
        [object[]]$Results
    )

    $csvPath  = Join-Path $OutDir 'manifest.csv'
    $jsonPath = Join-Path $OutDir 'manifest.json'

    if ($Results.Count -gt 0) {
        $Results | Select-Object Index, TypeName, Extension, StartLba, StartOffset, BytesWritten, Intact, BadSectorsHit, Sha256, OutputFile, Error |
            Export-Csv -Path $csvPath -Encoding UTF8
    }

    $manifestObj = [PSCustomObject]@{
        GeneratedAtUtc = (Get-Date).ToUniversalTime().ToString('o')
        SourceTarget   = $Reader.TargetPath
        SectorSize     = $Reader.SectorSize
        BytesScanned   = $BytesScanned
        BadSectors     = @($BadSectors)
        RecoveredFiles = @($Results)
    }
    $manifestObj | ConvertTo-Json -Depth 5 | Set-Content -Path $jsonPath -Encoding UTF8

    if ($BadSectors.Count -gt 0) {
        $badPath = Join-Path $OutDir 'bad_sectors.log'
        ($BadSectors | Sort-Object -Unique) | Set-Content -Path $badPath -Encoding UTF8
    }
}

function Invoke-CloneWorkflow {
    param(
        [Parameter(Mandatory)]
        [SectorScope.RawDiskReader]$Reader,
        [Parameter(Mandatory)]
        [string]$DefaultOutputRoot,
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [System.Collections.Generic.HashSet[long]]$BadSectorLog
    )

    $E = [char]27; $RST = "$E[0m"; $BOLD = "$E[1m"
    $BG_BAR = "$E[48;2;20;26;34m"
    $FG_CYAN = "$E[38;2;78;205;230m"; $FG_GRN = "$E[38;2;86;211;140m"
    $FG_AMB = "$E[38;2;245;183;66m"; $FG_RED = "$E[38;2;245;92;92m"
    $FG_WHT = "$E[38;2;232;238;245m"; $FG_DIM = "$E[38;2;92;104;120m"

    [Console]::Write("$E[2J$E[H$BG_BAR$FG_CYAN$BOLD  SECTORSCOPE // FORENSIC DISK IMAGER (CLONE-FIRST)  $RST`n`n")
    [Console]::Write("  $FG_WHT Source: $FG_CYAN$($Reader.TargetPath)$RST  $FG_DIM($([math]::Round($Reader.DiskSize / 1MB, 2)) MB, $($Reader.SectorSize)B/sec)$RST`n")
    [Console]::Write("  $FG_DIM Reads linearly in 1 MB chunks, isolates & zero-fills bad sectors, and hashes output.$RST`n`n")

    $stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
    $defaultImg = Join-Path $DefaultOutputRoot "clone_$stamp.img"
    [Console]::Write("  $FG_WHT Output .img path [$FG_CYAN$defaultImg$FG_WHT]$RST`n")
    [Console]::Write("  $FG_AMB Press [Enter] for default, type a path on ANOTHER drive, or [Esc] to cancel:$RST`n  > ")

    $destPath = Read-ConsoleLineSafe -DefaultValue $defaultImg
    if ($null -eq $destPath) {
        [Console]::Write("$E[2J")
        return 'Disk imaging cancelled.'
    }

    $safety = Test-SafeRecoveryDestination -Reader $Reader -OutputPath $destPath
    if (-not $safety.Safe) {
        [Console]::Write("`n  $FG_RED$BOLD$($safety.Reason)$RST`n  $FG_DIM Press any key to return.$RST")
        [void][Console]::ReadKey($true)
        [Console]::Write("$E[2J")
        return 'Clone blocked by same-drive safety lock.'
    }

    $parentDir = Split-Path -Path $destPath -Parent
    if ($parentDir -and -not (Test-Path $parentDir)) {
        [void](New-Item -ItemType Directory -Path $parentDir -Force)
    }

    [Console]::Write("`n  $FG_CYAN Cloning raw sectors... (Press [Esc] to abort)$RST`n`n")
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $drawState = @{ LastMs = 0L }

    $cb = [Func[long, long, int, bool]]{
        param($done, $total, $badCnt)
        if ([Console]::KeyAvailable) {
            $k = [Console]::ReadKey($true)
            if ($k.Key -eq 'Escape') { return $false }
        }
        $ms = $sw.ElapsedMilliseconds
        if (($ms - $drawState.LastMs) -ge 80 -or $done -ge $total) {
            $drawState.LastMs = $ms
            $pct = if ($total -gt 0) { [math]::Min(100.0, ($done / $total) * 100.0) } else { 0.0 }
            $sec = [math]::Max(0.01, $sw.Elapsed.TotalSeconds)
            $mbps = ($done / 1MB) / $sec
            $fill = [int][math]::Round(($pct / 100.0) * 34)
            $bar = ('#' * $fill) + ('.' * (34 - $fill))
            [Console]::Write(("$E[11;3H$FG_CYAN[$bar]$RST $FG_WHT{0,5:F1}%$RST  $FG_GRN{1,6:F1} MB/s$RST  $FG_RED Bad: {2}$RST$E[K" -f $pct, $mbps, $badCnt))
        }
        return $true
    }

    $rep = $Reader.CloneToImage($destPath, $cb)
    foreach ($b in $rep.BadSectors) { [void]$BadSectorLog.Add($b) }

    [Console]::Write("$E[13;1H")
    if ($rep.Error) {
        [Console]::Write("  $FG_RED[ERR] $($rep.Error)$RST`n")
    } else {
        $mb = [math]::Round($rep.BytesCopied / 1MB, 2)
        $tag = if ($rep.Cancelled) { "$FG_AMB[ABORTED]" } else { "$FG_GRN[OK]" }
        [Console]::Write("  $tag Copied $mb MB in $([math]::Round($rep.ElapsedSeconds, 2))s  |  Bad sectors: $($rep.BadSectors.Count)$RST`n")
        [Console]::Write("  $FG_DIM SHA-256: $($rep.Sha256)$RST`n")
        if ($rep.BadSectors.Count -gt 0) {
            $badLogPath = "$destPath.badsectors.log"
            ($rep.BadSectors | Sort-Object -Unique) | Set-Content -Path $badLogPath -Encoding UTF8
            [Console]::Write("  $FG_AMB Bad-sector map written to: $badLogPath$RST`n")
        }
    }

    [Console]::Write("`n  $FG_DIM Press any key to return to HUD.$RST")
    [void][Console]::ReadKey($true)
    [Console]::Write("$E[2J")

    if ($rep.Error) { return "Clone error: $($rep.Error)" }
    return "Cloned $([math]::Round($rep.BytesCopied / 1MB, 2)) MB -> $(Split-Path $destPath -Leaf)"
}

function Invoke-MftRecoveryWorkflow {
    param(
        [Parameter(Mandatory)]
        [SectorScope.RawDiskReader]$Reader,
        [Parameter(Mandatory)]
        [string]$DefaultOutputRoot,
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [System.Collections.Generic.HashSet[long]]$BadSectorLog
    )

    $E = [char]27; $RST = "$E[0m"; $BOLD = "$E[1m"
    $BG_BAR = "$E[48;2;20;26;34m"
    $FG_CYAN = "$E[38;2;78;205;230m"; $FG_GRN = "$E[38;2;86;211;140m"
    $FG_AMB = "$E[38;2;245;183;66m"; $FG_RED = "$E[38;2;245;92;92m"
    $FG_WHT = "$E[38;2;232;238;245m"; $FG_DIM = "$E[38;2;92;104;120m"

    [Console]::Write("$E[2J$E[H$BG_BAR$FG_CYAN$BOLD  SECTORSCOPE // RAW NTFS `$MFT HUNTER (ANY FILE TYPE)  $RST`n`n")
    [Console]::Write("  $FG_WHT Target: $FG_CYAN$($Reader.TargetPath)$RST`n")
    [Console]::Write("  $FG_DIM Hunts 1024-byte 'FILE' records even if MBR/GPT/VBR are wiped. Recovers fragmented & deleted files.$RST`n")
    [Console]::Write("  $FG_DIM Press [Esc] during scan to abort.$RST`n`n")

    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $drawState = @{ LastMs = 0L }

    $cb = [Func[long, long, int, bool]]{
        param($done, $total, $found)
        if ([Console]::KeyAvailable) {
            $k = [Console]::ReadKey($true)
            if ($k.Key -eq 'Escape') { return $false }
        }
        $ms = $sw.ElapsedMilliseconds
        if (($ms - $drawState.LastMs) -ge 80 -or $done -ge $total) {
            $drawState.LastMs = $ms
            $pct = if ($total -gt 0) { [math]::Min(100.0, ($done / $total) * 100.0) } else { 0.0 }
            $sec = [math]::Max(0.01, $sw.Elapsed.TotalSeconds)
            $mbps = ($done / 1MB) / $sec
            $fill = [int][math]::Round(($pct / 100.0) * 34)
            $bar = ('#' * $fill) + ('.' * (34 - $fill))
            [Console]::Write(("$E[7;3H$FG_CYAN[$bar]$RST $FG_WHT{0,5:F1}%$RST  $FG_GRN{1,6:F1} MB/s$RST  $FG_AMB Files: {2}$RST$E[K" -f $pct, $mbps, $found))
        }
        return $true
    }

    $rep = [SectorScope.NtfsMftEngine]::ScanRawMft($Reader, $cb)
    foreach ($b in $rep.BadSectors) { [void]$BadSectorLog.Add($b) }

    [Console]::Write("$E[9;1H")
    $mb = [math]::Round($rep.BytesScanned / 1MB, 2)
    [Console]::Write("  $FG_GRN[OK] Scanned $mb MB in $([math]::Round($rep.ElapsedSeconds, 2))s  |  User Files Found: $($rep.Entries.Count)$RST`n")
    [Console]::Write("  $FG_DIM NTFS Base Offset: ${FG_WHT}0x$($rep.DetectedPartitionOffset.ToString('X10'))$FG_DIM ($($rep.OffsetSource))  |  Cluster: $($rep.DetectedClusterSize) B$RST`n")

    if ($rep.Entries.Count -eq 0) {
        [Console]::Write("`n  $FG_AMB No raw NTFS MFT file records found on this target. Try [C] Multi-Format Carver instead.$RST`n")
        [Console]::Write("  $FG_DIM Press any key to return to HUD.$RST")
        [void][Console]::ReadKey($true)
        [Console]::Write("$E[2J")
        return 'MFT scan complete: 0 NTFS file records found.'
    }

    $delCount = ($rep.Entries | Where-Object { $_.IsDeleted }).Count
    $actCount = $rep.Entries.Count - $delCount
    [Console]::Write("  $FG_CYAN Active: $actCount$RST   $FG_RED Deleted: $delCount$RST`n`n")

    $preview = [math]::Min(12, $rep.Entries.Count)
    for ($i = 0; $i -lt $preview; $i++) {
        $e = $rep.Entries[$i]
        $st = if ($e.IsDeleted) { "$FG_RED[DEL]" } else { "$FG_GRN[ACT]" }
        $kind = if ($e.IsResident) { 'Resident  ' } else { "Runs:$($e.DataRuns.Count)    " }
        [Console]::Write(("    $FG_DIM#{0,-3}$RST $st$RST $FG_WHT{1,-28}$RST {2,10} B  $FG_DIM{3} LBA {4}$RST`n" -f `
            ($i + 1), $e.FileName, $e.FileSize, $kind, $e.RecordLba))
    }
    if ($rep.Entries.Count -gt $preview) {
        [Console]::Write("    $FG_DIM... and $($rep.Entries.Count - $preview) more file(s).$RST`n")
    }

    [Console]::Write("`n  $FG_AMB Scope: [A] Extract ALL ($($rep.Entries.Count))  |  [D] Deleted Only ($delCount)  |  [Esc] Cancel$RST")
    $selected = $null
    while ($null -eq $selected) {
        $k = [Console]::ReadKey($true)
        if ($k.Key -eq 'Escape') {
            [Console]::Write("$E[2J")
            return "MFT scan found $($rep.Entries.Count) file(s); extraction cancelled."
        }
        if ($k.Key -eq 'A') { $selected = @($rep.Entries) }
        elseif ($k.Key -eq 'D') { $selected = @($rep.Entries | Where-Object { $_.IsDeleted }) }
    }

    if ($selected.Count -eq 0) {
        [Console]::Write("`n`n  $FG_AMB 0 files match selected filter. Press any key.$RST")
        [void][Console]::ReadKey($true)
        [Console]::Write("$E[2J")
        return 'No deleted MFT files matched.'
    }

    $stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
    $defaultOut = Join-Path $DefaultOutputRoot "mft_recovered_$stamp"
    [Console]::Write("`n`n  $FG_WHT Output directory [$FG_CYAN$defaultOut$FG_WHT]$RST`n  > ")
    $outDir = Read-ConsoleLineSafe -DefaultValue $defaultOut
    if ($null -eq $outDir) {
        [Console]::Write("$E[2J")
        return 'MFT extraction cancelled.'
    }

    $safety = Test-SafeRecoveryDestination -Reader $Reader -OutputPath $outDir
    if (-not $safety.Safe) {
        [Console]::Write("`n  $FG_RED$BOLD$($safety.Reason)$RST`n  $FG_DIM Press any key.$RST")
        [void][Console]::ReadKey($true)
        [Console]::Write("$E[2J")
        return 'MFT recovery blocked by same-drive safety lock.'
    }

    if (-not (Test-Path $outDir)) { [void](New-Item -ItemType Directory -Path $outDir -Force) }

    [Console]::Write("`n  $FG_CYAN Extracting $($selected.Count) MFT file(s) with SHA-256 verification...$RST`n")
    $results = [System.Collections.Generic.List[object]]::new()
    $idx = 1
    foreach ($entry in $selected) {
        $r = [SectorScope.NtfsMftEngine]::ExtractMftEntry($Reader, $entry, $rep.DetectedPartitionOffset, $rep.DetectedClusterSize, $outDir, $idx)
        $results.Add($r)
        $tag = if ($r.Error) { "$FG_RED ERR   " } elseif ($r.Intact) { "$FG_GRN INTACT" } else { "$FG_AMB PART  " }
        $shortH = if ($r.Sha256) { $r.Sha256.Substring(0, 12) } else { '------------' }
        [Console]::Write(("    $FG_DIM[{0:D3}/{1:D3}]$RST {2}$RST $FG_WHT{3,-32}$RST {4,9} B  $FG_DIM sha256:{5}...$RST`n" -f `
            $idx, $selected.Count, $tag, (Split-Path $r.OutputFile -Leaf), $r.BytesWritten, $shortH))
        $idx++
    }

    Write-RecoveryManifests -OutDir $outDir -Reader $Reader -BytesScanned $rep.BytesScanned -BadSectors @($rep.BadSectors) -Results @($results)

    $intact = ($results | Where-Object { $_.Intact -and -not $_.Error }).Count
    [Console]::Write("`n  $FG_GRN$BOLD Done! Extracted $($results.Count) file(s) ($intact intact) -> $outDir$RST`n")
    [Console]::Write("  $FG_DIM Press any key to return to HUD.$RST")
    [void][Console]::ReadKey($true)
    [Console]::Write("$E[2J")

    return "MFT recovered $($results.Count) file(s) ($intact intact) -> $(Split-Path $outDir -Leaf)"
}

function Invoke-CarveWorkflow {
    param(
        [Parameter(Mandatory)]
        [SectorScope.RawDiskReader]$Reader,
        [Parameter(Mandatory)]
        [string]$DefaultOutputRoot,
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [System.Collections.Generic.HashSet[long]]$BadSectorLog
    )

    $E = [char]27; $RST = "$E[0m"; $BOLD = "$E[1m"
    $BG_BAR = "$E[48;2;20;26;34m"
    $FG_CYAN = "$E[38;2;78;205;230m"; $FG_GRN = "$E[38;2;86;211;140m"
    $FG_AMB = "$E[38;2;245;183;66m"; $FG_RED = "$E[38;2;245;92;92m"
    $FG_WHT = "$E[38;2;232;238;245m"; $FG_DIM = "$E[38;2;92;104;120m"

    $sigs = Get-StructuralCarveSignatures
    $sigMap = @{}
    foreach ($s in $sigs) { $sigMap[$s.Name] = $s }

    [Console]::Write("$E[2J$E[H$BG_BAR$FG_CYAN$BOLD  SECTORSCOPE // MULTI-FORMAT CARVER + TEXT HARVESTER  $RST`n`n")
    [Console]::Write("  $FG_WHT Target: $FG_CYAN$($Reader.TargetPath)$RST`n")
    [Console]::Write("  $FG_DIM Structural Formats: PNG, JPEG, GIF, BMP, PDF, ZIP/DOCX/XLSX/PPTX/APK, 7z, RAR5, WAV/AVI/WEBP, MP4/MOV, SQLite, EXE/DLL$RST`n`n")
    [Console]::Write("  $FG_AMB Choose mode: [1] Structural Binary Carve  |  [2] Binary + Plaintext/Code Harvest  |  [3] Plaintext Only  |  [Esc] Cancel$RST")

    $mode = 0
    while ($mode -eq 0) {
        $k = [Console]::ReadKey($true)
        if ($k.Key -eq 'Escape') { [Console]::Write("$E[2J"); return 'Carve cancelled.' }
        if ($k.KeyChar -eq '1') { $mode = 1 }
        elseif ($k.KeyChar -eq '2') { $mode = 2 }
        elseif ($k.KeyChar -eq '3') { $mode = 3 }
    }

    $doBinary = ($mode -eq 1 -or $mode -eq 2)
    $doText   = ($mode -eq 2 -or $mode -eq 3)

    $report = $null
    if ($doBinary) {
        [Console]::Write("`n`n  $FG_CYAN Scanning for binary file headers... (Press [Esc] to abort)$RST`n")
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $drawState = @{ LastMs = 0L }

        $cb = [Func[long, long, int, bool]]{
            param($done, $total, $hits)
            if ([Console]::KeyAvailable) {
                $k = [Console]::ReadKey($true)
                if ($k.Key -eq 'Escape') { return $false }
            }
            $ms = $sw.ElapsedMilliseconds
            if (($ms - $drawState.LastMs) -ge 80 -or $done -ge $total) {
                $drawState.LastMs = $ms
                $pct = if ($total -gt 0) { [math]::Min(100.0, ($done / $total) * 100.0) } else { 0.0 }
                $sec = [math]::Max(0.01, $sw.Elapsed.TotalSeconds)
                $mbps = ($done / 1MB) / $sec
                $fill = [int][math]::Round(($pct / 100.0) * 34)
                $bar = ('#' * $fill) + ('.' * (34 - $fill))
                [Console]::Write(("$E[9;3H$FG_CYAN[$bar]$RST $FG_WHT{0,5:F1}%$RST  $FG_GRN{1,6:F1} MB/s$RST  $FG_AMB Hits: {2}$RST$E[K" -f $pct, $mbps, $hits))
            }
            return $true
        }

        $report = $Reader.ScanSignatures($sigs, $cb)
        foreach ($bad in $report.BadSectors) { [void]$BadSectorLog.Add($bad) }

        $mbTotal = [math]::Round($report.BytesScanned / 1MB, 2)
        $rate = if ($report.ElapsedSeconds -gt 0) { [math]::Round($mbTotal / $report.ElapsedSeconds, 1) } else { 0 }
        [Console]::Write("$E[11;1H  $FG_GRN[OK] Binary scan: $mbTotal MB in $([math]::Round($report.ElapsedSeconds, 2))s ($rate MB/s) | $($report.Hits.Count) hit(s).$RST`n")

        if ($report.Hits.Count -gt 0) {
            $groups = $report.Hits | Group-Object TypeName | Sort-Object Name
            foreach ($g in $groups) {
                [Console]::Write(("    $FG_WHT{0,-11}$RST : $FG_AMB{1}$RST hit(s)`n" -f $g.Name, $g.Count))
            }
        }
    }

    if ($doBinary -and -not $doText -and $report.Hits.Count -eq 0) {
        [Console]::Write("`n  $FG_DIM 0 binary signatures found. Press any key to return.$RST")
        [void][Console]::ReadKey($true)
        [Console]::Write("$E[2J")
        return 'Binary carve scan: 0 hits.'
    }

    $stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
    $defaultOut = Join-Path $DefaultOutputRoot "carved_$stamp"
    [Console]::Write("`n  $FG_WHT Output directory [$FG_CYAN$defaultOut$FG_WHT]$RST`n  > ")
    $outDir = Read-ConsoleLineSafe -DefaultValue $defaultOut
    if ($null -eq $outDir) {
        [Console]::Write("$E[2J")
        return 'Carving cancelled.'
    }

    $safety = Test-SafeRecoveryDestination -Reader $Reader -OutputPath $outDir
    if (-not $safety.Safe) {
        [Console]::Write("`n  $FG_RED$BOLD$($safety.Reason)$RST`n  $FG_DIM Press any key.$RST")
        [void][Console]::ReadKey($true)
        [Console]::Write("$E[2J")
        return 'Carve blocked by same-drive safety lock.'
    }

    if (-not (Test-Path $outDir)) { [void](New-Item -ItemType Directory -Path $outDir -Force) }

    $allResults = [System.Collections.Generic.List[object]]::new()
    $allBad = [System.Collections.Generic.List[long]]::new()
    $bytesScanned = 0L

    if ($doBinary -and $report -and $report.Hits.Count -gt 0) {
        $bytesScanned = $report.BytesScanned
        foreach ($b in $report.BadSectors) { $allBad.Add($b) }

        [Console]::Write("`n  $FG_CYAN Carving $($report.Hits.Count) binary file(s)...$RST`n")
        $idx = 1
        foreach ($hit in $report.Hits) {
            $sig = $sigMap[$hit.TypeName]
            $cRes = $Reader.CarveHit($hit, $sig, $outDir, $idx)
            $allResults.Add($cRes)

            $statusTag = if ($cRes.Error) { "$FG_RED ERR   " } elseif ($cRes.Intact) { "$FG_GRN INTACT" } else { "$FG_AMB CAPPED" }
            $shortHash = if ($cRes.Sha256) { $cRes.Sha256.Substring(0, 12) } else { '------------' }
            [Console]::Write(("    $FG_DIM[{0:D3}/{1:D3}]$RST {2}$RST $FG_WHT{3,-28}$RST {4,9} B  $FG_DIM sha256:{5}...$RST`n" -f `
                $idx, $report.Hits.Count, $statusTag, (Split-Path $cRes.OutputFile -Leaf), $cRes.BytesWritten, $shortHash))
            $idx++
        }
    }

    if ($doText) {
        $textDir = Join-Path $outDir 'plaintext_harvest'
        if (-not (Test-Path $textDir)) { [void](New-Item -ItemType Directory -Path $textDir -Force) }
        [Console]::Write("`n  $FG_CYAN Harvesting raw plaintext / source-code blocks...$RST`n")

        $txtRep = $Reader.HarvestPlaintextBlocks($textDir, 64, 500, $null)
        if ($txtRep.BytesScanned -gt $bytesScanned) { $bytesScanned = $txtRep.BytesScanned }
        foreach ($b in $txtRep.BadSectors) { $allBad.Add($b); [void]$BadSectorLog.Add($b) }
        foreach ($tf in $txtRep.Files) {
            $allResults.Add($tf)
            [Console]::Write(("    $FG_GRN[TXT]$RST $FG_WHT{0,-28}$RST {1,9} B  $FG_DIM LBA {2}$RST`n" -f `
                (Split-Path $tf.OutputFile -Leaf), $tf.BytesWritten, $tf.StartLba))
        }
        [Console]::Write("  $FG_DIM Harvested $($txtRep.Files.Count) plaintext block(s).$RST`n")
    }

    Write-RecoveryManifests -OutDir $outDir -Reader $Reader -BytesScanned $bytesScanned -BadSectors @($allBad) -Results @($allResults)

    $intactCount = ($allResults | Where-Object { $_.Intact -and -not $_.Error }).Count
    [Console]::Write("`n  $FG_GRN$BOLD Done! Recovered $($allResults.Count) file(s) ($intactCount intact) -> $outDir$RST`n")
    [Console]::Write("  $FG_DIM Press any key to return to HUD.$RST")
    [void][Console]::ReadKey($true)
    [Console]::Write("$E[2J")

    return "Recovered $($allResults.Count) file(s) ($intactCount intact) -> $(Split-Path $outDir -Leaf)"
}
