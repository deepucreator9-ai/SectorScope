$script:MbrTypeMap = @{
    0x00 = 'Empty'
    0x01 = 'FAT12'
    0x04 = 'FAT16 (<32MB)'
    0x05 = 'Extended (CHS)'
    0x06 = 'FAT16B'
    0x07 = 'NTFS / exFAT'
    0x0B = 'FAT32 (CHS)'
    0x0C = 'FAT32 (LBA)'
    0x0E = 'FAT16B (LBA)'
    0x0F = 'Extended (LBA)'
    0x27 = 'WinRE / Hidden NTFS'
    0x82 = 'Linux Swap'
    0x83 = 'Linux Native'
    0x8E = 'Linux LVM'
    0xEE = 'GPT Protective MBR'
    0xEF = 'EFI System'
}

$script:GptGuidMap = @{
    'c12a7328-f81f-11d2-ba4b-00a0c93ec93b' = 'EFI System'
    'e3c9e316-0b5c-4db8-817d-f92df00215ae' = 'MS Reserved'
    'ebd0a0a2-b9e5-4433-87c0-68b6b72699c7' = 'MS Basic Data'
    'de94bba4-06d1-4d40-a16a-bfd50179d6ac' = 'Win Recovery'
    '0fc63daf-8483-4772-8e79-3d69d8477de4' = 'Linux Filesystem'
    '0657fd6d-a4ab-43c4-84e5-0933c84b4f4f' = 'Linux Swap'
}

function Get-PartitionLayout {
    param(
        [Parameter(Mandatory)]
        [SectorScope.RawDiskReader]$Reader
    )

    $result = [PSCustomObject]@{
        Scheme            = 'RAW / UNPARTITIONED'
        MbrSignatureValid = $false
        DiskGuid          = $null
        Partitions        = [System.Collections.Generic.List[object]]::new()
        Warnings          = [System.Collections.Generic.List[string]]::new()
    }

    $lba0 = $Reader.ReadSectors(0, 1)
    if (-not $lba0.Success -or $lba0.BytesRead -lt 512) {
        $result.Warnings.Add("Unable to read LBA 0: $($lba0.ErrorMessage)")
        return $result
    }

    $b = $lba0.Data
    $hasBootSig = ($b[510] -eq 0x55 -and $b[511] -eq 0xAA)
    $result.MbrSignatureValid = $hasBootSig

    $hasProtectiveMbr = $false
    $mbrEntries = [System.Collections.Generic.List[object]]::new()

    if ($hasBootSig) {
        for ($i = 0; $i -lt 4; $i++) {
            $off = 446 + ($i * 16)
            $status = $b[$off]
            $typeId = $b[$off + 4]
            $startLba = [BitConverter]::ToUInt32($b, $off + 8)
            $secCount = [BitConverter]::ToUInt32($b, $off + 12)

            if ($typeId -eq 0xEE) { $hasProtectiveMbr = $true }
            if ($typeId -eq 0x00 -and $secCount -eq 0) { continue }

            $typeName = if ($script:MbrTypeMap.ContainsKey([int]$typeId)) {
                $script:MbrTypeMap[[int]$typeId]
            } else {
                'Type 0x{0:X2}' -f $typeId
            }

            $mbrEntries.Add([PSCustomObject]@{
                Index       = $mbrEntries.Count + 1
                Name        = "MBR #$($i + 1)"
                Type        = $typeName
                StartLba    = [int64]$startLba
                EndLba      = [int64]($startLba + $secCount - 1)
                SectorCount = [int64]$secCount
                SizeMB      = [math]::Round(($secCount * $Reader.SectorSize) / 1MB, 2)
                Bootable    = ($status -eq 0x80)
            })
        }
    } else {
        $result.Warnings.Add('No 0x55AA MBR boot signature at LBA 0.')
    }

    $lba1 = $Reader.ReadSectors(1, 1)
    $isGpt = $false
    if ($lba1.Success -and $lba1.BytesRead -ge 92) {
        $sig = [System.Text.Encoding]::ASCII.GetString($lba1.Data, 0, 8)
        if ($sig -eq 'EFI PART') { $isGpt = $true }
    }

    if ($isGpt) {
        $result.Scheme = 'GPT (GUID Partition Table)'
        $g = $lba1.Data
        $guidBytes = [byte[]]::new(16)
        [Array]::Copy($g, 56, $guidBytes, 0, 16)
        $result.DiskGuid = ([Guid]::new($guidBytes)).ToString()

        $entryStartLba = [BitConverter]::ToUInt64($g, 72)
        $entryCount    = [BitConverter]::ToUInt32($g, 80)
        $entrySize     = [BitConverter]::ToUInt32($g, 84)

        if ($entrySize -ge 128 -and $entryCount -gt 0) {
            $maxEntries = [math]::Min([int]$entryCount, 128)
            $totalBytes = $maxEntries * $entrySize
            $sectorsNeeded = [int][math]::Ceiling($totalBytes / $Reader.SectorSize)
            $arrRead = $Reader.ReadSectors([int64]$entryStartLba, $sectorsNeeded)

            if ($arrRead.Success) {
                $idx = 1
                for ($e = 0; $e -lt $maxEntries; $e++) {
                    $off = $e * $entrySize
                    if (($off + 128) -gt $arrRead.BytesRead) { break }

                    $tGuidBytes = [byte[]]::new(16)
                    [Array]::Copy($arrRead.Data, $off, $tGuidBytes, 0, 16)
                    $tGuid = ([Guid]::new($tGuidBytes)).ToString().ToLowerInvariant()
                    if ($tGuid -eq '00000000-0000-0000-0000-000000000000') { continue }

                    $firstLba = [BitConverter]::ToUInt64($arrRead.Data, $off + 32)
                    $lastLba  = [BitConverter]::ToUInt64($arrRead.Data, $off + 40)
                    $secCount = ($lastLba - $firstLba) + 1
                    $rawName  = [System.Text.Encoding]::Unicode.GetString($arrRead.Data, $off + 56, 72).Trim([char]0)

                    $typeName = if ($script:GptGuidMap.ContainsKey($tGuid)) {
                        $script:GptGuidMap[$tGuid]
                    } else {
                        $tGuid.Substring(0, 8) + '...'
                    }

                    $result.Partitions.Add([PSCustomObject]@{
                        Index       = $idx++
                        Name        = if ($rawName) { $rawName } else { "GPT #$($e + 1)" }
                        Type        = $typeName
                        StartLba    = [int64]$firstLba
                        EndLba      = [int64]$lastLba
                        SectorCount = [int64]$secCount
                        SizeMB      = [math]::Round(($secCount * $Reader.SectorSize) / 1MB, 2)
                        Bootable    = ($tGuid -eq 'c12a7328-f81f-11d2-ba4b-00a0c93ec93b')
                    })
                }
            }
        }
    }
    elseif ($hasBootSig -and $mbrEntries.Count -gt 0) {
        $result.Scheme = if ($hasProtectiveMbr) { 'MBR (Broken GPT?)' } else { 'MBR (Master Boot Record)' }
        foreach ($p in $mbrEntries) { $result.Partitions.Add($p) }
    }

    return $result
}

function Find-SectorSignatures {
    param(
        [byte[]]$Bytes,
        [int]$Length
    )

    $hits = [System.Collections.Generic.List[string]]::new()
    if (-not $Bytes -or $Length -lt 8) { return $hits }

    $ascii = [System.Text.Encoding]::ASCII.GetString($Bytes, 0, $Length)

    if ($Length -ge 512 -and $Bytes[510] -eq 0x55 -and $Bytes[511] -eq 0xAA) {
        $hits.Add('Boot Sig 55 AA (+0x1FE)')
    }
    if ($ascii.StartsWith('EFI PART')) {
        $hits.Add('GPT Header "EFI PART" (+0x00)')
    }
    if ($ascii.StartsWith('FILE')) {
        $hits.Add('NTFS MFT Record "FILE" (+0x00)')
    }
    if ($Length -ge 11 -and $ascii.Substring(3, 4) -eq 'NTFS') {
        $hits.Add('NTFS VBR (+0x03) [Press V]')
    }
    if ($Length -ge 90 -and $ascii.Substring(82, 5) -eq 'FAT32') {
        $hits.Add('FAT32 VBR (+0x52) [Press V]')
    }

    $patterns = @(
        @{ Name = 'PNG Header';    Bytes = [byte[]]@(0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A) }
        @{ Name = 'JPEG Header';   Bytes = [byte[]]@(0xFF, 0xD8, 0xFF) }
        @{ Name = 'GIF Header';    Bytes = [byte[]]@(0x47, 0x49, 0x46, 0x38) }
        @{ Name = 'PDF Header';    Bytes = [byte[]]@(0x25, 0x50, 0x44, 0x46, 0x2D) }
        @{ Name = 'ZIP Header';    Bytes = [byte[]]@(0x50, 0x4B, 0x03, 0x04) }
        @{ Name = '7z Header';     Bytes = [byte[]]@(0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C) }
        @{ Name = 'RAR Header';    Bytes = [byte[]]@(0x52, 0x61, 0x72, 0x21, 0x1A, 0x07) }
        @{ Name = 'RIFF Media';    Bytes = [byte[]]@(0x52, 0x49, 0x46, 0x46) }
        @{ Name = 'SQLite DB';     Bytes = [byte[]]@(0x53, 0x51, 0x4C, 0x69, 0x74, 0x65, 0x20, 0x66) }
        @{ Name = 'MP4 ftyp Box';  Bytes = [byte[]]@(0x66, 0x74, 0x79, 0x70) }
        @{ Name = 'FLAC Audio';    Bytes = [byte[]]@(0x66, 0x4C, 0x61, 0x43) }
    )

    foreach ($pat in $patterns) {
        $p = $pat.Bytes
        $max = $Length - $p.Length
        for ($i = 0; $i -le $max; $i++) {
            $match = $true
            for ($j = 0; $j -lt $p.Length; $j++) {
                if ($Bytes[$i + $j] -ne $p[$j]) { $match = $false; break }
            }
            if ($match) {
                $hits.Add(("{0} (+0x{1:X3})" -f $pat.Name, $i))
                break
            }
        }
    }

    return $hits
}

function Get-VolumeBootInfo {
    param(
        [byte[]]$Bytes,
        [int]$Length,
        [long]$CurrentLba
    )

    if (-not $Bytes -or $Length -lt 512) { return $null }

    $oem = [System.Text.Encoding]::ASCII.GetString($Bytes, 3, 8)
    $bootSig = ($Bytes[510] -eq 0x55 -and $Bytes[511] -eq 0xAA)

    if ($oem.StartsWith('NTFS')) {
        $bps         = [BitConverter]::ToUInt16($Bytes, 0x0B)
        $spc         = [int]$Bytes[0x0D]
        $totalSec    = [BitConverter]::ToUInt64($Bytes, 0x28)
        $mftCluster  = [BitConverter]::ToUInt64($Bytes, 0x30)
        $mirrCluster = [BitConverter]::ToUInt64($Bytes, 0x38)
        $volSerial   = [BitConverter]::ToUInt64($Bytes, 0x48)
        $mftLba      = $CurrentLba + ([int64]$mftCluster * $spc)
        $mirrLba     = $CurrentLba + ([int64]$mirrCluster * $spc)

        return [PSCustomObject]@{
            Type   = 'NTFS Volume Boot Record'
            Fields = [ordered]@{
                'OEM Identifier'    = $oem.Trim()
                'Boot Sig (0x55AA)' = if ($bootSig) { 'VALID' } else { 'MISSING / CORRUPT' }
                'Bytes / Sector'    = "$bps"
                'Sectors / Cluster' = "$spc ($($bps * $spc) bytes/cluster)"
                'Total Sectors'     = "$totalSec"
                'Volume Serial'     = ('0x{0:X16}' -f $volSerial)
                '$MFT Cluster'      = "$mftCluster  -->  Target LBA $mftLba"
                '$MFTMirr Cluster'  = "$mirrCluster  -->  Target LBA $mirrLba"
            }
            JumpHintLba = $mftLba
            JumpHintLbl = '$MFT Start'
        }
    }

    $fat32Tag = [System.Text.Encoding]::ASCII.GetString($Bytes, 82, 8)
    if ($fat32Tag.StartsWith('FAT32')) {
        $bps        = [BitConverter]::ToUInt16($Bytes, 0x0B)
        $spc        = [int]$Bytes[0x0D]
        $reserved   = [BitConverter]::ToUInt16($Bytes, 0x0E)
        $numFats    = [int]$Bytes[0x10]
        $totalSec32 = [BitConverter]::ToUInt32($Bytes, 0x20)
        $secPerFat  = [BitConverter]::ToUInt32($Bytes, 0x24)
        $rootClust  = [BitConverter]::ToUInt32($Bytes, 0x2C)
        $volSerial  = [BitConverter]::ToUInt32($Bytes, 0x43)
        $volLabel   = [System.Text.Encoding]::ASCII.GetString($Bytes, 0x47, 11).Trim()
        $fat1Lba    = $CurrentLba + $reserved
        $dataLba    = $CurrentLba + $reserved + ($numFats * $secPerFat)

        return [PSCustomObject]@{
            Type   = 'FAT32 Volume Boot Record'
            Fields = [ordered]@{
                'OEM Identifier'    = $oem.Trim()
                'Volume Label'      = if ($volLabel) { $volLabel } else { '(no label)' }
                'Boot Sig (0x55AA)' = if ($bootSig) { 'VALID' } else { 'MISSING / CORRUPT' }
                'Bytes / Sector'    = "$bps"
                'Sectors / Cluster' = "$spc ($($bps * $spc) bytes/cluster)"
                'Reserved Sectors'  = "$reserved  -->  FAT #1 LBA $fat1Lba"
                'FAT Count / Size'  = "$numFats FATs x $secPerFat sectors"
                'Total Sectors'     = "$totalSec32"
                'Root Cluster'      = "$rootClust  -->  Data Area LBA $dataLba"
                'Volume Serial'     = ('0x{0:X8}' -f $volSerial)
            }
            JumpHintLba = $dataLba
            JumpHintLbl = 'FAT32 Data Region'
        }
    }

    return $null
}
