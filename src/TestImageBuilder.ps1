function New-MftRecordBytes {
    param(
        [uint32]$RecordNumber,
        [string]$FileName,
        [bool]$IsDeleted = $false,
        [byte[]]$ResidentData = $null,
        [hashtable[]]$DataRuns = $null,
        [long]$NonResidentSize = 0
    )

    $rec = [byte[]]::new(1024)
    # "FILE" signature
    [Array]::Copy([System.Text.Encoding]::ASCII.GetBytes('FILE'), 0, $rec, 0, 4)
    # USA offset = 48 (0x30), USA count = 3 (USN + 2 sector fixups)
    [Array]::Copy([BitConverter]::GetBytes([uint16]48), 0, $rec, 0x04, 2)
    [Array]::Copy([BitConverter]::GetBytes([uint16]3),  0, $rec, 0x06, 2)
    # First attribute offset = 56 (0x38)
    [Array]::Copy([BitConverter]::GetBytes([uint16]56), 0, $rec, 0x14, 2)
    # Flags: 0x01 = In-Use (Active), 0x00 = Deleted
    $flags = if ($IsDeleted) { [uint16]0x00 } else { [uint16]0x01 }
    [Array]::Copy([BitConverter]::GetBytes($flags), 0, $rec, 0x16, 2)
    # Allocated size = 1024
    [Array]::Copy([BitConverter]::GetBytes([uint32]1024), 0, $rec, 0x1C, 4)
    # MFT record number
    [Array]::Copy([BitConverter]::GetBytes($RecordNumber), 0, $rec, 0x2C, 4)

    # USA header: USN = 0x0001
    $rec[0x30] = 0x01; $rec[0x31] = 0x00

    $pos = 56

    # --- Attribute 0x30: $FILE_NAME (Resident) ---
    $nameBytes = [System.Text.Encoding]::Unicode.GetBytes($FileName)
    $fnContentLen = 66 + $nameBytes.Length
    $fnAttrLen = [int]([math]::Ceiling((24 + $fnContentLen) / 8.0) * 8)

    [Array]::Copy([BitConverter]::GetBytes([uint32]0x30),         0, $rec, $pos + 0,  4)
    [Array]::Copy([BitConverter]::GetBytes([uint32]$fnAttrLen),   0, $rec, $pos + 4,  4)
    $rec[$pos + 8] = 0 # Resident
    [Array]::Copy([BitConverter]::GetBytes([uint32]$fnContentLen),0, $rec, $pos + 16, 4)
    [Array]::Copy([BitConverter]::GetBytes([uint16]24),           0, $rec, $pos + 20, 2)
    $rec[$pos + 24 + 64] = [byte]$FileName.Length
    $rec[$pos + 24 + 65] = 3 # Win32 & DOS namespace
    [Array]::Copy($nameBytes, 0, $rec, $pos + 24 + 66, $nameBytes.Length)
    $pos += $fnAttrLen

    # --- Attribute 0x80: $DATA ---
    if ($null -ne $ResidentData) {
        $dAttrLen = [int]([math]::Ceiling((24 + $ResidentData.Length) / 8.0) * 8)
        [Array]::Copy([BitConverter]::GetBytes([uint32]0x80),                0, $rec, $pos + 0,  4)
        [Array]::Copy([BitConverter]::GetBytes([uint32]$dAttrLen),           0, $rec, $pos + 4,  4)
        $rec[$pos + 8] = 0 # Resident
        [Array]::Copy([BitConverter]::GetBytes([uint32]$ResidentData.Length),0, $rec, $pos + 16, 4)
        [Array]::Copy([BitConverter]::GetBytes([uint16]24),                  0, $rec, $pos + 20, 2)
        [Array]::Copy($ResidentData, 0, $rec, $pos + 24, $ResidentData.Length)
        $pos += $dAttrLen
    }
    elseif ($null -ne $DataRuns) {
        $runBuf = [System.Collections.Generic.List[byte]]::new()
        $prevLcn = 0L
        foreach ($r in $DataRuns) {
            $cnt = [byte]$r.Count
            $delta = [int]$r.StartCluster - [int]$prevLcn
            $prevLcn = [long]$r.StartCluster
            $runBuf.Add(0x11) # 1-byte length, 1-byte signed offset
            $runBuf.Add($cnt)
            $runBuf.Add([byte]($delta -band 0xFF))
        }
        $runBuf.Add(0x00) # End of runs

        $dAttrLen = [int]([math]::Ceiling((64 + $runBuf.Count) / 8.0) * 8)
        [Array]::Copy([BitConverter]::GetBytes([uint32]0x80),              0, $rec, $pos + 0,  4)
        [Array]::Copy([BitConverter]::GetBytes([uint32]$dAttrLen),         0, $rec, $pos + 4,  4)
        $rec[$pos + 8] = 1 # Non-resident
        [Array]::Copy([BitConverter]::GetBytes([uint16]64),                0, $rec, $pos + 32, 2) # Runlist offset
        [Array]::Copy([BitConverter]::GetBytes([int64]$NonResidentSize),   0, $rec, $pos + 48, 8) # Real file size
        [Array]::Copy($runBuf.ToArray(), 0, $rec, $pos + 64, $runBuf.Count)
        $pos += $dAttrLen
    }

    # End marker 0xFFFFFFFF
    [Array]::Copy([BitConverter]::GetBytes(0xFFFFFFFFu), 0, $rec, $pos, 4)
    $usedSize = [uint32]($pos + 8)
    [Array]::Copy([BitConverter]::GetBytes($usedSize), 0, $rec, 0x18, 4)

    # Save real end-of-sector bytes into USA and stamp USN at 510 & 1022
    $rec[0x32] = $rec[510];  $rec[0x33] = $rec[511]
    $rec[0x34] = $rec[1022]; $rec[0x35] = $rec[1023]
    $rec[510]  = 0x01; $rec[511]  = 0x00
    $rec[1022] = 0x01; $rec[1023] = 0x00

    return ,$rec
}

function New-TestDiskImage {
    param(
        [Parameter(Mandatory)]
        [string]$Path
    )

    Add-Type -AssemblyName System.IO.Compression

    $sectorSize = 512
    $totalSectors = 8192 # 4 MB
    $img = [byte[]]::new($sectorSize * $totalSectors)

    # --- LBA 0: Valid MBR ---
    $mbrMsg = [System.Text.Encoding]::ASCII.GetBytes('SECTORSCOPE v2.0 TEST DISK - MBR LBA 0')
    [Array]::Copy($mbrMsg, 0, $img, 0, $mbrMsg.Length)

    # Partition 1: FAT32 (LBA 128, 1920 sectors)
    $p1 = 446
    $img[$p1 + 0] = 0x80; $img[$p1 + 4] = 0x0C
    [Array]::Copy([BitConverter]::GetBytes([uint32]128),  0, $img, $p1 + 8,  4)
    [Array]::Copy([BitConverter]::GetBytes([uint32]1920), 0, $img, $p1 + 12, 4)

    # Partition 2: NTFS (LBA 2048, 6144 sectors)
    $p2 = 462
    $img[$p2 + 0] = 0x00; $img[$p2 + 4] = 0x07
    [Array]::Copy([BitConverter]::GetBytes([uint32]2048), 0, $img, $p2 + 8,  4)
    [Array]::Copy([BitConverter]::GetBytes([uint32]6144), 0, $img, $p2 + 12, 4)

    $img[510] = 0x55; $img[511] = 0xAA

    # --- LBA 128: FAT32 VBR ---
    $fatOff = 128 * $sectorSize
    $img[$fatOff + 0] = 0xEB; $img[$fatOff + 1] = 0x58; $img[$fatOff + 2] = 0x90
    [Array]::Copy([System.Text.Encoding]::ASCII.GetBytes('MSDOS5.0'), 0, $img, $fatOff + 0x03, 8)
    [Array]::Copy([BitConverter]::GetBytes([uint16]512),  0, $img, $fatOff + 0x0B, 2)
    $img[$fatOff + 0x0D] = 8
    [Array]::Copy([BitConverter]::GetBytes([uint16]32),   0, $img, $fatOff + 0x0E, 2)
    $img[$fatOff + 0x10] = 2
    [Array]::Copy([BitConverter]::GetBytes([uint32]1920), 0, $img, $fatOff + 0x20, 4)
    [Array]::Copy([BitConverter]::GetBytes([uint32]16),   0, $img, $fatOff + 0x24, 4)
    [Array]::Copy([BitConverter]::GetBytes([uint32]2),    0, $img, $fatOff + 0x2C, 4)
    [Array]::Copy([BitConverter]::GetBytes([uint32]0x5EC70902), 0, $img, $fatOff + 0x43, 4)
    [Array]::Copy([System.Text.Encoding]::ASCII.GetBytes('SECTORTEST '), 0, $img, $fatOff + 0x47, 11)
    [Array]::Copy([System.Text.Encoding]::ASCII.GetBytes('FAT32   '),    0, $img, $fatOff + 0x52, 8)
    $img[$fatOff + 510] = 0x55; $img[$fatOff + 511] = 0xAA

    # --- LBA 130: Valid 1x1 Red PNG ---
    $pngBytes = [byte[]]@(
        0x89,0x50,0x4E,0x47,0x0D,0x0A,0x1A,0x0A,0x00,0x00,0x00,0x0D,0x49,0x48,0x44,0x52,
        0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x01,0x08,0x02,0x00,0x00,0x00,0x90,0x77,0x53,
        0xDE,0x00,0x00,0x00,0x0C,0x49,0x44,0x41,0x54,0x08,0xD7,0x63,0xF8,0xCF,0xC0,0x00,
        0x00,0x03,0x01,0x01,0x00,0x18,0xDD,0x8D,0xB0,0x00,0x00,0x00,0x00,0x49,0x45,0x4E,
        0x44,0xAE,0x42,0x60,0x82
    )
    [Array]::Copy($pngBytes, 0, $img, 130 * $sectorSize, $pngBytes.Length)

    # --- LBA 132: Embedded PDF ---
    $pdfBytes = [System.Text.Encoding]::ASCII.GetBytes("%PDF-1.4`n1 0 obj << /Type /Catalog >> endobj`n% Recovered test PDF`n%%EOF")
    [Array]::Copy($pdfBytes, 0, $img, 132 * $sectorSize, $pdfBytes.Length)

    # --- LBA 134: Embedded JPEG ---
    $jpgBytes = [byte[]]@(0xFF,0xD8,0xFF,0xE0,0x00,0x10,0x4A,0x46,0x49,0x46,0x00,0x01,0x01,0x00,0x00,0x01,0x00,0x01,0x00,0x00,0xFF,0xD9)
    [Array]::Copy($jpgBytes, 0, $img, 134 * $sectorSize, $jpgBytes.Length)

    # --- LBA 136: Real Openable ZIP Archive ---
    $ms = [System.IO.MemoryStream]::new()
    $zip = [System.IO.Compression.ZipArchive]::new($ms, [System.IO.Compression.ZipArchiveMode]::Create, $true)
    $entry = $zip.CreateEntry('recovered_note.txt')
    $writer = [System.IO.StreamWriter]::new($entry.Open())
    $writer.WriteLine('SectorScope v2.0 carved this ZIP from unallocated sectors (LBA 136).')
    $writer.Dispose(); $zip.Dispose()
    $zipBytes = $ms.ToArray(); $ms.Dispose()
    [Array]::Copy($zipBytes, 0, $img, 136 * $sectorSize, $zipBytes.Length)

    # --- LBA 138: Valid RIFF/WAVE Audio Header (60 bytes) ---
    $wav = [byte[]]::new(60)
    [Array]::Copy([System.Text.Encoding]::ASCII.GetBytes('RIFF'), 0, $wav, 0, 4)
    [Array]::Copy([BitConverter]::GetBytes([uint32]52), 0, $wav, 4, 4)
    [Array]::Copy([System.Text.Encoding]::ASCII.GetBytes('WAVEfmt '), 0, $wav, 8, 8)
    [Array]::Copy([BitConverter]::GetBytes([uint32]16), 0, $wav, 16, 4)
    [Array]::Copy([BitConverter]::GetBytes([uint16]1),  0, $wav, 20, 2)
    [Array]::Copy([BitConverter]::GetBytes([uint16]1),  0, $wav, 22, 2)
    [Array]::Copy([BitConverter]::GetBytes([uint32]8000), 0, $wav, 24, 4)
    [Array]::Copy([BitConverter]::GetBytes([uint32]8000), 0, $wav, 28, 4)
    [Array]::Copy([BitConverter]::GetBytes([uint16]1),  0, $wav, 32, 2)
    [Array]::Copy([BitConverter]::GetBytes([uint16]8),  0, $wav, 34, 2)
    [Array]::Copy([System.Text.Encoding]::ASCII.GetBytes('data'), 0, $wav, 36, 4)
    [Array]::Copy([BitConverter]::GetBytes([uint32]16), 0, $wav, 40, 4)
    [Array]::Copy($wav, 0, $img, 138 * $sectorSize, $wav.Length)

    # --- LBA 140: High-Entropy Block ---
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $noise = [byte[]]::new($sectorSize)
    $rng.GetBytes($noise)
    [Array]::Copy($noise, 0, $img, 140 * $sectorSize, $sectorSize)
    $rng.Dispose()

    # --- LBA 142: Valid 1x1 BMP Image (58 bytes) ---
    $bmp = [byte[]]@(
        0x42,0x4D,0x3A,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x36,0x00,0x00,0x00,
        0x28,0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x01,0x00,
        0x18,0x00,0x00,0x00,0x00,0x00,0x04,0x00,0x00,0x00,0x13,0x0B,0x00,0x00,
        0x13,0x0B,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xFF,0x00,0x00,0x00
    )
    [Array]::Copy($bmp, 0, $img, 142 * $sectorSize, $bmp.Length)

    # --- LBA 144: Raw Plaintext Python Script (no magic bytes -> tests Plaintext Harvester) ---
    $pyCode = [System.Text.Encoding]::ASCII.GetBytes("import os`n`ndef verify_recovery():`n    print('Recovered raw source code without any magic header!')`n`nverify_recovery()`n")
    [Array]::Copy($pyCode, 0, $img, 144 * $sectorSize, $pyCode.Length)

    # --- LBA 2048: NTFS Volume Boot Record (4 KB clusters) ---
    $ntfsBase = 2048 * $sectorSize
    $img[$ntfsBase + 0] = 0xEB; $img[$ntfsBase + 1] = 0x52; $img[$ntfsBase + 2] = 0x90
    [Array]::Copy([System.Text.Encoding]::ASCII.GetBytes('NTFS    '), 0, $img, $ntfsBase + 0x03, 8)
    [Array]::Copy([BitConverter]::GetBytes([uint16]512),  0, $img, $ntfsBase + 0x0B, 2)
    $img[$ntfsBase + 0x0D] = 8 # 8 sectors * 512 = 4096 B/cluster
    [Array]::Copy([BitConverter]::GetBytes([uint64]6143), 0, $img, $ntfsBase + 0x28, 8)
    [Array]::Copy([BitConverter]::GetBytes([uint64]4),    0, $img, $ntfsBase + 0x30, 8) # $MFT at cluster 4 (LBA 2080)
    [Array]::Copy([BitConverter]::GetBytes([uint64]2),    0, $img, $ntfsBase + 0x38, 8)
    [Array]::Copy([BitConverter]::GetBytes([uint64]0x5EC70902CAFEBEEF), 0, $img, $ntfsBase + 0x48, 8)
    $img[$ntfsBase + 510] = 0x55; $img[$ntfsBase + 511] = 0xAA

    # --- LBA 2080: Real 1024-byte NTFS $MFT Records ---
    # Record #0 ($MFT itself -> allows partition start auto-inference even if VBR is wiped)
    $mft0 = New-MftRecordBytes -RecordNumber 0 -FileName '$MFT' -IsDeleted $false -DataRuns @(@{ StartCluster = 4; Count = 2 }) -NonResidentSize 8192
    [Array]::Copy($mft0, 0, $img, $ntfsBase + (4 * 4096), 1024)

    # Record #36: Active Resident file (stored right inside the MFT record)
    $resPayload = [System.Text.Encoding]::UTF8.GetBytes("Active resident NTFS note recovered directly from MFT record #36.`nNo cluster chain needed.")
    $mft36 = New-MftRecordBytes -RecordNumber 36 -FileName 'notes_secret.txt' -IsDeleted $false -ResidentData $resPayload
    [Array]::Copy($mft36, 0, $img, $ntfsBase + (4 * 4096) + 1024, 1024)

    # Record #37: DELETED, FRAGMENTED arbitrary-extension file spanning Cluster 10 + Cluster 15
    $part1 = [System.Text.Encoding]::ASCII.GetBytes("(kicad_pcb (version 20240108) (generator sectorscope_test)`n" + ("  ; Fragment 1 stored at NTFS cluster 10`n" * 98))
    $part2 = [System.Text.Encoding]::ASCII.GetBytes("  ; Fragment 2 jumped over gap to NTFS cluster 15!`n  (segment (start 10 20) (end 30 40))`n)`n")
    $frag1Len = [math]::Min(4096, $part1.Length)
    [Array]::Copy($part1, 0, $img, $ntfsBase + (10 * 4096), $frag1Len)
    [Array]::Copy($part2, 0, $img, $ntfsBase + (15 * 4096), $part2.Length)

    $totalFragSize = 4096 + $part2.Length
    $mft37 = New-MftRecordBytes -RecordNumber 37 -FileName 'deleted_blueprint.kicad_pcb' -IsDeleted $true `
        -DataRuns @(@{ StartCluster = 10; Count = 1 }, @{ StartCluster = 15; Count = 1 }) -NonResidentSize $totalFragSize
    [Array]::Copy($mft37, 0, $img, $ntfsBase + (4 * 4096) + 2048, 1024)

    [System.IO.File]::WriteAllBytes($Path, $img)
}
