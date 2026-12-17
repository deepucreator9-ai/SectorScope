# SectorScope v2.0

A zero-install, read-only raw disk hex inspector, forensic cloner, NTFS `$MFT` hunter, and multi-format file carver built in **PowerShell 7 + inline C#**.

No Electron bloat, no custom kernel drivers, no third-party DLLs, no installers. Drop the folder on a thumb drive and run it straight on any Windows machine.

---

## Folder Structure

```text
SectorScope/
├── SectorScope.ps1             # Entry point, custom ANSI HUD, kernel device picker
└── src/
    ├── RawDiskEngine.cs        # Win32 P/Invoke I/O, QueryDosDeviceW prober, cloner, search, structural carver, text harvester
    ├── NtfsMftEngine.cs        # Raw NTFS $MFT "FILE" hunter, USA fixups, resident & fragmented data-run extractor
    ├── PartitionParser.ps1     # MBR/GPT parser, NTFS/FAT32 VBR decoder, live sector signature detector
    ├── RecoveryWorkflows.ps1   # Interactive UIs for [I] Clone, [M] MFT Recovery, [C] Carver, same-disk safety lock
    └── TestImageBuilder.ps1    # Builds a 4 MB synthetic disk image with real payloads & fragmented deleted files
```

---

## How It Works Fundamentally

Pure PowerShell is way too slow to chew through gigabytes of raw disk bytes. SectorScope splits the job cleanly: **C# compiled into RAM at startup (`Add-Type`) does every hot loop**, while **PowerShell handles orchestration, partition decoding, manifests, and the terminal HUD**.

### 1. Strict Read-Only Block I/O (`RawDiskEngine.cs`)
* Uses Win32 P/Invoke (`kernel32.dll` -> `CreateFileW`, `SetFilePointerEx`, `ReadFile`, `DeviceIoControl`) hardcoded strictly to `GENERIC_READ`. There are zero write flags anywhere in the device reader.
* Works in **dual mode**: accepts either a physical kernel path (`\\.\PhysicalDriveN`, `\\.\HarddiskVolumeN`, `\\.\Volume{GUID}`) or a normal `.img` file on disk.
* Enforces sector-aligned reads (`512B` or `4096B` 4Kn) and tries `FILE_FLAG_NO_BUFFERING` to bypass stale OS cache, automatically downgrading if a flaky USB bridge throws Win32 Error `87`.
* **Bad-sector resilience (`ReadChunkResilient`)**: Reads fast in 1 MB–4 MB chunks. If a chunk fails on dying media, it drops down to single-sector reads, zero-fills only the dead sectors, logs their LBAs, and keeps moving instead of crashing.

### 2. Bypassing Windows Disk Management (`DeviceProber`)
* Instead of trusting WMI (`Win32_DiskDrive`)—which hangs or hides RAW/corrupted USB and SD drives—SectorScope calls `QueryDosDeviceW` directly against the Windows kernel namespace and probes `PhysicalDrive0..15`, `HarddiskVolume*`, and `Volume{GUID}` paths.
* Falls back to `IOCTL_DISK_GET_LENGTH_INFO` (`0x0007405C`) and `IOCTL_STORAGE_QUERY_PROPERTY` (`0x002D1400`) to pull real capacity, bus type (USB, NVMe, SATA, SD), and vendor/model strings when standard geometry calls fail.

### 3. Three-Layer Recovery Stack
No single recovery trick works on everything, so SectorScope stacks three engines:

| Layer | Engine | How It Works | What It Recovers |
| :--- | :--- | :--- | :--- |
| **1. Raw NTFS `$MFT` Hunter** | `NtfsMftEngine.cs` | Scans raw sectors on 512B boundaries for 1024-byte `FILE` records—**even if MBR, GPT, and the VBR are wiped**. Applies NTFS Update Sequence Array (USA) fixups, infers the original partition base offset from either a live VBR or `$MFT` record `#0`, and decodes `$FILE_NAME` (`0x30`) + `$DATA` (`0x80`) runlists (signed LCN deltas). | **Any file extension**, original filenames, deleted files, resident small files, and multi-fragment files. |
| **2. Structural Binary Carver** | `RawDiskEngine.cs` | Scans in 4 MB chunks with boundary-overlap carry (so headers split across chunk boundaries are never missed). Uses format-specific parsers instead of blind footers where possible. | **Images:** PNG, JPEG (EXIF-thumbnail aware), GIF, BMP. **Docs/Archives:** PDF, ZIP (auto-classifies `.docx`, `.xlsx`, `.pptx`, `.apk`, `.jar` + honors EOCD comments), 7-Zip, RAR5. **Media/DB/Bin:** RIFF (`.wav`, `.avi`, `.webp`), MP4/MOV/M4A (ISO atom walker), SQLite (`page_size * page_count`), PE (`.exe`/`.dll` section bounds). |
| **3. Plaintext & Code Harvester** | `RawDiskEngine.cs` | Scans for contiguous printable ASCII/UTF-8 sectors without embedded nulls and classifies basic headers (`json`, `html`, `xml`, `ps1`, `py`, `txt`). | Headerless source code, configs, notes, and logs when filesystem tables are gone. |

### 4. Double-Buffered Truecolor ANSI HUD (`SectorScope.ps1`)
* Switches into the terminal's alternate screen buffer (`ESC[?1049h`), builds every frame inside a single `StringBuilder`, and flushes it in one `[Console]::Write()` call for zero flicker.
* Computes live **Shannon Entropy** (`0.00` to `8.00` bits/byte) per sector so you can tell at a glance whether a sector is wiped (`ZERO`), normal structures/text (`STRUCT`), or compressed/encrypted (`PACKED!`).
* Every carved, cloned, or `$MFT`-extracted file is hashed on the fly with `IncrementalHash` (**SHA-256**) and logged to `manifest.csv`, `manifest.json`, and `bad_sectors.log`.

---

## How To Use It

### Requirements
* **Windows 10 / 11**
* **PowerShell 7+** (`pwsh`)
* **Windows Terminal** (recommended for clean truecolor ANSI rendering and wide layout)
* **Administrator privileges** — *only* required when opening physical devices (`\\.\PhysicalDriveN` / raw volumes). Safe `.img` inspection runs as a normal user.

### Quick Start (Safe Sandbox Mode)
Run this in PowerShell 7 inside the `SectorScope` folder. On first run (or with `-RebuildTestImage`), it builds a 4 MB synthetic test disk (`test_corrupted.img`) seeded with a FAT32 partition, an NTFS partition, real PNG/PDF/JPEG/ZIP/WAV/BMP files, raw Python code, a high-entropy noise block, and real NTFS `$MFT` records (including a **deleted, 2-fragment `.kicad_pcb` file**):

```powershell
pwsh .\SectorScope.ps1 -RebuildTestImage
```

To open a specific disk image or physical drive directly:

```powershell
pwsh .\SectorScope.ps1 -Target "D:\corrupted_sd.img"
# Or from an elevated (Admin) terminal:
pwsh .\SectorScope.ps1 -Target "\\.\PhysicalDrive2"
```

### HUD Keybinds

| Key | Action |
| :--- | :--- |
| `Up` / `Down` | Scroll rows within the current sector (rolls into prev/next LBA) |
| `Left` / `Right` | Step LBA `-1` / `+1` |
| `PgUp` / `PgDn` | Jump LBA `-16` / `+16` |
| `Home` / `End` | Jump to LBA `0` / last sector |
| `G` | Go to specific LBA (`2080`) or hex byte offset (`0x104000`) |
| `P` | Jump straight to a parsed MBR/GPT partition's start LBA |
| `/` | Search forward for ASCII (`NTFS`) or hex bytes (`hex:52 49 46 46` / `0xFFD8FF`) |
| `N` | Jump to next search match |
| `V` | Open NTFS / FAT32 Volume Boot Record inspector (`J` jumps straight to `$MFT` or FAT32 Data Area) \vert{} \vert{} `M` \vert{} Launch **Raw NTFS `$MFT` Hunter** (Active + Deleted, any extension) |
| `C` | Launch **Multi-Format Structural Carver + Plaintext Harvester** |
| `I` | Launch **Forensic Disk Imager** (linear clone to `.img` + SHA-256 + bad-sector map) |
| `B` | View session Bad-Sector Log |
| `D` | Open **Kernel Device Prober** (`M` inside picker to type any raw device or `.img` path manually) |
| `Q` / `Esc` | Quit and cleanly restore terminal buffer |

### Recommended Workflow on a Real Dying / Corrupted Drive
1. Launch `pwsh .\SectorScope.ps1` **as Administrator**.
2. Press **`D`** and pick the target device (`\\.\PhysicalDriveN`).
3. **Clone first (`I`):** Dump the drive linearly to a `.img` file on a **different, healthy physical drive**. (SectorScope includes a same-drive safety check that blocks writing recovery output back onto the source `PhysicalDriveN`.)
4. Switch target (`D` -> `M`) to your new `.img` file so you stop hammering dying hardware.
5. Run **`M`** (Raw `$MFT` Hunter) first if the drive was NTFS—this gets you real filenames, arbitrary extensions, and fragmented files. 6. Run **`C`** (Carver + Plaintext) as a fallback for FAT32/exFAT SD cards, formatted sticks, or drives whose `$MFT` was overwritten.

---

## Bugs We Hit & Fixed While Building This

Real bugs caught during live runs on PowerShell 7 and how they were fixed:

1. **Empty `HashSet` Rejected by `[Parameter(Mandatory)]`**
   * *Error:* `Cannot bind argument to parameter 'BadSectorLog' because it is an empty collection.`
   * *Cause:* PowerShell treats mandatory collection parameters as invalid if `.Count -eq 0`, and a healthy drive starts with 0 bad sectors.
   * *Fix:* Added `[AllowEmptyCollection()]` on `$BadSectorLog` and `$BadSectors` parameters across `RecoveryWorkflows.ps1`.

2. **Hex Literal Signed Overflow (`0xFFFFFFFF` -> `-1`)**
   * *Error:* `Cannot convert value "-1" to type "System.UInt32"` in `TestImageBuilder.ps1`.
   * *Cause:* PowerShell parses `0xFFFFFFFF` as a signed `[int32]` (`-1`) before evaluating `[uint32]`, triggering an overflow.
   * *Fix:* Switched to the unsigned literal suffix `0xFFFFFFFFu`.

3. **`[Console]::Write()` Argument Splitting with `-f`**
   * *Cause:* Writing `[Console]::Write("...{0}...{1}..." -f $pct, $mbps,$hits)` caused PowerShell to pass `$mbps` and `$hits` as extra parameters to `Console.Write` instead of the `-f` operator.
   * *Fix:* Wrapped the entire `-f` expression in outer parentheses: `[Console]::Write(("..." -f $pct,$mbps, $hits))`.  4. **ANSI Variable Name Bleed (`$FG_DIM0x`)**
   * *Cause:* `"$FG_DIM0x{3:X10}"` parsed `$FG_DIM0x` as a nonexistent variable, silently dropping the color code and `0x` prefix.
   * *Fix:* Braced the variable explicitly: `"${FG_DIM}0x{3:X10}"`.  5. **Progress Bar Throttle Scope Bug** * *Cause:* Updating `$script:lastDraw` inside the C# callback delegate did not mutate the local `$lastDraw` variable, causing redraws on every single chunk. * *Fix:* Captured a mutable reference hashtable (`$drawState = @{ LastMs = 0L }`) so the delegate updates the timestamp cleanly.

6. **PowerShell 7 Obsolete `Export-Csv` Warning**
   * *Warning:* `Parameter 'NoTypeInformation' is obsolete.`
   * *Cause:* PowerShell 7 omits `#TYPE` headers by default; `-NoTypeInformation` is a PowerShell 5.1 leftover.
   * *Fix:* Removed `-NoTypeInformation` from `Export-Csv`.

7. **Win32 Raw Device Gotchas (Handled in C#)**
   * Opening a mounted physical drive with `GENERIC_READ` alone triggers `ERROR_SHARING_VIOLATION` unless `FILE_SHARE_READ | FILE_SHARE_WRITE` is passed to `CreateFileW`.
   * Some cheap USB-to-SATA and SD card bridges reject `FILE_FLAG_NO_BUFFERING` with Win32 Error `87` (`ERROR_INVALID_PARAMETER`), so `RawDiskReader` automatically downgrades the handle and retries once.

---

## What This Means Practically (And Hard Technical Limits)

### Why This Tool Is Actually Useful
* **Portable Bench Triage:** Before committing hours to TestDisk, PhotoRec, R-Studio, or DMDE—or installing anything on a client's machine—you can see in 10 seconds whether a drive is readable, whether its partition table is wiped, whether the data is encrypted (entropy ~`7.7–8.0`), and whether `$MFT` records are still sitting intact on raw sectors.
* **Auditable & Zero Black Boxes:** Every line of Win32 I/O, signature math, and SHA-256 hashing is plain C# and PowerShell you can read, tweak, and extend with new file formats in minutes.
* **Safe by Architecture:** Strict `GENERIC_READ` handles + same-physical-disk write blocking + clone-first imaging prevent accidental self-sabotage.

### Honest Limits (Where Software Physics Stops)
Do not expect magic where hardware doesn't allow it:
* **Dead Controller / 0 MB Capacity / Firmware Panic:** If an SSD or SD card controller crashes into ROM mode and reports `0` sectors (or refuses to enumerate on USB/SATA), **no Windows API can read a single byte**. That requires hardware firmware tools (PC-3000) or physical NAND chip-off recovery.
* **Bus Drops & Severe Physical Failure:** If a dying drive disconnects every time it hits a bad sector, Windows' `usbstor`/`storahci` driver stack will freeze the machine. For severely failing physical drives, boot Linux and image the disk with `ddrescue` first, then open the `.img` in SectorScope.
* **Fragmented Files Without `$MFT`:** If the NTFS `$MFT` itself was overwritten and you have to rely on `[C]` signature carving, only contiguous (unfragmented) files carve cleanly. Fragmented files will corrupt after the first fragment—that's a fundamental limit of header/footer carving, not a bug.
* **Encryption / TRIM:** BitLocker/VeraCrypt volumes without keys look like high-entropy random noise (`~7.9 b/B`). Deleted files on modern SSDs where Windows already issued `TRIM` return pure zeros (`0.00 b/B`)—once the SSD zeros those LBAs, the data is gone permanently.
