using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;

namespace SectorScope
{
    public sealed class SectorReadResult
    {
        public byte[] Data { get; set; }
        public int BytesRead { get; set; }
        public bool Success { get; set; }
        public int Win32Error { get; set; }
        public string ErrorMessage { get; set; }
    }

    public sealed class DeviceProbeInfo
    {
        public string DevicePath { get; set; }
        public string Category { get; set; }
        public string Model { get; set; }
        public string BusType { get; set; }
        public long SizeBytes { get; set; }
        public int SectorSize { get; set; }
        public bool Accessible { get; set; }
        public string StatusNote { get; set; }
    }

    public sealed class CloneReport
    {
        public string OutputPath { get; set; }
        public long BytesCopied { get; set; }
        public long TotalBytes { get; set; }
        public List<long> BadSectors { get; set; } = new List<long>();
        public double ElapsedSeconds { get; set; }
        public bool Cancelled { get; set; }
        public string Sha256 { get; set; }
        public string Error { get; set; }
    }

    public sealed class SearchHit
    {
        public bool Found { get; set; }
        public bool Cancelled { get; set; }
        public long ByteOffset { get; set; }
        public long Lba { get; set; }
        public int SectorOffset { get; set; }
        public List<long> BadSectors { get; set; } = new List<long>();
    }

    public enum CarveMode
    {
        Footer,
        Jpeg,
        Zip,
        Riff,
        Bmp,
        Mp4Box,
        Sqlite,
        SevenZip,
        PeExe
    }

    public sealed class CarveSignature
    {
        public string Name { get; set; }
        public string Extension { get; set; }
        public byte[] Header { get; set; }
        public int HeaderOffset { get; set; } // Non-zero for MP4 ("ftyp" sits at +4)
        public byte[] Footer { get; set; }
        public int FooterExtraBytes { get; set; }
        public long MaxSizeBytes { get; set; }
        public CarveMode Mode { get; set; }
    }

    public sealed class ScanHit
    {
        public string TypeName { get; set; }
        public string Extension { get; set; }
        public long StartOffset { get; set; }
        public long StartLba { get; set; }
    }

    public sealed class ScanReport
    {
        public List<ScanHit> Hits { get; set; } = new List<ScanHit>();
        public List<long> BadSectors { get; set; } = new List<long>();
        public long BytesScanned { get; set; }
        public double ElapsedSeconds { get; set; }
        public bool Cancelled { get; set; }
    }

    public sealed class CarveResult
    {
        public int Index { get; set; }
        public string TypeName { get; set; }
        public string Extension { get; set; }
        public long StartOffset { get; set; }
        public long StartLba { get; set; }
        public long BytesWritten { get; set; }
        public bool Intact { get; set; }
        public string Sha256 { get; set; }
        public string OutputFile { get; set; }
        public int BadSectorsHit { get; set; }
        public string Error { get; set; }
    }

    public sealed class TextHarvestReport
    {
        public List<CarveResult> Files { get; set; } = new List<CarveResult>();
        public List<long> BadSectors { get; set; } = new List<long>();
        public long BytesScanned { get; set; }
        public double ElapsedSeconds { get; set; }
        public bool Cancelled { get; set; }
    }

    public static class DeviceProber
    {
        private const uint GENERIC_READ = 0x80000000;
        private const uint FILE_SHARE_READ = 0x00000001;
        private const uint FILE_SHARE_WRITE = 0x00000002;
        private const uint OPEN_EXISTING = 3;
        private const uint FILE_ATTRIBUTE_NORMAL = 0x80;
        private const uint IOCTL_DISK_GET_DRIVE_GEOMETRY_EX = 0x000700A0;
        private const uint IOCTL_DISK_GET_LENGTH_INFO = 0x0007405C;
        private const uint IOCTL_STORAGE_QUERY_PROPERTY = 0x002D1400;

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern uint QueryDosDeviceW(string lpDeviceName, char[] lpTargetPath, uint ucchMax);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern SafeFileHandle CreateFileW(
            string lpFileName, uint dwDesiredAccess, uint dwShareMode,
            IntPtr lpSecurityAttributes, uint dwCreationDisposition,
            uint dwFlagsAndAttributes, IntPtr hTemplateFile);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool DeviceIoControl(
            SafeFileHandle hDevice, uint dwIoControlCode,
            byte[] lpInBuffer, uint nInBufferSize,
            byte[] lpOutBuffer, uint nOutBufferSize,
            out uint lpBytesReturned, IntPtr lpOverlapped);

        private static string BusTypeName(uint bus)
        {
            switch (bus)
            {
                case 1: return "SCSI";
                case 2: return "ATAPI";
                case 3: return "ATA";
                case 7: return "USB";
                case 8: return "RAID";
                case 11: return "SATA";
                case 12: return "SD";
                case 13: return "MMC";
                case 14: return "Virtual";
                case 15: return "FileBacked";
                case 17: return "NVMe";
                default: return "RAW";
            }
        }

        private static string ReadNullTermAscii(byte[] buf, int offset)
        {
            if (offset <= 0 || offset >= buf.Length) return string.Empty;
            int end = offset;
            while (end < buf.Length && buf[end] != 0) end++;
            return Encoding.ASCII.GetString(buf, offset, end - offset).Trim();
        }

        public static List<DeviceProbeInfo> EnumerateKernelDevices()
        {
            var foundNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var rxPhys = new Regex(@"^PhysicalDrive(\d+)$", RegexOptions.IgnoreCase);
            var rxVol  = new Regex(@"^HarddiskVolume(\d+)$", RegexOptions.IgnoreCase);
            var rxGuid = new Regex(@"^Volume\{[0-9a-fA-F\-]+\}$", RegexOptions.IgnoreCase);

            // Pull live kernel DOS namespace directly (bypasses WMI / Disk Management)
            int cap = 65536;
            for (int attempt = 0; attempt < 4; attempt++)
            {
                char[] buf = new char[cap];
                uint chars = QueryDosDeviceW(null, buf, (uint)cap);
                if (chars > 0)
                {
                    int start = 0;
                    for (int i = 0; i < chars; i++)
                    {
                        if (buf[i] == '\0')
                        {
                            if (i > start)
                            {
                                string name = new string(buf, start, i - start);
                                if (rxPhys.IsMatch(name) || rxVol.IsMatch(name) || rxGuid.IsMatch(name))
                                    foundNames.Add(name);
                            }
                            start = i + 1;
                        }
                    }
                    break;
                }
                int err = Marshal.GetLastWin32Error();
                if (err == 122) cap *= 2; // ERROR_INSUFFICIENT_BUFFER
                else break;
            }

            // Always probe PhysicalDrive0..15 directly in case of broken enumeration
            for (int i = 0; i < 16; i++) foundNames.Add($"PhysicalDrive{i}");

            var results = new List<DeviceProbeInfo>();
            foreach (string name in foundNames)
            {
                string path = @"\\.\" + name;
                bool isPhys = rxPhys.IsMatch(name);
                bool isVol  = rxVol.IsMatch(name);
                string category = isPhys ? "PHYSICAL" : (isVol ? "VOLUME" : "GUID-VOL");

                using (var h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                    IntPtr.Zero, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, IntPtr.Zero))
                {
                    if (h.IsInvalid)
                    {
                        int err = Marshal.GetLastWin32Error();
                        // Skip non-existent slots (ERROR_FILE_NOT_FOUND = 2), keep Access Denied (5) or hardware errors
                        if (err == 2 || err == 3) continue;
                        results.Add(new DeviceProbeInfo
                        {
                            DevicePath = path,
                            Category = category,
                            Model = isPhys ? "Physical Disk (Locked/No Admin)" : "Raw Volume (Locked/No Admin)",
                            BusType = "N/A",
                            SectorSize = 512,
                            SizeBytes = 0,
                            Accessible = false,
                            StatusNote = err == 5 ? "Access Denied (Run Admin)" : $"Win32 0x{err:X}"
                        });
                        continue;
                    }

                    int bps = 512;
                    long size = 0;
                    string model = string.Empty;
                    string bus = "RAW";

                    byte[] geom = new byte[256];
                    if (DeviceIoControl(h, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, null, 0, geom, (uint)geom.Length, out uint gRet, IntPtr.Zero) && gRet >= 32)
                    {
                        int qBps = BitConverter.ToInt32(geom, 20);
                        long qSize = BitConverter.ToInt64(geom, 24);
                        if (qBps > 0) bps = qBps;
                        if (qSize > 0) size = qSize;
                    }

                    // Fallback: IOCTL_DISK_GET_LENGTH_INFO works on raw volumes & flaky USB/SD bridges
                    if (size <= 0)
                    {
                        byte[] lenBuf = new byte[16];
                        if (DeviceIoControl(h, IOCTL_DISK_GET_LENGTH_INFO, null, 0, lenBuf, (uint)lenBuf.Length, out uint lRet, IntPtr.Zero) && lRet >= 8)
                        {
                            long qSize = BitConverter.ToInt64(lenBuf, 0);
                            if (qSize > 0) size = qSize;
                        }
                    }

                    // Query hardware descriptor (Vendor / Product / BusType) directly from controller
                    byte[] propQuery = new byte[12]; // PropertyId=0 (StorageDeviceProperty), QueryType=0
                    byte[] propOut = new byte[512];
                    if (DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, propQuery, (uint)propQuery.Length, propOut, (uint)propOut.Length, out uint pRet, IntPtr.Zero) && pRet >= 32)
                    {
                        int vOff = BitConverter.ToInt32(propOut, 12);
                        int pOff = BitConverter.ToInt32(propOut, 16);
                        uint busId = BitConverter.ToUInt32(propOut, 28);
                        bus = BusTypeName(busId);
                        string vendor = ReadNullTermAscii(propOut, vOff);
                        string prod = ReadNullTermAscii(propOut, pOff);
                        model = $"{vendor} {prod}".Trim();
                    }

                    if (string.IsNullOrWhiteSpace(model))
                        model = isPhys ? "Unidentified Physical Device" : "Unmounted / Raw Volume";

                    results.Add(new DeviceProbeInfo
                    {
                        DevicePath = path,
                        Category = category,
                        Model = model,
                        BusType = bus,
                        SectorSize = bps,
                        SizeBytes = size,
                        Accessible = true,
                        StatusNote = size > 0 ? "OK" : "0B / No Media"
                    });
                }
            }

            results.Sort((a, b) =>
            {
                int ca = a.Category == "PHYSICAL" ? 0 : (a.Category == "VOLUME" ? 1 : 2);
                int cb = b.Category == "PHYSICAL" ? 0 : (b.Category == "VOLUME" ? 1 : 2);
                if (ca != cb) return ca.CompareTo(cb);
                return string.Compare(a.DevicePath, b.DevicePath, StringComparison.OrdinalIgnoreCase);
            });

            return results;
        }
    }

    public sealed class RawDiskReader : IDisposable
    {
        private const uint GENERIC_READ = 0x80000000;
        private const uint FILE_SHARE_READ = 0x00000001;
        private const uint FILE_SHARE_WRITE = 0x00000002;
        private const uint OPEN_EXISTING = 3;
        private const uint FILE_ATTRIBUTE_NORMAL = 0x80;
        private const uint FILE_FLAG_NO_BUFFERING = 0x20000000;
        private const uint IOCTL_DISK_GET_DRIVE_GEOMETRY_EX = 0x000700A0;
        private const uint IOCTL_DISK_GET_LENGTH_INFO = 0x0007405C;

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern SafeFileHandle CreateFileW(
            string lpFileName, uint dwDesiredAccess, uint dwShareMode,
            IntPtr lpSecurityAttributes, uint dwCreationDisposition,
            uint dwFlagsAndAttributes, IntPtr hTemplateFile);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool DeviceIoControl(
            SafeFileHandle hDevice, uint dwIoControlCode,
            IntPtr lpInBuffer, uint nInBufferSize,
            byte[] lpOutBuffer, uint nOutBufferSize,
            out uint lpBytesReturned, IntPtr lpOverlapped);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetFilePointerEx(
            SafeFileHandle hFile, long liDistanceToMove,
            out long lpNewFilePointer, uint dwMoveMethod);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool ReadFile(
            SafeFileHandle hFile, byte[] lpBuffer,
            uint nNumberOfBytesToRead, out uint lpNumberOfBytesRead,
            IntPtr lpOverlapped);

        private SafeFileHandle _deviceHandle;
        private FileStream _fileStream;
        private bool _usingNoBuffering;
        private bool _disposed;

        public string TargetPath { get; }
        public bool IsPhysicalDevice { get; }
        public int SectorSize { get; private set; }
        public long DiskSize { get; private set; }
        public long TotalSectors => SectorSize > 0 ? DiskSize / SectorSize : 0;

        public RawDiskReader(string targetPath, int fallbackSectorSize = 512)
        {
            TargetPath = targetPath;
            IsPhysicalDevice = targetPath.StartsWith(@"\\.\", StringComparison.OrdinalIgnoreCase);

            if (IsPhysicalDevice)
            {
                OpenPhysicalHandle(useNoBuffering: true);
                QueryPhysicalGeometry(fallbackSectorSize);
            }
            else
            {
                if (!File.Exists(targetPath))
                    throw new FileNotFoundException("Disk image not found.", targetPath);

                _fileStream = new FileStream(targetPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                SectorSize = fallbackSectorSize;
                DiskSize = _fileStream.Length;
            }
        }

        private void OpenPhysicalHandle(bool useNoBuffering)
        {
            _deviceHandle?.Dispose();
            uint flags = useNoBuffering ? (FILE_ATTRIBUTE_NORMAL | FILE_FLAG_NO_BUFFERING) : FILE_ATTRIBUTE_NORMAL;
            _deviceHandle = CreateFileW(
                TargetPath, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                IntPtr.Zero, OPEN_EXISTING, flags, IntPtr.Zero);

            if (_deviceHandle.IsInvalid && useNoBuffering)
            {
                _deviceHandle = CreateFileW(
                    TargetPath, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                    IntPtr.Zero, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, IntPtr.Zero);
                useNoBuffering = false;
            }

            if (_deviceHandle.IsInvalid)
            {
                int err = Marshal.GetLastWin32Error();
                throw new IOException($"Failed to open {TargetPath} (Win32 Error {err}). Run PowerShell as Administrator for raw devices.");
            }

            _usingNoBuffering = useNoBuffering;
        }

        private void QueryPhysicalGeometry(int fallbackSectorSize)
        {
            SectorSize = fallbackSectorSize;
            DiskSize = 0;

            byte[] geom = new byte[256];
            if (DeviceIoControl(_deviceHandle, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, IntPtr.Zero, 0, geom, (uint)geom.Length, out uint gRet, IntPtr.Zero) && gRet >= 32)
            {
                int bps = BitConverter.ToInt32(geom, 20);
                long size = BitConverter.ToInt64(geom, 24);
                if (bps > 0) SectorSize = bps;
                if (size > 0) DiskSize = size;
            }

            if (DiskSize <= 0)
            {
                byte[] lenBuf = new byte[16];
                if (DeviceIoControl(_deviceHandle, IOCTL_DISK_GET_LENGTH_INFO, IntPtr.Zero, 0, lenBuf, (uint)lenBuf.Length, out uint lRet, IntPtr.Zero) && lRet >= 8)
                {
                    long size = BitConverter.ToInt64(lenBuf, 0);
                    if (size > 0) DiskSize = size;
                }
            }
        }

        public SectorReadResult ReadSectors(long startLba, int sectorCount = 1)
        {
            if (startLba < 0 || sectorCount <= 0)
            {
                return new SectorReadResult
                {
                    Data = Array.Empty<byte>(),
                    Success = false,
                    ErrorMessage = "Invalid LBA or sector count."
                };
            }

            long byteOffset = startLba * SectorSize;
            int bytesToRead = sectorCount * SectorSize;
            byte[] buffer = new byte[bytesToRead];

            if (IsPhysicalDevice)
            {
                for (int attempt = 0; attempt < 2; attempt++)
                {
                    if (!SetFilePointerEx(_deviceHandle, byteOffset, out _, 0))
                    {
                        int err = Marshal.GetLastWin32Error();
                        return new SectorReadResult
                        {
                            Data = buffer,
                            Success = false,
                            Win32Error = err,
                            ErrorMessage = $"Seek failed at LBA {startLba} (Win32 0x{err:X})"
                        };
                    }

                    if (ReadFile(_deviceHandle, buffer, (uint)bytesToRead, out uint read, IntPtr.Zero))
                    {
                        return new SectorReadResult
                        {
                            Data = buffer,
                            BytesRead = (int)read,
                            Success = true
                        };
                    }

                    int rErr = Marshal.GetLastWin32Error();
                    // Some USB/SD bridges reject NO_BUFFERING with ERROR_INVALID_PARAMETER (87); auto-downgrade once
                    if (rErr == 87 && _usingNoBuffering && attempt == 0)
                    {
                        OpenPhysicalHandle(useNoBuffering: false);
                        continue;
                    }

                    return new SectorReadResult
                    {
                        Data = buffer,
                        BytesRead = (int)read,
                        Success = false,
                        Win32Error = rErr,
                        ErrorMessage = $"Read failed at LBA {startLba} (Win32 0x{rErr:X})"
                    };
                }
            }
            else
            {
                if (byteOffset >= _fileStream.Length)
                {
                    return new SectorReadResult
                    {
                        Data = buffer,
                        Success = false,
                        ErrorMessage = $"LBA {startLba} is beyond end of image."
                    };
                }

                _fileStream.Seek(byteOffset, SeekOrigin.Begin);
                int totalRead = 0;
                while (totalRead < bytesToRead)
                {
                    int n = _fileStream.Read(buffer, totalRead, bytesToRead - totalRead);
                    if (n == 0) break;
                    totalRead += n;
                }

                return new SectorReadResult
                {
                    Data = buffer,
                    BytesRead = totalRead,
                    Success = true
                };
            }

            return new SectorReadResult { Data = buffer, Success = false, ErrorMessage = "Unknown read error." };
        }

        public int ReadChunkResilient(long startLba, int sectorCount, byte[] dest, List<long> badSectors)
        {
            var fast = ReadSectors(startLba, sectorCount);
            if (fast.Success && fast.BytesRead > 0)
            {
                Buffer.BlockCopy(fast.Data, 0, dest, 0, fast.BytesRead);
                return fast.BytesRead;
            }

            int totalBytes = 0;
            for (int i = 0; i < sectorCount; i++)
            {
                long lba = startLba + i;
                if (TotalSectors > 0 && lba >= TotalSectors) break;

                int destOff = i * SectorSize;
                var single = ReadSectors(lba, 1);
                if (single.Success && single.BytesRead > 0)
                {
                    Buffer.BlockCopy(single.Data, 0, dest, destOff, single.BytesRead);
                    totalBytes += single.BytesRead;
                }
                else
                {
                    Array.Clear(dest, destOff, SectorSize);
                    badSectors?.Add(lba);
                    totalBytes += SectorSize;
                }
            }
            return totalBytes;
        }

        public CloneReport CloneToImage(string destPath, Func<long, long, int, bool> progressCallback = null)
        {
            var report = new CloneReport
            {
                OutputPath = destPath,
                TotalBytes = DiskSize
            };

            if (DiskSize <= 0)
            {
                report.Error = "Target reports 0 bytes capacity. Cannot determine clone size.";
                return report;
            }

            var sw = Stopwatch.StartNew();
            int chunkSectors = Math.Max(1, (1024 * 1024) / SectorSize); // 1 MB chunks for steady USB/SATA recovery
            byte[] buf = new byte[chunkSectors * SectorSize];

            try
            {
                using (var fs = new FileStream(destPath, FileMode.Create, FileAccess.Write, FileShare.None))
                using (var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256))
                {
                    long curLba = 0;
                    long totalSec = TotalSectors;

                    while (curLba < totalSec)
                    {
                        int toRead = (int)Math.Min(chunkSectors, totalSec - curLba);
                        int got = ReadChunkResilient(curLba, toRead, buf, report.BadSectors);
                        if (got <= 0) break;

                        fs.Write(buf, 0, got);
                        sha.AppendData(buf, 0, got);
                        report.BytesCopied += got;
                        curLba += toRead;

                        if (progressCallback != null)
                        {
                            if (!progressCallback(report.BytesCopied, DiskSize, report.BadSectors.Count))
                            {
                                report.Cancelled = true;
                                break;
                            }
                        }
                    }

                    report.Sha256 = BitConverter.ToString(sha.GetHashAndReset()).Replace("-", "").ToLowerInvariant();
                }
            }
            catch (Exception ex)
            {
                report.Error = ex.Message;
            }

            sw.Stop();
            report.ElapsedSeconds = sw.Elapsed.TotalSeconds;
            return report;
        }

        public SearchHit FindPattern(byte[] pattern, long startByteOffset, Func<long, long, bool> progressCallback = null)
        {
            var result = new SearchHit();
            if (pattern == null || pattern.Length == 0 || DiskSize <= 0 || startByteOffset >= DiskSize)
                return result;

            if (startByteOffset < 0) startByteOffset = 0;

            int patLen = pattern.Length;
            byte firstByte = pattern[0];
            int chunkSectors = Math.Max(1, (4 * 1024 * 1024) / SectorSize);
            int chunkBytes = chunkSectors * SectorSize;
            int overlap = patLen - 1;

            byte[] readBuf = new byte[chunkBytes];
            byte[] combined = new byte[chunkBytes + overlap];
            int carryLen = 0;

            long curLba = startByteOffset / SectorSize;
            long totalSec = TotalSectors;

            while (curLba < totalSec)
            {
                int toRead = (int)Math.Min(chunkSectors, totalSec - curLba);
                long chunkStartByte = curLba * SectorSize;
                int bytesRead = ReadChunkResilient(curLba, toRead, readBuf, result.BadSectors);
                if (bytesRead <= 0) break;

                Buffer.BlockCopy(readBuf, 0, combined, carryLen, bytesRead);
                int totalLen = carryLen + bytesRead;
                long baseOffset = chunkStartByte - carryLen;

                int searchLimit = totalLen - patLen;
                for (int i = 0; i <= searchLimit; i++)
                {
                    if (combined[i] != firstByte) continue;
                    long absPos = baseOffset + i;
                    if (absPos < startByteOffset) continue;

                    bool match = true;
                    for (int j = 1; j < patLen; j++)
                    {
                        if (combined[i + j] != pattern[j]) { match = false; break; }
                    }
                    if (match)
                    {
                        result.Found = true;
                        result.ByteOffset = absPos;
                        result.Lba = absPos / SectorSize;
                        result.SectorOffset = (int)(absPos % SectorSize);
                        return result;
                    }
                }

                if (overlap > 0 && totalLen >= overlap)
                {
                    Buffer.BlockCopy(combined, totalLen - overlap, combined, 0, overlap);
                    carryLen = overlap;
                }
                else
                {
                    carryLen = 0;
                }

                curLba += toRead;

                if (progressCallback != null)
                {
                    long doneBytes = Math.Min(DiskSize, curLba * SectorSize);
                    if (!progressCallback(doneBytes, DiskSize))
                    {
                        result.Cancelled = true;
                        return result;
                    }
                }
            }

            return result;
        }

        public ScanReport ScanSignatures(CarveSignature[] signatures, Func<long, long, int, bool> progressCallback = null)
        {
            var report = new ScanReport();
            if (signatures == null || signatures.Length == 0 || DiskSize <= 0)
                return report;

            var sw = Stopwatch.StartNew();

            bool[] firstByteMask = new bool[256];
            int maxNeeded = 16;
            int minHeaderLen = int.MaxValue;
            foreach (var s in signatures)
            {
                if (s.Header == null || s.Header.Length == 0) continue;
                firstByteMask[s.Header[0]] = true;
                int span = s.Header.Length + s.HeaderOffset + 12;
                if (span > maxNeeded) maxNeeded = span;
                if (s.Header.Length < minHeaderLen) minHeaderLen = s.Header.Length;
            }

            int chunkSectors = Math.Max(1, (4 * 1024 * 1024) / SectorSize);
            int chunkBytes = chunkSectors * SectorSize;
            int overlap = maxNeeded;

            byte[] readBuf = new byte[chunkBytes];
            byte[] combined = new byte[chunkBytes + overlap];
            int carryLen = 0;
            var seenOffsets = new HashSet<long>();

            long curLba = 0;
            long totalSec = TotalSectors;

            while (curLba < totalSec)
            {
                int toRead = (int)Math.Min(chunkSectors, totalSec - curLba);
                long chunkStartByte = curLba * SectorSize;
                int bytesRead = ReadChunkResilient(curLba, toRead, readBuf, report.BadSectors);
                if (bytesRead <= 0) break;

                Buffer.BlockCopy(readBuf, 0, combined, carryLen, bytesRead);
                int totalLen = carryLen + bytesRead;
                long baseOffset = chunkStartByte - carryLen;

                int limit = totalLen - minHeaderLen;
                for (int i = 0; i <= limit; i++)
                {
                    byte b0 = combined[i];
                    if (!firstByteMask[b0]) continue;

                    for (int sIdx = 0; sIdx < signatures.Length; sIdx++)
                    {
                        var sig = signatures[sIdx];
                        byte[] hdr = sig.Header;
                        if (hdr[0] != b0) continue;

                        int hLen = hdr.Length;
                        if (i + hLen > totalLen) continue;
                        if (i < sig.HeaderOffset) continue;

                        bool match = true;
                        for (int j = 1; j < hLen; j++)
                        {
                            if (combined[i + j] != hdr[j]) { match = false; break; }
                        }
                        if (!match) continue;

                        int fileStartInBuf = i - sig.HeaderOffset;
                        long absOff = baseOffset + fileStartInBuf;
                        if (absOff < 0 || seenOffsets.Contains(absOff)) continue;

                        // Structural pre-validation to kill false positives during scan
                        if (!ValidateSignatureContext(combined, fileStartInBuf, totalLen, sig))
                            continue;

                        seenOffsets.Add(absOff);
                        report.Hits.Add(new ScanHit
                        {
                            TypeName = sig.Name,
                            Extension = sig.Extension,
                            StartOffset = absOff,
                            StartLba = absOff / SectorSize
                        });
                        break;
                    }
                }

                if (overlap > 0 && totalLen >= overlap)
                {
                    Buffer.BlockCopy(combined, totalLen - overlap, combined, 0, overlap);
                    carryLen = overlap;
                }
                else
                {
                    carryLen = 0;
                }

                curLba += toRead;
                report.BytesScanned = Math.Min(DiskSize, curLba * SectorSize);

                if (progressCallback != null)
                {
                    if (!progressCallback(report.BytesScanned, DiskSize, report.Hits.Count))
                    {
                        report.Cancelled = true;
                        break;
                    }
                }
            }

            sw.Stop();
            report.ElapsedSeconds = sw.Elapsed.TotalSeconds;
            return report;
        }

        private static bool ValidateSignatureContext(byte[] buf, int pos, int totalLen, CarveSignature sig)
        {
            switch (sig.Mode)
            {
                case CarveMode.Bmp:
                    if (pos + 14 > totalLen) return false;
                    uint bmpSize = BitConverter.ToUInt32(buf, pos + 2);
                    uint reserved = BitConverter.ToUInt32(buf, pos + 6);
                    uint pixelOff = BitConverter.ToUInt32(buf, pos + 10);
                    return reserved == 0 && bmpSize >= 54 && bmpSize <= sig.MaxSizeBytes && pixelOff >= 54 && pixelOff < bmpSize;

                case CarveMode.Riff:
                    if (pos + 12 > totalLen) return false;
                    uint riffSize = BitConverter.ToUInt32(buf, pos + 4);
                    if (riffSize < 12 || (long)riffSize + 8 > sig.MaxSizeBytes) return false;
                    // FourCC at +8..+11 must be uppercase ASCII or space (WAVE, AVI , WEBP)
                    for (int k = 8; k < 12; k++)
                    {
                        byte c = buf[pos + k];
                        if (!((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == ' ')) return false;
                    }
                    return true;

                case CarveMode.Mp4Box:
                    if (pos + 12 > totalLen) return false;
                    uint boxSize = ReadUInt32BE(buf, pos);
                    return boxSize >= 16 && boxSize <= 128;

                case CarveMode.PeExe:
                    if (pos + 64 > totalLen) return false;
                    uint peOff = BitConverter.ToUInt32(buf, pos + 60);
                    return peOff >= 64 && peOff <= 4096;

                default:
                    return true;
            }
        }

        private sealed class BufferedDiskCursor
        {
            private readonly RawDiskReader _reader;
            private readonly int _chunkSectors;
            private readonly byte[] _buf;
            private long _nextLba;
            private int _pos;
            private int _len;
            public int BadSectorsHit { get; private set; }

            public BufferedDiskCursor(RawDiskReader reader, long startByteOffset)
            {
                _reader = reader;
                _chunkSectors = Math.Max(1, (256 * 1024) / reader.SectorSize);
                _buf = new byte[_chunkSectors * reader.SectorSize];
                _nextLba = startByteOffset / reader.SectorSize;
                int intraOffset = (int)(startByteOffset % reader.SectorSize);
                if (Refill() && intraOffset < _len) _pos = intraOffset;
                else _pos = _len;
            }

            private bool Refill()
            {
                if (_reader.TotalSectors > 0 && _nextLba >= _reader.TotalSectors)
                {
                    _pos = 0; _len = 0;
                    return false;
                }

                int count = _chunkSectors;
                if (_reader.TotalSectors > 0)
                    count = (int)Math.Min(count, _reader.TotalSectors - _nextLba);

                var badList = new List<long>();
                int read = _reader.ReadChunkResilient(_nextLba, count, _buf, badList);
                BadSectorsHit += badList.Count;
                _nextLba += count;
                _pos = 0;
                _len = read;
                return read > 0;
            }

            public int ReadByte()
            {
                if (_pos >= _len && !Refill()) return -1;
                return _buf[_pos++];
            }

            public int ReadBytes(byte[] dest, int offset, int count)
            {
                int done = 0;
                while (done < count)
                {
                    if (_pos >= _len && !Refill()) break;
                    int avail = Math.Min(count - done, _len - _pos);
                    Buffer.BlockCopy(_buf, _pos, dest, offset + done, avail);
                    _pos += avail;
                    done += avail;
                }
                return done;
            }
        }

        private static uint ReadUInt32BE(byte[] b, int off)
        {
            return ((uint)b[off] << 24) | ((uint)b[off + 1] << 16) | ((uint)b[off + 2] << 8) | b[off + 3];
        }

        private static ulong ReadUInt64BE(byte[] b, int off)
        {
            return ((ulong)ReadUInt32BE(b, off) << 32) | ReadUInt32BE(b, off + 4);
        }

        public CarveResult CarveHit(ScanHit hit, CarveSignature sig, string outputDir, int index)
        {
            var res = new CarveResult
            {
                Index = index,
                TypeName = sig.Name,
                Extension = sig.Extension,
                StartOffset = hit.StartOffset,
                StartLba = hit.StartLba
            };

            string tempPath = Path.Combine(outputDir, $"carved_{index:D4}_LBA{hit.StartLba}.{sig.Extension}");
            res.OutputFile = tempPath;

            var cursor = new BufferedDiskCursor(this, hit.StartOffset);
            byte[] writeBuf = new byte[65536];
            int writePos = 0;
            long written = 0;
            long maxBytes = sig.MaxSizeBytes > 0 ? sig.MaxSizeBytes : 25 * 1024 * 1024;
            string refinedExt = sig.Extension;

            try
            {
                using (var fs = new FileStream(tempPath, FileMode.Create, FileAccess.Write, FileShare.None))
                using (var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256))
                {
                    Action<byte> emit = (byte b) =>
                    {
                        writeBuf[writePos++] = b;
                        written++;
                        if (writePos == writeBuf.Length)
                        {
                            fs.Write(writeBuf, 0, writePos);
                            sha.AppendData(writeBuf, 0, writePos);
                            writePos = 0;
                        }
                    };

                    Action<byte[], int> emitBlock = (byte[] blk, int len) =>
                    {
                        for (int i = 0; i < len; i++) emit(blk[i]);
                    };

                    switch (sig.Mode)
                    {
                        case CarveMode.Jpeg:
                            res.Intact = CarveJpegStream(cursor, emit, maxBytes, () => written);
                            break;
                        case CarveMode.Riff:
                            res.Intact = CarveRiffStream(cursor, emitBlock, maxBytes, out refinedExt);
                            break;
                        case CarveMode.Bmp:
                            res.Intact = CarveBmpStream(cursor, emitBlock, maxBytes);
                            break;
                        case CarveMode.Sqlite:
                            res.Intact = CarveSqliteStream(cursor, emitBlock, maxBytes);
                            break;
                        case CarveMode.SevenZip:
                            res.Intact = CarveSevenZipStream(cursor, emitBlock, maxBytes);
                            break;
                        case CarveMode.Mp4Box:
                            res.Intact = CarveMp4Stream(cursor, emitBlock, maxBytes, out refinedExt);
                            break;
                        case CarveMode.PeExe:
                            res.Intact = CarvePeStream(cursor, emitBlock, maxBytes, out refinedExt);
                            break;
                        case CarveMode.Zip:
                            res.Intact = CarveFooterStream(cursor, emit, sig, maxBytes, () => written, out refinedExt);
                            break;
                        default:
                            res.Intact = CarveFooterStream(cursor, emit, sig, maxBytes, () => written, out _);
                            break;
                    }

                    if (writePos > 0)
                    {
                        fs.Write(writeBuf, 0, writePos);
                        sha.AppendData(writeBuf, 0, writePos);
                    }

                    res.BytesWritten = written;
                    res.BadSectorsHit = cursor.BadSectorsHit;
                    res.Sha256 = BitConverter.ToString(sha.GetHashAndReset()).Replace("-", "").ToLowerInvariant();
                }

                // Rename file if structural inspection refined the extension (e.g. RIFF->wav, ZIP->docx, MP4->mov)
                if (!string.IsNullOrEmpty(refinedExt) && !refinedExt.Equals(sig.Extension, StringComparison.OrdinalIgnoreCase))
                {
                    string finalPath = Path.Combine(outputDir, $"carved_{index:D4}_LBA{hit.StartLba}.{refinedExt}");
                    if (File.Exists(finalPath)) File.Delete(finalPath);
                    File.Move(tempPath, finalPath);
                    res.Extension = refinedExt;
                    res.OutputFile = finalPath;
                }
            }
            catch (Exception ex)
            {
                res.Error = ex.Message;
            }

            return res;
        }

        private static bool CopyFixedBytes(BufferedDiskCursor cursor, Action<byte[], int> emitBlock, long remaining)
        {
            byte[] tmp = new byte[65536];
            long left = remaining;
            while (left > 0)
            {
                int want = (int)Math.Min(tmp.Length, left);
                int got = cursor.ReadBytes(tmp, 0, want);
                if (got <= 0) return false;
                emitBlock(tmp, got);
                left -= got;
            }
            return true;
        }

        private static bool CarveRiffStream(BufferedDiskCursor cursor, Action<byte[], int> emitBlock, long maxBytes, out string ext)
        {
            ext = "riff";
            byte[] hdr = new byte[12];
            int got = cursor.ReadBytes(hdr, 0, 12);
            if (got < 12) { emitBlock(hdr, got); return false; }

            uint riffLen = BitConverter.ToUInt32(hdr, 4);
            string fourcc = Encoding.ASCII.GetString(hdr, 8, 4);
            if (fourcc == "WAVE") ext = "wav";
            else if (fourcc == "AVI ") ext = "avi";
            else if (fourcc == "WEBP") ext = "webp";

            emitBlock(hdr, 12);
            long totalSize = (long)riffLen + 8;
            if (totalSize < 12 || totalSize > maxBytes) return false;
            return CopyFixedBytes(cursor, emitBlock, totalSize - 12);
        }

        private static bool CarveBmpStream(BufferedDiskCursor cursor, Action<byte[], int> emitBlock, long maxBytes)
        {
            byte[] hdr = new byte[14];
            int got = cursor.ReadBytes(hdr, 0, 14);
            if (got < 14) { emitBlock(hdr, got); return false; }

            uint bmpSize = BitConverter.ToUInt32(hdr, 2);
            emitBlock(hdr, 14);
            if (bmpSize < 54 || bmpSize > maxBytes) return false;
            return CopyFixedBytes(cursor, emitBlock, bmpSize - 14);
        }

        private static bool CarveSqliteStream(BufferedDiskCursor cursor, Action<byte[], int> emitBlock, long maxBytes)
        {
            byte[] hdr = new byte[100];
            int got = cursor.ReadBytes(hdr, 0, 100);
            if (got < 100) { emitBlock(hdr, got); return false; }

            int pageSize = (hdr[16] << 8) | hdr[17];
            if (pageSize == 1) pageSize = 65536;
            uint pageCount = ReadUInt32BE(hdr, 28);
            emitBlock(hdr, 100);

            if (pageSize < 512 || pageCount == 0) return false;
            long totalSize = (long)pageSize * pageCount;
            if (totalSize < 100 || totalSize > maxBytes) return false;
            return CopyFixedBytes(cursor, emitBlock, totalSize - 100);
        }

        private static bool CarveSevenZipStream(BufferedDiskCursor cursor, Action<byte[], int> emitBlock, long maxBytes)
        {
            byte[] hdr = new byte[32];
            int got = cursor.ReadBytes(hdr, 0, 32);
            if (got < 32) { emitBlock(hdr, got); return false; }

            ulong nextOff = BitConverter.ToUInt64(hdr, 12);
            ulong nextLen = BitConverter.ToUInt64(hdr, 20);
            emitBlock(hdr, 32);

            if (nextOff > (ulong)maxBytes || nextLen > (ulong)maxBytes) return false;
            long totalSize = 32 + (long)nextOff + (long)nextLen;
            if (totalSize < 32 || totalSize > maxBytes) return false;
            return CopyFixedBytes(cursor, emitBlock, totalSize - 32);
        }

        private static bool CarveMp4Stream(BufferedDiskCursor cursor, Action<byte[], int> emitBlock, long maxBytes, out string ext)
        {
            ext = "mp4";
            var knownBoxes = new HashSet<string>(StringComparer.Ordinal)
            {
                "ftyp","moov","mdat","free","skip","wide","udta","meta","uuid",
                "moof","mfra","pnot","styp","sidx","emsg","pdin","junk","beam"
            };

            long total = 0;
            bool sawFtyp = false;
            bool sawData = false;
            byte[] atomHdr = new byte[8];
            byte[] extSizeBuf = new byte[8];

            while (total < maxBytes)
            {
                int got = cursor.ReadBytes(atomHdr, 0, 8);
                if (got < 8) break;

                uint sz32 = ReadUInt32BE(atomHdr, 0);
                string boxType = Encoding.ASCII.GetString(atomHdr, 4, 4);
                if (!knownBoxes.Contains(boxType)) break;

                long boxSize = sz32;
                int headerBytes = 8;

                if (sz32 == 1)
                {
                    if (cursor.ReadBytes(extSizeBuf, 0, 8) < 8) break;
                    boxSize = (long)ReadUInt64BE(extSizeBuf, 0);
                    headerBytes = 16;
                }

                if (boxSize < headerBytes || total + boxSize > maxBytes) break;

                emitBlock(atomHdr, 8);
                if (headerBytes == 16) emitBlock(extSizeBuf, 8);

                long payloadLen = boxSize - headerBytes;
                if (boxType == "ftyp" && payloadLen >= 4)
                {
                    sawFtyp = true;
                    byte[] brandBuf = new byte[Math.Min(payloadLen, 64)];
                    int bGot = cursor.ReadBytes(brandBuf, 0, brandBuf.Length);
                    emitBlock(brandBuf, bGot);
                    if (bGot >= 4)
                    {
                        string brand = Encoding.ASCII.GetString(brandBuf, 0, 4);
                        if (brand == "qt  ") ext = "mov";
                        else if (brand == "M4A ") ext = "m4a";
                    }
                    if (payloadLen > bGot && !CopyFixedBytes(cursor, emitBlock, payloadLen - bGot)) break;
                }
                else
                {
                    if (boxType == "moov" || boxType == "mdat") sawData = true;
                    if (!CopyFixedBytes(cursor, emitBlock, payloadLen)) break;
                }

                total += boxSize;
            }

            return sawFtyp && sawData;
        }

        private static bool CarvePeStream(BufferedDiskCursor cursor, Action<byte[], int> emitBlock, long maxBytes, out string ext)
        {
            ext = "exe";
            // Read initial 4096 bytes to parse DOS + PE + Section headers
            byte[] head = new byte[4096];
            int got = cursor.ReadBytes(head, 0, head.Length);
            if (got < 256) { emitBlock(head, got); return false; }

            int peOff = BitConverter.ToInt32(head, 0x3C);
            if (peOff < 64 || peOff + 24 >= got ||
                head[peOff] != 'P' || head[peOff + 1] != 'E' || head[peOff + 2] != 0 || head[peOff + 3] != 0)
            {
                emitBlock(head, Math.Min(got, 512));
                return false;
            }

            ushort numSections = BitConverter.ToUInt16(head, peOff + 6);
            ushort optSize = BitConverter.ToUInt16(head, peOff + 20);
            ushort characteristics = BitConverter.ToUInt16(head, peOff + 22);
            if ((characteristics & 0x2000) != 0) ext = "dll";

            int secTableOff = peOff + 24 + optSize;
            long maxEnd = secTableOff + (numSections * 40);

            for (int s = 0; s < numSections; s++)
            {
                int sOff = secTableOff + (s * 40);
                if (sOff + 40 > got) break;
                uint rawSize = BitConverter.ToUInt32(head, sOff + 16);
                uint rawPtr = BitConverter.ToUInt32(head, sOff + 20);
                long end = (long)rawPtr + rawSize;
                if (end > maxEnd) maxEnd = end;
            }

            if (maxEnd <= 0 || maxEnd > maxBytes)
            {
                emitBlock(head, got);
                return false;
            }

            if (maxEnd <= got)
            {
                emitBlock(head, (int)maxEnd);
                return true;
            }

            emitBlock(head, got);
            return CopyFixedBytes(cursor, emitBlock, maxEnd - got);
        }

        private static bool CarveJpegStream(BufferedDiskCursor cursor, Action<byte> emit, long maxBytes, Func<long> getWritten)
        {
            int b0 = cursor.ReadByte();
            int b1 = cursor.ReadByte();
            if (b0 != 0xFF || b1 != 0xD8) return false;
            emit((byte)b0);
            emit((byte)b1);

            bool inEntropyScan = false;
            int prev = -1;

            while (getWritten() < maxBytes)
            {
                if (!inEntropyScan)
                {
                    int prefix = cursor.ReadByte();
                    if (prefix == -1) return false;
                    emit((byte)prefix);

                    if (prefix != 0xFF)
                    {
                        inEntropyScan = true;
                        prev = prefix;
                        continue;
                    }

                    int marker = cursor.ReadByte();
                    while (marker == 0xFF && getWritten() < maxBytes)
                    {
                        emit((byte)marker);
                        marker = cursor.ReadByte();
                    }
                    if (marker == -1) return false;
                    emit((byte)marker);

                    if (marker == 0xD9) return true;
                    if (marker == 0x01 || (marker >= 0xD0 && marker <= 0xD8)) continue;

                    int hi = cursor.ReadByte();
                    int lo = cursor.ReadByte();
                    if (hi == -1 || lo == -1) return false;
                    emit((byte)hi);
                    emit((byte)lo);

                    int segLen = ((hi << 8) | lo) - 2;
                    if (segLen < 0) { inEntropyScan = true; continue; }

                    for (int k = 0; k < segLen && getWritten() < maxBytes; k++)
                    {
                        int v = cursor.ReadByte();
                        if (v == -1) return false;
                        emit((byte)v);
                    }

                    if (marker == 0xDA) { inEntropyScan = true; prev = -1; }
                }
                else
                {
                    int cur = cursor.ReadByte();
                    if (cur == -1) return false;
                    emit((byte)cur);

                    if (prev == 0xFF)
                    {
                        if (cur == 0xD9) return true;
                        if (cur == 0xFF) continue;
                    }
                    prev = cur;
                }
            }
            return false;
        }

        private static bool CarveFooterStream(BufferedDiskCursor cursor, Action<byte> emit, CarveSignature sig, long maxBytes, Func<long> getWritten, out string refinedExt)
        {
            refinedExt = sig.Extension;
            byte[] footer = sig.Footer;
            int fLen = footer != null ? footer.Length : 0;
            byte[] ring = fLen > 0 ? new byte[fLen] : Array.Empty<byte>();
            int ringCount = 0;

            // Keep first 4 KB of ZIP headers to classify DOCX / XLSX / PPTX / APK / JAR
            StringBuilder zipProbe = sig.Mode == CarveMode.Zip ? new StringBuilder(4096) : null;

            while (getWritten() < maxBytes)
            {
                int v = cursor.ReadByte();
                if (v == -1) return false;
                byte b = (byte)v;
                emit(b);

                if (zipProbe != null && zipProbe.Length < 4096 && b >= 0x20 && b <= 0x7E)
                    zipProbe.Append((char)b);

                if (fLen == 0) continue;

                if (ringCount < fLen) ring[ringCount++] = b;
                else
                {
                    Array.Copy(ring, 1, ring, 0, fLen - 1);
                    ring[fLen - 1] = b;
                }

                if (ringCount == fLen)
                {
                    bool matched = true;
                    for (int j = 0; j < fLen; j++)
                    {
                        if (ring[j] != footer[j]) { matched = false; break; }
                    }

                    if (matched)
                    {
                        byte[] extra = new byte[sig.FooterExtraBytes];
                        int extraRead = 0;
                        for (int k = 0; k < sig.FooterExtraBytes && getWritten() < maxBytes; k++)
                        {
                            int ev = cursor.ReadByte();
                            if (ev == -1) break;
                            extra[extraRead++] = (byte)ev;
                            emit((byte)ev);
                        }

                        if (sig.Mode == CarveMode.Zip && extraRead >= 18)
                        {
                            int commentLen = extra[16] | (extra[17] << 8);
                            for (int c = 0; c < commentLen && getWritten() < maxBytes; c++)
                            {
                                int cv = cursor.ReadByte();
                                if (cv == -1) break;
                                emit((byte)cv);
                            }

                            string probe = zipProbe.ToString();
                            if (probe.Contains("word/")) refinedExt = "docx";
                            else if (probe.Contains("xl/")) refinedExt = "xlsx";
                            else if (probe.Contains("ppt/")) refinedExt = "pptx";
                            else if (probe.Contains("AndroidManifest.xml")) refinedExt = "apk";
                            else if (probe.Contains("META-INF/MANIFEST.MF")) refinedExt = "jar";
                        }

                        return true;
                    }
                }
            }
            return false;
        }

        public TextHarvestReport HarvestPlaintextBlocks(string outputDir, int minBytes = 64, int maxFiles = 500, Func<long, long, int, bool> progressCallback = null)
        {
            var report = new TextHarvestReport();
            if (DiskSize <= 0) return report;

            var sw = Stopwatch.StartNew();
            int chunkSectors = Math.Max(1, (2 * 1024 * 1024) / SectorSize);
            byte[] buf = new byte[chunkSectors * SectorSize];

            long curLba = 0;
            long totalSec = TotalSectors;
            var activeBlock = new MemoryStream();
            long activeStartLba = -1;
            int fileIdx = 1;

            Action flushBlock = () =>
            {
                if (activeBlock.Length < minBytes || fileIdx > maxFiles)
                {
                    activeBlock.SetLength(0);
                    activeStartLba = -1;
                    return;
                }

                byte[] raw = activeBlock.ToArray();
                int trimEnd = raw.Length;
                while (trimEnd > 0 && raw[trimEnd - 1] == 0) trimEnd--;
                if (trimEnd >= minBytes)
                {
                    string preview = Encoding.UTF8.GetString(raw, 0, Math.Min(trimEnd, 512)).TrimStart();
                    // Skip binary headers that start with readable ASCII (PDF, NTFS, FAT, MBR, FILE0)
                    if (!preview.StartsWith("%PDF-") && !preview.StartsWith("FILE0") && !preview.StartsWith("EFI PART"))
                    {
                        string ext = "txt";
                        if (preview.StartsWith("{") || preview.StartsWith("[")) ext = "json";
                        else if (preview.StartsWith("<!DOCTYPE html", StringComparison.OrdinalIgnoreCase) || preview.StartsWith("<html", StringComparison.OrdinalIgnoreCase)) ext = "html";
                        else if (preview.StartsWith("<?xml", StringComparison.OrdinalIgnoreCase)) ext = "xml";
                        else if (preview.Contains("function ") || preview.Contains("param(")) ext = "ps1";
                        else if (preview.Contains("def ") || preview.Contains("import ")) ext = "py";

                        string path = Path.Combine(outputDir, $"text_{fileIdx:D4}_LBA{activeStartLba}.{ext}");
                        using (var fs = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.None))
                        using (var sha = SHA256.Create())
                        {
                            fs.Write(raw, 0, trimEnd);
                            string hash = BitConverter.ToString(sha.ComputeHash(raw, 0, trimEnd)).Replace("-", "").ToLowerInvariant();
                            report.Files.Add(new CarveResult
                            {
                                Index = fileIdx++,
                                TypeName = "TEXT",
                                Extension = ext,
                                StartLba = activeStartLba,
                                StartOffset = activeStartLba * SectorSize,
                                BytesWritten = trimEnd,
                                Intact = true,
                                Sha256 = hash,
                                OutputFile = path
                            });
                        }
                    }
                }
                activeBlock.SetLength(0);
                activeStartLba = -1;
            };

            while (curLba < totalSec && fileIdx <= maxFiles)
            {
                int toRead = (int)Math.Min(chunkSectors, totalSec - curLba);
                int got = ReadChunkResilient(curLba, toRead, buf, report.BadSectors);
                if (got <= 0) break;

                int secInChunk = got / SectorSize;
                for (int s = 0; s < secInChunk; s++)
                {
                    int off = s * SectorSize;
                    if (IsPlaintextSector(buf, off, SectorSize, out int nonZeroLen))
                    {
                        if (activeStartLba < 0) activeStartLba = curLba + s;
                        activeBlock.Write(buf, off, nonZeroLen);
                        // If sector ended with null padding, file likely ended here
                        if (nonZeroLen < SectorSize - 16 || activeBlock.Length >= 512 * 1024)
                            flushBlock();
                    }
                    else if (activeStartLba >= 0)
                    {
                        flushBlock();
                    }
                }

                curLba += toRead;
                report.BytesScanned = Math.Min(DiskSize, curLba * SectorSize);

                if (progressCallback != null)
                {
                    if (!progressCallback(report.BytesScanned, DiskSize, report.Files.Count))
                    {
                        report.Cancelled = true;
                        break;
                    }
                }
            }

            flushBlock();
            sw.Stop();
            report.ElapsedSeconds = sw.Elapsed.TotalSeconds;
            return report;
        }

        private static bool IsPlaintextSector(byte[] buf, int offset, int length, out int contentEnd)
        {
            contentEnd = length;
            while (contentEnd > 0 && buf[offset + contentEnd - 1] == 0) contentEnd--;
            if (contentEnd < 32) return false;

            int printable = 0;
            int alphaNum = 0;
            for (int i = 0; i < contentEnd; i++)
            {
                byte b = buf[offset + i];
                if (b == 0x09 || b == 0x0A || b == 0x0D || (b >= 0x20 && b <= 0x7E))
                {
                    printable++;
                    if ((b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')) alphaNum++;
                }
                else if (b == 0x00)
                {
                    return false; // Embedded null bytes indicate binary or UTF-16 struct
                }
            }

            double ratio = (double)printable / contentEnd;
            return ratio >= 0.96 && alphaNum >= 16;
        }

        public static double CalculateEntropy(byte[] data, int length)
        {
            if (data == null || length <= 0) return 0.0;
            int[] freq = new int[256];
            int limit = Math.Min(data.Length, length);
            for (int i = 0; i < limit; i++) freq[data[i]]++;

            double entropy = 0.0;
            double len = limit;
            for (int i = 0; i < 256; i++)
            {
                if (freq[i] == 0) continue;
                double p = freq[i] / len;
                entropy -= p * Math.Log(p, 2.0);
            }
            return entropy;
        }

        public void Dispose()
        {
            if (_disposed) return;
            _deviceHandle?.Dispose();
            _fileStream?.Dispose();
            _disposed = true;
        }
    }
}
