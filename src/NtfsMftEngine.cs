using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace SectorScope
{
    public sealed class NtfsDataRun
    {
        public long StartCluster { get; set; } // -1 for sparse zero-filled runs
        public long ClusterCount { get; set; }
    }

    public sealed class MftFileEntry
    {
        public uint RecordNumber { get; set; }
        public long RecordOffset { get; set; }
        public long RecordLba { get; set; }
        public string FileName { get; set; }
        public bool IsDeleted { get; set; }
        public bool IsDirectory { get; set; }
        public bool IsResident { get; set; }
        public long FileSize { get; set; }
        public byte[] ResidentData { get; set; }
        public List<NtfsDataRun> DataRuns { get; set; } = new List<NtfsDataRun>();
    }

    public sealed class MftScanReport
    {
        public List<MftFileEntry> Entries { get; set; } = new List<MftFileEntry>();
        public List<long> BadSectors { get; set; } = new List<long>();
        public long DetectedPartitionOffset { get; set; } = -1;
        public int DetectedClusterSize { get; set; } = 4096;
        public string OffsetSource { get; set; } = "Default (0)";
        public long BytesScanned { get; set; }
        public double ElapsedSeconds { get; set; }
        public bool Cancelled { get; set; }
    }

    public static class NtfsMftEngine
    {
        private const int MftRecordSize = 1024;

        public static MftScanReport ScanRawMft(RawDiskReader reader, Func<long, long, int, bool> progressCallback = null)
        {
            var report = new MftScanReport();
            if (reader == null || reader.DiskSize <= 0) return report;

            var sw = Stopwatch.StartNew();
            int sectorSize = reader.SectorSize;
            int chunkSectors = Math.Max(4, (4 * 1024 * 1024) / sectorSize);
            int chunkBytes = chunkSectors * sectorSize;
            int overlap = MftRecordSize;

            byte[] readBuf = new byte[chunkBytes];
            byte[] combined = new byte[chunkBytes + overlap];
            int carryLen = 0;

            long curLba = 0;
            long totalSec = reader.TotalSectors;
            var seenOffsets = new HashSet<long>();

            while (curLba < totalSec)
            {
                int toRead = (int)Math.Min(chunkSectors, totalSec - curLba);
                long chunkStartByte = curLba * sectorSize;
                int bytesRead = reader.ReadChunkResilient(curLba, toRead, readBuf, report.BadSectors);
                if (bytesRead <= 0) break;

                Buffer.BlockCopy(readBuf, 0, combined, carryLen, bytesRead);
                int totalLen = carryLen + bytesRead;
                long baseOffset = chunkStartByte - carryLen;

                // Scan on 512-byte sector boundaries for both NTFS VBRs and MFT "FILE" records
                for (int i = 0; i <= totalLen - 512; i += 512)
                {
                    long absOff = baseOffset + i;

                    // Detect live NTFS Volume Boot Record for exact partition offset + cluster size
                    if (report.DetectedPartitionOffset < 0 &&
                        combined[i + 3] == 'N' && combined[i + 4] == 'T' &&
                        combined[i + 5] == 'F' && combined[i + 6] == 'S' &&
                        combined[i + 510] == 0x55 && combined[i + 511] == 0xAA)
                    {
                        ushort bps = BitConverter.ToUInt16(combined, i + 0x0B);
                        byte spc = combined[i + 0x0D];
                        if (bps >= 512 && spc > 0)
                        {
                            report.DetectedPartitionOffset = absOff;
                            report.DetectedClusterSize = bps * spc;
                            report.OffsetSource = $"NTFS VBR @ LBA {absOff / sectorSize}";
                        }
                    }

                    // Detect 1024-byte MFT record ("FILE")
                    if (i + MftRecordSize <= totalLen &&
                        combined[i] == 'F' && combined[i + 1] == 'I' &&
                        combined[i + 2] == 'L' && combined[i + 3] == 'E')
                    {
                        if (seenOffsets.Contains(absOff)) continue;

                        var entry = ParseMftRecord(combined, i, absOff, sectorSize);
                        if (entry != null)
                        {
                            seenOffsets.Add(absOff);

                            // If VBR was wiped, mathematically infer partition start from $MFT record #0!
                            if (report.DetectedPartitionOffset < 0 &&
                                entry.FileName.Equals("$MFT", StringComparison.OrdinalIgnoreCase) &&
                                !entry.IsResident && entry.DataRuns.Count > 0 && entry.DataRuns[0].StartCluster > 0)
                            {
                                long inferred = absOff - (entry.DataRuns[0].StartCluster * report.DetectedClusterSize);
                                if (inferred >= 0)
                                {
                                    report.DetectedPartitionOffset = inferred;
                                    report.OffsetSource = $"Inferred from $MFT#0 (LBA {inferred / sectorSize})";
                                }
                            }

                            // Keep user files (skip internal $ metadata files and empty directories)
                            if (!entry.IsDirectory && !entry.FileName.StartsWith("$"))
                            {
                                report.Entries.Add(entry);
                            }
                        }
                    }
                }

                if (totalLen >= overlap)
                {
                    Buffer.BlockCopy(combined, totalLen - overlap, combined, 0, overlap);
                    carryLen = overlap;
                }
                else
                {
                    carryLen = 0;
                }

                curLba += toRead;
                report.BytesScanned = Math.Min(reader.DiskSize, curLba * sectorSize);

                if (progressCallback != null)
                {
                    if (!progressCallback(report.BytesScanned, reader.DiskSize, report.Entries.Count))
                    {
                        report.Cancelled = true;
                        break;
                    }
                }
            }

            if (report.DetectedPartitionOffset < 0)
            {
                report.DetectedPartitionOffset = 0;
                report.OffsetSource = "Not detected (override manually if needed)";
            }

            sw.Stop();
            report.ElapsedSeconds = sw.Elapsed.TotalSeconds;
            return report;
        }

        private static MftFileEntry ParseMftRecord(byte[] src, int offset, long absOffset, int sectorSize)
        {
            ushort usaOff = BitConverter.ToUInt16(src, offset + 0x04);
            ushort usaCnt = BitConverter.ToUInt16(src, offset + 0x06);
            ushort firstAttr = BitConverter.ToUInt16(src, offset + 0x14);
            ushort flags = BitConverter.ToUInt16(src, offset + 0x16);
            uint usedSize = BitConverter.ToUInt32(src, offset + 0x18);
            uint allocSize = BitConverter.ToUInt32(src, offset + 0x1C);
            uint recNum = BitConverter.ToUInt32(src, offset + 0x2C);

            if (firstAttr < 48 || firstAttr >= MftRecordSize - 8) return null;
            if (allocSize != MftRecordSize || usedSize < firstAttr || usedSize > MftRecordSize) return null;

            byte[] rec = new byte[MftRecordSize];
            Buffer.BlockCopy(src, offset, rec, 0, MftRecordSize);

            // Apply NTFS Update Sequence Array (USA) fixup to restore true end-of-sector bytes
            if (usaOff >= 42 && usaCnt >= 3 && (usaOff + usaCnt * 2) <= firstAttr)
            {
                byte usn0 = rec[usaOff];
                byte usn1 = rec[usaOff + 1];
                int fixups = Math.Min(usaCnt - 1, MftRecordSize / 512);
                for (int s = 0; s < fixups; s++)
                {
                    int secEnd = ((s + 1) * 512) - 2;
                    if (rec[secEnd] == usn0 && rec[secEnd + 1] == usn1)
                    {
                        rec[secEnd] = rec[usaOff + 2 + (s * 2)];
                        rec[secEnd + 1] = rec[usaOff + 3 + (s * 2)];
                    }
                }
            }

            var entry = new MftFileEntry
            {
                RecordNumber = recNum,
                RecordOffset = absOffset,
                RecordLba = absOffset / sectorSize,
                IsDeleted = (flags & 0x01) == 0,
                IsDirectory = (flags & 0x02) != 0
            };

            int bestNsPriority = -1;
            bool hasData = false;
            int pos = firstAttr;

            while (pos + 8 <= usedSize)
            {
                uint attrType = BitConverter.ToUInt32(rec, pos);
                if (attrType == 0xFFFFFFFF || attrType == 0) break;

                uint attrLen = BitConverter.ToUInt32(rec, pos + 4);
                if (attrLen < 16 || pos + attrLen > MftRecordSize) break;

                byte nonResident = rec[pos + 8];
                byte nameLen = rec[pos + 9];

                // 0x30 = $FILE_NAME
                if (attrType == 0x30 && nonResident == 0)
                {
                    ushort contentOff = BitConverter.ToUInt16(rec, pos + 20);
                    int cPos = pos + contentOff;
                    if (cPos + 66 <= pos + attrLen)
                    {
                        byte fnLen = rec[cPos + 64];
                        byte fnNs = rec[cPos + 65]; // 0=POSIX, 1=Win32, 2=DOS, 3=Win32&DOS
                        int byteLen = fnLen * 2;
                        if (fnLen > 0 && cPos + 66 + byteLen <= pos + attrLen)
                        {
                            int prio = (fnNs == 1 || fnNs == 3) ? 3 : (fnNs == 0 ? 2 : 1);
                            if (prio > bestNsPriority)
                            {
                                bestNsPriority = prio;
                                entry.FileName = Encoding.Unicode.GetString(rec, cPos + 66, byteLen);
                            }
                        }
                    }
                }
                // 0x80 = $DATA (unnamed primary stream only)
                else if (attrType == 0x80 && nameLen == 0)
                {
                    if (nonResident == 0)
                    {
                        uint dataLen = BitConverter.ToUInt32(rec, pos + 16);
                        ushort dataOff = BitConverter.ToUInt16(rec, pos + 20);
                        if (pos + dataOff + dataLen <= pos + attrLen)
                        {
                            entry.IsResident = true;
                            entry.FileSize = dataLen;
                            entry.ResidentData = new byte[dataLen];
                            Buffer.BlockCopy(rec, pos + dataOff, entry.ResidentData, 0, (int)dataLen);
                            hasData = true;
                        }
                    }
                    else
                    {
                        if (pos + 56 <= pos + attrLen)
                        {
                            ushort runOff = BitConverter.ToUInt16(rec, pos + 32);
                            long realSize = BitConverter.ToInt64(rec, pos + 48);
                            if (realSize >= 0 && runOff < attrLen)
                            {
                                entry.IsResident = false;
                                entry.FileSize = realSize;
                                entry.DataRuns = DecodeDataRuns(rec, pos + runOff, pos + (int)attrLen);
                                hasData = entry.DataRuns.Count > 0;
                            }
                        }
                    }
                }

                pos += (int)attrLen;
            }

            if (string.IsNullOrWhiteSpace(entry.FileName)) return null;
            if (!hasData && !entry.IsDirectory) return null;
            return entry;
        }

        private static List<NtfsDataRun> DecodeDataRuns(byte[] rec, int start, int limit)
        {
            var runs = new List<NtfsDataRun>();
            int p = start;
            long prevLcn = 0;

            while (p < limit)
            {
                byte header = rec[p++];
                if (header == 0) break;

                int lenBytes = header & 0x0F;
                int offBytes = (header >> 4) & 0x0F;
                if (lenBytes == 0 || lenBytes > 8 || offBytes > 8 || (p + lenBytes + offBytes) > limit)
                    break;

                long clusterCount = ReadUnsignedLE(rec, p, lenBytes);
                p += lenBytes;

                if (offBytes == 0)
                {
                    // Sparse run (zero-filled)
                    runs.Add(new NtfsDataRun { StartCluster = -1, ClusterCount = clusterCount });
                }
                else
                {
                    long relDelta = ReadSignedLE(rec, p, offBytes);
                    p += offBytes;
                    prevLcn += relDelta;
                    if (prevLcn < 0) break;
                    runs.Add(new NtfsDataRun { StartCluster = prevLcn, ClusterCount = clusterCount });
                }
            }

            return runs;
        }

        private static long ReadUnsignedLE(byte[] buf, int off, int count)
        {
            long val = 0;
            for (int i = 0; i < count; i++)
                val |= ((long)buf[off + i]) << (i * 8);
            return val;
        }

        private static long ReadSignedLE(byte[] buf, int off, int count)
        {
            long val = 0;
            for (int i = 0; i < count; i++)
                val |= ((long)buf[off + i]) << (i * 8);
            // Sign-extend if MSB of highest byte is set
            if ((buf[off + count - 1] & 0x80) != 0 && count < 8)
                val |= (-1L) << (count * 8);
            return val;
        }

        public static CarveResult ExtractMftEntry(RawDiskReader reader, MftFileEntry entry, long partitionStartByte, int bytesPerCluster, string outputDir, int index)
        {
            string safeName = SanitizeFileName(entry.FileName);
            string tag = entry.IsDeleted ? "DEL" : "ACT";
            string outPath = Path.Combine(outputDir, $"mft_{index:D4}_{tag}_{safeName}");

            var res = new CarveResult
            {
                Index = index,
                TypeName = entry.IsDeleted ? "MFT-DEL" : "MFT-ACT",
                Extension = Path.GetExtension(safeName).TrimStart('.'),
                StartOffset = entry.RecordOffset,
                StartLba = entry.RecordLba,
                OutputFile = outPath
            };

            try
            {
                using (var fs = new FileStream(outPath, FileMode.Create, FileAccess.Write, FileShare.None))
                using (var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256))
                {
                    if (entry.IsResident)
                    {
                        byte[] data = entry.ResidentData ?? Array.Empty<byte>();
                        fs.Write(data, 0, data.Length);
                        sha.AppendData(data, 0, data.Length);
                        res.BytesWritten = data.Length;
                        res.Intact = true;
                    }
                    else
                    {
                        long remaining = entry.FileSize;
                        int secSize = reader.SectorSize;
                        int spc = Math.Max(1, bytesPerCluster / secSize);
                        int maxChunkClusters = Math.Max(1, (1024 * 1024) / bytesPerCluster);
                        byte[] buf = new byte[maxChunkClusters * bytesPerCluster];
                        byte[] zeroBuf = new byte[bytesPerCluster];
                        var badList = new List<long>();

                        foreach (var run in entry.DataRuns)
                        {
                            if (remaining <= 0) break;

                            if (run.StartCluster < 0)
                            {
                                // Sparse run
                                for (long c = 0; c < run.ClusterCount && remaining > 0; c++)
                                {
                                    int toWrite = (int)Math.Min(bytesPerCluster, remaining);
                                    fs.Write(zeroBuf, 0, toWrite);
                                    sha.AppendData(zeroBuf, 0, toWrite);
                                    res.BytesWritten += toWrite;
                                    remaining -= toWrite;
                                }
                                continue;
                            }

                            long runDone = 0;
                            while (runDone < run.ClusterCount && remaining > 0)
                            {
                                int batchClusters = (int)Math.Min(maxChunkClusters, run.ClusterCount - runDone);
                                long byteAddr = partitionStartByte + ((run.StartCluster + runDone) * bytesPerCluster);
                                long startLba = byteAddr / secSize;
                                int secCount = batchClusters * spc;

                                int got = reader.ReadChunkResilient(startLba, secCount, buf, badList);
                                if (got <= 0) break;

                                int toWrite = (int)Math.Min(got, remaining);
                                fs.Write(buf, 0, toWrite);
                                sha.AppendData(buf, 0, toWrite);
                                res.BytesWritten += toWrite;
                                remaining -= toWrite;
                                runDone += batchClusters;
                            }
                        }

                        res.BadSectorsHit = badList.Count;
                        res.Intact = (remaining == 0 && badList.Count == 0);
                    }

                    res.Sha256 = BitConverter.ToString(sha.GetHashAndReset()).Replace("-", "").ToLowerInvariant();
                }
            }
            catch (Exception ex)
            {
                res.Error = ex.Message;
            }

            return res;
        }

        private static string SanitizeFileName(string name)
        {
            if (string.IsNullOrWhiteSpace(name)) return "unnamed.bin";
            char[] bad = Path.GetInvalidFileNameChars();
            var sb = new StringBuilder(name.Length);
            foreach (char c in name)
            {
                sb.Append(Array.IndexOf(bad, c) >= 0 ? '_' : c);
            }
            return sb.ToString();
        }
    }
}
