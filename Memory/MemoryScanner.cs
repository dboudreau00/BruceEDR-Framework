using System.Diagnostics;
using BruceEDR.Detection;
using static BruceEDR.Native.NativeMethods;

namespace BruceEDR.Memory;

/// <summary>
/// Builtin point-in-time scanner: walks committed, readable memory and matches IOC
/// strings via PatternMatcher (ASCII + UTF-16). Bounded by time / per-region /
/// total-bytes budgets. Evadable by packing/encryption, so it is one signal among
/// many. For deeper coverage select the YARA engine in config.
/// </summary>
public sealed class MemoryScanner : IMemoryScanner
{
    private const int ChunkSize = 1 << 20;
    private const int Overlap = 64;
    private const long MaxRegionBytes = 64L * 1024 * 1024;
    private const long MaxTotalBytes = 256L * 1024 * 1024;
    private static readonly TimeSpan Deadline = TimeSpan.FromSeconds(2);

    private readonly PatternMatcher _matcher;
    private readonly long _maxTotalBytes;

    public MemoryScanner(IEnumerable<string> stringIocs) : this(stringIocs, MaxTotalBytes) { }

    /// <summary>For the tests: the same scan with a smaller budget, so that they can see it cut short.</summary>
    internal MemoryScanner(IEnumerable<string> stringIocs, long maxTotalBytes)
    {
        _matcher = new PatternMatcher(stringIocs);
        _maxTotalBytes = maxTotalBytes;
    }

    public IReadOnlyList<string> Scan(int pid) => Scan(pid, out _);

    /// <summary>Scans the most useful memory first (<see cref="ScanRegions.Rank"/>) and says so when a limit ended the scan.</summary>
    public IReadOnlyList<string> Scan(int pid, out string? cutShort)
    {
        cutShort = null;
        if (_matcher.LabelCount == 0) return Array.Empty<string>();

        var hits = new HashSet<string>();
        IntPtr h = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid);
        if (h == IntPtr.Zero) return Array.Empty<string>();

        var sw = Stopwatch.StartNew();
        long budget = _maxTotalBytes, worth = 0;
        bool cut = false;

        try
        {
            var regions = ScanRegions.InOrder(h, () => sw.Elapsed > Deadline);
            foreach (var r in regions) worth += r.Size;
            cut = sw.Elapsed > Deadline;

            var chunk = new byte[ChunkSize];
            var window = new byte[Overlap + ChunkSize];
            foreach (var (address, size, _) in regions)
            {
                if (hits.Count == _matcher.LabelCount) { cut = false; break; }   // nothing left to look for
                if (sw.Elapsed > Deadline || budget <= 0) { cut = true; break; }

                long scanSize = Math.Min(Math.Min(size, MaxRegionBytes), budget);
                if (scanSize < size) cut = true;
                budget -= ScanRegion(h, address, scanSize, hits, sw, chunk, window);
            }
            cut |= sw.Elapsed > Deadline && hits.Count < _matcher.LabelCount;
        }
        catch { /* defensive */ }
        finally { CloseHandle(h); }

        if (cut) cutShort = ScanRegions.CutShort(_maxTotalBytes - budget, worth);
        return hits.Count == 0 ? Array.Empty<string>() : hits.ToArray();
    }

    private long ScanRegion(IntPtr h, long baseAddr, long size, HashSet<string> hits, Stopwatch sw, byte[] chunk, byte[] window)
    {
        long offset = 0;
        int kept = 0;   // the end of the previous chunk, at the front of the window, so a string across the boundary matches

        while (offset < size)
        {
            if (sw.Elapsed > Deadline) break;

            int want = (int)Math.Min(ChunkSize, size - offset);
            if (!ReadProcessMemory(h, new IntPtr(baseAddr + offset), chunk, want, out var read)
                || (long)read == 0)
                break;

            int got = (int)read;
            Buffer.BlockCopy(chunk, 0, window, kept, got);
            int length = kept + got;
            _matcher.FindAndLower(window.AsSpan(0, length), hits);

            kept = Math.Min(Overlap, length);
            Buffer.BlockCopy(window, length - kept, window, 0, kept);
            offset += got;
        }

        return offset;
    }
}
