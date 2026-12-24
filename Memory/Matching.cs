using System.Diagnostics;
using System.Numerics;
using System.Text;
using static BruceEDR.Native.NativeMethods;

namespace BruceEDR.Memory;

/// <summary>
/// Pure, testable substring matcher for the builtin scanner. Matches a set of IOC
/// strings in both ASCII and UTF-16, case-insensitively, against a raw byte buffer.
/// </summary>
internal sealed class PatternMatcher
{
    private readonly string[] _labels;
    private readonly byte[][] _ascii;
    private readonly byte[][] _wide;

    public int LabelCount => _labels.Length;

    public PatternMatcher(IEnumerable<string> iocs)
    {
        _labels = iocs.Select(s => s.ToLowerInvariant()).ToArray();
        _ascii = _labels.Select(Encoding.ASCII.GetBytes).ToArray();
        _wide = _labels.Select(Encoding.Unicode.GetBytes).ToArray();
    }

    /// <summary>Adds any label found in buffer[0..length) to <paramref name="hits"/>.</summary>
    public void FindInto(byte[] buffer, int length, HashSet<string> hits)
    {
        if (length <= 0) return;
        FindAndLower(buffer.AsSpan(0, length).ToArray(), hits);
    }

    /// <summary>
    /// The same search without the copy: <paramref name="work"/> is left in lower case. The span searches use vector instructions;
    /// comparing byte by byte read 35 MB a second, so a scan ended long before the memory it is meant to cover.
    /// </summary>
    public void FindAndLower(Span<byte> work, HashSet<string> hits)
    {
        if (work.IndexOfAnyExcept((byte)0) < 0) return;   // committed and never written: a good part of most processes
        LowerAsciiInPlace(work);

        for (int i = 0; i < _labels.Length; i++)
        {
            if (_ascii[i].Length == 0 || hits.Contains(_labels[i])) continue;
            if (work.IndexOf(_ascii[i]) >= 0 || work.IndexOf(_wide[i]) >= 0)
                hits.Add(_labels[i]);
        }
    }

    public IReadOnlyList<string> FindAll(byte[] buffer)
    {
        var hits = new HashSet<string>();
        FindInto(buffer, buffer.Length, hits);
        return hits.ToArray();
    }

    private static void LowerAsciiInPlace(Span<byte> b)
    {
        int i = 0;
        var firstCapital = new Vector<byte>((byte)'A');
        var letters = new Vector<byte>(26);
        var toLower = new Vector<byte>(32);
        for (; i <= b.Length - Vector<byte>.Count; i += Vector<byte>.Count)
        {
            var v = new Vector<byte>(b[i..]);
            // Below 'A' the subtraction wraps to a large number, so one comparison covers both ends.
            (v + (Vector.LessThan(v - firstCapital, letters) & toLower)).CopyTo(b[i..]);
        }
        for (; i < b.Length; i++)
            if (b[i] >= (byte)'A' && b[i] <= (byte)'Z') b[i] += 32;
    }
}

/// <summary>
/// Which regions of another process are worth scanning for strings. The scan looks for what an
/// attacker put in memory, so it leaves out what Windows put there: an image-backed page that
/// has not been written is the file on disk, and its strings (the export table of user32.dll
/// names SetWindowsHookEx, GetAsyncKeyState and keybd_event in every process that has a window)
/// say nothing about the process. Scanning them put +40 on every ordinary process once anything
/// else had scored it.
/// </summary>
internal static class ScanRegions
{
    private const uint Written = PAGE_READWRITE | PAGE_EXECUTE_READWRITE;

    /// <summary>
    /// Committed, readable, and not an unmodified image page or a file mapped read-only. Private
    /// memory is always scanned (where unpacked and injected code lives), and so is an image page
    /// that is now writable (copy-on-write was triggered: patched or stomped code), and a mapped
    /// section that is writable or executable (section-mapping injection).
    ///
    /// HONEST LIMIT: protection is a proxy for "modified". A payload written into an image-backed
    /// page whose protection was then set back to read-only or execute-read is not scanned.
    /// QueryWorkingSetEx tells private copies from shared pages exactly and would close this.
    /// </summary>
    public static bool ShouldScan(uint state, uint protect, uint type)
    {
        if ((state & MEM_COMMIT) == 0) return false;
        // "Not NOACCESS and not GUARD" is not "readable": it also passed PAGE_EXECUTE (no read)
        // and reserved-but-uncommitted protections, and a ReadProcessMemory on those fails and
        // aborted the whole region. Require a protection that actually grants read.
        if ((protect & PAGE_READABLE_MASK) == 0 || (protect & (PAGE_NOACCESS | PAGE_GUARD)) != 0) return false;
        if (type == MEM_IMAGE) return (protect & Written) != 0;
        if (type == MEM_MAPPED) return (protect & (PAGE_READABLE_MASK & ~PAGE_READONLY)) != 0;
        return true;
    }

    private const uint Executable = PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;

    /// <summary>
    /// The order of the scan, lowest first, because a large process does not fit its limits: executable memory that is no program
    /// file (where injected and unpacked code lives), then the written pages of program files (few, and where patched code is), then
    /// private writable memory, then the rest. By address alone, a string high up in a large program was never reached.
    /// </summary>
    public static int Rank(uint protect, uint type)
        => type != MEM_IMAGE && (protect & Executable) != 0 ? 0
         : type == MEM_IMAGE ? 1
         : type == MEM_PRIVATE && (protect & PAGE_READWRITE) != 0 ? 2
         : 3;

    /// <summary>The regions of the process worth scanning, most useful first, and by address among equals.</summary>
    public static List<(long Address, long Size, int Rank)> InOrder(IntPtr process, Func<bool> outOfTime)
    {
        var found = new List<(long Address, long Size, int Rank)>();
        long at = 0;
        uint mbiSize = (uint)System.Runtime.InteropServices.Marshal.SizeOf<MEMORY_BASIC_INFORMATION>();
        while (at < (long)MaxUserAddress && !outOfTime())
        {
            if (VirtualQueryEx(process, new IntPtr(at), out var mbi, mbiSize) == 0) break;
            long size = (long)mbi.RegionSize;
            if (size <= 0) break;
            if (ShouldScan(mbi.State, mbi.Protect, mbi.Type)) found.Add(((long)mbi.BaseAddress, size, Rank(mbi.Protect, mbi.Type)));
            long next = (long)mbi.BaseAddress + size;
            if (next <= at) break;
            at = next;
        }
        found.Sort(static (a, b) => a.Rank != b.Rank ? a.Rank.CompareTo(b.Rank) : a.Address.CompareTo(b.Address));
        return found;
    }

    /// <summary>What a scan that met one of its limits says about itself.</summary>
    public static string CutShort(long read, long worthReading)
        => $"it read {read >> 20} of {Math.Max(worthReading, read) >> 20} MB, executable memory first. Strings in the rest were not looked for.";
}

/// <summary>
/// Walks a target process's committed, readable memory and yields whole regions
/// (capped) for engines that scan contiguous buffers, e.g. YARA. Bounded by a
/// wall-clock deadline and a total-bytes budget.
/// </summary>
internal static class ProcessMemoryReader
{
    private const long MaxRegionBytes = 64L * 1024 * 1024;
    private const long MaxTotalBytes = 256L * 1024 * 1024;
    private static readonly TimeSpan Deadline = TimeSpan.FromSeconds(2);

    /// <summary>
    /// Invokes onRegion(buffer, length), the most useful regions first; return false from it to stop early. The answer is null, or
    /// says how much was read when a limit ended the walk.
    /// </summary>
    public static string? ReadRegions(int pid, Func<byte[], int, bool> onRegion)
    {
        IntPtr h = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid);
        if (h == IntPtr.Zero) return null;

        var sw = Stopwatch.StartNew();
        long budget = MaxTotalBytes, worth = 0;
        bool cut = false;

        try
        {
            var regions = ScanRegions.InOrder(h, () => sw.Elapsed > Deadline);
            foreach (var r in regions) worth += r.Size;
            cut = sw.Elapsed > Deadline;

            foreach (var (address, size, _) in regions)
            {
                if (sw.Elapsed > Deadline || budget <= 0) { cut = true; break; }
                int want = (int)Math.Min(Math.Min(size, MaxRegionBytes), budget);
                if (want < size) cut = true;
                var buf = new byte[want];
                if (!ReadProcessMemory(h, new IntPtr(address), buf, want, out var read) || (long)read <= 0) continue;
                int got = (int)read;
                budget -= got;
                if (!onRegion(buf, got)) return null;   // the caller has what it wanted
            }
        }
        catch { /* never let a scan crash the agent */ }
        finally { CloseHandle(h); }
        return cut ? ScanRegions.CutShort(MaxTotalBytes - budget, worth) : null;
    }
}
