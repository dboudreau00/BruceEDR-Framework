using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using BruceEDR.Telemetry;
using Microsoft.Win32.SafeHandles;

namespace BruceEDR.Gui.ViewModels;

// Plain C#, no WPF types: compiled into the test project (see BruceEDR.Tests.csproj) and run there against log files in a temp
// folder. MainViewModel polls it on a timer while the BruceEDR service is the engine and this app runs none.

/// <summary>
/// Follows the service's incident log (telemetry.jsonlPath, incidents.jsonl beside the agent) the way <c>tail -f</c> does, so the
/// window shows what the service finds. It starts at the end of the file: what was there before is the service's history, not
/// news, and handing it over would raise a balloon for every old verdict. It hands over whole lines only, a line still being
/// written waits for its end, and a line that is not an event is skipped and counted, never thrown.
///
/// The file is held open with <see cref="FileShare.ReadWrite"/> and <see cref="FileShare.Delete"/>, so the service can always append
/// to it, rename it (log rotation) and delete it. When the name points at another file (the service renamed the log to
/// incidents.1.jsonl and started a new one) the old file is read to its end and the new one is followed from its first line; a
/// file cut short or rewritten in place (its first line is not the one seen before) is read from its start. A line is never
/// handed over twice. Reads only. One caller at a time.
/// </summary>
public sealed class ServiceEventFollower : IDisposable
{
    /// <summary>Most events one read hands over; the rest wait for the next read, so a burst cannot freeze the window.</summary>
    public const int MaxEventsPerRead = 2000;

    /// <summary>Most bytes one read looks at. A longer stretch with no line end in it is not an event and is skipped.</summary>
    private const int MaxBytesPerRead = 8 << 20;

    /// <summary>How much of the first line is kept to tell the same file from one rewritten in place.</summary>
    private const int HeadBytes = 4096;

    private readonly string _path;
    private FileStream? _file;
    private long _position;          // just after the last whole line handed over (or skipped) from _file
    private byte[] _head = Array.Empty<byte>();
    private bool _started;
    private bool _disposed;

    public ServiceEventFollower(string path) => _path = path;

    /// <summary>The log this follows.</summary>
    public string Path => _path;

    /// <summary>Lines that were not an event (damaged, not JSON, or longer than any event), since this follower started.</summary>
    public long Skipped { get; private set; }

    /// <summary>True while a file is held; false while the log does not exist (yet, or between a rotation and the next line).</summary>
    public bool Following => _file is not null;

    /// <summary>Opens the log and goes to its end. A log that does not exist yet is followed from its first line once it appears.</summary>
    public void Start()
    {
        if (_started || _disposed) return;
        _started = true;
        _file = Open(_path);
        if (_file is null) return;
        try
        {
            _position = _file.Length;
            _head = ReadHead(_file);
        }
        catch (IOException) { Close(); }
    }

    /// <summary>What the service wrote since the last call, oldest first; at most <see cref="MaxEventsPerRead"/>. Never throws.</summary>
    public IReadOnlyList<BruceEvent> ReadNew()
    {
        var batch = new List<BruceEvent>();
        if (_disposed) return batch;
        if (!_started) Start();
        try
        {
            if (_file is null)
            {
                _file = Open(_path);
                if (_file is null) return batch;
                // A log that appeared after this follower began holds only lines written since: all of it is news.
                _position = 0;
                _head = Array.Empty<byte>();
            }
            ReadLines(_file, batch);
            if (batch.Count >= MaxEventsPerRead) return batch;

            if (!Holds(_file, _path))
            {
                // Rotated or deleted: lines written just before the rename go first, then the new log from its first line.
                ReadLines(_file, batch);
                Close();
                _file = Open(_path);
                _position = 0;
                _head = Array.Empty<byte>();
                if (_file is not null && batch.Count < MaxEventsPerRead) ReadLines(_file, batch);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ObjectDisposedException)
        {
            // The file went away under the read. What was read stays read; the next call opens the log again.
            Close();
        }
        return batch;
    }

    private void ReadLines(FileStream file, List<BruceEvent> batch)
    {
        long length = file.Length;
        if (length < _position || Rewritten(file, length))
        {
            // Cut short, or written again from the start: whatever is there now is new.
            _position = 0;
            _head = Array.Empty<byte>();
        }
        if (length <= _position || batch.Count >= MaxEventsPerRead) return;

        int want = (int)Math.Min(length - _position, MaxBytesPerRead);
        var buffer = new byte[want];
        file.Seek(_position, SeekOrigin.Begin);
        int got = 0;
        while (got < want)
        {
            int n = file.Read(buffer, got, want - got);
            if (n <= 0) break;
            got += n;
        }
        if (_position == 0) _head = HeadOf(buffer, got);

        int start = 0;
        while (start < got && batch.Count < MaxEventsPerRead)
        {
            int end = Array.IndexOf(buffer, (byte)'\n', start, got - start);
            if (end < 0) break;                                   // a line still being written: it waits for its end
            Parse(buffer, start, end - start, batch);
            start = end + 1;
        }
        if (start == 0 && got == MaxBytesPerRead && Array.IndexOf(buffer, (byte)'\n', 0, got) < 0)
        {
            Skipped++;                                            // megabytes with no line end are not an event
            start = got;
        }
        _position += start;
    }

    private void Parse(byte[] buffer, int offset, int count, List<BruceEvent> batch)
    {
        var span = new ReadOnlySpan<byte>(buffer, offset, count);
        while (span.Length > 0 && (span[^1] == (byte)'\r' || span[^1] == (byte)' ')) span = span[..^1];
        if (span.IsEmpty || span.IndexOfAnyExcept((byte)' ', (byte)'\t') < 0) return;
        // A line of another telemetry.format (ecs, ocsf) is JSON too, and read as an event of defaults: a blank line in the app.
        if (span.IndexOf("\"Level\""u8) < 0) { Skipped++; return; }
        try
        {
            // The audit log, followed when the incident log is in a SIEM's format, wraps each event in the record of its chain.
            bool record = span.StartsWith("{\"Seq\":"u8);
            var e = record ? JsonSerializer.Deserialize<AuditLine>(span)?.Event : JsonSerializer.Deserialize<BruceEvent>(span);
            if (e is null) Skipped++;
            // A new audit file opens with a record that is about the file, not something the service found.
            else if (!record || e.Trigger != AuditLogSink.ContinuedTrigger) batch.Add(e);
        }
        catch (JsonException) { Skipped++; }
    }

    private sealed record AuditLine(BruceEvent? Event);

    /// <summary>True when the first line seen in this file is not what the file starts with now.</summary>
    private bool Rewritten(FileStream file, long length)
    {
        if (_head.Length == 0 || length == 0) return false;
        int n = (int)Math.Min(_head.Length, length);
        var now = new byte[n];
        file.Seek(0, SeekOrigin.Begin);
        int got = 0;
        while (got < n)
        {
            int r = file.Read(now, got, n - got);
            if (r <= 0) break;
            got += r;
        }
        return !now.AsSpan(0, got).SequenceEqual(_head.AsSpan(0, got));
    }

    private static byte[] ReadHead(FileStream file)
    {
        int n = (int)Math.Min(HeadBytes, file.Length);
        if (n == 0) return Array.Empty<byte>();
        var bytes = new byte[n];
        file.Seek(0, SeekOrigin.Begin);
        int got = 0;
        while (got < n)
        {
            int r = file.Read(bytes, got, n - got);
            if (r <= 0) break;
            got += r;
        }
        return HeadOf(bytes, got);
    }

    /// <summary>The first line, with its line end, when it is whole; nothing until then.</summary>
    private static byte[] HeadOf(byte[] bytes, int count)
    {
        int end = Array.IndexOf(bytes, (byte)'\n', 0, Math.Min(count, HeadBytes));
        if (end < 0) return count >= HeadBytes ? bytes.AsSpan(0, HeadBytes).ToArray() : Array.Empty<byte>();
        return bytes.AsSpan(0, end + 1).ToArray();
    }

    private static FileStream? Open(string path)
    {
        if (string.IsNullOrWhiteSpace(path)) return null;
        try
        {
            // No read-ahead buffer: the length and the position must be the file's own at every read.
            return new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, bufferSize: 0);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return null;
        }
    }

    /// <summary>
    /// Whether the name still points at the file this holds. A name that leads nowhere means the log was renamed or deleted, and
    /// one this app may not open while it holds the file is a file waiting to be deleted: both let go of it, so the service can make
    /// a new one. When the answer cannot be had (the file is busy, its identity cannot be read) it is "yes": following on is safe,
    /// starting over could repeat lines.
    /// </summary>
    private static bool Holds(FileStream held, string path)
    {
        SafeFileHandle probe;
        try { probe = File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete); }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException or UnauthorizedAccessException) { return false; }
        catch (Exception) { return true; }
        using (probe)
        {
            return Identity(held.SafeFileHandle) is not { } a || Identity(probe) is not { } b || a == b;
        }
    }

    private static (uint Volume, uint High, uint Low)? Identity(SafeFileHandle handle)
    {
        if (!OperatingSystem.IsWindows() || handle.IsInvalid || handle.IsClosed) return null;
        return GetFileInformationByHandle(handle, out var info) ? (info.VolumeSerialNumber, info.FileIndexHigh, info.FileIndexLow) : null;
    }

    private void Close()
    {
        try { _file?.Dispose(); } catch (IOException) { /* nothing to keep */ }
        _file = null;
    }

    public void Dispose()
    {
        _disposed = true;
        Close();
    }

    // The native layout: its times are FILETIMEs (two DWORDs each), so Pack = 4 (see Security/SafePaths.cs).
    [StructLayout(LayoutKind.Sequential, Pack = 4)]
    private struct ByHandleFileInformation
    {
        public uint FileAttributes;
        public long CreationTime, LastAccessTime, LastWriteTime;
        public uint VolumeSerialNumber, FileSizeHigh, FileSizeLow, NumberOfLinks, FileIndexHigh, FileIndexLow;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetFileInformationByHandle(SafeFileHandle handle, out ByHandleFileInformation info);
}

/// <summary>
/// The service's events for the window: <see cref="Poll"/> reads what the service wrote since the last poll, hands each event to the
/// window's handler for engine events (the same one the in-process engine's sink feeds: Live events, the verdict balloon through
/// MainViewModel.AlertRaised, the counters), and keeps the Dashboard's rows in <see cref="Book"/>.
/// </summary>
public sealed class ServiceFeed : IDisposable
{
    private readonly object _gate = new();
    private readonly ServiceEventFollower _follower;
    private readonly Action<BruceEvent> _onEvent;
    private bool _disposed;

    public ServiceFeed(string eventsPath, Action<BruceEvent> onEvent)
    {
        _follower = new ServiceEventFollower(eventsPath);
        _onEvent = onEvent;
    }

    /// <summary>The flagged processes, one per incident, from the service's verdict lines.</summary>
    public ServiceIncidentBook Book { get; } = new();

    public string Path => _follower.Path;
    public long Skipped { get { lock (_gate) return _follower.Skipped; } }

    /// <summary>Starts at the end of the log (see <see cref="ServiceEventFollower"/>). The first <see cref="Poll"/> does it too.</summary>
    public void Start()
    {
        lock (_gate) if (!_disposed) _follower.Start();
    }

    /// <summary>
    /// Reads, hands over and records what is new; returns how many events. Safe from any thread: a poll and a <see cref="Dispose"/>
    /// never overlap. A handler that throws loses only that event.
    /// </summary>
    public int Poll()
    {
        IReadOnlyList<BruceEvent> events;
        lock (_gate)
        {
            if (_disposed) return 0;
            events = _follower.ReadNew();
        }
        foreach (var e in events)
        {
            Book.Observe(e);
            try { _onEvent(e); }
            catch (Exception) { /* the window's handler logs its own failures; the next event still arrives */ }
        }
        return events.Count;
    }

    public void Dispose()
    {
        lock (_gate)
        {
            _disposed = true;
            _follower.Dispose();
        }
    }
}
