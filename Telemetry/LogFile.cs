using System.Text;
using BruceEDR.Security;

namespace BruceEDR.Telemetry;

/// <summary>
/// Who may read the incident log and the audit log: SYSTEM and Administrators, as for the vault and the keys. Both files hold the command
/// lines, paths and addresses of every account's programs and what BruceEDR thinks of each, and an account that can open them could also
/// hold them open, which stopped every write. They used to inherit what the install folder gives, which lets every account read.
/// </summary>
internal static class PrivateLog
{
    /// <summary>
    /// Creates <paramref name="path"/> empty with the private permissions when it is not there. Never throws: when it cannot be done (a file
    /// system without permissions, a folder behind a link) the writer creates the file as before, because losing the event would be worse,
    /// and <see cref="Protect"/> says so at the next start.
    /// </summary>
    public static void CreateMissing(string path)
    {
        try { if (!File.Exists(path)) SecretFiles.CreateProtected(path, Array.Empty<byte>()); }
        catch { }
    }

    /// <summary>
    /// Puts the private permissions on a log that is there already, its rolled-over files and what lies beside it (the audit chain's anchor
    /// and the damaged records set aside). Returns one line per file on which it could not be done.
    /// </summary>
    public static IReadOnlyList<string> Protect(string path)
    {
        var problems = new List<string>();
        if (!OperatingSystem.IsWindows()) return problems;
        var files = new List<string> { path, path + ".anchor" };
        for (int n = 1; n <= LogRotation.MaxKeep + 1; n++) files.Add(LogRotation.Numbered(path, n));
        try { files.AddRange(Directory.GetFiles(Path.GetDirectoryName(Path.GetFullPath(path))!, Path.GetFileName(path) + ".corrupt-*")); }
        catch { }
        foreach (var file in files)
            if (File.Exists(file) && SecretFiles.Protect(file) is { } why)
                problems.Add($"{file} can still be read by other accounts of this PC, because its permissions could not be set: {why}");
        return problems;
    }

    /// <summary>True when the file is only in use by another program (a sharing or lock violation), so that a later try can work.</summary>
    public static bool IsBusy(Exception? ex)
    {
        for (; ex is not null; ex = ex.InnerException)
            if (ex is IOException && (ex.HResult & 0xFFFF) is 32 or 33) return true;
        return false;
    }
}

/// <summary>
/// What a log could not write yet, oldest first, and the timer that tries again. A program that opens the file without sharing it (a
/// backup, a zip program) used to cost every event of that moment. Bounded, so a disk that stays full cannot eat the memory: past the
/// limit the oldest are dropped and counted. Every member is called under the owner's lock but <see cref="Dispose"/>.
/// </summary>
internal sealed class LogBacklog<T> : IDisposable
{
    internal const int MaxItems = 4096;
    internal const long MaxCharacters = 16L * 1024 * 1024;
    private static readonly TimeSpan RetryAfter = TimeSpan.FromSeconds(2);

    private readonly Queue<(T Item, int Size)> _items = new();
    private readonly Action _retry;
    private Timer? _timer;
    private long _characters;

    /// <param name="retry">Tries to write what waits; called on the thread pool, so it takes the owner's lock itself.</param>
    public LogBacklog(Action retry) => _retry = retry;

    public int Count => _items.Count;
    /// <summary>Events given up because the backlog was full.</summary>
    public long Dropped { get; private set; }

    public void Add(T item, int size)
    {
        _items.Enqueue((item, size));
        _characters += size;
        while (_items.Count > MaxItems || (_characters > MaxCharacters && _items.Count > 1)) Drop();
    }

    /// <summary>Gives the oldest one up, counted.</summary>
    public void Drop()
    {
        Remove();
        Dropped++;
    }

    public bool TryPeek(out T item)
    {
        bool any = _items.TryPeek(out var first);
        item = first.Item;
        return any;
    }

    public void Remove() => _characters -= _items.Dequeue().Size;

    /// <summary>Asks for one try a little later, so the last event before a quiet time does not wait for the next one.</summary>
    public void RetryLater()
    {
        _timer ??= new Timer(_ => { try { _retry(); } catch { } });
        try { _timer.Change(RetryAfter, Timeout.InfiniteTimeSpan); } catch (ObjectDisposedException) { }
    }

    public void Dispose() => _timer?.Dispose();
}

/// <summary>
/// The file behind <see cref="JsonlSink"/> and <see cref="FormattingSink"/>: appends whole lines, rolls the file over, keeps it private and
/// writes a line it could not write as soon as the file can be written again.
/// </summary>
internal sealed class LogFile : IDisposable
{
    private readonly object _gate = new();
    private readonly string _path;
    private readonly LogRoller _roller;
    private readonly SinkHealth _health;
    private readonly LogBacklog<string> _waiting;
    private bool _closed;

    // True when the file may end in the middle of a line, which a crash or a full disk leaves behind: the next event starts on a
    // new line, or a reader sees one unparsable line and loses that event along with the torn one.
    private bool _checkTail = true;

    public LogFile(string path, LogRotation? rotation, SinkHealth health)
    {
        _path = path;
        _roller = new LogRoller(rotation ?? LogRotation.Off);
        _health = health;
        _waiting = new LogBacklog<string>(Retry);
    }

    public string? RotationProblem => _roller.Problem;

    /// <summary>Appends one line (without its line break). False when it could not be written yet: it is kept and tried again.</summary>
    public bool Append(string line)
    {
        lock (_gate)
        {
            _waiting.Add(line + Environment.NewLine, line.Length);
            return WriteWaiting(counts: true);
        }
    }

    private void Retry()
    {
        lock (_gate) if (!_closed && _waiting.Count > 0) WriteWaiting(counts: false);
    }

    private bool WriteWaiting(bool counts)
    {
        try
        {
            while (_waiting.TryPeek(out string text))
            {
                // Rolled over first, on this thread and under this lock, so the line goes whole into the new file: none is lost or split.
                if (_roller.Rotation.Enabled)
                    _roller.RollIfDue(_path, LogRoller.LengthOf(_path), Encoding.UTF8.GetByteCount(text));
                PrivateLog.CreateMissing(_path);
                bool newLine = _checkTail && JsonlSink.EndsMidLine(_path);
                File.AppendAllText(_path, newLine ? Environment.NewLine + text : text);
                _checkTail = false;
                _waiting.Remove();
            }
            _health.Ok();
            return true;
        }
        catch (Exception ex)
        {
            _checkTail = true;
            _health.Fail($"{ex.GetType().Name}: {ex.Message}", _waiting.Count, _waiting.Dropped, counts);
            if (!_closed) _waiting.RetryLater();
            return false;
        }
    }

    /// <summary>One last try for what still waits; then the file is not touched again by the timer.</summary>
    public void Dispose()
    {
        lock (_gate)
        {
            if (_closed) return;
            _closed = true;
            if (_waiting.Count > 0) WriteWaiting(counts: false);
            _waiting.Dispose();
        }
    }
}

/// <summary>
/// Stands in for a log that could not be opened at the start. The log used to be left out for the whole run while every status said all
/// is well: this one is failing in every status, with the reason. When another program only had the file open, it keeps the events and
/// opens the log as soon as it can.
/// </summary>
internal sealed class LogNotOpen : IEventSink, IHasSinkHealth
{
    private static readonly TimeSpan RetryAfter = TimeSpan.FromSeconds(2);
    private readonly object _gate = new();
    private readonly SinkHealth _health;
    private readonly Func<IEventSink>? _open;
    private readonly LogBacklog<BruceEvent> _waiting = new(() => { });
    private readonly Timer? _timer;
    private string _reason;
    private bool _busy;
    private bool _closed;
    private volatile IEventSink? _log;

    /// <param name="open">Opens the log; asked again until it works, and only when <paramref name="why"/> says that the file is in use.</param>
    public LogNotOpen(string name, Exception why, Func<IEventSink> open)
    {
        _health = new SinkHealth(name);
        _reason = $"it could not be opened at the start: {why.Message}";
        _busy = PrivateLog.IsBusy(why);
        _open = _busy ? open : null;
        _health.Fail(_reason, 0, 0, counts: false);
        if (_busy) _timer = new Timer(_ => Try(), null, RetryAfter, Timeout.InfiniteTimeSpan);
    }

    /// <summary>The log once it could be opened, else null.</summary>
    public IEventSink? Log => _log;

    /// <summary>This stand-in's health until the log is open, then the log's own.</summary>
    public SinkHealth Health => (_log as IHasSinkHealth)?.Health ?? _health;

    public void Emit(BruceEvent e)
    {
        lock (_gate)
        {
            if (_log is { } log) { log.Emit(e); return; }
            if (_busy) _waiting.Add(e, Json.Event(e).Length);
            _health.Fail(_reason, _waiting.Count, _waiting.Dropped, counts: true);
        }
    }

    private void Try()
    {
        try
        {
            lock (_gate) if (_closed || _log is not null) return;
            // Opened outside the lock: reading a long audit log takes a moment, and an event must not wait for it.
            var log = _open!();
            lock (_gate)
            {
                if (_closed) { log.Dispose(); return; }
                // Whoever watches this stand-in goes on watching the log.
                if (log is IHasSinkHealth { Health: var opened }) opened.Changed = _health.Changed;
                while (_waiting.TryPeek(out var e)) { log.Emit(e); _waiting.Remove(); }
                _log = log;
            }
            _health.Ok();
        }
        catch (Exception ex)
        {
            lock (_gate)
            {
                _busy = PrivateLog.IsBusy(ex);
                _reason = $"it could not be opened: {ex.Message}";
                while (!_busy && _waiting.Count > 0) _waiting.Drop();
                _health.Fail(_reason, _waiting.Count, _waiting.Dropped, counts: false);
                if (_busy && !_closed) _timer!.Change(RetryAfter, Timeout.InfiniteTimeSpan);
            }
        }
    }

    public void Dispose()
    {
        if (_busy) Try();
        lock (_gate)
        {
            _closed = true;
            _timer?.Dispose();
            _log?.Dispose();
        }
    }
}
