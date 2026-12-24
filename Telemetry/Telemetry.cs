using System.Globalization;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace BruceEDR.Telemetry;

/// <summary>Structured event forwarded to every configured sink.</summary>
public sealed record BruceEvent
{
    public string Level { get; init; } = "INFO";          // INFO | ACTION | WARN | ERROR | QUARANTINE
    public string Category { get; init; } = "system";     // detection | response | system | api
    public DateTime TimeUtc { get; init; } = DateTime.UtcNow;
    public int Pid { get; init; }
    public string Process { get; init; } = "";
    public string Image { get; init; } = "";
    public int Score { get; init; }
    public string Trigger { get; init; } = "";
    public IReadOnlyList<string> Reasons { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string> StagedArchives { get; init; } = Array.Empty<string>();
    public string Message { get; init; } = "";

    // --- v2 fields. All defaulted, so every existing emit site is unchanged and
    //     older audit chains keep verifying against the same canonical shape. ---

    /// <summary>Stable id grouping every event raised for one incident.</summary>
    public string IncidentId { get; init; } = "";
    /// <summary>MITRE ATT&amp;CK technique ids implicated by this event.</summary>
    public IReadOnlyList<string> Techniques { get; init; } = Array.Empty<string>();
    /// <summary>Ids of the detection rules that fired.</summary>
    public IReadOnlyList<string> RuleIds { get; init; } = Array.Empty<string>();
    public int ParentPid { get; init; }
    public string CommandLine { get; init; } = "";
    public string User { get; init; } = "";
    /// <summary>Ancestry, nearest parent first.</summary>
    public IReadOnlyList<string> Ancestry { get; init; } = Array.Empty<string>();
    /// <summary>Distinct <c>ip:port</c> destinations seen for the subject process.</summary>
    public IReadOnlyList<string> RemoteEndpoints { get; init; } = Array.Empty<string>();
    /// <summary>Distinct DNS names resolved by the subject process.</summary>
    public IReadOnlyList<string> Domains { get; init; } = Array.Empty<string>();
    /// <summary>SHA-256 of the subject image, when it has been computed.</summary>
    public string Sha256 { get; init; } = "";

    /// <summary>
    /// When the subject process started, when its own start was seen. A pid is reused by Windows soon after a process
    /// exits; pid and start time together name one process (ECS writes them as process.start and process.entity_id).
    /// Left out of the JSON when unknown, so the canonical form of every event recorded before it existed, which the
    /// audit chain verifies, is unchanged.
    /// </summary>
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public DateTime? ProcessStartUtc { get; init; }

    /// <summary>
    /// Which companion program an event came from ("scout", "forwarder", "avbridge"), stamped by the core when a companion
    /// sends it through the hub (docs/COMPANIONS.md). Null for every event the core makes itself, and left out of the JSON
    /// then, so the canonical form of every event recorded before it existed, which the audit chain verifies, is unchanged.
    /// </summary>
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public string? Source { get; init; }

    /// <summary>
    /// What the verdict took off <see cref="Score"/> for a signature a trusted publisher made, as the engine took it: the usual discount (the
    /// "[-30] Signed by a trusted publisher" reason), less when part of the score is one a signature does not excuse, or 0 when none came off.
    /// Null for every event that is not about a trusted program's verdict, and left out of the JSON then, so the canonical form of every event
    /// recorded before it existed, which the audit chain verifies, is unchanged. The desktop app's Live events and its rows from the service's
    /// log read it, so they show the score the Dashboard shows.
    /// </summary>
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public int? TrustDiscount { get; init; }
}

public interface IEventSink : IDisposable
{
    void Emit(BruceEvent e);
}

/// <summary>
/// Whether a sink is delivering. Sinks used to swallow every failure (a full disk, an ACL, a
/// SIEM answering 401): the local event log or the SIEM simply stopped receiving events and
/// nothing said so. A sink reports each write here; <see cref="Changed"/> fires once when it
/// starts failing and once when it works again, never per event.
/// </summary>
public sealed class SinkHealth
{
    private readonly object _gate = new();
    private volatile bool _failing;
    private string _lastError = "";
    private DateTime? _failingSinceUtc;
    private long _failures;
    private (int Waiting, long Lost)? _backlog;
    // What had failed and been given up before this outage began: the message speaks of this one, the totals of the whole run.
    private long _failuresBefore, _lostBefore;

    public SinkHealth(string name) => Name = name;

    /// <summary>What the sink writes to, without secrets (a webhook shows its origin only).</summary>
    public string Name { get; }
    public bool Failing => _failing;
    public long Failures => Interlocked.Read(ref _failures);
    public string LastError { get { lock (_gate) return _lastError; } }
    public DateTime? FailingSinceUtc { get { lock (_gate) return _failingSinceUtc; } }

    /// <summary>(sink, error) when it starts failing, (sink, null) when it works again. Called on the writing thread.</summary>
    public Action<SinkHealth, string?>? Changed { get; set; }

    /// <summary>One line for a status display, or null while the sink works.</summary>
    public string? Problem
    {
        get
        {
            lock (_gate)
                return !_failing ? null
                    : $"{Name} is failing since {_failingSinceUtc?.ToLocalTime():HH:mm} ({Count()}): {_lastError}";
        }
    }

    // A log keeps what it could not write and tries again, so it says how many wait and how many were given up.
    private string Count() => _backlog is { } b
        ? (b.Waiting > 0 ? $"{b.Waiting} event(s) waiting, " : "") + $"{Math.Max(b.Lost - _lostBefore, b.Waiting > 0 ? 0 : Failures - _failuresBefore)} event(s) lost"
        : $"{Failures - _failuresBefore} event(s) lost";

    public void Ok()
    {
        if (!_failing) return;   // the common case costs one volatile read
        lock (_gate)
        {
            if (!_failing) return;
            _failing = false;
            _failingSinceUtc = null;
        }
        Notify(null);
    }

    public void Fail(string error) => Fail(error, null, counts: true);

    /// <param name="waiting">Events kept to be tried again.</param>
    /// <param name="lost">Events given up so far.</param>
    /// <param name="counts">False for a repeated try, which is not another event that failed.</param>
    internal void Fail(string error, int waiting, long lost, bool counts) => Fail(error, (waiting, lost), counts);

    private void Fail(string error, (int Waiting, long Lost)? backlog, bool counts)
    {
        bool started;
        lock (_gate)
        {
            started = !_failing;
            // A backlog's count is the total its log or queue keeps; the first failure of an outage has lost nothing yet.
            if (started) (_failuresBefore, _lostBefore) = (Failures, backlog?.Lost ?? Failures);
            if (counts) Interlocked.Increment(ref _failures);
            _backlog = backlog;
            _failing = true;
            _lastError = error;
            if (started) _failingSinceUtc = DateTime.UtcNow;
        }
        if (started) Notify(error);
    }

    private void Notify(string? error)
    {
        try { Changed?.Invoke(this, error); } catch { /* a report must never break the sink */ }
    }
}

/// <summary>A sink that reports whether it is delivering.</summary>
public interface IHasSinkHealth
{
    SinkHealth Health { get; }
}

/// <summary>Fans an event out to many sinks, isolating per-sink failures.</summary>
public sealed class CompositeSink : IEventSink
{
    private readonly IEventSink[] _sinks;
    public CompositeSink(IEnumerable<IEventSink> sinks) => _sinks = sinks.ToArray();

    public IReadOnlyList<string> ShutdownWarnings => _sinks.OfType<AsyncSinkBase>()
        .Select(s => s.ShutdownWarning).OfType<string>().ToArray();

    /// <summary>The first sink of this kind, also one that was opened late; null when there is none.</summary>
    internal T? Find<T>() where T : class, IEventSink
        => _sinks.Select(s => s is LogNotOpen late ? late.Log : s).OfType<T>().FirstOrDefault();

    /// <summary>The health of every sink that reports one.</summary>
    public IReadOnlyList<SinkHealth> Health => _sinks.OfType<IHasSinkHealth>().Select(s => s.Health).ToArray();

    public void Emit(BruceEvent e)
    {
        foreach (var s in _sinks)
        {
            try { s.Emit(e); } catch { /* isolate */ }
        }
    }

    public void Dispose()
    {
        foreach (var s in _sinks)
        {
            try { s.Dispose(); } catch { }
        }
    }
}

internal static class Json
{
    public static readonly JsonSerializerOptions Compact = new() { WriteIndented = false };
    public static string Event(BruceEvent e) => JsonSerializer.Serialize(e, Compact);
}

/// <summary>
/// Keeps the most recent events in memory so the control API and the GUI can show a feed
/// without re-reading (and re-parsing) the JSONL file. Bounded and lock-guarded: this is
/// written from every emitting thread and read from HTTP handler threads.
/// </summary>
public sealed class RingBufferSink : IEventSink
{
    private readonly object _gate = new();
    private readonly BruceEvent[] _buffer;
    private int _next;
    private int _count;

    public RingBufferSink(int capacity = 512)
        => _buffer = new BruceEvent[Math.Max(16, capacity)];

    public int Count { get { lock (_gate) return _count; } }

    public void Emit(BruceEvent e)
    {
        lock (_gate)
        {
            _buffer[_next] = e;
            _next = (_next + 1) % _buffer.Length;
            if (_count < _buffer.Length) _count++;
        }
    }

    /// <summary>The most recent events, newest first, capped at <paramref name="limit"/>.</summary>
    public IReadOnlyList<BruceEvent> Recent(int limit)
    {
        lock (_gate)
        {
            int take = Math.Clamp(limit, 0, _count);
            var list = new List<BruceEvent>(take);
            for (int i = 0; i < take; i++)
            {
                int idx = (_next - 1 - i + _buffer.Length * 2) % _buffer.Length;
                var e = _buffer[idx];
                if (e is not null) list.Add(e);
            }
            return list;
        }
    }

    public string RecentJson(int limit)
        => JsonSerializer.Serialize(Recent(limit), Json.Compact);

    public void Dispose() { }
}

/// <summary>Appends each event as one JSON line, and rolls the file over at the size <see cref="LogRotation"/> says.</summary>
public sealed class JsonlSink : IEventSink, IHasSinkHealth
{
    private readonly LogFile _file;

    /// <exception cref="IOException">The file cannot be written to; see <see cref="CheckWritable"/>.</exception>
    public JsonlSink(string path) : this(path, null) { }

    /// <param name="rotation">When the file rolls over; null never rolls it (a writer other than the engine, such as a one-off command).</param>
    /// <exception cref="IOException">The file cannot be written to; see <see cref="CheckWritable"/>.</exception>
    public JsonlSink(string path, LogRotation? rotation)
    {
        CheckWritable(path);
        Health = new SinkHealth("event log " + path);
        _file = new LogFile(path, rotation, Health);
    }

    public SinkHealth Health { get; }

    /// <summary>Why the file could not be rolled over the last time it was due, or null.</summary>
    public string? RotationProblem => _file.RotationProblem;

    /// <summary>
    /// Throws when events written to <paramref name="path"/> would be dropped: it is a folder (what an empty
    /// <c>telemetry.jsonlPath</c> resolves to), its folder does not exist, or another program holds it. The sink swallows
    /// write errors so a full disk cannot stop detection, which also made a wrong path look like a working one.
    /// Creates the file when it is missing, readable for SYSTEM and Administrators only, and writes nothing.
    /// </summary>
    public static void CheckWritable(string path)
    {
        string full;
        try { full = Path.GetFullPath(path); }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            throw new IOException($"incident log path '{path}' is not a valid path: {ex.Message}", ex);
        }
        if (Directory.Exists(full))
            throw new IOException($"incident log '{full}' is a folder, not a file (is telemetry.jsonlPath empty?)");
        PrivateLog.CreateMissing(full);
        try
        {
            using var probe = new FileStream(full, FileMode.Append, FileAccess.Write, FileShare.ReadWrite | FileShare.Delete);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            throw new IOException($"incident log '{full}' cannot be opened for writing: {ex.Message}", ex);
        }
    }

    internal static bool EndsMidLine(string path)
    {
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            if (fs.Length == 0) return false;
            fs.Seek(-1, SeekOrigin.End);
            return fs.ReadByte() != '\n';
        }
        catch { return false; }
    }

    public void Emit(BruceEvent e) => _file.Append(Json.Event(e));

    public void Dispose() => _file.Dispose();
}

/// <summary>
/// The destination of an event could not be reached: no connection, no answer in time, a name that does not resolve. Nothing says the
/// event is unwelcome, so <see cref="AsyncSinkBase"/> keeps it and tries again; every other failure is an answer and is final.
/// </summary>
public sealed class DestinationNotReachedException : InvalidOperationException
{
    public DestinationNotReachedException(string message) : base(message) { }
}

/// <summary>
/// Base for network sinks: never blocks Emit; a worker sends what waits in a bounded queue, in order. An event whose destination was not
/// reached stays at the head and is tried again with a growing wait; when the queue is full the oldest event is dropped and counted.
/// </summary>
public abstract class AsyncSinkBase : IEventSink, IHasSinkHealth
{
    /// <summary>Most events that wait, the one being sent included.</summary>
    internal const int Capacity = 4096;
    private const string QueueFull = "the send queue is full, so the oldest events are being dropped (the destination is too slow or unreachable)";

    private readonly object _gate = new();
    private readonly LinkedList<BruceEvent> _queue = new();   // the head stays in it until it is sent or given up
    private readonly Thread _worker;
    private bool _sending, _closing, _overflowed;
    private long _errors;

    public long Errors => Interlocked.Read(ref _errors);
    private long _sent, _dropped;

    /// <summary>Events the destination took.</summary>
    public long Sent => Interlocked.Read(ref _sent);
    /// <summary>Events dropped because the queue was full (they are also counted in <see cref="Errors"/>).</summary>
    public long Dropped => Interlocked.Read(ref _dropped);
    /// <summary>Events accepted and not yet sent or failed: the depth of the queue, one being sent included.</summary>
    public int Pending { get { lock (_gate) return _queue.Count; } }
    public string? ShutdownWarning { get; private set; }

    /// <summary>The wait before a destination that was not reached is tried again: the first, and the longest it doubles to.</summary>
    internal TimeSpan RetryFirst { get; set; } = TimeSpan.FromSeconds(1);
    internal TimeSpan RetryMax { get; set; } = TimeSpan.FromMinutes(1);

    /// <summary>Whether events reach the destination; set by the derived sink's name.</summary>
    public SinkHealth Health { get; }

    protected AsyncSinkBase(string name, string? destination = null)
    {
        Health = new SinkHealth(destination ?? name);
        _worker = new Thread(Loop) { IsBackground = true, Name = name };
        _worker.Start();
    }

    public void Emit(BruceEvent e) => Emit(e, TimeSpan.Zero);

    /// <summary>
    /// As <see cref="Emit(BruceEvent)"/>, for a caller that can wait: while the queue is full and the destination works, it waits for room
    /// for at most <paramref name="forRoom"/> before the oldest event is dropped.
    /// </summary>
    internal void Emit(BruceEvent e, TimeSpan forRoom)
    {
        bool full;
        lock (_gate)
        {
            var waited = System.Diagnostics.Stopwatch.StartNew();
            while (_queue.Count >= Capacity && !_closing && !Health.Failing && forRoom - waited.Elapsed is var left && left > TimeSpan.Zero)
                Monitor.Wait(_gate, left);
            if (_closing) return;
            full = _queue.Count >= Capacity;
            if (full)
            {
                _queue.Remove(_sending ? _queue.First!.Next! : _queue.First!);
                _overflowed = true;
                Interlocked.Increment(ref _errors);
                Interlocked.Increment(ref _dropped);
            }
            _queue.AddLast(e);
            Monitor.PulseAll(_gate);
        }
        if (full) Health.Fail(QueueFull);
    }

    private void Loop()
    {
        try
        {
            var wait = RetryFirst;
            while (Next() is { } e)
            {
                Exception? error = null;
                try { Send(e); } catch (Exception ex) { error = ex; }

                if (error is DestinationNotReachedException)
                {
                    bool overflowed;
                    lock (_gate) { _sending = false; overflowed = _overflowed; }
                    Health.Fail(overflowed ? $"{QueueFull}: {error.Message}" : error.Message, Pending, Errors, counts: false);
                    if (!WaitToRetry(wait)) return;     // stopping: what waits is reported as unconfirmed
                    wait = wait + wait < RetryMax ? wait + wait : RetryMax;
                    continue;
                }

                wait = RetryFirst;
                bool full;
                lock (_gate)
                {
                    _queue.RemoveFirst();
                    _sending = false;
                    // Well again only once half the queue is free, or a destination that is just too slow is said to fail and to work in turns.
                    if (_overflowed && _queue.Count <= Capacity / 2) _overflowed = false;
                    full = _overflowed;
                    Monitor.PulseAll(_gate);
                }
                if (error is null)
                {
                    Interlocked.Increment(ref _sent);
                    if (!full) Health.Ok();
                }
                else
                {
                    Interlocked.Increment(ref _errors);
                    Health.Fail(full ? $"{QueueFull}: {Describe(error)}" : Describe(error));
                }
            }
        }
        catch { /* ignore */ }
    }

    /// <summary>The event at the head, which stays there while it is sent; null when the sink is closing and nothing waits.</summary>
    private BruceEvent? Next()
    {
        lock (_gate)
        {
            while (_queue.Count == 0)
            {
                if (_closing) return null;
                Monitor.Wait(_gate);
            }
            _sending = true;
            return _queue.First!.Value;
        }
    }

    /// <summary>False when the sink is closing already; a close during the wait gets the head one more try.</summary>
    private bool WaitToRetry(TimeSpan wait)
    {
        var waited = System.Diagnostics.Stopwatch.StartNew();
        lock (_gate)
        {
            if (_closing) return false;
            while (!_closing && _queue.Count > 0 && wait - waited.Elapsed is var left && left > TimeSpan.Zero) Monitor.Wait(_gate, left);
            return true;
        }
    }

    private static string Describe(Exception ex)
        => ex is InvalidOperationException ? ex.Message : $"{ex.GetType().Name}: {ex.Message}";

    protected abstract void Send(BruceEvent e);

    /// <summary>
    /// Sends one event on the calling thread and returns null, or why it could not be sent. For
    /// <c>--test-outputs</c>, which builds a sink, sends one event and reports: nothing else may be emitting
    /// to the sink at the same time, because a send uses the connection the worker thread owns.
    /// </summary>
    public string? SendNow(BruceEvent e)
    {
        try { Send(e); return null; }
        catch (Exception ex) { return Describe(ex); }
    }

    /// <summary>Gives what still waits, but the event being sent, to the sink that takes this one's place (a changed setting).</summary>
    internal void HandOver(AsyncSinkBase successor)
    {
        var waiting = new List<BruceEvent>();
        lock (_gate)
            while (_queue.Count > (_sending ? 1 : 0))
            {
                waiting.Add(_queue.Last!.Value);
                _queue.RemoveLast();
                Monitor.PulseAll(_gate);
            }
        for (int i = waiting.Count - 1; i >= 0; i--) successor.Emit(waiting[i]);
    }

    public virtual void Dispose() => Drain(TimeSpan.FromSeconds(3));

    internal void Drain(TimeSpan timeout)
    {
        lock (_gate) { _closing = true; Monitor.PulseAll(_gate); }
        try { _worker.Join(timeout); } catch { return; }
        int pending = Pending;
        if (pending > 0)
        {
            // A send may still finish. Don't mark these as lost or emit into the queue being drained.
            ShutdownWarning = $"{Health.Name} had {pending} unconfirmed event(s) at shutdown.";
            try { Console.Error.WriteLine(ShutdownWarning); } catch { }
        }
    }
}

/// <summary>What a check of the audit chain found. Only <see cref="Intact"/> is good news; the other two must never look like it, or like each other.</summary>
public enum AuditState
{
    /// <summary>The whole chain was read and every record is as it was written.</summary>
    Intact,
    /// <summary>Something is missing or was changed.</summary>
    Broken,
    /// <summary>The log could not be read, so nothing is known.</summary>
    NotChecked
}

/// <summary>
/// Tamper-EVIDENT audit log. Each record's Hash is an HMAC-SHA256, keyed by a
/// per-install secret, over (prevHash || seq || timeUtc || canonical-event), forming a
/// hash chain. A keyed head-anchor sidecar records the last committed (seq, hash) so
/// tail truncation and full emptying are detectable -- not just interior edits.
///
/// The anchor is a HIGH-WATER MARK and only ever moves forward. On restart the stored
/// anchor is loaded and MAC-verified before the tail is recovered, and an anchor at or
/// below the stored seq is refused, so a restart on a truncated log cannot overwrite the
/// evidence of its own truncation.
///
/// HONEST THREAT MODEL / LIMITATION:
///  - Detects, even against an attacker who lacks the key: interior edits (incl. the
///    logged timestamp), reordering, seq gaps, tail truncation, and full emptying.
///  - Truncation evidence is durable but not permanent: after a truncation the agent
///    resumes numbering from the recovered (lower) seq, so once enough NEW records push
///    the chain past the old anchor, Verify stops reporting the gap. The restart that
///    observed it raises <see cref="IntegrityWarning"/> once -- that alert, or an off-box
///    copy of the events, is what survives.
///  - The key lives in a sibling "&lt;path&gt;.key" file. Anyone who can READ that key can
///    re-forge the entire chain. BruceEDR runs elevated, so a SAME-PRIVILEGE
///    attacker still defeats this. The log, the anchor and the key are private to SYSTEM and Administrators.
///  - TRUE tamper-resistance against an equal-privilege adversary requires shipping each
///    event off-box to an append-only store (see SyslogSink / WebhookSink) and
///    reconciling the local chain against that remote head. The local chain is evidence,
///    not a guarantee, against an attacker who already owns the host.
/// </summary>
public sealed class AuditLogSink : IEventSink, IHasSinkHealth
{
    private const string Genesis = "0000000000000000000000000000000000000000000000000000000000000000";

    private readonly object _gate = new();
    private readonly string _path;

    /// <summary>Whether records are being committed. A failing audit log is evidence being lost.</summary>
    public SinkHealth Health { get; }

    // Bytes of the file that hold whole records. An append that fails part-way (a full disk)
    // leaves a torn line, and the next record appended after it turned the chain "TAMPERED"
    // for good; the tail is cut back to this length before anything else is written.
    private long _validLength;
    private bool _tornTail;
    // The last record is whole and only its line break is missing: it is closed by the next record, not cut off.
    private bool _openLine;
    private volatile bool _closed;
    private readonly string _anchorPath;
    private readonly byte[] _key;
    private string _prevHash;
    private long _seq;

    // High-water mark of the anchor: the furthest (seq, hash) this chain is known to have
    // reached. Guarded by _gate once construction completes. -1 means "no valid anchor yet".
    private long _anchorSeq;

    // Set when the log has committed records but its anchor sidecar is gone. The next
    // Emit used to mint a fresh anchor at whatever head the (possibly truncated) log now
    // has, which healed the evidence of the truncation: "delete audit.log.anchor" was a
    // complete attack. While locked, records still chain -- logging never stops -- but
    // no anchor is written until an operator acknowledges the loss.
    private bool _anchorLocked;

    /// <summary>True while anchor writes are suspended pending operator acknowledgement.</summary>
    public bool AnchorLocked { get { lock (_gate) return _anchorLocked; } }
    private string _anchorHash;

    /// <summary>
    /// Non-null when construction found evidence that the chain was tampered with while the
    /// agent was down: the on-disk tail is shorter than the keyed head anchor (records
    /// truncated or deleted), the head hash disagrees with the anchor at the same seq (the
    /// last record was rewritten), or the anchor itself is present but fails its MAC.
    /// Surfaced so the host can alert; the sink still opens, because refusing to log from
    /// here on would only finish the job the attacker started.
    /// </summary>
    public string? IntegrityWarning { get; }

    /// <summary>
    /// What was put right in the last line at the start, or null: a crash in the middle of a write leaves half a record, which was never
    /// committed. The host logs it, so the repair itself is a record of the chain.
    /// </summary>
    public string? RecoveryNote { get; }

    /// <summary>
    /// The trigger of the record that opens a rolled-over audit file (<see cref="LogRotation"/>): it carries the chain on from the last
    /// record of the file before it, under the same key, so a new file starting part-way through the chain is not mistaken for a
    /// truncation. Only the key's holder can write one; <see cref="Verify"/> accepts a file that does not start at the first record
    /// only when it starts with one.
    /// </summary>
    public const string ContinuedTrigger = "audit log continued";

    private readonly LogRoller _roller;

    // Events that could not be committed yet (the file was in use, the disk full), written in order before the next one.
    private readonly LogBacklog<(BruceEvent Event, string Canonical)> _waiting;

    /// <param name="integrityAlert">
    /// Optional callback invoked once, during construction, if the chain fails its
    /// start-up integrity check. Kept as a parameter rather than a Logger dependency so
    /// Telemetry stays free of a back-reference to Core.
    /// </param>
    public AuditLogSink(string path, Action<string>? integrityAlert = null) : this(path, integrityAlert, null) { }

    /// <param name="rotation">When the file rolls over; null never rolls it.</param>
    public AuditLogSink(string path, Action<string>? integrityAlert, LogRotation? rotation)
    {
        _path = path;
        _anchorPath = path + ".anchor";
        _roller = new LogRoller(rotation ?? LogRotation.Off);
        _waiting = new(Retry);
        Health = new SinkHealth("audit log " + path);
        _key = LoadOrCreateKey(path + ".key");

        // Read the anchor BEFORE recovering the tail. The anchor is the only surviving
        // record of how far the chain got last time, so it has to be loaded first and then
        // never moved backwards: a truncated log recovers to a LOWER seq, and letting the
        // next Emit rewrite the anchor with that lower seq would erase the one piece of
        // evidence that proves the truncation happened.
        bool anchorPresent = false;
        try { anchorPresent = File.Exists(_anchorPath); } catch { }
        if (TryReadAnchor(_anchorPath, _key, out long anchorSeq, out string anchorHash))
        {
            _anchorSeq = anchorSeq;
            _anchorHash = anchorHash;
        }
        else
        {
            _anchorSeq = -1;
            _anchorHash = "";
        }

        var recovered = RecoverTail(path, _key);
        // A file that was just rolled over and is still empty, or not there yet (a stop between the rename and the next record),
        // continues the chain of the file before it, which ends with whole records: the next record written opens with the one that
        // carries the chain on. Read only; the rolled-over file is never changed.
        if (recovered.Seq == 0 && recovered.SetAside is null && recovered.SetAsideFailure is null &&
            LastRecord(LogRotation.Numbered(path, 1)) is { } before)
            recovered = recovered with { Seq = before.Seq + 1, PrevHash = before.Hash };
        (_seq, _prevHash) = (recovered.Seq, recovered.PrevHash);
        (_validLength, _tornTail, _openLine) = (recovered.ValidLength, recovered.TailToCut, recovered.OpenLine);
        if (recovered.HalfRecordBytes > 0)
            RecoveryNote = $"the audit log '{path}' ended in an incomplete record of {recovered.HalfRecordBytes} byte(s) after record {recovered.Seq - 1}, " +
                           "which an interrupted write leaves behind. It was never part of the chain and " +
                           (recovered.TailToCut ? "is cut off before the next record is written." : "was cut off.");
        else if (recovered.OpenLine)
            RecoveryNote = $"the last record of the audit log '{path}' (record {recovered.Seq - 1}) is whole and only its line break was missing; the next record closes the line.";

        // _seq is the NEXT seq to write, so the last committed record is _seq - 1.
        long lastSeq = _seq - 1;
        string? warning = null;
        if (_anchorSeq >= 0 && lastSeq < _anchorSeq)
        {
            warning = $"audit chain at '{path}' is SHORTER than its keyed head anchor: the on-disk tail " +
                      $"ends at seq {lastSeq} but the anchor commits seq {_anchorSeq}. " +
                      $"{_anchorSeq - lastSeq} record(s) were truncated or deleted" +
                      (recovered.SetAside is null ? "." : $" from this file (see the damaged records set aside below).");
        }
        else if (_anchorSeq >= 0 && lastSeq == _anchorSeq && !HexEquals(_prevHash, _anchorHash))
        {
            warning = $"audit chain at '{path}' ends at the anchored seq {lastSeq} but with a different head " +
                      "hash; the last record was rewritten (its MAC will also fail verification).";
        }
        else if (anchorPresent && _anchorSeq < 0)
        {
            warning = $"audit head anchor '{_anchorPath}' exists but failed its MAC check; it was corrupted, " +
                      "rewritten, or written under a different key. Truncation before this point cannot be proven. " +
                      "No replacement anchor will be written until an administrator acknowledges it: " + AcknowledgeHint;
            _anchorLocked = true;
        }
        else if (!anchorPresent && lastSeq >= 0)
        {
            warning = $"audit head anchor '{_anchorPath}' is MISSING but the chain at '{path}' has {lastSeq + 1} " +
                      "committed record(s). Deleting the anchor is how a tail truncation is hidden, so this is " +
                      "treated as an integrity failure: no replacement anchor will be written until an administrator " +
                      "acknowledges it: " + AcknowledgeHint;
            _anchorLocked = true;
        }

        // A line that is not a record, with whatever followed it, is evidence. Recovery used to cut the file
        // back to the last good record, which deleted every record after one corrupt line and then left the
        // alert above to blame truncation. It is moved aside now, whole, and the alert says where.
        if (recovered.SetAside is not null)
        {
            string moved = $"audit log '{path}' has a damaged record after seq {lastSeq}: {recovered.SetAsideBytes} byte(s) " +
                           $"({recovered.SetAsideLines} line(s)) from there on are not valid records. They were moved, not deleted, to " +
                           $"'{recovered.SetAside}', and the chain continues from seq {lastSeq}.";
            warning = warning is null ? moved : moved + " " + warning;
        }
        else if (recovered.SetAsideFailure is not null)
        {
            string stuck = $"audit log '{path}' has a damaged record after seq {lastSeq} and it could not be set aside " +
                           $"({recovered.SetAsideFailure}); the file was left as it is, so new records follow the damage and the chain " +
                           "will not verify until it is repaired.";
            warning = warning is null ? stuck : stuck + " " + warning;
        }

        if (_anchorLocked) _requestTimer = new Timer(_ => TakeAcknowledgement(), null, RequestEvery, RequestEvery);

        IntegrityWarning = warning;
        if (warning is not null)
        {
            try { integrityAlert?.Invoke(warning); } catch { /* an alert must never block audit logging */ }
            try { Console.Error.WriteLine("[AUDIT] " + warning); } catch { }
        }
    }

    public void Emit(BruceEvent e)
    {
        string canonical = Json.Event(e);
        lock (_gate)
        {
            // A containment step the stop did not wait for writes its line when it is done. By then the next run may be writing this
            // file with a sequence of its own, and a record of the old one between them breaks the chain for good.
            if (_closed) return;
            _waiting.Add((e, canonical), canonical.Length);
            WriteWaiting(counts: true);
        }
    }

    private void Retry()
    {
        lock (_gate) if (!_closed && _waiting.Count > 0) WriteWaiting(counts: false);
    }

    /// <summary>Commits what waits, oldest first. Caller holds <c>_gate</c>.</summary>
    private void WriteWaiting(bool counts)
    {
        try
        {
            while (_waiting.TryPeek(out var next))
            {
                var (e, canonical) = next;
                if (_tornTail) CutTornTail();
                // Rolled over on this thread, under this lock, between two whole records. The size is the file's whole records and
                // this one (its frame adds the sequence, the time and two hashes to the event).
                if (_roller.Rotation.Enabled && _roller.RollIfDue(_path, _validLength, Encoding.UTF8.GetByteCount(canonical) + 256))
                    (_validLength, _openLine) = (0, false);
                // A new file part-way through the chain opens with the record that carries it on.
                if (_validLength == 0 && _seq > 0)
                    Commit(new BruceEvent
                    {
                        Level = "INFO", Category = "system", Trigger = ContinuedTrigger,
                        Message = $"the audit log rolled over: this file carries the chain on from record {_seq - 1}, the last one of the file before it"
                    }, null);
                Commit(e, canonical);
                _waiting.Remove();
            }
            Health.Ok();
        }
        catch (Exception ex)
        {
            // The record is not committed (seq and hash stay put, so the chain continues
            // from the last good one), and whatever part of it reached the disk goes.
            _tornTail = true;
            try { CutTornTail(); } catch { /* retried before the next append */ }
            Health.Fail($"{ex.GetType().Name}: {ex.Message}", _waiting.Count, _waiting.Dropped, counts);
            if (!_closed) _waiting.RetryLater();
        }
    }

    /// <summary>Appends one record to the chain and moves the anchor. Throws when it could not be written. Caller holds <c>_gate</c>.</summary>
    private void Commit(BruceEvent e, string? canonical)
    {
        canonical ??= Json.Event(e);
        var recordTime = DateTime.UtcNow;
        string mac = MacHex(_key, ChainInput(_prevHash, _seq, recordTime, canonical));
        var record = new AuditRecord
        {
            Seq = _seq,
            TimeUtc = recordTime,
            PrevHash = _prevHash,
            Hash = mac,
            Event = e
        };
        string text = (_openLine ? Environment.NewLine : "") + JsonSerializer.Serialize(record, Json.Compact) + Environment.NewLine;
        PrivateLog.CreateMissing(_path);
        File.AppendAllText(_path, text);
        _validLength += Encoding.UTF8.GetByteCount(text);
        _openLine = false;
        _prevHash = mac;
        _seq++;
        WriteAnchor(record.Seq, mac);   // best-effort truncation anchor
    }

    /// <summary>Why the audit log could not be rolled over the last time it was due, or null.</summary>
    public string? RotationProblem { get { lock (_gate) return _roller.Problem; } }

    /// <summary>Cuts the file back to its last whole record. Caller holds <c>_gate</c>.</summary>
    private void CutTornTail()
    {
        // Nothing reached the disk of a file that is not there (a write into a file that had just rolled over).
        if (!File.Exists(_path)) { _tornTail = false; return; }
        using (var fs = new FileStream(_path, FileMode.Open, FileAccess.Write, FileShare.ReadWrite | FileShare.Delete))
        {
            // Never extend: a file SHORTER than expected was truncated by someone else, and
            // that is evidence for Verify and the anchor, not something to paper over.
            if (fs.Length > _validLength) fs.SetLength(_validLength);
        }
        _tornTail = false;
    }

    /// <summary>
    /// Closes the log: nothing is written through this object any more, whoever still holds it. What waits, and a record on its way to
    /// the file, is let finish, so that the next run finds it whole, but only for a moment: a log on a share that stopped answering
    /// must not hang the stop.
    /// </summary>
    public void Dispose()
    {
        bool entered = Monitor.TryEnter(_gate, TimeSpan.FromSeconds(2));
        try
        {
            if (_closed) return;
            _closed = true;
            _requestTimer?.Dispose();
            if (!entered) return;
            if (_waiting.Count > 0) WriteWaiting(counts: false);
            _waiting.Dispose();
        }
        finally { if (entered) Monitor.Exit(_gate); }
    }

    /// <summary>True only when <see cref="Check"/> read the whole chain and found it intact. <paramref name="error"/> says why not, or a note.</summary>
    public static bool Verify(string path, out string error) => Check(path, out error) == AuditState.Intact;

    /// <summary>
    /// Recomputes the chain. <see cref="AuditState.Intact"/> only if every link is intact AND the on-disk chain reaches (or exceeds) the
    /// keyed head anchor. Loads the key + anchor from sibling files next to <paramref name="path"/>. A chain that rolled over runs through
    /// the numbered files kept (audit.N.log, the oldest, to audit.1.log) and then the file itself: each later file must open with the
    /// record that carries the chain on from the one before (<see cref="ContinuedTrigger"/>), and only the oldest one kept may start
    /// part-way through.
    /// A no is asked again, twice at most, when the files changed meanwhile or could not be read: the check may have met a write or a
    /// roll-over of an intact log. A record whose MAC is wrong is final at once.
    /// </summary>
    public static AuditState Check(string path, out string note)
    {
        for (int attempt = 1; ; attempt++)
        {
            string before = Stamp(path);
            var state = CheckOnce(path, out note, out bool final);
            if (final || attempt == 3 || (state == AuditState.Intact && note.Length == 0)) return state;
            Thread.Sleep(50);
            if (state != AuditState.NotChecked && Stamp(path) == before) return state;
        }
    }

    /// <summary>Size and write time of every file of the chain: the same twice means nothing was written or rolled over in between.</summary>
    private static string Stamp(string path)
    {
        var text = new StringBuilder();
        for (int n = -1; n <= LogRotation.MaxKeep + 1; n++)
        {
            try
            {
                var file = new FileInfo(n < 0 ? path + ".anchor" : n == 0 ? path : LogRotation.Numbered(path, n));
                text.Append(file.Exists ? $"{file.Length}@{file.LastWriteTimeUtc.Ticks}|" : "|");
            }
            catch { text.Append("?|"); }
        }
        return text.ToString();
    }

    private static AuditState CheckOnce(string path, out string error, out bool final)
    {
        error = "";
        final = false;
        var open = new List<FileStream>();
        try
        {
            // The anchor first: it says how far the chain had come before the files are opened, so what is written meanwhile only adds to it.
            var anchor = ReadAnchorFile(path + ".anchor", out string anchorText);

            var rolled = LogRotation.RolledFiles(path, out string? missing);
            // A roll-over renames the files one after the other, so for a moment one number is free. A file that was taken away stays away.
            for (int look = 0; missing is not null && look < 20; look++)
            {
                Thread.Sleep(20);
                rolled = LogRotation.RolledFiles(path, out missing);
            }
            if (missing is not null) { error = $"the rolled-over file {Path.GetFileName(missing)} is missing, so the chain has a hole"; return AuditState.Broken; }
            var files = rolled.Reverse().ToList();
            if (File.Exists(path)) files.Add(path);
            if (files.Count == 0)
            {
                error = "file not found";
                // Its anchor or key without the log: there was one, and it was taken away.
                if (anchor != AnchorFile.Missing || File.Exists(path + ".key")) return AuditState.Broken;
                error = "there is no audit log at " + path + " (file not found)";
                return AuditState.NotChecked;
            }

            byte[] key;
            try { key = LoadKey(path + ".key"); }
            catch (Exception ex) when (IsNoAnswer(ex)) { error = "the audit key could not be read, so nothing was checked: " + ex.Message; return AuditState.NotChecked; }
            catch { error = "audit key missing or damaged; cannot verify integrity"; return AuditState.Broken; }

            foreach (var file in files) open.Add(OpenShared(file));

            string prev = Genesis;
            long expectedSeq = 0;
            long count = 0;
            long lastSeq = -1;
            string lastHash = Genesis;
            // An unparsable line is tampering only if a record follows it. As the LAST line it is
            // a write that failed part-way (a full disk, a crash) and was never committed: the
            // head anchor below still proves no committed record is missing.
            long? tornAt = null;

            for (int f = 0; f < files.Count; f++)
            {
                bool opening = true;
                var lines = new LogLines(open[f], open[f].Length);
                while (lines.Next())
                {
                    var bytes = Trimmed(lines.Line);
                    if (bytes.IsEmpty) continue;
                    if (tornAt is { } torn) { error = $"unparsable record at seq {torn}"; return AuditState.Broken; }
                    if (Parse(bytes) is not { } rec) { tornAt = expectedSeq; continue; }

                    if (opening)
                    {
                        opening = false;
                        var opened = rec.Event;
                        bool carriesOn = opened is not null && string.Equals(opened.Trigger, ContinuedTrigger, StringComparison.Ordinal);
                        if (f == 0 && carriesOn)
                        {
                            // A roll-over always keeps file 1, so the file itself opening part-way means that file was taken away.
                            if (rolled.Count == 0)
                            {
                                error = $"{Path.GetFileName(files[f])} carries the chain on from {Path.GetFileName(LogRotation.Numbered(path, 1))}, which is missing";
                                return AuditState.Broken;
                            }
                            // The oldest file kept: the files before it were rolled away. Its opening record is checked by its MAC.
                            prev = rec.PrevHash;
                            expectedSeq = rec.Seq;
                        }
                        else if (f > 0 && !carriesOn)
                        {
                            error = $"{Path.GetFileName(files[f])} does not open with the record that carries the chain on from the file before it";
                            return AuditState.Broken;
                        }
                    }
                    if (rec.Seq != expectedSeq) { error = $"seq gap: expected {expectedSeq}, got {rec.Seq}"; return AuditState.Broken; }
                    if (rec.PrevHash != prev) { error = $"broken link at seq {rec.Seq}"; return AuditState.Broken; }

                    if (!MacFits(rec, key)) { error = $"tampered record at seq {rec.Seq}"; final = true; return AuditState.Broken; }

                    prev = rec.Hash;
                    lastHash = rec.Hash;
                    lastSeq = rec.Seq;
                    count++;
                    expectedSeq++;
                }
            }

            if (count == 0) { error = "audit log is present but empty (all records removed)"; return AuditState.Broken; }

            // Truncation / deletion check against the keyed head anchor.
            if (anchor == AnchorFile.Unreadable)
            {
                error = "every record is in order, but the head anchor could not be read, so records missing from the end would not be noticed";
                return AuditState.NotChecked;
            }
            if (anchor == AnchorFile.Missing || !TryParseAnchor(anchorText, key, out long anchorSeq, out string anchorHash))
            {
                error = "head anchor missing or invalid (possible truncation/deletion). If you know why, an administrator can acknowledge it: " + AcknowledgeHint;
                return AuditState.Broken;
            }
            if (lastSeq < anchorSeq)
            {
                error = $"tail truncated: chain ends at seq {lastSeq} but anchor expects seq {anchorSeq}";
                return AuditState.Broken;
            }
            if (lastSeq == anchorSeq && !HexEquals(lastHash, anchorHash))
            {
                error = $"head hash mismatch at seq {lastSeq}";
                return AuditState.Broken;
            }
            // lastSeq > anchorSeq is tolerated: a concurrent Emit appended records after the
            // anchor was last written; each is HMAC-verified above, so it is not forged.
            if (tornAt is { } incomplete)
                error = $"the last line (seq {incomplete}) is an incomplete write, for example from a full disk or a " +
                        "crash, and was not counted; this is not tampering, the head anchor confirms every committed record";
            return AuditState.Intact;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            error = "the audit log could not be read, so it was not checked: " + ex.Message;
            return AuditState.NotChecked;
        }
        // It was read, and what it holds broke the check: this log writes nothing that does.
        catch (Exception ex) { error = $"the audit log holds something that is no record of it ({ex.GetType().Name}: {ex.Message})"; return AuditState.Broken; }
        finally { foreach (var file in open) file.Dispose(); }
    }

    /// <summary>Windows gave no answer about a file that may well be there: held by another program, or access denied.</summary>
    private static bool IsNoAnswer(Exception ex)
        => ex is UnauthorizedAccessException || (ex is IOException and not FileNotFoundException and not DirectoryNotFoundException);

    /// <summary>Opened so that the writer can go on writing, renaming and replacing meanwhile.</summary>
    private static FileStream OpenShared(string path) => new(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1);

    private static ReadOnlySpan<byte> Trimmed(ReadOnlySpan<byte> line) => line.Trim(" \t\r\n"u8);

    /// <summary>The record on a line, or null when it is none: also one whose hash, link or event is null, which this log never writes.</summary>
    private static AuditRecord? Parse(ReadOnlySpan<byte> line)
    {
        try
        {
            var rec = JsonSerializer.Deserialize<AuditRecord>(Encoding.UTF8.GetString(line));
            // The JSON decides what these hold, whatever the class says.
            return rec is { Hash: not null, PrevHash: not null, Event: not null } ? rec : null;
        }
        catch { return null; }
    }

    /// <summary>Whether the key's holder wrote this record as it is. A record that cannot even be put into its canonical form was not.</summary>
    private static bool MacFits(AuditRecord rec, byte[] key)
    {
        try { return HexEquals(MacOf(rec, key), rec.Hash); }
        catch { return false; }
    }

    private static string MacOf(AuditRecord rec, byte[] key) => MacHex(key, ChainInput(rec.PrevHash, rec.Seq, rec.TimeUtc, Json.Event(rec.Event)));

    // Bytes covered by the per-record MAC. TimeUtc is included so a logged timestamp
    // cannot be altered without breaking the MAC; Seq binds position defence-in-depth.
    private static string ChainInput(string prevHash, long seq, DateTime timeUtc, string canonical)
        => prevHash + "|" + seq.ToString(CultureInfo.InvariantCulture) + "|" +
           timeUtc.ToString("O", CultureInfo.InvariantCulture) + "|" + canonical;

    /// <summary>What an administrator runs to accept a lost or damaged anchor.</summary>
    internal const string AcknowledgeHint = "run BruceEDR.exe --audit-ack from an administrator prompt.";

    /// <summary>The trigger of the record that says an administrator accepted a lost or damaged anchor.</summary>
    public const string AcknowledgedTrigger = "audit anchor acknowledged";

    private static readonly TimeSpan RequestEvery = TimeSpan.FromSeconds(2);
    private static readonly TimeSpan RequestAge = TimeSpan.FromMinutes(10);
    private readonly Timer? _requestTimer;

    /// <summary>
    /// Operator acknowledgement of a missing/corrupt anchor: re-anchors the chain at its
    /// current head, and records that. Until this is called the loss stays visible on every restart.
    /// </summary>
    public void AcknowledgeIntegrityWarning()
    {
        lock (_gate)
        {
            if (_closed) return;
            _requestTimer?.Dispose();
            bool wasLocked = _anchorLocked;
            _anchorLocked = false;
            _anchorSeq = -1;   // allow the write even though the old anchor may have been higher
            if (_seq > 0) WriteAnchor(_seq - 1, _prevHash);
            if (!wasLocked) return;
            Emit(new BruceEvent
            {
                Level = "WARN", Category = "system", Trigger = AcknowledgedTrigger,
                Message = $"an administrator acknowledged that the audit log's head anchor was missing or damaged. The chain is anchored again after record {_seq - 1}; " +
                          "records removed from the end before this point would not be noticed"
            });
        }
    }

    /// <summary>Where <see cref="RequestAcknowledgement"/> leaves its request for the engine that writes the log.</summary>
    internal static string RequestPath(string path) => path + ".ack";

    /// <summary>
    /// Asks the engine that is writing <paramref name="path"/> now to accept the lost anchor. The request carries a MAC under the audit
    /// key, which only SYSTEM and Administrators can read: whoever can write one is an administrator already. It is good for ten minutes.
    /// </summary>
    internal static void RequestAcknowledgement(string path)
    {
        byte[] key = LoadKey(path + ".key");
        long ticks = DateTime.UtcNow.Ticks;
        var request = new AnchorRecord { Seq = ticks, Hash = "", Mac = MacHex(key, RequestInput(ticks)) };
        File.Delete(RequestPath(path));
        BruceEDR.Security.SecretFiles.CreateProtected(RequestPath(path), Encoding.UTF8.GetBytes(JsonSerializer.Serialize(request, Json.Compact)));
    }

    private static string RequestInput(long ticks) => "acknowledge|" + ticks.ToString(CultureInfo.InvariantCulture);

    /// <summary>Takes a request left by <c>--audit-ack</c>. Looked for only while the anchor is locked, which is the rare case.</summary>
    internal void TakeAcknowledgement()
    {
        try
        {
            lock (_gate) if (_closed || !_anchorLocked) return;
            string file = RequestPath(_path);
            if (!File.Exists(file)) return;
            var request = JsonSerializer.Deserialize<AnchorRecord>(File.ReadAllText(file));
            File.Delete(file);   // once, whatever it holds; one that cannot be taken away is not honoured
            if (request is null || !HexEquals(MacHex(_key, RequestInput(request.Seq)), request.Mac)) return;
            if ((DateTime.UtcNow - new DateTime(request.Seq, DateTimeKind.Utc)).Duration() > RequestAge) return;
            AcknowledgeIntegrityWarning();
        }
        catch { /* half written, or held: the next look takes it */ }
    }

    /// <summary>
    /// Commits the new head to the anchor sidecar. MONOTONIC BY CONTRACT: the anchor is a
    /// high-water mark, so a seq at or below the one already stored is refused. Without that
    /// guard a restart on a truncated log (which recovers to a lower seq) would overwrite the
    /// anchor with the lower value on the very next Emit and destroy the truncation evidence.
    /// Callers hold <c>_gate</c>, so the compare-then-write is not racy.
    /// </summary>
    private void WriteAnchor(long seq, string hash)
    {
        if (_anchorLocked) return;
        if (seq <= _anchorSeq) return;
        try
        {
            var a = new AnchorRecord { Seq = seq, Hash = hash, Mac = MacHex(_key, AnchorInput(seq, hash)) };
            string tmp = _anchorPath + ".tmp";
            string text = JsonSerializer.Serialize(a, Json.Compact);
            // Private like the log: an account that can open the anchor can keep it from being replaced.
            try
            {
                File.Delete(tmp);
                BruceEDR.Security.SecretFiles.CreateProtected(tmp, Encoding.UTF8.GetBytes(text));
            }
            catch { File.WriteAllText(tmp, text); }
            File.Move(tmp, _anchorPath, overwrite: true);   // atomic replace
            _anchorSeq = seq;
            _anchorHash = hash;
        }
        catch { /* best effort; the next successful Emit re-establishes the anchor */ }
    }

    private enum AnchorFile { Read, Missing, Unreadable }

    /// <summary>The anchor's text, and whether it is not there or only could not be read.</summary>
    private static AnchorFile ReadAnchorFile(string anchorPath, out string text)
    {
        text = "";
        try
        {
            using var reader = new StreamReader(OpenShared(anchorPath));
            text = reader.ReadToEnd();
            return AnchorFile.Read;
        }
        catch (Exception ex) { return IsNoAnswer(ex) ? AnchorFile.Unreadable : AnchorFile.Missing; }
    }

    /// <summary>The number of the last record that says an administrator accepted a lost anchor, in the log or the file before it; -1 when there is none.</summary>
    internal static long LastAcknowledgement(string path)
    {
        long last = -1;
        foreach (var name in new[] { LogRotation.Numbered(path, 1), path })
        {
            try
            {
                if (!File.Exists(name)) continue;
                using var file = OpenShared(name);
                var lines = new LogLines(file, file.Length);
                while (lines.Next())
                    if (lines.Line.IndexOf("acknowledged"u8) >= 0 && Parse(Trimmed(lines.Line)) is { Event.Trigger: AcknowledgedTrigger } rec) last = Math.Max(last, rec.Seq);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { /* asked again by the caller */ }
        }
        return last;
    }

    /// <summary>
    /// Whether the anchor beside <paramref name="path"/> can be relied on: true or false, or null when it or the key could not be read.
    /// </summary>
    internal static bool? AnchorInOrder(string path)
    {
        byte[] key;
        try { key = LoadKey(path + ".key"); }
        catch { return null; }
        return ReadAnchorFile(path + ".anchor", out string text) switch
        {
            AnchorFile.Unreadable => null,
            AnchorFile.Missing => false,
            _ => TryParseAnchor(text, key, out _, out _)
        };
    }

    private static bool TryReadAnchor(string anchorPath, byte[] key, out long seq, out string hash)
    {
        seq = -1; hash = "";
        return ReadAnchorFile(anchorPath, out string text) == AnchorFile.Read && TryParseAnchor(text, key, out seq, out hash);
    }

    private static bool TryParseAnchor(string text, byte[] key, out long seq, out string hash)
    {
        seq = -1; hash = "";
        try
        {
            var a = JsonSerializer.Deserialize<AnchorRecord>(text);
            if (a is null) return false;
            if (!HexEquals(MacHex(key, AnchorInput(a.Seq, a.Hash)), a.Mac)) return false;
            seq = a.Seq; hash = a.Hash; return true;
        }
        catch { return false; }
    }

    private static string AnchorInput(long seq, string hash)
        => "anchor|" + seq.ToString(CultureInfo.InvariantCulture) + "|" + hash;

    /// <summary>
    /// Where recovery left the chain. <see cref="ValidLength"/> is where the whole records end; with <see cref="TailToCut"/> there is
    /// something after them that could not be cut off yet. <see cref="SetAside"/> is the file the unreadable remainder went to, when
    /// there was one; <see cref="SetAsideFailure"/> is why it could not, in which case nothing was cut.
    /// </summary>
    private sealed record Recovery(long Seq, string PrevHash, string? SetAside = null, long SetAsideBytes = 0,
        int SetAsideLines = 0, string? SetAsideFailure = null, long ValidLength = 0, bool TailToCut = false, bool OpenLine = false, long HalfRecordBytes = 0);

    /// <summary>The last whole record of <paramref name="path"/>, or null when it has none or cannot be read. Reads only.</summary>
    private static AuditRecord? LastRecord(string path)
    {
        try
        {
            if (!File.Exists(path)) return null;
            using var file = OpenShared(path);
            var lines = new LogLines(file);
            AuditRecord? last = null;
            while (lines.Next())
            {
                var line = Trimmed(lines.Line);
                if (line.IsEmpty) continue;
                if (Parse(line) is not { } rec) break;
                last = rec;
            }
            return last;
        }
        catch { return null; }
    }

    /// <summary>
    /// How a log ends. <see cref="ValidEnd"/> is the offset after the last whole record, <see cref="Length"/> the end of the file. What
    /// lies between is nothing but blanks, half a record (<see cref="HalfRecord"/>), or damage of <see cref="DamagedLines"/> lines.
    /// </summary>
    internal readonly record struct ChainEnd(long LastSeq, string LastHash, long ValidEnd, long Length, bool OpenLine, bool HalfRecord, int DamagedLines);

    /// <summary>Reads a log from its start, one line at a time, to its last whole record and on to its end.</summary>
    internal static ChainEnd ReadChainEnd(Stream log, byte[] key)
    {
        var lines = new LogLines(log);
        AuditRecord? last = null;
        long validEnd = 0;
        int damaged = 0;
        bool openLine = false, half = false, stopped = false;
        while (lines.Next())
        {
            if (!stopped)
            {
                var line = Trimmed(lines.Line);
                if (line.IsEmpty)
                {
                    if (lines.Terminated) validEnd = lines.End;
                    continue;
                }
                var rec = lines.TooLong ? null : Parse(line);
                if (rec is not null && lines.Terminated)
                {
                    last = rec;
                    validEnd = lines.End;
                    continue;
                }
                if (rec is not null && rec.Seq == (last is null ? rec.Seq : last.Seq + 1) && rec.PrevHash == (last?.Hash ?? rec.PrevHash) &&
                    MacFits(rec, key))
                {
                    // Whole, and the key's holder wrote it: only the line break is missing.
                    last = rec;
                    validEnd = lines.End - (lines.Line.Length - lines.Line.TrimEnd(" \t\r"u8).Length);
                    openLine = true;
                    continue;
                }
                stopped = true;
                half = rec is null && !lines.Terminated && !lines.TooLong && !IsWholeJson(line) && IsHalfRecord(line, last is null ? null : last.Seq + 1);
            }
            if (!lines.Line.IsEmpty) damaged++;
        }
        return new ChainEnd(last?.Seq ?? -1, last?.Hash ?? Genesis, validEnd, lines.End, openLine, half, half ? 0 : damaged);
    }

    /// <summary>A write that was cut short never ends in a complete object: a line that is one was made that way, and is evidence.</summary>
    private static bool IsWholeJson(ReadOnlySpan<byte> line)
    {
        try
        {
            using var _ = JsonDocument.Parse(line.ToArray());
            return true;
        }
        catch (JsonException) { return false; }
    }

    /// <summary>
    /// Whether an unterminated last line that does not parse is the beginning of the record that was due: only that is what an
    /// interrupted write leaves, and only that may be cut off. Anything else is kept as evidence.
    /// </summary>
    private static bool IsHalfRecord(ReadOnlySpan<byte> line, long? due)
    {
        const string open = "{\"Seq\":", next = ",\"TimeUtc\":\"";
        string text = Encoding.UTF8.GetString(line[..Math.Min(line.Length, 64)]);
        if (text.Length <= open.Length) return open.StartsWith(text, StringComparison.Ordinal);
        if (!text.StartsWith(open, StringComparison.Ordinal)) return false;
        string rest = text[open.Length..];
        string number = due is { } seq ? seq.ToString(CultureInfo.InvariantCulture) : new string(rest.TakeWhile(char.IsAsciiDigit).ToArray());
        string expected = number + next;
        return number.Length > 0 && (rest.Length <= expected.Length ? expected.StartsWith(rest, StringComparison.Ordinal) : rest.StartsWith(expected, StringComparison.Ordinal));
    }

    private static Recovery RecoverTail(string path, byte[] key)
    {
        // Robust recovery: a crash/power-loss can leave a truncated final line, and a
        // transient read error must NOT silently reset an existing chain to (0, Genesis)
        // -- that would renumber from 0 and corrupt the log permanently. Parse line by
        // line, keep the last fully-parsed record, and drop any dangling partial tail so
        // the next append stays clean and verifiable. A genuine IO error propagates (the
        // ctor's caller, BuildSink, disables the audit sink loudly rather than resetting).
        if (!File.Exists(path)) return new Recovery(0, Genesis);
        ChainEnd end;
        string? asidePath = null;
        string? asideFailure = null;
        using (var file = OpenShared(path))
        {
            end = ReadChainEnd(file, key);
            // One unterminated line that starts like the record that was due is what a crash mid-write leaves: it is dropped
            // and nothing was lost. Anything else, a complete line that does not parse or text that is not a
            // record at all, is damage, and is kept.
            if (end.DamagedLines > 0)
            {
                string aside = path + ".corrupt-" + DateTime.UtcNow.ToString("yyyyMMdd'T'HHmmss'Z'", CultureInfo.InvariantCulture);
                for (int n = 2; File.Exists(aside); n++) aside = $"{path}.corrupt-{DateTime.UtcNow:yyyyMMdd'T'HHmmss'Z'}-{n}";
                try
                {
                    try { BruceEDR.Security.SecretFiles.CreateProtected(aside, Array.Empty<byte>()); }
                    catch when (!File.Exists(aside)) { File.WriteAllBytes(aside, Array.Empty<byte>()); }
                    using var copy = new FileStream(aside, FileMode.Append, FileAccess.Write, FileShare.Read);
                    file.Position = end.ValidEnd;
                    file.CopyTo(copy, 1024 * 1024);
                    copy.Flush(flushToDisk: true);
                    asidePath = aside;
                }
                catch (Exception ex)
                {
                    // Cutting without a copy would destroy the evidence, so the file is left exactly as it was.
                    asideFailure = ex.Message;
                    try { File.Delete(aside); } catch { }
                }
            }
        }

        bool toCut = asideFailure is null && end.Length > end.ValidEnd;
        if (toCut)
        {
            try
            {
                // A log shipper that has the file open keeps it open; it only must not keep the half record in the chain.
                using var fs = new FileStream(path, FileMode.Open, FileAccess.Write, FileShare.ReadWrite | FileShare.Delete);
                fs.SetLength(end.ValidEnd);
                toCut = false;
            }
            catch { /* cut before the next record is written (CutTornTail); never glued to it */ }
        }
        return new Recovery(end.LastSeq + 1, end.LastHash, asidePath, end.Length - end.ValidEnd, end.DamagedLines, asideFailure,
            asideFailure is null ? end.ValidEnd : end.Length, toCut, end.OpenLine, end.HalfRecord ? end.Length - end.ValidEnd : 0);
    }

    /// <summary>
    /// Loads the per-install audit key, minting a new one ONLY when the key file genuinely
    /// does not exist. A key file that is present but unreadable (ACL'd away, locked) or
    /// malformed is NOT replaced: silently minting a replacement would start a fresh chain
    /// under a new key and permanently mark every previously written record as tampered,
    /// converting "someone attacked my key" into a false verdict that hides the attack.
    /// Throwing instead lets BuildSink disable the audit sink loudly, and the existing
    /// records stay verifiable once the real key is restored from backup.
    /// Existence is probed by reading rather than by File.Exists, because File.Exists also
    /// reports false for a file that exists but is denied to us -- exactly the attack case.
    /// </summary>
    private static byte[] LoadOrCreateKey(string keyPath)
    {
        string? hex = null;
        try { hex = File.ReadAllText(keyPath).Trim(); }
        catch (FileNotFoundException) { /* genuinely absent: fall through and create */ }
        catch (DirectoryNotFoundException) { /* genuinely absent: fall through and create */ }
        catch (Exception ex)
        {
            throw new InvalidOperationException(
                $"audit key '{keyPath}' exists but could not be read; refusing to mint a replacement " +
                "because that would invalidate every existing audit record", ex);
        }

        if (hex is not null)
        {
            if (hex.Length != 64)
                throw new InvalidOperationException(
                    $"audit key '{keyPath}' is malformed (expected 64 hex chars, found {hex.Length}); " +
                    "refusing to mint a replacement because that would invalidate every existing audit record");
            try { return Convert.FromHexString(hex); }
            catch (FormatException ex)
            {
                throw new InvalidOperationException(
                    $"audit key '{keyPath}' is not valid hex; refusing to mint a replacement " +
                    "because that would invalidate every existing audit record", ex);
            }
        }

        byte[] key = RandomNumberGenerator.GetBytes(32);
        // Same discipline as the vault key: written to a temp file with SYSTEM +
        // Administrators only, then moved into place with overwrite:false, so two
        // instances racing on first start cannot destroy each other's key and the key
        // never exists with the directory's inherited permissions.
        string tmp = keyPath + "." + Convert.ToHexString(RandomNumberGenerator.GetBytes(4)).ToLowerInvariant() + ".tmp";
        try
        {
            BruceEDR.Security.SecretFiles.CreateProtected(tmp, Encoding.ASCII.GetBytes(Convert.ToHexString(key)));
            File.Move(tmp, keyPath, overwrite: false);
            return key;
        }
        catch (IOException) when (File.Exists(keyPath))
        {
            try { File.Delete(tmp); } catch { }
            try { return LoadKey(keyPath); } catch { return key; }
        }
        catch
        {
            try { File.Delete(tmp); } catch { }
            /* if we can't persist it, later Verify fails loudly rather than passing silently */
            return key;
        }
    }

    private static byte[] LoadKey(string keyPath)
    {
        string hex = File.ReadAllText(keyPath).Trim();
        if (hex.Length != 64) throw new InvalidOperationException("audit key has unexpected length");
        return Convert.FromHexString(hex);
    }

    private static string MacHex(byte[] key, string input)
        => Convert.ToHexString(HMACSHA256.HashData(key, Encoding.UTF8.GetBytes(input)));

    // Constant-time compare of two hex strings to avoid a timing oracle on the MAC.
    private static bool HexEquals(string a, string b)
    {
        if (a.Length != b.Length) return false;
        return CryptographicOperations.FixedTimeEquals(
            Encoding.ASCII.GetBytes(a), Encoding.ASCII.GetBytes(b));
    }

    private sealed class AuditRecord
    {
        public long Seq { get; set; }
        public DateTime TimeUtc { get; set; }
        public string PrevHash { get; set; } = "";
        public string Hash { get; set; } = "";
        public BruceEvent Event { get; set; } = new();
    }

    private sealed class AnchorRecord
    {
        public long Seq { get; set; }
        public string Hash { get; set; } = "";
        public string Mac { get; set; } = "";
    }
}
