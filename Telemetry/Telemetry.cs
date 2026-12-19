using System.Collections.Concurrent;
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
                    : $"{Name} is failing since {_failingSinceUtc?.ToLocalTime():HH:mm} ({Failures} event(s) lost): {_lastError}";
        }
    }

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

    public void Fail(string error)
    {
        Interlocked.Increment(ref _failures);
        bool started;
        lock (_gate)
        {
            started = !_failing;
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
    private readonly object _gate = new();
    private readonly string _path;
    private readonly LogRoller _roller;

    // True when the file ends in the middle of a line, which a crash leaves behind: the next event starts on a
    // new line, or a reader sees one unparsable line and loses that event along with the torn one.
    private bool _startOnNewLine;

    /// <exception cref="IOException">The file cannot be written to; see <see cref="CheckWritable"/>.</exception>
    public JsonlSink(string path) : this(path, null) { }

    /// <param name="rotation">When the file rolls over; null never rolls it (a writer other than the engine, such as a one-off command).</param>
    /// <exception cref="IOException">The file cannot be written to; see <see cref="CheckWritable"/>.</exception>
    public JsonlSink(string path, LogRotation? rotation)
    {
        _path = path;
        _roller = new LogRoller(rotation ?? LogRotation.Off);
        CheckWritable(path);
        _startOnNewLine = EndsMidLine(path);
        Health = new SinkHealth("event log " + path);
    }

    public SinkHealth Health { get; }

    /// <summary>Why the file could not be rolled over the last time it was due, or null.</summary>
    public string? RotationProblem => _roller.Problem;

    /// <summary>
    /// Throws when events written to <paramref name="path"/> would be dropped: it is a folder (what an empty
    /// <c>telemetry.jsonlPath</c> resolves to), its folder does not exist, or another program holds it. The sink swallows
    /// write errors so a full disk cannot stop detection, which also made a wrong path look like a working one.
    /// Opening for append creates the file when it is missing and writes nothing.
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
        try
        {
            using var probe = new FileStream(full, FileMode.Append, FileAccess.Write, FileShare.ReadWrite | FileShare.Delete);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            throw new IOException($"incident log '{full}' cannot be opened for writing: {ex.Message}", ex);
        }
    }

    private static bool EndsMidLine(string path)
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

    public void Emit(BruceEvent e)
    {
        var line = Json.Event(e) + Environment.NewLine;
        lock (_gate)
        {
            try
            {
                // Rolled over first, on this thread and under this lock, so the line goes whole into the new file: none is lost or split.
                if (_roller.Rotation.Enabled &&
                    _roller.RollIfDue(_path, LogRoller.LengthOf(_path), Encoding.UTF8.GetByteCount(line)))
                    _startOnNewLine = false;
                File.AppendAllText(_path, (_startOnNewLine ? Environment.NewLine : "") + line);
                _startOnNewLine = false;
                Health.Ok();
            }
            catch (Exception ex) { Health.Fail($"{ex.GetType().Name}: {ex.Message}"); }
        }
    }

    public void Dispose() { }
}

/// <summary>Base for network sinks: never blocks Emit; a worker drains a bounded queue.</summary>
public abstract class AsyncSinkBase : IEventSink, IHasSinkHealth
{
    private readonly BlockingCollection<BruceEvent> _queue = new(boundedCapacity: 4096);
    private readonly Thread _worker;
    private long _errors;

    public long Errors => Interlocked.Read(ref _errors);
    private int _outstanding;
    private long _sent, _dropped;

    /// <summary>Events the destination took.</summary>
    public long Sent => Interlocked.Read(ref _sent);
    /// <summary>Events refused because the queue was full (they are also counted in <see cref="Errors"/>).</summary>
    public long Dropped => Interlocked.Read(ref _dropped);
    /// <summary>Events accepted and not yet sent or failed: the depth of the queue, one being sent included.</summary>
    public int Pending => Volatile.Read(ref _outstanding);
    public string? ShutdownWarning { get; private set; }

    /// <summary>Whether events reach the destination; set by the derived sink's name.</summary>
    public SinkHealth Health { get; }

    protected AsyncSinkBase(string name, string? destination = null)
    {
        Health = new SinkHealth(destination ?? name);
        _worker = new Thread(Loop) { IsBackground = true, Name = name };
        _worker.Start();
    }

    public void Emit(BruceEvent e)
    {
        Interlocked.Increment(ref _outstanding);
        bool accepted = false;
        try
        {
            accepted = _queue.TryAdd(e);
            if (accepted) return;
            Interlocked.Increment(ref _errors);
            Interlocked.Increment(ref _dropped);
            Health.Fail("the send queue is full, so events are being dropped (the destination is too slow or unreachable)");
        }
        catch (InvalidOperationException) { /* shutting down */ }
        finally { if (!accepted) Interlocked.Decrement(ref _outstanding); }
    }

    private void Loop()
    {
        try
        {
            foreach (var e in _queue.GetConsumingEnumerable())
            {
                try { Send(e); Interlocked.Increment(ref _sent); Health.Ok(); }
                catch (Exception ex)
                {
                    Interlocked.Increment(ref _errors);
                    Health.Fail(Describe(ex));
                }
                finally { Interlocked.Decrement(ref _outstanding); }
            }
        }
        catch { /* ignore */ }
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

    public virtual void Dispose() => Drain(TimeSpan.FromSeconds(3));

    internal void Drain(TimeSpan timeout)
    {
        try { _queue.CompleteAdding(); } catch { }
        try { if (_worker.Join(timeout)) return; } catch { return; }
        int pending = Volatile.Read(ref _outstanding);
        if (pending > 0)
        {
            // A send may still finish. Don't mark these as lost or emit into the queue being drained.
            ShutdownWarning = $"{Health.Name} had {pending} unconfirmed event(s) at shutdown.";
            try { Console.Error.WriteLine(ShutdownWarning); } catch { }
        }
    }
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
///    attacker still defeats this; protect the audit directory with an admin-only ACL.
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
    /// The trigger of the record that opens a rolled-over audit file (<see cref="LogRotation"/>): it carries the chain on from the last
    /// record of the file before it, under the same key, so a new file starting part-way through the chain is not mistaken for a
    /// truncation. Only the key's holder can write one; <see cref="Verify"/> accepts a file that does not start at the first record
    /// only when it starts with one.
    /// </summary>
    public const string ContinuedTrigger = "audit log continued";

    private readonly LogRoller _roller;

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

        var recovered = RecoverTail(path);
        // A file that was just rolled over and is still empty, or not there yet (a stop between the rename and the next record),
        // continues the chain of the file before it, which ends with whole records: the next record written opens with the one that
        // carries the chain on. Read only; the rolled-over file is never changed.
        if (recovered.Seq == 0 && recovered.SetAside is null && recovered.SetAsideFailure is null &&
            LastRecord(LogRotation.Numbered(path, 1)) is { } before)
            recovered = recovered with { Seq = before.Seq + 1, PrevHash = before.Hash };
        (_seq, _prevHash) = (recovered.Seq, recovered.PrevHash);
        try { _validLength = File.Exists(path) ? new FileInfo(path).Length : 0; } catch { _validLength = 0; }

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
                      "rewritten, or written under a different key. Truncation before this point cannot be proven.";
            _anchorLocked = true;
        }
        else if (!anchorPresent && lastSeq >= 0)
        {
            warning = $"audit head anchor '{_anchorPath}' is MISSING but the chain at '{path}' has {lastSeq + 1} " +
                      "committed record(s). Deleting the anchor is how a tail truncation is hidden, so this is " +
                      "treated as an integrity failure: no replacement anchor will be written until an operator " +
                      "acknowledges it (console: 'audit ack').";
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

        IntegrityWarning = warning;
        if (warning is not null)
        {
            try { integrityAlert?.Invoke(warning); } catch { /* an alert must never block audit logging */ }
            try { Console.Error.WriteLine("[AUDIT] " + warning); } catch { }
        }
    }

    public void Emit(BruceEvent e)
    {
        lock (_gate)
        {
            string canonical = Json.Event(e);
            try
            {
                if (_tornTail) CutTornTail();
                // Rolled over on this thread, under this lock, between two whole records. The size is the file's whole records and
                // this one (its frame adds the sequence, the time and two hashes to the event).
                if (_roller.Rotation.Enabled && _roller.RollIfDue(_path, _validLength, Encoding.UTF8.GetByteCount(canonical) + 256))
                    _validLength = 0;
                // A new file part-way through the chain opens with the record that carries it on.
                if (_validLength == 0 && _seq > 0)
                    Commit(new BruceEvent
                    {
                        Level = "INFO", Category = "system", Trigger = ContinuedTrigger,
                        Message = $"the audit log rolled over: this file carries the chain on from record {_seq - 1}, the last one of the file before it"
                    }, null);
                Commit(e, canonical);
                Health.Ok();
            }
            catch (Exception ex)
            {
                // The record is not committed (seq and hash stay put, so the chain continues
                // from the last good one), and whatever part of it reached the disk goes.
                _tornTail = true;
                try { CutTornTail(); } catch { /* retried before the next append */ }
                Health.Fail($"{ex.GetType().Name}: {ex.Message}");
            }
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
        string text = JsonSerializer.Serialize(record, Json.Compact) + Environment.NewLine;
        File.AppendAllText(_path, text);
        _validLength += Encoding.UTF8.GetByteCount(text);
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
        using (var fs = new FileStream(_path, FileMode.Open, FileAccess.Write, FileShare.ReadWrite))
        {
            // Never extend: a file SHORTER than expected was truncated by someone else, and
            // that is evidence for Verify and the anchor, not something to paper over.
            if (fs.Length > _validLength) fs.SetLength(_validLength);
        }
        _tornTail = false;
    }

    public void Dispose() { }

    /// <summary>Recomputes the chain and returns true only if every link is intact AND the
    /// on-disk chain reaches (or exceeds) the keyed head anchor. Loads the key + anchor from
    /// sibling files next to <paramref name="path"/>. A chain that rolled over runs through the
    /// numbered files kept (audit.N.log, the oldest, to audit.1.log) and then the file itself:
    /// each later file must open with the record that carries the chain on from the one before
    /// (<see cref="ContinuedTrigger"/>), and only the oldest one kept may start part-way through.</summary>
    public static bool Verify(string path, out string error)
    {
        error = "";
        try
        {
            var rolled = LogRotation.RolledFiles(path, out string? missing);
            if (missing is not null) { error = $"the rolled-over file {Path.GetFileName(missing)} is missing, so the chain has a hole"; return false; }
            var files = rolled.Reverse().ToList();
            if (File.Exists(path)) files.Add(path);
            if (files.Count == 0) { error = "file not found"; return false; }

            byte[] key;
            try { key = LoadKey(path + ".key"); }
            catch { error = "audit key missing or unreadable; cannot verify integrity"; return false; }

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
                foreach (var line in File.ReadLines(files[f]))
                {
                    if (string.IsNullOrWhiteSpace(line)) continue;
                    if (tornAt is { } torn) { error = $"unparsable record at seq {torn}"; return false; }
                    AuditRecord? rec;
                    try { rec = JsonSerializer.Deserialize<AuditRecord>(line); }
                    catch { tornAt = expectedSeq; continue; }
                    if (rec is null) { tornAt = expectedSeq; continue; }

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
                                return false;
                            }
                            // The oldest file kept: the files before it were rolled away. Its opening record is checked by its MAC.
                            prev = rec.PrevHash;
                            expectedSeq = rec.Seq;
                        }
                        else if (f > 0 && !carriesOn)
                        {
                            error = $"{Path.GetFileName(files[f])} does not open with the record that carries the chain on from the file before it";
                            return false;
                        }
                    }
                    if (rec.Seq != expectedSeq) { error = $"seq gap: expected {expectedSeq}, got {rec.Seq}"; return false; }
                    if (rec.PrevHash != prev) { error = $"broken link at seq {rec.Seq}"; return false; }

                    string canonical = Json.Event(rec.Event);
                    string mac = MacHex(key, ChainInput(rec.PrevHash, rec.Seq, rec.TimeUtc, canonical));
                    if (!HexEquals(mac, rec.Hash)) { error = $"tampered record at seq {rec.Seq}"; return false; }

                    prev = rec.Hash;
                    lastHash = rec.Hash;
                    lastSeq = rec.Seq;
                    count++;
                    expectedSeq++;
                }
            }

            if (count == 0) { error = "audit log is present but empty (all records removed)"; return false; }

            // Truncation / deletion check against the keyed head anchor.
            if (!TryReadAnchor(path + ".anchor", key, out long anchorSeq, out string anchorHash))
            {
                error = "head anchor missing or invalid (possible truncation/deletion)";
                return false;
            }
            if (lastSeq < anchorSeq)
            {
                error = $"tail truncated: chain ends at seq {lastSeq} but anchor expects seq {anchorSeq}";
                return false;
            }
            if (lastSeq == anchorSeq && !HexEquals(lastHash, anchorHash))
            {
                error = $"head hash mismatch at seq {lastSeq}";
                return false;
            }
            // lastSeq > anchorSeq is tolerated: a concurrent Emit appended records after the
            // anchor was last written; each is HMAC-verified above, so it is not forged.
            if (tornAt is { } incomplete)
                error = $"the last line (seq {incomplete}) is an incomplete write, for example from a full disk or a " +
                        "crash, and was not counted; this is not tampering, the head anchor confirms every committed record";
            return true;
        }
        catch (Exception ex) { error = ex.Message; return false; }
    }

    // Bytes covered by the per-record MAC. TimeUtc is included so a logged timestamp
    // cannot be altered without breaking the MAC; Seq binds position defence-in-depth.
    private static string ChainInput(string prevHash, long seq, DateTime timeUtc, string canonical)
        => prevHash + "|" + seq.ToString(CultureInfo.InvariantCulture) + "|" +
           timeUtc.ToString("O", CultureInfo.InvariantCulture) + "|" + canonical;

    /// <summary>
    /// Commits the new head to the anchor sidecar. MONOTONIC BY CONTRACT: the anchor is a
    /// high-water mark, so a seq at or below the one already stored is refused. Without that
    /// guard a restart on a truncated log (which recovers to a lower seq) would overwrite the
    /// anchor with the lower value on the very next Emit and destroy the truncation evidence.
    /// Callers hold <c>_gate</c>, so the compare-then-write is not racy.
    /// </summary>
    /// <summary>
    /// Operator acknowledgement of a missing/corrupt anchor: re-anchors the chain at its
    /// current head. Until this is called the loss stays visible on every restart.
    /// </summary>
    public void AcknowledgeIntegrityWarning()
    {
        lock (_gate)
        {
            _anchorLocked = false;
            _anchorSeq = -1;   // allow the write even though the old anchor may have been higher
            if (_seq > 0) WriteAnchor(_seq - 1, _prevHash);
        }
    }

    private void WriteAnchor(long seq, string hash)
    {
        if (_anchorLocked) return;
        if (seq <= _anchorSeq) return;
        try
        {
            var a = new AnchorRecord { Seq = seq, Hash = hash, Mac = MacHex(_key, AnchorInput(seq, hash)) };
            string tmp = _anchorPath + ".tmp";
            File.WriteAllText(tmp, JsonSerializer.Serialize(a, Json.Compact));
            File.Move(tmp, _anchorPath, overwrite: true);   // atomic replace
            _anchorSeq = seq;
            _anchorHash = hash;
        }
        catch { /* best effort; the next successful Emit re-establishes the anchor */ }
    }

    private static bool TryReadAnchor(string anchorPath, byte[] key, out long seq, out string hash)
    {
        seq = -1; hash = "";
        try
        {
            if (!File.Exists(anchorPath)) return false;
            var a = JsonSerializer.Deserialize<AnchorRecord>(File.ReadAllText(anchorPath));
            if (a is null) return false;
            if (!HexEquals(MacHex(key, AnchorInput(a.Seq, a.Hash)), a.Mac)) return false;
            seq = a.Seq; hash = a.Hash; return true;
        }
        catch { return false; }
    }

    private static string AnchorInput(long seq, string hash)
        => "anchor|" + seq.ToString(CultureInfo.InvariantCulture) + "|" + hash;

    /// <summary>
    /// Where recovery left the chain. <see cref="SetAside"/> is the file the unreadable remainder went to, when
    /// there was one; <see cref="SetAsideFailure"/> is why it could not, in which case nothing was cut.
    /// </summary>
    private sealed record Recovery(long Seq, string PrevHash, string? SetAside = null, long SetAsideBytes = 0,
        int SetAsideLines = 0, string? SetAsideFailure = null);

    /// <summary>The last whole record of <paramref name="path"/>, or null when it has none or cannot be read. Reads only.</summary>
    private static AuditRecord? LastRecord(string path)
    {
        try
        {
            if (!File.Exists(path)) return null;
            AuditRecord? last = null;
            foreach (var line in File.ReadLines(path))
            {
                if (string.IsNullOrWhiteSpace(line)) continue;
                AuditRecord? rec = null;
                try { rec = JsonSerializer.Deserialize<AuditRecord>(line); } catch { }
                if (rec is null) break;
                last = rec;
            }
            return last;
        }
        catch { return null; }
    }

    private static Recovery RecoverTail(string path)
    {
        // Robust recovery: a crash/power-loss can leave a truncated final line, and a
        // transient read error must NOT silently reset an existing chain to (0, Genesis)
        // -- that would renumber from 0 and corrupt the log permanently. Parse line by
        // line, keep the last fully-parsed record, and drop any dangling partial tail so
        // the next append stays clean and verifiable. A genuine IO error propagates (the
        // ctor's caller, BuildSink, disables the audit sink loudly rather than resetting).
        if (!File.Exists(path)) return new Recovery(0, Genesis);
        byte[] all = File.ReadAllBytes(path);
        if (all.Length == 0) return new Recovery(0, Genesis);

        string text = Encoding.UTF8.GetString(all);
        AuditRecord? last = null;
        int i = 0, validEnd = 0;
        while (i < text.Length)
        {
            int nl = text.IndexOf('\n', i);
            bool hasNl = nl >= 0;
            int end = hasNl ? nl + 1 : text.Length;
            string line = text.Substring(i, end - i).Trim('\r', '\n', ' ', '\t');
            i = end;
            if (line.Length == 0) { if (hasNl) validEnd = i; continue; }

            AuditRecord? rec = null;
            try { rec = JsonSerializer.Deserialize<AuditRecord>(line); } catch { }
            if (rec is null || !hasNl) break;   // corrupt OR unterminated final line = partial write; stop
            last = rec;
            validEnd = i;
        }

        string? asidePath = null;
        string? asideFailure = null;
        long asideBytes = 0;
        int asideLines = 0;
        if (validEnd < text.Length)
        {
            long keep = Math.Min(Encoding.UTF8.GetByteCount(text[..validEnd]), all.Length);
            string dropped = text[validEnd..];

            // One unterminated line that starts like a record is what a crash mid-write leaves: it is dropped
            // and nothing was lost. Anything else, a complete line that does not parse or text that is not a
            // record at all, is damage, and is kept.
            bool halfWrittenRecord = dropped.IndexOf('\n') < 0 && dropped.TrimStart().StartsWith('{');
            bool cut = true;
            if (!halfWrittenRecord && dropped.Trim().Length > 0)
            {
                string aside = path + ".corrupt-" + DateTime.UtcNow.ToString("yyyyMMdd'T'HHmmss'Z'", CultureInfo.InvariantCulture);
                for (int n = 2; File.Exists(aside); n++) aside = $"{path}.corrupt-{DateTime.UtcNow:yyyyMMdd'T'HHmmss'Z'}-{n}";
                try
                {
                    File.WriteAllBytes(aside, all[(int)keep..]);
                    asidePath = aside;
                    asideBytes = all.Length - keep;
                    asideLines = dropped.Split('\n', StringSplitOptions.RemoveEmptyEntries).Length;
                }
                catch (Exception ex)
                {
                    // Cutting without a copy would destroy the evidence, so the file is left exactly as it was.
                    asideFailure = ex.Message;
                    cut = false;
                }
            }

            if (cut)
            {
                try
                {
                    using var fs = new FileStream(path, FileMode.Open, FileAccess.Write, FileShare.None);
                    fs.SetLength(keep);
                }
                catch { /* keep monotonic seq even if truncation fails; never reset to 0 */ }
            }
        }

        return last is null
            ? new Recovery(0, Genesis, asidePath, asideBytes, asideLines, asideFailure)
            : new Recovery(last.Seq + 1, last.Hash, asidePath, asideBytes, asideLines, asideFailure);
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
