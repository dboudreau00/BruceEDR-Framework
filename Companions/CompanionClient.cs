using System.Diagnostics;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Threading.Channels;
using Microsoft.Win32.SafeHandles;
using BruceEDR.Security;
using BruceEDR.Telemetry;

namespace BruceEDR.Companions;

/// <summary>
/// Remembers the number of the last event a companion handled, so a restart asks the hub for what came after it. One small
/// text file per companion, replaced whole (never half written) in the companions folder, which only SYSTEM and Administrators
/// can use. The cursor is written a little after the event was handled, so after a crash the last few events can arrive twice:
/// a companion treats an event it already handled as harmless.
/// </summary>
public sealed class CompanionCursorStore
{
    private readonly string _path;
    private readonly Func<string?> _folderProblem;

    public CompanionCursorStore(string path, Func<string?>? folderProblem = null)
    {
        _path = path;
        _folderProblem = folderProblem ?? (() => null);
    }

    public string Path => _path;

    /// <summary>The saved number, or null when there is none or the file is not a number.</summary>
    public long? Read() => Read(out _);

    private const string RunEnded = " end";

    /// <summary>As <see cref="Read()"/>; <paramref name="runEnded"/> when that was the last event of a run of the core that ended.</summary>
    public long? Read(out bool runEnded)
    {
        runEnded = false;
        try
        {
            if (!File.Exists(_path)) return null;
            string text = File.ReadAllText(_path).Trim();
            runEnded = text.EndsWith(RunEnded, StringComparison.Ordinal);
            if (runEnded) text = text[..^RunEnded.Length];
            return long.TryParse(text, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out long seq) && seq >= 0 ? seq : null;
        }
        catch { return null; }
    }

    /// <summary>Saves the number. False, with the reason, when the folder cannot be trusted or the write failed; never throws.</summary>
    public bool TryWrite(long seq, out string? problem) => TryWrite(seq, runEnded: false, out problem);

    /// <summary>As above; with <paramref name="runEnded"/> it is also kept that the core's run ended with that event.</summary>
    public bool TryWrite(long seq, bool runEnded, out string? problem)
    {
        problem = null;
        try
        {
            if (_folderProblem() is { } folder) { problem = folder; return false; }
            SafePaths.ReplacePrivateFile(_path, System.Text.Encoding.ASCII.GetBytes(
                seq.ToString(System.Globalization.CultureInfo.InvariantCulture) + (runEnded ? RunEnded : "")));
            return true;
        }
        catch (Exception ex) { problem = $"{ex.GetType().Name}: {ex.Message}"; return false; }
    }
}

public sealed class CompanionClientOptions
{
    /// <summary>"scout", "forwarder" or "avbridge".</summary>
    public string Name { get; init; } = "";
    public string Version { get; init; } = "";
    public int Pid { get; init; } = Environment.ProcessId;
    public string PipeName { get; init; } = CompanionProtocol.PipeName;
    /// <summary>Follow the core's event stream. A companion that only sends (or only acts) can turn it off.</summary>
    public bool Subscribe { get; init; } = true;
    /// <summary>A command that connects for a moment beside the companion's service (see <see cref="HelloMessage.Command"/>).</summary>
    public bool Command { get; init; }
    /// <summary>Where the last handled event number is kept; null keeps it in memory only.</summary>
    public CompanionCursorStore? Cursor { get; init; }
    /// <summary>
    /// Opens a stream to the hub. Null is the real pipe. A test passes its own; the real pipe is then not touched.
    /// </summary>
    public Func<CancellationToken, Task<Stream>>? Connect { get; init; }
    /// <summary>
    /// Checks that the program at the other end of the real pipe is the core. Null is <see cref="CompanionServerCheck.Verify"/>:
    /// a pipe made by a program that is not an installed BruceEDR (a standard user may create a pipe of that name first) is refused.
    /// Returns why not, or null. Used only with the real pipe.
    /// </summary>
    public Func<NamedPipeClientStream, string?>? VerifyServer { get; init; }
    internal Func<TimeSpan, CancellationToken, Task> ReconnectDelay { get; init; } = Task.Delay;
    public TimeSpan BackoffMin { get; init; } = TimeSpan.FromSeconds(1);
    public TimeSpan BackoffMax { get; init; } = TimeSpan.FromSeconds(30);
    public TimeSpan PingInterval { get; init; } = TimeSpan.FromSeconds(10);
    /// <summary>No pong for this long means the hub is not answering: the connection is closed and made again.</summary>
    public TimeSpan PongTimeout { get; init; } = TimeSpan.FromSeconds(30);
    public TimeSpan ActTimeout { get; init; } = TimeSpan.FromSeconds(30);
    public TimeSpan HelloTimeout { get; init; } = TimeSpan.FromSeconds(10);
    /// <summary>How many events sent while the core is away wait for it (the oldest are not kept: new ones are refused when full).</summary>
    public int OutboxEvents { get; init; } = 1000;
    public Action<string>? Log { get; init; }
    /// <summary>For what an operator should notice (a refused pipe server). Null uses <see cref="Log"/>.</summary>
    public Action<string>? Warn { get; init; }
    /// <summary>A refused pipe server is logged the first time and then at most once in this long while it goes on.</summary>
    public TimeSpan RefusalLogInterval { get; init; } = TimeSpan.FromHours(1);
    /// <summary>Test seam: the clock of <see cref="RefusalLogInterval"/>, in milliseconds.</summary>
    internal Func<long>? Millis { get; init; }
}

/// <summary>
/// The companion's side of the hub (docs/COMPANIONS.md): connects to the local pipe, says hello, follows the event stream from
/// the last number it handled, sends events and detections, asks Scout's actions of the core, and answers requests. It keeps
/// trying while the core is down (1 s, then up to 30 s between tries), pings every 10 s and reconnects when the hub stops
/// answering, and never throws out of its loop. Callbacks run on the receiving thread, one at a time, and an exception in one is
/// logged and does not end the connection.
/// </summary>
public sealed class CompanionClient : IAsyncDisposable, IDisposable
{
    private readonly CompanionClientOptions _o;
    private readonly Channel<byte[]> _outbox;
    private readonly SemaphoreSlim _writeLock = new(1, 1);
    private readonly Dictionary<string, TaskCompletionSource<ActResultMessage>> _acts = new();
    private readonly object _actsGate = new();
    private CancellationTokenSource? _stop;
    private Task? _loop;
    private Stream? _stream;
    private long _lastSeq;
    private long _flushedSeq = -1;
    private long _endedSeq = -1;     // the last event of a run of the core that ended and handed over everything; -1 when not known
    private long _flushedEnd = -1;
    private readonly object _takeGate = new();
    private volatile bool _taking = true;
    private long _lastFlushMillis;
    private volatile bool _connected;
    private int _disposed;
    private long _outboxQueued, _outboxWritten;
    private long _outboxDropped, _reconnects, _eventsReceived, _gapsReceived;
    private readonly LogBackoff _refusals;

    public CompanionClient(CompanionClientOptions options)
    {
        _o = options;
        _refusals = new LogBackoff(options.RefusalLogInterval, options.RefusalLogInterval, options.Millis);
        _outbox = Channel.CreateBounded<byte[]>(new BoundedChannelOptions(Math.Max(1, options.OutboxEvents))
        { SingleReader = true, FullMode = BoundedChannelFullMode.Wait });
        bool ended = false;
        _lastSeq = options.Cursor?.Read(out ended) ?? 0;
        _flushedSeq = _lastSeq;
        if (ended) _endedSeq = _flushedEnd = _lastSeq;
    }

    /// <summary>An event of the core, with its number. Not called for an event this companion sent itself.</summary>
    public Action<long, BruceEvent>? OnEvent { get; set; }
    /// <summary>Events <c>from</c> to <c>to</c> were not delivered (the companion was away too long, or too slow). The companion logs an event for it.</summary>
    public Action<long, long>? OnGap { get; set; }
    /// <summary>
    /// The core was restarted, after it had handed this companion everything: the numbers <c>from</c> to <c>to</c> were never events.
    /// Called in place of <see cref="OnGap"/>.
    /// </summary>
    public Action<long, long>? OnCoreRestarted { get; set; }
    /// <summary>Work for this companion (an antivirus bridge gets <c>scan</c>).</summary>
    public Action<RequestMessage>? OnRequest { get; set; }
    /// <summary>True when the connection is up (after welcome), false when it dropped.</summary>
    public Action<bool>? OnConnectionChanged { get; set; }
    /// <summary>The core did not take an event or a detection; the reason is plain text.</summary>
    public Action<RefusedMessage>? OnRefused { get; set; }

    public bool Connected => _connected;
    /// <summary>The number of the last event handled (0 when none yet).</summary>
    public long LastSeq => Interlocked.Read(ref _lastSeq);
    public string? ServerVersion { get; private set; }
    /// <summary>The last reason the connection could not be made or ended, for the status file.</summary>
    public string? LastProblem { get; private set; }
    public long Reconnects => Interlocked.Read(ref _reconnects);
    public long EventsReceived => Interlocked.Read(ref _eventsReceived);
    public long GapsReceived => Interlocked.Read(ref _gapsReceived);
    /// <summary>Events that could not be queued for the core (the queue was full while it was away).</summary>
    public long OutboxDropped => Interlocked.Read(ref _outboxDropped);

    // ------------------------------------------------------------------ run

    public void Start()
    {
        if (_loop is not null || Volatile.Read(ref _disposed) == 1) return;
        _stop = new CancellationTokenSource();
        var ct = _stop.Token;
        _loop = Task.Run(() => RunAsync(ct));
    }

    /// <summary>
    /// Takes no further event: one that arrives from now on is not handled and the saved number does not move past it, so it is asked for
    /// again after the restart. A companion that is stopping calls this before it lets go of its outputs. What it sends still goes out.
    /// </summary>
    public void StopTaking()
    {
        _taking = false;
        lock (_takeGate) { }     // the event being handled now is finished first
    }

    public async Task StopAsync()
    {
        if (_stop is null) return;
        try { _stop.Cancel(); } catch { }
        try { _stream?.Dispose(); } catch { }
        if (_loop is not null) { try { await _loop.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false); } catch { } }
        FlushCursor(force: true);
    }

    public void Dispose() => DisposeAsync().AsTask().GetAwaiter().GetResult();

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 1) return;
        await StopAsync().ConfigureAwait(false);
        try { _stop?.Dispose(); } catch { }
    }

    private async Task RunAsync(CancellationToken ct)
    {
        var backoff = _o.BackoffMin;
        while (!ct.IsCancellationRequested)
        {
            bool welcomed = false;
            try
            {
                var stream = await ConnectAsync(ct).ConfigureAwait(false);
                _stream = stream;
                try { welcomed = await SessionAsync(stream, ct).ConfigureAwait(false); }
                finally { try { stream.Dispose(); } catch { } _stream = null; }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { break; }
            catch (Exception ex)
            {
                LastProblem = ex is TimeoutException ? "the core did not answer; it is probably not running" : $"{ex.GetType().Name}: {ex.Message}";
            }
            finally
            {
                SetConnected(false);
                FailPendingActs("the connection to the core ended");
            }

            if (ct.IsCancellationRequested) break;
            if (welcomed) backoff = _o.BackoffMin;
            Interlocked.Increment(ref _reconnects);
            try { await _o.ReconnectDelay(backoff, ct).ConfigureAwait(false); } catch (OperationCanceledException) { break; }
            backoff = TimeSpan.FromMilliseconds(Math.Min(_o.BackoffMax.TotalMilliseconds, backoff.TotalMilliseconds * 2));
        }
        FlushCursor(force: true);
    }

    private async Task<Stream> ConnectAsync(CancellationToken ct)
    {
        if (_o.Connect is { } custom) return await custom(ct).ConfigureAwait(false);
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("the companion pipe needs Windows");

        // Identification: the program at the other end can learn who this is but cannot act as it, whatever it is.
        var client = new NamedPipeClientStream(".", _o.PipeName, PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification);
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(2));
            try { await client.ConnectAsync(timeout.Token).ConfigureAwait(false); }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested) { throw new TimeoutException(); }
            if ((_o.VerifyServer ?? CompanionServerCheck.Verify)(client) is { } refusal)
            {
                ReportRefusal(refusal);
                throw new IOException("the pipe was refused: " + refusal);
            }
            return client;
        }
        catch
        {
            client.Dispose();
            throw;
        }
    }

    /// <summary>
    /// A program that is not the core holds the pipe's name. The status file gives the reason at every try (every 1 to 30 seconds); the log
    /// gets the first refusal at once and then one line per <see cref="CompanionClientOptions.RefusalLogInterval"/> while it goes on, never a
    /// flood. The line holds the refusal's reason (which program holds the pipe) and the pipe's name, nothing the companion keeps.
    /// </summary>
    private void ReportRefusal(string refusal)
    {
        if (!_refusals.ShouldLog(out long held)) return;
        string since = held > 0 ? $" It was refused {held} more time(s) since the last line." : "";
        (_o.Warn ?? _o.Log)?.Invoke($"refused the pipe '{_o.PipeName}': {refusal}. Another program may be posing as the core, so this companion " +
            $"does not connect to it and keeps trying.{since} This is said again at most once every {LogBackoff.Describe(_o.RefusalLogInterval)} while it goes on.");
    }

    /// <summary>One connection from hello to its end. True when the hub welcomed this companion.</summary>
    private async Task<bool> SessionAsync(Stream stream, CancellationToken ct)
    {
        await WriteAsync(stream, CompanionCodec.EncodeFrame(new HelloMessage
        { Name = _o.Name, Version = _o.Version, Pid = _o.Pid, Command = _o.Command }), ct).ConfigureAwait(false);

        // The hub answers hello with welcome, or with bye and a reason (a protocol version it does not speak).
        WelcomeMessage welcome;
        using (var helloTimeout = CancellationTokenSource.CreateLinkedTokenSource(ct))
        {
            helloTimeout.CancelAfter(_o.HelloTimeout);
            byte[]? first;
            try { first = await CompanionFrames.ReadAsync(stream, helloTimeout.Token).ConfigureAwait(false); }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested) { throw new TimeoutException(); }
            if (first is null) throw new IOException("the core closed the connection");
            if (!CompanionCodec.TryParse(first, out var type, out var root, out var problem))
                throw new IOException("the core sent something that is not a message: " + problem);
            if (type == CompanionMessageTypes.Bye)
            {
                var bye = CompanionCodec.Read<ByeMessage>(root, out _);
                throw new IOException("the core refused this companion: " + (bye?.Reason ?? "no reason given"));
            }
            if (type != CompanionMessageTypes.Welcome || CompanionCodec.Read<WelcomeMessage>(root, out _) is not { } w)
                throw new IOException("the core did not answer hello with welcome");
            welcome = w;
        }

        ServerVersion = welcome.ServerVersion;
        LastProblem = null;
        _refusals.Reset();      // the core holds the pipe again: a later impostor is said at once
        // A saved number above the hub's own is from a different run of the core: follow from now.
        if (LastSeq > welcome.Seq && welcome.Seq > 0)
        {
            _o.Log?.Invoke($"the saved event number {LastSeq} is ahead of the core's {welcome.Seq}; following from the core's number");
            Interlocked.Exchange(ref _lastSeq, welcome.Seq);
        }
        var lastPong = Stopwatch.StartNew();
        using var session = CancellationTokenSource.CreateLinkedTokenSource(ct);

        if (_o.Subscribe)
            await WriteAsync(stream, CompanionCodec.EncodeFrame(new SubscribeMessage
            { Events = true, SinceSeq = LastSeq > 0 ? LastSeq : null }), ct).ConfigureAwait(false);

        SetConnected(true);
        var pump = Task.Run(() => PumpOutboxAsync(stream, session.Token));
        var pinger = Task.Run(() => PingLoopAsync(stream, lastPong, session), CancellationToken.None);
        try
        {
            while (!session.IsCancellationRequested)
            {
                byte[]? payload;
                payload = await CompanionFrames.ReadAsync(stream, session.Token).ConfigureAwait(false);
                if (payload is null) { LastProblem = "the core closed the connection"; break; }
                if (!CompanionCodec.TryParse(payload, out var type, out var root, out var problem))
                { LastProblem = "the core sent something that is not a message: " + problem; break; }
                if (type == CompanionMessageTypes.Pong) { lastPong.Restart(); continue; }
                if (type == CompanionMessageTypes.Bye)
                {
                    var bye = CompanionCodec.Read<ByeMessage>(root, out _);
                    LastProblem = "the core said goodbye: " + (bye?.Reason ?? "no reason given");
                    lock (_takeGate)
                        if (_taking && bye is { Last: > 0 } && bye.Last >= LastSeq)
                        {
                            Interlocked.Exchange(ref _lastSeq, bye.Last);
                            Interlocked.Exchange(ref _endedSeq, bye.Last);
                        }
                    break;
                }
                Dispatch(type, root);
            }
        }
        catch (OperationCanceledException) { if (ct.IsCancellationRequested) throw; LastProblem ??= "the core stopped answering"; }
        catch (CompanionProtocolException ex) { LastProblem = "the core broke the framing: " + ex.Message; }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException or EndOfStreamException) { LastProblem ??= "the connection to the core ended"; }
        finally
        {
            try { session.Cancel(); } catch { }
            try { await Task.WhenAll(pump, pinger).WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false); } catch { }
            FlushCursor(force: true);
        }
        return true;
    }

    private async Task PumpOutboxAsync(Stream stream, CancellationToken ct)
    {
        try
        {
            await foreach (var frame in _outbox.Reader.ReadAllAsync(ct).ConfigureAwait(false))
            {
                await WriteAsync(stream, frame, ct).ConfigureAwait(false);
                Interlocked.Increment(ref _outboxWritten);
            }
        }
        catch { /* the session is ending; the read loop reports why */ }
    }

    private async Task PingLoopAsync(Stream stream, Stopwatch lastPong, CancellationTokenSource session)
    {
        var ct = session.Token;
        try
        {
            var ping = CompanionCodec.EncodeFrame(new PingMessage());
            while (!ct.IsCancellationRequested)
            {
                await Task.Delay(_o.PingInterval, ct).ConfigureAwait(false);
                if (lastPong.Elapsed > _o.PongTimeout)
                {
                    LastProblem = $"the core did not answer a ping for {(int)_o.PongTimeout.TotalSeconds} s";
                    session.Cancel();
                    try { stream.Dispose(); } catch { }
                    return;
                }
                await WriteAsync(stream, ping, ct).ConfigureAwait(false);
                FlushCursor(force: false);
            }
        }
        catch { /* ends with the session */ }
    }

    private async Task WriteAsync(Stream stream, byte[] frame, CancellationToken ct)
    {
        await _writeLock.WaitAsync(ct).ConfigureAwait(false);
        try { await CompanionFrames.WriteAsync(stream, frame, ct).ConfigureAwait(false); }
        finally { _writeLock.Release(); }
    }

    private void SetConnected(bool value)
    {
        if (_connected == value) return;
        _connected = value;
        try { OnConnectionChanged?.Invoke(value); }
        catch (Exception ex) { _o.Log?.Invoke("OnConnectionChanged failed: " + ex.GetType().Name + ": " + ex.Message); }
    }

    // ------------------------------------------------------------------ what the core says

    private void Dispatch(string type, System.Text.Json.JsonElement root)
    {
        try
        {
            switch (type)
            {
                case CompanionMessageTypes.Event:
                {
                    var m = CompanionCodec.Read<EventMessage>(root, out _);
                    var e = m is null ? null : CompanionCodec.ReadEvent(m.Event, out _);
                    if (m is null || e is null) return;
                    lock (_takeGate)
                    {
                        if (!_taking) return;
                        Interlocked.Increment(ref _eventsReceived);
                        try { OnEvent?.Invoke(m.Seq, e); }
                        catch (Exception ex) { _o.Log?.Invoke($"handling event {m.Seq} failed: {ex.GetType().Name}: {ex.Message}"); }
                        Interlocked.Exchange(ref _lastSeq, m.Seq);
                    }
                    FlushCursor(force: false);
                    break;
                }
                case CompanionMessageTypes.Gap:
                {
                    var g = CompanionCodec.Read<GapMessage>(root, out _);
                    if (g is null) return;
                    lock (_takeGate)
                    {
                        if (!_taking) return;
                        bool restarted = g.From - 1 == Interlocked.Read(ref _endedSeq);
                        if (!restarted) Interlocked.Increment(ref _gapsReceived);
                        try { (restarted ? OnCoreRestarted : OnGap)?.Invoke(g.From, g.To); }
                        catch (Exception ex) { _o.Log?.Invoke($"handling gap {g.From}-{g.To} failed: {ex.GetType().Name}: {ex.Message}"); }
                        // What is gone will not come: the next event to follow is after the gap.
                        if (g.To > LastSeq) Interlocked.Exchange(ref _lastSeq, g.To);
                    }
                    break;
                }
                case CompanionMessageTypes.ActResult:
                {
                    var r = CompanionCodec.Read<ActResultMessage>(root, out _);
                    if (r is null) return;
                    TaskCompletionSource<ActResultMessage>? tcs;
                    lock (_actsGate) { _acts.Remove(r.Id, out tcs); }
                    tcs?.TrySetResult(r);
                    break;
                }
                case CompanionMessageTypes.Request:
                {
                    var req = CompanionCodec.Read<RequestMessage>(root, out _);
                    if (req is null) return;
                    try { OnRequest?.Invoke(req); }
                    catch (Exception ex) { _o.Log?.Invoke($"handling request {req.Id} failed: {ex.GetType().Name}: {ex.Message}"); }
                    break;
                }
                case CompanionMessageTypes.Refused:
                {
                    var r = CompanionCodec.Read<RefusedMessage>(root, out _);
                    if (r is null) return;
                    try { OnRefused?.Invoke(r); }
                    catch (Exception ex) { _o.Log?.Invoke($"handling a refusal failed: {ex.GetType().Name}: {ex.Message}"); }
                    break;
                }
                // welcome again, or a type a later version adds: nothing to do
            }
        }
        catch (Exception ex) { _o.Log?.Invoke($"a message of type '{type}' could not be handled: {ex.GetType().Name}: {ex.Message}"); }
    }

    // ------------------------------------------------------------------ what the companion says

    /// <summary>
    /// Sends an event for the core to log through every sink (the core stamps <c>Source</c>). False when it could not be queued.
    /// While the core is away the event waits in a bounded queue and goes when the connection is back.
    /// </summary>
    public bool SendEvent(BruceEvent e)
    {
        try
        {
            using var doc = System.Text.Json.JsonDocument.Parse(System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(e, Json.Compact));
            var frame = CompanionCodec.EncodeFrame(new IngestEventMessage { Event = doc.RootElement.Clone() });
            if (_outbox.Writer.TryWrite(frame)) { Interlocked.Increment(ref _outboxQueued); return true; }
        }
        catch { /* falls through to the count */ }
        Interlocked.Increment(ref _outboxDropped);
        return false;
    }

    /// <summary>
    /// Waits, for at most <paramref name="max"/>, until what was queued with <see cref="SendEvent"/> has gone to the core. A companion
    /// that is stopping calls this last so its final event is not cut off by the disconnect. Returns at once when not connected.
    /// </summary>
    public async Task FlushAsync(TimeSpan max)
    {
        var sw = System.Diagnostics.Stopwatch.StartNew();
        long target = Interlocked.Read(ref _outboxQueued);
        // Until the writer has put every frame queued so far on the pipe (counted when the write returns, not when the frame leaves
        // the queue: a frame taken off the queue is not yet sent).
        while (sw.Elapsed < max && Connected && Interlocked.Read(ref _outboxWritten) < target) await Task.Delay(10).ConfigureAwait(false);
        if (Connected && Interlocked.Read(ref _outboxWritten) >= target && target > 0) await Task.Delay(100).ConfigureAwait(false);   // written, not yet read by the core
    }

        /// <summary>Reports a detection (the antivirus bridge). The core scores the process once, and only when pid and start time match. False when it could not be queued.</summary>
    public bool SendDetection(IngestDetectionMessage detection)
    {
        if (_outbox.Writer.TryWrite(CompanionCodec.EncodeFrame(detection))) { Interlocked.Increment(ref _outboxQueued); return true; }
        Interlocked.Increment(ref _outboxDropped);
        return false;
    }

    /// <summary>
    /// Asks the core to run an action (Scout). The answer says what happened. Not connected, a refusal and a timeout (30 s) are
    /// all an answer with <c>Ok = false</c> and a sentence, so the caller can write "needs the core engine" and go on.
    /// </summary>
    public async Task<ActResultMessage> ActAsync(ActMessage act, TimeSpan? timeout = null)
    {
        string id = string.IsNullOrEmpty(act.Id) ? Guid.NewGuid().ToString("N") : act.Id;
        var message = act with { Id = id };
        var stream = _stream;
        if (!_connected || stream is null)
            return new ActResultMessage { Id = id, Ok = false, Message = "needs the core engine: it is not reachable" };

        var tcs = new TaskCompletionSource<ActResultMessage>(TaskCreationOptions.RunContinuationsAsynchronously);
        lock (_actsGate) _acts[id] = tcs;
        try
        {
            using var cts = new CancellationTokenSource(timeout ?? _o.ActTimeout);
            try { await WriteAsync(stream, CompanionCodec.EncodeFrame(message), cts.Token).ConfigureAwait(false); }
            catch (Exception ex) when (ex is IOException or ObjectDisposedException or OperationCanceledException)
            { return new ActResultMessage { Id = id, Ok = false, Message = "needs the core engine: the request could not be sent" }; }
            try { return await tcs.Task.WaitAsync(cts.Token).ConfigureAwait(false); }
            catch (OperationCanceledException)
            { return new ActResultMessage { Id = id, Ok = false, Unanswered = true, Message = $"the core did not answer within {(int)(timeout ?? _o.ActTimeout).TotalSeconds} s; the action may still run" }; }
        }
        finally { lock (_actsGate) _acts.Remove(id); }
    }

    private void FailPendingActs(string why)
    {
        List<(string Id, TaskCompletionSource<ActResultMessage> Tcs)> pending;
        lock (_actsGate) { pending = _acts.Select(kv => (kv.Key, kv.Value)).ToList(); _acts.Clear(); }
        foreach (var (id, tcs) in pending)
            tcs.TrySetResult(new ActResultMessage { Id = id, Ok = false, Unanswered = true, Message = "needs the core engine: " + why });
    }

    // ------------------------------------------------------------------ the cursor

    /// <summary>Writes the last handled event number if it changed (at most once a second unless forced). Never throws.</summary>
    internal void FlushCursor(bool force)
    {
        var store = _o.Cursor;
        if (store is null) return;
        long seq = LastSeq;
        long end = Interlocked.Read(ref _endedSeq);
        if (seq == Interlocked.Read(ref _flushedSeq) && (end != seq || end == Interlocked.Read(ref _flushedEnd))) return;
        long now = Environment.TickCount64;
        if (!force && now - Interlocked.Read(ref _lastFlushMillis) < 1000) return;
        Interlocked.Exchange(ref _lastFlushMillis, now);
        if (store.TryWrite(seq, runEnded: end == seq, out var problem))
        {
            Interlocked.Exchange(ref _flushedSeq, seq);
            Interlocked.Exchange(ref _flushedEnd, end);
        }
        else _o.Log?.Invoke("the event cursor could not be saved: " + problem);
    }
}

/// <summary>
/// "Is the program that made this pipe the core?" A standard user can create a pipe named <c>BruceEDR.Companions</c> before the core
/// does, and a companion that connected to it would hand its events to that user. The hub refuses to open a pipe whose name is
/// taken; this is the other side of that: a companion connects only to a server that is an installed BruceEDR and whose pipe belongs to
/// SYSTEM or Administrators. The program file alone is not enough: a standard user may start the installed BruceEDR.exe and, as its
/// owner, run code of their own in it, but no code of theirs can make a pipe owned by either.
/// </summary>
public static class CompanionServerCheck
{
    private static readonly string[] CoreExecutables = { "BruceEDR.exe", "BruceEDR.Gui.exe" };

    [DllImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint serverProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern SafeProcessHandle OpenProcess(uint access, bool inherit, uint pid);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool QueryFullProcessImageNameW(SafeProcessHandle process, uint flags, char[] name, ref uint size);

    private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;

    /// <summary>
    /// Null when the pipe of <paramref name="client"/> belongs to SYSTEM or Administrators and its server is BruceEDR.exe or BruceEDR.Gui.exe
    /// from a folder only administrators can change; otherwise why not.
    /// </summary>
    public static string? Verify(NamedPipeClientStream client) => Verify(client, ImageProblem);

    /// <param name="imageProblem">Test seam: the judgement on the server's program file, so the check of the owner can be seen alone.</param>
    internal static string? Verify(NamedPipeClientStream client, Func<string, string?> imageProblem)
    {
        if (!OperatingSystem.IsWindows()) return "not Windows";
        try
        {
            // Read from this connection's own handle; unlike a process id, an owner cannot be used again by another program.
            if (OwnerProblem(client.GetAccessControl().GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier) is { } stranger) return stranger;
            if (!GetNamedPipeServerProcessId(client.SafePipeHandle, out uint pid)) return "the pipe's server could not be identified";
            using var process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
            if (process.IsInvalid) return $"the pipe's server (pid {pid}) could not be opened";
            var buffer = new char[32768];
            uint size = (uint)buffer.Length;
            if (!QueryFullProcessImageNameW(process, 0, buffer, ref size) || size == 0) return $"the program of the pipe's server (pid {pid}) is unknown";
            return imageProblem(new string(buffer, 0, (int)size));
        }
        catch (Exception ex) { return $"{ex.GetType().Name}: {ex.Message}"; }
    }

    /// <summary>The judgement on the pipe's owner.</summary>
    internal static string? OwnerProblem(SecurityIdentifier? owner)
        => SafePaths.IsAdministrative(owner) ? null : $"the pipe belongs to {owner?.Value ?? "an unknown account"}, not to SYSTEM or Administrators";

    internal static string? ImageProblem(string image) => ImageProblem(image, null);

    /// <summary>The judgement on the server's program file, apart from the Windows calls that find it.</summary>
    internal static string? ImageProblem(string image, Func<string, string?>? writeRisk)
    {
        string leaf = Path.GetFileName(image);
        if (!CoreExecutables.Contains(leaf, StringComparer.OrdinalIgnoreCase)) return $"the pipe's server is '{leaf}', not BruceEDR";
        if (SafePaths.FindLink(image) is { } link) return $"{link} is a link";
        writeRisk ??= BruceEDR.Driver.KernelPolicy.WriteRisk;
        return writeRisk(image) is { } risk ? $"the pipe's server runs from a place a standard user can change ({risk})" : null;
    }
}
