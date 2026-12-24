using System.Diagnostics;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Threading.Channels;
using BruceEDR.Telemetry;

namespace BruceEDR.Companions;

/// <summary>What the core answered to something a companion asked.</summary>
public readonly record struct CompanionResult(bool Ok, string Message)
{
    /// <summary>Not done only for want of room: the same request is taken when it comes again.</summary>
    public bool Again { get; init; }
    public static CompanionResult Success(string message) => new(true, message);
    public static CompanionResult Fail(string message) => new(false, message);
}

/// <summary>
/// What the hub needs from the engine. The hub checks the message (who sent it, that it is well formed, how often, that it is
/// not about the core itself); the backend decides what the engine does with it. Hosting implements it over the real host,
/// and the tests over a fake, so the hub is tested without an engine.
/// </summary>
public interface ICompanionBackend
{
    /// <summary>Logs an event a companion made through every sink. The hub has already stamped <c>Source</c> and checked its size.</summary>
    CompanionResult IngestEvent(string companion, BruceEvent e);

    /// <summary>Adds points to the process the detection names, once, when pid and start time still match.</summary>
    CompanionResult IngestDetection(string companion, IngestDetectionMessage detection);

    /// <summary>Runs one action for Scout. The hub has already refused a client that is not Scout, an unknown action, and the core's own pid, 0 and 4.</summary>
    Task<CompanionResult> ActAsync(string companion, ActMessage act);
}

public sealed class CompanionHubOptions
{
    /// <summary>The pipe's name without the <c>\\.\pipe\</c> prefix. Tests use a random one; the product only the default.</summary>
    public string PipeName { get; init; } = CompanionProtocol.PipeName;
    /// <summary>The access list. Null is <see cref="CompanionPipe.ForThisProcess"/>.</summary>
    public PipeSecurity? Security { get; init; }
    /// <summary>
    /// Checks which account is at the other end, after its first message and before anything is answered: why it is refused, or null. Null
    /// is <see cref="CompanionPipe.ClientProblem"/>. The access list already keeps a standard user out; this holds if it is ever wrong.
    /// </summary>
    public Func<NamedPipeServerStream, string?>? VerifyClient { get; init; }
    /// <summary>How often a hub whose pipe name was taken tries again.</summary>
    public TimeSpan NameTakenRetry { get; init; } = TimeSpan.FromSeconds(30);
    /// <summary>The version the core tells a companion in <c>welcome</c>.</summary>
    public string ServerVersion { get; init; } = "";
    /// <summary>How many events the replay ring holds (1,000 to 200,000).</summary>
    public int EventBuffer { get; init; } = 20000;
    public int MaxClients { get; init; } = 8;
    /// <summary>Events one companion may send a second; the rest are dropped and counted.</summary>
    public int IngestEventsPerSecond { get; init; } = 200;
    public TimeSpan HelloTimeout { get; init; } = TimeSpan.FromSeconds(5);
    /// <summary>A client that sends nothing for this long (not even a ping) is disconnected. Companions ping every 10 s.</summary>
    public TimeSpan IdleTimeout { get; init; } = TimeSpan.FromSeconds(60);
    /// <summary>One write that takes longer than this means the client is not reading: it is disconnected.</summary>
    public TimeSpan WriteTimeout { get; init; } = TimeSpan.FromSeconds(10);
    /// <summary>A client that falls this many times out of the replay ring is too slow to follow and is disconnected.</summary>
    public int MaxGapsPerClient { get; init; } = 5;
    /// <summary>The core's own pid: an <c>act</c> on it is refused.</summary>
    public int SelfPid { get; init; } = Environment.ProcessId;
    /// <summary>How long a stopping hub spends handing a following companion the events it has not had before it says goodbye (the stop waits a little longer for the goodbyes). Tests lengthen it so a slow machine cannot decide a result.</summary>
    public TimeSpan StopDrain { get; init; } = TimeSpan.FromMilliseconds(700);
    /// <summary>The number the first event gets, minus one. Null (the default) starts from the clock, so numbers keep rising across restarts.</summary>
    public long? FirstSeq { get; init; }
    /// <summary>Milliseconds for the rate limit; tests pass a fake.</summary>
    public Func<long>? Millis { get; init; }
    public Action<string>? Log { get; init; }
    public Action<string>? Warn { get; init; }
}

/// <summary>One connected companion, as the status shows it.</summary>
public sealed record CompanionClientStatus(string Name, string Version, int Pid, DateTime ConnectedUtc, bool Subscribed,
    long LastSentSeq, long EventsSent, long EventsDropped, long Gaps, long IngestedEvents, long IngestDropped, long Refused,
    long Detections, long Acts);

/// <summary>What the hub is doing: for the status file, the doctor and the desktop app.</summary>
public sealed record CompanionHubStatus(bool Listening, string PipeName, string? Problem, long Seq, int RingCount, int RingCapacity,
    long ClientsAccepted, long ClientsRefused, IReadOnlyList<CompanionClientStatus> Clients)
{
    public static CompanionHubStatus Off(string? why) => new(false, CompanionProtocol.PipeName, why, 0, 0, 0, 0, 0, Array.Empty<CompanionClientStatus>());
}

/// <summary>
/// The core's side of the local pipe the companions use (docs/COMPANIONS.md). It joins the core's sinks, so every event the core
/// logs is numbered, kept in a ring and streamed to the companions that subscribed. <see cref="Emit"/> never blocks and never
/// throws: a slow companion loses events (and is told, with a <c>gap</c>), and a stuck one is disconnected; the core is never slowed.
/// </summary>
public sealed class CompanionHub : IEventSink
{
    private sealed class Entry
    {
        public long Seq;
        public BruceEvent Event = null!;
        public string? Origin;
        private byte[]? _frame;
        public byte[] Frame() => _frame ??= Encode();

        private byte[] Encode()
        {
            var whole = CompanionCodec.EncodeEventFrame(Seq, Event);
            if (whole.Length - 4 <= CompanionProtocol.MaxFrameBytes) return whole;
            // Without its lists rather than not at all: skipping it kept a verdict from every companion, and nothing said so.
            return CompanionCodec.EncodeEventFrame(Seq, Event with
            {
                Reasons = Event.Reasons.Take(20).Select(r => r.Length > 500 ? r[..500] : r).ToArray(),
                StagedArchives = Array.Empty<string>(), Ancestry = Array.Empty<string>(), RemoteEndpoints = Array.Empty<string>(),
                Domains = Array.Empty<string>(), CommandLine = "",
                Message = (Event.Message.Length > 4000 ? Event.Message[..4000] : Event.Message) +
                          " (this event was too large to send whole; the incident log on the PC has all of it)"
            });
        }
    }

    private sealed class Client
    {
        public readonly Guid Id = Guid.NewGuid();
        public NamedPipeServerStream Stream = null!;
        public readonly CancellationTokenSource Cts = new();
        public readonly Channel<byte[]> Control = Channel.CreateBounded<byte[]>(new BoundedChannelOptions(256) { SingleReader = true, FullMode = BoundedChannelFullMode.Wait });
        public readonly Channel<bool> Wake = Channel.CreateBounded<bool>(new BoundedChannelOptions(1) { SingleReader = true, FullMode = BoundedChannelFullMode.DropWrite });
        public readonly SemaphoreSlim ActSlots = new(4, 4);
        public string Name = "";
        public string Version = "";
        public int Pid;
        /// <summary>A command run beside the companion's service (<see cref="HelloMessage.Command"/>): it may send, and gets no requests.</summary>
        public bool Command;
        public DateTime ConnectedUtc = DateTime.UtcNow;
        public volatile bool Registered;
        public volatile bool Subscribed;
        public long Cursor;                        // next sequence number to deliver; guarded by the hub's gate
        public long LastSent;
        public long EventsSent, EventsDropped, Gaps, IngestedEvents, IngestDropped, Refused, Detections, Acts;
        public string? ByeReason;
        /// <summary>The bye queued for this client: when the writer has sent it, the client is ended.</summary>
        public byte[]? ByeFrame;
        public readonly HashSet<string> UnknownTypes = new();
        // rate limit: a bucket that holds one second of events
        public double Tokens;
        public long LastRefill;
        public int Disposed;

        public void Signal() => Wake.Writer.TryWrite(true);
    }

    private readonly CompanionHubOptions _o;
    private readonly Func<long> _millis;
    private readonly PipeSecurity _security;
    private readonly int _capacity;
    private readonly object _gate = new();
    private readonly Entry?[] _ring;
    private readonly long _base;
    private readonly string _run = Guid.NewGuid().ToString("N");
    private readonly LogBackoff _secondCopies;
    private long _last;

    private readonly object _clientsGate = new();
    private volatile Client[] _clients = Array.Empty<Client>();
    private int _connections;
    private long _accepted, _refused;
    /// <summary>Every connection, said hello or not, so stopping the hub ends them all.</summary>
    private readonly System.Collections.Concurrent.ConcurrentDictionary<Guid, Client> _active = new();

    private CancellationTokenSource? _stop;
    private Task? _acceptLoop;
    private NamedPipeServerStream? _listening;
    private volatile bool _running;
    private int _disposed;
    private string? _problem;

    /// <summary>The engine's answers. Set before <see cref="Start"/>; the composition sets it once the host exists.</summary>
    public ICompanionBackend? Backend { get; set; }

    public CompanionHub(CompanionHubOptions options, ICompanionBackend? backend = null)
    {
        _o = options;
        _pipeName = options.PipeName;
        WriteTimeout = options.WriteTimeout;
        Backend = backend;
        _millis = options.Millis ?? (() => Environment.TickCount64);
        _secondCopies = new LogBackoff(TimeSpan.FromHours(1), TimeSpan.FromHours(1), _millis);
        _security = options.Security ?? CompanionPipe.ForThisProcess();
        _capacity = Math.Clamp(options.EventBuffer, 16, 1_000_000);
        _ring = new Entry?[_capacity];
        _base = options.FirstSeq ?? DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() * 1000;
        _last = _base;
    }

    /// <summary>True while the pipe is open for companions.</summary>
    public bool Listening => _running;

    /// <summary>Why the hub is not listening, or null.</summary>
    public string? Problem => _problem;

    public string PipeName => _pipeName;

    private string _pipeName;

    /// <summary>As <see cref="CompanionHubOptions.WriteTimeout"/>. A test that wants a client that never reads makes it long, so a slow PC cannot end it.</summary>
    internal TimeSpan WriteTimeout { get; set; }

    /// <summary>Changes the pipe's name before <see cref="Start"/>. Tests use it so they never open the real pipe.</summary>
    internal void UsePipeName(string name)
    {
        if (_running) throw new InvalidOperationException("the hub is already listening");
        _pipeName = name;
    }

    /// <summary>The access list of the pipe instance that is waiting for a companion now; null before <see cref="Start"/>. For tests and the doctor.</summary>
    public PipeSecurity? ListenerSecurity()
    {
        try { return _listening is { } l && OperatingSystem.IsWindows() ? l.GetAccessControl() : null; }
        catch { return null; }
    }

    // ------------------------------------------------------------------ start and stop

    /// <summary>
    /// Opens the pipe (the first instance, with the access list) and starts accepting companions. False, with
    /// <see cref="Problem"/> saying why, when it could not; the core then runs on without a hub.
    /// </summary>
    public bool Start()
    {
        lock (_startGate) return Open(first: true);
    }

    private readonly object _startGate = new();
    private Timer? _retry;

    /// <summary>
    /// What was logged before the pipe opens, oldest first: numbered as the run's first events, so a companion that was away is handed what
    /// the core found at its start (a config error, a refused rule pack). Set before <see cref="Start"/>.
    /// </summary>
    public Func<IEnumerable<BruceEvent>>? Earlier { get; set; }

    /// <summary>Where the core keeps the name of its last run (<c>companions\core.run</c>). Set before <see cref="Start"/>; null keeps none.</summary>
    public CompanionCursorStore? RunMemory { get; set; }

    private string? _previousRun;
    private bool _runUnsaved;

    private void SaveRun() => _runUnsaved = RunMemory is { } memory && !memory.TryWriteRun(_run, out _);

    private bool Open(bool first)
    {
        if (_running) return true;
        if (Volatile.Read(ref _disposed) == 1) return false;
        try
        {
            _listening = CompanionPipe.CreateInstance(_pipeName, first: true, MaxInstances, _security);
        }
        catch (Exception ex)
        {
            bool taken = ex is CompanionPipe.NameTakenException;
            _problem = taken ? ex.Message : $"the pipe could not be opened ({ex.GetType().Name}: {ex.Message})";
            if (first) _o.Warn?.Invoke("companion hub: " + _problem + ". No companion can connect" + (taken ? " until that program lets it go." : "."));
            // Another program can hold the name for a moment, or on purpose: the hub used to stay closed until the next start.
            if (taken) (_retry ??= new Timer(_ => { lock (_startGate) Open(first: false); })).Change(_o.NameTakenRetry, Timeout.InfiniteTimeSpan);
            return false;
        }
        _problem = null;
        _previousRun = RunMemory?.ReadRun();
        SaveRun();
        try
        {
            foreach (var e in Earlier?.Invoke() ?? Array.Empty<BruceEvent>())
                lock (_gate) Number(e);
        }
        catch { /* the events are in the incident log; the pipe matters more */ }
        _stop = new CancellationTokenSource();
        _running = true;
        _acceptLoop = Task.Run(() => AcceptLoop(_stop.Token));
        if (!first) _o.Log?.Invoke("companion hub: the pipe name is free again; companions can connect now");
        // No line here: on a PC without companions the hub's lines were noise at every start that nobody could act on (U14).
        // The core says what matters once the first companion connects (FirstConnection); a pipe that cannot open is still a warning.
        return true;
    }

    /// <summary>
    /// Called once per run, on the hub's thread, when the first companion says hello and before its <c>connected</c> line: the core
    /// writes this run's event numbering then, which only a companion needs (docs/COMPANIONS.md). Set before <see cref="Start"/>.
    /// </summary>
    public Action? FirstConnection { get; set; }

    private int _anyConnected;

    /// <summary>True once a companion has connected in this run.</summary>
    public bool AnyConnected => Volatile.Read(ref _anyConnected) == 1;

    private int MaxInstances => _o.MaxClients + 4;

    public void Stop()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 1) return;
        lock (_startGate) { _retry?.Dispose(); _running = false; }
        if (_runUnsaved) SaveRun();      // a program held the file at the start, or the first companion made the folder only since
        // Tell the companions that are connected, through their own writer so no frame is cut in two, and give them a moment.
        foreach (var c in _clients) SendBye(c, "the core is stopping");
        var deadline = Stopwatch.StartNew();
        while (deadline.ElapsedMilliseconds < _o.StopDrain.TotalMilliseconds + 300 && _clients.Any(c => c.Disposed == 0)) Thread.Sleep(10);
        try { _stop?.Cancel(); } catch { }
        foreach (var c in _active.Values) EndClient(c, "the core is stopping");
        try { _listening?.Dispose(); } catch { }
        try { _acceptLoop?.Wait(TimeSpan.FromSeconds(2)); } catch { }
        try { _stop?.Dispose(); } catch { }
    }

    public void Dispose() => Stop();

    // ------------------------------------------------------------------ the event stream (the sink side)

    /// <summary>Numbers the event, keeps it in the ring and wakes the companions that follow the stream. Never blocks, never throws.</summary>
    public void Emit(BruceEvent e)
    {
        if (!_running) return;
        try
        {
            lock (_gate)
            {
                Number(e);
            }
            foreach (var c in _clients)
                if (c.Subscribed) c.Signal();
        }
        catch { /* the logger must never fail because of a companion */ }
    }

    /// <summary>Gives the event the next number and keeps it. Caller holds <c>_gate</c>.</summary>
    private void Number(BruceEvent e)
    {
        long seq = ++_last;
        _ring[seq % _capacity] = new Entry { Seq = seq, Event = e, Origin = e.Source };
    }

    private long OldestLocked() => _last - _base == 0 ? 0 : Math.Max(_base + 1, _last - _capacity + 1);

    // ------------------------------------------------------------------ requests toward a companion

    /// <summary>Hands <paramref name="request"/> to the connected companion called <paramref name="companion"/>. False when none is connected.</summary>
    public bool Dispatch(string companion, RequestMessage request)
    {
        foreach (var c in _clients)
            if (c.Registered && !c.Command && string.Equals(c.Name, companion, StringComparison.Ordinal))
                return SendControl(c, CompanionCodec.EncodeFrame(request));
        return false;
    }

    /// <summary>True when a companion with this name is connected. A command run beside it is not the companion.</summary>
    public bool IsConnected(string companion) => _clients.Any(c => c.Registered && !c.Command && string.Equals(c.Name, companion, StringComparison.Ordinal));

    // ------------------------------------------------------------------ status

    private static CompanionClientStatus StatusOf(Client c) => new(c.Name, c.Version, c.Pid, c.ConnectedUtc,
        c.Subscribed, Interlocked.Read(ref c.LastSent), Interlocked.Read(ref c.EventsSent), Interlocked.Read(ref c.EventsDropped),
        Interlocked.Read(ref c.Gaps), Interlocked.Read(ref c.IngestedEvents), Interlocked.Read(ref c.IngestDropped),
        Interlocked.Read(ref c.Refused), Interlocked.Read(ref c.Detections), Interlocked.Read(ref c.Acts));

    private readonly System.Collections.Concurrent.ConcurrentBag<CompanionClientStatus> _departed = new();

    public CompanionHubStatus Status()
    {
        long seq; int count;
        lock (_gate)
        {
            seq = _last;
            count = (int)Math.Min(_capacity, _last - _base);
        }
        var clients = _clients.Where(c => c.Registered && !c.Command).Select(StatusOf).ToList();
        // A companion that said goodbye while the hub was stopping is already gone from the list: what it had been handed by then
        // still counts (the stop hands it the events that were left before it says bye).
        foreach (var d in _departed)
            if (clients.All(x => x.Name != d.Name)) clients.Add(d);
        return new CompanionHubStatus(_running, _pipeName, _problem, seq, count, _capacity,
            Interlocked.Read(ref _accepted), Interlocked.Read(ref _refused), clients.ToArray());
    }

    // ------------------------------------------------------------------ accepting

    private async Task AcceptLoop(CancellationToken ct)
    {
        var current = _listening!;
        while (!ct.IsCancellationRequested)
        {
            try
            {
                await current.WaitForConnectionAsync(ct).ConfigureAwait(false);
            }
            catch (Exception) when (ct.IsCancellationRequested) { break; }
            catch (Exception ex)
            {
                // A client that vanished between connect and accept: make a fresh instance and carry on.
                _o.Log?.Invoke($"companion hub: an accept failed ({ex.GetType().Name}); listening again");
                try { current.Dispose(); } catch { }
                if (!TryNextInstance(ct, out current)) break;
                continue;
            }

            var connected = current;
            if (!TryNextInstance(ct, out current))
            {
                try { connected.Dispose(); } catch { }
                break;
            }
            Interlocked.Increment(ref _accepted);
            _ = Task.Run(() => ServeClient(connected));
        }
        _running = false;
    }

    private bool TryNextInstance(CancellationToken ct, out NamedPipeServerStream next)
    {
        next = null!;
        while (!ct.IsCancellationRequested)
        {
            try
            {
                next = CompanionPipe.CreateInstance(_pipeName, first: false, MaxInstances, _security);
                _listening = next;
                return true;
            }
            catch (Exception ex)
            {
                _problem = $"a new pipe instance could not be made ({ex.GetType().Name}: {ex.Message})";
                _o.Warn?.Invoke("companion hub: " + _problem + "; trying again in a second");
                try { Task.Delay(1000, ct).Wait(ct); } catch { return false; }
            }
        }
        return false;
    }

    // ------------------------------------------------------------------ one companion

    private async Task ServeClient(NamedPipeServerStream stream)
    {
        var c = new Client { Stream = stream, Tokens = _o.IngestEventsPerSecond, LastRefill = _millis() };
        _active[c.Id] = c;
        Task? writer = null;
        string where = "an unnamed companion";
        try
        {
            if (Interlocked.Increment(ref _connections) > _o.MaxClients)
            {
                Interlocked.Increment(ref _refused);
                await TryBye(c, "too many companions are connected").ConfigureAwait(false);
                return;
            }

            // ---- hello, within a few seconds
            byte[]? first;
            using (var hello = CancellationTokenSource.CreateLinkedTokenSource(c.Cts.Token))
            {
                hello.CancelAfter(_o.HelloTimeout);
                try { first = await CompanionFrames.ReadAsync(stream, hello.Token).ConfigureAwait(false); }
                catch (OperationCanceledException) when (!c.Cts.IsCancellationRequested)
                {
                    _o.Log?.Invoke("companion hub: a connection said nothing within the hello time; closed");
                    return;
                }
            }
            if (first is null) return;
            // After the first message, because Windows tells who a client is only once something was read from it.
            if ((_o.VerifyClient ?? CompanionPipe.ClientProblem)(stream) is { } refusal)
            {
                Interlocked.Increment(ref _refused);
                _o.Warn?.Invoke("companion hub: closed a connection: " + refusal);
                return;
            }
            if (!CompanionCodec.TryParse(first, out var type, out var root, out var problem))
            {
                _o.Warn?.Invoke("companion hub: closed a connection: " + problem);
                return;
            }
            if (type != CompanionMessageTypes.Hello)
            {
                await TryBye(c, "the first message must be hello").ConfigureAwait(false);
                return;
            }
            var hi = CompanionCodec.Read<HelloMessage>(root, out var helloProblem);
            if (hi is null)
            {
                _o.Warn?.Invoke("companion hub: closed a connection: hello was malformed: " + helloProblem);
                return;
            }
            if (hi.Proto != CompanionProtocol.Version)
            {
                Interlocked.Increment(ref _refused);
                await TryBye(c, $"this core speaks protocol {CompanionProtocol.Version}, not {hi.Proto}; update the companion or the core so their versions match").ConfigureAwait(false);
                return;
            }
            if (!CompanionNames.IsKnown(hi.Name))
            {
                Interlocked.Increment(ref _refused);
                await TryBye(c, "unknown companion name; expected scout, forwarder or avbridge").ConfigureAwait(false);
                return;
            }

            c.Name = hi.Name;
            c.Version = (hi.Version ?? "").Length > 64 ? hi.Version![..64] : hi.Version ?? "";
            c.Pid = hi.Pid;
            c.Command = hi.Command;
            where = $"companion '{c.Name}' (pid {c.Pid})";
            if (Register(c) is { } holder)
            {
                Interlocked.Increment(ref _refused);
                string taken = $"another copy of '{c.Name}' (pid {holder}) is running and connected already, so this one (pid {c.Pid}) is not let in";
                if (_secondCopies.ShouldLog(out _)) _o.Warn?.Invoke($"companion hub: {taken}. Stop one of the two. This is said at most once an hour");
                await TryBye(c, taken, taken: true).ConfigureAwait(false);
                return;
            }
            if (Interlocked.Exchange(ref _anyConnected, 1) == 0)
            {
                try { FirstConnection?.Invoke(); }
                catch { /* a log line must never cost a companion its connection */ }
            }

            long seq, firstSeq;
            lock (_gate) { seq = _last; firstSeq = OldestLocked(); }
            SendControl(c, CompanionCodec.EncodeFrame(new WelcomeMessage
            {
                ServerVersion = _o.ServerVersion, Seq = seq, Ring = _capacity, First = firstSeq, Run = _run, RunStart = _base, PreviousRun = _previousRun
            }));
            _o.Log?.Invoke($"companion hub: {where} connected, version {c.Version}");
            writer = Task.Run(() => WriterLoop(c));

            // ---- the conversation
            while (!c.Cts.IsCancellationRequested)
            {
                using var idle = CancellationTokenSource.CreateLinkedTokenSource(c.Cts.Token);
                idle.CancelAfter(_o.IdleTimeout);
                byte[]? payload;
                try { payload = await CompanionFrames.ReadAsync(stream, idle.Token).ConfigureAwait(false); }
                catch (OperationCanceledException) when (!c.Cts.IsCancellationRequested)
                {
                    c.ByeReason = "no message for " + (int)_o.IdleTimeout.TotalSeconds + " s";
                    break;
                }
                if (payload is null) break;
                if (!CompanionCodec.TryParse(payload, out type, out root, out problem))
                {
                    _o.Warn?.Invoke($"companion hub: {where} sent a malformed message and was disconnected: {problem}");
                    c.ByeReason = "malformed message";
                    break;
                }
                try { Handle(c, type, root); }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    _o.Warn?.Invoke($"companion hub: handling '{type}' from {where} failed: {ex.GetType().Name}: {ex.Message}");
                }
            }
        }
        catch (CompanionProtocolException ex)
        {
            _o.Warn?.Invoke($"companion hub: {where} broke the framing and was disconnected: {ex.Message}");
            c.ByeReason ??= "framing error";
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException or OperationCanceledException or InvalidOperationException)
        {
            // The companion went away, or this client was ended on purpose.
        }
        catch (Exception ex)
        {
            _o.Warn?.Invoke($"companion hub: {where} ended on an error: {ex.GetType().Name}: {ex.Message}");
        }
        finally
        {
            Interlocked.Decrement(ref _connections);
            _active.TryRemove(c.Id, out _);
            EndClient(c, c.ByeReason ?? "closing");
            if (writer is not null) { try { await writer.WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false); } catch { } }
            if (c.Registered) _o.Log?.Invoke($"companion hub: {where} disconnected");
        }
    }

    /// <summary>
    /// A newer connection takes the place of the older one of the same companion. A command and the service of that companion are two:
    /// each used to put the other out, over and over until the command ended, and what either had to say then was often lost.
    /// Two copies of the companion itself did the same, and a SIEM got every event twice: while the program that holds the place still runs,
    /// a second one is turned away and the holder's process id is returned. A program that is gone holds no place, whatever its connection
    /// looks like, so the service that is started after it is let in at once; one that hangs loses it with the idle time.
    /// </summary>
    private int? Register(Client c)
    {
        Client? replaced = null;
        lock (_clientsGate)
        {
            replaced = _clients.FirstOrDefault(x => x.Registered && x.Name == c.Name && x.Command == c.Command);
            if (replaced is { Command: false, Disposed: 0 } && replaced.Pid != c.Pid && CompanionStatusFile.ProcessExists(replaced.Pid, replaced.ConnectedUtc))
                return replaced.Pid;
            var list = _clients.Where(x => x != replaced).ToList();
            c.Registered = true;
            list.Add(c);
            _clients = list.ToArray();
        }
        if (replaced is not null)
        {
            _o.Log?.Invoke($"companion hub: a new connection from '{c.Name}' replaces the old one");
            replaced.ByeReason = "replaced by a newer connection from the same companion";
            EndClient(replaced, replaced.ByeReason);
        }
        return null;
    }

    private void Unregister(Client c)
    {
        if (!_running && c.Registered && !c.Command) _departed.Add(StatusOf(c));
        lock (_clientsGate) _clients = _clients.Where(x => x != c).ToArray();
    }

    /// <summary>Ends one client at once. Safe to call twice and from any thread.</summary>
    private void EndClient(Client c, string reason)
    {
        if (Interlocked.Exchange(ref c.Disposed, 1) == 1) return;
        c.ByeReason ??= reason;
        Unregister(c);
        try { c.Cts.Cancel(); } catch { }
        try { c.Stream.Dispose(); } catch { }
    }

    private async Task TryBye(Client c, string reason, bool taken = false)
    {
        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(2));
            await CompanionFrames.WriteAsync(c.Stream, CompanionCodec.EncodeFrame(new ByeMessage { Reason = reason, Taken = taken }), cts.Token).ConfigureAwait(false);
        }
        catch { /* the other side is gone already */ }
    }

    /// <summary>Queues a bye behind what is already waiting; the client is ended once the writer has sent it.</summary>
    private void SendBye(Client c, string reason)
    {
        c.ByeReason ??= reason;
        var frame = CompanionCodec.EncodeFrame(new ByeMessage { Reason = reason });
        c.ByeFrame = frame;
        if (!SendControl(c, frame)) EndClient(c, reason);
    }

    private bool SendControl(Client c, byte[] frame)
    {
        if (c.Disposed == 1) return false;
        if (!c.Control.Writer.TryWrite(frame))
        {
            // 256 messages waiting and none read: the client is not reading at all.
            c.ByeReason = "not reading its messages";
            EndClient(c, c.ByeReason);
            return false;
        }
        c.Signal();
        return true;
    }

    // ------------------------------------------------------------------ writing to one companion

    private async Task WriterLoop(Client c)
    {
        var ct = c.Cts.Token;
        try
        {
            while (!ct.IsCancellationRequested)
            {
                bool wroteAny = false;
                while (c.Control.Reader.TryRead(out var control))
                {
                    // The core is stopping: hand over the events still waiting before saying goodbye, so the companion's
                    // last event is the core's last event and a restart gap starts where the core really stopped.
                    var send = control;
                    if (ReferenceEquals(control, c.ByeFrame) && !_running && c.Subscribed)
                    {
                        await DrainEventsBeforeBye(c).ConfigureAwait(false);
                        // Said only when it is so: the companion then knows that the numbers up to the next run were never events.
                        long last;
                        lock (_gate) last = c.Cursor > _last ? _last : 0;
                        if (last > 0) send = CompanionCodec.EncodeFrame(new ByeMessage { Reason = c.ByeReason ?? "", Last = last });
                    }
                    await WriteAsync(c, send).ConfigureAwait(false);
                    wroteAny = true;
                    if (ReferenceEquals(control, c.ByeFrame)) { EndClient(c, c.ByeReason ?? "closing"); return; }
                }

                if (c.Subscribed)
                {
                    int burst = 0;
                    while (burst++ < 64 && NextEvent(c, out var frame, out var gapFrame, out long sentSeq))
                    {
                        if (gapFrame is not null)
                        {
                            await WriteAsync(c, gapFrame).ConfigureAwait(false);
                            if (Interlocked.Read(ref c.Gaps) >= _o.MaxGapsPerClient)
                            {
                                SendBye(c, "too slow to follow the event stream");
                                break;
                            }
                        }
                        if (frame is null) continue;
                        await WriteAsync(c, frame).ConfigureAwait(false);
                        Interlocked.Increment(ref c.EventsSent);
                        Interlocked.Exchange(ref c.LastSent, sentSeq);
                        wroteAny = true;
                    }
                }

                if (wroteAny) continue;
                if (!await c.Wake.Reader.WaitToReadAsync(ct).ConfigureAwait(false)) return;
                c.Wake.Reader.TryRead(out _);
            }
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException or OperationCanceledException or InvalidOperationException) { }
        catch (Exception ex) { _o.Warn?.Invoke($"companion hub: the writer for '{c.Name}' stopped on an error: {ex.GetType().Name}: {ex.Message}"); }
        finally
        {
            if (c.ByeReason is { } reason && c.Disposed == 0) EndClient(c, reason);
        }
    }

    /// <summary>Sends the events a client has not had yet, for at most <see cref="CompanionHubOptions.StopDrain"/> (700 ms by default; the stop waits 300 ms longer for the goodbyes).</summary>
    private async Task DrainEventsBeforeBye(Client c)
    {
        var limit = Stopwatch.StartNew();
        while (limit.ElapsedMilliseconds < _o.StopDrain.TotalMilliseconds && NextEvent(c, out var frame, out var gapFrame, out long sentSeq))
        {
            if (gapFrame is not null) await WriteAsync(c, gapFrame).ConfigureAwait(false);
            if (frame is null) continue;
            await WriteAsync(c, frame).ConfigureAwait(false);
            Interlocked.Increment(ref c.EventsSent);
            Interlocked.Exchange(ref c.LastSent, sentSeq);
        }
    }

    private async Task WriteAsync(Client c, byte[] frame)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(c.Cts.Token);
        cts.CancelAfter(WriteTimeout);
        try { await CompanionFrames.WriteAsync(c.Stream, frame, cts.Token).ConfigureAwait(false); }
        catch (OperationCanceledException) when (!c.Cts.IsCancellationRequested)
        {
            c.ByeReason = "not reading";
            _o.Warn?.Invoke($"companion hub: '{c.Name}' did not read for {(int)WriteTimeout.TotalSeconds} s and was disconnected; the core was not slowed");
            EndClient(c, c.ByeReason);
            throw;
        }
    }

    /// <summary>
    /// The next event this client has not had: its frame, or, when the ring no longer holds what it still needed, the gap that says
    /// so (and the client moves on to the oldest event kept). Events the client sent itself are not sent back to it.
    /// </summary>
    private bool NextEvent(Client c, out byte[]? frame, out byte[]? gapFrame, out long seq)
    {
        frame = null; gapFrame = null; seq = 0;
        Entry? entry;
        lock (_gate)
        {
            while (true)
            {
                if (c.Cursor > _last) return false;
                long oldest = OldestLocked();
                if (c.Cursor < oldest)
                {
                    long from = c.Cursor, to = oldest - 1;
                    c.Cursor = oldest;
                    Interlocked.Add(ref c.EventsDropped, to - from + 1);
                    Interlocked.Increment(ref c.Gaps);
                    gapFrame = CompanionCodec.EncodeFrame(new GapMessage { From = from, To = to });
                    return true;                      // the event itself comes on the next call
                }
                entry = _ring[c.Cursor % _capacity];
                c.Cursor++;
                if (entry is null) continue;
                if (entry.Origin is { } origin && origin == c.Name) continue;
                break;
            }
        }
        var bytes = entry.Frame();
        if (bytes.Length - 4 > CompanionProtocol.MaxFrameBytes)
        {
            Interlocked.Increment(ref c.EventsDropped);
            return true;                              // too large to send: counted, skipped
        }
        frame = bytes;
        seq = entry.Seq;
        return true;
    }

    // ------------------------------------------------------------------ what a companion says

    private void Handle(Client c, string type, System.Text.Json.JsonElement root)
    {
        switch (type)
        {
            case CompanionMessageTypes.Ping:
                SendControl(c, CompanionCodec.EncodeFrame(new PongMessage()));
                break;
            case CompanionMessageTypes.Subscribe:
                OnSubscribe(c, root);
                break;
            case CompanionMessageTypes.IngestEvent:
                OnIngestEvent(c, root);
                break;
            case CompanionMessageTypes.IngestDetection:
                OnIngestDetection(c, root);
                break;
            case CompanionMessageTypes.Act:
                OnAct(c, root);
                break;
            case CompanionMessageTypes.Hello:
                break;                                // a second hello changes nothing
            default:
                // Said once per type and client, so a chatty or newer companion cannot fill the log.
                if (c.UnknownTypes.Count < 16 && c.UnknownTypes.Add(type.Length > 40 ? type[..40] : type))
                    _o.Log?.Invoke($"companion hub: '{c.Name}' sent a message of a type this core does not know ('{(type.Length > 40 ? type[..40] : type)}'); ignored");
                break;
        }
    }

    private void OnSubscribe(Client c, System.Text.Json.JsonElement root)
    {
        var s = CompanionCodec.Read<SubscribeMessage>(root, out var problem);
        if (s is null) { Refuse(c, CompanionMessageTypes.Subscribe, "malformed: " + problem); return; }
        GapMessage? acrossRestart = null;
        lock (_gate)
        {
            if (!s.Events) { c.Subscribed = false; return; }
            // No cursor, or one from the future (another run of the core, or a clock set back): follow from now.
            long cursor = s.SinceSeq is { } since && since <= _last ? since + 1 : _last + 1;
            // A cursor from before this run started names events this hub never held: say so once, then follow from the first.
            if (s.SinceSeq is { } older && older < _base)
            {
                acrossRestart = new GapMessage { From = older + 1, To = _base };
                cursor = _base + 1;
            }
            c.Cursor = cursor;
            c.Subscribed = true;
        }
        if (acrossRestart is not null) SendControl(c, CompanionCodec.EncodeFrame(acrossRestart));
        c.Signal();
    }

    private void OnIngestEvent(Client c, System.Text.Json.JsonElement root)
    {
        if (!TakeToken(c)) { Interlocked.Increment(ref c.IngestDropped); return; }
        var msg = CompanionCodec.Read<IngestEventMessage>(root, out var problem);
        if (msg is null) { Interlocked.Increment(ref c.Refused); Refuse(c, CompanionMessageTypes.IngestEvent, "malformed: " + problem); return; }
        if (CompanionCodec.EventSize(msg.Event) > CompanionProtocol.MaxIngestEventBytes)
        {
            Interlocked.Increment(ref c.Refused);
            Refuse(c, CompanionMessageTypes.IngestEvent, $"the event is above {CompanionProtocol.MaxIngestEventBytes} bytes");
            return;
        }
        var e = CompanionCodec.ReadEvent(msg.Event, out problem);
        if (e is null) { Interlocked.Increment(ref c.Refused); Refuse(c, CompanionMessageTypes.IngestEvent, "the event could not be read: " + problem); return; }

        // An event that says it comes from the core (or from nobody) is a forgery of the core's own voice. One without a
        // source is the normal case: the core stamps it. One that names another companion is refused as well.
        if (e.Source is { } claimed && !string.Equals(claimed, c.Name, StringComparison.Ordinal))
        {
            Interlocked.Increment(ref c.Refused);
            Refuse(c, CompanionMessageTypes.IngestEvent, claimed.Length == 0 || claimed.Equals("core", StringComparison.OrdinalIgnoreCase)
                ? "an event may not claim to come from the core" : "an event may not claim to come from another companion");
            return;
        }
        e = Tidy(e) with { Source = c.Name };

        if (Backend is not { } backend) { Interlocked.Increment(ref c.Refused); return; }
        CompanionResult r;
        try { r = backend.IngestEvent(c.Name, e); }
        catch (Exception ex) { r = CompanionResult.Fail(ex.GetType().Name); }
        if (r.Ok) Interlocked.Increment(ref c.IngestedEvents);
        else { Interlocked.Increment(ref c.Refused); Refuse(c, CompanionMessageTypes.IngestEvent, r.Message); }
    }

    /// <summary>An event read from JSON can hold nulls where the core's own never do.</summary>
    private static BruceEvent Tidy(BruceEvent e) => e with
    {
        Level = e.Level ?? "INFO", Category = e.Category ?? "system", Process = e.Process ?? "", Image = e.Image ?? "",
        Trigger = e.Trigger ?? "", Reasons = e.Reasons ?? Array.Empty<string>(), StagedArchives = e.StagedArchives ?? Array.Empty<string>(),
        Message = e.Message ?? "", IncidentId = e.IncidentId ?? "", Techniques = e.Techniques ?? Array.Empty<string>(),
        RuleIds = e.RuleIds ?? Array.Empty<string>(), CommandLine = e.CommandLine ?? "", User = e.User ?? "",
        Ancestry = e.Ancestry ?? Array.Empty<string>(), RemoteEndpoints = e.RemoteEndpoints ?? Array.Empty<string>(),
        Domains = e.Domains ?? Array.Empty<string>(), Sha256 = e.Sha256 ?? ""
    };

    private bool TakeToken(Client c)
    {
        long now = _millis();
        double perSecond = Math.Max(1, _o.IngestEventsPerSecond);
        lock (c)
        {
            double elapsed = Math.Max(0, now - c.LastRefill) / 1000.0;
            c.LastRefill = now;
            c.Tokens = Math.Min(perSecond, c.Tokens + elapsed * perSecond);
            if (c.Tokens < 1) return false;
            c.Tokens -= 1;
            return true;
        }
    }

    private void OnIngestDetection(Client c, System.Text.Json.JsonElement root)
    {
        var d = CompanionCodec.Read<IngestDetectionMessage>(root, out var problem);
        if (d is null) { Refuse(c, CompanionMessageTypes.IngestDetection, "malformed: " + problem); return; }
        string? why =
            c.Name != CompanionNames.AvBridge ? "only the antivirus bridge may report a detection"
            : !CompanionDetectionSources.All.Contains(d.Source ?? "", StringComparer.Ordinal) ? "unknown source; expected antivirus, virustotal or defender"
            : d.Pid <= 4 || d.Pid == _o.SelfPid ? "that process cannot be scored"
            : d.ProcessStartUtc is null ? "the process start time is needed, so a reused pid is not scored"
            : d.Points < 1 || d.Points > 100 ? "points must be 1 to 100"
            : string.IsNullOrWhiteSpace(d.ReasonId) || d.ReasonId.Length > 200 ? "reasonId is needed (200 characters at most)"
            : null;
        if (why is not null) { Interlocked.Increment(ref c.Refused); Refuse(c, CompanionMessageTypes.IngestDetection, why); return; }

        d = d with { Summary = (d.Summary ?? "").Length > 500 ? d.Summary![..500] : d.Summary ?? "" };
        if (Backend is not { } backend) { Refuse(c, CompanionMessageTypes.IngestDetection, "the core has no engine to score it"); return; }
        CompanionResult r;
        try { r = backend.IngestDetection(c.Name, d); }
        catch (Exception ex) { r = CompanionResult.Fail(ex.GetType().Name); }
        if (r.Ok) Interlocked.Increment(ref c.Detections);
        else { Interlocked.Increment(ref c.Refused); Refuse(c, CompanionMessageTypes.IngestDetection, r.Message, r.Again ? d : null); }
    }

    private void OnAct(Client c, System.Text.Json.JsonElement root)
    {
        var a = CompanionCodec.Read<ActMessage>(root, out var problem);
        if (a is null)
        {
            // Without an id there is nobody to answer; with one, say why.
            Refuse(c, CompanionMessageTypes.Act, "malformed: " + problem);
            return;
        }
        string id = (a.Id ?? "").Length > 64 ? a.Id![..64] : a.Id ?? "";
        void Answer(bool ok, string message) => SendControl(c, CompanionCodec.EncodeFrame(new ActResultMessage { Id = id, Ok = ok, Message = message }));

        string? why =
            c.Name != CompanionNames.Scout ? "refused: only Scout may ask the core to act"
            : id.Length == 0 ? "refused: the request has no id"
            : !CompanionActions.All.Contains(a.Action ?? "", StringComparer.Ordinal) ? "refused: unknown action '" + Clip(a.Action) + "'"
            : CompanionActions.IsAboutProcess(a.Action!) && (a.Pid <= 4 || a.Pid == _o.SelfPid)
                ? a.Pid == _o.SelfPid ? "refused: that is the core itself" : $"refused: pid {a.Pid} is never a target"
            : CompanionActions.IsAboutProcess(a.Action!) && a.ProcessStartUtc is null
                ? "refused: the start time of the process was not given, so the core cannot tell it is the same process"
            : null;
        if (why is not null) { Interlocked.Increment(ref c.Refused); Answer(false, why); return; }
        if (Backend is not { } backend) { Answer(false, "the core has no engine to act with"); return; }
        if (!c.ActSlots.Wait(0)) { Answer(false, "refused: too many actions are waiting"); return; }

        Interlocked.Increment(ref c.Acts);
        _ = Task.Run(async () =>
        {
            try
            {
                var r = await backend.ActAsync(c.Name, a with { Id = id }).ConfigureAwait(false);
                Answer(r.Ok, r.Message);
            }
            catch (Exception ex) { Answer(false, "the core could not run it: " + ex.GetType().Name); }
            finally { c.ActSlots.Release(); }
        });
    }

    private static string Clip(string? s) => s is null ? "" : s.Length > 40 ? s[..40] : s;

    private void Refuse(Client c, string forType, string reason, IngestDetectionMessage? again = null)
        => SendControl(c, CompanionCodec.EncodeFrame(new RefusedMessage { For = forType, Reason = reason.Length > 300 ? reason[..300] : reason, Again = again }));
}
