using System.Buffers.Binary;
using System.Text;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Session;
using BruceEDR.Core;

namespace BruceEDR.Monitoring;

/// <summary>
/// Surfaces script and macro bodies that the Antimalware Scan Interface handed to a
/// registered scanner, via the <c>Microsoft-Antimalware-Scan-Interface</c> provider.
/// This is the only place a user-mode agent gets to see PowerShell, VBA, JScript and
/// WMI content AFTER the caller has de-obfuscated it, which is exactly what makes it
/// worth the extra session.
///
/// This is a manifest (user-mode) provider, so like <c>DnsMonitor</c> it needs its own
/// user-mode session; a kernel session cannot host it.
///
/// What this monitor genuinely cannot do -- read this before trusting its silence:
/// <list type="bullet">
/// <item><description>The provider only emits while an AMSI provider is REGISTERED and
/// scanning. With Defender disabled, or with third-party AV that never registers an
/// AMSI provider, this monitor produces nothing at all.</description></item>
/// <item><description>In-process AMSI bypasses -- patching <c>AmsiScanBuffer</c>,
/// corrupting the context, forcing an initialisation failure -- suppress the event
/// before ETW ever sees it. Content that never reaches AMSI cannot be observed
/// here.</description></item>
/// <item><description>Content is TRUNCATED by the provider itself: large buffers are
/// clipped to 32,768 bytes before they are written to the trace, so <c>ScriptText</c> is
/// a prefix (16,384 characters of a PowerShell script), not the whole script.
/// <see cref="MonitorSupport.TruncateScript"/> holds the same limit for 8-bit text, to
/// bound our own memory.</description></item>
/// <item><description>The buffer may be UTF-16 or UTF-8 depending on the caller, and the
/// event does not say which. A mis-detected encoding produces mojibake rather than an
/// error.</description></item>
/// <item><description>PID is the SCANNING process. For an Office macro that is
/// <c>winword.exe</c>, not the child the macro later spawns.</description></item>
/// </list>
/// </summary>
public sealed class AmsiMonitor : IDisposable, IMonitorHealth
{
    private const string SessionName = "BruceEDR-Amsi";

    /// <summary>Microsoft-Antimalware-Scan-Interface.</summary>
    private static readonly Guid AmsiProvider = new("2A576B87-09A7-520E-C21A-4942F0271D67");

    /// <summary>
    /// Upper bound on the script body carried on a signal. AMSI can present multi-
    /// megabyte buffers and the agent keeps signals alive per process, so an unbounded
    /// copy is a memory-pressure denial of service against the agent itself. It is what the
    /// provider's own limit of 32,768 bytes holds in UTF-16, so nothing PowerShell sends is lost here.
    /// </summary>
    internal const int MaxScriptChars = 16 * 1024;

    /// <summary>The one event of this provider, AmsiScanBuffer, and the only one whose layout is read by hand.</summary>
    private const int ScanEventId = 1101;

    /// <summary>
    /// The same script is often scanned several times in a row (once per AMSI stage,
    /// once per re-entry). Suppressing an identical body per process for a few seconds
    /// stops one paste from scoring three times.
    /// </summary>
    private static readonly TimeSpan DedupeWindow = TimeSpan.FromSeconds(5);

    private readonly Action<Signal> _emit;
    private readonly Logger _log;
    private readonly SignalDeduplicator _dedupe;
    private TraceEventSession? _session;
    private Thread? _pump;
    private volatile bool _disposed;
    private readonly EtwPump _pumpState;

    public MonitorHealth Health => _pumpState.Health;

    /// <param name="emit">Sink for produced signals. Called on the ETW pump thread.</param>
    /// <param name="log">Diagnostics.</param>
    /// <param name="clock">Time source for duplicate suppression; defaults to the wall clock.</param>
    public AmsiMonitor(Action<Signal> emit, Logger log, IClock? clock = null)
    {
        _emit = emit;
        _log = log;
        _dedupe = new SignalDeduplicator(clock ?? SystemClock.Instance, DedupeWindow);
        _pumpState = new EtwPump($"AMSI event session '{SessionName}'", log);
    }

    /// <summary>
    /// Starts a user-mode session bound to the AMSI provider. Throws only when the
    /// session cannot be created, so the host can run without script visibility.
    /// Note that a successful start does NOT mean events will arrive -- see the class
    /// remarks about AMSI providers having to be registered.
    /// </summary>
    public void Start()
    {
        if (TraceEventSession.IsElevated() != true)
            throw new UnauthorizedAccessException("AMSI ETW requires Administrator");

        EtwSessionSupport.ClearStaleSession(SessionName, _log);

        TraceEventSession? session = null;
        try
        {
            session = new TraceEventSession(SessionName) { StopOnDispose = true };
            session.EnableProvider(AmsiProvider, TraceEventLevel.Verbose);
            session.Source.Dynamic.All += data => Guard(() => OnEvent(data));

            _session = session;
            _pump = new Thread(PumpEvents) { IsBackground = true, Name = "BruceEDR-ETW-Amsi" };
            _pump.Start();
        }
        catch
        {
            try { session?.Dispose(); } catch { }
            throw;   // let the host continue without AMSI telemetry
        }
    }

    internal void OnEvent(TraceEvent data)
    {
        if (data.ProviderGuid != AmsiProvider) return;

        string appName, contentName;
        string? script;
        if ((int)data.ID == ScanEventId)
        {
            if (!TryReadScan(data.EventData(), data.PointerSize, out appName, out contentName, out byte[] content)) return;
            script = DecodeContent(content, appName);
        }
        else
        {
            // Never a field whose name merely contains "content": that one is the script's file name.
            appName = EtwSessionSupport.GetString(data, "appname", "AppName", "app") ?? "";
            contentName = EtwSessionSupport.GetString(data, "contentname", "ContentName") ?? "";
            object? value = EtwSessionSupport.Payload(data, "content", "Content", "buffer", "Buffer");
            script = value as string ?? DecodeContent(value as byte[], appName);
        }

        // Without a body there is nothing to score. The event still tells us a scan
        // happened, but a bodyless ScriptContent signal would only add noise.
        if (string.IsNullOrWhiteSpace(script)) return;

        if (appName.StartsWith("PowerShell", StringComparison.OrdinalIgnoreCase) && MonitorSupport.IsLiteralTable(script)) return;

        string body = MonitorSupport.TruncateScript(script, MaxScriptChars);
        bool obfuscated = MonitorSupport.LooksObfuscatedOpening(body);

        // Keyed on the body, not the whole event: the same script re-scanned under a
        // different content name is still the same script.
        if (!_dedupe.ShouldEmit($"{data.ProcessID}|{body.GetHashCode(StringComparison.Ordinal)}|{body.Length}")) return;

        var detail = new StringBuilder("amsi");
        if (appName.Length > 0) detail.Append(";app=").Append(appName);
        if (contentName.Length > 0) detail.Append(";content=").Append(contentName);
        if (obfuscated) detail.Append(";obfuscated");

        _emit(new Signal
        {
            Kind = SignalKind.ScriptContent,
            Pid = data.ProcessID,
            ProcessName = data.ProcessName ?? "",
            ScriptText = body,
            Detail = detail.ToString(),
            TimestampUtc = data.TimeStamp.ToUniversalTime()
        });
    }

    /// <summary>
    /// Reads the scan event from its raw bytes. The event library stops at the content, because the field right in front of it is
    /// the original size and not the content's own length, so by name neither the content nor anything after it exists. Versions 0
    /// and 1 of the event are the same up to there: session (a pointer), scan status (a byte), scan result, application name and
    /// content name (both UTF-16 with a closing zero), content size, original size, content. Any process can write events for this
    /// provider, so no length in the record is believed: a record that does not hold what it says is refused.
    /// </summary>
    internal static bool TryReadScan(ReadOnlySpan<byte> record, int pointerSize, out string appName, out string contentName, out byte[] content)
    {
        appName = contentName = "";
        content = Array.Empty<byte>();

        int at = pointerSize + 1 + 4;
        if (!TryReadText(record, ref at, out appName) || !TryReadText(record, ref at, out contentName)) return false;
        if (record.Length - at < 8) return false;
        uint size = BinaryPrimitives.ReadUInt32LittleEndian(record[at..]);
        at += 8;
        if (size > (uint)(record.Length - at)) return false;
        content = record.Slice(at, (int)size).ToArray();
        return true;
    }

    private static bool TryReadText(ReadOnlySpan<byte> record, ref int at, out string text)
    {
        for (int i = at; i + 1 < record.Length; i += 2)
        {
            if (record[i] != 0 || record[i + 1] != 0) continue;
            text = Encoding.Unicode.GetString(record[at..i]);
            at = i + 2;
            return true;
        }
        text = "";
        return false;
    }

    /// <summary>
    /// The text of a scan buffer, or null when it holds none. The event does not say how the text is encoded. PowerShell always
    /// hands over UTF-16. For any other program one zero in an odd place decides: UTF-16 text of any alphabet has one at its first
    /// space, digit or line end, and UTF-8 text never does. A program file is no script: .NET scans every assembly loaded from
    /// memory and other products scan files, and read as text those look obfuscated. A wrong guess yields unreadable text, never
    /// an exception.
    /// </summary>
    internal static string? DecodeContent(byte[]? bytes, string appName)
    {
        if (bytes is null || bytes.Length == 0) return null;

        // Asked first, so that a script cannot pass for a program file by starting with the one character that reads "MZ" in UTF-16.
        if (appName.StartsWith("PowerShell", StringComparison.OrdinalIgnoreCase)) return Utf16(bytes);
        if (bytes.Length >= 2 && bytes[0] == (byte)'M' && bytes[1] == (byte)'Z') return null;

        int limit = Math.Min(bytes.Length, 512);
        for (int i = 1; i < limit; i += 2)
            if (bytes[i] == 0) return Utf16(bytes);
        return Encoding.UTF8.GetString(bytes);
    }

    private static string Utf16(byte[] bytes) => Encoding.Unicode.GetString(bytes, 0, bytes.Length & ~1);

    // A pump that returns while the monitor is live was stopped from outside: restart it (EtwPump).
    private void PumpEvents()
        => _pumpState.Run(() => _session?.Source.Process(), () => _disposed, Restart);

    public void CheckLostEvents() => _pumpState.CheckLost(() => _session?.EventsLost, () => _session is null ? null : EtwSessionSupport.BuffersLost(SessionName));

    private void Restart()
    {
        var old = _session;
        _session = null;
        try { old?.Dispose(); } catch { }
        Start();
        if (_disposed) Dispose();
    }

    private readonly EventClock _eventClock = new();

    private void Guard(Action action)
    {
        try
        {
            EtwSessionSupport.KeepInStep(_eventClock, _session);
            action();
        }
        catch (Exception ex) { _log.Error("AMSI ETW event handler", ex); }
    }

    public void Dispose()
    {
        _disposed = true;
        try { _session?.Dispose(); } catch { }
        _session = null;
    }
}
