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

/// <summary>Appends each event as one JSON line.</summary>
public sealed class JsonlSink : IEventSink, IHasSinkHealth
{
    private readonly object _gate = new();
    private readonly string _path;

    // True when the file ends in the middle of a line, which a crash leaves behind: the next event starts on a
    // new line, or a reader sees one unparsable line and loses that event along with the torn one.
    private bool _startOnNewLine;

    /// <exception cref="IOException">The file cannot be written to; see <see cref="CheckWritable"/>.</exception>
    public JsonlSink(string path)
    {
        _path = path;
        CheckWritable(path);
        _startOnNewLine = EndsMidLine(path);
        Health = new SinkHealth("event log " + path);
    }

    public SinkHealth Health { get; }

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
        var line = Json.Event(e);
        lock (_gate)
        {
            try
            {
                File.AppendAllText(_path, (_startOnNewLine ? Environment.NewLine : "") + line + Environment.NewLine);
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
                try { Send(e); Health.Ok(); }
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

/// <summary>How <see cref="SyslogSink"/> checks the server when the protocol is <c>tls</c>. The defaults are the strict ones.</summary>
public sealed record SyslogTlsOptions
{
    /// <summary>The certificate must chain to a trusted root and carry the server's name. Off accepts any certificate.</summary>
    public bool ValidateCertificate { get; init; } = true;
    /// <summary>The name the certificate must carry; empty uses the host connected to.</summary>
    public string ServerName { get; init; } = "";
    /// <summary>
    /// SHA-256 of the one certificate to accept, as 64 hex characters. When set it decides alone: that certificate is
    /// accepted whatever the trust store says, and every other one is refused even when validation is off.
    /// </summary>
    public string CertificateSha256 { get; init; } = "";
}

/// <summary>
/// RFC 5424 syslog over UDP, TCP (one message per line) or TLS (RFC 5425: each message is prefixed with its length
/// in bytes and a space). Only TLS is encrypted, and it checks the server's certificate unless told not to.
/// </summary>
public sealed class SyslogSink : AsyncSinkBase
{
    private static readonly TimeSpan ConnectTimeout = TimeSpan.FromSeconds(10);

    private readonly string _host;
    private readonly int _port;
    private readonly string _protocol;   // "udp" | "tcp" | "tls"
    private readonly string _appName;
    private readonly Func<BruceEvent, string> _render;
    private readonly SyslogTlsOptions _tls;
    private TcpClient? _tcpClient;
    private System.Net.Security.SslStream? _tlsStream;
    private string? _certificateProblem;   // why the last handshake's certificate was refused

    /// <param name="render">
    /// Optional payload renderer, so the same sink can ship ECS/OCSF/CEF instead of the
    /// native shape. Null keeps the historical compact-JSON payload.
    /// </param>
    /// <param name="tls">How the server is checked when <paramref name="protocol"/> is <c>tls</c>. Null is the strict default.</param>
    public SyslogSink(string host, int port, string protocol, string appName,
        Func<BruceEvent, string>? render = null, SyslogTlsOptions? tls = null)
        : base("Syslog", $"syslog {Canonical(protocol)} {host}:{port}")
    {
        _host = host;
        _port = port;
        _protocol = Canonical(protocol);
        _appName = string.IsNullOrWhiteSpace(appName) ? "BruceEDR" : appName;
        _render = render ?? Json.Event;
        _tls = tls ?? new SyslogTlsOptions();
    }

    /// <summary>udp, tcp or tls; anything else is udp, as it always was.</summary>
    private static string Canonical(string? protocol) => (protocol ?? "").Trim().ToLowerInvariant() switch
    {
        "tcp" => "tcp",
        "tls" => "tls",
        _ => "udp"
    };

    /// <summary>
    /// The syslog message for one event: <c>&lt;PRI&gt;1 TIMESTAMP HOST APP PID CATEGORY - PAYLOAD</c>. Facility 1
    /// (user); severity from the level: QUARANTINE 1 (alert), ERROR 3, WARN 4, ACTION 5 (notice), anything else 6
    /// (info). Pure, so the shipped SIEM samples are made by this same code.
    /// </summary>
    internal static string Frame(BruceEvent e, string host, string appName, Func<BruceEvent, string> render)
    {
        int severity = e.Level switch
        {
            "QUARANTINE" => 1,   // alert
            "ERROR" => 3,        // error -- agent-internal failures, not detections
            "WARN" => 4,         // warning
            "ACTION" => 5,       // notice
            _ => 6               // info
        };
        int pri = (1 * 8) + severity;  // facility 1 (user)
        string ts = e.TimeUtc.ToString("yyyy-MM-ddTHH:mm:ss.fffZ", CultureInfo.InvariantCulture);
        return $"<{pri}>1 {ts} {host} {appName} {e.Pid} {e.Category} - {render(e)}";
    }

    /// <summary>RFC 5425 section 4.3: the message length in bytes as decimal digits, one space, then the message.</summary>
    internal static byte[] OctetCounted(byte[] message)
    {
        byte[] prefix = Encoding.ASCII.GetBytes(message.Length.ToString(CultureInfo.InvariantCulture) + " ");
        var framed = new byte[prefix.Length + message.Length];
        Buffer.BlockCopy(prefix, 0, framed, 0, prefix.Length);
        Buffer.BlockCopy(message, 0, framed, prefix.Length, message.Length);
        return framed;
    }

    protected override void Send(BruceEvent e)
    {
        byte[] bytes = Encoding.UTF8.GetBytes(Frame(e, Environment.MachineName, _appName, _render));

        if (_protocol == "tls") SendTls(bytes);
        else if (_protocol == "tcp") SendTcp(bytes);
        else SendUdp(bytes);
    }

    private void SendUdp(byte[] bytes)
    {
        using var udp = new UdpClient();
        udp.Send(bytes, bytes.Length, _host, _port);
    }

    private void SendTcp(byte[] bytes)
    {
        if (_tcpClient is null || !_tcpClient.Connected)
        {
            _tcpClient?.Dispose();
            _tcpClient = new TcpClient();
            Connect(_tcpClient);
        }
        var stream = _tcpClient.GetStream();
        stream.Write(bytes, 0, bytes.Length);
        stream.WriteByte((byte)'\n');
        stream.Flush();
    }

    private void SendTls(byte[] bytes)
    {
        try
        {
            if (_tlsStream is null || _tcpClient is null || !_tcpClient.Connected) ConnectTls();
            byte[] framed = OctetCounted(bytes);
            _tlsStream!.Write(framed, 0, framed.Length);
            _tlsStream.Flush();
        }
        catch
        {
            // Whatever went wrong, the next event starts on a new connection and a new handshake.
            CloseConnection();
            throw;
        }
    }

    /// <summary>Connects, or gives up after <see cref="ConnectTimeout"/> with a reason a person can act on.</summary>
    private void Connect(TcpClient client)
    {
        try
        {
            if (!client.ConnectAsync(_host, _port).Wait(ConnectTimeout))
                throw new InvalidOperationException($"no answer from {_host}:{_port} within {ConnectTimeout.TotalSeconds:0} seconds");
        }
        catch (AggregateException ex) when (ex.InnerException is SocketException socket)
        {
            throw new InvalidOperationException($"could not connect to {_host}:{_port}: {socket.Message}");
        }
    }

    private void ConnectTls()
    {
        CloseConnection();
        var client = new TcpClient { SendTimeout = (int)ConnectTimeout.TotalMilliseconds, ReceiveTimeout = (int)ConnectTimeout.TotalMilliseconds };
        try
        {
            Connect(client);
            string expected = _tls.ServerName.Length > 0 ? _tls.ServerName : _host;
            _certificateProblem = null;
            var ssl = new System.Net.Security.SslStream(client.GetStream(), leaveInnerStreamOpen: false,
                (_, certificate, _, errors) => AcceptCertificate(certificate, errors, expected));
            try
            {
                ssl.AuthenticateAsClient(new System.Net.Security.SslClientAuthenticationOptions
                {
                    TargetHost = expected,
                    // RFC 5425 asks for TLS 1.2 at the least; nothing older is offered.
                    EnabledSslProtocols = System.Security.Authentication.SslProtocols.Tls12 | System.Security.Authentication.SslProtocols.Tls13,
                });
            }
            catch (Exception ex) when (ex is System.Security.Authentication.AuthenticationException or IOException)
            {
                ssl.Dispose();
                throw new InvalidOperationException(_certificateProblem is { } why
                    ? $"the TLS connection to {_host}:{_port} was refused by BruceEDR: {why}"
                    : $"the TLS handshake with {_host}:{_port} failed: {ex.Message}");
            }
            _tcpClient = client;
            _tlsStream = ssl;
        }
        catch
        {
            client.Dispose();
            throw;
        }
    }

    /// <summary>
    /// The certificate decision. A pinned fingerprint decides alone; otherwise the platform's own verdict stands
    /// unless validation was switched off. The reason for a refusal is kept for the error the operator reads.
    /// </summary>
    private bool AcceptCertificate(System.Security.Cryptography.X509Certificates.X509Certificate? certificate,
        System.Net.Security.SslPolicyErrors errors, string expectedName)
    {
        _certificateProblem = CertificateProblem(_tls, certificate?.GetRawCertData(), errors, expectedName);
        return _certificateProblem is null;
    }

    /// <summary>Null when the server's certificate is acceptable under <paramref name="tls"/>, else why not, in plain words.</summary>
    internal static string? CertificateProblem(SyslogTlsOptions tls, byte[]? certificate,
        System.Net.Security.SslPolicyErrors errors, string expectedName)
    {
        if (tls.CertificateSha256.Length > 0)
        {
            if (certificate is null) return "the server sent no certificate";
            string actual = Convert.ToHexString(SHA256.HashData(certificate));
            return string.Equals(actual, tls.CertificateSha256, StringComparison.OrdinalIgnoreCase) ? null
                : $"the server's certificate has the SHA-256 fingerprint {actual}, not the one in telemetry.syslog.tlsCertificateSha256";
        }
        if (!tls.ValidateCertificate || errors == System.Net.Security.SslPolicyErrors.None) return null;
        var why = new List<string>();
        if (errors.HasFlag(System.Net.Security.SslPolicyErrors.RemoteCertificateNotAvailable)) why.Add("the server sent no certificate");
        if (errors.HasFlag(System.Net.Security.SslPolicyErrors.RemoteCertificateNameMismatch))
            why.Add($"the certificate is not for '{expectedName}' (set telemetry.syslog.tlsServerName to the name it carries)");
        if (errors.HasFlag(System.Net.Security.SslPolicyErrors.RemoteCertificateChainErrors))
            why.Add("the certificate does not chain to a root this PC trusts (import the server's CA into the Local Machine " +
                    "'Trusted Root Certification Authorities' store, or pin the certificate with telemetry.syslog.tlsCertificateSha256)");
        return string.Join("; ", why);
    }

    private void CloseConnection()
    {
        try { _tlsStream?.Dispose(); } catch { }
        try { _tcpClient?.Dispose(); } catch { }
        _tlsStream = null;
        _tcpClient = null;
    }

    public override void Dispose()
    {
        base.Dispose();
        CloseConnection();
    }
}

/// <summary>
/// POSTs each event as JSON to a SIEM/webhook endpoint. Sends go through the agent's single
/// outbound client, <see cref="BruceEDR.Api.ApiClient"/>, with a policy that admits only the
/// configured host: no redirects, no other host, the same DNS and address checks as every other
/// outbound request. This sink used to own a second HttpClient that bypassed all of that.
///
/// Extra headers and one secret header can be added (<see cref="WebhookOptions"/>). The secret never comes from
/// the config file, is never part of the sink's name or of an error it reports, is only sent to the configured
/// host (redirects are not followed), and is not sent over plain http to another machine unless that was asked for.
/// </summary>
public sealed class WebhookSink : AsyncSinkBase
{
    private static readonly IReadOnlyDictionary<string, string> NoVariables = new Dictionary<string, string>();
    private static readonly TimeSpan PinFor = TimeSpan.FromMinutes(5);

    private readonly string _url;
    private readonly Uri? _uri;
    private readonly Func<BruceEvent, string> _render;
    private readonly string _contentType;
    private readonly Func<string, IPAddress[]> _resolve;
    private readonly WebhookOptions _options;
    private readonly BruceEDR.Api.ApiKeyValue[] _headers;
    private BruceEDR.Api.ApiClient? _client;   // worker thread only
    private DateTime _pinnedUntilUtc;

    public WebhookSink(string url, Func<BruceEvent, string>? render = null,
        string contentType = "application/json")
        : this(url, render, contentType, host => Dns.GetHostAddresses(host)) { }

    /// <summary>A webhook with extra headers, a secret header or a body envelope.</summary>
    public WebhookSink(string url, Func<BruceEvent, string>? render, string contentType, WebhookOptions options)
        : this(url, render, contentType, host => Dns.GetHostAddresses(host), options) { }

    /// <summary>Test seam: <paramref name="resolve"/> stands in for DNS.</summary>
    internal WebhookSink(string url, Func<BruceEvent, string>? render, string contentType, Func<string, IPAddress[]> resolve,
        WebhookOptions? options = null)
        : base("Webhook", "webhook " + Origin(url))
    {
        _url = url;
        _uri = Uri.TryCreate(url, UriKind.Absolute, out var u) && (u.Scheme == Uri.UriSchemeHttps || u.Scheme == Uri.UriSchemeHttp) ? u : null;
        _render = render ?? Json.Event;
        _contentType = contentType;
        _resolve = resolve;
        _options = options ?? new WebhookOptions();

        var headers = _options.Headers.Select(h => BruceEDR.Api.ApiKeyValue.Of(h.Key, h.Value)).ToList();
        if (_options.SecretHeader.Length > 0 && _options.SecretValue.Length > 0)
            headers.Add(BruceEDR.Api.ApiKeyValue.Of(_options.SecretHeader, _options.SecretValue));
        _headers = headers.ToArray();
    }

    /// <summary>What this sink sends beside the event, for a status line: never a header value.</summary>
    public string Describe()
    {
        var parts = new List<string>();
        if (_options.Envelope is not null) parts.Add(_options.EnvelopeName + " envelope");
        if (_options.Headers.Count > 0) parts.Add("headers " + string.Join(", ", _options.Headers.Select(h => h.Key)));
        if (_options.SecretHeader.Length > 0) parts.Add($"secret header {_options.SecretHeader} (value not shown)");
        return parts.Count == 0 ? "no extra headers" : string.Join("; ", parts);
    }

    /// <summary>
    /// Why this sink must not send at all, or null. A secret header that was asked for and could not be read stops
    /// every send: posting without it would only earn a 401, and posting something else in its place is worse.
    /// </summary>
    internal string? Refusal()
    {
        if (_options.SecretProblem is { } problem)
            return "the webhook is not sending: " + problem;
        if (_options.SecretHeader.Length > 0 && _uri is not null && _uri.Scheme == Uri.UriSchemeHttp && !_uri.IsLoopback &&
            !_options.AllowSecretOverHttp)
            return $"the webhook is not sending: the {_options.SecretHeader} header would cross the network unencrypted " +
                   $"(the URL is http://{_uri.Host}). Use an https:// URL, or set telemetry.webhook.allowSecretOverHttp to true " +
                   "if this is a lab network where that is acceptable";
        return null;
    }

    /// <summary>Removes the secret from text that is about to be logged, should a server ever echo it back.</summary>
    private string Scrub(string text)
    {
        if (_options.SecretValue.Length > 0) text = text.Replace(_options.SecretValue, "[secret]", StringComparison.Ordinal);
        if (_options.Secret.Length >= 6) text = text.Replace(_options.Secret, "[secret]", StringComparison.Ordinal);
        return text;
    }

    /// <summary>The URL's origin only: a webhook URL often carries a token in its path or query.</summary>
    private static string Origin(string url)
        => Uri.TryCreate(url, UriKind.Absolute, out var u) ? u.GetLeftPart(UriPartial.Authority) : "(not a valid URL)";

    /// <summary>
    /// Only the configured host. Its own addresses are allowed even when internal (a SIEM on the
    /// LAN is the normal case, and the admin-only config named it); they are looked up again
    /// every few minutes, so a name that later points somewhere else is refused, not followed.
    /// </summary>
    internal BruceEDR.Api.ApiSafetyPolicy Policy()
    {
        var uri = _uri ?? throw new InvalidOperationException("the webhook URL is not a valid http(s) URL");
        var allowed = new List<string> { uri.Host };
        try { allowed.AddRange(_resolve(uri.IdnHost).Select(a => a.ToString())); }
        catch { /* DNS down: the client reports the failure when it resolves for itself */ }
        return new BruceEDR.Api.ApiSafetyPolicy
        {
            AllowedHosts = allowed,
            AllowMutatingMethods = true,
            AllowInsecureHttp = uri.Scheme == Uri.UriSchemeHttp,
            MaxRequestsPerSecond = 0,
            MaxResponseBytes = 64 * 1024,
        };
    }

    /// <summary>The HTTP status of the last send that got an answer; 0 before one. For <c>--test-outputs</c>.</summary>
    public int LastStatusCode { get; private set; }

    protected override void Send(BruceEvent e)
    {
        if (Refusal() is { } refusal) throw new InvalidOperationException(refusal);
        if (_client is null || DateTime.UtcNow >= _pinnedUntilUtc)
        {
            _client = new BruceEDR.Api.ApiClient(Policy());
            _pinnedUntilUtc = DateTime.UtcNow + PinFor;
        }
        string body = _render(e);
        if (_options.Envelope is { } envelope) body = envelope(e, body);
        var request = new BruceEDR.Api.ApiRequest
        {
            Method = "POST",
            Url = _url,
            Headers = _headers,
            Body = new BruceEDR.Api.ApiBody
            {
                Kind = BruceEDR.Api.ApiBodyKind.Raw, Text = body,
                ContentType = _options.Envelope is null ? _contentType : "application/json"
            },
            TimeoutSeconds = 10,
            FollowRedirects = false,
        };
        var r = _client.SendAsync(request, NoVariables).GetAwaiter().GetResult();
        if (r.Error.Length > 0)
        {
            _pinnedUntilUtc = DateTime.MinValue;   // look the host up again before the next send
            throw new InvalidOperationException(Scrub(r.Error));
        }
        LastStatusCode = r.StatusCode;
        if (r.StatusCode is < 200 or > 299)
        {
            // The first line of what the server said is usually the whole diagnosis ("Invalid token", "Incorrect index").
            string said = Scrub(OneLine(r.BodyText, 160));
            throw new InvalidOperationException(($"HTTP {r.StatusCode} {r.ReasonPhrase}".TrimEnd() +
                                                 (said.Length > 0 ? $" (the server said: {said})" : "")));
        }
    }

    private static string OneLine(string? text, int max)
    {
        if (string.IsNullOrWhiteSpace(text)) return "";
        var sb = new StringBuilder(max);
        foreach (char c in text.Trim())
        {
            if (sb.Length >= max) { sb.Append("..."); break; }
            sb.Append(char.IsControl(c) ? ' ' : c);
        }
        return sb.ToString();
    }
}

/// <summary>
/// What a <see cref="WebhookSink"/> adds to the plain POST. Built by <see cref="OutputSinks.Webhook"/> from the
/// config; the secret is already resolved here (from a protected file or an environment variable, never from the
/// config file) or <see cref="SecretProblem"/> says why it could not be.
/// </summary>
public sealed record WebhookOptions
{
    /// <summary>Extra headers that are not secrets.</summary>
    public IReadOnlyList<KeyValuePair<string, string>> Headers { get; init; } = Array.Empty<KeyValuePair<string, string>>();
    /// <summary>Name of the header that carries the secret; empty for none.</summary>
    public string SecretHeader { get; init; } = "";
    /// <summary>Text before the secret in the header value.</summary>
    public string SecretPrefix { get; init; } = "";
    /// <summary>The secret itself. Never logged, never shown.</summary>
    public string Secret { get; init; } = "";
    /// <summary>Why the secret could not be read; when set the sink sends nothing.</summary>
    public string? SecretProblem { get; init; }
    public bool AllowSecretOverHttp { get; init; }
    /// <summary>Wraps the rendered event in another body (Splunk HEC); null sends the rendered event as it is.</summary>
    public Func<BruceEvent, string, string>? Envelope { get; init; }
    public string EnvelopeName { get; init; } = "";

    internal string SecretValue => Secret.Length == 0 ? "" : SecretPrefix + Secret;

    /// <summary>Never print the secret, not even from a debugger's ToString or a stray log line.</summary>
    public override string ToString() => $"WebhookOptions(headers {Headers.Count}, secret header {(SecretHeader.Length > 0 ? SecretHeader : "none")})";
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

    /// <param name="integrityAlert">
    /// Optional callback invoked once, during construction, if the chain fails its
    /// start-up integrity check. Kept as a parameter rather than a Logger dependency so
    /// Telemetry stays free of a back-reference to Core.
    /// </param>
    public AuditLogSink(string path, Action<string>? integrityAlert = null)
    {
        _path = path;
        _anchorPath = path + ".anchor";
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
            try
            {
                if (_tornTail) CutTornTail();
                File.AppendAllText(_path, text);
                _validLength += Encoding.UTF8.GetByteCount(text);
                _prevHash = mac;
                _seq++;
                WriteAnchor(record.Seq, mac);   // best-effort truncation anchor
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

    /// <summary>Cuts the file back to its last whole record. Caller holds <c>_gate</c>.</summary>
    private void CutTornTail()
    {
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
    /// sibling files next to <paramref name="path"/>.</summary>
    public static bool Verify(string path, out string error)
    {
        error = "";
        try
        {
            if (!File.Exists(path)) { error = "file not found"; return false; }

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

            foreach (var line in File.ReadLines(path))
            {
                if (string.IsNullOrWhiteSpace(line)) continue;
                if (tornAt is { } torn) { error = $"unparsable record at seq {torn}"; return false; }
                AuditRecord? rec;
                try { rec = JsonSerializer.Deserialize<AuditRecord>(line); }
                catch { tornAt = expectedSeq; continue; }
                if (rec is null) { tornAt = expectedSeq; continue; }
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
        if (validEnd < all.Length)
        {
            long keep = Encoding.UTF8.GetByteCount(text[..validEnd]);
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
