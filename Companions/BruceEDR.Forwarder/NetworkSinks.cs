using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

namespace BruceEDR.Telemetry;

// The two network sinks of the SIEM outputs. They lived in the core's Telemetry.cs until 3.9; the Forwarder companion
// (BruceEDR.Forwarder.exe) now builds and runs them, and the core builds neither. AsyncSinkBase, the bounded queue they share,
// stays in the core because the core's own sink group reports on it.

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
    private Stream? _stream;             // the connection's: the socket's own, or TLS over it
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
        return $"<{pri}>1 {ts} {CleanToken(host)} {CleanToken(appName)} {e.Pid} {CleanToken(e.Category)} - {CleanPayload(render(e))}";
    }

    private static string CleanToken(string? s)
    {
        if (string.IsNullOrEmpty(s)) return "-";
        var sb = new StringBuilder(s.Length);
        foreach (char c in s)
        {
            if (c is '\r' or '\n' || char.IsWhiteSpace(c)) sb.Append('_');
            else if (!char.IsControl(c)) sb.Append(c);
        }
        return sb.Length == 0 ? "-" : sb.ToString();
    }

    private static string CleanPayload(string? s)
    {
        if (string.IsNullOrEmpty(s)) return "";
        var sb = new StringBuilder(s.Length);
        foreach (char c in s)
        {
            if (c is '\r' or '\n') sb.Append(' ');
            else if (!char.IsControl(c) || c == '\t') sb.Append(c);
        }
        return sb.ToString();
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

        if (_protocol == "tls") SendOnConnection(OctetCounted(bytes), ConnectTls);
        else if (_protocol == "tcp") SendOnConnection(bytes.Append((byte)'\n').ToArray(), ConnectTcp);
        else SendUdp(bytes);
    }

    private void SendUdp(byte[] bytes)
    {
        using var udp = new UdpClient();
        try { udp.Send(bytes, bytes.Length, _host, _port); }
        // Too large for one datagram is about this event, and would be so again.
        catch (SocketException ex) when (ex.SocketErrorCode != SocketError.MessageSize)
        {
            throw new DestinationNotReachedException($"could not send to {_host}:{_port}: {ex.Message}");
        }
    }

    /// <summary>
    /// Writes one message on the connection that is open, or on a new one. A server that closed the connection in a quiet time is noticed
    /// before the write, because the write itself succeeds and the message is gone; a connection that breaks under the write gets the
    /// message sent once more on a new one.
    /// </summary>
    private void SendOnConnection(byte[] message, Action connect)
    {
        for (bool again = true; ; again = false)
        {
            bool used = _stream is not null;
            if (used && ServerClosed()) { CloseConnection(); used = false; }
            try
            {
                if (_stream is null)
                {
                    CloseConnection();
                    connect();
                    ReadAhead();
                }
                _stream!.Write(message, 0, message.Length);
                _stream.Flush();
                return;
            }
            catch (Exception ex)
            {
                // Whatever went wrong, the next message starts on a new connection and a new handshake.
                CloseConnection();
                if (used && again) continue;
                if (ex is IOException or SocketException) throw new DestinationNotReachedException($"the connection to {_host}:{_port} broke: {ex.Message}");
                throw;
            }
        }
    }

    // A syslog server sends nothing, so a read that ends means it closed the connection. One read is always waiting.
    private readonly byte[] _answer = new byte[256];
    private Task<int>? _reading;

    /// <summary>For tests: true while a connection is open and the server has not closed it.</summary>
    internal bool ConnectionOpen => _reading is { IsCompleted: false };

    private void ReadAhead() => _reading = _stream!.ReadAsync(_answer, 0, _answer.Length);

    private bool ServerClosed()
    {
        while (_reading is { IsCompleted: true } done)
        {
            if (!done.IsCompletedSuccessfully || done.Result == 0) return true;
            try { ReadAhead(); } catch { return true; }
        }
        return false;
    }

    private static TcpClient NewClient()
    {
        var client = new TcpClient { SendTimeout = (int)ConnectTimeout.TotalMilliseconds, ReceiveTimeout = (int)ConnectTimeout.TotalMilliseconds };
        // For a link that dies without a word: Windows asks after a minute of quiet, and the waiting read then ends.
        client.Client.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.KeepAlive, true);
        client.Client.SetSocketOption(SocketOptionLevel.Tcp, SocketOptionName.TcpKeepAliveTime, 60);
        client.Client.SetSocketOption(SocketOptionLevel.Tcp, SocketOptionName.TcpKeepAliveInterval, 10);
        return client;
    }

    private void ConnectTcp()
    {
        var client = NewClient();
        try
        {
            Connect(client);
            _stream = client.GetStream();
            _tcpClient = client;
        }
        catch
        {
            client.Dispose();
            throw;
        }
    }

    /// <summary>Connects, or gives up after <see cref="ConnectTimeout"/> with a reason a person can act on.</summary>
    private void Connect(TcpClient client)
    {
        try
        {
            if (!client.ConnectAsync(_host, _port).Wait(ConnectTimeout))
                throw new DestinationNotReachedException($"no answer from {_host}:{_port} within {ConnectTimeout.TotalSeconds:0} seconds");
        }
        catch (AggregateException ex) when (ex.InnerException is SocketException socket)
        {
            throw new DestinationNotReachedException($"could not connect to {_host}:{_port}: {socket.Message}");
        }
    }

    private void ConnectTls()
    {
        var client = NewClient();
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
                // No connection was made and the event was not sent, so it waits: a certificate can be put right.
                throw new DestinationNotReachedException(_certificateProblem is { } why
                    ? $"the TLS connection to {_host}:{_port} was refused by BruceEDR: {why}"
                    : $"the TLS handshake with {_host}:{_port} failed: {ex.Message}");
            }
            _tcpClient = client;
            _stream = ssl;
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
        try { _stream?.Dispose(); } catch { }
        try { _tcpClient?.Dispose(); } catch { }
        // The read that waited ends with an error nobody needs.
        _reading?.ContinueWith(t => _ = t.Exception, TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously);
        _stream = null;
        _tcpClient = null;
        _reading = null;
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

    private readonly string _url;            // without the login an address may carry
    private readonly string _loginHeader = "";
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
        _uri = Uri.TryCreate(url, UriKind.Absolute, out var u) && (u.Scheme == Uri.UriSchemeHttps || u.Scheme == Uri.UriSchemeHttp) ? u : null;
        _render = render ?? Json.Event;
        _contentType = contentType;
        _resolve = resolve;
        _options = options ?? new WebhookOptions();

        var headers = _options.Headers.Select(h => BruceEDR.Api.ApiKeyValue.Of(h.Key, h.Value)).ToList();
        if (_options.SecretHeader.Length > 0 && _options.SecretValue.Length > 0)
            headers.Add(BruceEDR.Api.ApiKeyValue.Of(_options.SecretHeader, _options.SecretValue));
        // A login written in the address: the HTTP client leaves it out, so it goes as the header it stands for, and the address without it.
        // A header the config names itself wins. Over plain http to another machine it follows the rule of the secret header.
        _url = url;
        if (_uri is { UserInfo.Length: > 0 })
        {
            _url = _uri.GetComponents(UriComponents.HttpRequestUrl, UriFormat.UriEscaped);
            string login = Uri.UnescapeDataString(_uri.UserInfo);
            if (!headers.Any(h => string.Equals(h.Name, "Authorization", StringComparison.OrdinalIgnoreCase)) && !_options.SecretHeader.Equals("Authorization", StringComparison.OrdinalIgnoreCase) &&
                (_uri.Scheme == Uri.UriSchemeHttps || _uri.IsLoopback || _options.AllowSecretOverHttp))
                headers.Add(BruceEDR.Api.ApiKeyValue.Of("Authorization", _loginHeader = "Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes(login.Contains(':') ? login : login + ":"))));
        }
        _headers = headers.ToArray();
    }

    /// <summary>True when the secret could not be read, so the sink sends nothing: it is worth making again at the next look at the config.</summary>
    internal bool LacksSecret => _options.SecretProblem is not null;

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

    /// <summary>Removes the secret from text that is about to be logged, should a server ever echo it back, and every login and key an address in it carries.</summary>
    private string Scrub(string text)
    {
        if (_uri is { UserInfo.Length: > 0 })
        {
            string written = _uri.UserInfo[(_uri.UserInfo.IndexOf(':') + 1)..], password = Uri.UnescapeDataString(written);
            if (_loginHeader.Length > 0) text = text.Replace(_loginHeader["Basic ".Length..], "[secret]", StringComparison.Ordinal);
            if (password.Length >= 4) text = text.Replace(password, "[secret]", StringComparison.Ordinal).Replace(written, "[secret]", StringComparison.Ordinal);
        }
        text = BruceEDR.Api.ApiReports.RedactUrlsIn(text);
        if (_options.SecretValue.Length > 0) text = text.Replace(_options.SecretValue, "[secret]", StringComparison.Ordinal);
        if (_options.Secret.Length >= 6) text = text.Replace(_options.Secret, "[secret]", StringComparison.Ordinal);
        return text;
    }

    /// <summary>The URL's origin only, without a login: a webhook URL often carries a token in its path or query, or a password before the host.</summary>
    private static string Origin(string url)
        => Uri.TryCreate(url, UriKind.Absolute, out var u) ? u.GetComponents(UriComponents.SchemeAndServer, UriFormat.UriEscaped) : "(not a valid URL)";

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
            throw r.NoAnswer ? new DestinationNotReachedException(Scrub(r.Error)) : new InvalidOperationException(Scrub(r.Error));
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
