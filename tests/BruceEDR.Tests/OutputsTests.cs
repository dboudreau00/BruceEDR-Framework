using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using BruceEDR.Configuration;
using BruceEDR.Telemetry;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// Syslog over TLS (RFC 5425). Everything that sends does so to a listener these tests open on 127.0.0.1, through
/// the same factory (<see cref="OutputSinks"/>) the agent uses, so what is asserted is what is on the wire.
/// </summary>
public sealed class OutputsTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "bruce-outputs-" + Guid.NewGuid().ToString("N"));
    public OutputsTests() => Directory.CreateDirectory(_dir);
    public void Dispose() { try { Directory.Delete(_dir, recursive: true); } catch { } }

    private static readonly BruceEvent Sample = new()
    {
        Level = "WARN", Category = "detection", TimeUtc = new DateTime(2026, 3, 9, 14, 30, 5, 123, DateTimeKind.Utc),
        Pid = 4242, Process = "notepad.exe", Score = 55, Trigger = "score 55 reached the warn threshold 50", Message = "hello",
    };

    private BruceConfig Load(string json)
    {
        string path = Path.Combine(_dir, "cfg-" + Guid.NewGuid().ToString("N") + ".json");
        File.WriteAllText(path, json);
        return ConfigLoader.Load(path);
    }

    // =============================================================== config checks

    [Fact]
    public void The_Syslog_Tls_Settings_Load_Without_A_Finding()
    {
        var cfg = Load("""
        { "telemetry": {
            "syslog": { "enabled": true, "host": "siem.example.test", "port": 6514, "protocol": "TLS",
                        "tlsServerName": "siem.internal", "tlsCertificateSha256": "ab:cd:ef:01:23:45:67:89:ab:cd:ef:01:23:45:67:89:ab:cd:ef:01:23:45:67:89:ab:cd:ef:01:23:45:67:89" } } }
        """);

        Assert.Empty(cfg.Issues);
        Assert.Equal("tls", cfg.Telemetry.Syslog.Protocol);
        Assert.Equal("ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789", cfg.Telemetry.Syslog.TlsCertificateSha256);
        Assert.True(cfg.Telemetry.Syslog.TlsValidateCertificate);
    }

    [Theory]
    [InlineData("{\"telemetry\":{\"syslog\":{\"port\":70000}}}", "telemetry.syslog.port")]
    [InlineData("{\"telemetry\":{\"syslog\":{\"appName\":\"Bruce EDR\"}}}", "telemetry.syslog.appName")]
    [InlineData("{\"telemetry\":{\"syslog\":{\"tlsCertificateSha256\":\"abc123\"}}}", "not a SHA-256 fingerprint")]
    public void A_Bad_Output_Setting_Is_An_Error_That_Names_It(string json, string expected)
    {
        var cfg = Load(json);
        var issue = Assert.Single(cfg.Issues, i => i.IsError);
        Assert.Contains(expected, issue.Message);
    }

    [Fact]
    public void Turning_Tls_Validation_Off_Is_Said()
    {
        var off = Load("{\"telemetry\":{\"syslog\":{\"enabled\":true,\"protocol\":\"tls\",\"port\":6514,\"tlsValidateCertificate\":false}}}");
        Assert.Contains("any server can pose as yours", Assert.Single(off.Issues).Message);
        Assert.False(Assert.Single(off.Issues).IsError);

        var port = Load("{\"telemetry\":{\"syslog\":{\"enabled\":true,\"protocol\":\"tls\"}}}");
        Assert.Contains("6514", Assert.Single(port.Issues).Message);
    }

    [Fact]
    public void Changed_Syslog_Tls_Settings_Are_Named_As_Needing_A_Restart()
    {
        var a = new TelemetryConfig();
        var b = new TelemetryConfig();
        Assert.Empty(OutputSinks.RestartRequiredChanges(a, b));

        b.Syslog.TlsCertificateSha256 = new string('A', 64);
        Assert.Contains("telemetry.syslog.tlsCertificateSha256", OutputSinks.RestartRequiredChanges(a, b));
    }

    // =============================================================== syslog: framing

    [Fact]
    public void A_Syslog_Message_Has_The_Rfc5424_Header_And_Rfc5425_Counts_Its_Bytes()
    {
        string frame = SyslogSink.Frame(Sample, "HOST-1", "BruceEDR", _ => "payload \u00e9");

        Assert.Equal("<12>1 2026-03-09T14:30:05.123Z HOST-1 BruceEDR 4242 detection - payload \u00e9", frame);   // facility 1, severity 4

        byte[] message = Encoding.UTF8.GetBytes(frame);
        byte[] framed = SyslogSink.OctetCounted(message);
        string prefix = message.Length + " ";
        Assert.Equal(prefix, Encoding.ASCII.GetString(framed, 0, prefix.Length));   // bytes, not characters: the accent is two
        Assert.Equal(message, framed[prefix.Length..]);
        Assert.Equal(frame.Length + 1, message.Length);
    }

    // =============================================================== syslog over TLS, against a loopback TLS listener

    /// <summary>A TLS listener on 127.0.0.1 with a self-signed certificate made in memory. Reads RFC 5425 frames.</summary>
    private sealed class TlsSyslogCatcher : IDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly X509Certificate2 _certificate;
        private readonly List<string> _messages = new();
        public int Handshakes;

        public TlsSyslogCatcher()
        {
            using var key = RSA.Create(2048);
            var request = new CertificateRequest("CN=bruce-test-syslog", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            var names = new SubjectAlternativeNameBuilder();
            names.AddDnsName("bruce-test-syslog");
            request.CertificateExtensions.Add(names.Build());
            using var made = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddHours(1));
            // Schannel needs the private key in a key store, not only in memory: round-trip through a PFX.
            _certificate = new X509Certificate2(made.Export(X509ContentType.Pfx), (string?)null, X509KeyStorageFlags.UserKeySet);
            Sha256 = Convert.ToHexString(SHA256.HashData(_certificate.RawData));
            _listener.Start();
            Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
            _ = Task.Run(Loop);
        }

        public int Port { get; }
        public string Sha256 { get; }
        public string[] Messages { get { lock (_messages) return _messages.ToArray(); } }

        private async Task Loop()
        {
            while (true)
            {
                TcpClient client;
                try { client = await _listener.AcceptTcpClientAsync(); } catch { return; }
                _ = Task.Run(async () =>
                {
                    using (client)
                    {
                        try
                        {
                            using var ssl = new SslStream(client.GetStream(), false);
                            await ssl.AuthenticateAsServerAsync(_certificate, clientCertificateRequired: false, checkCertificateRevocation: false);
                            Interlocked.Increment(ref Handshakes);
                            while (true)
                            {
                                // MSG-LEN SP SYSLOG-MSG
                                var digits = new StringBuilder();
                                int b;
                                while ((b = ssl.ReadByte()) >= 0 && b != ' ') digits.Append((char)b);
                                if (b < 0) return;
                                var message = new byte[int.Parse(digits.ToString())];
                                int read = 0;
                                while (read < message.Length)
                                {
                                    int n = await ssl.ReadAsync(message.AsMemory(read));
                                    if (n == 0) return;
                                    read += n;
                                }
                                lock (_messages) _messages.Add(Encoding.UTF8.GetString(message));
                            }
                        }
                        catch { /* a refused handshake ends here, which is what some tests want */ }
                    }
                });
            }
        }

        public void Dispose()
        {
            try { _listener.Stop(); } catch { }
            _certificate.Dispose();
        }
    }

    private static SyslogSink TlsSink(TlsSyslogCatcher server, Action<SyslogConfig>? change = null)
    {
        var c = new SyslogConfig { Enabled = true, Host = "127.0.0.1", Port = server.Port, Protocol = "tls" };
        change?.Invoke(c);
        return OutputSinks.Syslog(c, EventFormatters.Resolve("native"));
    }

    [Fact]
    public void Syslog_Over_Tls_Delivers_Length_Prefixed_Messages_To_A_Pinned_Certificate()
    {
        using var server = new TlsSyslogCatcher();
        using var sink = TlsSink(server, c => c.TlsCertificateSha256 = server.Sha256);

        Assert.Null(sink.SendNow(Sample));
        Assert.Null(sink.SendNow(Sample with { Message = "second, on the same connection" }));

        Assert.True(SpinWait.SpinUntil(() => server.Messages.Length == 2, 5000), "the listener did not receive two framed messages");
        Assert.StartsWith("<12>1 2026-03-09T14:30:05.123Z ", server.Messages[0]);
        Assert.Contains(" BruceEDR 4242 detection - {", server.Messages[0]);
        Assert.Contains("second, on the same connection", server.Messages[1]);
        Assert.Equal(1, server.Handshakes);   // one connection, reused
        Assert.Equal($"syslog tls 127.0.0.1:{server.Port}", sink.Health.Name);
    }

    [Fact]
    public void Syslog_Over_Tls_Refuses_A_Certificate_This_Pc_Does_Not_Trust_By_Default()
    {
        using var server = new TlsSyslogCatcher();
        using var sink = TlsSink(server);   // defaults: validation on, no pin

        string? error = sink.SendNow(Sample);

        Assert.NotNull(error);
        Assert.Contains("refused by BruceEDR", error);
        Assert.Contains("tlsCertificateSha256", error);   // the fix is named
        Thread.Sleep(200);
        Assert.Empty(server.Messages);
    }

    [Fact]
    public void Syslog_Over_Tls_Refuses_Any_Certificate_But_The_Pinned_One_Even_With_Validation_Off()
    {
        using var server = new TlsSyslogCatcher();
        using var sink = TlsSink(server, c => { c.TlsCertificateSha256 = new string('0', 64); c.TlsValidateCertificate = false; });

        string? error = sink.SendNow(Sample);

        Assert.NotNull(error);
        Assert.Contains(server.Sha256, error);   // says which fingerprint it saw, so a deliberate change can be pinned
        Thread.Sleep(200);
        Assert.Empty(server.Messages);
    }

    [Fact]
    public void Syslog_Over_Tls_With_Validation_Off_Accepts_The_Certificate_And_Delivers()
    {
        using var server = new TlsSyslogCatcher();
        using var sink = TlsSink(server, c => c.TlsValidateCertificate = false);

        Assert.Null(sink.SendNow(Sample));
        Assert.True(SpinWait.SpinUntil(() => server.Messages.Length == 1, 5000));
    }

    [Theory]
    [InlineData(SslPolicyErrors.RemoteCertificateNameMismatch, "is not for 'siem.internal'")]
    [InlineData(SslPolicyErrors.RemoteCertificateChainErrors, "does not chain to a root this PC trusts")]
    [InlineData(SslPolicyErrors.RemoteCertificateNotAvailable, "sent no certificate")]
    public void A_Refused_Certificate_Says_Why_In_Plain_Words(SslPolicyErrors errors, string expected)
    {
        Assert.Contains(expected, SyslogSink.CertificateProblem(new SyslogTlsOptions(), new byte[] { 1 }, errors, "siem.internal"));
        Assert.Null(SyslogSink.CertificateProblem(new SyslogTlsOptions(), new byte[] { 1 }, SslPolicyErrors.None, "siem.internal"));
        Assert.Null(SyslogSink.CertificateProblem(new SyslogTlsOptions { ValidateCertificate = false }, new byte[] { 1 }, errors, "siem.internal"));
    }

    [Fact]
    public async Task Plain_Tcp_Syslog_Still_Ends_Each_Message_With_A_Newline()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try
        {
            int port = ((IPEndPoint)listener.LocalEndpoint).Port;
            using var sink = OutputSinks.Syslog(new SyslogConfig { Enabled = true, Host = "127.0.0.1", Port = port, Protocol = "tcp" }, EventFormatters.Resolve("cef"));
            var accept = listener.AcceptTcpClientAsync();
            Assert.Null(sink.SendNow(Sample));
            using var client = await accept.WaitAsync(TimeSpan.FromSeconds(5));
            client.ReceiveTimeout = 5000;
            using var reader = new StreamReader(client.GetStream(), Encoding.UTF8);
            string? line = reader.ReadLine();
            Assert.NotNull(line);
            Assert.StartsWith("<12>1 2026-03-09T14:30:05.123Z ", line);
            Assert.Contains(" - CEF:0|BruceEDR|BruceEDR|", line);
        }
        finally { listener.Stop(); }
    }


}
