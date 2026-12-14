using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using BruceEDR.Configuration;
using BruceEDR.Hosting;
using BruceEDR.Security;
using BruceEDR.Telemetry;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// The 3.7.0 outputs: webhook headers, the secret header and the Splunk HEC envelope; syslog over TLS; and
/// <c>--test-outputs</c>. Everything that sends does so to a listener these tests open on 127.0.0.1, through the
/// same factory (<see cref="OutputSinks"/>) the agent uses, so what is asserted is what is on the wire.
/// </summary>
public sealed class OutputsTests : IDisposable
{
    private const string Secret = "s3cr3t-T0KEN-do-not-log-8842";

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

    // =============================================================== a loopback HTTP listener

    internal sealed class HttpCatcher : IDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly List<string> _requests = new();
        private readonly Func<string, (int Status, string Reason, string Body)> _reply;

        public HttpCatcher(Func<string, (int, string, string)>? reply = null)
        {
            _reply = reply ?? (_ => (200, "OK", "{\"text\":\"Success\",\"code\":0}"));
            _listener.Start();
            Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
            _ = Task.Run(Loop);
        }

        public int Port { get; }
        public string Url(string path = "/hook") => $"http://127.0.0.1:{Port}{path}";
        public string[] Requests { get { lock (_requests) return _requests.ToArray(); } }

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
                            var stream = client.GetStream();
                            string request = await ReadAsync(stream);
                            lock (_requests) _requests.Add(request);
                            var (status, reason, body) = _reply(request);
                            byte[] payload = Encoding.UTF8.GetBytes(body);
                            byte[] head = Encoding.ASCII.GetBytes(
                                $"HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {payload.Length}\r\nConnection: close\r\n\r\n");
                            await stream.WriteAsync(head);
                            await stream.WriteAsync(payload);
                            await stream.FlushAsync();
                        }
                        catch { /* a torn-down client is not a test failure */ }
                    }
                });
            }
        }

        private static async Task<string> ReadAsync(NetworkStream stream)
        {
            var buffer = new byte[65536];
            int total = 0;
            while (total < buffer.Length)
            {
                int n = await stream.ReadAsync(buffer.AsMemory(total));
                if (n == 0) break;
                total += n;
                string text = Encoding.UTF8.GetString(buffer, 0, total);
                int end = text.IndexOf("\r\n\r\n", StringComparison.Ordinal);
                if (end < 0) continue;
                var length = text[..end].Split("\r\n").FirstOrDefault(l => l.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase));
                int want = length is null ? 0 : int.Parse(length[15..].Trim());
                if (Encoding.UTF8.GetByteCount(text[(end + 4)..]) >= want) return text;
            }
            return Encoding.UTF8.GetString(buffer, 0, total);
        }

        public static string Body(string request) => request[(request.IndexOf("\r\n\r\n", StringComparison.Ordinal) + 4)..];
        public static string? Header(string request, string name)
            => request.Split("\r\n").FirstOrDefault(l => l.StartsWith(name + ":", StringComparison.OrdinalIgnoreCase))?[(name.Length + 1)..].Trim();

        public void Dispose() { try { _listener.Stop(); } catch { } }
    }

    private static WebhookSink Webhook(WebhookConfig c, string format = "native", Func<string, string?>? env = null, Func<string, string?>? fileRisk = null)
        => OutputSinks.Webhook(c, EventFormatters.Resolve(format), "HOST-1", fileRisk ?? (_ => null), env ?? (_ => Secret));

    // =============================================================== webhook: headers and the secret

    [Fact]
    public void The_Webhook_Sends_The_Configured_Headers_And_The_Secret_Header_With_Its_Prefix()
    {
        using var server = new HttpCatcher();
        using var sink = Webhook(new WebhookConfig
        {
            Enabled = true, Url = server.Url(),
            Headers = new[] { new WebhookHeaderConfig { Name = "X-Tenant", Value = "lab-7" } },
            SecretHeader = "Authorization", SecretPrefix = "Splunk ", SecretEnv = "BRUCE_TEST_SECRET",
        });

        Assert.Null(sink.SendNow(Sample));

        string request = Assert.Single(server.Requests);
        Assert.StartsWith("POST /hook HTTP/1.1", request);
        Assert.Equal("lab-7", HttpCatcher.Header(request, "X-Tenant"));
        Assert.Equal("Splunk " + Secret, HttpCatcher.Header(request, "Authorization"));
        Assert.Equal(200, sink.LastStatusCode);
        // The body is still the event, untouched by the headers.
        Assert.Equal("notepad.exe", JsonDocument.Parse(HttpCatcher.Body(request)).RootElement.GetProperty("Process").GetString());
    }

    [Fact]
    public void The_Secret_Is_In_No_Name_Description_Or_Error_Even_When_The_Server_Echoes_It()
    {
        using var server = new HttpCatcher(_ => (403, "Forbidden", "{\"text\":\"Invalid token: Bearer " + Secret + "\",\"code\":4}"));
        var config = new WebhookConfig { Enabled = true, Url = server.Url(), SecretHeader = "Authorization", SecretPrefix = "Bearer ", SecretEnv = "X" };
        using var sink = Webhook(config);

        string? error = sink.SendNow(Sample);

        Assert.NotNull(error);
        Assert.Contains("HTTP 403", error);
        Assert.Contains("Invalid token", error);          // what the server said is the diagnosis...
        Assert.DoesNotContain(Secret, error);             // ...but never the secret it echoed
        Assert.DoesNotContain(Secret, sink.Health.Name);
        Assert.DoesNotContain(Secret, sink.Describe());
        Assert.Contains("secret header Authorization", sink.Describe());
        Assert.DoesNotContain(Secret, new WebhookOptions { Secret = Secret, SecretHeader = "Authorization" }.ToString());
        Assert.DoesNotContain(Secret, JsonSerializer.Serialize(config));   // the config holds the variable's name, not its value
    }

    [Fact]
    public void A_Secret_That_Cannot_Be_Read_Stops_The_Webhook_Instead_Of_Sending_Without_It()
    {
        using var server = new HttpCatcher();
        using var sink = Webhook(new WebhookConfig { Enabled = true, Url = server.Url(), SecretHeader = "Authorization", SecretEnv = "NOT_SET" },
            env: _ => null);

        string? error = sink.SendNow(Sample);

        Assert.NotNull(error);
        Assert.Contains("the webhook is not sending", error);
        Assert.Contains("NOT_SET", error);
        Assert.Empty(server.Requests);

        // The queued path reports the same thing through the sink's health.
        sink.Emit(Sample);
        Assert.True(SpinWait.SpinUntil(() => sink.Health.Failing, 5000));
        Assert.Contains("NOT_SET", sink.Health.LastError);
        Assert.Empty(server.Requests);
    }

    [Fact]
    public void The_Secret_Header_Is_Not_Sent_Over_Plain_Http_To_Another_Machine_Unless_Asked()
    {
        var config = new WebhookConfig { Enabled = true, Url = "http://siem.example.test:8088/services/collector/event", SecretHeader = "Authorization", SecretEnv = "X" };
        using (var refused = OutputSinks.Webhook(config, EventFormatters.Resolve("native"), "HOST-1", _ => null, _ => Secret, _ => Array.Empty<IPAddress>()))
        {
            string? why = refused.Refusal();
            Assert.NotNull(why);
            Assert.Contains("unencrypted", why);
            Assert.Contains("allowSecretOverHttp", why);
            Assert.Equal(why, refused.SendNow(Sample));   // refused before anything touches the network
        }

        config.AllowSecretOverHttp = true;
        using var allowed = OutputSinks.Webhook(config, EventFormatters.Resolve("native"), "HOST-1", _ => null, _ => Secret, _ => Array.Empty<IPAddress>());
        Assert.Null(allowed.Refusal());

        // https was never refused.
        config.AllowSecretOverHttp = false;
        config.Url = "https://siem.example.test:8088/x";
        using var https = OutputSinks.Webhook(config, EventFormatters.Resolve("native"), "HOST-1", _ => null, _ => Secret, _ => Array.Empty<IPAddress>());
        Assert.Null(https.Refusal());
    }

    [Fact]
    public void The_Webhook_With_A_Secret_Still_Only_Reaches_The_Configured_Host()
    {
        using var sink = OutputSinks.Webhook(
            new WebhookConfig { Enabled = true, Url = "https://siem.example.test/hook", SecretHeader = "Authorization", SecretEnv = "X" },
            EventFormatters.Resolve("ecs"), "HOST-1", _ => null, _ => Secret, _ => new[] { IPAddress.Parse("10.1.2.3") });

        var policy = sink.Policy();
        Assert.Null(policy.Refuse("POST", new Uri("https://siem.example.test/hook")));
        Assert.NotNull(policy.Refuse("POST", new Uri("https://elsewhere.example.test/hook")));
        Assert.False(policy.IsAddressPermitted(IPAddress.Parse("10.9.9.9"), false));
    }

    // =============================================================== webhook: the secret file

    [Fact]
    public void The_Secret_File_Is_Read_Trimmed_And_Refused_When_It_Is_Missing_Or_Not_Private()
    {
        string path = Path.Combine(_dir, "webhook.secret");
        var config = new WebhookConfig { SecretHeader = "Authorization", SecretFile = path };

        Assert.Null(WebhookSecret.Read(config, out string? missing, _ => null));
        Assert.Contains("does not exist", missing);
        Assert.Contains("--set-webhook-secret", missing);

        File.WriteAllText(path, "\uFEFF" + Secret + "\r\n");
        Assert.Equal(Secret, WebhookSecret.Read(config, out string? none, _ => null));
        Assert.Null(none);

        Assert.Null(WebhookSecret.Read(config, out string? risky, _ => "it can be read by BUILTIN\\Users"));
        Assert.Contains("is not private", risky);
        Assert.Contains("BUILTIN\\Users", risky);
        Assert.DoesNotContain(Secret, risky);

        File.WriteAllText(path, "line one\nline two");
        Assert.Null(WebhookSecret.Read(config, out string? twoLines, _ => null));
        Assert.Contains("more than one line", twoLines);

        File.WriteAllText(path, "   \r\n");
        Assert.Null(WebhookSecret.Read(config, out string? empty, _ => null));
        Assert.Contains("is empty", empty);
    }

    [Fact]
    public void A_Secret_File_Other_Users_Can_Read_Is_Seen_As_Not_Private()
    {
        string path = Path.Combine(_dir, "protected.secret");
        SecretFiles.CreateProtected(path, Encoding.UTF8.GetBytes(Secret));
        // As created: SYSTEM, Administrators, and (for a test run that is not elevated) the creating account.
        Assert.Null(WebhookSecret.ReadRisk(path, allowCurrentUser: true));

        var info = new FileInfo(path);
        var security = info.GetAccessControl();
        security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null),
            FileSystemRights.Read, AccessControlType.Allow));
        info.SetAccessControl(security);

        string? risk = WebhookSecret.ReadRisk(path, allowCurrentUser: true);
        Assert.NotNull(risk);
        Assert.Contains("can be read by", risk);
    }

    [Fact]
    public void A_Secret_File_This_Account_May_Not_Open_Says_To_Run_Elevated()
    {
        string path = Path.Combine(_dir, "locked.secret");
        File.WriteAllText(path, Secret);
        var info = new FileInfo(path);
        var security = info.GetAccessControl();
        using var me = WindowsIdentity.GetCurrent();
        security.AddAccessRule(new FileSystemAccessRule(me.User!, FileSystemRights.ReadData, AccessControlType.Deny));
        info.SetAccessControl(security);
        try
        {
            bool judged = false;
            Assert.Null(WebhookSecret.Read(new WebhookConfig { SecretHeader = "Authorization", SecretFile = path }, out string? problem,
                _ => { judged = true; return "its permissions could not be read"; }));
            Assert.Contains("cannot be read by this account", problem);
            Assert.Contains("administrator prompt", problem);
            Assert.False(judged);   // not reported as an unsafe file
        }
        finally
        {
            security.RemoveAccessRule(new FileSystemAccessRule(me.User!, FileSystemRights.ReadData, AccessControlType.Deny));
            info.SetAccessControl(security);
        }
    }

    [Fact]
    public void No_Secret_Header_Means_No_Secret_Is_Looked_For()
    {
        bool asked = false;
        string? secret = WebhookSecret.Read(new WebhookConfig { SecretEnv = "X", SecretFile = "y" }, out string? problem,
            _ => { asked = true; return null; }, _ => { asked = true; return "v"; });
        Assert.Equal("", secret);
        Assert.Null(problem);
        Assert.False(asked);
    }

    // =============================================================== webhook: the Splunk HEC envelope

    [Theory]
    [InlineData("native", "bruceedr:native")]
    [InlineData("ecs", "bruceedr:ecs")]
    [InlineData("ocsf", "bruceedr:ocsf")]
    public void The_Splunk_Hec_Envelope_Carries_The_Event_As_An_Object_With_Its_Own_Time(string format, string sourcetype)
    {
        using var server = new HttpCatcher();
        using var sink = Webhook(new WebhookConfig
        {
            Enabled = true, Url = server.Url("/services/collector/event"), Envelope = "splunk-hec", HecIndex = "edr",
            SecretHeader = "Authorization", SecretPrefix = "Splunk ", SecretEnv = "X",
        }, format);

        Assert.Null(sink.SendNow(Sample));

        string request = Assert.Single(server.Requests);
        Assert.StartsWith("POST /services/collector/event HTTP/1.1", request);
        Assert.StartsWith("application/json", HttpCatcher.Header(request, "Content-Type"));
        using var doc = JsonDocument.Parse(HttpCatcher.Body(request));
        var root = doc.RootElement;
        long seconds = new DateTimeOffset(Sample.TimeUtc).ToUnixTimeSeconds();
        Assert.Equal(seconds + 0.123m, root.GetProperty("time").GetDecimal());   // seconds.milliseconds, as HEC documents
        Assert.Equal("HOST-1", root.GetProperty("host").GetString());
        Assert.Equal("bruceedr", root.GetProperty("source").GetString());
        Assert.Equal(sourcetype, root.GetProperty("sourcetype").GetString());
        Assert.Equal("edr", root.GetProperty("index").GetString());
        Assert.Equal(JsonValueKind.Object, root.GetProperty("event").ValueKind);
        // The event inside is what the format renders on its own.
        string alone = format == "native" ? JsonSerializer.Serialize(Sample) : EventFormatters.Resolve(format).Format(Sample);
        Assert.Equal(JsonDocument.Parse(alone).RootElement.GetRawText(), root.GetProperty("event").GetRawText());
    }

    [Fact]
    public void The_Splunk_Hec_Envelope_Carries_Cef_As_A_String_And_Leaves_Out_An_Empty_Index()
    {
        var cef = new CefFormatter("HOST-1");
        string body = SplunkHec.Wrap(Sample, cef.Format(Sample), renderedIsJson: false, "HOST-1", "bruceedr", "bruceedr:cef", "");
        using var doc = JsonDocument.Parse(body);
        Assert.Equal(JsonValueKind.String, doc.RootElement.GetProperty("event").ValueKind);
        Assert.StartsWith("CEF:0|BruceEDR|", doc.RootElement.GetProperty("event").GetString());
        Assert.False(doc.RootElement.TryGetProperty("index", out _));
    }

    [Fact]
    public void Without_An_Envelope_The_Body_Is_The_Event_Alone_And_No_Secret_Header_Is_Sent()
    {
        using var server = new HttpCatcher();
        using var sink = Webhook(new WebhookConfig { Enabled = true, Url = server.Url() }, "ecs");
        Assert.Null(sink.SendNow(Sample));
        string request = Assert.Single(server.Requests);
        using var doc = JsonDocument.Parse(HttpCatcher.Body(request));
        Assert.True(doc.RootElement.TryGetProperty("@timestamp", out _));
        Assert.False(doc.RootElement.TryGetProperty("sourcetype", out _));
        Assert.Null(HttpCatcher.Header(request, "Authorization"));
    }

    // =============================================================== config checks

    [Fact]
    public void The_New_Output_Settings_Load_Without_A_Finding()
    {
        var cfg = Load("""
        { "telemetry": {
            "syslog": { "enabled": true, "host": "siem.example.test", "port": 6514, "protocol": "TLS",
                        "tlsServerName": "siem.internal", "tlsCertificateSha256": "ab:cd:ef:01:23:45:67:89:ab:cd:ef:01:23:45:67:89:ab:cd:ef:01:23:45:67:89:ab:cd:ef:01:23:45:67:89" },
            "webhook": { "enabled": true, "url": "https://splunk.example.test:8088/services/collector/event",
                         "headers": [ { "name": "X-Tenant", "value": "lab" } ],
                         "secretHeader": "Authorization", "secretPrefix": "Splunk ", "secretFile": "C:\\ProgramData\\BruceEDR\\webhook.secret",
                         "envelope": "Splunk-HEC", "hecIndex": "edr" } } }
        """);

        Assert.Empty(cfg.Issues);
        Assert.Equal("tls", cfg.Telemetry.Syslog.Protocol);
        Assert.Equal("ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789", cfg.Telemetry.Syslog.TlsCertificateSha256);
        Assert.True(cfg.Telemetry.Syslog.TlsValidateCertificate);
        Assert.Equal(WebhookEnvelopes.SplunkHec, cfg.Telemetry.Webhook.Envelope);
        Assert.Equal("Splunk ", cfg.Telemetry.Webhook.SecretPrefix);   // the trailing space is part of the prefix
        Assert.Equal("bruceedr:native", OutputSettings.HecSourcetype(cfg.Telemetry.Webhook, "native"));
    }

    [Theory]
    [InlineData("Authorization")]
    [InlineData("X-Api-Key")]
    [InlineData("x-auth-token")]
    [InlineData("Cookie")]
    public void A_Credential_Written_As_A_Plain_Header_Is_Refused_And_Not_Sent(string name)
    {
        var cfg = Load("{\"telemetry\":{\"webhook\":{\"headers\":[{\"name\":\"" + name + "\",\"value\":\"" + Secret + "\"},{\"name\":\"X-Tenant\",\"value\":\"lab\"}]}}}");

        var issue = Assert.Single(cfg.Issues);
        Assert.True(issue.IsError);
        Assert.Contains("looks like a credential", issue.Message);
        Assert.Contains("secretHeader", issue.Message);
        Assert.DoesNotContain(Secret, issue.Message);
        Assert.Equal("X-Tenant", Assert.Single(cfg.Telemetry.Webhook.Headers).Name);
    }

    [Theory]
    [InlineData("{\"telemetry\":{\"webhook\":{\"headers\":[{\"name\":\"Host\",\"value\":\"x\"}]}}}", "the HTTP client sets itself")]
    [InlineData("{\"telemetry\":{\"webhook\":{\"headers\":[{\"name\":\"X Bad\",\"value\":\"x\"}]}}}", "not a valid header name")]
    [InlineData("{\"telemetry\":{\"webhook\":{\"headers\":[{\"name\":\"X-A\",\"value\":\"a\\r\\nX-B: b\"}]}}}", "control character")]
    [InlineData("{\"telemetry\":{\"webhook\":{\"secretHeader\":\"Content-Length\",\"secretEnv\":\"X\"}}}", "not a header that can carry a secret")]
    [InlineData("{\"telemetry\":{\"webhook\":{\"secretHeader\":\"Authorization\",\"secretEnv\":\"hunter2 = x\"}}}", "not the name of an environment variable")]
    [InlineData("{\"telemetry\":{\"webhook\":{\"envelope\":\"splunk\"}}}", "telemetry.webhook.envelope")]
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
    public void A_Secret_Pasted_Where_The_Variable_Name_Goes_Is_Never_Echoed()
    {
        // Somebody will paste the secret where the variable's name goes. The finding must not repeat it into the log.
        var cfg = Load("{\"telemetry\":{\"webhook\":{\"secretHeader\":\"Authorization\",\"secretEnv\":\"Splunk " + Secret + "\"}}}");
        Assert.NotEmpty(cfg.Issues);
        Assert.All(cfg.Issues, i => Assert.DoesNotContain(Secret, i.Message));
        Assert.Equal("", cfg.Telemetry.Webhook.SecretEnv);
    }

    [Fact]
    public void Turning_Tls_Validation_Off_Or_Leaving_The_Secret_Without_A_Source_Is_Said()
    {
        var off = Load("{\"telemetry\":{\"syslog\":{\"enabled\":true,\"protocol\":\"tls\",\"port\":6514,\"tlsValidateCertificate\":false}}}");
        Assert.Contains("any server can pose as yours", Assert.Single(off.Issues).Message);
        Assert.False(Assert.Single(off.Issues).IsError);

        var noSource = Load("{\"telemetry\":{\"webhook\":{\"secretHeader\":\"Authorization\"}}}");
        Assert.Contains("sends nothing until one does", Assert.Single(noSource.Issues).Message);

        var port = Load("{\"telemetry\":{\"syslog\":{\"enabled\":true,\"protocol\":\"tls\"}}}");
        Assert.Contains("6514", Assert.Single(port.Issues).Message);
    }

    [Fact]
    public void Changed_Output_Settings_Are_Named_As_Needing_A_Restart()
    {
        var a = new TelemetryConfig();
        var b = new TelemetryConfig();
        Assert.Empty(OutputSinks.RestartRequiredChanges(a, b));

        b.Syslog.TlsCertificateSha256 = new string('A', 64);
        b.Webhook.Headers = new[] { new WebhookHeaderConfig { Name = "X-Tenant", Value = "lab" } };
        b.Webhook.SecretHeader = "Authorization";
        b.Webhook.Envelope = WebhookEnvelopes.SplunkHec;
        var changed = OutputSinks.RestartRequiredChanges(a, b);
        Assert.Contains("telemetry.syslog.tlsCertificateSha256", changed);
        Assert.Contains("telemetry.webhook.headers", changed);
        Assert.Contains("telemetry.webhook.secretHeader", changed);
        Assert.Contains("telemetry.webhook.envelope", changed);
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

    // =============================================================== --test-outputs

    private string WriteConfig(object telemetry)
    {
        string path = Path.Combine(_dir, "bruce.config.json");
        File.WriteAllText(path, JsonSerializer.Serialize(new { telemetry }));
        return path;
    }

    private static (int Code, string Text) RunTest(string config, Func<string, string?>? trust = null)
    {
        var output = new StringWriter();
        int code = OutputsCommandLine.Test(config, output, trust ?? (_ => null));
        return (code, output.ToString());
    }

    [Fact]
    public void Test_Outputs_Sends_Nothing_When_No_Off_Box_Output_Is_On_And_Says_So()
    {
        string jsonl = Path.Combine(_dir, "incidents.jsonl");
        File.WriteAllText(jsonl, "{\"Level\":\"INFO\"}" + Environment.NewLine);
        string audit = Path.Combine(_dir, "audit.log");
        string config = WriteConfig(new { jsonlPath = jsonl, auditPath = audit });

        var (code, text) = RunTest(config);

        Assert.Equal(0, code);
        Assert.Contains("[ OK ] event log: " + jsonl, text);
        Assert.Contains("[SKIP] audit log: " + audit, text);
        Assert.Contains("[ OFF] syslog", text);
        Assert.Contains("[ OFF] webhook", text);
        Assert.Contains("nothing left this PC", text);
        // The local files are not written to by a test: the incident history and the audit chain stay as they were.
        Assert.Equal("{\"Level\":\"INFO\"}" + Environment.NewLine, File.ReadAllText(jsonl));
        Assert.False(File.Exists(audit));
    }

    [Fact]
    public void Test_Outputs_Sends_One_Marked_Event_To_The_Enabled_Webhook_Only_And_Says_Where()
    {
        using var server = new HttpCatcher();
        string config = WriteConfig(new
        {
            jsonlPath = Path.Combine(_dir, "incidents.jsonl"), auditPath = Path.Combine(_dir, "audit.log"), format = "ecs",
            syslog = new { enabled = false, host = "127.0.0.1", port = 1 },
            webhook = new { enabled = true, url = server.Url("/in?token=URLTOKEN") },
        });

        var (code, text) = RunTest(config);

        Assert.Equal(0, code);
        string request = Assert.Single(server.Requests);
        using var doc = JsonDocument.Parse(HttpCatcher.Body(request));
        string message = doc.RootElement.GetProperty("message").GetString()!;
        Assert.StartsWith("TEST EVENT bruce-output-test-", message);
        Assert.Contains("not a detection", message);
        Assert.Equal("event", doc.RootElement.GetProperty("event").GetProperty("kind").GetString());   // not an alert
        string marker = doc.RootElement.GetProperty("labels").GetProperty("incident_id").GetString()!;

        Assert.Contains($"[ OK ] webhook: http://127.0.0.1:{server.Port}", text);
        Assert.Contains("payload format ecs", text);
        Assert.Contains("HTTP 200", text);
        Assert.Contains(marker, text);                 // the marker to search the SIEM for
        Assert.DoesNotContain("URLTOKEN", text);       // a token in the URL is not printed
        Assert.Contains("[ OFF] syslog", text);
        Assert.Contains("every output that is switched on passed", text);
    }

    [Fact]
    public void Test_Outputs_Reports_A_Refusing_Receiver_With_What_To_Check_And_A_Failing_Exit_Code()
    {
        using var server = new HttpCatcher(_ => (403, "Forbidden", "{\"text\":\"Invalid token\",\"code\":4}"));
        Environment.SetEnvironmentVariable("BRUCE_OUTPUTS_TEST_SECRET", Secret);
        try
        {
            string config = WriteConfig(new
            {
                jsonlPath = Path.Combine(_dir, "incidents.jsonl"), auditPath = Path.Combine(_dir, "audit.log"),
                webhook = new
                {
                    enabled = true, url = server.Url("/services/collector/event"), envelope = "splunk-hec",
                    secretHeader = "Authorization", secretPrefix = "Splunk ", secretEnv = "BRUCE_OUTPUTS_TEST_SECRET",
                },
            });

            var (code, text) = RunTest(config);

            Assert.Equal(1, code);
            Assert.Equal("Splunk " + Secret, HttpCatcher.Header(Assert.Single(server.Requests), "Authorization"));
            Assert.Contains("[FAIL] webhook", text);
            Assert.Contains("HTTP 403", text);
            Assert.Contains("Invalid token", text);
            Assert.Contains("What to check: The server refused the credentials", text);
            Assert.Contains("1 output(s) FAILED", text);
            Assert.DoesNotContain(Secret, text);
        }
        finally { Environment.SetEnvironmentVariable("BRUCE_OUTPUTS_TEST_SECRET", null); }
    }

    [Fact]
    public void Test_Outputs_Reports_A_Syslog_Server_That_Is_Not_There()
    {
        var probe = new TcpListener(IPAddress.Loopback, 0);
        probe.Start();
        int closedPort = ((IPEndPoint)probe.LocalEndpoint).Port;
        probe.Stop();
        string config = WriteConfig(new
        {
            jsonlPath = Path.Combine(_dir, "incidents.jsonl"), auditPath = Path.Combine(_dir, "audit.log"),
            syslog = new { enabled = true, host = "127.0.0.1", port = closedPort, protocol = "tcp" },
        });

        var (code, text) = RunTest(config);

        Assert.Equal(1, code);
        Assert.Contains($"[FAIL] syslog: tcp 127.0.0.1:{closedPort}", text);
        Assert.Contains("What to check: Nothing accepted the connection", text);
    }

    [Fact]
    public void Test_Outputs_Sends_Nothing_On_A_Config_A_Standard_User_Could_Change()
    {
        using var server = new HttpCatcher();
        string config = WriteConfig(new { webhook = new { enabled = true, url = server.Url() } });

        var (code, text) = RunTest(config, _ => "config is not admin-only: it can be changed by BUILTIN\\Users");

        Assert.Equal(2, code);
        Assert.StartsWith("Nothing was sent:", text);
        Assert.Contains("icacls", text);
        Assert.Empty(server.Requests);
    }

    [Fact]
    public void Test_Outputs_Says_Plainly_That_A_Broken_Config_Was_Not_Used()
    {
        string config = Path.Combine(_dir, "bruce.config.json");
        File.WriteAllText(config, "{ \"telemetry\": { ");

        var (code, text) = RunTest(config);

        Assert.Equal(2, code);
        Assert.StartsWith("Nothing was sent:", text);
        Assert.Contains("could not be parsed", text);
        Assert.DoesNotContain("   at ", text);   // no stack trace
    }

    [Theory]
    [InlineData("--test-outputs", LaunchMode.TestOutputs)]
    [InlineData("--set-webhook-secret", LaunchMode.SetWebhookSecret)]
    public void The_Output_Commands_Are_Known_To_The_Command_Line_And_Never_Start_The_Agent(string flag, LaunchMode expected)
    {
        Assert.Equal(expected, LaunchModes.Resolve(new[] { flag }, runningAsService: false));
        Assert.Equal(expected, LaunchModes.Resolve(new[] { "--config", "c.json", flag, "--no-pause" }, runningAsService: false));
        // With --console it is the command that runs, not the live agent.
        Assert.Equal(expected, LaunchModes.Resolve(new[] { "--console", flag }, runningAsService: false));
        Assert.Equal(LaunchMode.Invalid, LaunchModes.Resolve(new[] { flag, "--install" }, runningAsService: false));
    }

    [Fact]
    public void The_Test_Event_Is_Marked_As_A_Test_In_Every_Format()
    {
        var e = OutputTest.NewEvent("bruce-output-test-abcd1234", new DateTime(2026, 3, 9, 14, 30, 5, DateTimeKind.Utc));
        Assert.Equal("INFO", e.Level);
        foreach (var name in EventFormatters.Names)
        {
            string line = EventFormatters.Resolve(name).Format(e);
            Assert.Contains("bruce-output-test-abcd1234", line);
            Assert.Contains("output test", line, StringComparison.OrdinalIgnoreCase);
        }
    }
}
