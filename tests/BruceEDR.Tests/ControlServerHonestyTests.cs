using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using BruceEDR.Api;
using BruceEDR.Companions;
using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Hosting;
using BruceEDR.Telemetry;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>The control API's listener on a free loopback port, and what the real backend answers when it cannot know.</summary>
[Collection("forwarder notice")]
public sealed class ControlServerHonestyTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "bruce-control-" + Guid.NewGuid().ToString("N"));
    public ControlServerHonestyTests() => Directory.CreateDirectory(_dir);
    public void Dispose() { ForwarderNotice.StatusReader = null; try { Directory.Delete(_dir, recursive: true); } catch { } }

    private const string Token = "0123456789abcdef0123456789abcdef";

    private sealed class Capture : IEventSink
    {
        private readonly List<BruceEvent> _events = new();
        public void Emit(BruceEvent e) { lock (_events) _events.Add(e); }
        public BruceEvent[] All() { lock (_events) return _events.ToArray(); }
        public void Dispose() { }
    }

    private static int FreePort()
    {
        var l = new TcpListener(IPAddress.Loopback, 0);
        l.Start();
        int port = ((IPEndPoint)l.LocalEndpoint).Port;
        l.Stop();
        return port;
    }

    private static ControlServer Serve(string host, int port, Logger log)
    {
        var server = new ControlServer(new ControlServerOptions { Enabled = true, Prefix = $"http://{host}:{port}/", Token = Token }, new ApiControlFakeBackend(), log);
        Assert.True(server.Start());
        return server;
    }

    private static async Task<string> Raw(int port, string request)
    {
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, port);
        var stream = client.GetStream();
        await stream.WriteAsync(Encoding.ASCII.GetBytes(request));
        using var reader = new StreamReader(stream, Encoding.ASCII);
        return await reader.ReadToEndAsync().WaitAsync(TimeSpan.FromSeconds(30));
    }

    [Fact]
    public async Task A_head_request_gets_an_answer_without_a_body_and_writes_nothing_to_the_log()
    {
        var log = new Logger();
        var events = new Capture();
        int port = FreePort();
        using var server = Serve("127.0.0.1", port, log);
        log.SetSink(events);

        foreach (string path in new[] { "/health", "/api/v1/status", "/nowhere" })
        {
            string answer = await Raw(port, $"HEAD {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
            Assert.StartsWith("HTTP/1.1 4", answer);
            Assert.EndsWith("\r\n\r\n", answer);
        }
        Assert.Contains("\r\n\r\n{", await Raw(port, $"GET /health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"));

        Assert.Empty(events.All());
    }

    [Fact]
    public async Task Localhost_listens_on_the_loopback_addresses_only()
    {
        int port = FreePort();
        using var server = Serve("localhost", port, new Logger());

        var listening = IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners().Where(e => e.Port == port).ToArray();
        Assert.NotEmpty(listening);
        Assert.All(listening, e => Assert.True(IPAddress.IsLoopback(e.Address), e.ToString()));
        Assert.StartsWith("HTTP/1.1 200", await Raw(port, $"GET /health HTTP/1.1\r\nHost: localhost:{port}\r\nConnection: close\r\n\r\n"));
    }

    [Theory]
    [InlineData("http://localhost:8787/", "http://127.0.0.1:8787/", "http://[::1]:8787/")]
    [InlineData("http://127.0.0.1:8787/", "http://127.0.0.1:8787/")]
    [InlineData("http://127.1:8787/", "http://127.0.0.1:8787/")]
    [InlineData("http://[::1]:8787/", "http://[::1]:8787/")]
    [InlineData("http://[::ffff:127.0.0.1]:8787/", "http://127.0.0.1:8787/")]
    public void Every_accepted_address_becomes_a_loopback_address(string prefix, params string[] listen)
    {
        Assert.True(ControlServer.IsLoopbackPrefix(prefix, out _));
        Assert.Equal(listen, ControlServer.ListenPrefixes(prefix));
    }

    private Composition Build(bool syslog = false)
    {
        string path = Path.Combine(_dir, "bruce.config.json");
        File.WriteAllText(path, JsonSerializer.Serialize(new
        {
            detection = new { enableRuleEngine = false },
            intel = new { enabled = false },
            response = new { mode = "monitor", useEncryptedVault = false },
            watchlist = new { enabled = false },
            telemetry = new
            {
                jsonlPath = Path.Combine(_dir, "incidents.jsonl"), auditPath = Path.Combine(_dir, "audit.log"),
                syslog = new { enabled = syslog, host = "siem.example.net", port = 514, protocol = "tcp" }
            },
        }));
        return Composition.Build(path);
    }

    [Fact]
    public async Task An_engine_that_does_not_answer_is_said_and_never_looks_like_nothing_found()
    {
        // The host is built and never started, so nobody answers: what a caller sees of a detection thread that is stuck.
        using var comp = Build();
        IControlBackend backend = new ControlBackend(comp);

        // Asked at the same time: each one waits its 10 s.
        var paths = new[] { "/api/v1/profiles", "/api/v1/profiles/4242", "/api/v1/surface", "/api/v1/attack", "/api/v1/status" };
        var answers = await Task.WhenAll(paths.Select(p => Task.Run(() => ControlServer.Route("GET", p, "", backend, allowActions: false))));
        for (int i = 0; i < 4; i++) Assert.True(answers[i].status == 500, paths[i] + " " + answers[i]);
        var (code, _, body) = answers[4];
        Assert.Equal(200, code);
        using var status = JsonDocument.Parse(body);
        Assert.False(status.RootElement.GetProperty("engineAnswering").GetBoolean());
        Assert.Equal(JsonValueKind.Null, status.RootElement.GetProperty("trackedProcesses").ValueKind);
        Assert.Equal(JsonValueKind.Null, status.RootElement.GetProperty("surfaceEndpoints").ValueKind);
    }

    [Fact]
    public void The_status_lists_a_syslog_output_the_forwarder_cannot_deliver_to()
    {
        CompanionStatusReading Reading(CompanionFreshness f, string? problem = null) => new(f, new CompanionStatus
        {
            Name = "forwarder", State = problem is null ? CompanionStates.Running : CompanionStates.Degraded, Hub = "connected", LastProblem = problem
        }, null);
        var now = Reading(CompanionFreshness.Fresh);
        ForwarderNotice.StatusReader = () => now;
        using var comp = Build(syslog: true);

        Assert.Empty(comp.SinkProblems());
        now = Reading(CompanionFreshness.Fresh, "syslog tcp siem.example.net:514 is failing");
        Assert.Contains("siem.example.net:514 is failing", Assert.Single(comp.SinkProblems()));
        now = Reading(CompanionFreshness.Stale);
        Assert.Contains("not running", Assert.Single(comp.SinkProblems()));
    }
}
