using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using BruceEDR.Telemetry;
using Xunit;
using static BruceEDR.Tests.CompanionTestKit;

namespace BruceEDR.Tests;

/// <summary>What becomes of an event when its destination is away, slow, or closes the connection. Loopback servers and made-up sinks only.</summary>
public sealed class ForwarderDeliveryTests
{
    private static BruceEvent Event(int n) => new() { Level = "WARN", Message = $"event number {n} here" };

    /// <summary>A destination a test switches: away (not reached), answering no, or working.</summary>
    private sealed class Switched : AsyncSinkBase
    {
        public volatile string Mode = "away";
        public readonly List<string> Got = new();
        public int Tries;
        public ManualResetEventSlim? Hold;
        public Switched() : base("test destination") { RetryFirst = RetryMax = TimeSpan.FromMilliseconds(5); }
        protected override void Send(BruceEvent e)
        {
            Interlocked.Increment(ref Tries);
            Hold?.Wait(TimeSpan.FromSeconds(60));
            if (Mode == "away") throw new DestinationNotReachedException("nobody there");
            if (Mode == "no") throw new InvalidOperationException("HTTP 400");
            lock (Got) Got.Add(e.Message);
        }
        public string[] All() { lock (Got) return Got.ToArray(); }
    }

    [Fact]
    public async Task An_event_that_reached_nobody_waits_at_the_head_and_goes_out_in_order_once()
    {
        using var sink = new Switched();
        var changes = new List<string?>();
        sink.Health.Changed = (_, error) => { lock (changes) changes.Add(error); };
        for (int i = 1; i <= 3; i++) sink.Emit(Event(i));

        Assert.True(await WaitAsync(() => Volatile.Read(ref sink.Tries) >= 5, 30000));
        Assert.Equal(3, sink.Pending);
        Assert.Equal(0, sink.Errors);
        Assert.Contains("3 event(s) waiting, 0 event(s) lost", sink.Health.Problem);

        sink.Mode = "works";
        Assert.True(await WaitAsync(() => sink.Sent == 3 && !sink.Health.Failing, 30000));
        Assert.Equal(new[] { "event number 1 here", "event number 2 here", "event number 3 here" }, sink.All());
        lock (changes) Assert.Equal(new[] { "nobody there", null }, changes);   // said once, however often it was tried
    }

    [Fact]
    public async Task An_answer_is_final_and_the_next_event_goes_out()
    {
        using var sink = new Switched { Mode = "no" };
        sink.Emit(Event(1));
        Assert.True(await WaitAsync(() => sink.Errors == 1 && sink.Pending == 0, 30000));
        sink.Mode = "works";
        sink.Emit(Event(2));
        Assert.True(await WaitAsync(() => sink.Sent == 1, 30000));
        Assert.Equal(new[] { "event number 2 here" }, sink.All());
    }

    [Fact]
    public async Task A_full_queue_drops_the_oldest_and_counts_them()
    {
        using var sink = new Switched();
        for (int i = 1; i <= AsyncSinkBase.Capacity + 10; i++) sink.Emit(Event(i));
        Assert.Equal(AsyncSinkBase.Capacity, sink.Pending);
        Assert.Equal(10, sink.Dropped);

        sink.Mode = "works";
        Assert.True(await WaitAsync(() => sink.Sent == AsyncSinkBase.Capacity, 60000));
        Assert.Equal($"event number {AsyncSinkBase.Capacity + 10} here", sink.All()[^1]);
        Assert.True(await WaitAsync(() => !sink.Health.Failing, 30000));
    }

    [Fact]
    public async Task A_burst_waits_for_a_destination_that_works_and_loses_nothing()
    {
        using var sink = new Switched { Mode = "works", Hold = new ManualResetEventSlim(false) };
        const int total = AsyncSinkBase.Capacity + 1500;
        var burst = Task.Run(() => { for (int i = 1; i <= total; i++) sink.Emit(Event(i), TimeSpan.FromMinutes(1)); });
        Assert.True(await WaitAsync(() => sink.Pending == AsyncSinkBase.Capacity, 60000));
        sink.Hold.Set();
        await burst.WaitAsync(TimeSpan.FromMinutes(1));

        Assert.True(await WaitAsync(() => sink.Sent == total, 60000));
        Assert.Equal(0, sink.Dropped);
    }

    [Fact]
    public async Task A_destination_that_is_too_slow_is_said_to_fail_once_and_to_work_once()
    {
        using var sink = new Switched { Mode = "works", Hold = new ManualResetEventSlim(false) };
        var changes = new List<string?>();
        sink.Health.Changed = (_, error) => { lock (changes) changes.Add(error); };
        for (int i = 1; i <= AsyncSinkBase.Capacity + 1; i++) sink.Emit(Event(i));
        sink.Hold.Set();
        // The queue goes on overflowing while events are being taken.
        for (int i = 0; i < 3000; i++) sink.Emit(Event(i));

        Assert.True(await WaitAsync(() => sink.Pending == 0 && !sink.Health.Failing, 60000));
        lock (changes)
        {
            Assert.Null(changes[^1]);
            Assert.InRange(changes.Count, 2, 4);      // it used to be two lines for every event taken
        }
    }

    [Fact]
    public async Task A_stop_keeps_its_time_limit_and_names_what_waits()
    {
        var sink = new Switched();
        for (int i = 1; i <= 3; i++) sink.Emit(Event(i));
        Assert.True(await WaitAsync(() => sink.Health.Failing, 30000));

        await Task.Run(sink.Dispose).WaitAsync(TimeSpan.FromSeconds(30));

        Assert.Contains("3 unconfirmed event(s)", sink.ShutdownWarning);
    }

    [Fact]
    public async Task What_waits_goes_to_the_sink_that_takes_over()
    {
        using var old = new Switched();
        for (int i = 1; i <= 3; i++) old.Emit(Event(i));
        using var next = new Switched { Mode = "works" };
        // The one being tried at this moment stays; asked again, it goes too.
        Assert.True(await WaitAsync(() => { old.HandOver(next); return old.Pending == 0; }, 30000));
        Assert.True(await WaitAsync(() => next.Sent == 3, 30000));
        old.Mode = "works";
    }

    /// <summary>A syslog server that takes one message on each connection and then closes it, as an idle timeout does.</summary>
    private sealed class ClosingServer : IDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly X509Certificate2? _certificate;
        public readonly List<int> Got = new();
        public int Port { get; }

        public ClosingServer(bool tls)
        {
            if (tls)
            {
                using var key = RSA.Create(2048);
                var request = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                using var made = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddHours(1));
                _certificate = new X509Certificate2(made.Export(X509ContentType.Pfx));
            }
            _listener.Start();
            Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
            _ = Task.Run(Loop);
        }

        private async Task Loop()
        {
            while (true)
            {
                TcpClient client;
                try { client = await _listener.AcceptTcpClientAsync(); } catch { return; }
                using (client)
                {
                    try
                    {
                        Stream stream = client.GetStream();
                        if (_certificate is not null)
                        {
                            var ssl = new SslStream(stream, false);
                            await ssl.AuthenticateAsServerAsync(_certificate);
                            stream = ssl;
                        }
                        var text = new StringBuilder();
                        var buffer = new byte[4096];
                        while (true)
                        {
                            int n = await stream.ReadAsync(buffer);
                            if (n == 0) break;
                            text.Append(Encoding.UTF8.GetString(buffer, 0, n));
                            if (Regex.Match(text.ToString(), @"event number (\d+) here") is not { Success: true } m) continue;
                            lock (Got) Got.Add(int.Parse(m.Groups[1].Value));
                            break;
                        }
                    }
                    catch { /* the next connection counts */ }
                }
            }
        }

        public int[] All() { lock (Got) return Got.ToArray(); }
        public void Dispose() { try { _listener.Stop(); } catch { } _certificate?.Dispose(); }
    }

    [Theory]
    [InlineData("tcp")]
    [InlineData("tls")]
    public async Task A_connection_the_server_closed_costs_no_event(string protocol)
    {
        using var server = new ClosingServer(protocol == "tls");
        using var sink = new SyslogSink("127.0.0.1", server.Port, protocol, "BruceEDR", null, new SyslogTlsOptions { ValidateCertificate = false });

        for (int i = 1; i <= 8; i++)
        {
            sink.Emit(Event(i));
            int sent = i;
            Assert.True(await WaitAsync(() => server.All().Contains(sent) && !sink.ConnectionOpen, 30000), $"{protocol}: event {i} did not arrive; got {string.Join(",", server.All())}");
        }
        Assert.Equal(Enumerable.Range(1, 8), server.All());
        Assert.Equal(0, sink.Errors);
    }

    [Fact]
    public async Task A_syslog_server_that_was_away_gets_every_event_when_it_is_back()
    {
        int port;
        using (var probe = new ClosingServer(tls: false)) port = probe.Port;
        using var sink = new SyslogSink("127.0.0.1", port, "tcp", "BruceEDR") { RetryFirst = TimeSpan.FromMilliseconds(20), RetryMax = TimeSpan.FromMilliseconds(100) };
        for (int i = 1; i <= 3; i++) sink.Emit(Event(i));
        Assert.True(await WaitAsync(() => sink.Health.Failing, 30000));

        var lines = new List<string>();
        var back = new TcpListener(IPAddress.Loopback, port);
        back.Start();
        try
        {
            using var client = await back.AcceptTcpClientAsync().WaitAsync(TimeSpan.FromSeconds(30));
            using var reader = new StreamReader(client.GetStream());
            while (lines.Count < 3) lines.Add(await reader.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(30)) ?? throw new IOException("closed early"));
        }
        finally { back.Stop(); }
        for (int i = 1; i <= 3; i++) Assert.Contains($"event number {i} here", lines[i - 1]);
        Assert.True(await WaitAsync(() => sink.Sent == 3, 30000));
        Assert.Equal(0, sink.Errors);
    }
}
