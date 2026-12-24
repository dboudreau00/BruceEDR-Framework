using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using BruceEDR.Companions;
using BruceEDR.Security;
using BruceEDR.Telemetry;
using Xunit;
using static BruceEDR.Tests.CompanionTestKit;

namespace BruceEDR.Tests;

/// <summary>The hub over a real local pipe with a random name (never the product's pipe), with a fake engine behind it.</summary>
public sealed class CompanionHubTests
{
    private static readonly SecurityIdentifier LocalSystem = new(WellKnownSidType.LocalSystemSid, null);
    private static readonly SecurityIdentifier Administrators = new(WellKnownSidType.BuiltinAdministratorsSid, null);
    private static readonly SecurityIdentifier Network = new(WellKnownSidType.NetworkSid, null);

    // ------------------------------------------------------------------ the pipe's access list

    [Fact]
    public void The_pipe_is_for_system_and_administrators_only_and_denies_the_network()
    {
        var security = CompanionPipe.BuildSecurity(includeCreator: false);
        var rules = security.GetAccessRules(true, false, typeof(SecurityIdentifier)).Cast<PipeAccessRule>().ToList();

        var allowed = rules.Where(r => r.AccessControlType == AccessControlType.Allow).Select(r => r.IdentityReference.Value).OrderBy(s => s).ToList();
        Assert.Equal(new[] { Administrators.Value, LocalSystem.Value }.OrderBy(s => s), allowed);
        Assert.All(rules.Where(r => r.AccessControlType == AccessControlType.Allow), r => Assert.Equal(PipeAccessRights.FullControl, r.PipeAccessRights));
        var denied = rules.Where(r => r.AccessControlType == AccessControlType.Deny).ToList();
        Assert.Single(denied);
        Assert.Equal(Network.Value, denied[0].IdentityReference.Value);
        Assert.True(security.AreAccessRulesProtected, "the list must not inherit anything");
        // Windows reads a list in order: the deny comes first.
        Assert.Equal(AccessControlType.Deny, rules[0].AccessControlType);
    }

    [Fact]
    public void The_list_is_on_the_pipe_before_the_first_client_and_grants_nobody_else()
    {
        using var hub = NewHub();

        var live = hub.ListenerSecurity();
        Assert.NotNull(live);
        var rules = live!.GetAccessRules(true, false, typeof(SecurityIdentifier)).Cast<PipeAccessRule>().ToList();

        // Whatever process runs the test, the only accounts that may be allowed are SYSTEM, Administrators and (for a non-elevated test run) the test's own account.
        string? me = null;
        try { me = WindowsIdentity.GetCurrent().User?.Value; } catch { }
        var allowed = rules.Where(r => r.AccessControlType == AccessControlType.Allow).Select(r => r.IdentityReference.Value).ToList();
        Assert.Contains(LocalSystem.Value, allowed);
        Assert.Contains(Administrators.Value, allowed);
        Assert.All(allowed, s => Assert.True(s == LocalSystem.Value || s == Administrators.Value || s == me, $"{s} may open the pipe"));
        Assert.Contains(rules, r => r.AccessControlType == AccessControlType.Deny && r.IdentityReference.Value == Network.Value);
        foreach (var everyone in new[] { WellKnownSidType.WorldSid, WellKnownSidType.AuthenticatedUserSid, WellKnownSidType.BuiltinUsersSid, WellKnownSidType.AnonymousSid })
            Assert.DoesNotContain(rules, r => r.AccessControlType == AccessControlType.Allow && r.IdentityReference.Value == new SecurityIdentifier(everyone, null).Value);
    }

    [Fact]
    public void A_pipe_name_that_another_program_made_first_is_refused_not_joined()
    {
        string name = RandomPipe();
        using var squatter = new NamedPipeServerStream(name, PipeDirection.InOut, 4, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);

        var hub = new CompanionHub(new CompanionHubOptions { PipeName = name });
        try
        {
            Assert.False(hub.Start());
            Assert.False(hub.Listening);
            Assert.Contains("already in use", hub.Problem);
        }
        finally { hub.Dispose(); }
    }

    // ------------------------------------------------------------------ hello and welcome

    [Fact]
    public async Task Hello_is_answered_with_welcome_that_says_where_the_stream_is()
    {
        using var hub = NewHub(tune: b => { b.FirstSeq = 5000; b.EventBuffer = 1000; });
        hub.Emit(Event("one"));
        using var c = await RawClient.HelloAsync(hub.PipeName, "forwarder");

        var m = await c.ReadAsync();
        Assert.Equal("welcome", m!.Value.Type);
        Assert.Equal(1, m.Value.Root.GetProperty("proto").GetInt32());
        Assert.Equal("test", m.Value.Root.GetProperty("serverVersion").GetString());
        Assert.Equal(5001, m.Value.Root.GetProperty("seq").GetInt64());
        Assert.Equal(1000, m.Value.Root.GetProperty("ring").GetInt32());
        Assert.Equal(5001, m.Value.Root.GetProperty("first").GetInt64());
        Assert.True(await WaitAsync(() => hub.Status().Clients.Count == 1));
        var status = hub.Status();
        Assert.True(status.Listening);
        Assert.Equal("forwarder", status.Clients[0].Name);
        Assert.Equal("9.9.9", status.Clients[0].Version);
    }

    [Fact]
    public async Task A_protocol_version_the_core_does_not_speak_gets_a_bye_that_says_so_and_nothing_else()
    {
        using var hub = NewHub();
        using var c = await RawClient.HelloAsync(hub.PipeName, "scout", proto: 2);

        var m = await c.ReadAsync();
        Assert.Equal("bye", m!.Value.Type);
        string reason = m.Value.Root.GetProperty("reason").GetString()!;
        Assert.Contains("protocol 1", reason);
        Assert.Contains("not 2", reason);
        Assert.True(await c.ClosedAsync());
        Assert.Empty(hub.Status().Clients);
    }

    [Fact]
    public async Task A_first_message_that_is_not_hello_and_an_unknown_name_are_refused()
    {
        using var hub = NewHub();
        using (var c = await RawClient.ConnectAsync(hub.PipeName))
        {
            await c.SendAsync(new PingMessage());
            var m = await c.ReadAsync();
            Assert.Equal("bye", m!.Value.Type);
            Assert.True(await c.ClosedAsync());
        }
        using (var c = await RawClient.HelloAsync(hub.PipeName, "mallory"))
        {
            var m = await c.ReadAsync();
            Assert.Equal("bye", m!.Value.Type);
            Assert.Contains("scout, forwarder or avbridge", m.Value.Root.GetProperty("reason").GetString());
            Assert.True(await c.ClosedAsync());
        }
    }

    [Fact]
    public async Task A_connection_that_never_says_hello_is_closed()
    {
        using var hub = NewHub(tune: b => b.HelloTimeout = TimeSpan.FromMilliseconds(300));
        using var c = await RawClient.ConnectAsync(hub.PipeName);
        Assert.True(await c.ClosedAsync(4000));
    }

    [Fact]
    public async Task More_than_eight_companions_at_once_are_refused()
    {
        using var hub = NewHub(tune: b => b.MaxClients = 2);
        using var a = await RawClient.HelloAsync(hub.PipeName, "scout");
        using var b = await RawClient.HelloAsync(hub.PipeName, "forwarder");
        Assert.Equal("welcome", (await a.ReadAsync())!.Value.Type);
        Assert.Equal("welcome", (await b.ReadAsync())!.Value.Type);

        using var third = await RawClient.ConnectAsync(hub.PipeName);   // no greeting: the hub answers, and hangs up, without one
        var m = await third.ReadAsync();
        Assert.Equal("bye", m!.Value.Type);
        Assert.Contains("too many", m.Value.Root.GetProperty("reason").GetString());
        Assert.Equal(2, hub.Status().Clients.Count);
        Assert.Equal(8, new CompanionHubOptions().MaxClients);
    }

    [Fact]
    public async Task A_new_connection_from_the_same_companion_replaces_the_old_one()
    {
        using var hub = NewHub();
        using var first = await RawClient.HelloAsync(hub.PipeName, "scout");
        Assert.Equal("welcome", (await first.ReadAsync())!.Value.Type);
        using var second = await RawClient.HelloAsync(hub.PipeName, "scout");
        Assert.Equal("welcome", (await second.ReadAsync())!.Value.Type);

        Assert.True(await first.ClosedAsync());
        Assert.Single(hub.Status().Clients);
    }

    [Fact]
    public async Task A_second_copy_is_told_so_and_leaves_the_running_one_alone_but_a_dead_one_holds_no_place()
    {
        using var hub = NewHub();
        using var running = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("ping.exe", "-n 300 127.0.0.1")
        { CreateNoWindow = true, UseShellExecute = false, RedirectStandardOutput = true })!;
        try
        {
            using var first = await RawClient.ConnectAsync(hub.PipeName);
            await first.SendAsync(new HelloMessage { Name = "forwarder", Version = "9.9.9", Pid = running.Id });
            Assert.Equal("welcome", (await first.ReadAsync(30000))!.Value.Type);

            using var second = await RawClient.HelloAsync(hub.PipeName, "forwarder");
            var answer = (await second.ReadAsync(30000))!.Value;
            Assert.Equal("bye", answer.Type);
            Assert.Contains($"pid {running.Id}", answer.Root.GetProperty("reason").GetString());
            Assert.True(await second.ClosedAsync(30000));
            Assert.Equal(running.Id, Assert.Single(hub.Status().Clients).Pid);
            await first.SendAsync(new PingMessage());
            Assert.NotNull(await first.ReadUntilAsync("pong", 30000));

            // The program is gone and its end of the pipe is not closed yet: the one the service manager starts next is let in.
            running.Kill();
            Assert.True(running.WaitForExit(30000));
            using var next = await RawClient.HelloAsync(hub.PipeName, "forwarder");
            Assert.Equal("welcome", (await next.ReadAsync(30000))!.Value.Type);
            Assert.Equal(Environment.ProcessId, Assert.Single(hub.Status().Clients).Pid);
        }
        finally { try { running.Kill(); } catch { } }
    }

    [Fact]
    public async Task A_command_beside_the_service_leaves_it_connected_and_both_are_heard()
    {
        var backend = new FakeBackend();
        using var hub = NewHub(backend);
        using var service = await RawClient.HelloAsync(hub.PipeName, "avbridge");
        await service.ReadUntilAsync("welcome");
        using var command = await RawClient.HelloAsync(hub.PipeName, "avbridge", command: true);
        await command.ReadUntilAsync("welcome");

        // The request goes to the service, though the command connected last.
        Assert.True(hub.Dispatch("avbridge", new RequestMessage { Id = "q1", Kind = "scan", Pid = 77 }));
        Assert.Equal("q1", (await service.ReadUntilAsync("request"))!.Value.GetProperty("id").GetString());
        await command.SendAsync(new IngestEventMessage { Event = JsonDocument.Parse("{\"Message\":\"the file was uploaded\"}").RootElement });
        Assert.True(await WaitAsync(() => backend.Events.Count == 1));
        Assert.Single(hub.Status().Clients);                    // the status lists the companion, not the command

        // A second command takes the first one's place, not the service's.
        using var another = await RawClient.HelloAsync(hub.PipeName, "avbridge", command: true);
        await another.ReadUntilAsync("welcome");
        Assert.True(await command.ClosedAsync());
        Assert.True(hub.IsConnected("avbridge"));
        Assert.True(hub.Dispatch("avbridge", new RequestMessage { Id = "q2", Kind = "scan", Pid = 78 }));
        Assert.Equal("q2", (await service.ReadUntilAsync("request"))!.Value.GetProperty("id").GetString());
    }

    [Fact]
    public async Task A_command_alone_is_not_the_companion()
    {
        using var hub = NewHub();
        using var command = await RawClient.HelloAsync(hub.PipeName, "avbridge", command: true);
        await command.ReadUntilAsync("welcome");
        Assert.False(hub.IsConnected("avbridge"));
        Assert.False(hub.Dispatch("avbridge", new RequestMessage { Id = "q1", Kind = "scan", Pid = 77 }));
    }

    // ------------------------------------------------------------------ the event stream

    [Fact]
    public async Task Events_arrive_in_order_with_numbers_that_only_go_up()
    {
        using var hub = NewHub();
        using var c = await RawClient.HelloAsync(hub.PipeName, "forwarder");
        await c.ReadUntilAsync("welcome");
        await c.SendAsync(new SubscribeMessage());
        Assert.True(await WaitAsync(() => hub.Status().Clients.Count == 1 && hub.Status().Clients[0].Subscribed));

        for (int i = 0; i < 100; i++) hub.Emit(Event("n" + i));
        var seqs = await c.ReadEventsAsync(100);

        Assert.Equal(Enumerable.Range(1001, 100).Select(i => (long)i), seqs);
    }

    [Fact]
    public async Task Without_since_a_client_follows_from_now_and_with_since_it_gets_what_it_missed()
    {
        using var hub = NewHub();
        for (int i = 0; i < 10; i++) hub.Emit(Event("old" + i));            // numbers 1001 to 1010

        using var fromNow = await RawClient.HelloAsync(hub.PipeName, "forwarder");
        await fromNow.ReadUntilAsync("welcome");
        await fromNow.SendAsync(new SubscribeMessage());
        using var resumed = await RawClient.HelloAsync(hub.PipeName, "avbridge");
        await resumed.ReadUntilAsync("welcome");
        await resumed.SendAsync(new SubscribeMessage { SinceSeq = 1005 });
        Assert.True(await WaitAsync(() => hub.Status().Clients.Count == 2 && hub.Status().Clients.All(x => x.Subscribed)));

        hub.Emit(Event("new"));                                              // 1011

        Assert.Equal(new long[] { 1006, 1007, 1008, 1009, 1010, 1011 }, await resumed.ReadEventsAsync(6));
        Assert.Equal(new long[] { 1011 }, await fromNow.ReadEventsAsync(1));
    }

    [Fact]
    public async Task What_the_ring_no_longer_holds_is_announced_as_a_gap_before_the_events_that_follow()
    {
        using var hub = NewHub(tune: b => b.EventBuffer = 16);               // the smallest ring
        for (int i = 0; i < 40; i++) hub.Emit(Event("e" + i));               // 1001 to 1040; the ring holds 1025 to 1040

        using var c = await RawClient.HelloAsync(hub.PipeName, "forwarder");
        await c.ReadUntilAsync("welcome");
        await c.SendAsync(new SubscribeMessage { SinceSeq = 1000 });

        var gaps = new List<(long From, long To)>();
        var seqs = await c.ReadEventsAsync(16, gaps);

        Assert.Equal(new[] { (1001L, 1024L) }, gaps);
        Assert.Equal(Enumerable.Range(1025, 16).Select(i => (long)i), seqs);
        Assert.Equal(24, hub.Status().Clients[0].EventsDropped);
    }

    [Fact]
    public async Task A_number_from_before_this_run_of_the_core_is_announced_as_a_gap_and_the_stream_starts_at_the_first_event()
    {
        using var hub = NewHub(tune: b => b.FirstSeq = 5000);
        hub.Emit(Event("a"));
        using var c = await RawClient.HelloAsync(hub.PipeName, "forwarder");
        await c.ReadUntilAsync("welcome");
        await c.SendAsync(new SubscribeMessage { SinceSeq = 120 });

        var gaps = new List<(long From, long To)>();
        var seqs = await c.ReadEventsAsync(1, gaps);

        Assert.Equal(new[] { (121L, 5000L) }, gaps);
        Assert.Equal(new long[] { 5001 }, seqs);
    }

    [Fact]
    public void Numbers_keep_rising_when_the_hub_is_made_again_without_a_fixed_start()
    {
        var a = new CompanionHub(new CompanionHubOptions { PipeName = RandomPipe() });
        long first = a.Status().Seq;
        Thread.Sleep(5);
        var b = new CompanionHub(new CompanionHubOptions { PipeName = RandomPipe() });
        Assert.True(b.Status().Seq > first);
    }

    [Fact]
    public async Task A_client_that_does_not_read_loses_events_and_then_the_connection_and_the_core_is_never_slowed()
    {
        using var hub = NewHub(tune: b => { b.EventBuffer = 1000; b.WriteTimeout = TimeSpan.FromMilliseconds(600); });
        using var slow = await RawClient.HelloAsync(hub.PipeName, "forwarder");
        await slow.ReadUntilAsync("welcome");
        await slow.SendAsync(new SubscribeMessage());
        Assert.True(await WaitAsync(() => hub.Status().Clients.Count == 1 && hub.Status().Clients[0].Subscribed));
        // From here on the slow client reads nothing.

        string big = new('x', 2000);
        var sw = System.Diagnostics.Stopwatch.StartNew();
        for (int i = 0; i < 30_000; i++) hub.Emit(Event(big));
        sw.Stop();

        // Emit is a lock, an allocation and a signal: never a wait for a reader. (A generous bound for a loaded test machine.)
        Assert.True(sw.ElapsedMilliseconds < 5000, $"30,000 events took {sw.ElapsedMilliseconds} ms to emit");
        Assert.True(await WaitAsync(() => hub.Status().Clients.Count == 0, 8000), "the client that never reads was not disconnected");

        // Another companion is served as before.
        using var other = await RawClient.HelloAsync(hub.PipeName, "scout");
        Assert.Equal("welcome", (await other.ReadAsync())!.Value.Type);
        await other.SendAsync(new PingMessage());
        Assert.NotNull(await other.ReadUntilAsync("pong"));
    }

    [Fact]
    public async Task A_client_that_keeps_falling_out_of_the_ring_is_told_and_then_disconnected()
    {
        // Falls behind the ring over and over: every fall is a gap, and past the limit it is too slow to follow.
        using var hub = NewHub(tune: b => { b.EventBuffer = 16; b.MaxGapsPerClient = 2; });
        using var c = await RawClient.HelloAsync(hub.PipeName, "forwarder");
        await c.ReadUntilAsync("welcome");
        for (int round = 0; round < 4; round++)
        {
            for (int i = 0; i < 100; i++) hub.Emit(Event("e"));
            try { await c.SendAsync(new SubscribeMessage { SinceSeq = hub.Status().Seq - 90 }); }
            catch (IOException) { break; }                          // the hub has already ended the connection
            await Task.Delay(100);
        }
        var bye = await c.ReadUntilAsync("bye");
        Assert.NotNull(bye);
        Assert.Contains("too slow", bye!.Value.GetProperty("reason").GetString());
    }

    // ------------------------------------------------------------------ bad input

    [Fact]
    public async Task An_unknown_message_type_is_ignored_and_the_connection_goes_on()
    {
        using var hub = NewHub();
        using var c = await RawClient.HelloAsync(hub.PipeName, "scout");
        await c.ReadUntilAsync("welcome");

        await c.SendJsonAsync("{\"t\":\"from-the-future\",\"x\":[1,2,3]}");
        await c.SendAsync(new PingMessage());

        Assert.NotNull(await c.ReadUntilAsync("pong"));
        Assert.Single(hub.Status().Clients);
    }

    [Fact]
    public async Task A_malformed_message_closes_that_client_only()
    {
        using var hub = NewHub();
        using var bad = await RawClient.HelloAsync(hub.PipeName, "scout");
        using var good = await RawClient.HelloAsync(hub.PipeName, "forwarder");
        await bad.ReadUntilAsync("welcome");
        await good.ReadUntilAsync("welcome");

        await bad.SendRawAsync(CompanionCodec.Frame(Encoding.UTF8.GetBytes("{this is not json")));

        Assert.True(await bad.ClosedAsync());
        await good.SendAsync(new PingMessage());
        Assert.NotNull(await good.ReadUntilAsync("pong"));
        Assert.True(await WaitAsync(() => hub.Status().Clients.Count == 1));
        Assert.Equal("forwarder", hub.Status().Clients[0].Name);
    }

    [Fact]
    public async Task A_frame_longer_than_the_limit_closes_that_client_without_the_hub_reading_it()
    {
        using var hub = NewHub();
        using var bad = await RawClient.HelloAsync(hub.PipeName, "scout");
        await bad.ReadUntilAsync("welcome");

        await bad.SendRawAsync(new byte[] { 0x01, 0x00, 0x40, 0x00 });        // 4 MiB + 1 byte, little endian

        Assert.True(await bad.ClosedAsync());
        using var again = await RawClient.HelloAsync(hub.PipeName, "scout");
        Assert.Equal("welcome", (await again.ReadAsync())!.Value.Type);
    }

    [Fact]
    public async Task A_client_that_goes_quiet_for_too_long_is_disconnected_and_a_ping_keeps_it()
    {
        using var hub = NewHub(tune: b => b.IdleTimeout = TimeSpan.FromMilliseconds(1500));
        using var quiet = await RawClient.HelloAsync(hub.PipeName, "scout");
        using var chatty = await RawClient.HelloAsync(hub.PipeName, "forwarder");
        await quiet.ReadUntilAsync("welcome");
        await chatty.ReadUntilAsync("welcome");

        // A ping every 200 ms against 1.5 s of idle time: a busy machine has to stall for over a second to cost the chatty client
        // its place, while the quiet one is gone well before the loop ends.
        for (int i = 0; i < 10; i++) { await chatty.SendAsync(new PingMessage()); await Task.Delay(200); }

        Assert.True(await quiet.ClosedAsync());
        Assert.Equal("forwarder", Assert.Single(hub.Status().Clients).Name);
    }

    // ------------------------------------------------------------------ events from a companion

    [Fact]
    public async Task An_event_from_a_companion_is_stamped_and_reaches_the_engine_and_the_other_companions_but_not_its_sender()
    {
        var backend = new FakeBackend();
        using var hub = NewHub(backend);
        // What the engine does with it: log it through every sink, the hub among them.
        backend.OnEvent = (_, e) => { hub.Emit(e); return CompanionResult.Success("logged"); };

        using var sender = await RawClient.HelloAsync(hub.PipeName, "forwarder");
        using var listener = await RawClient.HelloAsync(hub.PipeName, "scout");
        await sender.ReadUntilAsync("welcome");
        await listener.ReadUntilAsync("welcome");
        await sender.SendAsync(new SubscribeMessage());
        await listener.SendAsync(new SubscribeMessage());
        Assert.True(await WaitAsync(() => hub.Status().Clients.Count == 2 && hub.Status().Clients.All(c => c.Subscribed)));

        await sender.SendAsync(new IngestEventMessage { Event = JsonDocument.Parse("{\"Level\":\"WARN\",\"Message\":\"webhook failing\"}").RootElement });
        Assert.True(await WaitAsync(() => backend.EventCount == 1 && hub.Status().Seq == 1001));          // the engine logged it, so the hub numbered it
        hub.Emit(Event("the core's own"));

        var (who, e) = backend.Events[0];
        Assert.Equal("forwarder", who);
        Assert.Equal("forwarder", e.Source);
        Assert.Equal("WARN", e.Level);
        Assert.Equal("webhook failing", e.Message);
        var heard = await listener.ReadUntilAsync("event");
        Assert.Equal("forwarder", heard!.Value.GetProperty("event").GetProperty("Source").GetString());
        // The sender is not sent its own event back: a forwarder that reports its own failure must not forward the report.
        var mine = await sender.ReadUntilAsync("event");
        Assert.Equal("the core's own", mine!.Value.GetProperty("event").GetProperty("Message").GetString());
        Assert.Equal(1, hub.Status().Clients.First(c => c.Name == "forwarder").IngestedEvents);
    }

    [Theory]
    [InlineData("{\"Message\":\"x\",\"Source\":\"core\"}")]
    [InlineData("{\"Message\":\"x\",\"Source\":\"CORE\"}")]
    [InlineData("{\"Message\":\"x\",\"Source\":\"\"}")]
    [InlineData("{\"Message\":\"x\",\"source\":\"scout\"}")]
    public async Task An_event_that_claims_to_come_from_the_core_or_another_companion_is_refused(string eventJson)
    {
        var backend = new FakeBackend();
        using var hub = NewHub(backend);
        using var c = await RawClient.HelloAsync(hub.PipeName, "forwarder");
        await c.ReadUntilAsync("welcome");

        await c.SendAsync(new IngestEventMessage { Event = JsonDocument.Parse(eventJson).RootElement });

        var refused = await c.ReadUntilAsync("refused");
        Assert.Equal("ingest-event", refused!.Value.GetProperty("for").GetString());
        Assert.Contains("may not claim", refused.Value.GetProperty("reason").GetString());
        Assert.Equal(0, backend.EventCount);
    }

    [Fact]
    public async Task An_event_that_names_itself_correctly_or_says_nothing_is_taken()
    {
        var backend = new FakeBackend();
        using var hub = NewHub(backend);
        using var c = await RawClient.HelloAsync(hub.PipeName, "forwarder");
        await c.ReadUntilAsync("welcome");

        await c.SendAsync(new IngestEventMessage { Event = JsonDocument.Parse("{\"Message\":\"a\",\"Source\":\"forwarder\"}").RootElement });
        await c.SendAsync(new IngestEventMessage { Event = JsonDocument.Parse("{\"Message\":\"b\"}").RootElement });

        Assert.True(await WaitAsync(() => backend.EventCount == 2));
        Assert.All(backend.Events, x => Assert.Equal("forwarder", x.Event.Source));
    }

    [Fact]
    public async Task An_event_above_the_size_limit_is_refused()
    {
        var backend = new FakeBackend();
        using var hub = NewHub(backend);
        using var c = await RawClient.HelloAsync(hub.PipeName, "forwarder");
        await c.ReadUntilAsync("welcome");

        string big = new('y', CompanionProtocol.MaxIngestEventBytes);
        await c.SendAsync(new IngestEventMessage { Event = JsonDocument.Parse("{\"Message\":\"" + big + "\"}").RootElement });

        var refused = await c.ReadUntilAsync("refused");
        Assert.Contains("bytes", refused!.Value.GetProperty("reason").GetString());
        Assert.Equal(0, backend.EventCount);
    }

    [Fact]
    public async Task A_companion_that_sends_faster_than_the_limit_has_the_excess_dropped_and_counted()
    {
        var backend = new FakeBackend();
        using var hub = NewHub(backend, tune: b => { b.IngestEventsPerSecond = 10; b.Millis = () => 1_000; });   // the clock stands still
        using var c = await RawClient.HelloAsync(hub.PipeName, "forwarder");
        await c.ReadUntilAsync("welcome");

        for (int i = 0; i < 50; i++)
            await c.SendAsync(new IngestEventMessage { Event = JsonDocument.Parse("{\"Message\":\"m" + i + "\"}").RootElement });

        Assert.True(await WaitAsync(() => hub.Status().Clients.FirstOrDefault()?.IngestDropped == 40));
        Assert.Equal(10, backend.EventCount);
        Assert.Equal(10, hub.Status().Clients[0].IngestedEvents);
    }

    // ------------------------------------------------------------------ detections

    private static IngestDetectionMessage Detection(int pid = 5555, DateTime? start = null, int points = 40, string source = "antivirus") => new()
    {
        Pid = pid, ProcessStartUtc = start ?? DateTime.UtcNow.AddMinutes(-5), Points = points, Source = source, ReasonId = "r1", Summary = "Trojan.Test"
    };

    [Fact]
    public async Task A_detection_from_the_antivirus_bridge_reaches_the_engine()
    {
        var backend = new FakeBackend();
        using var hub = NewHub(backend);
        using var c = await RawClient.HelloAsync(hub.PipeName, "avbridge");
        await c.ReadUntilAsync("welcome");

        await c.SendAsync(Detection());

        Assert.True(await WaitAsync(() => backend.Detections.Count == 1));
        Assert.Equal("avbridge", backend.Detections[0].Companion);
        Assert.Equal(5555, backend.Detections[0].Detection.Pid);
        Assert.Equal(1, hub.Status().Clients[0].Detections);
    }

    [Theory]
    [InlineData("forwarder", 5555, 40, "antivirus", "only the antivirus bridge")]
    [InlineData("scout", 5555, 40, "antivirus", "only the antivirus bridge")]
    [InlineData("avbridge", 4, 40, "antivirus", "cannot be scored")]
    [InlineData("avbridge", 0, 40, "antivirus", "cannot be scored")]
    [InlineData("avbridge", 5555, 0, "antivirus", "points")]
    [InlineData("avbridge", 5555, 101, "antivirus", "points")]
    [InlineData("avbridge", 5555, 40, "made-up", "unknown source")]
    public async Task A_detection_that_is_not_allowed_or_not_sound_is_refused_and_never_reaches_the_engine(string who, int pid, int points, string source, string why)
    {
        var backend = new FakeBackend();
        using var hub = NewHub(backend);
        using var c = await RawClient.HelloAsync(hub.PipeName, who);
        await c.ReadUntilAsync("welcome");

        await c.SendAsync(Detection(pid: pid, points: points, source: source));

        var refused = await c.ReadUntilAsync("refused");
        Assert.Contains(why, refused!.Value.GetProperty("reason").GetString());
        Assert.Empty(backend.Detections);
    }

    [Fact]
    public async Task A_detection_about_the_core_itself_or_without_a_start_time_is_refused()
    {
        var backend = new FakeBackend();
        using var hub = NewHub(backend, tune: b => b.SelfPid = 7777);
        using var c = await RawClient.HelloAsync(hub.PipeName, "avbridge");
        await c.ReadUntilAsync("welcome");

        await c.SendAsync(Detection(pid: 7777));
        Assert.Contains("cannot be scored", (await c.ReadUntilAsync("refused"))!.Value.GetProperty("reason").GetString());
        await c.SendJsonAsync("{\"t\":\"ingest-detection\",\"pid\":5555,\"points\":10,\"source\":\"antivirus\",\"reasonId\":\"r\"}");
        Assert.Contains("start time", (await c.ReadUntilAsync("refused"))!.Value.GetProperty("reason").GetString());
        Assert.Empty(backend.Detections);
    }

    [Fact]
    public async Task What_the_engine_refuses_is_passed_back_as_the_reason()
    {
        var backend = new FakeBackend { OnDetection = (_, _) => CompanionResult.Fail("stale: that pid is another process now") };
        using var hub = NewHub(backend);
        using var c = await RawClient.HelloAsync(hub.PipeName, "avbridge");
        await c.ReadUntilAsync("welcome");

        await c.SendAsync(Detection());

        var refused = await c.ReadUntilAsync("refused");
        Assert.Equal("stale: that pid is another process now", refused!.Value.GetProperty("reason").GetString());
    }

    // ------------------------------------------------------------------ actions

    private static ActMessage Act(string action = "suspend", int pid = 5555, string id = "a1", bool withStart = true) => new()
    {
        Id = id, Action = action, Pid = pid, ProcessStartUtc = withStart ? DateTime.UtcNow.AddMinutes(-1) : null, RunId = "run1"
    };

    [Theory]
    [InlineData("forwarder")]
    [InlineData("avbridge")]
    public async Task Only_scout_may_ask_the_core_to_act(string who)
    {
        var backend = new FakeBackend();
        using var hub = NewHub(backend);
        using var c = await RawClient.HelloAsync(hub.PipeName, who);
        await c.ReadUntilAsync("welcome");

        await c.SendAsync(Act());

        var result = await c.ReadUntilAsync("act-result");
        Assert.False(result!.Value.GetProperty("ok").GetBoolean());
        Assert.Equal("a1", result.Value.GetProperty("id").GetString());
        Assert.Contains("only Scout", result.Value.GetProperty("message").GetString());
        Assert.Empty(backend.Acts);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(4)]
    [InlineData(-3)]
    public async Task An_action_on_pid_0_pid_4_or_a_negative_pid_is_refused(int pid)
    {
        var backend = new FakeBackend();
        using var hub = NewHub(backend);
        using var c = await RawClient.HelloAsync(hub.PipeName, "scout");
        await c.ReadUntilAsync("welcome");

        foreach (var action in CompanionActions.All.Where(CompanionActions.IsAboutProcess))
            await c.SendAsync(Act(action, pid));
        for (int i = 0; i < CompanionActions.All.Count(CompanionActions.IsAboutProcess); i++)
        {
            var result = await c.ReadUntilAsync("act-result");
            Assert.False(result!.Value.GetProperty("ok").GetBoolean());
            Assert.Contains("never a target", result.Value.GetProperty("message").GetString());
        }
        Assert.Empty(backend.Acts);
    }

    [Fact]
    public async Task An_action_on_the_core_itself_is_refused()
    {
        var backend = new FakeBackend();
        using var hub = NewHub(backend, tune: b => b.SelfPid = 9876);
        using var c = await RawClient.HelloAsync(hub.PipeName, "scout");
        await c.ReadUntilAsync("welcome");

        await c.SendAsync(Act("kill", pid: 9876));

        var result = await c.ReadUntilAsync("act-result");
        Assert.False(result!.Value.GetProperty("ok").GetBoolean());
        Assert.Contains("the core itself", result.Value.GetProperty("message").GetString());
        Assert.Empty(backend.Acts);
    }

    [Fact]
    public async Task An_action_on_a_process_needs_its_start_time_and_an_unknown_action_is_refused()
    {
        var backend = new FakeBackend();
        using var hub = NewHub(backend);
        using var c = await RawClient.HelloAsync(hub.PipeName, "scout");
        await c.ReadUntilAsync("welcome");

        await c.SendAsync(Act("kill", withStart: false));
        Assert.Contains("start time", (await c.ReadUntilAsync("act-result"))!.Value.GetProperty("message").GetString());
        await c.SendAsync(Act("format-disk"));
        Assert.Contains("unknown action", (await c.ReadUntilAsync("act-result"))!.Value.GetProperty("message").GetString());
        await c.SendAsync(Act("kill", id: ""));
        Assert.Contains("no id", (await c.ReadUntilAsync("act-result"))!.Value.GetProperty("message").GetString());
        Assert.Empty(backend.Acts);
    }

    [Fact]
    public async Task Scout_is_answered_with_what_the_engine_did()
    {
        var backend = new FakeBackend { OnAct = (_, a) => a.Action == "kill" ? CompanionResult.Fail("refused: protected") : CompanionResult.Success("done " + a.Action) };
        using var hub = NewHub(backend);
        using var c = await RawClient.HelloAsync(hub.PipeName, "scout");
        await c.ReadUntilAsync("welcome");

        await c.SendAsync(Act("suspend", id: "s1"));
        await c.SendAsync(Act("kill", id: "k1"));
        await c.SendAsync(Act("isolate", pid: 0, id: "i1", withStart: false));          // about the PC: no process needed

        var answers = new Dictionary<string, (bool Ok, string Message)>();
        for (int i = 0; i < 3; i++)
        {
            var r = (await c.ReadUntilAsync("act-result"))!.Value;
            answers[r.GetProperty("id").GetString()!] = (r.GetProperty("ok").GetBoolean(), r.GetProperty("message").GetString()!);
        }
        Assert.Equal((true, "done suspend"), answers["s1"]);
        Assert.Equal((false, "refused: protected"), answers["k1"]);
        Assert.Equal((true, "done isolate"), answers["i1"]);
        Assert.Equal(3, backend.Acts.Count);
        Assert.All(backend.Acts, a => Assert.Equal("scout", a.Companion));
    }

    [Fact]
    public async Task An_engine_that_throws_while_acting_is_an_answer_not_a_hang()
    {
        var backend = new FakeBackend { OnAct = (_, _) => throw new InvalidOperationException("boom") };
        using var hub = NewHub(backend);
        using var c = await RawClient.HelloAsync(hub.PipeName, "scout");
        await c.ReadUntilAsync("welcome");

        await c.SendAsync(Act());

        var r = await c.ReadUntilAsync("act-result");
        Assert.False(r!.Value.GetProperty("ok").GetBoolean());
        Assert.Contains("InvalidOperationException", r.Value.GetProperty("message").GetString());
    }

    // ------------------------------------------------------------------ requests toward a companion

    [Fact]
    public async Task A_request_goes_to_the_connected_companion_and_is_reported_undelivered_when_there_is_none()
    {
        using var hub = NewHub();
        var request = new RequestMessage { Id = "q1", Kind = "scan", Pid = 77, ProcessStartUtc = DateTime.UtcNow, ImagePath = @"C:\x\a.exe", ProcessName = "a.exe" };
        Assert.False(hub.Dispatch("avbridge", request));

        using var c = await RawClient.HelloAsync(hub.PipeName, "avbridge");
        await c.ReadUntilAsync("welcome");
        Assert.True(hub.IsConnected("avbridge"));
        Assert.False(hub.IsConnected("scout"));
        Assert.True(hub.Dispatch("avbridge", request));

        var got = await c.ReadUntilAsync("request");
        Assert.Equal("q1", got!.Value.GetProperty("id").GetString());
        Assert.Equal("scan", got.Value.GetProperty("kind").GetString());
        Assert.Equal(77, got.Value.GetProperty("pid").GetInt32());
        Assert.Equal(@"C:\x\a.exe", got.Value.GetProperty("imagePath").GetString());
    }

    // ------------------------------------------------------------------ stopping and the sink

    [Fact]
    public async Task Stopping_the_hub_says_bye_to_the_companions_and_emit_after_it_does_nothing()
    {
        var hub = NewHub();
        using var c = await RawClient.HelloAsync(hub.PipeName, "scout");
        await c.ReadUntilAsync("welcome");

        hub.Dispose();

        var bye = await c.ReadUntilAsync("bye");
        Assert.Contains("stopping", bye!.Value.GetProperty("reason").GetString());
        hub.Emit(Event("after"));                                     // never throws
        Assert.False(hub.Status().Listening);
        hub.Dispose();                                                // twice is fine
    }

    [Fact]
    public async Task A_stopping_core_hands_a_following_companion_the_events_it_has_not_had_before_it_says_bye()
    {
        // The product gives the hand-over 700 ms; the test gives it 30 s so the speed of the machine cannot decide the result.
        var hub = NewHub(tune: b => b.StopDrain = TimeSpan.FromSeconds(30));
        using var c = await RawClient.HelloAsync(hub.PipeName, "forwarder");
        await c.ReadUntilAsync("welcome");
        await c.SendAsync(new SubscribeMessage());
        Assert.True(await WaitAsync(() => hub.Status().Clients.Count == 1 && hub.Status().Clients[0].Subscribed));

        // Events are waiting when the stop begins: the last of them must reach the companion ahead of the goodbye.
        for (int i = 0; i < 600; i++) hub.Emit(Event("last" + i + new string('x', 400)));
        var stopping = Task.Run(hub.Dispose);

        var seqs = await c.ReadEventsAsync(600);
        Assert.Equal(Enumerable.Range(1001, 600).Select(i => (long)i), seqs);
        var bye = await c.ReadUntilAsync("bye");
        Assert.Contains("stopping", bye!.Value.GetProperty("reason").GetString());
        await stopping;

        // Once the hub has stopped, the status still says what the companion had been handed (a stop that looks at the
        // status before the hand-over reports events as lost that were delivered).
        var after = hub.Status();
        var gone = Assert.Single(after.Clients);
        Assert.Equal(after.Seq, gone.LastSentSeq);
    }

    [Fact]
    public void Emit_before_the_hub_is_started_keeps_nothing_and_never_throws()
    {
        var hub = new CompanionHub(new CompanionHubOptions { PipeName = RandomPipe() });
        for (int i = 0; i < 100; i++) hub.Emit(Event("x"));
        Assert.Equal(0, hub.Status().RingCount);
        Assert.False(hub.Status().Listening);
    }

    [Fact]
    public void Emit_never_throws_whatever_the_event_holds()
    {
        using var hub = NewHub();
        hub.Emit(null!);
        hub.Emit(new BruceEvent { Message = null!, Reasons = null! });
        Assert.True(hub.Status().Listening);
    }
}
