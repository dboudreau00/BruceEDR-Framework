using BruceEDR.AvBridgeExe;
using BruceEDR.Companions;
using BruceEDR.Security.Scan;
using Xunit;
using static BruceEDR.Tests.CompanionTestKit;

namespace BruceEDR.Tests;

/// <summary>A detection the core had no room for is sent again by the antivirus bridge, a few times and ever more slowly, and no other one is.</summary>
public sealed class AvBridgeRepeatTests : IDisposable
{
    private readonly string _dir = Links.NewDir();
    private readonly DateTime _start = DateTime.UtcNow;
    private long _millis = 1_000_000;

    public void Dispose() => Links.Clean(_dir);

    private static readonly CompanionResult NoRoom = CompanionResult.Fail("the engine is busy and had no room for it") with { Again = true };

    private async Task RunAsync(FakeBackend backend, Func<AvBridgeCompanion, CompanionContext, Task> body)
    {
        using var hub = NewHub(backend);
        using var client = new CompanionClient(new CompanionClientOptions { Name = "avbridge", PipeName = hub.PipeName, VerifyServer = _ => null });
        // The config is refused, so no scanner and no Defender monitor is made: only what goes to the core is looked at.
        var bridge = new AvBridgeCompanion(new AvBridgeOptions
        {
            Tick = TimeSpan.FromMilliseconds(20), ConfigWriteRisk = _ => "not looked at in this test", Millis = () => Interlocked.Read(ref _millis),
            DetectionRepeats = new[] { TimeSpan.FromSeconds(2), TimeSpan.FromSeconds(10), TimeSpan.FromSeconds(30) }
        });
        var ctx = new CompanionContext(bridge.Descriptor, client, TempPaths(Path.Combine(_dir, "companions")), Path.Combine(_dir, "none.json"),
            _ => { }, _ => { }, CancellationToken.None, "test");
        await bridge.StartAsync(ctx);
        client.Start();
        Assert.True(await WaitAsync(() => client.Connected, 30000));
        try { await body(bridge, ctx); }
        finally { await bridge.StopAsync(); }
    }

    private void Report(AvBridgeCompanion bridge, int pid)
        => bridge.ReportScanDetection(new ScanSubject { Pid = pid, ProcessStartUtc = _start, ProcessName = "a.exe", ImagePath = @"C:\x\a.exe" }, "a scanner", "Test.Threat", 40);

    private void Pass(double seconds) => Interlocked.Add(ref _millis, (long)(seconds * 1000));

    [Fact]
    public async Task A_detection_the_core_had_no_room_for_is_sent_again_after_growing_waits_until_it_is_taken_and_then_never_again()
    {
        int answers = 0;
        var backend = new FakeBackend { OnDetection = (_, _) => Interlocked.Increment(ref answers) <= 2 ? NoRoom : CompanionResult.Success("scored") };
        await RunAsync(backend, async (bridge, ctx) =>
        {
            Report(bridge, 4321);
            Assert.True(await WaitAsync(() => ctx.Counters().GetValueOrDefault("refusedByCore") == 1, 30000));
            Pass(1.9);
            await Task.Delay(200);                                          // many looks, none of them due
            Assert.Equal(1, backend.Detections.Count);
            Pass(0.2);
            Assert.True(await WaitAsync(() => ctx.Counters().GetValueOrDefault("refusedByCore") == 2, 30000));
            Pass(9);
            await Task.Delay(200);
            Assert.Equal(2, backend.Detections.Count);
            Pass(2);
            Assert.True(await WaitAsync(() => backend.Detections.Count == 3, 30000));
            Assert.All(backend.Detections.ToArray(), d => Assert.Equal((4321, 40, _start), (d.Detection.Pid, d.Detection.Points, d.Detection.ProcessStartUtc!.Value.ToUniversalTime())));
            Pass(3600);
            await Task.Delay(200);
            Assert.Equal(3, backend.Detections.Count);
        });
    }

    [Fact]
    public async Task A_core_that_never_has_room_is_asked_a_limited_number_of_times()
    {
        var backend = new FakeBackend { OnDetection = (_, _) => NoRoom };
        await RunAsync(backend, async (bridge, ctx) =>
        {
            Report(bridge, 4321);
            for (int asked = 1; asked <= 4; asked++)
            {
                Assert.True(await WaitAsync(() => ctx.Counters().GetValueOrDefault("refusedByCore") == asked, 30000), $"asked {asked}");
                Pass(60);
            }
            Assert.True(await WaitAsync(() => ctx.Counters().GetValueOrDefault("detectionsGivenUp") == 1, 30000));
            await Task.Delay(200);
            Assert.Equal(4, backend.Detections.Count);
        });
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task What_the_core_took_makes_room_for_a_new_detection_and_what_still_waits_does_not(bool taken)
    {
        var asked = new System.Collections.Concurrent.ConcurrentDictionary<int, int>();
        // The first 200 find no room once; then they are taken, or not asked again yet.
        var backend = new FakeBackend { OnDetection = (_, d) => asked.AddOrUpdate(d.Pid, 1, (_, n) => n + 1) == 1 ? NoRoom : CompanionResult.Success("scored") };
        await RunAsync(backend, async (bridge, ctx) =>
        {
            for (int pid = 1000; pid < 1200; pid++) Report(bridge, pid);
            Assert.True(await WaitAsync(() => ctx.Counters().GetValueOrDefault("refusedByCore") == 200, 30000));
            if (taken)
            {
                Pass(3);
                Assert.True(await WaitAsync(() => asked.Count(k => k.Value == 2) == 200, 30000));
            }
            Report(bridge, 5000);
            Assert.True(await WaitAsync(() => ctx.Counters().GetValueOrDefault("refusedByCore") == 201, 30000));
            // Counted a moment after the refusal, so it is waited for.
            if (!taken) Assert.True(await WaitAsync(() => ctx.Counters().GetValueOrDefault("detectionsGivenUp") == 1, 30000));
            Pass(3);
            Assert.True(await WaitAsync(() => asked.Count(k => k.Value == 2) == (taken ? 201 : 200), 30000));
            Assert.Equal(taken ? 2 : 1, asked[5000]);
            Assert.Equal(taken ? 0 : 1, ctx.Counters().GetValueOrDefault("detectionsGivenUp"));
        });
    }

    [Theory]
    [InlineData("that detection was already scored for this process")]
    [InlineData("pid 4321 is not running now, so nothing was scored")]
    [InlineData("the engine is busy and had no room for it, so it was not scored; report it again")]     // the words alone, without the mark
    public async Task Any_other_refusal_is_final(string reason)
    {
        var backend = new FakeBackend { OnDetection = (_, _) => CompanionResult.Fail(reason) };
        await RunAsync(backend, async (bridge, ctx) =>
        {
            Report(bridge, 4321);
            Assert.True(await WaitAsync(() => ctx.Counters().GetValueOrDefault("refusedByCore") == 1, 30000));
            Pass(3600);
            await Task.Delay(200);
            Assert.Equal(1, backend.Detections.Count);
        });
    }
}
