using System.IO;
using BruceEDR.AvBridgeExe;
using BruceEDR.Companions;
using BruceEDR.Security;
using BruceEDR.Security.Samples;
using Xunit;
using static BruceEDR.Tests.CompanionTestKit;

namespace BruceEDR.Tests;

/// <summary>Today's VirusTotal requests: one count for the bridge and the command line, kept over a restart and reported in the status file.</summary>
public sealed class SampleDayCountTests : IDisposable
{
    private readonly string _dir = Links.NewDir();
    private DateTime _now = new(2026, 12, 25, 12, 0, 0, DateTimeKind.Utc);

    public void Dispose() => Links.Clean(_dir);

    private CompanionPaths Paths => TempPaths(Path.Combine(_dir, "companions"));

    private SampleRateLimiter Limiter(CompanionPaths? paths = null)
        => new(() => _now, (t, _) => { _now += t; return Task.CompletedTask; }, new SampleDayCount(paths ?? Paths));

    private static Task<string?> Take(SampleRateLimiter limiter, int perDay)
        => limiter.AcquireAsync("VirusTotal", 100, perDay, TimeSpan.FromMinutes(2), null, CancellationToken.None);

    [Fact]
    public async Task The_day_limit_holds_across_processes_and_a_restart_and_the_next_day_starts_at_nothing()
    {
        var service = Limiter();
        Assert.Null(await Take(service, 3));
        Assert.Null(await Take(service, 3));

        var commandLine = Limiter();                        // another process, or the service after a restart
        Assert.Equal(2, commandLine.UsedToday);
        Assert.Null(await Take(commandLine, 3));
        Assert.Contains("limit of 3 requests a day", await Take(service, 3));
        Assert.Contains("limit of 3 requests a day", await Take(Limiter(), 3));
        Assert.Equal(3, service.UsedToday);

        _now = _now.AddDays(1);
        Assert.Equal(0, Limiter().UsedToday);
        Assert.Null(await Take(service, 3));
        Assert.Equal(1, Limiter().UsedToday);
    }

    [Fact]
    public async Task A_folder_that_may_not_be_written_or_a_damaged_file_leaves_the_processs_own_count()
    {
        var refused = new CompanionPaths(Path.Combine(_dir, "no"), _ => "not for this account");
        var own = Limiter(refused);
        Assert.Null(await Take(own, 1));
        Assert.Contains("requests a day", await Take(own, 1));
        Assert.False(Directory.Exists(refused.Root));

        var first = Limiter();
        Assert.Null(await Take(first, 5));
        File.WriteAllText(Path.Combine(Paths.Root, "avbridge.requests.json"), "{ cut off");
        Assert.Null(await Take(first, 5));
        Assert.Equal(2, Limiter().UsedToday);
    }

    [Fact]
    public async Task The_bridge_reports_todays_number_its_day_and_the_limit_after_a_restart()
    {
        var limiter = Limiter();
        await Take(limiter, 500);
        await Take(limiter, 500);
        string config = Path.Combine(_dir, "bruce.config.json");
        File.WriteAllText(config, """{ "integrations": { "scan": { "secondOpinion": "off" }, "samples": { "virusTotal": { "enabled": true } } } }""");

        using var hub = NewHub(new FakeBackend());
        using var client = new CompanionClient(new CompanionClientOptions { Name = "avbridge", PipeName = hub.PipeName, VerifyServer = _ => null });
        var bridge = new AvBridgeCompanion(new AvBridgeOptions { Tick = TimeSpan.FromMilliseconds(20), ConfigWriteRisk = _ => null, Now = () => _now, Background = false });
        var ctx = new CompanionContext(bridge.Descriptor, client, Paths, config, _ => { }, _ => { }, CancellationToken.None, "test");
        await bridge.StartAsync(ctx);
        try
        {
            Assert.True(await WaitAsync(() => ctx.Counters().GetValueOrDefault(AvBridgeNotice.RequestsCounter) == 2, 30000));
            Assert.Equal(20261225, ctx.Counters()[AvBridgeNotice.RequestsDayCounter]);
            Assert.Equal(500, ctx.Counters()[AvBridgeNotice.DailyLimitCounter]);
        }
        finally { await bridge.StopAsync(); }
    }

    [Fact]
    public void Only_a_running_bridge_gives_a_number_and_only_for_today()
    {
        var status = new CompanionStatus
        {
            Name = "avbridge",
            Counters = new()
            {
                [AvBridgeNotice.RequestsCounter] = 12, [AvBridgeNotice.RequestsDayCounter] = 20261225, [AvBridgeNotice.DailyLimitCounter] = 500,
            },
        };
        VirusTotalRequestsToday Read(CompanionFreshness f, DateTime now, CompanionStatus? s)
            => AvBridgeNotice.VirusTotalRequests(new(f, s, null), 500, now);

        Assert.Equal("12 of 500 requests used today (UTC)", Read(CompanionFreshness.Fresh, _now, status).Text);
        Assert.Null(Read(CompanionFreshness.Fresh, _now.AddDays(1), status).Used);
        Assert.Contains("not reported today's number", Read(CompanionFreshness.Fresh, _now, new CompanionStatus { Name = "avbridge" }).Text);
        Assert.Equal("Today's number of requests is not known: the antivirus bridge is not running",
            Read(CompanionFreshness.Stale, _now, status).Text);
        Assert.Contains("not installed", Read(CompanionFreshness.Missing, _now, null).Text);
        Assert.Contains("cannot read", Read(CompanionFreshness.Unreadable, _now, null).Text);
        Assert.Contains("damaged", Read(CompanionFreshness.Damaged, _now, null).Text);
    }
}
