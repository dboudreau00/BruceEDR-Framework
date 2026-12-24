using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Hosting;
using BruceEDR.Replay;
using BruceEDR.Telemetry;
using Xunit;
using static BruceEDR.Tests.SysmonFixture;

namespace BruceEDR.Tests;

/// <summary>
/// The set-up page's replay squeezes the waiting between events, not the recording's own time: the same file gives the verdicts the
/// Lab gives, and a dense recording is fed no faster than the engine takes it.
/// </summary>
[Collection(ReplayAloneCollection.Name)]
public sealed class ReplaySessionClockTests
{
    private const string Rat = @"C:\Users\student\AppData\Roaming\ODUpd\odupd.exe";

    private sealed class Sink : IEventSink
    {
        public void Emit(BruceEvent e) { }
        public void Dispose() { }
    }

    private static TraceScenario Load(IEnumerable<string> events)
    {
        string path = Path.Combine(Path.GetTempPath(), "bruce-replayclock-" + System.Guid.NewGuid().ToString("N") + ".xml");
        try
        {
            File.WriteAllText(path, Wrap(events));
            return ReplayLoader.LoadScenario(path);
        }
        finally { File.Delete(path); }
    }

    /// <summary>Plays with no waiting at all, which is the fastest the compressed gaps can ever be.</summary>
    private static ReplaySession Play(TraceScenario scenario)
    {
        var cfg = new BruceConfig();
        cfg.Detection.WarnThreshold = 20;   // only a process at the warning score is listed: one finding is enough here
        var session = ReplaySession.Start(cfg, scenario, new Sink(), delay: (_, _) => Task.CompletedTask);
        Assert.True(session.Completion.Wait(TimeSpan.FromSeconds(60)), "playback did not finish");
        var sw = System.Diagnostics.Stopwatch.StartNew();
        while (sw.Elapsed < TimeSpan.FromSeconds(60))
        {
            var stats = session.Host.StatsSnapshot();
            if (stats.SignalsProcessed + stats.SignalsDropped >= session.Total) break;
            Thread.Sleep(5);
        }
        return session;
    }

    private static IReadOnlyList<string> Rules(ReplaySession session, int pid)
        => session.Host.ListProfiles(onlyContained: false).Where(p => p.Pid == pid)
            .SelectMany(p => p.ReasonLog).Select(r => r.RuleId).ToList();

    [Fact]
    public void A_Beacon_Every_Ten_Seconds_Is_Still_A_Beacon()
    {
        var events = new List<string> { Start(0, 6620, 1044, Rat, "odupd.exe", 1) };
        for (int i = 1; i <= 40; i++) events.Add(Net(i * 10_000 + i * 37 % 200, 6620, Rat, 1, "203.0.113.50", 443));
        using var session = Play(Load(events));

        Assert.Contains("builtin-beacon", Rules(session, 6620));
    }

    [Fact]
    public void Twelve_Documents_Over_Ten_Minutes_Are_Not_A_Mass_Rename()
    {
        const string aes = @"C:\Program Files\AESCrypt\aescrypt.exe";
        var events = new List<string> { Start(0, 7700, 1044, aes, "aescrypt.exe", 1) };
        for (int i = 1; i <= 12; i++)
        {
            string doc = $@"C:\Users\student\Documents\letter-{i:00}.docx";
            events.Add(FileCreate(i * 50_000, 7700, aes, 1, doc + ".aes"));
            events.Add(Sysmon(23, i * 50_000 + 400, D("ProcessGuid", SysmonFixture.Guid(1)), D("ProcessId", "7700"), D("Image", aes), D("TargetFilename", doc)));
        }
        using var session = Play(Load(events));

        Assert.DoesNotContain("builtin-mass-rename", Rules(session, 7700));
    }

    [Fact]
    public void A_Dense_Recording_Loses_Nothing_To_A_Full_Queue()
    {
        const string app = @"C:\Program Files\App\app.exe";
        var events = new List<string> { Start(0, 9000, 1044, app, "app.exe", 3) };
        for (int i = 0; i < 30_000; i++)
            events.Add(Sysmon(7, 100 + i / 100, D("ProcessGuid", SysmonFixture.Guid(3)), D("ProcessId", "9000"), D("Image", app),
                D("ImageLoaded", $@"C:\Program Files\App\m{i}.dll")));
        var scenario = Load(events);
        using var session = Play(scenario);

        var stats = session.Host.StatsSnapshot();
        Assert.Equal(0, stats.SignalsDropped);
        Assert.Equal(scenario.Events.Count, stats.SignalsProcessed);
    }
}
