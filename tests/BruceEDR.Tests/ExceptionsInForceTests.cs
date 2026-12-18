using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Hosting;
using BruceEDR.Telemetry;
using Xunit;
using static BruceEDR.Tests.FirstInstallScoreTests;

namespace BruceEDR.Tests;

/// <summary>
/// detection.exceptions in force: one rule stops counting for one program, every other rule keeps watching it, the
/// process says once that the rule was not counted, and a reload that adds an exception takes back what the rule had
/// already given a running process, so its row drops at once. Paths and pids are invented; nothing on this PC is opened
/// (the admin-only judgement of a path is a fake).
/// </summary>
public sealed class ExceptionsInForceTests
{
    private const string Agent = @"C:\Program Files\Vendor\Agent\agent.exe";
    private const string Ps = @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
    private const string RunKey = @"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
    private const string Alex = @"C:\Users\alex";

    private static bool AdminOnly(string path) =>
        path.StartsWith(@"C:\Program Files", StringComparison.OrdinalIgnoreCase) ||
        path.StartsWith(@"C:\Windows", StringComparison.OrdinalIgnoreCase);

    private static DetectionExceptionList Exceptions(params DetectionExceptionConfig[] entries)
        => DetectionExceptionList.Compile(entries, AdminOnly);

    private static int PointsOf(Sim sim, int pid, string ruleId)
        => sim.Engine.SnapshotOne(pid)?.ReasonLog.Where(r => r.RuleId == ruleId).Sum(r => r.Points) ?? 0;

    private static IReadOnlyList<ReasonEntry> Lines(Sim sim, int pid, string startsWith)
        => sim.Engine.SnapshotOne(pid)!.ReasonLog.Where(r => r.Text.StartsWith(startsWith, StringComparison.Ordinal)).ToList();

    /// <summary>An unsigned program installed where only administrators write: a path alone names it.</summary>
    private static Sim WithAgent(DetectionExceptionList? exceptions = null)
    {
        var sim = new Sim(Neutral);
        if (exceptions is not null) sim.Exceptions = exceptions;
        sim.Start(1000, 900, "agent.exe", Agent, Unsigned(true, Agent));
        return sim;
    }

    [Fact]
    public void An_exception_stops_one_rule_for_one_program_and_says_so_once()
    {
        var sim = WithAgent(Exceptions(new DetectionExceptionConfig { Rule = "builtin-run-key", Path = Agent, Note = "its tray icon" }));
        sim.Reg(1000, RunKey, "AgentTray");
        sim.Reg(1000, RunKey, "AgentUpdater");
        Assert.Equal(0, sim.Score(1000));                                  // 40 without the exception
        var line = Assert.Single(Lines(sim, 1000, "Not counted: your exception"));
        Assert.Equal(0, line.Points);
        Assert.Equal("builtin-run-key", line.RuleId);
        Assert.Contains("(its tray icon)", line.Text);
    }

    [Fact]
    public void An_excepted_rule_that_does_not_win_its_group_changes_nothing()
    {
        // The Run value is one observation: the built-in check (40) and the pack rule (25) describe it, and the heavier counts.
        var sim = WithAgent(Exceptions(new DetectionExceptionConfig { Rule = "run-key-write", Path = Agent }));
        sim.Reg(1000, RunKey, "AgentTray");
        Assert.Equal(40, sim.Score(1000));
    }

    [Fact]
    public void Every_other_rule_keeps_watching_the_excepted_program()
    {
        var sim = WithAgent(Exceptions(new DetectionExceptionConfig { Rule = "builtin-run-key", Path = Agent }));
        sim.Reg(1000, RunKey, "AgentTray");
        sim.File(1000, @"C:\ProgramData\Vendor\update.zip", "create");
        Assert.Equal(30, sim.Score(1000));
        // And the exception names this program only.
        var other = new Sim(Neutral) { Exceptions = sim.Exceptions };
        string copy = @"C:\Program Files\Other\agent.exe";
        other.Start(1000, 900, "agent.exe", copy, Unsigned(true, copy));
        other.Reg(1000, RunKey, "AgentTray");
        Assert.Equal(40, other.Score(1000));
    }

    [Fact]
    public void An_exception_for_a_script_host_holds_only_for_the_command_line_it_names()
    {
        var exceptions = Exceptions(new DetectionExceptionConfig
        {
            Rule = "powershell-stealth-flags", Path = Ps, CommandLineContains = @"\Scripts\nightly-report.ps1",
        });
        var named = new Sim(Neutral) { Exceptions = exceptions };
        named.Start(1000, 900, "powershell.exe", Ps, SignedAdmin("Microsoft Windows", Ps),
            "powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\\Ops\\Scripts\\nightly-report.ps1", trusted: true);
        Assert.Equal(0, PointsOf(named, 1000, "powershell-stealth-flags"));
        Assert.Single(Lines(named, 1000, "Not counted: your exception"));

        var other = new Sim(Neutral) { Exceptions = exceptions };
        other.Start(1000, 900, "powershell.exe", Ps, SignedAdmin("Microsoft Windows", Ps),
            "powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\\Users\\alex\\Downloads\\x.ps1", trusted: true);
        Assert.Equal(15, PointsOf(other, 1000, "powershell-stealth-flags"));
    }

    [Fact]
    public void A_reload_that_adds_an_exception_takes_back_what_the_rule_gave_a_running_process_once()
    {
        var sim = WithAgent();
        sim.Reg(1000, RunKey, "AgentTray");
        sim.File(1000, @"C:\ProgramData\Vendor\update.zip", "create");
        Assert.Equal(70, sim.Score(1000));
        Assert.Contains(sim.Verdicts, v => v.Snapshot.Pid == 1000 && v.Verdict == Verdict.Warn);

        var entry = new DetectionExceptionConfig { Rule = "builtin-run-key", Path = Agent, Note = "its tray icon" };
        sim.Exceptions = Exceptions(entry);
        Assert.DoesNotContain(sim.Engine.Snapshot(onlyContained: false), s => s.Pid == 1000);   // the row drops at once
        Assert.Equal(30, sim.Score(1000));
        var back = Assert.Single(Lines(sim, 1000, "Taken back: your exception"));
        Assert.Equal(-40, back.Points);

        sim.Exceptions = Exceptions(entry);                               // every reload compiles a new list
        sim.Engine.Snapshot(onlyContained: false);
        Assert.Equal(30, sim.Score(1000));

        // The warning was taken back with the points: a later climb past the warn score is told again.
        int before = sim.Verdicts.Count;
        sim.Dns(1000, "agent-update.duckdns.org");                         // a dynamic-DNS name: 40, to 70
        Assert.Contains(sim.Verdicts.Skip(before), v => v.Snapshot.Pid == 1000 && v.Verdict == Verdict.Warn);
    }

    [Fact]
    public void A_would_contain_row_whose_points_are_taken_back_no_longer_would()
    {
        var sim = WithAgent();
        sim.File(1000, Alex + @"\AppData\Local\Google\Chrome\User Data\Default\Login Data");
        sim.Reg(1000, RunKey, "AgentTray");
        Assert.Contains(sim.Verdicts, v => v.Snapshot.Pid == 1000 && v.Verdict == Verdict.Quarantine);
        Assert.True(sim.Engine.MarkContainmentSkipped(1000));             // monitor mode: reported, nothing frozen

        sim.Exceptions = Exceptions(new DetectionExceptionConfig { Rule = "browser-login-data-access", Path = Agent });
        var listed = sim.Engine.Snapshot(onlyContained: false);
        Assert.DoesNotContain(listed, s => s.Pid == 1000);
        var snap = sim.Engine.SnapshotOne(1000)!;
        Assert.Equal(40, snap.Score);
        Assert.False(snap.Contained);
        Assert.False(snap.ContainmentSkipped);
    }

    [Fact]
    public void The_host_loads_the_exceptions_and_names_each_entry_it_skips()
    {
        var sink = new CaptureSink();
        var list = Composition.LoadExceptions(new DetectionConfig
        {
            Exceptions = new[]
            {
                new DetectionExceptionConfig { Rule = "builtin-beacon", Path = Alex + @"\AppData\Local\Vendor\app.exe", Signer = "Vendor Ltd" },
                new DetectionExceptionConfig { Rule = "builtin-beacon", Path = "app.exe" },
            }
        }, new Logger(sink));
        Assert.Equal(1, list.Count);
        Assert.Contains(sink.Messages, m => m.Contains("skipped") && m.Contains("app.exe"));
    }

    private sealed class CaptureSink : IEventSink
    {
        private readonly List<string> _messages = new();
        public void Emit(BruceEvent e) { lock (_messages) _messages.Add(e.Message); }
        public void Dispose() { }
        public string[] Messages { get { lock (_messages) return _messages.ToArray(); } }
    }
}
