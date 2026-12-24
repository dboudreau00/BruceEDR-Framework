using System.Collections.Concurrent;
using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Memory;
using BruceEDR.Response;
using BruceEDR.Security;
using BruceEDR.Telemetry;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// The outbound block of a containment is a firewall rule on the program's path: who it hits, whether it is really there, and what a
/// release takes back. Every firewall here is a stand-in, and so is netsh: no test changes the real one.
/// </summary>
public sealed class ProgramBlockTests : IDisposable
{
    private readonly List<BruceHost> _hosts = new();
    public void Dispose() { foreach (var h in _hosts) h.Dispose(); }

    private const string App = @"C:\Users\u\AppData\Local\App\app.exe";

    private sealed class FakeFirewall : IFirewallRuleStore
    {
        public readonly List<(string Name, string Program)> Rules = new();
        public bool AddingFails;
        public IReadOnlyList<string> RuleNames() => Rules.Select(r => r.Name).ToArray();
        public IReadOnlyList<(string Name, string Program)> BlockRules() => Rules.Where(r => FirewallCleanup.IsBlockRule(r.Name)).ToArray();
        public void Remove(string name) { int at = Rules.FindIndex(r => r.Name == name); if (at >= 0) Rules.RemoveAt(at); }
        public void AddOutboundBlock(string name, string program)
        {
            if (AddingFails) throw new UnauthorizedAccessException("no");
            Rules.Add((name, program));
        }
    }

    /// <summary>netsh as it behaves on a busy PC: it runs out of time, after it has added the rule or before.</summary>
    private static ResponseManager.FirewallWays Ways(FakeFirewall firewall, bool netshWorks = true, bool addsBeforeItTimesOut = false, string? ignored = null)
        => new(() => firewall, args =>
        {
            if (netshWorks || addsBeforeItTimesOut)
                firewall.Rules.Add((args.First(a => a.StartsWith("name=")).Substring(5), args.First(a => a.StartsWith("program=")).Substring(8)));
            return netshWorks ? (true, "", 0, "Ok.") : (false, "netsh timed out after 5000 ms", -1, "");
        }, () => ignored);

    // ------------------------------------------------------------------ is it there

    [Theory]
    [InlineData(true, false)]
    [InlineData(false, true)]    // it had added the rule and was then ended: this was reported as "NOT added"
    [InlineData(false, false)]   // it was ended before it added anything: nothing blocked the program
    public void A_block_is_added_once_and_reported_as_the_firewall_has_it(bool netshWorks, bool addsBeforeItTimesOut)
    {
        var firewall = new FakeFirewall();
        var r = ResponseManager.BlockProgramOutbound(App, 1234, ways: Ways(firewall, netshWorks, addsBeforeItTimesOut));
        Assert.True(r.Ok, r.Message);
        Assert.Equal(("BruceEDR Block app.exe 1234", App), Assert.Single(firewall.Rules));
    }

    [Fact]
    public void A_block_that_neither_way_can_add_is_a_failure_with_both_reasons()
    {
        var r = ResponseManager.BlockProgramOutbound(App, 1234, ways: Ways(new FakeFirewall { AddingFails = true }, netshWorks: false));
        Assert.False(r.Ok);
        Assert.Contains("netsh timed out", r.Message);
        Assert.Contains("interface failed as well", r.Message);
    }

    [Fact]
    public void Where_group_policy_ignores_local_rules_no_block_is_claimed()
    {
        var firewall = new FakeFirewall();
        var r = ResponseManager.BlockProgramOutbound(App, 1234, ways: Ways(firewall, ignored: "Group Policy controls the firewall of this PC and ignores the rules made on it"));
        Assert.False(r.Ok);
        Assert.Contains("Group Policy", r.Message);
        Assert.Empty(firewall.Rules);
    }

    // ------------------------------------------------------------------ who it hits

    private static ProfileSnapshot Snap(bool watchlisted = false) => new()
    {
        Pid = 3_900_000, ProcessName = "chrome.exe", ImagePath = Path.Combine(Environment.SystemDirectory, "ping.exe"), Score = 105, Trusted = false, Contained = true,
        SuspendedByAnalyst = true, Terminated = false, Reasons = Array.Empty<string>(), StagedArchives = Array.Empty<string>(),
        FirstSeenUtc = DateTime.UtcNow, LastUpdatedUtc = DateTime.UtcNow, ContainmentRequired = watchlisted
    };

    [Theory]
    [InlineData(true, true, false, false)]    // installed, frozen, a verdict on behaviour: freezing this one is enough
    [InlineData(true, false, false, true)]    // it could not be frozen
    [InlineData(true, true, true, true)]      // the owner put it on the watchlist by hand
    [InlineData(false, true, false, true)]    // a program one user dropped somewhere
    public void An_installed_program_is_not_cut_off_for_everyone_when_the_process_is_frozen(bool installed, bool frozen, bool watchlisted, bool blocked)
    {
        var asked = new List<string>();
        var response = new ResponseManager(new Logger(new Sink(), TextWriter.Null, null), new AuthenticodeVerifier(new AllowlistConfig()))
        {
            IsInstalled = _ => installed,
            BlockProgram = (path, _, _) => { asked.Add(path); return ActionResult.Success("blocked"); }
        };

        var outcome = response.Contain(Snap(watchlisted), alreadySuspended: frozen, autoKill: false, quarantineFiles: false);

        Assert.Equal(blocked ? 1 : 0, asked.Count);
        Assert.Equal(0, outcome.FailedSteps);
        if (blocked) Assert.Contains("outbound network blocked", outcome.Summary);
        else Assert.Contains("no outbound block: the program is installed for every user of this PC", outcome.Summary);
    }

    // ------------------------------------------------------------------ what a release takes back

    [Fact]
    public void A_release_says_when_another_contained_process_keeps_the_program_offline_and_clears_what_ended_ones_left()
    {
        var firewall = new FakeFirewall();
        firewall.Rules.Add(("BruceEDR Block app.exe 1111", App));
        firewall.Rules.Add(("BruceEDR Block app.exe 2222", App));
        firewall.Rules.Add(("BruceEDR Block app.exe 3333", App.ToUpperInvariant()));
        firewall.Rules.Add(("BruceEDR Block app.exe 4444", @"C:\Other\app.exe"));
        firewall.Rules.Add(("Company rule", App));
        var ways = Ways(firewall);

        var first = ResponseManager.ReleaseOutboundBlock(1111, App, ways, stillRuns: (pid, _) => pid == 2222);
        Assert.True(first is { Ok: true, Incomplete: true }, first.Message);
        Assert.Contains("still offline", first.Message);
        Assert.Contains("pid 2222", first.Message);
        Assert.DoesNotContain("3333", first.Message);
        Assert.Equal(new[] { "BruceEDR Block app.exe 2222", "BruceEDR Block app.exe 4444", "Company rule" }, firewall.RuleNames());

        var last = ResponseManager.ReleaseOutboundBlock(2222, App, ways, stillRuns: (_, _) => false);
        Assert.True(last is { Ok: true, Incomplete: false }, last.Message);
        Assert.Equal(new[] { "BruceEDR Block app.exe 4444", "Company rule" }, firewall.RuleNames());
    }

    private sealed class Sink : IEventSink
    {
        private readonly ConcurrentQueue<BruceEvent> _events = new();
        public void Emit(BruceEvent e) => _events.Enqueue(e);
        public BruceEvent[] All() => _events.ToArray();
        public void Dispose() { }
    }

    private sealed class NullScanner : IMemoryScanner { public IReadOnlyList<string> Scan(int pid) => Array.Empty<string>(); }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void A_release_of_a_row_whose_pid_passed_on_still_lifts_its_block(bool anotherBlockIsLeft)
    {
        const int pid = 3_910_000;
        var lifted = new ConcurrentQueue<(int, string)>();
        var log = new Logger(new Sink(), TextWriter.Null, null);
        var engine = new DetectionEngine(new EngineOptions { WarnThreshold = 40, QuarantineThreshold = 70 }, _ => false, new EngineDependencies { ResolveProcessName = null });
        var host = new BruceHost(engine, new ResponseManager(log, new AuthenticodeVerifier(new AllowlistConfig())), new NullScanner(), log, new BruceHostOptions
        {
            StartMonitors = false, EnableExtendedMonitors = false, MonitorOnly = false, RefuseContainment = _ => null,
            SuspendProcess = (p, _) => ActionResult.Success($"pid {p} suspended"),
            Playbook = new Playbook(new[] { new PlaybookRule { Name = "t", MinScore = 70, Actions = new[] { PlaybookAction.Suspend } } }),
            ReleaseBlock = (p, file) =>
            {
                lifted.Enqueue((p, file));
                return anotherBlockIsLeft ? ActionResult.Partial("removed; the program is still offline") : ActionResult.Success("removed");
            }
        });
        _hosts.Add(host);
        host.Start();
        var t = DateTime.UtcNow;
        host.Submit(new Signal { Kind = SignalKind.ProcessStart, Pid = pid, ProcessName = "app.exe", ImagePath = App, TimestampUtc = t });
        host.Submit(new Signal { Kind = SignalKind.FileCreate, Pid = pid, TimestampUtc = t.AddMilliseconds(1), FilePath = @"C:\Users\u\AppData\Local\Google\Chrome\User Data\Default\Login Data" });
        host.Submit(new Signal { Kind = SignalKind.FileCreate, Pid = pid, TimestampUtc = t.AddMilliseconds(2), FilePath = @"C:\Users\u\AppData\Local\Temp\loot.zip" });
        Assert.True(SpinWait.SpinUntil(() => host.ListProfiles(false).Any(p => p.Pid == pid && p.Contained), 30_000));
        long generation = host.ListProfiles(false).First(p => p.Pid == pid).Generation;
        host.Submit(new Signal { Kind = SignalKind.ProcessStop, Pid = pid, ProcessName = "app.exe", TimestampUtc = t.AddSeconds(5) });
        host.Submit(new Signal { Kind = SignalKind.ProcessStart, Pid = pid, ProcessName = "notes.exe", ImagePath = @"C:\Users\u\notes.exe", TimestampUtc = t.AddSeconds(6) });
        Assert.True(SpinWait.SpinUntil(() => host.Info(pid).Message.Contains("notes.exe"), 30_000));

        var r = host.Resume(pid, generation);

        Assert.True(r.Ok, r.Message);
        Assert.Equal(anotherBlockIsLeft, r.Incomplete);
        Assert.Contains("app.exe", r.Message);
        Assert.Contains("already exited", r.Message);
        Assert.Equal((pid, App), Assert.Single(lifted));
        // A row nobody knows any more is still refused.
        Assert.False(host.Resume(pid, generation + 5_000).Ok);
        Assert.Single(lifted);
    }
}
