using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Gui.ViewModels;
using BruceEDR.Security.Scan;
using BruceEDR.Telemetry;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>What the app's pages said that was not so: a removed exception, a second watchlist row, a stopped Forwarder.</summary>
public sealed class GuiStatusFollowUpTests : IDisposable
{
    private const string Agent = @"C:\Program Files\Vendor\Agent\agent.exe";
    private static readonly DateTime T = new(2026, 12, 24, 9, 0, 0, DateTimeKind.Utc);
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "bruce-followup-" + Guid.NewGuid().ToString("N"));

    public GuiStatusFollowUpTests() => Directory.CreateDirectory(_dir);
    public void Dispose() { try { Directory.Delete(_dir, true); } catch { } }

    private static ProfileSnapshot Row(string id, string image) => new()
    {
        Pid = 1000, ProcessName = Path.GetFileName(image), ImagePath = image, IncidentId = id, Generation = 1, FirstSeenUtc = T, LastUpdatedUtc = T,
        Score = 40, Trusted = false, Contained = false, SuspendedByAnalyst = false, Terminated = false, Reasons = Array.Empty<string>(),
        StagedArchives = Array.Empty<string>(),
        ReasonLog = new[] { new ReasonEntry { Points = 40, Text = "Run key", RuleId = "builtin-run-key", TimeUtc = T } },
    };

    private static void Mark(ReviewedIncidents aside, ProfileSnapshot row, string reason)
        => aside.Mark(row.IncidentId, row.Generation, row.ImagePath, row.Techniques, row.ReasonLog.Select(r => r.RuleId), reason, T);

    [Fact]
    public void Removing_an_exception_lists_what_it_took_off_the_Dashboard_again()
    {
        string config = Path.Combine(_dir, "bruce.config.json");
        static bool AdminOnly(string p) => new GuiAllowTests.FakeFacts().AdminOnly(p);
        ExceptionFile.Add(config, new DetectionExceptionConfig { Rule = "builtin-run-key", Path = Agent }, AdminOnly, "agent.exe");

        var aside = new ReviewedIncidents(nowUtc: T);
        var row = Row("BR-1", Agent);
        var reviewed = Row("BR-2", Agent);
        var other = Row("BR-3", @"C:\Program Files\Other\other.exe");
        Mark(aside, row, ReviewedIncidents.Excepted);
        Mark(aside, reviewed, ReviewedIncidents.FalsePositive);
        Mark(aside, other, ReviewedIncidents.Excepted);
        Assert.Equal(ReviewState.Hidden, aside.Check(row));

        var list = new ExceptionList(config, AdminOnly) { Confirm = _ => false };
        list.Removed += r => aside.ForgetExcepted(r.Config.Path);          // as MainViewModel does
        list.Reload();
        list.Remove(list.Rows.Single());
        Assert.Equal(ReviewState.Hidden, aside.Check(row));                // answered No: nothing was removed
        list.Confirm = null;
        list.Remove(list.Rows.Single());

        Assert.Equal(ReviewState.Listed, aside.Check(row));
        Assert.Equal(ReviewState.Hidden, aside.Check(reviewed));           // a false positive stays one
        Assert.Equal(ReviewState.Hidden, aside.Check(other));
        Assert.Contains("WatchlistEditor.Exceptions.Removed += row => { if (_setAside.ForgetExcepted(row.Config.Path) > 0) SaveSetAside(); };",
            File.ReadAllText(TeachingFixtures.RepoFile("gui", "BruceEDR.Gui", "ViewModels", "MainViewModel.cs")));
    }

    [Fact]
    public void An_exception_that_names_only_a_hash_brings_back_every_row_an_exception_hid()
    {
        var aside = new ReviewedIncidents(nowUtc: T);
        Mark(aside, Row("BR-1", Agent), ReviewedIncidents.Excepted);
        Mark(aside, Row("BR-2", Agent), ReviewedIncidents.FalsePositive);
        Assert.Equal(1, aside.ForgetExcepted(""));
        Assert.Equal(1, aside.Count);
    }

    [Fact]
    public void A_second_watchlist_row_for_the_same_name_is_named_as_one_the_engine_drops()
    {
        static WatchlistEntryConfig E(string value, string action, bool enabled = true) => new() { Match = "name", Value = value, Action = action, Enabled = enabled };
        var problems = WatchlistCheck.Duplicates(new[]
        {
            E("anydesk.exe", "warn"), E("AnyDesk", "quarantine"), E("anydesk.exe", "quarantine", enabled: false), E("teamviewer.exe", "warn"), E("", "warn"),
        });
        Assert.Equal("", problems[0]);
        Assert.Contains("anydesk.exe comes first (warn)", problems[1]);
        Assert.All(problems.Skip(2), p => Assert.Equal("", p));
        Assert.Contains("WatchlistCheck.Duplicates(", File.ReadAllText(TeachingFixtures.RepoFile("gui", "BruceEDR.Gui", "ViewModels", "WatchlistViewModel.cs")));
    }

    private sealed class Fixed(IntegrationsFacts facts) : IIntegrationsSource
    {
        public IntegrationsFacts Read() => facts;
        public FileScanReport Scan(string filePath, CancellationToken cancel) => new();
        public OutputTestRun SendTestEvent() => new("", Array.Empty<OutputTestResult>());
        public string? SaveScanSwitches(ScanSwitches switches) => null;
    }

    [Theory]
    [InlineData(true, true, "On", "Encrypted (TLS)")]
    [InlineData(true, false, "Not sent", "Nothing is sent to syslog or the webhook until it runs")]
    [InlineData(false, false, "Not sent", "which is not installed")]
    public async Task Syslog_and_the_webhook_are_On_only_while_the_Forwarder_runs(bool installed, bool running, string state, string words)
    {
        var t = new TelemetryConfig();
        t.Syslog.Enabled = t.Webhook.Enabled = true;
        t.Syslog.Protocol = "tls";
        var vm = new IntegrationsViewModel(new Fixed(new IntegrationsFacts { Telemetry = t, ForwarderInstalled = installed, ForwarderRunning = running }));
        await vm.RefreshAsync();
        var syslog = vm.Outputs.Single(o => o.Name == "Syslog");
        Assert.Equal(state, syslog.State);
        Assert.Contains(words, syslog.Detail);
        Assert.Equal(state, vm.Outputs.Single(o => o.Name == "Webhook").State);
        Assert.Contains("ForwarderRunning = ForwarderRuns(),", File.ReadAllText(TeachingFixtures.RepoFile("gui", "BruceEDR.Gui", "Services", "IntegrationsSource.cs")));
    }
}
