using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Gui.ViewModels;
using BruceEDR.Memory;
using BruceEDR.Response;
using BruceEDR.Security;
using BruceEDR.Telemetry;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// Turning on enforce mode while monitoring. It used to re-arm every process monitor mode had listed as "Would contain", false
/// positives included, without a word, and the question said processes are ended only "if auto-kill is on". The question now names
/// them and offers three answers; "leave them as reported" skips the re-arm for that one switch. The host runs with no monitors and
/// invented pids that cannot exist, so an attempted suspend shows as "suspend failed".
/// </summary>
public sealed class EnforceSwitchTests : IDisposable
{
    private readonly List<BruceHost> _hosts = new();

    public void Dispose()
    {
        foreach (var h in _hosts) { try { h.Dispose(); } catch { } }
    }

    // ------------------------------------------------------------------ the words and the answers

    [Fact]
    public void The_question_says_the_playbook_ends_credential_theft_without_auto_kill()
    {
        string plain = EnforcePrompt.Plain();
        Assert.Contains("credential theft at a score of 90 or more, even with auto-kill off", plain);
        Assert.Contains("with auto-kill on it ends every contained process", plain);
        Assert.DoesNotContain("if auto-kill is on, end processes", plain);
        Assert.EndsWith("Turn on enforce mode?", plain);
    }

    [Fact]
    public void While_monitoring_it_names_the_would_contain_processes_and_offers_three_answers()
    {
        var running = Enumerable.Range(1, 14).Select(i => $"app{i}.exe (pid {7000 + i})").ToArray();
        string text = EnforcePrompt.WithRunning(running);
        Assert.Contains("14 running processes are listed as \"Would contain\" now:", text);
        Assert.Contains("    app1.exe (pid 7001)", text);
        Assert.Contains("    app12.exe (pid 7012)", text);
        Assert.DoesNotContain("app13.exe", text);
        Assert.Contains("    and 2 more", text);
        Assert.Contains("contains each of them the next time it acts, false positives included", text);
        Assert.Contains("Yes: contain them if they act again.", text);
        Assert.Contains("No: leave them as reported. Enforce mode applies to new detections only.", text);
        Assert.Contains("Cancel: allow them, or stop one rule for them, on the Dashboard first. Nothing is saved.", text);
        Assert.Contains("1 running process is listed", EnforcePrompt.WithRunning(new[] { "a.exe (pid 1)" }));
    }

    [Theory]
    [InlineData(true, PromptAnswer.Yes, EnforceChoice.ContainIfTheyAct)]
    [InlineData(true, PromptAnswer.No, EnforceChoice.LeaveReported)]
    [InlineData(true, PromptAnswer.Cancel, EnforceChoice.AllowFirst)]
    [InlineData(false, PromptAnswer.Yes, EnforceChoice.Confirmed)]
    [InlineData(false, PromptAnswer.No, EnforceChoice.Declined)]
    [InlineData(false, PromptAnswer.Cancel, EnforceChoice.Declined)]
    public void Each_answer_means_one_thing(bool withRunning, PromptAnswer answer, EnforceChoice choice)
        => Assert.Equal(choice, EnforcePrompt.Map(withRunning, answer));

    // ------------------------------------------------------------------ the host

    private sealed class RecordingSink : IEventSink
    {
        private readonly List<BruceEvent> _events = new();
        public void Emit(BruceEvent e) { lock (_events) _events.Add(e); }
        public void Dispose() { }
        public bool Any(string level, string fragment)
        {
            lock (_events) return _events.Any(e => e.Level == level && e.Message.Contains(fragment, StringComparison.OrdinalIgnoreCase));
        }
    }

    private sealed class NullScanner : IMemoryScanner
    {
        public IReadOnlyList<string> Scan(int pid) => Array.Empty<string>();
    }

    private BruceHost NewHost(RecordingSink sink, params string[] watchlisted)
    {
        var log = new Logger(sink);
        var response = new ResponseManager(log, new AuthenticodeVerifier(new AllowlistConfig()));
        var entries = watchlisted.Select(v => new WatchlistEntryConfig { Value = v, Match = "name", Action = "quarantine" });
        var engine = new DetectionEngine(new EngineOptions { WarnThreshold = 40, QuarantineThreshold = 70, TrustDiscount = 30 }, _ => false,
            new EngineDependencies { Watchlist = Watchlist.Compile(entries), ResolveProcessName = null });
        var host = new BruceHost(engine, response, new NullScanner(), log, new BruceHostOptions
        {
            StartMonitors = false, EnableExtendedMonitors = false, MonitorOnly = true,
        });
        _hosts.Add(host);
        host.Start();
        return host;
    }

    private static Signal Sig(int pid, string name, SignalKind kind = SignalKind.ProcessStart, int atSeconds = 0) => new()
    {
        Kind = kind, Pid = pid, ProcessName = name, ImagePath = @"C:\t\" + name,
        TimestampUtc = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc).AddSeconds(atSeconds),
    };

    private static bool WaitFor(Func<bool> condition, int millis = 5000)
    {
        var sw = System.Diagnostics.Stopwatch.StartNew();
        while (sw.ElapsedMilliseconds < millis)
        {
            if (condition()) return true;
            Thread.Sleep(10);
        }
        return condition();
    }

    [Fact]
    public void Leave_them_as_reported_skips_the_rearm_and_contains_only_new_detections()
    {
        var sink = new RecordingSink();
        var host = NewHost(sink, "flagged.exe", "later.exe");
        host.Submit(Sig(889_001, "flagged.exe"));
        Assert.True(WaitFor(() => host.ListProfiles(onlyContained: false).Any(p => p.Pid == 889_001 && p.ContainmentSkipped)));

        host.KeepReportedOnNextEnforce();
        host.SetMonitorOnly(false);
        Assert.True(sink.Any("INFO", "processes flagged in monitor mode stay reported"));
        Thread.Sleep(300);   // a re-arm, had one been posted, has run by now
        Assert.False(sink.Any("INFO", "will be contained if they act again"));
        Assert.Contains(host.ListProfiles(onlyContained: false), p => p.Pid == 889_001 && p.ContainmentSkipped);

        // The reported process acts again: it stays reported. A new detection is contained.
        host.Submit(Sig(889_001, "flagged.exe", SignalKind.NetworkConnect, atSeconds: 5));
        host.Submit(Sig(889_002, "later.exe", atSeconds: 6));
        Assert.True(WaitFor(() => sink.Any("ACTION", "pid 889002 suspend failed")), "a new detection was not sent for containment");
        Assert.False(sink.Any("ACTION", "pid 889001 suspend failed"), "a process left as reported was contained");
    }

    [Fact]
    public void Without_the_choice_switching_rearms_as_before_and_the_choice_lasts_one_switch()
    {
        var sink = new RecordingSink();
        var host = NewHost(sink, "flagged.exe");
        host.Submit(Sig(889_011, "flagged.exe"));
        Assert.True(WaitFor(() => host.ListProfiles(onlyContained: false).Any(p => p.Pid == 889_011 && p.ContainmentSkipped)));

        host.KeepReportedOnNextEnforce();
        host.KeepReportedOnNextEnforce(false);   // the save that was to switch failed: withdrawn
        host.SetMonitorOnly(false);
        Assert.True(WaitFor(() => sink.Any("INFO", "will be contained if they act again")), "the default switch did not re-arm");
        Assert.False(sink.Any("INFO", "stay reported"));
    }

    // ------------------------------------------------------------------ the wiring

    private static string Gui(params string[] parts)
        => File.ReadAllText(TeachingFixtures.RepoFile(new[] { "gui", "BruceEDR.Gui" }.Concat(parts).ToArray()));

    [Fact]
    public void Settings_asks_with_the_running_list_and_tells_the_engine_before_the_file_changes()
    {
        string settings = Gui("ViewModels", "SettingsViewModel.cs");
        Assert.Contains("SetupViewModel.ConfirmEnforceMode(\"Turn on enforce mode\", running)", settings);
        Assert.Contains("case EnforceChoice.AllowFirst:", settings);
        int keep = settings.IndexOf("if (leftReported > 0) KeepReportedOnEnforce?.Invoke(true);", StringComparison.Ordinal);
        int save = settings.IndexOf("try { ConfigLoader.Save(onDisk, _configPath); }", StringComparison.Ordinal);
        Assert.True(keep > 0 && save > keep, "the engine is told before the file it reloads changes");
        Assert.Contains("if (leftReported > 0) KeepReportedOnEnforce?.Invoke(false);", settings);

        string setup = Gui("ViewModels", "SetupViewModel.cs");
        Assert.Contains("MessageBoxButton.YesNoCancel, MessageBoxImage.Warning, MessageBoxResult.Cancel)", setup);   // Cancel saves nothing, and is the default
        Assert.Contains("EnforcePrompt.Plain()", setup);

        string vm = Gui("ViewModels", "MainViewModel.cs");
        Assert.Contains("Settings.WouldContainNow = WouldContainNow;", vm);
        Assert.Contains("Settings.KeepReportedOnEnforce = keep => _host?.KeepReportedOnNextEnforce(keep);", vm);
    }
}
