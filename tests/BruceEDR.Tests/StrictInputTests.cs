using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Hosting;
using BruceEDR.Response;
using BruceEDR.Security;
using BruceEDR.Telemetry;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// Wrong input is refused or reported, never quietly turned into different behaviour. These tests
/// feed the loaders the mistakes an operator really makes (a mistyped key, a missing action, a
/// value in the wrong place) and check that what comes back is a message naming the mistake, not a
/// guess. Each one started life as a probe that failed on 3.4.6.
/// </summary>
[Collection(ReplayAloneCollection.Name)]   // its self-test facts replay the shipped scenarios with their rule: expectations
public sealed partial class StrictInputTests : IDisposable
{
    private readonly List<string> _tempDirs = new();
    private readonly List<BruceHost> _hosts = new();

    public void Dispose()
    {
        foreach (var h in _hosts) { try { h.Dispose(); } catch { } }
        foreach (var d in _tempDirs) { try { Directory.Delete(d, recursive: true); } catch { } }
    }

    private string TempDir()
    {
        string d = Path.Combine(Path.GetTempPath(), "bruce-strict-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(d);
        _tempDirs.Add(d);
        return d;
    }

    private string WriteConfig(string json)
    {
        string path = Path.Combine(TempDir(), "bruce.config.json");
        File.WriteAllText(path, json);
        return path;
    }

    private BruceConfig Load(string json, List<string>? messages = null)
        => ConfigLoader.Load(WriteConfig(json), messages is null ? null : messages.Add);

    private sealed class RecordingSink : IEventSink
    {
        public readonly List<BruceEvent> Events = new();
        public void Emit(BruceEvent e) { lock (Events) Events.Add(e); }
        public void Dispose() { }
        public bool Any(string level, string fragment)
        {
            lock (Events)
                return Events.Any(e => e.Level == level && e.Message.Contains(fragment, StringComparison.OrdinalIgnoreCase));
        }
    }

    private sealed class NullScanner : IMemoryScanner
    {
        public IReadOnlyList<string> Scan(int pid) => Array.Empty<string>();
    }

    private static bool WaitFor(Func<bool> condition, int millis = 3000)
    {
        var sw = System.Diagnostics.Stopwatch.StartNew();
        while (sw.ElapsedMilliseconds < millis)
        {
            if (condition()) return true;
            Thread.Sleep(10);
        }
        return condition();
    }

    // ================================================================ watchlist action

    [Theory]
    [InlineData("{\"match\":\"name\",\"value\":\"vlc.exe\",\"actoin\":\"warn\",\"note\":\"I only want to be told\"}")]   // key mistyped
    [InlineData("{\"match\":\"name\",\"value\":\"vlc.exe\"}")]                                                          // key missing
    [InlineData("{\"match\":\"name\",\"value\":\"vlc.exe\",\"action\":null}")]
    [InlineData("{\"match\":\"name\",\"value\":\"vlc.exe\",\"action\":\"\"}")]
    [InlineData("{\"match\":\"name\",\"value\":\"vlc.exe\",\"action\":\"  \"}")]
    [InlineData("{\"match\":\"name\",\"value\":\"vlc.exe\",\"action\":\"warning\"}")]                                   // value mistyped
    public void A_watchlist_entry_with_no_usable_action_is_rejected_by_name_and_never_armed(string entry)
    {
        var cfg = Load("{\"watchlist\":{\"entries\":[" + entry + "]}}");
        var errors = new List<string>();

        var list = Watchlist.Compile(cfg.Watchlist.Entries, errors.Add);

        Assert.Equal(0, list.Count);
        Assert.DoesNotContain(list.Entries, e => e.Action == WatchAction.Quarantine);
        var message = Assert.Single(errors);
        Assert.Contains("vlc.exe", message);
        Assert.Contains("action", message, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Nothing is done", message);
    }

    [Theory]
    [InlineData("quarantine", WatchAction.Quarantine)]
    [InlineData("contain", WatchAction.Quarantine)]
    [InlineData(" Block ", WatchAction.Quarantine)]
    [InlineData("warn", WatchAction.Warn)]
    [InlineData("alert", WatchAction.Warn)]
    [InlineData("score", WatchAction.Score)]
    public void A_watchlist_entry_with_a_written_action_still_arms_as_written(string action, WatchAction expected)
    {
        var list = Watchlist.Compile(new[] { new WatchlistEntryConfig { Value = "vlc.exe", Action = action } });

        Assert.Equal(expected, Assert.Single(list.Entries).Action);
    }

    [Fact]
    public void An_unfinished_watchlist_entry_in_a_config_file_is_logged_as_a_warning_and_the_program_is_left_alone()
    {
        // The probe for 3.4.6: the entry below was armed as quarantine, and in enforce mode
        // vlc.exe would have been suspended, firewalled and put in the vault. Cross the seam
        // the review found missing: config file -> host log -> the response worker.
        var cfg = Load("{\"watchlist\":{\"entries\":[{\"match\":\"name\",\"value\":\"vlc.exe\",\"actoin\":\"warn\"}]}}");
        var sink = new RecordingSink();
        var log = new Logger(sink);

        var watchlist = Composition.LoadWatchlist(cfg.Watchlist, log);

        Assert.Equal(0, watchlist.Count);
        Assert.True(sink.Any("WARN", "vlc.exe"), "the rejected entry did not reach the event feed as a warning");

        var response = new ResponseManager(log, new AuthenticodeVerifier(new AllowlistConfig()));
        var engine = new DetectionEngine(new EngineOptions(), _ => false,
            new EngineDependencies { Watchlist = watchlist, ResolveProcessName = null });
        var host = new BruceHost(engine, response, new NullScanner(), log,
            new BruceHostOptions { StartMonitors = false, EnableExtendedMonitors = false });
        _hosts.Add(host);
        host.Start();

        host.Submit(new Signal
        {
            Kind = SignalKind.ProcessStart, Pid = 777_901, ProcessName = "vlc.exe", ImagePath = @"C:\t\vlc.exe",
            TimestampUtc = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc),
        });

        Thread.Sleep(300);   // give the worker the chance it would have needed to act
        Assert.False(sink.Any("ACTION", "Suspend"), "a program with no watchlist action was sent for containment");
        Assert.False(sink.Any("ACTION", "suspend failed"));
    }

    // ================================================================ who is trusted

    private const string NotepadPath = @"C:\Windows\System32\notepad.exe";

    private static bool Trusts(BruceConfig cfg, string file)
        => new AuthenticodeVerifier(cfg.Allowlist).IsTrustedFile(file);

    [Fact]
    public void The_default_config_trusts_a_microsoft_signed_program()
    {
        // The baseline every allowlist case is measured against, so a machine that cannot verify
        // notepad.exe fails here instead of looking like a failure of the loader.
        Assert.True(Trusts(Load("{}"), NotepadPath));
    }

    [Theory]
    [InlineData("{\"allowlist\":{\"publishers\":null}}", "allowlist.publishers")]
    [InlineData("{\"allowlist\":{\"thumbprints\":null}}", "allowlist.thumbprints")]
    [InlineData("{\"allowlist\":null}", "allowlist")]
    public void A_null_in_the_allowlist_does_not_mean_trust_nothing_and_is_reported(string json, string setting)
    {
        var messages = new List<string>();
        var cfg = Load(json, messages);

        Assert.NotNull(cfg.Allowlist.Publishers);
        Assert.NotNull(cfg.Allowlist.Thumbprints);
        Assert.Contains("Microsoft Windows", cfg.Allowlist.Publishers);
        Assert.Contains(messages, m => m.Contains(setting) && m.Contains("null"));
        Assert.Contains(cfg.Issues, i => i.Message.Contains(setting));
        Assert.True(Trusts(cfg, NotepadPath), "notepad.exe, signed by Microsoft Windows, was left untrusted");
    }

    [Fact]
    public void A_publisher_name_with_a_space_on_the_end_is_trimmed_and_the_trim_is_reported()
    {
        var cfg = Load("{\"allowlist\":{\"publishers\":[\"Microsoft Windows \", \"  \", null, \"microsoft windows\"]}}");

        Assert.Equal(new[] { "Microsoft Windows" }, cfg.Allowlist.Publishers);
        Assert.Contains(cfg.Issues, i => i.Message.Contains("'Microsoft Windows '") && i.Message.Contains("spaces"));
        Assert.Contains(cfg.Issues, i => i.Message.Contains("blank entry"));
        Assert.True(Trusts(cfg, NotepadPath));
    }

    [Theory]
    [InlineData("{\"allowlist\":{\"publishers\":[]}}")]
    [InlineData("{\"allowlist\":{\"publishers\":[\"Microsoft Windows\"],\"allowSubjectMatch\":false}}")]
    public void An_allowlist_that_trusts_nobody_says_so_even_when_the_file_asked_for_it(string json)
    {
        var cfg = Load(json);

        var issue = Assert.Single(cfg.Issues, i => i.Message.Contains("no program is trusted"));
        Assert.False(issue.IsError);
        Assert.False(Trusts(cfg, NotepadPath));
    }

    [Fact]
    public void A_pinned_thumbprint_alone_is_a_deliberate_allowlist_and_draws_no_warning()
    {
        var cfg = Load("{\"allowlist\":{\"publishers\":[],\"thumbprints\":[\"0123456789ABCDEF0123456789ABCDEF01234567\"]}}");

        Assert.Empty(cfg.Issues);
    }

    // ================================================================ null sections

    [Theory]
    [InlineData("{\"detection\":null}", "detection")]
    [InlineData("{\"allowlist\":null}", "allowlist")]
    [InlineData("{\"telemetry\":null}", "telemetry")]
    [InlineData("{\"service\":null}", "service")]
    [InlineData("{\"intel\":null}", "intel")]
    [InlineData("{\"response\":null}", "response")]
    [InlineData("{\"api\":null}", "api")]
    [InlineData("{\"api\":{\"control\":null}}", "api.control")]
    [InlineData("{\"api\":{\"studio\":null}}", "api.studio")]
    [InlineData("{\"telemetry\":{\"syslog\":null}}", "telemetry.syslog")]
    [InlineData("{\"telemetry\":{\"webhook\":null}}", "telemetry.webhook")]
    [InlineData("{\"watchlist\":null}", "watchlist")]
    [InlineData("{\"watchlist\":{\"entries\":null}}", "watchlist.entries")]
    public void A_null_section_loads_as_its_defaults_and_names_itself_instead_of_crashing_later(string json, string section)
    {
        var cfg = Load(json);

        Assert.Contains(cfg.Issues, i => i.Message.Contains("'" + section + "'") && i.Message.Contains("null"));

        // Everything the start-up path dereferences, which is what used to throw.
        var log = new Logger(new RecordingSink());
        _ = Composition.BuildEngineOptions(cfg, cfg.Detection.AutoKill);
        _ = Composition.LoadIntel(cfg.Intel, log);
        _ = Composition.LoadWatchlist(cfg.Watchlist, log);
        _ = Composition.LoadSafeProcesses(cfg.Response, log);
        _ = new AuthenticodeVerifier(cfg.Allowlist);
        Assert.NotNull(cfg.Telemetry.Syslog);
        Assert.NotNull(cfg.Telemetry.Webhook);
        Assert.NotNull(cfg.Api.Control);
        Assert.NotNull(cfg.Api.Studio);
        Assert.NotNull(cfg.Watchlist.Entries);
    }

    [Fact]
    public void Setting_up_again_on_a_config_with_a_null_section_changes_it_and_does_not_crash_after_the_backup()
    {
        string path = WriteConfig("{\"allowlist\":null,\"response\":{\"mode\":\"enforce\"}}");

        var result = SetupReset.Run(path, clearTrustMarks: false);

        Assert.True(File.Exists(result.BackupPath));
        Assert.False(ConfigLoader.Load(path).Response.IsEnforcing);
    }
}
