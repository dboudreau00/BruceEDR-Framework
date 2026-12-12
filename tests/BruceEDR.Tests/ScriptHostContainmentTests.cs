using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Memory;
using BruceEDR.Response;
using BruceEDR.Security;
using BruceEDR.Telemetry;
using Xunit;
using static BruceEDR.Tests.FirstInstallScoreTests;

namespace BruceEDR.Tests;

/// <summary>
/// The stealer GETTING_STARTED walks a learner through (tools\simulate-benign-stealer.ps1, and the encoded PowerShell
/// the VM review ran) scored 250 to 275 and was meant to be suspended in enforce mode. powershell.exe is signed by
/// Microsoft, so the default playbook's "untrusted" rules never matched it and enforce would only have logged it and
/// firewall-blocked every PowerShell on the machine.
/// </summary>
public sealed class ScriptHostContainmentTests : IDisposable
{
    private const string PowerShell = @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
    private const string Lab = @"C:\Users\lab";
    private readonly List<BruceHost> _hosts = new();

    public void Dispose()
    {
        foreach (var h in _hosts) { try { h.Dispose(); } catch { } }
    }

    /// <summary>The simulator's sequence as the VM recorded it.</summary>
    private static IEnumerable<Signal> Simulator(int pid)
    {
        var t0 = new DateTime(2026, 12, 7, 13, 31, 39, DateTimeKind.Utc);
        string root = Lab + @"\AppData\Local\Temp\PS_StealerSim\Google\Chrome\User Data\Default";
        yield return new Signal
        {
            Kind = SignalKind.ProcessStart, Pid = pid, ParentPid = 900, ProcessName = "powershell.exe", ImagePath = PowerShell,
            CommandLine = "\"" + PowerShell + "\" -ExecutionPolicy Bypass -File .\\tools\\simulate-benign-stealer.ps1", TimestampUtc = t0,
        };
        yield return new Signal { Kind = SignalKind.FileCreate, Pid = pid, FilePath = root + @"\Login Data", Detail = "create", TimestampUtc = t0.AddSeconds(1) };
        yield return new Signal { Kind = SignalKind.FileCreate, Pid = pid, FilePath = root + @"\Local State", Detail = "create", TimestampUtc = t0.AddSeconds(1.2) };
        yield return new Signal { Kind = SignalKind.FileCreate, Pid = pid, FilePath = Lab + @"\AppData\Local\Temp\ps_loot.zip", Detail = "create", TimestampUtc = t0.AddSeconds(2) };
        yield return new Signal { Kind = SignalKind.NetworkConnect, Pid = pid, RemoteAddress = "1.1.1.1", RemotePort = 443, TimestampUtc = t0.AddSeconds(3) };
    }

    [Theory]
    [InlineData("aggressive")]
    [InlineData("neutral")]
    public void A_Microsoft_signed_script_host_stealing_browser_credentials_is_suspended_and_only_that_process(string profile)
    {
        var sim = new Sim(profile == "neutral" ? Neutral : Aggressive);
        sim.Trusted.Add(6752);
        sim.Standings[6752] = SignedAdmin("Microsoft Windows", PowerShell);
        foreach (var s in Simulator(6752)) sim.Feed(s);

        var snap = sim.Engine.SnapshotOne(6752)!;
        Assert.True(snap.Trusted);
        Assert.Equal("Q", sim.VerdictOf(6752, out _, out _));

        var decision = Playbook.Default().Decide(snap);
        Assert.Equal("script-host-credential-theft", decision.MatchedRule);
        Assert.Equal(new[] { PlaybookAction.Log, PlaybookAction.Suspend, PlaybookAction.CollectTriage, PlaybookAction.NotifyWebhook },
                     decision.Actions);
        Assert.DoesNotContain(PlaybookAction.FirewallBlock, decision.Actions);   // would cut every PowerShell off the network
    }

    [Fact]
    public void An_unsigned_copy_of_a_script_host_still_gets_the_untrusted_response()
    {
        var sim = new Sim(Aggressive);
        string copy = Lab + @"\AppData\Local\Temp\powershell.exe";
        sim.Standings[6752] = Unsigned(false, copy);
        foreach (var s in Simulator(6752)) sim.Feed(s with { ImagePath = s.Kind == SignalKind.ProcessStart ? copy : s.ImagePath });

        var decision = Playbook.Default().Decide(sim.Engine.SnapshotOne(6752)!);
        Assert.Equal("high-score-untrusted", decision.MatchedRule);
        Assert.Contains(PlaybookAction.Suspend, decision.Actions);
        Assert.Contains(PlaybookAction.QuarantineFiles, decision.Actions);
    }

    [Fact]
    public void A_script_host_without_credential_access_is_not_suspended()
    {
        var sim = new Sim(Aggressive);
        sim.Trusted.Add(8040);
        sim.Start(8040, 7228, "powershell.exe", PowerShell, SignedAdmin("Microsoft Windows", PowerShell),
            "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -EncodedCommand JABFAHIAcgBvAHIAQQBjAHQA", trusted: true);
        var decision = Playbook.Default().Decide(sim.Engine.SnapshotOne(8040)!);
        Assert.DoesNotContain(PlaybookAction.Suspend, decision.Actions);
    }

    // ===================================================== what the agent says, through the host

    private sealed class RecordingSink : IEventSink
    {
        public readonly List<BruceEvent> Events = new();
        public void Emit(BruceEvent e) { lock (Events) Events.Add(e); }
        public void Dispose() { }
        public bool Any(string level, string fragment)
        {
            lock (Events) return Events.Any(e => e.Level == level && e.Message.Contains(fragment, StringComparison.Ordinal));
        }
    }

    private sealed class NullScanner : IMemoryScanner
    {
        public IReadOnlyList<string> Scan(int pid) => Array.Empty<string>();
    }

    [Fact]
    public void In_monitor_mode_the_agent_says_enforce_would_suspend_the_script_host()
    {
        var sink = new RecordingSink();
        var log = new Logger(sink);
        var engine = new DetectionEngine(
            new EngineOptions { WarnThreshold = 50, QuarantineThreshold = 80, TrustDiscount = 30 },
            _ => true,                                  // Microsoft-signed, as powershell.exe is
            new EngineDependencies { Rules = ShippedRules(), ResolveProcessName = null });
        var host = new BruceHost(engine, new ResponseManager(log, new AuthenticodeVerifier(new AllowlistConfig())), new NullScanner(), log,
            new BruceHostOptions { StartMonitors = false, EnableExtendedMonitors = false, MonitorOnly = true });
        _hosts.Add(host);
        host.Start();

        const int pid = 777_752;
        foreach (var s in Simulator(pid)) host.Submit(s);

        var sw = System.Diagnostics.Stopwatch.StartNew();
        const string Expected = "enforce would run 'script-host-credential-theft' -> Log, Suspend, CollectTriage, NotifyWebhook";
        while (sw.ElapsedMilliseconds < 5000 && !sink.Any("ACTION", Expected)) Thread.Sleep(10);
        Assert.True(sink.Any("ACTION", Expected), "the host did not name the suspend for the trusted script host");
    }

    // ===================================================== no machine-wide firewall block (3.7.0)

    private static readonly string[] SharedScriptHosts =
    {
        "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe"
    };

    private static ProfileSnapshot SignedHost(string name, int score, params string[] techniques) => new()
    {
        Pid = 777_800, ProcessName = name, ImagePath = @"C:\Windows\System32\" + name, Score = score, Trusted = true,
        Contained = false, SuspendedByAnalyst = false, Terminated = false,
        Reasons = Array.Empty<string>(), StagedArchives = Array.Empty<string>(),
        FirstSeenUtc = DateTime.UtcNow, LastUpdatedUtc = DateTime.UtcNow, Techniques = techniques
    };

    /// <summary>
    /// A firewall block is a rule on the program path, and every script host on the PC shares one path. The default
    /// ladder ordered it for any script host at score 40, which cut all of them off the network in enforce mode.
    /// </summary>
    [Theory]
    [InlineData(40)]
    [InlineData(69)]
    [InlineData(70)]
    [InlineData(100)]
    [InlineData(400)]
    public void The_default_playbook_never_firewall_blocks_a_signed_script_host(int score)
    {
        foreach (string name in SharedScriptHosts)
        {
            Assert.DoesNotContain(PlaybookAction.FirewallBlock, Playbook.Default().Decide(SignedHost(name, score)).Actions);
            Assert.DoesNotContain(PlaybookAction.FirewallBlock, Playbook.Default().Decide(SignedHost(name, score, "T1555", "T1003")).Actions);
        }
    }

    [Fact]
    public void No_default_rule_that_names_a_script_host_orders_a_firewall_block()
    {
        foreach (var rule in Playbook.Default().Rules.Where(r => r.ProcessNameGlobs.Length > 0))
            Assert.DoesNotContain(PlaybookAction.FirewallBlock, rule.Actions);
    }

    [Fact]
    public void In_monitor_mode_the_agent_says_enforce_would_only_log_a_script_host_that_took_no_credentials()
    {
        var sink = new RecordingSink();
        var log = new Logger(sink);
        var engine = new DetectionEngine(
            new EngineOptions { WarnThreshold = 50, QuarantineThreshold = 80, TrustDiscount = 30 },
            _ => true,
            new EngineDependencies { Rules = ShippedRules(), ResolveProcessName = null });
        var host = new BruceHost(engine, new ResponseManager(log, new AuthenticodeVerifier(new AllowlistConfig())), new NullScanner(), log,
            new BruceHostOptions { StartMonitors = false, EnableExtendedMonitors = false, MonitorOnly = true });
        _hosts.Add(host);
        host.Start();

        // Encoded PowerShell that persists itself and calls a dynamic DNS name: a contain verdict with no credential store in it.
        const int pid = 777_753;
        var t0 = new DateTime(2026, 12, 12, 9, 0, 0, DateTimeKind.Utc);
        host.Submit(new Signal
        {
            Kind = SignalKind.ProcessStart, Pid = pid, ParentPid = 900, ProcessName = "powershell.exe", ImagePath = PowerShell,
            CommandLine = "powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA", TimestampUtc = t0
        });
        host.Submit(new Signal
        {
            Kind = SignalKind.RegistryWrite, Pid = pid, ProcessName = "powershell.exe",
            RegistryKey = @"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", RegistryValue = "Updater", TimestampUtc = t0.AddSeconds(1)
        });
        host.Submit(new Signal { Kind = SignalKind.DnsQuery, Pid = pid, ProcessName = "powershell.exe", Domain = "cdn-update-7f2.ddns.net", TimestampUtc = t0.AddSeconds(2) });

        var sw = System.Diagnostics.Stopwatch.StartNew();
        const string Expected = "enforce would run 'scripting-host-suspicious' -> Log";
        while (sw.ElapsedMilliseconds < 5000 && !sink.Any("ACTION", Expected)) Thread.Sleep(10);
        Assert.True(sink.Any("ACTION", Expected), "the host did not name the log-only response for the script host");
        Assert.False(sink.Any("ACTION", "FirewallBlock"), "enforce would still firewall-block the shared PowerShell path");
    }
}
