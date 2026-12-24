using System.Text.Json;
using BruceEDR.Companions;
using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Hosting;
using BruceEDR.Telemetry;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>What the control API, the sinks and the Forwarder notice say about a program, an outage and a companion.</summary>
public sealed class TelemetryFollowUpTests
{
    private static ProfileSnapshot Snap(string commandLine, params string[] reasons) => new()
    {
        Pid = 4242, ProcessName = "wmic.exe", ImagePath = @"C:\Windows\System32\wbem\WMIC.exe", Score = 60, Trusted = false, Contained = false,
        SuspendedByAnalyst = false, Terminated = false, Reasons = reasons, StagedArchives = Array.Empty<string>(),
        FirstSeenUtc = DateTime.UtcNow, LastUpdatedUtc = DateTime.UtcNow, CommandLine = commandLine, Generation = 7,
        ReasonLog = reasons.Select(r => new ReasonEntry { Points = 60, Text = r, RuleId = "a-rule", TimeUtc = DateTime.UtcNow }).ToArray(),
    };

    [Fact]
    public void The_profiles_answer_leaves_out_the_password_on_a_command_line_and_in_a_reason()
    {
        string secret = "Winter" + "2026xQz9";
        string line = $"wmic.exe /node:srv1 /user:corp\\admin /password:{secret} process call create calc.exe";
        string body = ControlBackend.ProfilesJson(new[] { Snap(line, "[+60] Remote process creation [" + line + "]") }, monitorOnly: true);

        Assert.DoesNotContain(secret, body);
        using var json = JsonDocument.Parse(body);
        var profile = json.RootElement[0];
        Assert.Contains("process call create", profile.GetProperty("CommandLine").GetString());
        Assert.Equal(4242, profile.GetProperty("Pid").GetInt32());
        Assert.Equal(7, profile.GetProperty("Generation").GetInt64());
        Assert.StartsWith("[+60] Remote process creation", profile.GetProperty("Reasons")[0].GetString());
    }

    [Fact]
    public void A_failure_message_counts_the_events_lost_in_this_outage_only()
    {
        var health = new SinkHealth("syslog");
        for (int i = 0; i < 13; i++) health.Fail("connection refused");
        Assert.Contains("(13 event(s) lost)", health.Problem);
        health.Ok();
        health.Fail("connection refused");
        Assert.Contains("(1 event(s) lost)", health.Problem);
        Assert.Equal(14, health.Failures);
    }

    [Fact]
    public void An_installed_Forwarder_that_does_not_run_is_to_be_started_not_added()
    {
        var on = new TelemetryConfig { Syslog = new SyslogConfig { Enabled = true, Host = "siem.example.test" } };
        string stale = ForwarderNotice.Message(on, new CompanionStatusReading(CompanionFreshness.Stale, null, null))!;
        Assert.Contains("sc start BruceEDRForwarder", stale);
        Assert.DoesNotContain("Add the Forwarder feature", stale);
        Assert.Contains("Add the Forwarder feature", ForwarderNotice.Message(on, new CompanionStatusReading(CompanionFreshness.Missing, null, null)));
    }

    [Fact]
    public void A_queue_that_kept_events_counts_only_what_this_outage_lost()
    {
        var health = new SinkHealth("webhook");
        health.Fail("no answer", 5, 0, counts: false);
        health.Fail("no answer", 5, 3, counts: false);
        Assert.Contains("5 event(s) waiting, 3 event(s) lost", health.Problem);
        health.Ok();
        health.Fail("no answer", 2, 3, counts: false);
        Assert.Contains("2 event(s) waiting, 0 event(s) lost", health.Problem);
    }

    // ------------------------------------------------------------------ the Forwarder's time to start

    private static TelemetryConfig SyslogOn() => new() { Syslog = new SyslogConfig { Enabled = true, Host = "siem.example.test" } };
    private static CompanionStatusReading Reading(CompanionFreshness f) => new(f, null, null);

    [Fact]
    public void An_installed_Forwarder_that_is_not_running_yet_gets_time_to_start_first()
    {
        var lines = new List<string>();
        void Add(string m) { lock (lines) lines.Add(m); }
        int reads = 0;
        var started = ForwarderNotice.Start(SyslogOn, Add, () => Reading(Interlocked.Increment(ref reads) == 1 ? CompanionFreshness.Stale : CompanionFreshness.Fresh), TimeSpan.FromMilliseconds(50));
        Assert.NotNull(started);
        Assert.True(SpinWait.SpinUntil(() => Volatile.Read(ref reads) >= 2, TimeSpan.FromSeconds(60)), "the Forwarder was not looked at again");
        started!.Dispose();                                    // waits for the look that is under way
        lock (lines) Assert.Empty(lines);

        using (ForwarderNotice.Start(SyslogOn, Add, () => Reading(CompanionFreshness.Stale), TimeSpan.FromMilliseconds(50)))
            Assert.True(SpinWait.SpinUntil(() => { lock (lines) return lines.Count > 0; }, TimeSpan.FromSeconds(60)));
        lock (lines) Assert.Contains("sc start BruceEDRForwarder", Assert.Single(lines));

        lines.Clear();
        Assert.Null(ForwarderNotice.Start(SyslogOn, Add, () => Reading(CompanionFreshness.Missing), TimeSpan.FromMinutes(5)));
        Assert.Single(lines);                                  // one that is not there is said at once
        Assert.True(ForwarderNotice.StartGrace >= TimeSpan.FromMinutes(3));
    }

    // ------------------------------------------------------------------ one pid

    private sealed class NoScanner : BruceEDR.Detection.IMemoryScanner { public IReadOnlyList<string> Scan(int pid) => Array.Empty<string>(); }

    [Fact]
    public void One_pid_answers_with_the_process_that_holds_it_now_whatever_its_score()
    {
        var log = new Logger();
        var tree = new ProcessTree(SystemClock.Instance);
        var engine = new BruceEDR.Detection.DetectionEngine(new BruceEDR.Detection.EngineOptions { WarnThreshold = 40, QuarantineThreshold = 70 }, _ => false,
            new BruceEDR.Detection.EngineDependencies { ResolveProcessName = null, Tree = tree });
        using var host = new BruceHost(engine, new BruceEDR.Response.ResponseManager(log, new BruceEDR.Security.AuthenticodeVerifier(new AllowlistConfig())), new NoScanner(), log,
            new BruceHostOptions { StartMonitors = false, EnableExtendedMonitors = false, MonitorOnly = true, Tree = tree });
        host.Start();
        const int pid = 7_700_001;
        var t = DateTime.UtcNow.AddMinutes(-10);
        void Send(SignalKind kind, string name, double at, string file = "") => host.Submit(new Signal
        {
            Kind = kind, Pid = pid, ProcessName = name, FilePath = file, TimestampUtc = t.AddSeconds(at),
            ImagePath = kind == SignalKind.ProcessStart ? @"C:\Users\u\Downloads\" + name : ""
        });
        JsonElement Ask()
        {
            var watch = System.Diagnostics.Stopwatch.StartNew();
            while (host.StatsSnapshot().SignalsQueued > 0 && watch.Elapsed < TimeSpan.FromSeconds(60)) Thread.Sleep(5);
            return JsonDocument.Parse(ControlBackend.ProfileJson(host, pid)).RootElement;
        }

        Assert.Equal("no tracked process", Ask().GetProperty("error").GetString());

        Send(SignalKind.ProcessStart, "old.exe", 0);
        var quiet = Ask().GetProperty("profile");                 // far below the warn score
        Assert.Equal("old.exe", quiet.GetProperty("ProcessName").GetString());
        Assert.True(quiet.GetProperty("Generation").GetInt64() > 0);
        Assert.Empty(host.ListProfiles(onlyContained: false));

        Send(SignalKind.FileCreate, "old.exe", 1, @"C:\Users\u\AppData\Local\Google\Chrome\User Data\Default\Login Data");
        Send(SignalKind.FileCreate, "old.exe", 2, @"C:\Users\u\AppData\Local\Temp\loot.zip");
        Send(SignalKind.ProcessStop, "old.exe", 30);
        var ended = Ask().GetProperty("profile");
        Assert.True(ended.GetProperty("Exited").GetBoolean());
        Assert.Contains(host.ListProfiles(onlyContained: false), p => p.Pid == pid);

        Send(SignalKind.ProcessStart, "new.exe", 60);
        var now = Ask();
        Assert.Equal("new.exe", now.GetProperty("profile").GetProperty("ProcessName").GetString());
        Assert.False(now.GetProperty("profile").GetProperty("Exited").GetBoolean());
        Assert.Contains("new.exe", now.GetProperty("lineage").GetString());
        Assert.Contains(host.ListProfiles(onlyContained: false), p => p.ProcessName == "old.exe");   // the one that ended is still in the list
    }
}
