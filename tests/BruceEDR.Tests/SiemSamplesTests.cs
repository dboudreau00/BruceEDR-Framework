using System.Text;
using System.Text.Json;
using BruceEDR.Configuration;
using BruceEDR.Response;
using BruceEDR.Telemetry;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// The sample events under <c>integrations/siem/samples/</c> are made here, by the formatters, the syslog framing
/// and the Splunk envelope the agent itself uses. Nobody writes them by hand, so the SIEM content next to them
/// (props, index template, parser, decoder) can be checked field by field against what the agent really emits.
///
/// A committed sample that no longer matches the code fails <see cref="The_Committed_Samples_Are_What_The_Code_Emits"/>.
/// To write them again after a deliberate schema change, run the tests once with the environment variable
/// <c>BRUCE_UPDATE_SIEM_SAMPLES=1</c> and commit the result.
///
/// A real event carries the BruceEDR release that made it (<see cref="EventFormatters.AgentVersion"/>). The samples
/// carry <see cref="SampleVersion"/> instead, so they do not have to be written again for every release.
/// </summary>
public class SiemSamplesTests
{
    /// <summary>The host name in every sample. Not a real machine.</summary>
    internal const string Host = "WORKSTATION-01";

    /// <summary>The version in every sample. Not a real release: a live agent writes its own version there.</summary>
    internal const string SampleVersion = "0.0.0";

    private static DateTime At(int minute, int second, int ms) => new(2026, 3, 9, 14, minute, second, ms, DateTimeKind.Utc);

    /// <summary>
    /// One event of each kind the agent emits, with the fields a real one carries: a warning, a containment verdict,
    /// the response to it, a response that failed, an analyst action, plain agent messages and the output test.
    /// </summary>
    internal static IReadOnlyList<BruceEvent> Events() => new[]
    {
        new BruceEvent
        {
            Level = "INFO", Category = "system", TimeUtc = At(29, 58, 4),
            Message = "BruceEDR active (service mode). Monitors: process, file, network, dns, registry, image-load.",
        },
        new BruceEvent
        {
            Level = "WARN", Category = "detection", TimeUtc = At(30, 5, 123),
            Pid = 6184, Process = "powershell.exe", Image = @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            Score = 55, Trigger = "score 55 reached the warn threshold 50",
            Reasons = new[] { "encoded PowerShell command line [T1059.001, T1027.010]", "started by an Office program [T1204.002]" },
            IncidentId = "BR-20260309-00001-6184",
            Techniques = new[] { "T1059.001", "T1027.010", "T1204.002" },
            RuleIds = new[] { "powershell-encoded-command", "lolbin-office-parent" },
            ParentPid = 5120, CommandLine = "powershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand [redacted: 1432 encoded chars]",
            User = @"CONTOSO\jdoe", Ancestry = new[] { "WINWORD.EXE (5120)", "explorer.exe (3992)" },
            RemoteEndpoints = new[] { "203.0.113.24:443" }, Domains = new[] { "updates.example.net" },
            Sha256 = "9f2c4d6a1b3e5f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8",
            ProcessStartUtc = At(30, 1, 250),
        },
        new BruceEvent
        {
            Level = "QUARANTINE", Category = "detection", TimeUtc = At(30, 9, 871),
            Pid = 6184, Process = "powershell.exe", Image = @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            Score = 95, Trigger = "score 95 reached the contain threshold 80",
            Reasons = new[]
            {
                "encoded PowerShell command line [T1059.001, T1027.010]", "started by an Office program [T1204.002]",
                "read the browser's saved logins [T1555.003]", "staged an archive before an upload [T1560.001]",
            },
            StagedArchives = new[] { @"C:\Users\jdoe\AppData\Local\Temp\a=1.zip" },
            IncidentId = "BR-20260309-00001-6184",
            Techniques = new[] { "T1059.001", "T1027.010", "T1204.002", "T1555.003", "T1560.001" },
            RuleIds = new[] { "powershell-encoded-command", "lolbin-office-parent", "browser-login-data-access" },
            ParentPid = 5120, CommandLine = "powershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand [redacted: 1432 encoded chars]",
            User = @"CONTOSO\jdoe", Ancestry = new[] { "WINWORD.EXE (5120)", "explorer.exe (3992)" },
            RemoteEndpoints = new[] { "203.0.113.24:443", "198.51.100.7:8443" },
            Domains = new[] { "updates.example.net", "cdn.example.org" },
            Sha256 = "9f2c4d6a1b3e5f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8",
            ProcessStartUtc = At(30, 1, 250),
        },
        new BruceEvent
        {
            Level = "ACTION", Category = "response", TimeUtc = At(30, 9, 902),
            Pid = 6184, Process = "powershell.exe", Image = @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            Score = 95, IncidentId = "BR-20260309-00001-6184", Trigger = ResponseManager.ContainedTrigger,
            Message = "pid 6184 powershell.exe: frozen (suspended); 1 staged archive(s) moved to the vault; awaiting an analyst " +
                      "(Release or End in the desktop app, resume or kill in the console)",
        },
        new BruceEvent
        {
            Level = "ACTION", Category = "response", TimeUtc = At(31, 40, 15),
            Pid = 7020, Process = "rundll32.exe", Image = @"C:\Windows\System32\rundll32.exe",
            Score = 90, IncidentId = "BR-20260309-00002-7020", Trigger = ResponseManager.NotContainedTrigger,
            Message = "pid 7020 rundll32.exe: NOT frozen, still running; suspend failed: access denied",
        },
        new BruceEvent
        {
            Level = "ACTION", Category = "response", TimeUtc = At(33, 2, 440),
            Pid = 6184, Process = "powershell.exe", Image = @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            Score = 95, IncidentId = "BR-20260309-00001-6184", Trigger = "Analyst action",
            Message = "analyst end of pid 6184 (powershell.exe): terminated",
        },
        new BruceEvent
        {
            Level = "ERROR", Category = "system", TimeUtc = At(34, 0, 0),
            Message = "webhook https://siem.example.net:8088 is failing since 14:33 (3 event(s) lost): HTTP 503 Service Unavailable",
        },
        OutputTest.NewEvent("bruce-output-test-0a1b2c3d", At(35, 12, 600), Host, pid: 4321),
    };

    private static string Lines(IEnumerable<string> lines) => string.Join("\n", lines) + "\n";

    /// <summary>Every sample file, by its name under <c>integrations/siem/samples/</c>, as the code makes it.</summary>
    internal static IReadOnlyDictionary<string, string> Generate()
    {
        var events = Events();
        var native = new NativeFormatter();
        var ecs = new EcsFormatter(Host);
        var ocsf = new OcsfFormatter(Host, SampleVersion);
        var cef = new CefFormatter(Host, SampleVersion);

        string Hec(IEventFormatter f, bool json) => Lines(events.Select(e =>
            SplunkHec.Wrap(e, f.Format(e), json, Host, "bruceedr", OutputSettings.HecSourcetype(new WebhookConfig(), f.Name), "")));

        return new Dictionary<string, string>
        {
            ["native.jsonl"] = Lines(events.Select(native.Format)),
            ["ecs.jsonl"] = Lines(events.Select(ecs.Format)),
            ["ocsf.jsonl"] = Lines(events.Select(ocsf.Format)),
            ["cef.log"] = Lines(events.Select(cef.Format)),
            ["syslog-native.log"] = Lines(events.Select(e => SyslogSink.Frame(e, Host, "BruceEDR", native.Format))),
            ["syslog-cef.log"] = Lines(events.Select(e => SyslogSink.Frame(e, Host, "BruceEDR", cef.Format))),
            ["splunk-hec-native.jsonl"] = Hec(native, json: true),
            ["splunk-hec-ecs.jsonl"] = Hec(ecs, json: true),
            ["splunk-hec-cef.jsonl"] = Hec(cef, json: false),
        };
    }

    internal static string SamplesDir => TeachingFixtures.RepoFile("integrations", "siem", "samples");

    /// <summary>A committed sample, with whatever line endings the checkout gave it folded to "\n".</summary>
    internal static string ReadSample(string name) => File.ReadAllText(Path.Combine(SamplesDir, name), Encoding.UTF8).Replace("\r\n", "\n");

    internal static string[] SampleLines(string name) => ReadSample(name).Split('\n', StringSplitOptions.RemoveEmptyEntries);

    [Theory]
    [InlineData("Process not contained", "pid 4: NOT frozen, still running; suspend failed", "New")]
    [InlineData("Analyst action failed", "pid 4: suspend failed", "New")]
    [InlineData("", "pid 4: monitor mode, nothing done; enforce would run 'x' -> Suspend", "Other")]
    [InlineData("Process contained", "pid 4: frozen", "Resolved")]
    public void A_finding_is_Resolved_in_OCSF_only_when_something_was_done(string trigger, string message, string status)
    {
        var line = new OcsfFormatter(Host, "1.0").Format(new BruceEDR.Telemetry.BruceEvent
        {
            Level = "ACTION", Category = "response", Trigger = trigger, Message = message, TimeUtc = DateTime.UnixEpoch,
        });
        using var doc = JsonDocument.Parse(line);
        Assert.Equal(status, doc.RootElement.GetProperty("status").GetString());
    }

    [Fact]
    public void The_Committed_Samples_Are_What_The_Code_Emits()
    {
        bool update = Environment.GetEnvironmentVariable("BRUCE_UPDATE_SIEM_SAMPLES") == "1";
        var expected = Generate();
        var stale = new List<string>();
        Directory.CreateDirectory(SamplesDir);
        foreach (var (name, content) in expected)
        {
            string path = Path.Combine(SamplesDir, name);
            string onDisk = File.Exists(path) ? File.ReadAllText(path, Encoding.UTF8).Replace("\r\n", "\n") : "";
            if (onDisk == content) continue;
            if (update) File.WriteAllText(path, content, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            else stale.Add(name);
        }
        // A sample nobody generates any more is as misleading as a stale one.
        var strays = Directory.GetFiles(SamplesDir).Select(Path.GetFileName).Where(n => n is not null && !expected.ContainsKey(n!)).ToList();

        Assert.True(stale.Count == 0,
            "integrations/siem/samples is stale: " + string.Join(", ", stale) + ". The schema code now emits something else. " +
            "If that is intended, run the tests once with BRUCE_UPDATE_SIEM_SAMPLES=1, review the SIEM content beside the " +
            "samples against the new fields, and commit both.");
        Assert.True(strays.Count == 0, "integrations/siem/samples holds files no test generates: " + string.Join(", ", strays));
    }

    /// <summary>
    /// The samples must not go stale with a release: the version in them is the placeholder, in the two places an
    /// event carries one (the CEF header and OCSF metadata.product.version), and the release number is nowhere.
    /// </summary>
    [Fact]
    public void The_Samples_Carry_The_Placeholder_Version_And_Not_The_Release()
    {
        var samples = Generate();
        foreach (var name in new[] { "cef.log", "syslog-cef.log" })
            foreach (var line in samples[name].Split('\n', StringSplitOptions.RemoveEmptyEntries))
                Assert.Contains("CEF:0|BruceEDR|BruceEDR|" + SampleVersion + "|", line);
        foreach (var line in samples["splunk-hec-cef.jsonl"].Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            using var doc = JsonDocument.Parse(line);
            Assert.StartsWith("CEF:0|BruceEDR|BruceEDR|" + SampleVersion + "|", doc.RootElement.GetProperty("event").GetString());
        }
        foreach (var line in samples["ocsf.jsonl"].Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            using var doc = JsonDocument.Parse(line);
            Assert.Equal(SampleVersion, doc.RootElement.GetProperty("metadata").GetProperty("product").GetProperty("version").GetString());
        }

        Assert.NotEqual(SampleVersion, EventFormatters.AgentVersion);
        foreach (var (name, content) in samples)
            Assert.False(content.Contains("|" + EventFormatters.AgentVersion + "|", StringComparison.Ordinal) ||
                         content.Contains("\"version\":\"" + EventFormatters.AgentVersion + "\"", StringComparison.Ordinal),
                $"{name} carries the release version {EventFormatters.AgentVersion}; it would be stale after the next release");
    }

    [Fact]
    public void Every_Sample_Line_Is_One_Event_And_No_Sample_Names_A_Real_Machine()
    {
        int count = Events().Count;
        foreach (var (name, content) in Generate())
        {
            var lines = content.Split('\n', StringSplitOptions.RemoveEmptyEntries);
            Assert.True(lines.Length == count, $"{name}: {lines.Length} lines for {count} events");
            Assert.DoesNotContain(Environment.MachineName, content, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(Environment.UserName, content, StringComparison.OrdinalIgnoreCase);
            if (name.EndsWith(".jsonl", StringComparison.Ordinal))
                foreach (var line in lines)
                {
                    using var doc = JsonDocument.Parse(line);
                    Assert.Equal(JsonValueKind.Object, doc.RootElement.ValueKind);
                }
        }
    }

    [Fact]
    public void The_Samples_Cover_Every_Level_And_Category_The_Agent_Emits()
    {
        var events = Events();
        Assert.Equal(new[] { "ACTION", "ERROR", "INFO", "QUARANTINE", "WARN" }, events.Select(e => e.Level).Distinct().OrderBy(l => l, StringComparer.Ordinal));
        Assert.Equal(new[] { "detection", "response", "system" }, events.Select(e => e.Category).Distinct().OrderBy(c => c, StringComparer.Ordinal));
        Assert.Contains(events, e => e.Trigger == OutputTest.Trigger);
        // One event with a single destination (ECS destination.*, CEF dst/dpt) and one with several (CEF flexString1).
        Assert.Contains(events, e => e.RemoteEndpoints.Count == 1);
        Assert.Contains(events, e => e.RemoteEndpoints.Count > 1);
        // A value with '=' in it, so the CEF samples show the escaping a parser has to undo.
        Assert.Contains(events, e => e.StagedArchives.Any(a => a.Contains('=')) || e.Image.Contains('\\'));
    }
}
