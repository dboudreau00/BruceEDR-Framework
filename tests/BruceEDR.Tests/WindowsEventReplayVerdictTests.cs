using BruceEDR.Hosting;
using BruceEDR.Replay;
using Xunit;
using static BruceEDR.Tests.SysmonFixture;

namespace BruceEDR.Tests;

/// <summary>
/// Recordings played through the real engine with the shipped rules, the way a learner uses them: convert, add
/// expectations by hand, run the self-test. In the replay-alone collection because they check <c>rule:</c> expectations
/// (see <see cref="TeachingFixtures.WithoutRuleExpectations"/>).
/// </summary>
[Collection(ReplayAloneCollection.Name)]
public class WindowsEventReplayVerdictTests
{
    private const string Explorer = @"C:\Windows\explorer.exe";
    private const string Word = @"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE";
    private const string Shell = @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
    private const string Cmd = @"C:\Windows\System32\cmd.exe";
    private const string Git = @"C:\Program Files\Git\cmd\git.exe";
    private const string Temp = @"C:\Users\student\AppData\Local\Temp\";
    private const string RunKey = @"HKU\S-1-5-21-1-2-3-1001\Software\Microsoft\Windows\CurrentVersion\Run";

    /// <summary>
    /// The shape of the shipped infostealer-chain scenario as Sysmon would record it: Word starts hidden encoded
    /// PowerShell, which writes a copy and a zip in Temp, sets a Run value, resolves a dynamic-DNS name and connects out.
    /// Sysmon records file creation, not reads, so the reads of the browser stores that the shipped scenario has are not
    /// here: a Sysmon recording of the real thing would not have them either.
    /// </summary>
    internal static string[] StealerShaped() => new[]
    {
        Start(0, 1044, 1004, Explorer, Explorer, 1),
        Start(0, 3120, 1044, Word, "\"" + Word + "\" /n \"C:\\Users\\student\\Downloads\\Remittance_Advice_0304.doc\"", 2),
        Start(1490, 4816, 3120, Shell, "powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA", 3),
        FileCreate(2698, 4816, Shell, 3, Temp + @"bd7f\ld.tmp"),
        // The copy of Chrome's saved logins a stealer makes to read them: the collection the archive and the connection send.
        FileCreate(3311, 4816, Shell, 3, Temp + @"bd7f\Login Data"),
        FileCreate(4062, 4816, Shell, 3, Temp + @"bd7f\rpt-0304.zip"),
        Reg(13, 4610, 4816, Shell, 3, "SetValue", RunKey + @"\ChromeUpdaterTask", "powershell.exe -w hidden -f " + Temp + "u.ps1"),
        Dns(5090, 4816, Shell, 3, "cdn-update-7f2.ddns.net"),
        Net(5470, 4816, Shell, 3, "203.0.113.77", 443),
        Stop(9120, 4816, Shell, 3),
        Stop(41500, 3120, Word, 2)
    };

    /// <summary>A developer's ordinary minute: a shell runs git, which resolves and contacts its host and writes into its repository.</summary>
    internal static string[] BenignChain() => new[]
    {
        Start(0, 2104, 1004, Explorer, Explorer, 11),
        Start(1000, 4900, 2104, Cmd, "\"C:\\Windows\\System32\\cmd.exe\"", 12),
        Start(5000, 5312, 4900, Git, "git pull --ff-only", 13),
        Dns(5200, 5312, Git, 13, "github.com"),
        Net(5300, 5312, Git, 13, "203.0.113.20", 443),
        FileCreate(6100, 5312, Git, 13, @"C:\src\demo\.git\FETCH_HEAD"),
        FileCreate(6200, 5312, Git, 13, @"C:\src\demo\.git\objects\pack\pack-1a2b.pack"),
        Reg(13, 6300, 4900, Cmd, 12, "SetValue", @"HKU\S-1-5-21-1-2-3-1001\Software\Microsoft\Command Processor\CompletionChar", "9"),
        Stop(7000, 5312, Git, 13)
    };

    private static (int Exit, string Output) ConvertAndSelfTest(string[] events, string name, params string[] expect)
    {
        string dir = Directory.CreateTempSubdirectory("bruce-lab-").FullName;
        try
        {
            string recording = Path.Combine(dir, name + ".xml");
            System.IO.File.WriteAllText(recording, Wrap(events));
            string scenario = Path.Combine(dir, name + ".jsonl");
            var convert = new StringWriter();
            Assert.True(ReplayConvert.Run(recording, scenario, convert) == 0, convert.ToString());

            // What a learner does by hand: write the expectations into the meta line.
            string text = System.IO.File.ReadAllText(scenario);
            string list = string.Join(",", expect.Select(e => "\"" + e + "\""));
            Assert.Contains("\"expect\":[]", text);
            System.IO.File.WriteAllText(scenario, text.Replace("\"expect\":[]", "\"expect\":[" + list + "]"));

            var w = new StringWriter();
            int exit = SelfTest.Run(TeachingFixtures.RepoFile("rules", "detection"), dir, w, allowEmpty: true, verbose: true);
            return (exit, w.ToString());
        }
        finally { Directory.Delete(dir, recursive: true); }
    }

    [Fact]
    public void A_Stealer_Shaped_Sysmon_Recording_Is_Contained_Through_The_Real_Engine()
    {
        var (exit, output) = ConvertAndSelfTest(StealerShaped(), "stealer-shaped",
            "quarantine:pid=4816", "no-quarantine:pid=3120", "no-quarantine:pid=1044",
            "rule:lolbin-office-parent:pid=4816", "rule:powershell-encoded-command:pid=4816",
            "rule:archive-staged-in-temp:pid=4816", "rule:run-key-write-from-lolbin:pid=4816",
            "rule:dns-dynamic-dns-provider:pid=4816", "rule:builtin-exfil-chain:pid=4816");

        Assert.True(exit == 0, output);
        // Both the recording itself and the scenario made from it were replayed: the self-test reads .xml beside .jsonl.
        Assert.Contains("stealer-shaped.xml", output);
        Assert.Contains("stealer-shaped.jsonl", output);
    }

    [Fact]
    public void A_Recording_Made_While_Word_Was_Open_Is_Judged_Like_One_That_Shows_Word_Starting()
    {
        // The self-test replays both the recording and the scenario converted from it: the parent has to be in each.
        var (exit, output) = ConvertAndSelfTest(new[]
        {
            Start(0, 4816, 3120, Shell, @"powershell.exe -File C:\Users\student\report.ps1", 3, parentImage: Word, parentGuid: 2)
        }, "word-was-open", "warn:pid=4816", "rule:lolbin-office-parent:pid=4816", "no-quarantine:pid=4816");
        Assert.True(exit == 0, output);
        Assert.Contains("1 parent process(es) that ran before the recording began", output);
    }

    [Fact]
    public void A_Benign_Sysmon_Recording_Stays_Quiet_Through_The_Real_Engine()
    {
        var (exit, output) = ConvertAndSelfTest(BenignChain(), "benign-chain",
            "no-quarantine:pid=2104", "no-quarantine:pid=4900", "no-quarantine:pid=5312", "verdicts<=0");
        Assert.True(exit == 0, output);
    }

    [Fact]
    public async Task The_Desktop_Apps_Replay_Plays_A_Recording_Into_The_Detections_And_The_Maps()
    {
        string dir = Directory.CreateTempSubdirectory("bruce-lab-").FullName;
        try
        {
            string recording = Path.Combine(dir, "stealer-shaped.xml");
            System.IO.File.WriteAllText(recording, Wrap(StealerShaped().Concat(new[]
            {
                // And a pid handed on without a recorded stop or start, which must stay two processes in the app too.
                Start(0, 700, 1044, @"C:\Tools\first.exe", "first.exe", 50),
                Net(60_000, 700, @"C:\Tools\second.exe", 51, "203.0.113.9", 443)
            })));

            var clock = new BruceEDR.Core.ManualClock(DateTime.UtcNow);
            using var session = ReplaySession.Start(new BruceEDR.Configuration.BruceConfig(), ReplayLoader.LoadScenario(recording),
                new NullSink(), clock, (gap, _) => { clock.Advance(gap); return Task.CompletedTask; });
            await session.Completion.WaitAsync(TimeSpan.FromSeconds(10));   // throws TimeoutException if playback hangs
            var sw = System.Diagnostics.Stopwatch.StartNew();
            while (session.Host.StatsSnapshot().SignalsProcessed < session.Total && sw.ElapsedMilliseconds < 5000) await Task.Delay(10);
            Assert.True(session.Host.StatsSnapshot().SignalsProcessed >= session.Total, "the host did not process every replayed signal");

            var profiles = session.Host.ListProfiles(onlyContained: false);
            var shell = Assert.Single(profiles, p => p.Pid == 4816);
            Assert.True(shell.Contained);
            Assert.True(shell.ContainmentSkipped, "a replayed verdict was treated as a real containment");
            Assert.DoesNotContain(profiles, p => p.Pid == 3120 && p.Contained);

            var map = session.Activity.Snapshot();
            Assert.Contains(map.Processes, p => p.Pid == 4816 && p.Name == "powershell.exe");
            Assert.Equal(2, map.Processes.Count(p => p.Pid == 700));
            Assert.Contains(map.Files, f => f.Path.EndsWith("rpt-0304.zip", StringComparison.OrdinalIgnoreCase));
        }
        finally { Directory.Delete(dir, recursive: true); }
    }

    private sealed class NullSink : BruceEDR.Telemetry.IEventSink
    {
        public void Emit(BruceEDR.Telemetry.BruceEvent e) { }
        public void Dispose() { }
    }

    [Fact]
    public void Replaying_The_Same_Recording_Twice_Gives_The_Same_Verdicts()
    {
        var direct = Read(StealerShaped(), "direct").Scenario;
        var once = TeachingFixtures.Replay(direct, TeachingFixtures.ShippedRules());
        var again = TeachingFixtures.Replay(Read(StealerShaped(), "direct").Scenario, TeachingFixtures.ShippedRules());

        Assert.Equal(once.Verdicts.Select(v => (v.Snapshot.Pid, v.Verdict, v.Snapshot.Score)),
                     again.Verdicts.Select(v => (v.Snapshot.Pid, v.Verdict, v.Snapshot.Score)));
        Assert.Contains(once.Verdicts, v => v.Snapshot.Pid == 4816 && v.Verdict == BruceEDR.Core.Verdict.Quarantine);
    }
}
