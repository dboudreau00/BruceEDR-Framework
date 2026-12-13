using BruceEDR.Hosting;
using BruceEDR.Replay;
using Xunit;

namespace BruceEDR.Tests;

/// <summary><c>--convert-replay</c>: a Windows event recording written as a BruceEDR scenario, never over another file.</summary>
public class ReplayConvertTests
{
    private static string Recording() => SysmonFixture.Wrap(new[]
    {
        SysmonFixture.Start(0, 2104, 1004, @"C:\Windows\explorer.exe", @"C:\Windows\explorer.exe", 1),
        SysmonFixture.Start(1200, 4900, 2104, @"C:\Windows\System32\cmd.exe", "cmd.exe", 2),
        SysmonFixture.Sysmon(4, 1300, SysmonFixture.D("State", "Started")),
        SysmonFixture.Dns(1500, 4900, @"C:\Windows\System32\cmd.exe", 2, "github.com"),
        SysmonFixture.Net(1700, 4900, @"C:\Windows\System32\cmd.exe", 2, "203.0.113.10", 443),
        SysmonFixture.Reg(13, 1800, 4900, @"C:\Windows\System32\cmd.exe", 2, "SetValue", @"HKU\S-1-5-21-1\Software\Demo\Last", "1"),
        SysmonFixture.Stop(2500, 4900, @"C:\Windows\System32\cmd.exe", 2)
    });

    [Fact]
    public void A_Converted_Recording_Round_Trips_Through_The_Scenario_Loader()
    {
        string dir = Directory.CreateTempSubdirectory("bruce-convert-").FullName;
        try
        {
            string input = Path.Combine(dir, "recording.xml");
            File.WriteAllText(input, Recording());
            string output = Path.Combine(dir, "recording-scenario.jsonl");
            var w = new StringWriter();

            int rc = ReplayConvert.Run(input, output, w);

            Assert.True(rc == 0, w.ToString());
            Assert.Contains("skipped 1: Sysmon event 4 (Sysmon service state changed)", w.ToString());
            var direct = WindowsEventReplay.LoadXml(input).Scenario;
            var back = TraceFormat.Load(output, out var warnings);
            Assert.Empty(warnings);
            Assert.Equal("recording-scenario", back.Name);
            Assert.Equal(direct.StartUtc, back.StartUtc);
            Assert.Equal(direct.Events.Count, back.Events.Count);
            Assert.Equal(TraceFormat.Write(direct).Skip(1), TraceFormat.Write(back).Skip(1));   // every step, field for field
            for (int i = 0; i < direct.Events.Count; i++)
            {
                Assert.Equal(direct.Events[i].At, back.Events[i].At);
                Assert.Equal(direct.Events[i].Signal, back.Events[i].Signal);
            }
            Assert.DoesNotContain("\r\n", File.ReadAllText(output));
            Assert.Contains("\"#\":\"Converted by BruceEDR --convert-replay from recording.xml", File.ReadAllText(output));
        }
        finally { Directory.Delete(dir, recursive: true); }
    }

    [Fact]
    public void Convert_Never_Overwrites_And_Refuses_What_It_Cannot_Read()
    {
        string dir = Directory.CreateTempSubdirectory("bruce-convert-").FullName;
        try
        {
            string input = Path.Combine(dir, "recording.xml");
            File.WriteAllText(input, Recording());
            string existing = Path.Combine(dir, "taken.jsonl");
            File.WriteAllText(existing, "keep me");
            string scenario = Path.Combine(dir, "scenario.jsonl");
            File.WriteAllText(scenario, "{\"at\":0,\"kind\":\"ProcessStart\",\"pid\":5}\n");

            var w = new StringWriter();
            Assert.Equal(2, ReplayConvert.Run(input, existing, w));
            Assert.Equal("keep me", File.ReadAllText(existing));
            Assert.Contains("already exists", w.ToString());

            Assert.Equal(2, ReplayConvert.Run(input, Path.Combine(dir, "out.txt"), w));
            Assert.Equal(2, ReplayConvert.Run(scenario, Path.Combine(dir, "out.jsonl"), w));
            Assert.Contains("needs no converting", w.ToString());
            Assert.Equal(2, ReplayConvert.Run(Path.Combine(dir, "missing.xml"), Path.Combine(dir, "out2.jsonl"), w));
            Assert.False(File.Exists(Path.Combine(dir, "out.jsonl")));
        }
        finally { Directory.Delete(dir, recursive: true); }
    }

    [Fact]
    public void The_Shared_Writer_Never_Overwrites_A_File()
    {
        string dir = Directory.CreateTempSubdirectory("bruce-convert-").FullName;
        try
        {
            string path = Path.Combine(dir, "x.jsonl");
            Assert.Null(ReplayConvert.WriteNew(path, new[] { "{\"#\":\"one\"}" }));
            Assert.Equal("{\"#\":\"one\"}\n", File.ReadAllText(path));
            Assert.Contains("already exists", ReplayConvert.WriteNew(path, new[] { "{\"#\":\"two\"}" }));
            Assert.Equal("{\"#\":\"one\"}\n", File.ReadAllText(path));
            Assert.NotNull(ReplayConvert.WriteNew(Path.Combine(dir, "missing", "y.jsonl"), new[] { "x" }));
        }
        finally { Directory.Delete(dir, recursive: true); }
    }

    [Fact]
    public void The_Shared_Scenario_Lines_Carry_The_Header_The_Notes_And_The_Expectations()
    {
        var scenario = new TraceScenario
        {
            Name = "exported", Expect = new[] { "rule:sigma-x:pid=5" },
            Events = new[] { new TraceStep(TimeSpan.Zero, new BruceEDR.Core.Signal { Kind = BruceEDR.Core.SignalKind.ProcessStart, Pid = 5, ProcessName = "a.exe" }) }
        };
        var loaded = new ReplayFile(scenario, Array.Empty<string>(), new[] { "3 Windows event(s) read" });
        var lines = ReplayConvert.ScenarioLines(loaded, scenario, new[] { "made by a test" });

        Assert.Equal("{\"#\":\"made by a test\"}", lines[0]);
        Assert.Equal("{\"#\":\"3 Windows event(s) read\"}", lines[1]);
        var parsed = TraceFormat.Parse(lines, "exported", out var warnings);
        Assert.Empty(warnings);
        Assert.Equal(new[] { "rule:sigma-x:pid=5" }, parsed.Expect);
        Assert.Single(parsed.Events);
    }

    [Fact]
    public void The_Command_Line_Takes_Two_Paths_After_Convert_Replay()
    {
        Assert.Equal(LaunchMode.ConvertReplay, LaunchModes.Resolve(new[] { "--convert-replay", "in.evtx", "out.jsonl" }, runningAsService: false));
        Assert.Equal(("in.evtx", "out.jsonl"), LaunchModes.TwoValues(new[] { "--convert-replay", "in.evtx", "out.jsonl" }, "--convert-replay"));
        Assert.Contains("needs two values", LaunchModes.Problem(new[] { "--convert-replay", "in.evtx" }));
        Assert.Equal(LaunchMode.Invalid, LaunchModes.Resolve(new[] { "--convert-replay", "in.evtx", "--selftest" }, runningAsService: false));
        Assert.Equal(LaunchMode.Invalid, LaunchModes.Resolve(new[] { "--convert-replay", "a", "b", "--selftest" }, runningAsService: false));
    }
}
