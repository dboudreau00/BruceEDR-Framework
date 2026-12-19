using System.Text.Json;
using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Gui.ViewModels;
using BruceEDR.Telemetry;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// Live events, and the Dashboard rows built from the service's log, are made from events, not from snapshots. An event now carries what
/// the verdict took off for a trusted publisher's signature (<see cref="BruceEvent.TrustDiscount"/>, left out of the JSON for every event
/// that is not about a trusted program), so they show the number the Dashboard row shows, which reads the snapshot. The "[-30] Signed by a
/// trusted publisher" reason only says what a signature usually takes off: the engine takes less, or none, of what it does not excuse.
/// </summary>
public class GuiEventVerdictScoreTests
{
    private static readonly DateTime T0 = new(2026, 12, 18, 9, 0, 0, DateTimeKind.Utc);
    private const string TrustLine = "[-30] Signed by a trusted publisher";

    private static string Gui(params string[] parts)
        => File.ReadAllText(TeachingFixtures.RepoFile(new[] { "gui", "BruceEDR.Gui" }.Concat(parts).ToArray()));

    private static ProfileSnapshot Snap(int counted, bool trusted, int takenOff) => new()
    {
        Pid = 701, ProcessName = "vssadmin.exe", ImagePath = @"C:\Windows\System32\vssadmin.exe", Score = counted, PeakScore = counted,
        Trusted = trusted, TrustDiscount = takenOff, Contained = false, SuspendedByAnalyst = false, Terminated = false,
        Reasons = trusted ? new[] { $"[+{counted}] Volume shadow copies deleted {{T1490}}", TrustLine } : new[] { $"[+{counted}] Volume shadow copies deleted {{T1490}}" },
        StagedArchives = Array.Empty<string>(), FirstSeenUtc = T0, LastUpdatedUtc = T0, IncidentId = "BR-20261218-00001-701",
    };

    private static BruceEvent Line(string level, int counted, int? recorded, params string[] reasons) => new()
    {
        Level = level, Category = "detection", TimeUtc = T0, Pid = 701, Process = "vssadmin.exe", Image = @"C:\Windows\System32\vssadmin.exe",
        Score = counted, Trigger = "ProcessStart", IncidentId = "inc-1", Reasons = reasons, TrustDiscount = recorded,
    };

    // ------------------------------------------------------------------ what the event carries

    [Fact]
    public void A_Verdict_Event_Carries_The_Discount_The_Verdict_Took_And_Only_For_A_Trusted_Program()
    {
        BruceEvent Made(ProfileSnapshot s) => Logger.ToEvent("WARN", new DetectionResult { Verdict = Verdict.Warn, Trigger = "ProcessStart", Snapshot = s });
        Assert.Equal(0, Made(Snap(50, true, 0)).TrustDiscount);          // trusted, and nothing came off: 0 is an answer
        Assert.Equal(30, Made(Snap(85, true, 30)).TrustDiscount);
        Assert.Equal(10, Made(Snap(70, true, 10)).TrustDiscount);        // part of it came off
        Assert.Null(Made(Snap(85, false, 0)).TrustDiscount);             // nobody trusted it: nothing to say
    }

    [Fact]
    public void The_Field_Is_Written_Only_When_It_Has_Something_To_Say_So_Every_Older_Records_Canonical_Form_Is_Unchanged()
    {
        string untrusted = JsonSerializer.Serialize(Line("WARN", 85, null));
        Assert.DoesNotContain("TrustDiscount", untrusted);
        string none = JsonSerializer.Serialize(Line("WARN", 50, 0, TrustLine));
        Assert.Contains("\"TrustDiscount\":0", none);
        Assert.Equal(0, JsonSerializer.Deserialize<BruceEvent>(none)!.TrustDiscount);
        Assert.Null(JsonSerializer.Deserialize<BruceEvent>(untrusted)!.TrustDiscount);

        string telemetry = File.ReadAllText(TeachingFixtures.RepoFile("Telemetry", "Telemetry.cs"));
        int at = telemetry.IndexOf("public int? TrustDiscount { get; init; }", StringComparison.Ordinal);
        Assert.True(at > 0);
        Assert.Contains("JsonIgnoreCondition.WhenWritingNull", telemetry[(at - 200)..at]);
        Assert.Contains("TrustDiscount = s.Trusted ? s.TrustDiscount : null,", File.ReadAllText(TeachingFixtures.RepoFile("Core", "Logger.cs")));
    }

    // ------------------------------------------------------------------ what the window shows

    [Fact]
    public void A_Live_Events_Line_Shows_The_Recorded_Discount_And_Reads_The_Reason_Only_For_An_Older_Line()
    {
        var reasons = new[] { "[+60] Volume shadow copies deleted {T1490}", TrustLine };
        Assert.Equal(60, VerdictDisplay.EventScore(60, recorded: 0, reasons));                     // nothing came off
        Assert.Equal(50, VerdictDisplay.EventScore(60, recorded: 10, reasons));
        Assert.Equal(30, VerdictDisplay.EventScore(60, recorded: null, reasons));                  // a line from before it was recorded: the reason says 30
        Assert.Equal(60, VerdictDisplay.EventScore(60, recorded: null, new[] { "[+60] x" }));      // nobody trusted it
        Assert.Equal(0, VerdictDisplay.EventScore(20, recorded: 20, reasons));                     // never below zero

        Assert.Contains("nothing came off", VerdictDisplay.EventScoreNote(60, 0, reasons));
        Assert.Equal("60 points of activity, minus 10 because a trusted publisher signed it. A signature does not excuse every rule, so less than the usual 30 came off. The verdict uses 50.",
            VerdictDisplay.EventScoreNote(60, 10, reasons));
        Assert.Equal("85 points of activity, minus 30 because a trusted publisher signed it. The verdict uses 55.",
            VerdictDisplay.EventScoreNote(85, 30, reasons));
        Assert.Equal("85 points of activity, minus 30 because a trusted publisher signed it. The verdict uses 55.",
            VerdictDisplay.EventScoreNote(85, null, reasons));                                      // the older line, as before
        Assert.Equal("", VerdictDisplay.EventScoreNote(85, null, new[] { "[+85] x" }));

        string rows = Gui("ViewModels", "Rows.cs");
        Assert.Contains("Score = VerdictDisplay.EventScore(e.Score, e.TrustDiscount, e.Reasons);", rows);
        Assert.Contains("string scoreNote = VerdictDisplay.EventScoreNote(e.Score, e.TrustDiscount, e.Reasons);", rows);
    }

    [Fact]
    public void A_Row_Built_From_The_Services_Log_Carries_The_Discount_The_Line_Recorded()
    {
        var book = new ServiceIncidentBook();
        book.Observe(Line("WARN", 50, 0, "[+50] x", TrustLine));                                                     // trusted, nothing came off
        book.Observe(Line("WARN", 85, null, "[+85] x", TrustLine) with { Pid = 702, IncidentId = "inc-2" });          // an older line: the reason says 30
        book.Observe(Line("WARN", 85, null, "[+85] x") with { Pid = 703, IncidentId = "inc-3" });                     // nobody trusted it
        var rows = book.Snapshots();

        var excused = rows.Single(r => r.IncidentId == "inc-1");
        Assert.True(excused.Trusted);
        Assert.Equal(0, excused.TrustDiscount);
        Assert.Equal(50, excused.VerdictScore);
        Assert.Equal(50, VerdictDisplay.Score(excused));
        Assert.StartsWith("50 points of activity. A trusted publisher signed it", VerdictDisplay.ScoreNote(excused));
        Assert.NotEqual("neutral", VerdictDisplay.Severity(excused, 80));                                            // not the grey of a calmed row

        var older = rows.Single(r => r.IncidentId == "inc-2");
        Assert.True(older.Trusted);
        Assert.Equal(30, older.TrustDiscount);
        Assert.Equal(55, older.VerdictScore);

        var plain = rows.Single(r => r.IncidentId == "inc-3");
        Assert.False(plain.Trusted);
        Assert.Equal(0, plain.TrustDiscount);
        Assert.Equal(85, plain.VerdictScore);
    }

    // ------------------------------------------------------------------ the real engine, end to end

    [Fact]
    public void A_Live_Events_Line_And_The_Dashboard_Row_Show_The_Same_Score_For_A_Trusted_Shadow_Copy_Deletion()
    {
        var clock = new ManualClock(T0);
        var engine = new DetectionEngine(
            new EngineOptions { WarnThreshold = 40, QuarantineThreshold = 200, TrustDiscount = 30 },
            _ => true,
            new EngineDependencies { Clock = clock, Tree = new ProcessTree(clock), ResolveProcessName = _ => null, Rules = new RuleEngine(TeachingFixtures.ShippedRules()) });
        engine.Ingest(new Signal { Kind = SignalKind.ProcessStart, Pid = 700, ProcessName = "cmd.exe", ImagePath = @"C:\Windows\System32\cmd.exe", CommandLine = "cmd.exe", TimestampUtc = clock.UtcNow });
        var verdicts = engine.Ingest(new Signal
        {
            Kind = SignalKind.ProcessStart, Pid = 701, ParentPid = 700, ProcessName = "vssadmin.exe", ImagePath = @"C:\Windows\System32\vssadmin.exe",
            CommandLine = "vssadmin.exe delete shadows /all /quiet", TimestampUtc = clock.UtcNow,
        });
        var warning = Assert.Single(verdicts, v => v.Snapshot.Pid == 701);
        var line = Logger.ToEvent("WARN", warning);                              // what the engine writes to every sink, Live events included

        Assert.Equal(warning.Snapshot.TrustDiscount, line.TrustDiscount);
        int row = VerdictDisplay.Score(warning.Snapshot);                         // the Dashboard row
        int live = VerdictDisplay.EventScore(line.Score, line.TrustDiscount, line.Reasons);   // the Live events line
        Assert.Equal(row, live);
        Assert.True(live >= 40, "the line shows at least the warn score the warning was raised at");
        // Without the field the line could only read the reason, which says the usual 30 and gave a score under the warning's own.
        Assert.NotEqual(live, VerdictDisplay.EventScore(line.Score, line.Reasons));
    }

    // ------------------------------------------------------------------ the SIEM note names it

    [Fact]
    public void The_Syslog_Note_Names_The_Field_Where_It_Says_Which_Fields_Are_Not_Always_There()
    {
        // The note wraps its lines mid-sentence: compare it with its whitespace collapsed.
        string note = System.Text.RegularExpressions.Regex.Replace(File.ReadAllText(TeachingFixtures.RepoFile("integrations", "siem", "generic-syslog.md")), @"\s+", " ");
        Assert.Contains("`TrustDiscount` only when a trusted publisher signed the program", note);
        Assert.Contains("`ProcessStartUtc` only when", note);
        Assert.Contains("`Source` only when", note);
    }
}
