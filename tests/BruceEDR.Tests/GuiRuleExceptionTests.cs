using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Gui.ViewModels;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// "Stop one rule for this program" (ViewModels/Exceptions/RuleExceptionEditor.cs) and the verdicts the Dashboard sets aside
/// (ReviewedIncidents.cs), both compiled into this project. Paths are invented, the file facts are a fake, and the config lives in a
/// temporary folder: nothing on this PC is read or changed.
/// </summary>
public sealed class GuiRuleExceptionTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "bruce-except-" + Guid.NewGuid().ToString("N"));
    private readonly string _config;
    private static readonly DateTime Today = new(2026, 12, 18, 10, 0, 0);

    private const string AdminTool = @"C:\Program Files\Vendor\Agent\agent.exe";
    private const string UserApp = @"C:\Users\alex\AppData\Local\Vendor\app.exe";
    private const string Ps = @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
    private const string Intune = @"C:\Program Files (x86)\Microsoft Intune Management Extension\AgentExecutor.exe";

    public GuiRuleExceptionTests()
    {
        Directory.CreateDirectory(_dir);
        _config = Path.Combine(_dir, "bruce.config.json");
        ConfigLoader.Save(new BruceConfig(), _config);
    }

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch { }
    }

    private static readonly (string, int, string)[] BeaconAndStaging =
    {
        ("builtin-beacon", 35, "Regular outbound beacon to 203.0.113.7:443"),
        ("archive-staged-in-temp", 30, "Archive written to a staging folder"),
        ("archive-staged-in-temp", 30, "Archive written to a staging folder"),
        ("", 10, "A reason from before rule ids"),
        ("builtin-trust", -30, "Signed by a trusted publisher"),
        ("watchlist:name:agent.exe", 20, "Watchlisted process name"),
    };

    private static ExceptionTarget Target(string path, string name, int score = 85, string parent = "", string cmd = "",
                                          params (string, int, string)[] reasons) => new()
    {
        ProcessName = name, ImagePath = path, ParentImagePath = parent, CommandLine = cmd, Score = score, WarnAt = 50,
        Reasons = reasons.Length > 0 ? reasons : BeaconAndStaging,
    };

    private RuleExceptionEditor Editor(ExceptionTarget target, GuiAllowTests.FakeFacts? facts = null, string preselect = "")
        => new(target, _config, facts ?? new GuiAllowTests.FakeFacts(), Today, preselect);

    private static bool AdminOnly(string path) => new GuiAllowTests.FakeFacts().AdminOnly(path);

    // ------------------------------------------------------------------ the rule

    [Fact]
    public void The_dialog_offers_only_the_rules_the_process_scored_by_once_each_with_their_points()
    {
        var editor = Editor(Target(AdminTool, "agent.exe"));
        Assert.Equal(new[] { "archive-staged-in-temp", "builtin-beacon" }, editor.Rules.Select(r => r.RuleId));
        var staging = editor.Rules[0];
        Assert.Equal((60, 2), (staging.Points, staging.Times));
        Assert.Contains("+60 (2 times)", staging.Label);
        // A reason without an id, a negative one and the operator's own watchlist entries are not rules an exception can name.
        Assert.DoesNotContain(editor.Rules, r => r.RuleId.StartsWith("watchlist:") || r.Points <= 0);
        Assert.Same(staging, editor.SelectedRule);
        Assert.Equal("builtin-beacon", Editor(Target(AdminTool, "agent.exe"), preselect: "builtin-beacon").SelectedRule!.RuleId);
    }

    [Fact]
    public void The_outcome_says_whether_the_row_leaves_the_list()
    {
        var editor = Editor(Target(AdminTool, "agent.exe", score: 85), preselect: "archive-staged-in-temp");
        Assert.Equal(25, editor.RemainingScore);
        Assert.Contains("under the warn score of 50, so it leaves the list", editor.Outcome);
        editor.SelectedRule = editor.Rules.Single(r => r.RuleId == "builtin-beacon");
        Assert.Equal(50, editor.RemainingScore);
        Assert.Contains("stays on the list for its other reasons", editor.Outcome);
    }

    [Fact]
    public void A_process_that_scored_by_no_nameable_rule_has_nothing_to_choose()
    {
        var editor = Editor(Target(AdminTool, "agent.exe", reasons: ("", 50, "old reason")));
        Assert.False(editor.HasRules);
        Assert.False(editor.CanSave);
        Assert.Contains("scored by no rule that an exception can name", editor.Problem);
        Assert.False(editor.Save());
        Assert.Empty(ExceptionFile.Read(_config));
    }

    // ------------------------------------------------------------------ naming the program

    [Fact]
    public void An_admin_installed_program_is_named_by_its_path_and_the_entry_is_written()
    {
        var editor = Editor(Target(AdminTool, "agent.exe"), preselect: "builtin-beacon");
        Assert.Contains("Named by its path", editor.Identity);
        Assert.False(editor.IsHost);
        Assert.True(editor.CanSave, editor.Problem);

        Assert.True(editor.Save());
        Assert.Contains("builtin-beacon no longer counts for agent.exe", editor.SavedMessage);
        var entry = Assert.Single(ExceptionFile.Read(_config));
        Assert.Equal(("builtin-beacon", AdminTool, "", "", "", ""), (entry.Rule, entry.Path, entry.Signer, entry.Sha256, entry.Parent, entry.CommandLineContains));
        Assert.Equal("Added from the dashboard on 2026-12-18", entry.Note);
    }

    [Fact]
    public void A_signed_per_user_program_is_named_by_path_and_publisher_and_the_engine_matches_only_that_signer()
    {
        var facts = new GuiAllowTests.FakeFacts();
        facts.Publishers[UserApp] = "Vendor Ltd";
        var editor = Editor(Target(UserApp, "app.exe"), facts, "builtin-beacon");
        Assert.Contains("Named by its path and its publisher (Vendor Ltd)", editor.Identity);
        Assert.True(editor.Save(), editor.Problem);

        var compiled = DetectionExceptionList.Compile(ExceptionFile.Read(_config), AdminOnly);
        Assert.Equal(1, compiled.Count);
        ExceptionSubject Subject(bool signed, string publisher) => new()
        {
            ProcessName = "app.exe", ImagePath = UserApp, Signature = () => (signed, publisher),
        };
        Assert.NotNull(compiled.Find("builtin-beacon", Subject(true, "Vendor Ltd")));
        Assert.Null(compiled.Find("builtin-beacon", Subject(false, "")));          // an unsigned file dropped at that path
        Assert.Null(compiled.Find("archive-staged-in-temp", Subject(true, "Vendor Ltd")));   // every other rule still counts
    }

    [Fact]
    public void An_unsigned_per_user_program_is_named_by_its_hash()
    {
        var editor = Editor(Target(UserApp, "app.exe"), preselect: "builtin-beacon");
        Assert.Contains("Named by its SHA-256", editor.Identity);
        Assert.True(editor.Save(), editor.Problem);
        var entry = Assert.Single(ExceptionFile.Read(_config));
        Assert.Equal(GuiAllowTests.FakeFacts.DefaultHash, entry.Sha256);
        Assert.Equal("", entry.Signer);
    }

    [Fact]
    public void A_process_known_only_by_its_name_cannot_be_excepted()
    {
        var editor = Editor(Target("agent.exe", "agent.exe"));
        Assert.False(editor.HasPath);
        Assert.False(editor.CanSave);
        Assert.Contains("only by its name", editor.Problem);
        Assert.False(editor.Save());
        Assert.Empty(ExceptionFile.Read(_config));
    }

    // ------------------------------------------------------------------ a program that runs scripts

    [Fact]
    public void A_script_host_needs_what_starts_it_or_part_of_its_command_line_and_the_dialog_shows_the_engines_words()
    {
        var editor = Editor(Target(Ps, "powershell.exe", cmd: "powershell.exe -NoProfile -Command Get-Date",
            reasons: ("powershell-stealth-flags", 40, "PowerShell started hidden")));
        Assert.True(editor.IsHost);
        Assert.Contains("runs whatever script it is given", editor.HostNote);
        Assert.Equal("", editor.Parent);
        Assert.Equal("", editor.CommandLinePart);
        // The refusal is DetectionExceptionList.Problem's own sentence, shown before anything is written.
        Assert.Contains("must also name the program that starts it or a part of its command line", editor.Problem);
        Assert.False(editor.CanSave);
        Assert.False(editor.Save());
        Assert.Empty(ExceptionFile.Read(_config));

        editor.CommandLinePart = "-e";
        Assert.Contains("shorter than 6 characters", editor.Problem);
        editor.CommandLinePart = "";
        editor.Parent = Intune;
        Assert.True(editor.CanSave, editor.Problem);
        Assert.True(editor.Save());
        var entry = Assert.Single(ExceptionFile.Read(_config));
        Assert.Equal((Ps, Intune), (entry.Path, entry.Parent));

        var compiled = DetectionExceptionList.Compile(ExceptionFile.Read(_config), AdminOnly);
        Assert.NotNull(compiled.Find("powershell-stealth-flags", new ExceptionSubject { ProcessName = "powershell.exe", ImagePath = Ps, ParentImagePath = Intune }));
        Assert.Null(compiled.Find("powershell-stealth-flags", new ExceptionSubject { ProcessName = "powershell.exe", ImagePath = Ps, ParentImagePath = @"C:\Windows\explorer.exe" }));
    }

    [Fact]
    public void A_script_host_is_pre_filled_with_its_parent_and_the_script_it_was_given()
    {
        var editor = Editor(Target(Ps, "powershell.exe", parent: Intune,
            cmd: "\"powershell.exe\" -ExecutionPolicy Bypass -File \"C:\\IT\\Scripts\\nightly report.ps1\"",
            reasons: ("powershell-stealth-flags", 40, "PowerShell started hidden")));
        Assert.Equal(Intune, editor.Parent);
        Assert.Equal(@"C:\IT\Scripts\nightly report.ps1", editor.CommandLinePart);
        Assert.True(editor.CanSave, editor.Problem);
    }

    [Theory]
    [InlineData("powershell.exe -File C:\\Scripts\\backup.ps1", "C:\\Scripts\\backup.ps1")]
    [InlineData("rundll32.exe C:\\Users\\alex\\AppData\\Local\\x\\helper.dll,Run", "C:\\Users\\alex\\AppData\\Local\\x\\helper.dll")]
    [InlineData("python.exe -u tools\\report.py --day 1", "tools\\report.py")]
    [InlineData("cmd.exe /c dir", "")]
    [InlineData("powershell.exe -enc SQBFAFgA", "")]
    [InlineData("", "")]
    public void The_script_a_host_was_given_is_found_on_its_command_line(string commandLine, string expected)
        => Assert.Equal(expected, RuleExceptionEditor.ScriptPart(commandLine));

    // ------------------------------------------------------------------ the file

    [Fact]
    public void The_same_exception_is_written_once_and_remove_takes_it_out()
    {
        var entry = new DetectionExceptionConfig { Rule = "builtin-beacon", Path = AdminTool, Note = "one" };
        Assert.True(ExceptionFile.Add(_config, entry, AdminOnly, "agent.exe").Added);
        var again = ExceptionFile.Add(_config, new DetectionExceptionConfig { Rule = "BUILTIN-BEACON", Path = AdminTool, Note = "two" }, AdminOnly, "agent.exe");
        Assert.True(again.Ok);
        Assert.False(again.Added);
        Assert.Contains("already stopped", again.Message);
        Assert.Single(ExceptionFile.Read(_config));

        Assert.True(ExceptionFile.Remove(_config, entry));
        Assert.Empty(ExceptionFile.Read(_config));
        Assert.False(ExceptionFile.Remove(_config, entry));
    }

    [Fact]
    public void An_entry_the_engine_would_refuse_is_never_written()
    {
        var (ok, message, added) = ExceptionFile.Add(_config, new DetectionExceptionConfig { Rule = "*", Path = AdminTool }, AdminOnly, "agent.exe");
        Assert.False(ok);
        Assert.False(added);
        Assert.StartsWith("Not saved: '*' is not a rule id", message);
        Assert.Empty(ExceptionFile.Read(_config));
    }

    [Fact]
    public void Other_settings_in_the_file_survive_an_exception_being_added()
    {
        var cfg = ConfigLoader.Load(_config);
        cfg.Detection.WarnThreshold = 45;
        cfg.Watchlist.Entries = new[] { new WatchlistEntryConfig { Match = "name", Value = "mimikatz.exe", Action = "quarantine" } };
        ConfigLoader.Save(cfg, _config);

        Assert.True(ExceptionFile.Add(_config, new DetectionExceptionConfig { Rule = "builtin-beacon", Path = AdminTool }, AdminOnly, "agent.exe").Added);
        var after = ConfigLoader.Load(_config);
        Assert.Equal(45, after.Detection.WarnThreshold);
        Assert.Single(after.Watchlist.Entries);
        Assert.Single(after.Detection.Exceptions);
    }

    // ------------------------------------------------------------------ the Watchlist page's list

    [Fact]
    public void The_watchlist_page_lists_each_exception_with_its_program_and_narrowing_and_remove_writes_the_config()
    {
        ExceptionFile.Add(_config, new DetectionExceptionConfig { Rule = "builtin-beacon", Path = UserApp, Signer = "Vendor Ltd", Note = "sync agent" }, AdminOnly, "app.exe");
        ExceptionFile.Add(_config, new DetectionExceptionConfig { Rule = "powershell-stealth-flags", Path = Ps, Parent = Intune, CommandLineContains = @"\IT\Scripts\" }, AdminOnly, "powershell.exe");
        var list = new ExceptionList(_config, AdminOnly);
        list.Reload();

        Assert.Equal(2, list.Rows.Count);
        var beacon = list.Rows[0];
        Assert.Equal(("builtin-beacon", UserApp, "signed by Vendor Ltd", "sync agent"), (beacon.Rule, beacon.Program, beacon.Narrowing, beacon.Note));
        Assert.False(beacon.HasProblem);
        Assert.Equal($"started by {Intune}; command line containing \"\\IT\\Scripts\\\"", list.Rows[1].Narrowing);
        Assert.Equal("builtin-beacon stopped for " + UserApp, beacon.ToString());

        // Asked first; "no" leaves the file alone.
        list.Confirm = _ => false;
        list.RemoveCommand.Execute(beacon);
        Assert.Equal(2, ExceptionFile.Read(_config).Count);

        list.Confirm = _ => true;
        list.RemoveCommand.Execute(beacon);
        Assert.Equal("powershell-stealth-flags", Assert.Single(ExceptionFile.Read(_config)).Rule);
        Assert.Single(list.Rows);
        Assert.Contains("builtin-beacon counts again for", list.Message);
    }

    [Fact]
    public void An_entry_the_engine_skips_says_why_on_the_watchlist_page()
    {
        // Hand-written into the file, naming too little: the page says what the engine says when it skips it.
        var cfg = ConfigLoader.Load(_config);
        cfg.Detection.Exceptions = new[] { new DetectionExceptionConfig { Rule = "powershell-stealth-flags", Path = Ps } };
        ConfigLoader.Save(cfg, _config);
        var list = new ExceptionList(_config, AdminOnly);
        list.Reload();
        var row = Assert.Single(list.Rows);
        Assert.True(row.HasProblem);
        Assert.Contains("The engine skips this entry", row.Problem);
        Assert.Contains("runs whatever script it is given", row.Problem);
        Assert.Equal("only this program", row.Narrowing);
    }

    // ------------------------------------------------------------------ verdicts set aside

    private static ProfileSnapshot Snap(string incident = "BR-20261218-00001-4242", string image = AdminTool, string[]? techniques = null,
                                        bool contained = true, bool skipped = true, bool suspended = false, params (string Rule, int Points)[] reasons) => new()
    {
        Pid = 4242, ProcessName = "agent.exe", ImagePath = image, Score = 85, Trusted = false, Contained = contained, ContainmentSkipped = skipped,
        SuspendedByAnalyst = suspended, Terminated = false, Reasons = Array.Empty<string>(), StagedArchives = Array.Empty<string>(),
        FirstSeenUtc = Today, LastUpdatedUtc = Today, IncidentId = incident, Generation = 7,
        Techniques = techniques ?? new[] { "T1071" },
        ReasonLog = (reasons.Length > 0 ? reasons : new[] { ("builtin-beacon", 35) })
            .Select(r => new ReasonEntry { Points = r.Item2, Text = r.Item1, RuleId = r.Item1 }).ToArray(),
    };

    private static ReviewedIncidents Reviewed(ProfileSnapshot s, string reason = ReviewedIncidents.FalsePositive)
    {
        var list = new ReviewedIncidents();
        list.Mark(s.IncidentId, s.Generation, s.ImagePath, s.Techniques, s.ReasonLog.Where(r => r.Points > 0).Select(r => r.RuleId), reason, Today);
        return list;
    }

    [Fact]
    public void A_set_aside_verdict_stays_off_the_list_while_it_repeats_what_it_did()
    {
        var list = Reviewed(Snap());
        Assert.Equal(ReviewState.Hidden, list.Check(Snap()));
        // More beacons to more addresses: the same rule and technique again, still nothing new to review.
        Assert.Equal(ReviewState.Hidden, list.Check(Snap(reasons: new[] { ("builtin-beacon", 35), ("builtin-beacon", 35) })));
        // The engine's own lines with no points (an exception's "not counted") are not new evidence.
        Assert.Equal(ReviewState.Hidden, list.Check(Snap(reasons: new[] { ("builtin-beacon", 35), ("archive-staged-in-temp", 0) })));
        Assert.Equal(ReviewedIncidents.FalsePositive, list.ReasonFor("BR-20261218-00001-4242", 7));
    }

    [Fact]
    public void A_set_aside_verdict_comes_back_when_the_process_scores_a_new_technique()
    {
        var list = Reviewed(Snap());
        Assert.Equal(ReviewState.CameBack, list.Check(Snap(techniques: new[] { "T1071", "T1003.001" })));
        // Said once: it is forgotten, so it is listed from now on.
        Assert.Equal(ReviewState.Listed, list.Check(Snap()));
        Assert.Equal(0, list.Count);
    }

    [Fact]
    public void A_set_aside_verdict_comes_back_when_a_new_rule_scores()
    {
        var list = Reviewed(Snap());
        Assert.Equal(ReviewState.CameBack, list.Check(Snap(reasons: new[] { ("builtin-beacon", 35), ("builtin-lsass-access", 60) })));
    }

    [Fact]
    public void A_reason_without_a_rule_id_is_judged_by_its_technique_only()
    {
        // Rows that follow the service's incident log carry a rule id only where a reason's title matched a loaded rule. A reason
        // without one cannot be told apart from a repeat, so only a new technique brings the verdict back.
        var list = Reviewed(Snap());
        Assert.Equal(ReviewState.Hidden, list.Check(Snap(reasons: new[] { ("builtin-beacon", 35), ("", 40) })));
        Assert.Equal(ReviewState.CameBack, list.Check(Snap(techniques: new[] { "T1071", "T1555.003" }, reasons: new[] { ("builtin-beacon", 35), ("", 40) })));
    }

    [Fact]
    public void Another_program_under_the_same_id_is_not_the_one_that_was_reviewed()
        => Assert.Equal(ReviewState.Listed, Reviewed(Snap()).Check(Snap(image: @"C:\Users\alex\Downloads\other.exe")));

    [Fact]
    public void A_process_BruceEDR_holds_is_never_set_aside_so_release_stays_in_reach()
    {
        Assert.True(ReviewedIncidents.MayHold(Snap(suspended: true), monitorOnly: true));
        Assert.True(ReviewedIncidents.MayHold(Snap(contained: true, skipped: false), monitorOnly: true));
        // Enforce mode: a skipped containment may still have had its network blocked by the playbook.
        Assert.True(ReviewedIncidents.MayHold(Snap(contained: true, skipped: true), monitorOnly: false));
        Assert.False(ReviewedIncidents.MayHold(Snap(contained: true, skipped: true), monitorOnly: true));
        Assert.False(ReviewedIncidents.MayHold(Snap(contained: false, skipped: false), monitorOnly: false));
        // Released: BruceEDR resumed it and lifted the block, so it holds nothing any more.
        Assert.False(ReviewedIncidents.MayHold(Snap(contained: true, skipped: false) with { ReleasedByAnalyst = true }, monitorOnly: false));
    }

    [Fact]
    public void Saved_entries_round_trip_and_old_ones_expire()
    {
        var list = Reviewed(Snap());
        var again = new ReviewedIncidents(list.Saved, Today.AddDays(1));
        Assert.Equal(ReviewState.Hidden, again.Check(Snap()));
        Assert.Equal(0, new ReviewedIncidents(list.Saved, Today.AddDays(31)).Count);

        var many = new ReviewedIncidents();
        for (int i = 0; i < ReviewedIncidents.Keep + 20; i++)
            many.Mark("BR-" + i, i, AdminTool, Array.Empty<string>(), Array.Empty<string>(), ReviewedIncidents.FalsePositive, Today.AddMinutes(i));
        Assert.Equal(ReviewedIncidents.Keep, many.Count);
        Assert.Null(many.ReasonFor("BR-0", 0));                     // the oldest went first
        Assert.NotNull(many.ReasonFor("BR-" + (ReviewedIncidents.Keep + 19), 0));
    }

    [Fact]
    public void A_verdict_without_an_incident_id_is_remembered_by_its_generation()
    {
        Assert.Equal("generation 7", ReviewedIncidents.KeyOf("", 7));
        Assert.Equal(ReviewState.Hidden, Reviewed(Snap(incident: "")).Check(Snap(incident: "")));
    }
}
