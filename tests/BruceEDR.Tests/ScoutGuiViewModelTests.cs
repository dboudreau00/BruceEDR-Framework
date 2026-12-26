using BruceEDR.Configuration;
using BruceEDR.Gui.ViewModels;
using BruceEDR.Scout;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// The Scout tab's behaviour, run against a fake IScoutService and a real bruce.config.json in a temp folder. The screen itself
/// (XAML) is read as text in <see cref="ScoutGuiViewTextTests"/>; everything that decides what the screen does is here.
/// </summary>
public class ScoutGuiViewModelTests
{
    [Fact]
    public void Save_action_reflects_current_scout_mode()
    {
        using var env = new Env();
        var vm = env.Vm;
        vm.SetGlobalMode(ScoutModes.Off);
        Assert.Equal("Save settings", vm.SaveLabel);
        vm.SetGlobalMode(ScoutModes.DryRun);
        Assert.Equal("Save dry run", vm.SaveLabel);
        vm.SetGlobalMode(ScoutModes.Armed);
        Assert.Equal("Save and arm", vm.SaveLabel);
    }

    [Fact]
    public void A_new_lockdown_does_not_stand_beside_the_answer_to_an_earlier_unlock()
    {
        using var env = new Env();
        var one = new ScoutLockdown { SinceUtc = new DateTime(2026, 12, 24, 6, 0, 0, DateTimeKind.Utc), RuleId = "r1", Changes = new[] { "network adapter disabled" } };
        env.Service.StatusValue = env.Service.StatusValue with { Lockdown = one };
        env.Vm.RefreshStatus();
        env.Vm.Unlock("wrong");
        env.Vm.RefreshStatus();
        Assert.True(env.Vm.UnlockMessageIsError);                       // the same lockdown: its answer stays
        Assert.NotEqual("", env.Vm.UnlockMessage);

        env.Vm.Unlock(FakeScoutService.GoodPassword);
        Assert.False(env.Vm.ShowLockdown);
        Assert.StartsWith("Unlocked", env.Vm.UnlockMessage);

        env.Service.StatusValue = env.Service.StatusValue with { Lockdown = one with { SinceUtc = one.SinceUtc.AddHours(3) } };
        env.Vm.RefreshStatus();
        Assert.True(env.Vm.ShowLockdown);
        Assert.Equal("", env.Vm.UnlockMessage);
    }

    [Fact]
    public void A_script_put_in_the_folder_while_the_page_is_open_is_found_without_a_reload()
    {
        var scout = Scout(Rule("one", ScoutModes.DryRun, new[] { "a.exe" }, Step("s1", ScoutActions.Log)));
        scout.AllowHostActions = scout.AllowCustomCommands = true;
        using var env = new Env(scout, attach: false);
        var files = new FakeCommandFileSource();
        env.Vm.CommandSource = files;
        env.Service.CustomAcknowledged = true;
        env.Vm.AttachService(env.Service);
        ScoutCommandFile File(string name) => new(name, @"C:\Program Files\BruceEDR\scout\commands\" + name, true, "Only administrators can change " + name + ".");

        files.Files.Add(File("collect.ps1"));
        var step = env.Vm.AddStepOf(ScoutActions.RunCommand)!;
        Assert.Equal("collect.ps1", Assert.Single(step.CommandFiles).Name);             // listed when the block is added

        files.Files.Add(File("second.ps1"));
        step.CommandText = "second.ps1";
        Assert.Equal("Only administrators can change second.ps1.", step.CommandVerdict);   // and when a name is typed

        step.CommandText = "third.ps1";
        Assert.StartsWith("Not in the scout\\commands folder", step.CommandVerdict);
        files.Files.Add(File("third.ps1"));
        env.Vm.RefreshStatus();
        Assert.Equal("Only administrators can change third.ps1.", step.CommandVerdict);    // the name first, then the file
        Assert.True(step.CommandVerdictSafe);
        Assert.Equal(2, env.Vm.SelectedRule!.Steps.Count);                              // the unsaved step is still there
    }

    [Theory]
    [InlineData("-Quick\r\n", new[] { "-Quick" })]
    [InlineData("-Quick\n\n\n", new[] { "-Quick" })]
    [InlineData("-Name\r\n\r\n-Quick\r\n", new[] { "-Name", "", "-Quick" })]
    [InlineData("\r\n", null)]
    public void Enter_after_the_last_argument_is_not_an_argument(string typed, string[]? kept)
    {
        var step = Step("s1", ScoutActions.RunCommand);
        step.Command = "x.ps1";
        step.Arguments = new[] { "-Old", "" };
        using var env = new Env(Scout(Rule("one", ScoutModes.DryRun, new[] { "a.exe" }, step)));
        var row = env.Vm.Rules[0].Steps[0];
        row.ArgumentsText = row.ArgumentsText;
        Assert.Equal(new[] { "-Old", "" }, row.ToConfig().Arguments);                    // the file's own empty argument stays
        row.ArgumentsText = typed;
        Assert.Equal(kept, row.ToConfig().Arguments);
    }

    // -------------------------------------------------------------- helpers
    private static ScoutStepConfig Step(string id, string action, int after = 0) => new() { Id = id, Action = action, AfterSeconds = after };

    private static ScoutRuleConfig Rule(string id, string mode, string[] names, params ScoutStepConfig[] steps)
        => new() { Id = id, Mode = mode, Names = names, Steps = steps };

    private static ScoutConfig Scout(params ScoutRuleConfig[] rules) => new() { Rules = rules };

    private sealed class Env : IDisposable
    {
        public readonly string Dir = Path.Combine(Path.GetTempPath(), "scout-gui-" + Guid.NewGuid().ToString("N"));
        public string ConfigPath => Path.Combine(Dir, "bruce.config.json");
        public readonly FakeScoutService Service = new();
        public ScoutViewModel Vm { get; }

        public Env(ScoutConfig? scout = null, bool attach = true, Action<BruceConfig>? other = null)
        {
            Directory.CreateDirectory(Dir);
            var cfg = new BruceConfig { Scout = scout ?? new ScoutConfig() };
            other?.Invoke(cfg);
            ConfigLoader.Save(cfg, ConfigPath);
            Vm = new ScoutViewModel(ConfigPath) { CurrentAccountName = @"LAB\admin" };
            if (attach) Vm.AttachService(Service);
        }

        public ScoutConfig Disk() => ConfigLoader.Load(ConfigPath).Scout;
        public string DiskText() => File.ReadAllText(ConfigPath);
        public void Dispose() { try { Directory.Delete(Dir, true); } catch { /* a temp folder */ } }
    }

    private static string[] Order(ScoutRuleRow rule) => rule.Steps.Select(s => s.Id).ToArray();
    private static string Shape(ScoutRuleRow rule) => string.Join(",", rule.Steps.Select(s => $"{s.Id}@{s.AfterSeconds}"));

    private static ScoutRuleConfig FiveSteps(string id = "r")
        => Rule(id, ScoutModes.DryRun, new[] { "a.exe" },
            Step("A", ScoutActions.Log, 0), Step("B", ScoutActions.Notify, 5), Step("C", ScoutActions.Suspend, 5),
            Step("D", ScoutActions.CollectTriage, 10), Step("E", ScoutActions.Kill, 30));

    // -------------------------------------------------------------- the order of the blocks
    [Fact]
    public void Blocks_Load_In_Run_Order_Offset_First_Then_Position()
    {
        using var env = new Env(Scout(Rule("r", ScoutModes.DryRun, new[] { "a.exe" },
            Step("s1", ScoutActions.Log, 30), Step("s2", ScoutActions.Notify, 0), Step("s3", ScoutActions.Kill, 30), Step("s4", ScoutActions.Suspend, 0))));

        Assert.Equal("s2@0,s4@0,s1@30,s3@30", Shape(env.Vm.SelectedRule!));
    }

    [Fact]
    public void An_Offset_Edit_Sorts_The_Block_To_Where_Its_Time_Belongs_And_Ties_Keep_Their_Order()
    {
        using var env = new Env(Scout(FiveSteps()));
        var rule = env.Vm.SelectedRule!;
        var moved = new List<ScoutStepRow>();
        env.Vm.StepFocusRequested += (row, target) => { if (target == "offset") moved.Add(row); };

        rule.Steps.Single(s => s.Id == "A").OffsetText = "10";           // 0 -> 10: after B and C (5), before D (10, lower position)
        Assert.Equal("B@5,C@5,A@10,D@10,E@30", Shape(rule));

        rule.Steps.Single(s => s.Id == "E").OffsetText = "2 min";
        Assert.Equal(120, rule.Steps.Single(s => s.Id == "E").AfterSeconds);
        Assert.Equal("B@5,C@5,A@10,D@10,E@120", Shape(rule));

        rule.Steps.Single(s => s.Id == "D").OffsetText = "0";
        Assert.Equal("D@0,B@5,C@5,A@10,E@120", Shape(rule));
        Assert.Equal(new[] { "A", "E", "D" }, moved.Select(m => m.Id));   // the screen is told which block to keep the focus on
    }

    [Theory]
    [InlineData("abc")]
    [InlineData("")]
    [InlineData("-5")]
    [InlineData("1.5")]
    [InlineData("3601")]
    [InlineData("5 parsecs")]
    [InlineData("1 min 30")]
    public void An_Offset_That_Cannot_Be_Read_Is_Kept_As_Typed_With_Its_Reason_And_Changes_Nothing(string typed)
    {
        using var env = new Env(Scout(FiveSteps()));
        var rule = env.Vm.SelectedRule!;
        var b = rule.Steps.Single(s => s.Id == "B");

        b.OffsetText = typed;

        Assert.Equal(typed, b.OffsetText);
        Assert.NotEqual("", b.OffsetError);
        Assert.Equal(5, b.AfterSeconds);
        Assert.Equal("A@0,B@5,C@5,D@10,E@30", Shape(rule));
        Assert.False(env.Vm.Save());   // a problem stands in the way of the file
        Assert.Contains("problem", env.Vm.Message);
    }

    [Theory]
    [InlineData("30", 30)]
    [InlineData("30 s", 30)]
    [InlineData("30s", 30)]
    [InlineData("2 min", 120)]
    [InlineData("2m", 120)]
    [InlineData("1 h", 3600)]
    [InlineData("1 min 30 s", 90)]
    [InlineData("0", 0)]
    public void Offsets_Are_Read_In_Seconds_Minutes_And_Hours(string typed, int seconds)
    {
        var (value, error) = ScoutTime.TryParse(typed);
        Assert.Equal(seconds, value);
        Assert.Equal("", error);
        Assert.Equal(seconds, ScoutTime.TryParse(ScoutTime.Format(seconds)).Seconds);   // what the box shows reads back the same
    }

    [Theory]
    [InlineData(0, "0 s")]
    [InlineData(59, "59 s")]
    [InlineData(60, "1 min")]
    [InlineData(90, "1 min 30 s")]
    [InlineData(3600, "1 h")]
    [InlineData(3601, "1 h 1 s")]
    [InlineData(5400, "1 h 30 min")]
    public void Offsets_Are_Shown_In_Plain_Units_That_Fit_The_Ruler(int seconds, string shown)
    {
        Assert.Equal(shown, ScoutTime.Format(seconds));
    }

    [Fact]
    public void A_Message_Is_Green_Only_For_Something_That_Was_Done_And_Red_For_A_Refusal()
    {
        using var env = new Env(Scout(FiveSteps()));
        var vm = env.Vm;

        env.Vm.SelectedRule!.Note = "x";
        Assert.True(vm.Save(), vm.Message);
        Assert.True(vm.MessageIsGood);
        Assert.False(vm.MessageIsError);

        vm.SetRuleMode(vm.SelectedRule!, ScoutModes.Armed);
        vm.Save();
        vm.CancelArm();                                   // "Not saved. Nothing was armed." is a plain note, not good news
        Assert.False(vm.MessageIsGood);
        Assert.False(vm.MessageIsError);

        vm.SelectedRule!.Steps[0].OffsetText = "soon";
        vm.SetRuleMode(vm.SelectedRule!, ScoutModes.DryRun);
        Assert.False(vm.Save());
        Assert.True(vm.MessageIsError);
        Assert.False(vm.MessageIsGood);
    }

    [Fact]
    public void Move_Up_Swaps_With_An_Equal_Offset_And_Takes_The_Earlier_Offset_Of_A_Lower_One()
    {
        using var env = new Env(Scout(FiveSteps()));
        var rule = env.Vm.SelectedRule!;
        ScoutStepRow S(string id) => rule.Steps.Single(s => s.Id == id);

        env.Vm.MoveUpCommand.Execute(S("C"));        // C is under B at the same time: they swap, nothing changes time
        Assert.Equal("A@0,C@5,B@5,D@10,E@30", Shape(rule));

        env.Vm.MoveUpCommand.Execute(S("D"));        // D (10) is under B (5): D takes 5 and goes in front of B
        Assert.Equal("A@0,C@5,D@5,B@5,E@30", Shape(rule));

        env.Vm.MoveUpCommand.Execute(S("C"));        // C (5) is under A (0): C takes 0 and goes in front of A
        Assert.Equal("C@0,A@0,D@5,B@5,E@30", Shape(rule));
        Assert.False(env.Vm.MoveUpCommand.CanExecute(S("C")));   // the top block has nowhere to go
    }

    [Fact]
    public void Move_Down_Is_The_Mirror_Image()
    {
        using var env = new Env(Scout(FiveSteps()));
        var rule = env.Vm.SelectedRule!;
        ScoutStepRow S(string id) => rule.Steps.Single(s => s.Id == id);

        env.Vm.MoveDownCommand.Execute(S("B"));      // B is above C at the same time: they swap
        Assert.Equal("A@0,C@5,B@5,D@10,E@30", Shape(rule));

        env.Vm.MoveDownCommand.Execute(S("A"));      // A (0) is above C (5): A takes 5 and goes after C
        Assert.Equal("C@5,A@5,B@5,D@10,E@30", Shape(rule));

        env.Vm.MoveDownCommand.Execute(S("E"));
        Assert.False(env.Vm.MoveDownCommand.CanExecute(S("E")));
    }

    [Fact]
    public void Dragging_And_The_Up_And_Down_Buttons_Give_The_Same_Order_For_Every_Start_And_Target()
    {
        var rule = FiveSteps();
        for (int from = 0; from < 5; from++)
            for (int to = 0; to < 5; to++)
            {
                using var drag = new Env(Scout(rule));
                using var keys = new Env(Scout(rule));
                var d = drag.Vm.SelectedRule!;
                var k = keys.Vm.SelectedRule!;

                drag.Vm.DropStep(d.Steps[from], d.Steps[to]);

                // Alt+Up and Alt+Down in the screen are bound to these same two commands.
                var row = k.Steps[from];
                for (int i = 0; i < Math.Abs(to - from); i++)
                    (to < from ? keys.Vm.MoveUpCommand : keys.Vm.MoveDownCommand).Execute(row);

                Assert.Equal(Shape(k), Shape(d));
            }
    }

    [Fact]
    public void Whatever_Is_Moved_The_Screen_Order_Stays_The_Run_Order()
    {
        using var env = new Env(Scout(FiveSteps()));
        var rule = env.Vm.SelectedRule!;
        var random = new Random(7);
        for (int i = 0; i < 300; i++)
        {
            var row = rule.Steps[random.Next(rule.Steps.Count)];
            switch (random.Next(3))
            {
                case 0: env.Vm.MoveStepUp(row); break;
                case 1: env.Vm.MoveStepDown(row); break;
                default: row.OffsetText = random.Next(0, 40).ToString(); break;
            }
            var offsets = rule.Steps.Select(s => s.AfterSeconds).ToList();
            Assert.Equal(offsets.OrderBy(o => o), offsets);
            Assert.Equal(Enumerable.Range(1, rule.Steps.Count), rule.Steps.Select(s => s.Position));
        }
    }

    [Fact]
    public void Saving_Writes_The_Steps_In_Run_Order_So_The_File_Reads_Top_To_Bottom()
    {
        using var env = new Env(Scout(Rule("r", ScoutModes.DryRun, new[] { "a.exe" },
            Step("s1", ScoutActions.Log, 30), Step("s2", ScoutActions.Notify, 0), Step("s3", ScoutActions.Kill, 5))));
        env.Vm.MoveStepUp(env.Vm.SelectedRule!.Steps.Single(s => s.Id == "s1"));
        env.Vm.SelectedRule!.Steps.Single(s => s.Id == "s2").OffsetText = "60";

        Assert.True(env.Vm.Save(), env.Vm.Message);

        var written = env.Disk().Rules.Single().Steps;
        Assert.Equal(written.Select(s => s.AfterSeconds).OrderBy(o => o), written.Select(s => s.AfterSeconds));
        Assert.Equal(Shape(env.Vm.SelectedRule!), string.Join(",", written.Select(s => $"{s.Id}@{s.AfterSeconds}")));
    }

    [Fact]
    public void A_New_Block_Goes_At_The_Bottom_With_The_Offset_Of_The_Block_Above()
    {
        using var env = new Env(Scout(FiveSteps()));
        var rule = env.Vm.SelectedRule!;

        var row = env.Vm.AddStepOf(ScoutActions.FlushDns);

        Assert.NotNull(row);
        Assert.Same(row, rule.Steps[^1]);
        Assert.Equal(30, row!.AfterSeconds);
        Assert.DoesNotContain(row.Id, rule.Steps.Where(s => s != row).Select(s => s.Id));
        Assert.Equal(6, row.Total);
    }

    [Fact]
    public void A_Block_Tells_A_Screen_Reader_Its_Place_Its_Action_Its_Time_And_Whether_It_Is_Host_Level()
    {
        using var env = new Env(Scout(Rule("r", ScoutModes.DryRun, new[] { "a.exe" },
            Step("s1", ScoutActions.Log, 0), Step("s2", ScoutActions.Notify, 0), Step("s3", ScoutActions.Kill, 0),
            Step("s4", ScoutActions.NetworkCut, 5))));
        var rows = env.Vm.SelectedRule!.Steps;

        Assert.Equal("step 3 of 4, Kill, at 0 seconds, host-level no", rows[2].AutomationName);
        Assert.Equal("step 4 of 4, NetworkCut, at 5 seconds, host-level yes", rows[3].AutomationName);
    }

    [Fact]
    public void The_Ruler_Labels_Each_Block_And_A_Gap_Marker_Says_How_Long_The_Gap_Is()
    {
        using var env = new Env(Scout(Rule("r", ScoutModes.DryRun, new[] { "a.exe" },
            Step("s1", ScoutActions.Log, 0), Step("s2", ScoutActions.Notify, 0), Step("s3", ScoutActions.Kill, 30), Step("s4", ScoutActions.Suspend, 120))));
        var rows = env.Vm.SelectedRule!.Steps;

        Assert.Equal(new[] { "0 s", "0 s", "30 s", "2 min" }, rows.Select(r => r.RulerLabel));
        Assert.Equal(new[] { "", "", "+30 s", "+1 min 30 s" }, rows.Select(r => r.GapText));
    }

    // -------------------------------------------------------------- names
    [Theory]
    [InlineData(@"C:\tools\mimikatz.exe")]
    [InlineData("tools/mimikatz.exe")]
    [InlineData("mimi*.exe")]
    [InlineData("mimikatz?.exe")]
    [InlineData("a|b.exe")]
    [InlineData("name.")]
    public void A_Name_With_A_Path_Or_A_Wildcard_Is_Refused_As_It_Is_Typed_And_Is_Not_Added(string typed)
    {
        using var env = new Env(Scout(Rule("r", ScoutModes.DryRun, Array.Empty<string>(), Step("s1", ScoutActions.Log))));
        var vm = env.Vm;

        vm.NameInput = typed;

        Assert.True(vm.HasNameInputError);
        Assert.False(vm.AddNameCommand.CanExecute(null));
        vm.AddNamesFromInput();
        Assert.Empty(vm.SelectedRule!.Names);
        Assert.Equal(typed, vm.NameInput);            // it stays in the box so it can be fixed
    }

    [Fact]
    public void Exact_Names_Become_Chips_Whole_And_In_Any_Case_And_A_Duplicate_Is_Refused()
    {
        using var env = new Env(Scout(Rule("r", ScoutModes.DryRun, Array.Empty<string>(), Step("s1", ScoutActions.Log))));
        var vm = env.Vm;

        vm.NameInput = "mimikatz.exe";
        Assert.False(vm.HasNameInputError);
        Assert.True(vm.AddNameCommand.CanExecute(null));
        vm.AddNamesFromInput();
        Assert.Equal(new[] { "mimikatz.exe" }, vm.SelectedRule!.Names.Select(n => n.Text));
        Assert.Equal("", vm.NameInput);

        vm.NameInput = "MIMIKATZ.EXE";
        Assert.True(vm.HasNameInputError);
        Assert.Contains("Already", vm.NameInputError);
    }

    [Fact]
    public void Several_Names_Typed_Together_Are_Added_And_Only_The_Bad_One_Stays_In_The_Box()
    {
        using var env = new Env(Scout(Rule("r", ScoutModes.DryRun, Array.Empty<string>(), Step("s1", ScoutActions.Log))));
        var vm = env.Vm;

        vm.NameInput = "mimikatz.exe, C:\\x\\lazagne.exe; procdump.exe";
        vm.AddNamesFromInput();

        Assert.Equal(new[] { "mimikatz.exe", "procdump.exe" }, vm.SelectedRule!.Names.Select(n => n.Text));
        Assert.Equal(@"C:\x\lazagne.exe", vm.NameInput);
        Assert.True(vm.HasNameInputError);
    }

    [Fact]
    public void The_Check_On_A_Name_Is_The_Services_So_The_Screen_Cannot_Drift_From_The_Engine()
    {
        using var env = new Env(Scout(Rule("r", ScoutModes.DryRun, Array.Empty<string>(), Step("s1", ScoutActions.Log))));
        env.Service.ExtraIssues.Add(new ScoutIssue { Severity = ScoutIssueSeverity.Error, RuleId = "name-check", Field = "names", Message = "the engine says no to this one" });

        env.Vm.NameInput = "harmless.exe";

        Assert.Equal("the engine says no to this one", env.Vm.NameInputError);
    }

    // -------------------------------------------------------------- the action list and host-level steps
    [Fact]
    public void Every_Action_Has_Text_That_Says_What_It_Does_And_Whether_Unlock_Reverses_It()
    {
        Assert.Equal(ScoutActions.All.OrderBy(a => a), ScoutActionCatalog.Actions.Select(a => a.Action).OrderBy(a => a));
        foreach (var info in ScoutActionCatalog.Actions)
        {
            Assert.False(string.IsNullOrWhiteSpace(info.Sentence), info.Action);
            Assert.EndsWith(".", info.Sentence);
            Assert.DoesNotContain("\u2014", info.Sentence);   // no em dashes anywhere
            bool says = info.Sentence.Contains("unlock", StringComparison.OrdinalIgnoreCase)
                        || info.Sentence.Contains("nothing to undo", StringComparison.OrdinalIgnoreCase)
                        || info.Sentence.Contains("cannot be undone", StringComparison.OrdinalIgnoreCase);
            Assert.True(says, $"{info.Action} does not say whether it can be undone");
            if (info.NeedsUnlock) Assert.Contains("unlock reverses it", info.Sentence);
        }
    }

    [Fact]
    public void A_Host_Level_Step_Is_Never_Shown_As_Harmless()
    {
        foreach (var action in ScoutActions.HostLevel)
        {
            var row = new ScoutStepRow { Id = "s1", Action = action };
            Assert.NotEqual("normal", row.Look);
            Assert.NotEqual("", row.HostBadge);
            Assert.NotEqual("", row.HostLine);
            Assert.True(row.IsHostLevel);
            Assert.Contains("host-level yes", row.AutomationName);
            Assert.Contains(row.NeedsUnlock ? "Unlock reverses it." : "Unlock does not reverse it.", row.HostLine);
        }
        foreach (var action in ScoutActions.All.Except(ScoutActions.HostLevel))
        {
            var row = new ScoutStepRow { Id = "s1", Action = action };
            Assert.Equal("normal", row.Look);
            Assert.Equal("", row.HostBadge);
            Assert.Contains("host-level no", row.AutomationName);
        }
    }

    [Fact]
    public void RunCommand_Has_The_Strongest_Look_And_Names_The_Account_It_Runs_As()
    {
        using var env = new Env(Scout(Rule("r", ScoutModes.DryRun, new[] { "a.exe" }, Step("s1", ScoutActions.RunCommand))));
        var row = env.Vm.SelectedRule!.Steps.Single();
        env.Service.StatusValue = env.Service.StatusValue with { EngineHost = "", Watching = false };
        env.Vm.RefreshStatus();

        Assert.Equal("danger", row.Look);
        Assert.Equal("RUNS AS SYSTEM OR ADMINISTRATOR", row.HostBadge);      // no engine yet: it says both

        env.Service.StatusValue = env.Service.StatusValue with { EngineHost = "the BruceEDR service (SYSTEM)" };
        env.Vm.RefreshStatus();
        Assert.Equal("RUNS AS SYSTEM", row.HostBadge);
        Assert.Contains("as SYSTEM", row.HostLine);

        env.Service.StatusValue = env.Service.StatusValue with { EngineHost = "this app (administrator)" };
        env.Vm.RefreshStatus();
        Assert.Equal("RUNS AS ADMINISTRATOR", row.HostBadge);
        Assert.Contains("signed-in administrator", row.HostLine);
    }

    [Fact]
    public void A_Step_That_Will_Not_Run_Says_So_On_Its_Block()
    {
        using var env = new Env(Scout(Rule("r", ScoutModes.DryRun, new[] { "a.exe" }, Step("s1", ScoutActions.NetworkCut), Step("s2", ScoutActions.Log))));
        var rows = env.Vm.SelectedRule!.Steps;

        Assert.Contains("switched off", rows[0].InactiveNote);
        Assert.Equal("", rows[1].InactiveNote);

        env.Vm.AllowHostActions = true;
        Assert.Equal("", rows[0].InactiveNote);
    }

    // -------------------------------------------------------------- RunCommand and the custom commands modal
    [Fact]
    public void RunCommand_Is_Listed_But_Cannot_Be_Added_Until_Custom_Commands_Are_On_Acknowledged_And_Host_Steps_Allowed()
    {
        using var env = new Env(Scout(Rule("r", ScoutModes.DryRun, new[] { "a.exe" }, Step("s1", ScoutActions.Log))));
        var vm = env.Vm;
        ScoutActionChoice Choice() => vm.ActionChoices.Single(c => c.Action == ScoutActions.RunCommand);

        Assert.False(Choice().IsEnabled);
        Assert.Contains("Turn on custom commands", Choice().DisabledReason);
        Assert.Null(vm.AddStepOf(ScoutActions.RunCommand));
        Assert.False(vm.AddStepCommand.CanExecute(Choice()));
        Assert.Single(vm.SelectedRule!.Steps);

        vm.RequestCustomCommands(true);
        vm.TypedPhrase = ScoutWarnings.CustomCommandsPhrase;
        Assert.True(vm.ConfirmCustomCommands());
        Assert.False(Choice().IsEnabled);                                   // host-level steps are still off
        Assert.Contains("host-level", Choice().DisabledReason);

        vm.AllowHostActions = true;
        Assert.True(Choice().IsEnabled);
        Assert.NotNull(vm.AddStepOf(ScoutActions.RunCommand));
    }

    [Fact]
    public void Turning_Custom_Commands_On_Opens_A_Modal_And_Nothing_Turns_On_Until_The_Exact_Phrase_Is_Typed()
    {
        using var env = new Env();
        var vm = env.Vm;

        vm.RequestCustomCommands(true);

        Assert.True(vm.IsCustomModalOpen);
        Assert.False(vm.AllowCustomCommands);
        Assert.False(env.Disk().AllowCustomCommands);
        Assert.Equal("Turn on custom commands?", vm.CustomTitle);
        Assert.Equal("Type RUN AS SYSTEM to continue", vm.CustomPhraseLabel);

        foreach (var wrong in new[] { "", "run as system", "RUN AS SYSTEM ", " RUN AS SYSTEM", "RUN AS", "RUN  AS SYSTEM" })
        {
            vm.TypedPhrase = wrong;
            Assert.False(vm.CanTurnOnCustomCommands, $"'{wrong}'");
            Assert.False(vm.ConfirmCustomCommandsCommand.CanExecute(null));
            Assert.False(vm.ConfirmCustomCommands());          // a direct call does not get around the box
        }
        Assert.False(env.Disk().AllowCustomCommands);
        Assert.Empty(env.Service.CustomAckTyped);

        vm.TypedPhrase = ScoutWarnings.CustomCommandsPhrase;
        Assert.True(vm.CanTurnOnCustomCommands);
        Assert.True(vm.ConfirmCustomCommandsCommand.CanExecute(null));
    }

    [Fact]
    public void The_Modal_Shows_The_Full_Warning_Word_For_Word_And_Names_The_Account_Of_The_Current_Host()
    {
        using var env = new Env();
        var vm = env.Vm;

        Assert.Equal(ScoutWarnings.CustomCommands, vm.CustomWarning);

        env.Service.StatusValue = env.Service.StatusValue with { EngineHost = "the BruceEDR service (SYSTEM)" };
        vm.RefreshStatus();
        Assert.Contains(@"NT AUTHORITY\SYSTEM", vm.CustomAccountLine);

        env.Service.StatusValue = env.Service.StatusValue with { EngineHost = "this app (administrator)" };
        vm.RefreshStatus();
        Assert.Contains(@"LAB\admin", vm.CustomAccountLine);
        Assert.Contains("signed-in administrator", vm.CustomAccountLine);

        Assert.Contains("SYSTEM in session 0", vm.CustomDetails);
        Assert.Contains("network credentials", vm.CustomDetails);
    }

    [Fact]
    public void Turn_On_Saves_The_Switch_And_Then_Records_The_Acknowledgement_With_The_Typed_Phrase()
    {
        using var env = new Env();
        var vm = env.Vm;
        vm.RequestCustomCommands(true);
        vm.TypedPhrase = ScoutWarnings.CustomCommandsPhrase;

        Assert.True(vm.ConfirmCustomCommands());

        Assert.False(vm.IsCustomModalOpen);
        Assert.True(env.Disk().AllowCustomCommands);
        Assert.Equal(new[] { ScoutWarnings.CustomCommandsPhrase }, env.Service.CustomAckTyped);
        Assert.True(vm.AllowCustomCommands);
        Assert.True(vm.ShowCustomChip);
        Assert.Equal("CUSTOM COMMANDS: ADMINISTRATOR", vm.CustomChipText);
    }

    [Fact]
    public void If_The_Acknowledgement_Fails_The_Switch_Is_Taken_Off_Again_And_Shown_As_The_File_Has_It()
    {
        using var env = new Env();
        var vm = env.Vm;
        env.Service.CustomAckResult = ScoutResult.Fail("access denied: run as administrator");
        vm.RequestCustomCommands(true);
        vm.TypedPhrase = ScoutWarnings.CustomCommandsPhrase;

        Assert.False(vm.ConfirmCustomCommands());

        Assert.False(env.Disk().AllowCustomCommands);
        Assert.False(vm.AllowCustomCommands);
        Assert.True(vm.MessageIsError);
        Assert.Contains("access denied", vm.Message);
        Assert.False(vm.ShowCustomChip);
    }

    [Fact]
    public void Cancel_Leaves_Custom_Commands_Off_And_Turning_Them_Off_Needs_No_Modal()
    {
        using var env = new Env();
        var vm = env.Vm;
        vm.RequestCustomCommands(true);
        vm.TypedPhrase = ScoutWarnings.CustomCommandsPhrase;
        vm.CancelCustomCommands();
        Assert.False(vm.IsCustomModalOpen);
        Assert.False(env.Disk().AllowCustomCommands);
        Assert.Empty(env.Service.CustomAckTyped);

        vm.RequestCustomCommands(true);
        vm.TypedPhrase = ScoutWarnings.CustomCommandsPhrase;
        vm.ConfirmCustomCommands();
        Assert.True(env.Disk().AllowCustomCommands);

        vm.RequestCustomCommands(false);
        Assert.False(vm.IsCustomModalOpen);
        Assert.False(env.Disk().AllowCustomCommands);
        Assert.False(vm.ShowCustomChip);
    }

    [Fact]
    public void A_Switch_Turned_On_In_The_File_Shows_The_Red_Chip_And_Is_Not_Acknowledged_Until_The_Operator_Does_It()
    {
        using var env = new Env(new ScoutConfig { AllowCustomCommands = true });
        var vm = env.Vm;
        env.Service.StatusValue = env.Service.StatusValue with { CustomCommandsSwitch = true, EngineHost = "the BruceEDR service (SYSTEM)" };
        vm.RefreshStatus();

        Assert.True(vm.ShowCustomChip);
        Assert.Equal("CUSTOM COMMANDS: SYSTEM (not acknowledged, commands are skipped)", vm.CustomChipText);
        Assert.True(vm.NeedsAcknowledgement);
        Assert.True(vm.AcknowledgeCustomCommandsCommand.CanExecute(null));   // "Read and acknowledge" opens the same modal
        vm.AcknowledgeCustomCommandsCommand.Execute(null);
        Assert.True(vm.IsCustomModalOpen);

        vm.CancelCustomCommands();
        Assert.True(env.Disk().AllowCustomCommands);   // cancel does not take away what the file already says
    }

    [Fact]
    public void Saving_The_Rules_Never_Changes_The_Custom_Commands_Switch()
    {
        using var env = new Env(Scout(FiveSteps()));
        env.Vm.SelectedRule!.Note = "edited";
        // Someone turns the switch on in the file after this screen loaded it.
        var onDisk = ConfigLoader.Load(env.ConfigPath);
        onDisk.Scout.AllowCustomCommands = true;
        ConfigLoader.Save(onDisk, env.ConfigPath);

        Assert.True(env.Vm.Save(), env.Vm.Message);

        Assert.True(env.Disk().AllowCustomCommands);
    }

    // -------------------------------------------------------------- arming
    [Fact]
    public void A_Rule_Is_Armed_Only_Through_The_Confirmation()
    {
        using var env = new Env(Scout(Rule("r", ScoutModes.DryRun, new[] { "mimikatz.exe" }, Step("s1", ScoutActions.Kill))));
        var vm = env.Vm;

        Assert.True(vm.SetRuleMode(vm.SelectedRule!, ScoutModes.Armed));
        Assert.False(vm.Save());                                   // nothing was written: the confirmation is waiting
        Assert.NotNull(vm.PendingArm);
        Assert.Equal(ScoutModes.DryRun, env.Disk().Rules.Single().Mode);

        vm.CancelArm();
        Assert.Null(vm.PendingArm);
        Assert.Equal(ScoutModes.DryRun, env.Disk().Rules.Single().Mode);

        Assert.False(vm.Save());
        Assert.True(vm.ConfirmArmCommand.CanExecute(null));
        Assert.True(vm.ConfirmArm());
        Assert.Equal(ScoutModes.Armed, env.Disk().Rules.Single().Mode);
        Assert.Null(vm.PendingArm);
    }

    [Fact]
    public void The_Confirmation_Names_Every_Host_Level_Step_And_Lists_The_Processes_Running_Now()
    {
        using var env = new Env(Scout(Rule("dumpers", ScoutModes.DryRun, new[] { "mimikatz.exe", "lazagne.exe" },
            Step("s1", ScoutActions.Kill), Step("s2", ScoutActions.IsolateHost, 5), Step("s3", ScoutActions.NetworkCut, 5), Step("s4", ScoutActions.Log, 6))));
        env.Service.Run(4816, "Mimikatz.exe");
        env.Service.Run(10, "notepad.exe");
        var vm = env.Vm;
        vm.SetGlobalMode(ScoutModes.DryRun);
        vm.SetRuleMode(vm.SelectedRule!, ScoutModes.Armed);

        vm.Save();

        var request = vm.PendingArm!;
        var info = Assert.Single(request.Rules);
        Assert.Equal("dumpers", info.Id);
        Assert.Equal(2, info.HostSteps.Count);
        Assert.Contains(info.HostSteps, h => h.Contains("IsolateHost") && h.Contains("Unlock reverses it."));
        Assert.Contains(info.HostSteps, h => h.Contains("NetworkCut"));
        Assert.Equal(new[] { "pid 4816  Mimikatz.exe" }, info.Running);
        Assert.Equal(new[] { "mimikatz.exe", "lazagne.exe" }, env.Service.RunningAsked.Last());   // asked through the source, with the rule's names
        Assert.Contains("PowerOff never runs for a program that was already running", request.Intro);
        Assert.Contains("Dry run", request.GlobalNote);
    }

    [Fact]
    public void When_The_Running_Processes_Cannot_Be_Listed_The_Confirmation_Says_So_Instead_Of_Listing_None()
    {
        using var env = new Env(Scout(Rule("r", ScoutModes.DryRun, new[] { "a.exe" }, Step("s1", ScoutActions.Kill))));
        env.Service.RunningProblem = "access denied";
        env.Vm.SetRuleMode(env.Vm.SelectedRule!, ScoutModes.Armed);

        env.Vm.Save();

        var info = env.Vm.PendingArm!.Rules.Single();
        Assert.True(info.ScanFailed);
        Assert.False(info.NothingRunning);
        Assert.Equal("access denied", info.ScanProblem);
    }

    [Fact]
    public void An_Armed_Rule_That_Did_Not_Change_Saves_Without_Asking_And_A_Changed_One_Asks_Again()
    {
        using var env = new Env(Scout(Rule("r", ScoutModes.Armed, new[] { "a.exe" }, Step("s1", ScoutActions.Kill))));
        var vm = env.Vm;

        vm.SelectedRule!.Note = "only the note";
        Assert.True(vm.Save(), vm.Message);
        Assert.Null(vm.PendingArm);

        vm.AddStepOf(ScoutActions.NetworkCut);                      // a new host-level step in a rule that is already armed
        Assert.False(vm.Save());
        Assert.NotNull(vm.PendingArm);
        Assert.Single(env.Disk().Rules.Single().Steps);
        vm.CancelArm();

        vm.LoadFromDisk();
        vm.SelectedRule!.AddName("b.exe");                           // a new name means new running programs to act on
        vm.RaiseCommands();
        Assert.False(vm.Save());
        Assert.NotNull(vm.PendingArm);
    }

    [Fact]
    public void The_Global_Mode_Going_To_Armed_Asks_Too()
    {
        using var env = new Env(Scout(Rule("r", ScoutModes.Armed, new[] { "a.exe" }, Step("s1", ScoutActions.Kill))));
        var vm = env.Vm;
        Assert.Equal(ScoutModes.Off, vm.GlobalMode);

        vm.SetGlobalMode(ScoutModes.Armed);
        Assert.False(vm.Save());
        Assert.NotNull(vm.PendingArm);
        Assert.Contains("act for real", vm.PendingArm!.GlobalNote);
        Assert.Equal(ScoutModes.Off, env.Disk().Mode);

        vm.ConfirmArm();
        Assert.Equal(ScoutModes.Armed, env.Disk().Mode);
    }

    [Fact]
    public void A_Rule_With_A_Step_That_Needs_Unlock_Cannot_Be_Armed_Until_A_Password_Is_Set()
    {
        using var env = new Env(Scout(Rule("r", ScoutModes.DryRun, new[] { "a.exe" }, Step("s1", ScoutActions.NetworkCut), Step("s2", ScoutActions.Log))));
        env.Service.HasPassword = false;
        var vm = env.Vm;
        vm.RefreshStatus();
        Assert.True(vm.NoPassword);
        Assert.Contains("No unlock password", vm.PasswordBannerText);

        Assert.False(vm.SetRuleMode(vm.SelectedRule!, ScoutModes.Armed));
        Assert.Equal(ScoutModes.DryRun, vm.SelectedRule!.Mode);
        Assert.False(vm.SetRuleModeCommand.CanExecute(ScoutModes.Armed));
        Assert.Contains("unlock password", vm.SelectedRule.ArmBlockedReason);

        // A short password, or two that differ, is refused before the service is asked.
        Assert.False(vm.SetPassword(null, "short", "short").Ok);
        Assert.False(vm.SetPassword(null, "long enough password", "another long password").Ok);
        Assert.False(env.Service.HasPassword);

        Assert.True(vm.SetPassword(null, "a long test password", "a long test password").Ok);
        Assert.True(vm.SetRuleMode(vm.SelectedRule!, ScoutModes.Armed));
        Assert.False(vm.NoPassword);
    }

    [Fact]
    public void A_Block_That_Needs_Unlock_Added_To_An_Armed_Rule_Without_A_Password_Blocks_The_Save()
    {
        using var env = new Env(Scout(Rule("r", ScoutModes.Armed, new[] { "a.exe" }, Step("s1", ScoutActions.Kill))));
        env.Service.HasPassword = false;
        env.Vm.AddStepOf(ScoutActions.UsbLock);

        Assert.False(env.Vm.Save());

        Assert.True(env.Vm.MessageIsError);
        Assert.Contains("unlock password", env.Vm.Message);
        Assert.Single(env.Disk().Rules.Single().Steps);
    }

    [Fact]
    public void A_Copy_Of_An_Armed_Rule_Starts_As_A_Dry_Run()
    {
        using var env = new Env(Scout(Rule("r", ScoutModes.Armed, new[] { "a.exe" }, Step("s1", ScoutActions.Kill))));

        env.Vm.DuplicateRuleCommand.Execute(null);

        Assert.Equal("r-copy", env.Vm.SelectedRule!.Id);
        Assert.Equal(ScoutModes.DryRun, env.Vm.SelectedRule.Mode);
        Assert.Equal(ScoutModes.Armed, env.Vm.Rules.Single(r => r.Id == "r").Mode);
    }

    [Fact]
    public void A_New_Rule_Starts_As_A_Dry_Run_With_One_Harmless_Step_And_A_Free_Id()
    {
        using var env = new Env(Scout(Rule("new-rule", ScoutModes.Off, new[] { "a.exe" }, Step("s1", ScoutActions.Log))));

        env.Vm.AddRuleCommand.Execute(null);

        var rule = env.Vm.SelectedRule!;
        Assert.Equal("new-rule-2", rule.Id);
        Assert.Equal(ScoutModes.DryRun, rule.Mode);
        Assert.Equal(new[] { ScoutActions.Notify }, rule.Steps.Select(s => s.Action));
        Assert.Equal("Invalid", rule.ChipText);                       // no names yet: the engine's check says so
        Assert.Contains("at least one name", rule.NamesError);
    }

    [Fact]
    public void Reload_From_Disk_After_An_Unsaved_New_Rule_Clears_The_Editor_And_Says_The_Changes_Were_Discarded()
    {
        // Issue 79: the list said there were no rules, and the editor of the dropped rule stayed on screen.
        using var env = new Env();                                       // no rules in the file
        var vm = env.Vm;
        vm.AddRuleCommand.Execute(null);
        var dropped = vm.SelectedRule!;
        dropped.AddName("anydesk.exe");
        vm.RunTest();
        Assert.True(vm.HasTest, vm.Message);
        Assert.True(vm.HasSelectedRule);
        Assert.True(vm.IsDirty);
        var told = new List<string?>();
        vm.PropertyChanged += (_, e) => told.Add(e.PropertyName);

        vm.ReloadCommand.Execute(null);

        Assert.True(vm.NoRules);
        Assert.Null(vm.SelectedRule);
        Assert.False(vm.HasSelectedRule);
        Assert.Null(vm.Steps);
        Assert.False(dropped.IsSelected);
        Assert.False(vm.HasTest);                                        // the dropped rule's test result goes with it
        // The screen binds to these; without them it kept drawing the dropped rule.
        Assert.Contains(nameof(ScoutViewModel.SelectedRule), told);
        Assert.Contains(nameof(ScoutViewModel.HasSelectedRule), told);
        Assert.Contains(nameof(ScoutViewModel.Steps), told);
        Assert.False(vm.IsDirty);
        Assert.Contains("not saved were discarded", vm.Message);
        Assert.False(vm.MessageIsError);
        Assert.False(vm.MessageIsGood);

        // With nothing unsaved it is a plain reload.
        vm.ReloadCommand.Execute(null);
        Assert.Equal("Reloaded from disk.", vm.Message);
        Assert.True(vm.MessageIsGood);
    }

    [Fact]
    public void Reload_From_Disk_With_A_Rule_In_The_File_Shows_That_Rule_Instead_Of_The_Dropped_One()
    {
        using var env = new Env(Scout(Rule("kept", ScoutModes.DryRun, new[] { "a.exe" }, Step("s1", ScoutActions.Log))));
        var vm = env.Vm;
        vm.AddRuleCommand.Execute(null);
        Assert.Equal("new-rule", vm.SelectedRule!.Id);

        vm.ReloadCommand.Execute(null);

        Assert.Equal("kept", Assert.Single(vm.Rules).Id);
        Assert.Equal("kept", vm.SelectedRule!.Id);
        Assert.True(vm.SelectedRule.IsSelected);
        Assert.Same(vm.SelectedRule.Steps, vm.Steps);
    }

    // -------------------------------------------------------------- saving
    [Fact]
    public void Saving_Writes_Every_Field_Of_Every_Block_And_Drops_Nothing()
    {
        var full = new ScoutStepConfig
        {
            Id = "s1", Action = ScoutActions.Kill, AfterSeconds = 7, StopOnFailure = true, Message = "hello",
            Adapters = new[] { "{GUID-1}" }, DenyRemovableStorage = true, IncludeConnected = true, AllowOnPhysicalHost = true,
            RecordCache = true, MaxMegabytes = 64, Sessions = "all", Command = "x.ps1", Arguments = new[] { "-Quick", "" }, TimeoutSeconds = 45,
        };
        using var env = new Env(Scout(Rule("keep", ScoutModes.Off, new[] { "a.exe", "B.EXE" }, full, Step("s2", ScoutActions.Log, 9))));

        env.Vm.SelectedRule!.Note = "a note";
        Assert.True(env.Vm.Save(), env.Vm.Message);

        var rule = env.Disk().Rules.Single();
        Assert.Equal(new[] { "a.exe", "B.EXE" }, rule.Names);
        var s = rule.Steps.Single(x => x.Id == "s1");
        Assert.True(s.StopOnFailure);
        Assert.Equal(7, s.AfterSeconds);
        Assert.Equal("hello", s.Message);
        Assert.Equal(new[] { "{GUID-1}" }, s.Adapters);
        Assert.True(s.DenyRemovableStorage && s.IncludeConnected && s.AllowOnPhysicalHost && s.RecordCache);
        Assert.Equal(64, s.MaxMegabytes);
        Assert.Equal("all", s.Sessions);
        Assert.Equal("x.ps1", s.Command);
        Assert.Equal(new[] { "-Quick", "" }, s.Arguments);
        Assert.Equal(45, s.TimeoutSeconds);
        Assert.Equal(ScoutModes.Off, rule.Mode);
        Assert.Equal("a note", rule.Note);
    }

    [Fact]
    public void A_Rule_The_Engine_Rejects_Is_Never_Dropped_The_Save_Waits_And_The_File_Is_Left_As_It_Was()
    {
        var bad = Rule("bad", ScoutModes.DryRun, Array.Empty<string>(), Step("s1", ScoutActions.Log));
        using var env = new Env(Scout(Rule("good", ScoutModes.DryRun, new[] { "a.exe" }, Step("s1", ScoutActions.Log)), bad));
        string before = env.DiskText();
        var vm = env.Vm;

        Assert.Equal(2, vm.Rules.Count);
        Assert.True(vm.Rules.Single(r => r.Id == "bad").IsInvalid);
        Assert.Equal("Invalid", vm.Rules.Single(r => r.Id == "bad").ChipText);
        Assert.NotEqual("", vm.Rules.Single(r => r.Id == "bad").FirstError);

        vm.Rules.Single(r => r.Id == "good").Note = "edited";
        Assert.False(vm.Save());

        Assert.Equal(before, env.DiskText());
        Assert.Equal(2, vm.Rules.Count);
        Assert.Equal(2, env.Disk().Rules.Length);
        Assert.Contains("problem", vm.Message);
    }

    [Fact]
    public void An_Error_Is_Shown_Beside_The_Field_It_Is_About()
    {
        using var env = new Env(Scout(Rule("r", ScoutModes.DryRun, new[] { "a.exe" },
            Step("s1", ScoutActions.RunCommand, 5), Step("s2", ScoutActions.Log, 3601))));
        var rows = env.Vm.SelectedRule!.Steps;

        var cmd = rows.Single(r => r.Id == "s1");
        Assert.Contains("needs a command", cmd.CommandError);
        Assert.Equal("", cmd.OffsetError);

        var late = rows.Single(r => r.Id == "s2");
        Assert.Contains("0 s to 1 h", late.OffsetError);
        Assert.True(late.HasErrors);
        Assert.True(env.Vm.ProblemCount >= 2);
    }

    [Fact]
    public void A_Warning_Is_Shown_On_The_Block_And_Does_Not_Stop_The_Save()
    {
        using var env = new Env(Scout(Rule("r", ScoutModes.DryRun, new[] { "a.exe" }, Step("s1", ScoutActions.Kill, 0), Step("s2", ScoutActions.CollectTriage, 1))));
        var triage = env.Vm.SelectedRule!.Steps.Single(s => s.Id == "s2");

        Assert.Contains(triage.BlockIssues, i => !i.IsError && i.Message.Contains("after Kill"));
        env.Vm.SelectedRule.Note = "x";
        Assert.True(env.Vm.Save(), env.Vm.Message);
    }

    [Fact]
    public void Saving_Keeps_Comments_And_Unknown_Settings_And_Names_A_Probable_Typo()
    {
        using var env = new Env(Scout(FiveSteps()));
        string text = env.DiskText().Replace("\"CooldownSeconds\"", "\"CooldwnSeconds\"");
        int rules = text.IndexOf("\"Id\"", StringComparison.Ordinal);
        File.WriteAllText(env.ConfigPath, "// ours\n" + text[..rules] + "/* why this rule */ \"_ticket\": 12, " + text[rules..]);
        var vm = new ScoutViewModel(env.ConfigPath) { CurrentAccountName = @"LAB\admin" };
        vm.AttachService(env.Service);
        vm.SelectedRule!.Note = "scout edit";
        Assert.True(vm.Save(), vm.Message);
        Assert.Contains("probably a typo and has no effect", vm.Message);
        Assert.Contains("CooldwnSeconds", vm.Message);

        string after = env.DiskText();
        Assert.StartsWith("// ours", after);
        Assert.Contains("/* why this rule */ \"_ticket\": 12, ", after);
        Assert.Contains("scout edit", after);
    }

    [Fact]
    public void Saving_Is_Read_Modify_Write_So_Another_Tabs_Edit_Made_After_Loading_Is_Kept()
    {
        using var env = new Env(Scout(FiveSteps()), other: c => c.Response.Mode = ResponseModes.Monitor);
        env.Vm.SelectedRule!.Note = "scout edit";

        // Another tab (or the console) changes other sections and the limits Scout does not edit, after this screen loaded.
        var other = ConfigLoader.Load(env.ConfigPath);
        other.Response.Mode = ResponseModes.Enforce;
        other.Scout.CooldownSeconds = 120;
        other.Scout.LoadStarterRules = true;
        ConfigLoader.Save(other, env.ConfigPath);

        Assert.True(env.Vm.Save(), env.Vm.Message);

        var after = ConfigLoader.Load(env.ConfigPath);
        Assert.Equal(ResponseModes.Enforce, after.Response.Mode);
        Assert.Equal(120, after.Scout.CooldownSeconds);
        Assert.True(after.Scout.LoadStarterRules);
        Assert.Equal("scout edit", after.Scout.Rules.Single().Note);
    }

    [Fact]
    public void An_Unreadable_Config_File_Stops_The_Save_With_A_Message_And_Overwrites_Nothing()
    {
        using var env = new Env(Scout(FiveSteps()));
        env.Vm.SelectedRule!.Note = "x";
        File.WriteAllText(env.ConfigPath, "{ this is not json");

        Assert.False(env.Vm.Save());

        Assert.True(env.Vm.MessageIsError);
        Assert.Equal("{ this is not json", env.DiskText());
    }

    // -------------------------------------------------------------- a dry run
    [Fact]
    public void Test_This_Rule_Lists_The_Steps_In_Run_Order_With_Times_Using_The_Unsaved_Editor_State_And_Runs_Nothing()
    {
        using var env = new Env(Scout(Rule("r", ScoutModes.DryRun, new[] { "mimikatz.exe" },
            Step("s1", ScoutActions.Kill, 5), Step("s2", ScoutActions.Log, 0), Step("s3", ScoutActions.NetworkCut, 5))));
        var vm = env.Vm;
        vm.SetGlobalMode(ScoutModes.DryRun);
        vm.SelectedRule!.Steps.Single(s => s.Id == "s1").OffsetText = "20";     // not saved

        vm.TestCommand.Execute(null);

        Assert.True(vm.HasTest);
        Assert.Equal(new[] { "Log", "NetworkCut", "Kill" }, vm.TestRows.Select(r => r.Action));
        Assert.Equal(new[] { "T+0 s", "T+5 s", "T+20 s" }, vm.TestRows.Select(r => r.AtLabel));
        Assert.Equal(ScoutStepOutcome.Skipped, vm.TestRows[1].Result.Outcome);          // host-level steps are switched off
        Assert.Contains("host-level", vm.TestRows[1].Message);
        Assert.Equal("Dry run of r as if mimikatz.exe had just started. Nothing was executed.", vm.TestTitle);
        var call = Assert.Single(env.Service.TestCalls);
        Assert.Equal("mimikatz.exe", call.Name);
        Assert.Equal(ScoutModes.DryRun, call.Scout.Mode);                                // the editor's global mode, not the file's
        Assert.Equal(ScoutModes.Off, env.Disk().Mode);
    }

    [Fact]
    public void A_Test_Needs_A_Name_And_Says_So()
    {
        using var env = new Env(Scout(Rule("r", ScoutModes.DryRun, Array.Empty<string>(), Step("s1", ScoutActions.Log))));

        env.Vm.RunTest();

        Assert.False(env.Vm.HasTest);
        Assert.True(env.Vm.MessageIsError);
        Assert.Empty(env.Service.TestCalls);
    }

    // -------------------------------------------------------------- honest status
    [Fact]
    public void The_Status_Bar_Says_Off_Dry_Run_Or_Armed_With_The_Rule_Count_And_Never_All_Clear_Green_When_Armed()
    {
        using var env = new Env();
        var vm = env.Vm;
        void Set(ScoutStatus s) { env.Service.StatusValue = s; vm.RefreshStatus(); }
        var watching = new ScoutStatus { Watching = true, EngineHost = "this app (administrator)" };

        Set(watching with { Mode = ScoutModes.Off });
        Assert.Equal("SCOUT: off", vm.StatusBarText);
        Assert.Equal("plain", vm.StatusLevel);

        Set(watching with { Mode = ScoutModes.DryRun, DryRunRules = 2 });
        Assert.Equal("SCOUT: dry run (2 rules)", vm.StatusBarText);
        Assert.Equal("info", vm.StatusLevel);

        Set(watching with { Mode = ScoutModes.Armed, ArmedRules = 1, DryRunRules = 1, InvalidRules = 2 });
        Assert.Equal("SCOUT: ARMED (1 rule), 2 invalid", vm.StatusBarText);
        Assert.Equal("ember", vm.StatusLevel);
        Assert.NotEqual("safe", vm.StatusLevel);
        Assert.Equal("Scout ARMED (1)", vm.TrayLine);
    }

    [Fact]
    public void Armed_Rules_That_Cannot_Fire_Say_NOT_WATCHING_Whatever_The_Modes_Say()
    {
        using var env = new Env();
        var vm = env.Vm;
        env.Service.StatusValue = new ScoutStatus { Watching = false, NotWatchingReason = "no engine is running", Mode = ScoutModes.Armed, ArmedRules = 3 };
        vm.RefreshStatus();

        Assert.Equal("SCOUT: NOT WATCHING", vm.StatusBarText);
        Assert.Equal("watch", vm.StatusLevel);
        Assert.DoesNotContain("ARMED", vm.StatusBarText);
        Assert.Equal("NOT watching: no engine is running. Start the Scout companion or add Scout in the installer.", vm.HeaderText);
        Assert.True(vm.HeaderIsAlert);
        Assert.Equal("Scout is NOT watching", vm.TrayLine);

        env.Service.StatusValue = new ScoutStatus { Watching = false, NotWatchingReason = "the process monitors failed: WMI is off" };
        vm.RefreshStatus();
        Assert.Equal("NOT watching: the process monitors failed: WMI is off.", vm.HeaderText);
    }

    [Fact]
    public void The_Header_Says_Where_Scout_Runs()
    {
        using var env = new Env();
        env.Service.StatusValue = new ScoutStatus { Watching = true, EngineHost = "the BruceEDR service (SYSTEM)" };
        env.Vm.RefreshStatus();
        Assert.Equal("Scout runs in the BruceEDRScout service.", env.Vm.HeaderText);

        env.Service.StatusValue = new ScoutStatus { Watching = true, EngineHost = "this app (administrator)" };
        env.Vm.RefreshStatus();
        Assert.Equal("Scout runs in this app.", env.Vm.HeaderText);
        Assert.Contains("not prevention", env.Vm.HonestyText);
        Assert.Contains("install the service", env.Vm.HonestyText);
        Assert.Contains("renamed copy", env.Vm.HonestyMore);
        Assert.Contains("script host", env.Vm.HonestyMore);
        Assert.Contains("BlockImage", env.Vm.HonestyMore);
    }

    [Fact]
    public void Host_Actions_This_Hour_Shows_When_A_Rule_With_A_Host_Level_Step_Is_Armed()
    {
        using var env = new Env(Scout(Rule("r", ScoutModes.Armed, new[] { "a.exe" }, Step("s1", ScoutActions.IsolateHost))));
        env.Service.StatusValue = new ScoutStatus { Watching = true, Mode = ScoutModes.Armed, ArmedRules = 1, HostActionRunsLastHour = 3, MaxHostActionRunsPerHour = 3 };
        env.Vm.RefreshStatus();

        Assert.True(env.Vm.ShowHostActions);
        Assert.Equal("Host actions this hour: 3 of 3", env.Vm.HostActionsText);
        Assert.True(env.Vm.HostActionsAtCap);

        using var quiet = new Env(Scout(Rule("r", ScoutModes.DryRun, new[] { "a.exe" }, Step("s1", ScoutActions.Log))));
        Assert.False(quiet.Vm.ShowHostActions);
    }

    [Fact]
    public void The_Set_Up_Line_Names_Scout_As_A_Separate_Switch_Beside_The_Response_Mode()
    {
        using var env = new Env();
        env.Service.StatusValue = new ScoutStatus { Watching = true, Mode = ScoutModes.Armed, ArmedRules = 2 };
        env.Vm.RefreshStatus();

        Assert.Contains("separate switch", env.Vm.SetupLine);
        Assert.Contains("ARMED (2 rules)", env.Vm.SetupLine);
    }

    // -------------------------------------------------------------- lockdown and unlock
    private static ScoutStatus Locked(params string[] drift) => new()
    {
        Watching = true,
        Mode = ScoutModes.Armed,
        Lockdown = new ScoutLockdown
        {
            SinceUtc = new DateTime(2026, 12, 9, 14, 2, 0, DateTimeKind.Utc),
            RuleId = "dumpers",
            Changes = new[] { "network adapter 'Ethernet0' disabled", "USB storage blocked" },
            Drift = drift,
        },
    };

    [Fact]
    public void A_Lockdown_Shows_The_Banner_With_Its_Changes_And_The_Plain_Statement_That_The_Password_Is_Not_A_Wall()
    {
        using var env = new Env();
        env.Service.StatusValue = Locked();
        env.Vm.RefreshStatus();
        var vm = env.Vm;

        Assert.True(vm.ShowLockdown);
        Assert.Contains("LOCKDOWN", vm.LockdownTitle);
        Assert.Contains("dumpers", vm.LockdownTitle);
        Assert.Equal(2, vm.LockdownChanges.Count);
        Assert.False(vm.HasDrift);
        Assert.Equal(ScoutWarnings.UnlockIsNotABoundary, vm.UnlockNote);

        env.Service.StatusValue = new ScoutStatus { Watching = true };
        vm.RefreshStatus();
        Assert.False(vm.ShowLockdown);
    }

    [Fact]
    public void A_Lockdown_Whose_State_Could_Not_Be_Read_Says_Only_What_Is_Known()
    {
        // A state file that cannot be read gives a lockdown with no rule name and the default date (ScoutSupport.LockdownOf).
        using var env = new Env();
        env.Service.StatusValue = new ScoutStatus
        {
            Watching = true, Mode = ScoutModes.Armed,
            Lockdown = new ScoutLockdown { Changes = new[] { "the lockdown state file is unreadable; follow the manual recovery in docs/SCOUT.md" } },
        };
        env.Vm.RefreshStatus();
        string title = env.Vm.LockdownTitle;

        Assert.StartsWith("LOCKDOWN: Scout locked this PC down.", title);
        Assert.DoesNotContain("0001", title);
        Assert.DoesNotContain("rule  ", title);
        Assert.DoesNotContain(" at ", title);

        env.Service.StatusValue = new ScoutStatus { Watching = true, Lockdown = new ScoutLockdown { RuleId = "dumpers" } };
        env.Vm.RefreshStatus();
        Assert.DoesNotContain("0001", env.Vm.LockdownTitle);
        Assert.Contains("Scout rule dumpers locked this PC down.", env.Vm.LockdownTitle);
        Assert.Contains("No changes are listed", env.Vm.LockdownTitle);
    }

    [Fact]
    public void Drift_Is_Shown_As_Partly_Undone_And_A_Stopped_Reapplication_Is_Marked()
    {
        using var env = new Env();
        env.Service.StatusValue = Locked("network adapter 'Ethernet0' was re-enabled by hand; Scout re-applied it 2 times",
                                         "lockdown keeps being undone: Scout stopped re-applying USB storage block");
        env.Vm.RefreshStatus();
        var vm = env.Vm;

        Assert.True(vm.HasDrift);
        Assert.StartsWith("Partly undone: 2 changes were undone on this PC.", vm.DriftTitle);
        Assert.Equal(2, vm.DriftLines.Count);
        Assert.False(vm.DriftLines[0].Stopped);
        Assert.True(vm.DriftLines[1].Stopped);
        Assert.True(vm.DriftStopped);
        Assert.Contains("re-applied it 2 times", vm.DriftLines[0].Text);
    }

    [Fact]
    public void A_Wrong_Password_Leaves_The_Lockdown_And_Says_So_And_The_Right_One_Lifts_It()
    {
        using var env = new Env();
        env.Service.StatusValue = Locked();
        env.Vm.RefreshStatus();

        Assert.False(env.Vm.Unlock("not it").Ok);
        Assert.True(env.Vm.UnlockMessageIsError);
        Assert.True(env.Vm.ShowLockdown);

        Assert.False(env.Vm.Unlock("").Ok);                         // an empty box never reaches the service
        Assert.Single(env.Service.UnlockAttempts);

        Assert.True(env.Vm.Unlock(FakeScoutService.GoodPassword).Ok);
        Assert.False(env.Vm.UnlockMessageIsError);
        Assert.False(env.Vm.ShowLockdown);
    }

    [Fact]
    public void Unlock_Never_Needs_The_Config_File_Or_The_Rules_Editor()
    {
        using var env = new Env(attach: false);
        env.Vm.AttachService(env.Service);
        env.Service.StatusValue = Locked();
        env.Vm.RefreshStatus();
        File.Delete(env.ConfigPath);

        Assert.True(env.Vm.Unlock(FakeScoutService.GoodPassword).Ok);
    }

    [Fact]
    public void Replacing_A_Password_Needs_The_Current_One()
    {
        using var env = new Env();
        var vm = env.Vm;

        Assert.False(vm.SetPassword(null, "a brand new password", "a brand new password").Ok);
        Assert.False(vm.SetPassword("wrong current", "a brand new password", "a brand new password").Ok);
        Assert.True(vm.SetPassword(FakeScoutService.GoodPassword, "a brand new password", "a brand new password").Ok);
        Assert.True(vm.PasswordNeedsCurrent);
    }

    // -------------------------------------------------------------- power off on a running match, immediate, the boot loop breaker
    private static string[] DecisionTexts(int limit) => new[]
    {
        "PowerOff cuts power immediately. Unsaved work in every program is lost, and with Immediate no program is told first, so open files and disks can be left inconsistent.",
        $"If a watched name is running when Windows starts, this rule powers the machine off at every boot, until Scout holds it back after {limit} boots in a row. To recover: start Windows in Safe Mode (the BruceEDR service does not run there) and turn the rule off, or edit bruce.config.json from another system.",
        "Anyone who can start a program can rename it to a watched name and power this machine off.",
        "On a physical machine this also needs the step's Allow on a physical machine setting. I have tested this rule as a dry run first.",
    };

    private static Env PowerOffEnv() => new(Scout(Rule("r", ScoutModes.DryRun, new[] { "a.exe" },
        Step("s1", ScoutActions.Kill), Step("s2", ScoutActions.PowerOff, 5))));

    [Fact]
    public void The_Power_Off_Switch_Stays_Off_Unless_All_Four_Consequences_Are_Ticked()
    {
        using var env = PowerOffEnv();
        var vm = env.Vm;
        var rule = vm.SelectedRule!;

        vm.RequestPowerOffOnRunningMatch(rule, true);

        Assert.True(vm.IsPowerOffModalOpen);
        Assert.False(rule.PowerOffOnRunningMatch);                       // asking is not turning on
        Assert.Equal(4, vm.PowerOffModal!.Consequences.Count);

        for (int i = 0; i < 3; i++) vm.PowerOffModal.Consequences[i].IsTicked = true;
        Assert.False(vm.PowerOffModal.AllTicked);
        Assert.False(vm.ConfirmPowerOff());                              // a direct call does not get around the boxes
        Assert.False(rule.PowerOffOnRunningMatch);
        Assert.Equal(0, env.Service.PowerOffAcks);

        vm.PowerOffModal.Consequences[3].IsTicked = true;
        Assert.True(vm.ConfirmPowerOff());
        Assert.True(rule.PowerOffOnRunningMatch);
        Assert.Equal(new[] { true, true, true, true }, env.Service.PowerOffAckTicks.Single());   // the four ticks reach the engine
        Assert.False(vm.IsPowerOffModalOpen);
        Assert.True(rule.HasPowerOffChip);
        Assert.Equal("powers off on running match", rule.PowerOffChipText);
    }

    [Fact]
    public void The_Consequences_Are_Shown_One_At_A_Time_And_Confirm_Is_Disabled_Until_The_Review_Has_All_Four_Ticked()
    {
        using var env = PowerOffEnv();
        var vm = env.Vm;
        vm.RequestPowerOffOnRunningMatch(vm.SelectedRule!, true);
        var modal = vm.PowerOffModal!;

        for (int stage = 0; stage < 4; stage++)
        {
            Assert.Equal(stage, modal.Stage);
            Assert.False(modal.IsReview);
            Assert.Equal(DecisionTexts(2)[stage], modal.Current!.Text);
            Assert.Equal($"{stage + 1} of 4", modal.StageText);
            Assert.False(modal.CanNext);                                  // not before this one is ticked
            Assert.False(vm.PowerOffNextCommand.CanExecute(null));
            Assert.False(modal.Next());
            modal.Current.IsTicked = true;
            Assert.True(vm.PowerOffNextCommand.CanExecute(null));
            Assert.False(vm.ConfirmPowerOffCommand.CanExecute(null));     // confirm is not there before the review
            Assert.True(modal.Next());
        }

        Assert.True(modal.IsReview);
        Assert.True(modal.CanConfirm);
        Assert.True(vm.ConfirmPowerOffCommand.CanExecute(null));

        modal.Back();
        modal.Consequences[3].IsTicked = false;                           // taking a tick back switches confirm off again
        modal.Next();
        Assert.False(modal.IsReview);
        modal.Consequences[3].IsTicked = true;
        modal.Next();
        Assert.True(modal.CanConfirm);
    }

    [Fact]
    public void Cancel_Leaves_The_Power_Off_Switch_Off_And_Records_Nothing()
    {
        using var env = PowerOffEnv();
        var vm = env.Vm;
        var rule = vm.SelectedRule!;
        vm.RequestPowerOffOnRunningMatch(rule, true);
        foreach (var c in vm.PowerOffModal!.Consequences) c.IsTicked = true;

        vm.CancelPowerOffCommand.Execute(null);

        Assert.False(vm.IsPowerOffModalOpen);
        Assert.False(rule.PowerOffOnRunningMatch);
        Assert.Equal(0, env.Service.PowerOffAcks);
        Assert.False(vm.ConfirmPowerOff());                               // nothing left to confirm
    }

    [Fact]
    public void If_The_Acknowledgement_Cannot_Be_Recorded_The_Switch_Stays_Off()
    {
        using var env = PowerOffEnv();
        var vm = env.Vm;
        var rule = vm.SelectedRule!;
        env.Service.PowerOffAckResult = ScoutResult.Fail("the acknowledgement folder is not admin-only");
        vm.RequestPowerOffOnRunningMatch(rule, true);
        foreach (var c in vm.PowerOffModal!.Consequences) c.IsTicked = true;

        Assert.False(vm.ConfirmPowerOff());

        Assert.False(rule.PowerOffOnRunningMatch);
        Assert.True(vm.MessageIsError);
        Assert.Contains("not admin-only", vm.Message);
        Assert.False(vm.IsPowerOffModalOpen);
    }

    [Fact]
    public void Immediate_On_A_PowerOff_Step_Needs_The_Same_Acknowledgement_And_Is_Shown_In_The_Strongest_Colour()
    {
        using var env = PowerOffEnv();
        var vm = env.Vm;
        var step = vm.SelectedRule!.Steps.Single(s => s.Action == ScoutActions.PowerOff);
        Assert.True(step.ShowImmediate);
        Assert.False(vm.SelectedRule.Steps.Single(s => s.Action == ScoutActions.Kill).ShowImmediate);
        Assert.Equal("host", step.Look);

        vm.RequestImmediate(step, true);
        Assert.True(vm.IsPowerOffModalOpen);
        Assert.True(vm.PowerOffModal!.ForImmediate);
        Assert.False(step.Immediate);
        Assert.False(vm.ConfirmPowerOff());

        foreach (var c in vm.PowerOffModal.Consequences) c.IsTicked = true;
        Assert.True(vm.ConfirmPowerOff());

        Assert.True(step.Immediate);
        Assert.Equal("danger", step.Look);
        Assert.Equal("IMMEDIATE POWER OFF", step.HostBadge);
        Assert.Contains("tells no program first", step.HostLine);

        vm.RequestImmediate(step, false);                                 // turning it off needs no question
        Assert.False(step.Immediate);
        Assert.False(vm.IsPowerOffModalOpen);
    }

    [Fact]
    public void The_Four_Consequences_Are_The_Owners_Words_And_The_Second_Names_The_Boot_Limit()
    {
        Assert.Equal(DecisionTexts(2), ScoutPowerOffText.Consequences(2));
        Assert.Equal(DecisionTexts(7), ScoutPowerOffText.Consequences(7));
        foreach (var t in ScoutPowerOffText.Consequences(2)) Assert.DoesNotContain("\u2014", t);

        using var env = PowerOffEnv();
        var rule = env.Vm.SelectedRule!;
        rule.BootLoopLimitText = "5";
        env.Vm.RequestPowerOffOnRunningMatch(rule, true);

        Assert.Contains("until Scout holds it back after 5 boots in a row", env.Vm.PowerOffModal!.Consequences[1].Text);
    }

    [Theory]
    [InlineData("1", 1)]
    [InlineData("2", 2)]
    [InlineData("10", 10)]
    public void The_Boot_Limit_Takes_Whole_Numbers_From_1_To_10(string typed, int expected)
    {
        using var env = PowerOffEnv();
        var rule = env.Vm.SelectedRule!;

        rule.BootLoopLimitText = typed;

        Assert.Equal(expected, rule.BootLoopLimit);
        Assert.Equal("", rule.BootLoopError);
        Assert.False(rule.IsInvalid);
    }

    [Theory]
    [InlineData("0")]
    [InlineData("11")]
    [InlineData("-1")]
    [InlineData("")]
    [InlineData("two")]
    [InlineData("2.5")]
    [InlineData("99999999999")]
    public void A_Boot_Limit_Outside_1_To_10_Is_Refused_With_Its_Reason_Beside_The_Field_And_Blocks_The_Save(string typed)
    {
        using var env = PowerOffEnv();
        var rule = env.Vm.SelectedRule!;
        Assert.Equal(2, rule.BootLoopLimit);                              // the default

        rule.BootLoopLimitText = typed;

        Assert.Equal(2, rule.BootLoopLimit);                              // unchanged
        Assert.Equal(typed, rule.BootLoopLimitText);                      // kept as typed so it can be fixed
        Assert.Contains("1 to 10", rule.BootLoopError);
        Assert.True(rule.IsInvalid);
        Assert.True(env.Vm.ProblemCount >= 1);
        Assert.False(env.Vm.Save());

        rule.BootLoopLimitText = "3";
        Assert.Equal("", rule.BootLoopError);
        Assert.False(rule.IsInvalid);
    }

    [Fact]
    public void A_Rule_Held_Back_Shows_The_Banner_In_The_Owners_Words_And_Rearm_Lets_It_Act_Again()
    {
        using var env = PowerOffEnv();
        var vm = env.Vm;
        env.Service.Hold("dumpers", 2);
        vm.RefreshStatus();

        Assert.True(vm.HasHeldBack);
        var row = Assert.Single(vm.HeldBack);
        Assert.Equal("Scout held back power-off for dumpers: it powered this machine off at the last 2 boots. Re-arm it on the Scout tab (or with BruceEDR.exe --scout-rearm dumpers) when the cause is gone.", row.Text);
        Assert.Equal("dumpers", row.RuleId);

        Assert.True(vm.RearmCommand.CanExecute(row));
        vm.RearmCommand.Execute(row);

        Assert.Equal(new[] { "dumpers" }, env.Service.RearmCalls);
        Assert.False(vm.HasHeldBack);
        Assert.Empty(vm.HeldBack);
        Assert.False(vm.MessageIsError);
    }

    [Fact]
    public void If_The_Rearm_Fails_The_Banner_Stays_And_Says_Why()
    {
        using var env = PowerOffEnv();
        env.Service.Hold("dumpers", 3);
        env.Service.RearmResult = ScoutResult.Fail("needs an elevated app");
        env.Vm.RefreshStatus();

        env.Vm.RearmCommand.Execute(env.Vm.HeldBack.Single());

        Assert.True(env.Vm.HasHeldBack);
        Assert.True(env.Vm.MessageIsError);
        Assert.Contains("needs an elevated app", env.Vm.Message);
    }

    [Fact]
    public void Arming_A_Rule_That_Powers_Off_For_A_Running_Match_Says_So_In_Red_On_The_Confirmation()
    {
        using var env = PowerOffEnv();
        env.Service.Run(77, "a.exe");
        var vm = env.Vm;
        var rule = vm.SelectedRule!;
        vm.RequestPowerOffOnRunningMatch(rule, true);
        foreach (var c in vm.PowerOffModal!.Consequences) c.IsTicked = true;
        vm.ConfirmPowerOff();
        vm.SetRuleMode(rule, ScoutModes.Armed);

        var request = vm.BuildArmRequest();

        var info = Assert.Single(request.Rules);
        Assert.True(info.HasPowerOffWarning);
        Assert.Contains("one is running now", info.PowerOffWarning);
        Assert.Contains("powers off as soon as you confirm", info.PowerOffWarning);

        env.Service.RunningNow.Clear();
        Assert.Contains("None is running now", vm.BuildArmRequest().Rules.Single().PowerOffWarning);
    }

    [Fact]
    public void The_PowerOff_Options_Are_Saved_To_The_File_And_Read_Back()
    {
        using var env = PowerOffEnv();
        var vm = env.Vm;
        var rule = vm.SelectedRule!;
        vm.RequestPowerOffOnRunningMatch(rule, true);
        foreach (var c in vm.PowerOffModal!.Consequences) c.IsTicked = true;
        vm.ConfirmPowerOff();
        var step = rule.Steps.Single(s => s.Action == ScoutActions.PowerOff);
        vm.RequestImmediate(step, true);
        foreach (var c in vm.PowerOffModal!.Consequences) c.IsTicked = true;
        vm.ConfirmPowerOff();
        rule.BootLoopLimitText = "4";

        Assert.True(vm.Save(), vm.Message);

        var onDisk = env.Disk().Rules.Single();
        Assert.True(onDisk.PowerOffOnRunningMatch);
        Assert.Equal(4, onDisk.BootLoopLimit);
        Assert.True(onDisk.Steps.Single(s => s.Action == ScoutActions.PowerOff).Immediate);

        Assert.True(vm.LoadFromDisk());
        Assert.True(vm.SelectedRule!.PowerOffOnRunningMatch);
        Assert.Equal("4", vm.SelectedRule.BootLoopLimitText);
        Assert.True(vm.SelectedRule.Steps.Single(s => s.Action == ScoutActions.PowerOff).Immediate);
    }

    [Theory]
    [InlineData("0")]
    [InlineData("11")]
    [InlineData("two")]
    public void A_Boot_Limit_Outside_The_Contracts_Range_Is_Refused_At_Save(string typed)
    {
        using var env = PowerOffEnv();
        var vm = env.Vm;
        string before = env.DiskText();
        vm.SelectedRule!.BootLoopLimitText = typed;

        Assert.False(vm.Save());

        Assert.Equal($"Type a whole number from {ScoutLimits.BootLoopLimit.Min} to {ScoutLimits.BootLoopLimit.Max}.", vm.SelectedRule.BootLoopError);
        Assert.Equal(before, env.DiskText());
    }

    [Fact]
    public void A_Boot_Limit_Out_Of_Range_In_A_Hand_Edited_File_Is_Shown_As_Written_With_The_Reason_And_Not_Saved()
    {
        var rule = Rule("r", ScoutModes.DryRun, new[] { "a.exe" }, Step("s1", ScoutActions.PowerOff));
        rule.BootLoopLimit = 50;
        using var env = new Env(Scout(rule));

        Assert.Equal("50", env.Vm.SelectedRule!.BootLoopLimitText);
        Assert.True(env.Vm.SelectedRule.HasBootLoopError);
        Assert.False(env.Vm.Save());
    }

    [Fact]
    public void A_New_Rule_Starts_With_The_Contracts_Default_Boot_Limit()
        => Assert.Equal(new ScoutRuleConfig().BootLoopLimit, new ScoutRuleRow().BootLoopLimit);

    [Fact]
    public void The_Power_Off_Chip_Shows_On_Every_Screen_While_Any_Saved_Rule_Has_The_Switch_On()
    {
        using var env = PowerOffEnv();
        var vm = env.Vm;
        Assert.False(vm.ShowPowerOffChip);
        Assert.Equal("", vm.PowerOffChipTooltip);

        vm.RequestPowerOffOnRunningMatch(vm.SelectedRule!, true);
        foreach (var c in vm.PowerOffModal!.Consequences) c.IsTicked = true;
        vm.ConfirmPowerOff();
        Assert.False(vm.ShowPowerOffChip);                                // not saved yet: the file cannot power anything off

        Assert.True(vm.Save(), vm.Message);
        Assert.True(vm.ShowPowerOffChip);                                 // read from what was saved
        Assert.Equal("POWER-OFF ON RUNNING MATCH", vm.PowerOffChipText);
        Assert.Equal(ScoutWarnings.PowerOffOverride + " r", vm.PowerOffChipTooltip);

        vm.RequestPowerOffOnRunningMatch(vm.SelectedRule!, false);
        Assert.True(vm.Save(), vm.Message);
        Assert.False(vm.ShowPowerOffChip);
    }

    [Fact]
    public void The_Power_Off_Chip_Also_Shows_For_A_Saved_Immediate_Step_And_For_A_Rule_The_Engine_Still_Runs()
    {
        var rule = Rule("fast", ScoutModes.DryRun, new[] { "a.exe" }, Step("s1", ScoutActions.PowerOff));
        rule.Steps[0].Immediate = true;
        using (var env = new Env(Scout(rule)))
        {
            Assert.True(env.Vm.ShowPowerOffChip);
            Assert.EndsWith(" fast", env.Vm.PowerOffChipTooltip);
        }

        using (var env = PowerOffEnv())
        {
            env.Service.StatusValue = env.Service.StatusValue with { PowerOffOverrideRules = new[] { "old-rule", "other" } };
            env.Vm.RefreshStatus();
            Assert.True(env.Vm.ShowPowerOffChip);                         // the engine runs it until its next reload
            Assert.Equal("POWER-OFF ON RUNNING MATCH (2 rules)", env.Vm.PowerOffChipText);
        }
    }

    // -------------------------------------------------------------- no engine, and what the screen never does
    [Fact]
    public void Without_A_Service_The_Tab_Says_So_And_Edits_And_Saves_Nothing()
    {
        using var env = new Env(Scout(FiveSteps()), attach: false);
        var vm = env.Vm;
        vm.AttachService(null);                                           // what the app does while this build has no engine code
        string before = env.DiskText();

        Assert.False(vm.IsReady);
        Assert.False(vm.Editable);
        Assert.Equal(5, vm.SelectedRule!.Steps.Count);                    // the rules in the file are shown, read only
        Assert.Equal("Scout engine not available in this build.", vm.HeaderText);
        Assert.Equal("SCOUT: not in this build", vm.StatusBarText);
        Assert.False(vm.Save());
        Assert.False(vm.AddRuleCommand.CanExecute(null));
        Assert.False(vm.SaveCommand.CanExecute(null));
        Assert.False(vm.Unlock("anything").Ok);
        Assert.False(vm.SetPassword(null, "a long enough password", "a long enough password").Ok);
        Assert.Equal(before, env.DiskText());
    }

    [Fact]
    public void A_Service_That_Cannot_Check_The_Rules_Blocks_The_Save_Instead_Of_Letting_It_Through()
    {
        using var env = new Env(Scout(FiveSteps()));
        env.Vm.SelectedRule!.Note = "x";
        env.Service.ThrowOnValidate = true;

        Assert.False(env.Vm.Save());

        Assert.True(env.Vm.HasGlobalIssues);
        Assert.Contains("could not check", env.Vm.GlobalIssues[0].Message);
    }

    [Fact]
    public void A_Status_That_Cannot_Be_Read_Is_Shown_As_Not_Watching_Not_As_Fine()
    {
        using var env = new Env();
        var vm = new ScoutViewModel(env.ConfigPath);
        vm.AttachService(new ThrowingStatusService());

        Assert.Equal("SCOUT: NOT WATCHING", vm.StatusBarText);
        Assert.Contains("could not be read", vm.HeaderText);
    }

    private sealed class ThrowingStatusService : IScoutService
    {
        public ScoutStatus Status() => throw new InvalidOperationException("the state file is locked");
        public IReadOnlyList<ScoutRun> History(int max = 50) => Array.Empty<ScoutRun>();
        public ScoutPlan Test(ScoutRuleConfig rule, ScoutConfig scout, string processName) => new();
        public IReadOnlyList<ScoutIssue> Validate(ScoutConfig scout) => Array.Empty<ScoutIssue>();
        public bool HasUnlockPassword => false;
        public ScoutResult SetUnlockPassword(string? currentPassword, string newPassword) => ScoutResult.Fail("no");
        public ScoutResult Unlock(string password) => ScoutResult.Fail("no");
        public ScoutResult AcknowledgeCustomCommands(string typedPhrase) => ScoutResult.Fail("no");
        public ScoutResult AcknowledgePowerOff(IReadOnlyList<bool> stagesTicked) => ScoutResult.Fail("no");
        public ScoutResult RearmPowerOff(string ruleId) => ScoutResult.Fail("no");
        public IReadOnlyList<BruceEDR.Scout.ScoutRunningProcess> RunningMatches(ScoutRuleConfig rule) => throw new InvalidOperationException("the process list is not available");
    }

    [Fact]
    public void History_Rows_Show_Every_Step_Result_And_A_Run_Downgraded_By_The_Cap_Says_So()
    {
        using var env = new Env();
        var t0 = new DateTime(2026, 12, 9, 14, 2, 0, DateTimeKind.Utc);
        env.Service.Runs.Add(new ScoutRun
        {
            RunId = "run-1", RuleId = "dumpers", Pid = 4816, ProcessName = "mimikatz.exe", TriggeredUtc = t0, ProcessStartUtc = t0, DryRun = true,
            DowngradedBecause = "3 runs with host-level steps in the last hour (the cap)",
            Steps = new[]
            {
                new ScoutStepResult { StepId = "s1", Action = ScoutActions.Kill, AfterSeconds = 0, Outcome = ScoutStepOutcome.Done, StartedUtc = t0, Message = "ended" },
                new ScoutStepResult { StepId = "s2", Action = ScoutActions.RunCommand, AfterSeconds = 5, Outcome = ScoutStepOutcome.Failed, StartedUtc = t0.AddSeconds(20), ExitCode = 2, Output = "boom", Message = "exit code 2" },
                new ScoutStepResult { StepId = "s3", Action = ScoutActions.NetworkCut, AfterSeconds = 5, Outcome = ScoutStepOutcome.WouldRun, Message = "would run (dry run)" },
            },
        });
        env.Vm.RefreshStatus();

        var run = Assert.Single(env.Vm.History);
        Assert.True(run.HasDowngrade);
        Assert.Equal("DRY RUN", run.Tag);
        Assert.Equal(new[] { "Done", "Failed", "Would run (dry run)" }, run.Steps.Select(s => s.OutcomeText));
        Assert.Equal(new[] { "safe", "threat", "info" }, run.Steps.Select(s => s.OutcomeLevel));
        Assert.Equal("exit code 2", run.Steps[1].ExitCodeText);
        Assert.True(run.Steps[1].HasLate);                                // it started 15 s after its earliest start
        Assert.True(run.Steps[1].HasOutput);
    }

    [Fact]
    public void The_Scout_Editor_Never_Reads_Processes_Or_Touches_The_Lockdown_Folder_Or_Actuators_Itself()
    {
        var folder = Path.Combine(TeachingFixtures.RepoFile("gui", "BruceEDR.Gui", "ViewModels", "ScoutEditor"));
        foreach (var file in Directory.GetFiles(folder, "*.cs"))
        {
            string text = File.ReadAllText(file);
            foreach (var forbidden in new[]
            {
                "Process.GetProcesses", "Process.Start", "ProcessStartInfo", "GetProcessesByName", "System.Diagnostics.Process",
                "state.json", "unlock.key", "commands.ack", "history.jsonl", "ProgramData", "NetworkIsolation", "ResponseManager",
                "HttpClient", "DllImport", "LibraryImport",
            })
                Assert.False(text.Contains(forbidden, StringComparison.Ordinal), $"{Path.GetFileName(file)} mentions {forbidden}");
            Assert.DoesNotContain("\u2014", text);                        // no em dashes
        }
    }

    // -------------------------------------------------------------- the adapter picker (issue 68)
    private static readonly Guid Eth = Guid.Parse("11111111-1111-1111-1111-111111111111");
    private static readonly Guid Wifi = Guid.Parse("44444444-4444-4444-4444-444444444444");
    private static readonly Guid Usb = Guid.Parse("55555555-5555-5555-5555-555555555555");

    private static ScoutAdapter[] Interfaces(bool ethernetUp, bool wifiUp) => new ScoutAdapter[]
    {
        new() { InterfaceGuid = Eth, Alias = "Ethernet0", Description = "Intel Gigabit", IfType = 6, Hardware = true, AdminUp = ethernetUp },
        new() { InterfaceGuid = Wifi, Alias = "Wi-Fi", Description = "Wireless AX", IfType = 71, Hardware = true, AdminUp = wifiUp },
        new() { InterfaceGuid = Guid.Parse("22222222-2222-2222-2222-222222222222"), Alias = "vEthernet (WSL)", IfType = 6, Hardware = false, AdminUp = true },
        new() { InterfaceGuid = Guid.Parse("33333333-3333-3333-3333-333333333333"), Alias = "Loopback", IfType = 24, Hardware = false, AdminUp = true },
        new() { InterfaceGuid = Guid.Parse("66666666-6666-6666-6666-666666666666"), Alias = "Ethernet0-WFP Filter", IfType = 6, Hardware = true, Filter = true, AdminUp = true },
    };

    [Fact]
    public void The_Adapter_Picker_Lists_Disabled_Hardware_Adapters_And_Marks_Them()
    {
        // The engine's own choice for a cut is empty while everything is switched off; that is the state the picker was empty in.
        var cut = Interfaces(ethernetUp: false, wifiUp: false);
        Assert.Empty(ScoutChoices.AdaptersToCut(cut, null, out _));

        var offered = ScoutAdapterPicker.Choices(cut, Array.Empty<ScoutPnpAdapter>());
        Assert.Equal(new[] { "Ethernet0", "Wi-Fi" }, offered.Select(a => a.Name));          // no virtual switch, loopback or filter
        Assert.All(offered, a => Assert.True(a.Disabled));
        Assert.Equal("{11111111-1111-1111-1111-111111111111}", offered[0].Id);                // what a step stores

        var mixed = ScoutAdapterPicker.Choices(Interfaces(ethernetUp: true, wifiUp: false), Array.Empty<ScoutPnpAdapter>());
        Assert.False(mixed.Single(a => a.Name == "Ethernet0").Disabled);
        Assert.True(mixed.Single(a => a.Name == "Wi-Fi").Disabled);
    }

    [Fact]
    public void The_Adapter_Picker_Adds_What_Only_Plug_And_Play_Still_Lists_By_The_Same_Rule()
    {
        var pnp = new ScoutPnpAdapter[]
        {
            new(Usb, "Ethernet 2", "USB dock", 6, Hardware: true, Filter: false, Disabled: true),                      // gone from the interface table
            new(Eth, "Ethernet0", "Intel Gigabit", 6, Hardware: true, Filter: false, Disabled: true),                  // says the listed one is disabled
            new(Wifi, "Wi-Fi", "Wireless AX", 71, Hardware: true, Filter: false, Disabled: false),
            new(Guid.Parse("77777777-7777-7777-7777-777777777777"), "vEthernet (Default Switch)", "Hyper-V", 6, Hardware: false, Filter: false, Disabled: true),
            new(Guid.Parse("88888888-8888-8888-8888-888888888888"), "Tunnel", "Teredo", 131, Hardware: true, Filter: false, Disabled: false),
            new(Guid.Parse("22222222-2222-2222-2222-222222222222"), "vEthernet (WSL)", "", 6, Hardware: true, Filter: false, Disabled: false),   // the interface table already said no
        };
        var offered = ScoutAdapterPicker.Choices(Interfaces(ethernetUp: true, wifiUp: true), pnp);

        Assert.Equal(new[] { "Ethernet 2", "Ethernet0", "Wi-Fi" }, offered.Select(a => a.Name));
        Assert.True(offered.Single(a => a.Name == "Ethernet 2").Disabled);
        Assert.True(offered.Single(a => a.Name == "Ethernet0").Disabled);
        Assert.False(offered.Single(a => a.Name == "Wi-Fi").Disabled);
    }

    [Fact]
    public void The_Adapter_Picker_Does_Not_Offer_The_Leftover_Of_A_Removed_Device()
    {
        // The interface table still lists it; Plug and Play, which answered, does not.
        var pnp = new ScoutPnpAdapter[] { new(Eth, "Ethernet0", "Intel Gigabit", 6, Hardware: true, Filter: false, Disabled: false) };
        var offered = ScoutAdapterPicker.Choices(Interfaces(ethernetUp: true, wifiUp: false), pnp);
        Assert.Equal(new[] { "Ethernet0" }, offered.Select(a => a.Name));
    }

    [Fact]
    public void A_Disabled_Adapter_Shows_In_The_Step_Says_So_And_Can_Be_Chosen()
    {
        using var env = new Env(Scout(Rule("r", ScoutModes.DryRun, new[] { "a.exe" }, Step("s1", ScoutActions.NetworkCut))));
        var source = new FakeAdapterSource();
        source.Adapters.AddRange(ScoutAdapterPicker.Choices(Interfaces(ethernetUp: false, wifiUp: true), Array.Empty<ScoutPnpAdapter>()));
        env.Vm.AdapterSource = source;

        var step = env.Vm.SelectedRule!.Steps.Single();
        Assert.True(step.HasAdapterChoices);
        Assert.False(step.NoAdapterChoices);
        var eth = step.AdapterChoices.Single(c => c.Label == "Ethernet0");
        Assert.True(eth.Disabled);
        Assert.True(eth.Present);
        Assert.Equal("Ethernet0 (disabled now)", eth.Display);
        Assert.StartsWith("Intel Gigabit. Disabled now", eth.Detail);
        var wifi = step.AdapterChoices.Single(c => c.Label == "Wi-Fi");
        Assert.Equal("Wi-Fi", wifi.Display);
        Assert.Equal("Wireless AX", wifi.Detail);

        eth.IsSelected = true;                                           // chosen while it is off
        Assert.Equal(new[] { "{11111111-1111-1111-1111-111111111111}" }, step.ToConfig().Adapters);
    }

    [Fact]
    public void A_Step_With_No_Adapter_To_Offer_Says_So()
    {
        using var env = new Env(Scout(Rule("r", ScoutModes.DryRun, new[] { "a.exe" }, Step("s1", ScoutActions.NetworkCut))));
        env.Vm.AdapterSource = new FakeAdapterSource();
        Assert.True(env.Vm.SelectedRule!.Steps.Single().NoAdapterChoices);
    }
}
