using System.Collections.ObjectModel;
using System.Globalization;
using BruceEDR.Configuration;
using BruceEDR.Scout;

namespace BruceEDR.Gui.ViewModels;

/// <summary>
/// The Scout tab: the rules, their names and their schedule, written to bruce.config.json through the same read, change, write
/// path the other tabs use. It talks to the engine only through <see cref="IScoutService"/> (and the three small sources in
/// ScoutSources.cs), never starts a process, never touches an actuator or the lockdown folder.
///
/// Three rules it keeps whatever the engine says:
///  * the order of the blocks on screen is the order the steps run in (see <see cref="ScoutRuleRow"/>);
///  * a rule is armed only through a confirmation that names its host-level steps and the processes already running;
///  * a rule is never dropped on save: the file is read, the Scout section replaced, and written back, and a rule with an error
///    stands in the way of the save instead of being left out.
/// </summary>
public sealed partial class ScoutViewModel : ScoutObservable
{
    /// <summary>The shortest unlock password the screen accepts. The engine checks it too; this only spares a round trip.</summary>
    public const int MinPasswordLength = 12;

    public const string NotAvailableText = "Scout engine not available in this build.";

    private readonly string _configPath;
    private readonly List<ScoutCommand> _commands = new();
    private IScoutService? _service;
    private ScoutConfig _disk = new();
    private string _globalMode = ScoutModes.Off;
    private bool _allowHost, _allowCustom;
    private bool _loading, _dirty, _loadedOnce;
    private string _message = "";
    private bool _messageIsError;
    private ScoutRuleRow? _selected;
    private bool _addStepOpen;

    public ScoutViewModel(string configPath)
    {
        _configPath = configPath;

        SelectRuleCommand = Cmd(p => { if (p is ScoutRuleRow r && Rules.Contains(r)) SelectedRule = r; });
        AddRuleCommand = Cmd(AddRule, () => Editable);
        DuplicateRuleCommand = Cmd(DuplicateRule, () => Editable && _selected is not null);
        DeleteRuleCommand = Cmd(DeleteRule, () => Editable && _selected is not null);
        SetRuleModeCommand = Cmd(p => { if (_selected is not null && p is string m) SetRuleMode(_selected, m); },
            p => Editable && _selected is not null && (p as string != ScoutModes.Armed || !_selected.HasArmBlockedReason));
        SetGlobalModeCommand = Cmd(p => { if (p is string m) SetGlobalMode(m); }, _ => Editable);
        AddNameCommand = Cmd(AddNamesFromInput, () => Editable && _selected is not null && _nameInput.Trim().Length > 0 && _nameInputError.Length == 0);
        RemoveNameCommand = Cmd(p => { if (p is ScoutNameChip c) RemoveName(c); }, _ => Editable);
        OpenAddStepCommand = Cmd(() => { RebuildChoices(); IsAddStepOpen = true; }, () => Editable && _selected is not null);
        CloseAddStepCommand = Cmd(() => IsAddStepOpen = false);
        AddStepCommand = Cmd(p => { if (p is ScoutActionChoice c) AddStep(c); }, p => p is ScoutActionChoice { IsEnabled: true });
        MoveUpCommand = Cmd(p => { if (p is ScoutStepRow r) MoveStepUp(r); }, p => Editable && p is ScoutStepRow { CanMoveUp: true });
        MoveDownCommand = Cmd(p => { if (p is ScoutStepRow r) MoveStepDown(r); }, p => Editable && p is ScoutStepRow { CanMoveDown: true });
        RemoveStepCommand = Cmd(p => { if (p is ScoutStepRow r) RemoveStep(r); }, _ => Editable);
        ToggleExpandCommand = Cmd(p => { if (p is ScoutStepRow r) r.IsExpanded = !r.IsExpanded; });
        TestCommand = Cmd(RunTest, () => Editable && _selected is not null);
        SaveCommand = Cmd(() => Save(), () => Editable);
        ReloadCommand = Cmd(Reload, () => !IsModalOpen);
        ToggleHistoryCommand = Cmd(p => { if (p is ScoutRunRow r) r.IsExpanded = !r.IsExpanded; });

        ConfirmArmCommand = Cmd(() => ConfirmArm(), () => PendingArm is not null);
        CancelArmCommand = Cmd(CancelArm, () => PendingArm is not null);

        ToggleCustomCommandsCommand = Cmd(() => RequestCustomCommands(!_allowCustom), () => Editable);
        AcknowledgeCustomCommandsCommand = Cmd(() => RequestCustomCommands(true), () => Editable && NeedsAcknowledgement);
        ConfirmCustomCommandsCommand = Cmd(() => ConfirmCustomCommands(), () => IsCustomModalOpen && CanTurnOnCustomCommands);
        CancelCustomCommandsCommand = Cmd(CancelCustomCommands, () => IsCustomModalOpen);

        OpenSetPasswordCommand = Cmd(() => { PasswordMessage = ""; IsSetPasswordOpen = true; }, () => Editable);
        CancelSetPasswordCommand = Cmd(() => IsSetPasswordOpen = false, () => IsSetPasswordOpen);

        PowerOffNextCommand = Cmd(() => { PowerOffModal?.Next(); RaiseCommands(); }, () => PowerOffModal?.CanNext == true);
        PowerOffBackCommand = Cmd(() => { PowerOffModal?.Back(); RaiseCommands(); }, () => PowerOffModal?.CanBack == true);
        ConfirmPowerOffCommand = Cmd(() => ConfirmPowerOff(), () => PowerOffModal?.CanConfirm == true);
        CancelPowerOffCommand = Cmd(CancelPowerOff, () => PowerOffModal is not null);
        RearmCommand = Cmd(p => { if (p is ScoutHoldRow h) Rearm(h); }, p => IsReady && p is ScoutHoldRow { CanRearm: true });
    }

    private ScoutCommand Cmd(Action execute, Func<bool>? can = null)
    {
        var c = new ScoutCommand(execute, can);
        _commands.Add(c);
        return c;
    }

    private ScoutCommand Cmd(Action<object?> execute, Func<object?, bool>? can = null)
    {
        var c = new ScoutCommand(execute, can);
        _commands.Add(c);
        return c;
    }

    /// <summary>Tells every button to ask again whether it may be pressed. Called after every change of state.</summary>
    public void RaiseCommands()
    {
        foreach (var c in _commands) c.Raise();
    }

    // -------------------------------------------------------------- wiring
    /// <summary>The engine's side of the contract for this screen, or null while this build has none (the tab then says so and edits nothing).</summary>
    public IScoutService? Service => _service;

    public string ConfigPath => _configPath;

    /// <summary>Reports a failure to the app's log. The view model has no logger of its own; MainViewModel sets this.</summary>
    public Action<string, Exception>? LogError { get; set; }

    /// <summary>Runs an action on the UI thread. The default runs it where it is called, which is what the tests want.</summary>
    public Action<Action> Post { get; set; } = a => a();

    /// <summary>The signed-in account, named in the custom commands warning when the desktop app is the host.</summary>
    public string CurrentAccountName { get; set; } = SafeAccountName();

    private static string SafeAccountName()
    {
        try { return Environment.UserDomainName + "\\" + Environment.UserName; }
        catch { return "the signed-in administrator"; }
    }

    private IScoutRunningProcessSource? _processSource;
    private IScoutAdapterSource _adapterSource = NoScoutSources.Instance;
    private IScoutCommandFileSource _commandSource = NoScoutSources.Instance;

    /// <summary>
    /// Where the arming confirmation learns which watched programs are running now. By default it asks the attached service
    /// (<see cref="IScoutService.RunningMatches"/>), so it lists what the engine would act on.
    /// </summary>
    public IScoutRunningProcessSource ProcessSource
    {
        get => _processSource ??= new ScoutServiceProcessSource(() => _service);
        set => _processSource = value;
    }
    public IScoutAdapterSource AdapterSource { get => _adapterSource; set { _adapterSource = value ?? NoScoutSources.Instance; PopulateAllPickers(); } }
    public IScoutCommandFileSource CommandSource { get => _commandSource; set { _commandSource = value ?? NoScoutSources.Instance; PopulateAllPickers(); } }

    /// <summary>Hands the screen the engine's service (or null), reads its state and checks the rules in the file against it.</summary>
    public void AttachService(IScoutService? service)
    {
        _service = service;
        OnPropertyChanged(nameof(Service));
        OnPropertyChanged(nameof(IsReady));
        OnPropertyChanged(nameof(Editable));
        OnPropertyChanged(nameof(NotAvailable));
        if (service is null)
        {
            _status = new ScoutStatus();
            _history.Clear();
            // The rules in the file are still shown, so the operator can see them, but nothing can be edited or saved.
            if (!_loadedOnce) LoadFromDisk();
            RaiseStatus();
        }
        else
        {
            // The service changes when the engine starts or stops. Edits that are not saved yet are not thrown away for that.
            if (!_loadedOnce || !_dirty) LoadFromDisk();
            RefreshStatus();
        }
        Revalidate();
        RaiseCommands();
    }

    private void Fail(string what, Exception ex)
    {
        try { LogError?.Invoke(what, ex); } catch { /* logging must never break the screen */ }
    }

    // -------------------------------------------------------------- messages
    public string Message { get => _message; private set => Set(ref _message, value); }
    public bool MessageIsError { get => _messageIsError; private set => Set(ref _messageIsError, value); }

    private bool _messageIsGood;
    /// <summary>True for a message that reports something done (saved, turned on): green. Errors are red; anything else is plain.</summary>
    public bool MessageIsGood { get => _messageIsGood; private set => Set(ref _messageIsGood, value); }

    private void Say(string text, bool error = false, bool good = false)
    {
        Message = text;
        MessageIsError = error;
        MessageIsGood = good && !error;
    }

    public bool IsReady => _service is not null;
    public string NotAvailable => _service is null ? NotAvailableText : "";

    /// <summary>The editor works only with an engine to check against, and not behind a modal.</summary>
    public bool Editable => IsReady && !IsModalOpen;

    public bool IsDirty
    {
        get => _dirty;
        private set { if (Set(ref _dirty, value)) OnPropertyChanged(nameof(DirtyText)); }
    }

    public string DirtyText => _dirty ? "Unsaved changes. Save to apply them." : "";

    // -------------------------------------------------------------- commands
    public ScoutCommand SelectRuleCommand { get; }
    public ScoutCommand AddRuleCommand { get; }
    public ScoutCommand DuplicateRuleCommand { get; }
    public ScoutCommand DeleteRuleCommand { get; }
    public ScoutCommand SetRuleModeCommand { get; }
    public ScoutCommand SetGlobalModeCommand { get; }
    public ScoutCommand AddNameCommand { get; }
    public ScoutCommand RemoveNameCommand { get; }
    public ScoutCommand OpenAddStepCommand { get; }
    public ScoutCommand CloseAddStepCommand { get; }
    public ScoutCommand AddStepCommand { get; }
    public ScoutCommand MoveUpCommand { get; }
    public ScoutCommand MoveDownCommand { get; }
    public ScoutCommand RemoveStepCommand { get; }
    public ScoutCommand ToggleExpandCommand { get; }
    public ScoutCommand TestCommand { get; }
    public ScoutCommand SaveCommand { get; }
    public ScoutCommand ReloadCommand { get; }
    public ScoutCommand ToggleHistoryCommand { get; }
    public ScoutCommand ConfirmArmCommand { get; }
    public ScoutCommand CancelArmCommand { get; }
    public ScoutCommand ToggleCustomCommandsCommand { get; }
    public ScoutCommand AcknowledgeCustomCommandsCommand { get; }
    public ScoutCommand ConfirmCustomCommandsCommand { get; }
    public ScoutCommand CancelCustomCommandsCommand { get; }
    public ScoutCommand OpenSetPasswordCommand { get; }
    public ScoutCommand CancelSetPasswordCommand { get; }
    public ScoutCommand PowerOffNextCommand { get; }
    public ScoutCommand PowerOffBackCommand { get; }
    public ScoutCommand ConfirmPowerOffCommand { get; }
    public ScoutCommand CancelPowerOffCommand { get; }
    public ScoutCommand RearmCommand { get; }

    // -------------------------------------------------------------- the editor's state
    public ObservableCollection<ScoutRuleRow> Rules { get; } = new();

    public ScoutRuleRow? SelectedRule
    {
        get => _selected;
        set
        {
            var before = _selected;
            if (!Set(ref _selected, value)) return;
            if (before is not null) before.IsSelected = false;
            if (value is not null) value.IsSelected = true;
            NameInput = "";
            ClearTest();
            _addStepOpen = false;
            OnPropertyChanged(nameof(IsAddStepOpen));
            OnPropertyChanged(nameof(HasSelectedRule));
            OnPropertyChanged(nameof(Steps));
            OnPropertyChanged(nameof(TestNameOptions));
            RebuildChoices();
            RaiseCommands();
        }
    }

    public bool HasSelectedRule => _selected is not null;
    public bool NoRules => Rules.Count == 0;
    public ObservableCollection<ScoutStepRow>? Steps => _selected?.Steps;

    /// <summary>The global mode as the file spells it: off, dryrun or armed. It caps every rule.</summary>
    public string GlobalMode => _globalMode;
    public string SaveLabel => IsGlobalArmed ? "Save and arm" : IsGlobalDryRun ? "Save dry run" : "Save settings";
    public bool IsGlobalOff => _globalMode == ScoutModes.Off;
    public bool IsGlobalDryRun => _globalMode == ScoutModes.DryRun;
    public bool IsGlobalArmed => _globalMode == ScoutModes.Armed;

    public string GlobalModeSentence => _globalMode switch
    {
        ScoutModes.Off => "Scout is off. No rule is matched, not even as a dry run.",
        ScoutModes.DryRun => "Dry run: Scout matches names and logs the steps that would run. Nothing executes.",
        ScoutModes.Armed => "Armed: rules set to Armed run their steps for real. Rules set to Dry run only log what they would do.",
        _ => $"'{_globalMode}' is not a mode. Scout treats it as off until you pick one.",
    };

    public void SetGlobalMode(string mode)
    {
        if (!ScoutModes.All.Contains(mode, StringComparer.Ordinal) || mode == _globalMode) return;
        _globalMode = mode;
        RaiseGlobal();
        OnEdited();
    }

    public bool AllowHostActions
    {
        get => _allowHost;
        set
        {
            if (_allowHost == value) return;
            _allowHost = value;
            OnPropertyChanged();
            OnPropertyChanged(nameof(HostActionsSentence));
            OnPropertyChanged(nameof(CustomCommandsReady));
            RebuildChoices();
            OnEdited();
        }
    }

    public string HostActionsSentence
        => _allowHost
            ? $"On: armed rules may run host-level steps ({string.Join(", ", ScoutActions.HostLevel)}), at most {_disk.MaxHostActionRunsPerHour} runs an hour."
            : "Off: host-level steps are skipped and logged, and the rest of the schedule runs. Needed before a rule can cut the network, log people off or power off.";

    /// <summary>The limits this screen does not edit, said where the switches are so they are not a surprise.</summary>
    public string LimitsSentence
        => $"Same rule again within {_disk.CooldownSeconds} s: only process-level steps run. At most {_disk.MaxHostActionRunsPerHour} runs with a host-level step an hour. Both are set in bruce.config.json.";

    /// <summary>The switch as it is in the file. It changes only through the modal (on) or at once (off), never with Save.</summary>
    public bool AllowCustomCommands => _allowCustom;

    private void RaiseGlobal()
    {
        OnPropertyChanged(nameof(GlobalMode));
        OnPropertyChanged(nameof(IsGlobalOff));
        OnPropertyChanged(nameof(IsGlobalDryRun));
        OnPropertyChanged(nameof(SaveLabel));
        OnPropertyChanged(nameof(IsGlobalArmed));
        OnPropertyChanged(nameof(GlobalModeSentence));
    }

    // -------------------------------------------------------------- reading and writing the file
    /// <summary>Reload from disk: the editor shows what the file holds, and says so when that threw away edits that were not saved.</summary>
    private void Reload()
    {
        bool discarded = _dirty;
        if (!LoadFromDisk()) return;
        if (discarded) Say("Reloaded from disk. The changes that were not saved were discarded: the editor now shows what bruce.config.json holds.");
        else Say("Reloaded from disk.", good: true);
    }

    /// <summary>Reads the Scout section of the config file into the editor, dropping unsaved edits. False (with a message) when the file cannot be read.</summary>
    public bool LoadFromDisk()
    {
        try
        {
            _readWriteTime = FileWriteTime();
            var cfg = ConfigLoader.Load(_configPath);
            Apply(cfg.Scout ?? new ScoutConfig(), _selected?.Id);
            _loadedOnce = true;
            return true;
        }
        catch (Exception ex)
        {
            Fail("scout load", ex);
            Say("Scout settings could not be read: " + ex.Message, error: true);
            return false;
        }
    }

    private DateTime? _readWriteTime;

    private DateTime? FileWriteTime()
    {
        try { return System.IO.File.GetLastWriteTimeUtc(_configPath); }
        catch { return null; }
    }

    /// <summary>
    /// The window can stay open for days while the file is edited by hand. When it changed and nothing here is unsaved, the rules are
    /// read again, so the screen shows what the engine runs. A file that cannot be read now is tried again at the next look.
    /// </summary>
    private void FollowFile()
    {
        if (Rules.Any(r => r.Steps.Any(s => s.CommandNotListed))) ListCommandFiles();   // the name first, then the file: look again
        if (!_loadedOnce || _dirty || IsModalOpen || FileWriteTime() is not { } written || written == _readWriteTime) return;
        try
        {
            var scout = ConfigLoader.Load(_configPath).Scout ?? new ScoutConfig();
            _readWriteTime = written;
            if (Json(scout) != Json(_disk)) Apply(scout, _selected?.Id);
        }
        catch { /* half written, or damaged: Reload from disk says what is wrong with it */ }
    }

    private static string Json(object value) => System.Text.Json.JsonSerializer.Serialize(value);

    /// <summary>
    /// True, with a message, when the rules, the mode or the host-level switch in the file are not the ones this screen read: writing
    /// the editor's copy would silently undo what was changed there.
    /// </summary>
    private bool ChangedUnderneath(ScoutConfig onDisk)
    {
        static string Edited(ScoutConfig c) => Json(new { c.Mode, c.AllowHostActions, c.Rules });
        if (Edited(onDisk) == Edited(_disk)) return false;
        Say("Not saved. The Scout settings in bruce.config.json were changed outside this page since it read them, and saving would undo that. " +
            "Press Reload from disk to get them; the unsaved edits on this page are then dropped.", error: true);
        return true;
    }

    private void Apply(ScoutConfig sc, string? keepSelectedId)
    {
        // Blocks the operator had open stay open when the file is read back after a save.
        var expanded = new HashSet<(string, string)>(
            Rules.SelectMany(r => r.Steps.Where(s => s.IsExpanded).Select(s => (r.Id.ToLowerInvariant(), s.Id.ToLowerInvariant()))));
        _loading = true;
        try
        {
            _disk = sc;
            _globalMode = sc.Mode ?? ScoutModes.Off;
            _allowHost = sc.AllowHostActions;
            _allowCustom = sc.AllowCustomCommands;
            Rules.Clear();
            foreach (var r in sc.Rules ?? Array.Empty<ScoutRuleConfig>())
                if (r is not null) Rules.Add(Wire(new ScoutRuleRow(r)));
            // Through the setter, so the screen hears it: a rule the file does not hold stayed in the editor when the file had no
            // rule left to select, because the selection was cleared behind the setter's back and null to null raised nothing (issue 79).
            SelectedRule = null;
            SelectedRule = Rules.FirstOrDefault(r => string.Equals(r.Id, keepSelectedId, StringComparison.OrdinalIgnoreCase))
                           ?? Rules.FirstOrDefault();
            PopulateAllPickers();
            foreach (var r in Rules)
                foreach (var st in r.Steps)
                    st.IsExpanded = expanded.Contains((r.Id.ToLowerInvariant(), st.Id.ToLowerInvariant()));
            IsDirty = false;
        }
        finally { _loading = false; }

        CaptureDiskFlags();
        RaiseGlobal();
        OnPropertyChanged(nameof(AllowHostActions));
        OnPropertyChanged(nameof(AllowCustomCommands));
        OnPropertyChanged(nameof(HostActionsSentence));
        OnPropertyChanged(nameof(LimitsSentence));
        OnPropertyChanged(nameof(NoRules));
        OnPropertyChanged(nameof(CustomCommandsReady));
        Revalidate();
        RefreshRuleStates();
        RebuildChoices();
        RaiseStatus();
        RaiseCommands();
    }

    private ScoutRuleRow Wire(ScoutRuleRow rule)
    {
        rule.Owner = this;
        rule.Edited = OnEdited;
        rule.StepOffsetCommitted = row => StepFocusRequested?.Invoke(row, "offset");
        return rule;
    }

    /// <summary>Raised when the screen should put the keyboard focus back on a block that moved (the second argument is "block" or "offset").</summary>
    public event Action<ScoutStepRow, string>? StepFocusRequested;

    private void OnEdited()
    {
        if (_loading) return;
        SyncTestName();
        IsDirty = true;
        Revalidate();
        RefreshRuleStates();
        OnPropertyChanged(nameof(NoRules));
        RaiseCommands();
    }

    /// <summary>The Scout section as the editor has it now. Fields the editor does not edit come from the file as it was last read.</summary>
    internal ScoutConfig BuildConfig() => new()
    {
        Mode = _globalMode,
        AllowHostActions = _allowHost,
        AllowCustomCommands = _allowCustom,
        CooldownSeconds = _disk.CooldownSeconds,
        MaxHostActionRunsPerHour = _disk.MaxHostActionRunsPerHour,
        LoadStarterRules = _disk.LoadStarterRules,
        Rules = Rules.Select(r => r.ToConfig()).ToArray(),
    };

    // -------------------------------------------------------------- checking the rules
    private readonly List<ScoutIssueLine> _globalIssues = new();

    /// <summary>Findings about a setting that belongs to no rule (or to a rule this screen cannot find).</summary>
    public IReadOnlyList<ScoutIssueLine> GlobalIssues => _globalIssues;
    public bool HasGlobalIssues => _globalIssues.Count > 0;

    /// <summary>Asks the engine's checks about the whole Scout section and puts each finding beside the rule, block and field it is about.</summary>
    public IReadOnlyList<ScoutIssue> Revalidate()
    {
        if (_loading) return Array.Empty<ScoutIssue>();
        _globalIssues.Clear();
        IReadOnlyList<ScoutIssue> issues = Array.Empty<ScoutIssue>();
        if (_service is not null)
        {
            try { issues = _service.Validate(BuildConfig()); }
            catch (Exception ex)
            {
                Fail("scout validate", ex);
                // Fail closed: if the rules cannot be checked, they cannot be saved.
                _globalIssues.Add(new ScoutIssueLine(ScoutIssueSeverity.Error, "", "Scout could not check the rules: " + ex.Message));
            }
        }

        var claimed = new HashSet<ScoutIssue>();
        foreach (var rule in Rules)
        {
            var ruleLevel = new List<ScoutIssueLine>();
            foreach (var i in issues)
            {
                if (!BelongsTo(rule, i)) continue;
                claimed.Add(i);
                // The checks name a step without an id by its place ("#1"). A finding that fits no block is shown on the rule, never dropped.
                if (i.StepId.Length == 0 || !rule.Steps.Any(s => IsAbout(s, i))) ruleLevel.Add(new ScoutIssueLine(i));
            }
            foreach (var step in rule.Steps)
                step.SetIssues(issues.Where(i => BelongsTo(rule, i) && i.StepId.Length > 0 && IsAbout(step, i))
                                     .Select(i => new ScoutIssueLine(i)).ToList());
            rule.SetIssues(ruleLevel);
        }

        foreach (var i in issues.Where(i => !claimed.Contains(i))) _globalIssues.Add(new ScoutIssueLine(i));
        OnPropertyChanged(nameof(GlobalIssues));
        OnPropertyChanged(nameof(HasGlobalIssues));
        OnPropertyChanged(nameof(ProblemCount));
        OnPropertyChanged(nameof(ProblemText));
        return issues;
    }

    private static bool IsAbout(ScoutStepRow step, ScoutIssue issue) => string.Equals(issue.StepId, step.Id.Trim(), StringComparison.OrdinalIgnoreCase);

    private bool BelongsTo(ScoutRuleRow rule, ScoutIssue issue)
        => issue.RuleId.Length > 0
            ? string.Equals(issue.RuleId, rule.Id.Trim(), StringComparison.OrdinalIgnoreCase)
            : issue.Field == "id" && rule.Id.Length == 0;

    /// <summary>Errors that keep the file from being written: the engine's own, and typed values that could not be read.</summary>
    public int ProblemCount
        => _globalIssues.Count(i => i.IsError)
           + Rules.Sum(r => r.Issues.Count(i => i.IsError) + (r.HasBootLoopError ? 1 : 0) + r.Steps.Sum(s => s.Issues.Count(i => i.IsError) + (s.HasErrors && !s.Issues.Any(i => i.IsError) ? 1 : 0)));

    public string ProblemText => ProblemCount == 0 ? "" : $"{ProblemCount} problem{(ProblemCount == 1 ? "" : "s")} to fix before this can be saved.";

    // -------------------------------------------------------------- rules
    private void AddRule()
    {
        var used = new HashSet<string>(Rules.Select(r => r.Id), StringComparer.OrdinalIgnoreCase);
        string id = UniqueId("new-rule", used);
        var rule = Wire(new ScoutRuleRow { Id = id, Mode = ScoutModes.DryRun });
        // A rule with nothing to do is useless, so it starts with the one step that is always safe.
        rule.AddStep(ScoutActions.Notify);
        Rules.Add(rule);
        PopulatePickers(rule);
        SelectedRule = rule;
        OnEdited();
        Say("Rule added. Type the exact names it should watch for, then Save.");
    }

    private void DuplicateRule()
    {
        if (_selected is null) return;
        var used = new HashSet<string>(Rules.Select(r => r.Id), StringComparer.OrdinalIgnoreCase);
        var cfg = _selected.ToConfig();
        cfg.Id = UniqueId(_selected.Id + "-copy", used);
        // A copy of an armed rule must not start armed: it is a new rule that nobody has confirmed.
        cfg.Mode = ScoutModes.DryRun;
        var copy = Wire(new ScoutRuleRow(cfg));
        Rules.Add(copy);
        PopulatePickers(copy);
        SelectedRule = copy;
        OnEdited();
        Say($"Copied as {copy.Id}, set to Dry run.");
    }

    private void DeleteRule()
    {
        if (_selected is null) return;
        int at = Rules.IndexOf(_selected);
        string id = _selected.Id;
        Rules.Remove(_selected);
        SelectedRule = Rules.Count == 0 ? null : Rules[Math.Min(at, Rules.Count - 1)];
        OnEdited();
        Say($"Rule {id} removed from the editor. Save to remove it from the file, or Reload from disk to undo.");
    }

    private static string UniqueId(string stem, ISet<string> used)
    {
        if (!used.Contains(stem)) return stem;
        for (int i = 2; ; i++)
        {
            string id = stem + "-" + i.ToString(CultureInfo.InvariantCulture);
            if (!used.Contains(id)) return id;
        }
    }

    /// <summary>Why a rule cannot be set to Armed now, or "". A change that stays until unlock needs a password to undo it first.</summary>
    private string ArmBlock(ScoutRuleRow rule)
    {
        if (!rule.HasUnlockSteps || (_service?.HasUnlockPassword ?? false)) return "";
        var names = rule.Steps.Where(s => s.NeedsUnlock).Select(s => s.Title).Distinct();
        return $"Needs an unlock password first: {string.Join(", ", names)} stays in force until a password undoes it. Set one above.";
    }

    private void RefreshRuleStates()
    {
        foreach (var r in Rules)
        {
            r.ArmBlockedReason = ArmBlock(r);
            foreach (var s in r.Steps) s.RaiseOwnerState();
        }
        OnPropertyChanged(nameof(CustomCommandsReady));
    }

    /// <summary>Sets a rule to off, dryrun or armed in the editor. Armed is refused until a password exists when the rule needs one; saving then asks for the confirmation.</summary>
    public bool SetRuleMode(ScoutRuleRow rule, string mode)
    {
        if (!ScoutModes.All.Contains(mode, StringComparer.Ordinal)) return false;
        if (mode == ScoutModes.Armed && ArmBlock(rule) is { Length: > 0 } why)
        {
            rule.ArmBlockedReason = why;
            Say($"Rule {rule.Id} was not set to Armed. {why}", error: true);
            return false;
        }
        rule.Mode = mode;
        if (mode == ScoutModes.Armed)
            Say($"Rule {rule.Id} is set to Armed. Saving asks you to confirm before it can act.");
        RaiseCommands();
        return true;
    }

    // -------------------------------------------------------------- names
    private string _nameInput = "";
    private string _nameInputError = "";

    /// <summary>The name being typed. It is checked as it is typed, by the engine's own rule for names.</summary>
    public string NameInput
    {
        get => _nameInput;
        set
        {
            if (!Set(ref _nameInput, value ?? "")) return;
            NameInputError = _selected is null ? "" : FirstNameProblem(_selected, Tokens(_nameInput));
            RaiseCommands();
        }
    }

    public string NameInputError
    {
        get => _nameInputError;
        private set { if (Set(ref _nameInputError, value)) OnPropertyChanged(nameof(HasNameInputError)); }
    }

    public bool HasNameInputError => _nameInputError.Length > 0;

    private static List<string> Tokens(string text)
        => text.Split(new[] { ',', ';', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries)
               .Select(t => t.Trim()).Where(t => t.Length > 0).ToList();

    private string FirstNameProblem(ScoutRuleRow rule, IReadOnlyList<string> tokens)
    {
        for (int i = 0; i < tokens.Count; i++)
        {
            var earlier = tokens.Take(i);
            string p = ProblemWithName(rule, tokens[i], earlier);
            if (p.Length > 0) return tokens.Count > 1 ? $"{tokens[i]}: {p}" : p;
        }
        return "";
    }

    private string ProblemWithName(ScoutRuleRow rule, string name, IEnumerable<string> alsoAdding)
    {
        if (_service is null) return NotAvailableText;
        if (rule.HasName(name) || alsoAdding.Any(n => string.Equals(n, name, StringComparison.OrdinalIgnoreCase)))
            return "Already in this rule's list.";
        if (rule.Names.Count + 1 > ScoutLimits.MaxNamesPerRule) return $"A rule holds at most {ScoutLimits.MaxNamesPerRule} names.";
        var probe = new ScoutConfig
        {
            Mode = ScoutModes.DryRun,
            Rules = new[]
            {
                new ScoutRuleConfig
                {
                    Id = "name-check", Mode = ScoutModes.DryRun, Names = new[] { name },
                    Steps = new[] { new ScoutStepConfig { Id = "s1", Action = ScoutActions.Log } },
                },
            },
        };
        try
        {
            var issues = _service.Validate(probe);
            return issues.FirstOrDefault(i => i.Severity == ScoutIssueSeverity.Error && i.Field == "names")?.Message ?? "";
        }
        catch (Exception ex)
        {
            Fail("scout name check", ex);
            return "Scout could not check this name: " + ex.Message;
        }
    }

    /// <summary>Adds every typed name that passes the check, as a chip. A name that fails stays in the box with its reason beside it.</summary>
    public void AddNamesFromInput()
    {
        if (_selected is null) return;
        var rule = _selected;
        var kept = new List<string>();
        var added = new List<string>();
        string firstProblem = "";
        foreach (var token in Tokens(_nameInput))
        {
            string problem = ProblemWithName(rule, token, added);
            if (problem.Length == 0) { added.Add(token); continue; }
            kept.Add(token);
            if (firstProblem.Length == 0) firstProblem = kept.Count > 1 || added.Count > 0 ? $"{token}: {problem}" : problem;
        }
        foreach (var n in added) rule.AddName(n);
        _nameInput = string.Join(", ", kept);
        OnPropertyChanged(nameof(NameInput));
        NameInputError = firstProblem;
        RaiseCommands();
    }

    public void RemoveName(ScoutNameChip chip)
    {
        _selected?.RemoveName(chip);
        NameInputError = _selected is null ? "" : FirstNameProblem(_selected, Tokens(_nameInput));
    }

    // -------------------------------------------------------------- the schedule
    public bool IsAddStepOpen
    {
        get => _addStepOpen;
        set { if (Set(ref _addStepOpen, value)) RaiseCommands(); }
    }

    public ObservableCollection<ScoutActionChoice> ActionChoices { get; } = new();

    /// <summary>
    /// Rebuilds the list "+ Add step" offers. RunCommand is there, but cannot be added until custom commands are on and
    /// acknowledged and host-level steps are allowed; the reason is said beside it.
    /// </summary>
    private string _choicesKey = "";

    private void RebuildChoices()
    {
        // The list is rebuilt on every status tick; leave it alone (and a click on it in one piece) unless something it shows changed.
        string key = $"{_allowCustom}|{_allowHost}|{_status.CustomCommandsAcknowledged}|{CustomCommandsReady}|{AccountShort}|{_selected?.Steps.Count}|{(_selected is null ? "" : "sel")}";
        if (key == _choicesKey && ActionChoices.Count > 0) return;
        _choicesKey = key;
        ActionChoices.Clear();
        foreach (var info in ScoutActionCatalog.Actions)
        {
            bool enabled = true;
            string reason = "";
            if (info.IsRunCommand && !CustomCommandsReady)
            {
                enabled = false;
                reason = CustomCommandsNotReadyReason;
            }
            else if (_selected is { } r && r.Steps.Count >= ScoutLimits.MaxSteps)
            {
                enabled = false;
                reason = $"A rule holds at most {ScoutLimits.MaxSteps} steps.";
            }
            ActionChoices.Add(new ScoutActionChoice(info, enabled, reason, AccountShort));
        }
    }

    public bool AddStep(ScoutActionChoice choice)
    {
        if (!choice.IsEnabled) { Say($"{choice.Action} was not added. {choice.DisabledReason}", error: true); return false; }
        return AddStepOf(choice.Action) is not null;
    }

    /// <summary>Adds a block at the bottom of the selected rule. Refuses RunCommand while custom commands are not ready, whatever the list shows.</summary>
    public ScoutStepRow? AddStepOf(string action)
    {
        if (_selected is null || !ScoutActionCatalog.Known(action)) return null;
        if (action == ScoutActions.RunCommand && !CustomCommandsReady)
        {
            Say("RunCommand was not added. " + CustomCommandsNotReadyReason, error: true);
            return null;
        }
        if (_selected.Steps.Count >= ScoutLimits.MaxSteps)
        {
            Say($"A rule holds at most {ScoutLimits.MaxSteps} steps.", error: true);
            return null;
        }
        var row = _selected.AddStep(action);
        if (action == ScoutActions.RunCommand) ListCommandFiles();
        PopulatePickers(row);
        row.IsExpanded = row.HasArguments;
        IsAddStepOpen = false;
        RebuildChoices();
        StepFocusRequested?.Invoke(row, "block");
        return row;
    }

    private ScoutRuleRow? RuleOf(ScoutStepRow step) => Rules.FirstOrDefault(r => r.Steps.Contains(step));

    public bool MoveStepUp(ScoutStepRow step)
    {
        var rule = RuleOf(step);
        if (rule is null || !rule.MoveUp(step)) return false;
        StepFocusRequested?.Invoke(step, "block");
        return true;
    }

    public bool MoveStepDown(ScoutStepRow step)
    {
        var rule = RuleOf(step);
        if (rule is null || !rule.MoveDown(step)) return false;
        StepFocusRequested?.Invoke(step, "block");
        return true;
    }

    /// <summary>Drag and drop: the dragged block takes the place of the block it was dropped on, one move at a time like the buttons.</summary>
    public bool DropStep(ScoutStepRow dragged, ScoutStepRow target)
    {
        var rule = RuleOf(dragged);
        if (rule is null || rule != RuleOf(target) || ReferenceEquals(dragged, target)) return false;
        if (!rule.MoveTo(dragged, rule.Steps.IndexOf(target))) return false;
        StepFocusRequested?.Invoke(dragged, "block");
        return true;
    }

    public bool RemoveStep(ScoutStepRow step)
    {
        var rule = RuleOf(step);
        if (rule is null || !rule.RemoveStep(step)) return false;
        RebuildChoices();
        return true;
    }

    // -------------------------------------------------------------- pickers
    private IReadOnlyList<ScoutAdapterInfo> _adapters = Array.Empty<ScoutAdapterInfo>();
    private IReadOnlyList<ScoutCommandFile> _commandFiles = Array.Empty<ScoutCommandFile>();

    private void PopulateAllPickers()
    {
        try
        {
            _adapters = _adapterSource.Present();
            _commandFiles = _commandSource.List();
        }
        catch (Exception ex)
        {
            Fail("scout pickers", ex);
            _adapters = Array.Empty<ScoutAdapterInfo>();
            _commandFiles = Array.Empty<ScoutCommandFile>();
        }
        foreach (var r in Rules) PopulatePickers(r);
    }

    private void PopulatePickers(ScoutRuleRow rule)
    {
        foreach (var s in rule.Steps) PopulatePickers(s);
    }

    private void PopulatePickers(ScoutStepRow step)
    {
        step.SetAdapterChoices(_adapters);
        step.SetCommandFiles(_commandFiles);
        step.CommandCommitted = ListCommandFiles;
    }

    /// <summary>
    /// Lists scout\commands again for every block. It was only listed when the page was loaded, so a script put there while the app was
    /// open was called "not in the folder", and the way to look again, Reload, threw the unsaved step away.
    /// </summary>
    private void ListCommandFiles()
    {
        try { _commandFiles = _commandSource.List(); }
        catch (Exception ex)
        {
            Fail("scout command files", ex);
            _commandFiles = Array.Empty<ScoutCommandFile>();
        }
        foreach (var step in Rules.SelectMany(r => r.Steps)) step.SetCommandFiles(_commandFiles);
    }

    // -------------------------------------------------------------- a dry run
    private string _testProcessName = "";
    private string _testBlocked = "";
    private string _testTitle = "";
    private bool _hasTest;

    public ObservableCollection<ScoutResultRow> TestRows { get; } = new();

    /// <summary>The name the dry run pretends has just started. It defaults to the rule's first name.</summary>
    public string TestProcessName
    {
        get => _testProcessName;
        set => Set(ref _testProcessName, value ?? "");
    }

    public IReadOnlyList<string> TestNameOptions => _selected?.Names.Select(n => n.Text).ToList() ?? new List<string>();
    public string TestBlocked { get => _testBlocked; private set { if (Set(ref _testBlocked, value)) OnPropertyChanged(nameof(HasTestBlocked)); } }
    public bool HasTestBlocked => _testBlocked.Length > 0;
    public string TestTitle { get => _testTitle; private set => Set(ref _testTitle, value); }
    public bool HasTest { get => _hasTest; private set => Set(ref _hasTest, value); }

    /// <summary>The list of names the dry run can pretend has started follows the rule's names; the chosen one stays while it is still a name.</summary>
    private void SyncTestName()
    {
        OnPropertyChanged(nameof(TestNameOptions));
        var names = _selected?.Names.Select(n => n.Text).ToList() ?? new List<string>();
        if (!names.Contains(_testProcessName, StringComparer.OrdinalIgnoreCase))
        {
            _testProcessName = names.FirstOrDefault() ?? "";
            OnPropertyChanged(nameof(TestProcessName));
        }
    }

    private void ClearTest()
    {
        TestRows.Clear();
        TestBlocked = "";
        TestTitle = "";
        HasTest = false;
        _testProcessName = _selected?.Names.FirstOrDefault()?.Text ?? "";
        OnPropertyChanged(nameof(TestProcessName));
    }

    /// <summary>
    /// "Test this rule": the engine plans the rule as it is in the editor now (saved or not) as if the process had just started
    /// and says which step would run when, and which would be skipped and why. It executes nothing.
    /// </summary>
    public void RunTest()
    {
        if (_selected is null) return;
        if (_service is null) { Say(NotAvailableText, error: true); return; }
        string name = _testProcessName.Length > 0 ? _testProcessName : _selected.Names.FirstOrDefault()?.Text ?? "";
        if (name.Length == 0)
        {
            Say("Add a name to the rule first. A test needs a program name to pretend has started.", error: true);
            return;
        }
        try
        {
            var plan = _service.Test(_selected.ToConfig(), BuildConfig(), name);
            TestRows.Clear();
            foreach (var s in plan.Steps) TestRows.Add(new ScoutResultRow(s));
            TestBlocked = plan.Blocked;
            TestTitle = $"Dry run of {_selected.Id} as if {name} had just started. Nothing was executed.";
            HasTest = true;
            Say("");
        }
        catch (Exception ex)
        {
            Fail("scout test", ex);
            Say("The dry run failed: " + ex.Message, error: true);
        }
    }

    // -------------------------------------------------------------- saving, and arming through a confirmation
    private ScoutArmRequest? _pendingArm;

    /// <summary>Set while the arming confirmation is open. Nothing is written until <see cref="ConfirmArm"/>.</summary>
    public ScoutArmRequest? PendingArm
    {
        get => _pendingArm;
        private set
        {
            if (!Set(ref _pendingArm, value)) return;
            OnPropertyChanged(nameof(IsArmConfirmOpen));
            OnModalChanged();
        }
    }

    public bool IsArmConfirmOpen => _pendingArm is not null;

    /// <summary>
    /// Checks the rules, asks for the arming confirmation when something newly able to act is being saved, and writes the file.
    /// Returns true only when the file was written; false while a problem stands or the confirmation is waiting.
    /// </summary>
    public bool Save()
    {
        if (_service is null) { Say(NotAvailableText + " Nothing was saved.", error: true); return false; }
        if (IsModalOpen) return false;

        Revalidate();
        if (ProblemCount > 0)
        {
            Say($"Not saved. {ProblemText} Each one is shown beside its field.", error: true);
            return false;
        }

        foreach (var rule in Rules.Where(r => r.IsArmed))
        {
            if (ArmBlock(rule) is { Length: > 0 } why)
            {
                Say($"Not saved. Rule {rule.Id} is Armed. {why}", error: true);
                return false;
            }
        }

        ScoutConfig onDisk;
        try { onDisk = ConfigLoader.Load(_configPath).Scout ?? new ScoutConfig(); }
        catch (Exception ex)
        {
            Fail("scout save (read)", ex);
            Say("Not saved. The configuration file could not be read: " + ex.Message, error: true);
            return false;
        }

        if (ChangedUnderneath(onDisk)) return false;
        if (NeedsArmConfirmation(onDisk))
        {
            PendingArm = BuildArmRequest();
            return false;
        }
        return WriteConfig();
    }

    /// <summary>
    /// True when this save would let something act that the file does not already let act: a rule newly Armed (or changed while
    /// Armed), the global mode newly Armed with armed rules, or host-level steps newly allowed for armed rules.
    /// </summary>
    private bool NeedsArmConfirmation(ScoutConfig onDisk)
    {
        var armed = Rules.Where(r => r.IsArmed).ToList();
        if (armed.Count == 0) return false;

        var before = new HashSet<string>(
            (onDisk.Rules ?? Array.Empty<ScoutRuleConfig>()).Where(r => r is not null && ScoutValidation.CanonicalMode(r.Mode, "") == ScoutModes.Armed)
                .Select(r => new ScoutRuleRow(r).ArmSignature()),
            StringComparer.Ordinal);
        if (armed.Any(r => !before.Contains(r.ArmSignature()))) return true;
        if (_globalMode == ScoutModes.Armed && onDisk.Mode != ScoutModes.Armed) return true;
        if (_allowHost && !onDisk.AllowHostActions && armed.Any(r => r.HasHostSteps)) return true;
        return false;
    }

    internal ScoutArmRequest BuildArmRequest()
    {
        var infos = new List<ScoutArmRuleInfo>();
        foreach (var rule in Rules.Where(r => r.IsArmed))
        {
            var host = rule.Steps.Where(s => s.IsHostLevel)
                .Select(s => $"Step {s.Position}, {s.Title}, at {s.RulerLabel}: {s.HostLine}").ToList();

            ScoutRunningScan scan;
            try { scan = ProcessSource.Find(rule.Names.Select(n => n.Text).ToList()); }
            catch (Exception ex)
            {
                Fail("scout running scan", ex);
                scan = ScoutRunningScan.Failed(ex.Message);
            }

            string powerOff = "";
            if (rule.PowerOffOnRunningMatch && rule.Steps.Any(s => s.Action == ScoutActions.PowerOff))
            {
                powerOff = !scan.Ok
                    ? "This rule powers the PC off for a matching program that is already running, and Scout could not check whether one is. If one is, the PC powers off as soon as you confirm."
                    : scan.Processes.Count > 0
                        ? "This rule powers the PC off for a matching program that is already running, and one is running now. The PC powers off as soon as you confirm."
                        : "This rule powers the PC off for a matching program that is already running. None is running now.";
            }
            infos.Add(new ScoutArmRuleInfo(rule.Id, rule.NameSummary, host, scan, powerOff));
        }

        string title = infos.Count == 1 ? $"Arm rule {infos[0].Id}?" : $"Arm {infos.Count} rules?";
        string global = _globalMode switch
        {
            ScoutModes.Armed => "The global mode is Armed, so these rules act for real as soon as the file is saved.",
            ScoutModes.DryRun => "The global mode is Dry run, so these rules only log what they would do until you set the global mode to Armed.",
            _ => "The global mode is Off, so these rules do nothing until you set the global mode to Armed.",
        };
        string hostNote = !_allowHost && infos.Any(i => i.HasHostSteps)
            ? "Host-level steps are switched off, so the ones listed here are skipped until you allow them."
            : "";
        bool override_ = infos.Any(i => i.HasPowerOffWarning);
        string intro = "Arming acts on the programs listed below at once, as if they had just started, if they are already running."
                       + (override_ ? "" : " " + ScoutArmRequest.PowerOffNote);
        return new ScoutArmRequest(title, intro, infos, global, hostNote);
    }

    /// <summary>The "Arm" button of the confirmation: writes the file.</summary>
    public bool ConfirmArm()
    {
        if (_pendingArm is null) return false;
        PendingArm = null;
        return WriteConfig();
    }

    public void CancelArm()
    {
        if (_pendingArm is null) return;
        PendingArm = null;
        Say("Not saved. Nothing was armed. Your edits are still here.");
    }

    /// <summary>
    /// Read, change one section, write: the file as it is now, with only its Scout section replaced, so another tab's edit made
    /// since this screen loaded is kept. The settings this screen does not edit are taken from the file as it is now.
    /// </summary>
    private bool WriteConfig()
    {
        try
        {
            // A mistake in a rule stays in the file as typed and can be corrected on this page; any other would be written over.
            var onDisk = ConfigLoader.LoadToEdit(_configPath, BruceConfig.ScoutRulesSetting);
            var keep = onDisk.Scout ?? new ScoutConfig();
            if (ChangedUnderneath(keep)) return false;   // once more: the arming question may have been open for a while
            var next = BuildConfig();
            next.AllowCustomCommands = keep.AllowCustomCommands;
            next.CooldownSeconds = keep.CooldownSeconds;
            next.MaxHostActionRunsPerHour = keep.MaxHostActionRunsPerHour;
            next.LoadStarterRules = keep.LoadStarterRules;
            onDisk.Scout = next;
            ConfigLoader.Save(onDisk, _configPath);
            _readWriteTime = FileWriteTime();
            var written = ConfigLoader.Load(_configPath);
            Apply(written.Scout ?? next, _selected?.Id);
            RefreshStatus();
            // A running program refuses the whole file for one error anywhere in it, and keeps the settings it had.
            if (written.Issues.FirstOrDefault(i => i.IsError) is { } refused)
            {
                Say("Saved, but the running programs refuse this file until it is corrected, so Scout keeps its old settings: " + refused.Message + (onDisk.SaveNote.Length > 0 ? "." + onDisk.SaveNote : ""), error: true);
                return true;
            }
            Say("Saved. Scout applies it within a couple of seconds, no restart needed." + onDisk.SaveNote, good: true);
            return true;
        }
        catch (Exception ex)
        {
            Fail("scout save", ex);
            Say("Save failed: " + ex.Message, error: true);
            return false;
        }
    }

    /// <summary>Changes one Scout setting in the file at once, without the rest of the editor. Used by the custom commands switch. Returns what to say about the save.</summary>
    private string WriteOne(Action<ScoutConfig> change)
    {
        var onDisk = ConfigLoader.LoadToEdit(_configPath, BruceConfig.ScoutRulesSetting);
        onDisk.Scout ??= new ScoutConfig();
        change(onDisk.Scout);
        ConfigLoader.Save(onDisk, _configPath);
        return onDisk.SaveNote;
    }

    // -------------------------------------------------------------- modals
    public bool IsModalOpen => _pendingArm is not null || _customOpen || _setPasswordOpen || _powerOff is not null;
    public bool NoModalOpen => !IsModalOpen;

    private void OnModalChanged()
    {
        OnPropertyChanged(nameof(IsModalOpen));
        OnPropertyChanged(nameof(NoModalOpen));
        OnPropertyChanged(nameof(Editable));
        RaiseCommands();
    }
}
