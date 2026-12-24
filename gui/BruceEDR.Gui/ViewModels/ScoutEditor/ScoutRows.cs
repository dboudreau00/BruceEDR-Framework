using System.Collections.ObjectModel;
using System.Globalization;
using BruceEDR.Configuration;
using BruceEDR.Scout;

namespace BruceEDR.Gui.ViewModels;

/// <summary>One finding from <see cref="IScoutService.Validate"/>, worded for the field it sits beside.</summary>
public sealed class ScoutIssueLine
{
    public ScoutIssueLine(ScoutIssueSeverity severity, string field, string message)
    {
        IsError = severity == ScoutIssueSeverity.Error;
        Field = field;
        Message = message;
    }

    public ScoutIssueLine(ScoutIssue issue) : this(issue.Severity, issue.Field, issue.Message) { }

    public bool IsError { get; }
    public string Field { get; }
    public string Message { get; }
    public string Label => LabelFor(Field);
    /// <summary>"Offset: Offsets run from 0 s to 1 h" for a field, the bare message for a whole rule.</summary>
    public string Display => Label.Length == 0 ? Message : Label + ": " + Message;

    public static string LabelFor(string field) => field switch
    {
        "afterSeconds" => "Offset",
        "names" => "Names",
        "command" => "Command",
        "arguments" => "Arguments",
        "message" => "Message",
        "timeoutSeconds" => "Timeout",
        "maxMegabytes" => "Memory limit",
        "adapters" => "Adapters",
        "sessions" => "Sessions",
        "action" => "Action",
        "id" => "Id",
        "mode" => "Mode",
        "steps" => "Steps",
        "" => "",
        _ => field,
    };
}

/// <summary>One option of a small drop-down (a value as the file spells it, and the words the screen shows).</summary>
public sealed record ScoutOption(string Value, string Label)
{
    /// <summary>The words the screen shows: a closed drop-down prints the chosen item with ToString.</summary>
    public override string ToString() => Label;
}

/// <summary>One adapter in a NetworkCut step's picker. Chosen adapters are stored by GUID.</summary>
public sealed class ScoutAdapterChoice : ScoutObservable
{
    private bool _selected;
    internal Action<ScoutAdapterChoice>? Toggled;

    /// <summary>What the chip of a disabled adapter says after its name.</summary>
    public const string DisabledMark = "disabled now";

    public ScoutAdapterChoice(string id, string label, string detail, bool present, bool disabled = false)
    {
        Id = id;
        Label = label;
        Present = present;
        Disabled = disabled;
        Detail = !disabled ? detail
            : (detail.Length > 0 ? detail.TrimEnd('.') + ". " : "")
              + "Disabled now, by a lockdown or by hand. A step that names it turns it off if it is on when the step runs.";
    }

    public string Id { get; }
    public string Label { get; }
    public string Detail { get; }
    /// <summary>True for an adapter that is present but switched off now. It can still be chosen.</summary>
    public bool Disabled { get; }
    /// <summary>The words on the chip: the adapter's name, and that it is disabled now when it is.</summary>
    public string Display => Disabled ? $"{Label} ({DisabledMark})" : Label;
    /// <summary>False for a value the file holds that matches no adapter on this PC now (kept, never dropped).</summary>
    public bool Present { get; }
    public bool IsSelected
    {
        get => _selected;
        set { if (Set(ref _selected, value)) Toggled?.Invoke(this); }
    }
}

/// <summary>One exact process name of a rule, shown as a chip.</summary>
public sealed class ScoutNameChip : ScoutObservable
{
    public ScoutNameChip(string text) => Text = text;
    public string Text { get; }
}

/// <summary>
/// One block of the schedule. It holds every field of <see cref="ScoutStepConfig"/>, including the ones the action does not
/// read, so saving never drops something the operator wrote; the screen only shows the fields the action reads.
/// </summary>
public sealed class ScoutStepRow : ScoutObservable
{
    private readonly List<ScoutIssueLine> _issues = new();
    private readonly Dictionary<string, string> _typed = new(StringComparer.Ordinal);   // text that could not be read, by field

    private string _id = "";
    private string _action = "";
    private int _after;
    private string _offsetText = "0 s";
    private bool _stopOnFailure, _denyRemovable, _includeConnected, _allowPhysical, _recordCache, _immediate;
    private string? _message, _sessions, _command;
    private string[]? _adapters, _arguments;
    private int? _maxMegabytes, _timeoutSeconds;

    private int _position = 1, _total = 1;
    private int _gapFrom = -1;
    private bool _expanded, _dropTarget;

    /// <summary>Raised when any field that is written to the file changed.</summary>
    internal Action? Edited;
    /// <summary>Raised when a typed offset was read and applied, so the rule can put the block where its time belongs.</summary>
    internal Action<ScoutStepRow>? OffsetCommitted;
    internal ScoutViewModel? Owner;

    public ScoutStepRow() { }

    public ScoutStepRow(ScoutStepConfig c)
    {
        _id = c.Id ?? "";
        // The engine takes any capitals ("poweroff"), so the screen must know the action too; a word it does not know stays as typed.
        _action = ScoutValidation.CanonicalAction(c.Action) is { Length: > 0 } known ? known : c.Action ?? "";
        _after = c.AfterSeconds;
        _offsetText = ScoutTime.Format(c.AfterSeconds);
        _stopOnFailure = c.StopOnFailure;
        _message = c.Message;
        _adapters = c.Adapters;
        _denyRemovable = c.DenyRemovableStorage;
        _includeConnected = c.IncludeConnected;
        _allowPhysical = c.AllowOnPhysicalHost;
        _recordCache = c.RecordCache;
        _maxMegabytes = c.MaxMegabytes;
        _sessions = ScoutSessions.Values.FirstOrDefault(v => string.Equals(v, c.Sessions?.Trim(), StringComparison.OrdinalIgnoreCase)) ?? c.Sessions;
        _command = c.Command;
        _arguments = c.Arguments;
        _timeoutSeconds = c.TimeoutSeconds;
        _immediate = c.Immediate;
    }

    public ScoutStepConfig ToConfig() => new()
    {
        Id = _id,
        Action = _action,
        AfterSeconds = _after,
        StopOnFailure = _stopOnFailure,
        Message = _message,
        Adapters = _adapters,
        DenyRemovableStorage = _denyRemovable,
        IncludeConnected = _includeConnected,
        AllowOnPhysicalHost = _allowPhysical,
        RecordCache = _recordCache,
        MaxMegabytes = _maxMegabytes,
        Sessions = _sessions,
        Command = _command,
        Arguments = _arguments,
        TimeoutSeconds = _timeoutSeconds,
        Immediate = _immediate,
    };

    private void Touch() => Edited?.Invoke();

    // -------------------------------------------------------------- what the file holds
    public string Id
    {
        get => _id;
        set { if (Set(ref _id, value ?? "")) Touch(); }
    }

    public string Action
    {
        get => _action;
        set
        {
            if (!Set(ref _action, value ?? "")) return;
            RaiseDerived();
            Touch();
        }
    }

    /// <summary>Earliest start in seconds after the match. Change it with <see cref="OffsetText"/>, which re-sorts the block.</summary>
    public int AfterSeconds => _after;

    internal void SetAfterSeconds(int seconds)
    {
        if (_after == seconds) return;
        _after = seconds;
        _offsetText = ScoutTime.Format(seconds);
        _typed.Remove("afterSeconds");
        OnPropertyChanged(nameof(AfterSeconds));
        OnPropertyChanged(nameof(OffsetText));
        OnPropertyChanged(nameof(OffsetError));
        OnPropertyChanged(nameof(AutomationName));
        Touch();
    }

    /// <summary>
    /// The offset as typed: "30", "30 s", "2 min", "1 h". A readable value moves the block to where its time belongs (the screen
    /// order is always the run order); an unreadable one is kept as typed with its error beside the field and changes nothing.
    /// </summary>
    public string OffsetText
    {
        get => _offsetText;
        set
        {
            value ??= "";
            var (seconds, error) = ScoutTime.TryParse(value);
            if (seconds is null)
            {
                _offsetText = value;
                _typed["afterSeconds"] = error;
                OnPropertyChanged(nameof(OffsetText));
                OnPropertyChanged(nameof(OffsetError));
                OnPropertyChanged(nameof(HasErrors));
                Touch();   // the rule is invalid now: its chip and the save say so
                return;
            }
            bool hadTypedError = _typed.Remove("afterSeconds");
            bool changed = seconds.Value != _after;
            _after = seconds.Value;
            _offsetText = ScoutTime.Format(seconds.Value);   // "90" becomes "1 min 30 s"
            OnPropertyChanged(nameof(OffsetText));
            OnPropertyChanged(nameof(AfterSeconds));
            OnPropertyChanged(nameof(OffsetError));
            OnPropertyChanged(nameof(HasErrors));
            OnPropertyChanged(nameof(AutomationName));
            if (changed || hadTypedError) Touch();
            if (changed) OffsetCommitted?.Invoke(this);
        }
    }

    public bool StopOnFailure
    {
        get => _stopOnFailure;
        set { if (Set(ref _stopOnFailure, value)) Touch(); }
    }

    /// <summary>The text of a Log or MessageUser step. Empty means "the default text".</summary>
    public string MessageText
    {
        get => _message ?? "";
        set
        {
            string? next = string.IsNullOrEmpty(value) ? null : value;
            if (next == _message) return;
            _message = next;
            OnPropertyChanged();
            OnPropertyChanged(nameof(Summary));
            Touch();
        }
    }

    public bool DenyRemovableStorage
    {
        get => _denyRemovable;
        set { if (Set(ref _denyRemovable, value)) { OnPropertyChanged(nameof(Summary)); Touch(); } }
    }

    public bool IncludeConnected
    {
        get => _includeConnected;
        set { if (Set(ref _includeConnected, value)) { OnPropertyChanged(nameof(Summary)); Touch(); } }
    }

    public bool AllowOnPhysicalHost
    {
        get => _allowPhysical;
        set { if (Set(ref _allowPhysical, value)) { OnPropertyChanged(nameof(Summary)); Touch(); } }
    }

    /// <summary>PowerOff: power off at once and tell no program first. Turned on only through the acknowledgement (<see cref="ScoutViewModel.RequestImmediate"/>).</summary>
    public bool Immediate
    {
        get => _immediate;
        internal set
        {
            if (!Set(ref _immediate, value)) return;
            RaiseDerived();
            Touch();
        }
    }

    public bool RecordCache
    {
        get => _recordCache;
        set { if (Set(ref _recordCache, value)) { OnPropertyChanged(nameof(Summary)); Touch(); } }
    }

    /// <summary>MemoryDump: the largest process, in megabytes, it may dump. Empty means the default (256).</summary>
    public string MaxMegabytesText
    {
        get => _typed.TryGetValue("maxMegabytes.text", out var t) ? t : _maxMegabytes?.ToString(CultureInfo.InvariantCulture) ?? "";
        set => SetNumber(value, "maxMegabytes", ref _maxMegabytes, nameof(MaxMegabytesText), nameof(MaxMegabytesError));
    }

    /// <summary>RunCommand: seconds before the command and everything it started is ended. Empty means the default (30).</summary>
    public string TimeoutText
    {
        get => _typed.TryGetValue("timeoutSeconds.text", out var t) ? t : _timeoutSeconds?.ToString(CultureInfo.InvariantCulture) ?? "";
        set => SetNumber(value, "timeoutSeconds", ref _timeoutSeconds, nameof(TimeoutText), nameof(TimeoutError));
    }

    private void SetNumber(string? text, string field, ref int? target, string textProperty, string errorProperty)
    {
        string t = (text ?? "").Trim();
        bool hadError = _typed.ContainsKey(field);
        if (t.Length == 0)
        {
            bool had = target is not null;
            target = null;
            _typed.Remove(field);
            _typed.Remove(field + ".text");
            if (had || hadError) { OnPropertyChanged(nameof(Summary)); Touch(); }
        }
        else if (int.TryParse(t, NumberStyles.None, CultureInfo.InvariantCulture, out int n))
        {
            bool changed = target != n;
            target = n;
            _typed.Remove(field);
            _typed.Remove(field + ".text");
            if (changed || hadError) { OnPropertyChanged(nameof(Summary)); Touch(); }
        }
        else
        {
            _typed[field] = "Type a whole number.";
            _typed[field + ".text"] = text ?? "";
            Touch();
        }
        OnPropertyChanged(textProperty);
        OnPropertyChanged(errorProperty);
        OnPropertyChanged(nameof(HasErrors));
    }

    /// <summary>"owner" or "all" as the file spells it, or "" for the action's default.</summary>
    public string SessionsValue
    {
        get => _sessions ?? "";
        set
        {
            string? next = string.IsNullOrEmpty(value) ? null : value;
            if (next == _sessions) return;
            _sessions = next;
            OnPropertyChanged();
            OnPropertyChanged(nameof(Summary));
            Touch();
        }
    }

    public IReadOnlyList<ScoutOption> SessionOptions => new[]
    {
        new ScoutOption("", "Default (" + SessionsDefault + ")"),
        new ScoutOption(ScoutSessions.Owner, "Owner: the session of the matched program"),
        new ScoutOption(ScoutSessions.All, "All signed-in sessions"),
    };

    private string SessionsDefault => _action == ScoutActions.MessageUser ? ScoutSessions.All : ScoutSessions.Owner;

    /// <summary>A command was typed or chosen: the page lists the folder again, since the script may have been put there just now.</summary>
    internal Action? CommandCommitted { get; set; }

    /// <summary>RunCommand names a file of the scout\commands folder that was not in it when the folder was last listed.</summary>
    internal bool CommandNotListed
        => _action == ScoutActions.RunCommand && _command is not null && _command.IndexOfAny(new[] { '\\', '/', ':' }) < 0
           && !CommandFiles.Any(f => string.Equals(f.Name, _command, StringComparison.OrdinalIgnoreCase));

    /// <summary>RunCommand: a bare file name from the scout\commands folder, or a full path.</summary>
    public string CommandText
    {
        get => _command ?? "";
        set
        {
            string? next = string.IsNullOrWhiteSpace(value) ? null : value.Trim();
            if (next == _command) return;
            _command = next;
            OnPropertyChanged();
            OnPropertyChanged(nameof(Summary));
            OnPropertyChanged(nameof(CommandVerdict));
            OnPropertyChanged(nameof(CommandVerdictSafe));
            Touch();
            if (next is not null) CommandCommitted?.Invoke();
        }
    }

    /// <summary>
    /// RunCommand: one argument per line. They are passed one by one, never joined into a command line. Enter after the last one is not
    /// an argument: empty lines at the end are dropped. One in the middle stays, and so does an empty argument the file already has.
    /// </summary>
    public string ArgumentsText
    {
        get => _arguments is null ? "" : string.Join(Environment.NewLine, _arguments);
        set
        {
            if ((value ?? "") == ArgumentsText) return;
            string[]? next = string.IsNullOrEmpty(value)
                ? null
                : value.Split(new[] { "\r\n", "\n", "\r" }, StringSplitOptions.None);
            int kept = next?.Length ?? 0;
            while (kept > 0 && next![kept - 1].Length == 0) kept--;
            next = kept == 0 ? null : next![..kept];
            if (next is null ? _arguments is null : _arguments is not null && _arguments.SequenceEqual(next)) return;
            _arguments = next;
            OnPropertyChanged();
            OnPropertyChanged(nameof(Summary));
            Touch();
        }
    }

    // -------------------------------------------------------------- pickers
    public ObservableCollection<ScoutAdapterChoice> AdapterChoices { get; } = new();
    public ObservableCollection<ScoutCommandFile> CommandFiles { get; } = new();
    public bool HasAdapterChoices => AdapterChoices.Count > 0;
    /// <summary>The picker has nothing to offer: the screen says so instead of showing an empty space under its label.</summary>
    public bool NoAdapterChoices => AdapterChoices.Count == 0;
    public bool HasCommandFiles => CommandFiles.Count > 0;

    /// <summary>Fills the adapter picker from what is present now, keeping every adapter the file already names.</summary>
    internal void SetAdapterChoices(IReadOnlyList<ScoutAdapterInfo> present)
    {
        AdapterChoices.Clear();
        var chosen = new HashSet<string>(_adapters ?? Array.Empty<string>(), StringComparer.OrdinalIgnoreCase);
        var shown = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var a in present)
        {
            var c = new ScoutAdapterChoice(a.Id, a.Name, a.Description, present: true, disabled: a.Disabled);
            c.IsSelected = chosen.Contains(a.Id) || chosen.Contains(a.Name);
            shown.Add(a.Id);
            shown.Add(a.Name);
            AdapterChoices.Add(c);
        }
        foreach (var name in _adapters ?? Array.Empty<string>())
            if (shown.Add(name))
                AdapterChoices.Add(new ScoutAdapterChoice(name, name, "not present on this PC now", present: false) { IsSelected = true });
        foreach (var c in AdapterChoices) c.Toggled = OnAdapterToggled;
        OnPropertyChanged(nameof(HasAdapterChoices));
        OnPropertyChanged(nameof(NoAdapterChoices));
    }

    private void OnAdapterToggled(ScoutAdapterChoice _)
    {
        var chosen = AdapterChoices.Where(c => c.IsSelected).Select(c => c.Id).ToArray();
        _adapters = chosen.Length == 0 ? null : chosen;
        OnPropertyChanged(nameof(Summary));
        Touch();
    }

    internal void SetCommandFiles(IReadOnlyList<ScoutCommandFile> files)
    {
        // Rebuilt only when it changed: leaving the box to click a file in the list commits the text first, and the click would be lost.
        if (CommandFiles.SequenceEqual(files)) return;
        CommandFiles.Clear();
        foreach (var f in files) CommandFiles.Add(f);
        OnPropertyChanged(nameof(HasCommandFiles));
        OnPropertyChanged(nameof(CommandVerdict));
        OnPropertyChanged(nameof(CommandVerdictSafe));
    }

    /// <summary>What the write-access check says about the chosen file, or why there is nothing to say.</summary>
    public string CommandVerdict
    {
        get
        {
            if (_command is null) return "";
            if (_command.IndexOfAny(new[] { '\\', '/', ':' }) < 0)
            {
                var f = CommandFiles.FirstOrDefault(x => string.Equals(x.Name, _command, StringComparison.OrdinalIgnoreCase));
                return f is null
                    ? "Not in the scout\\commands folder. The engine will refuse it when it runs."
                    : f.Verdict;
            }
            return "A full path. The engine checks the file and every folder above it each time it runs.";
        }
    }

    public bool CommandVerdictSafe
        => _command is not null && CommandFiles.FirstOrDefault(x => string.Equals(x.Name, _command, StringComparison.OrdinalIgnoreCase))?.Safe == true;

    // -------------------------------------------------------------- what the screen says about the action
    public ScoutActionInfo Info => ScoutActionCatalog.Get(_action);
    public string Title => _action.Length == 0 ? "(choose an action)" : _action;
    public string Glyph => Info.Glyph;
    public string Sentence => Info.Sentence;
    public bool IsHostLevel => ScoutActions.IsHostLevel(_action);
    public bool IsRunCommand => _action == ScoutActions.RunCommand;
    public bool NeedsUnlock => ScoutActions.IsNeedsUnlock(_action);

    /// <summary>normal, host (warning colour) or danger (the strongest alert colour, RunCommand only).</summary>
    public string Look => IsRunCommand || IsImmediatePowerOff ? "danger" : IsHostLevel ? "host" : "normal";

    public bool IsImmediatePowerOff => _action == ScoutActions.PowerOff && _immediate;

    public string HostBadge
        => IsRunCommand ? "RUNS AS " + (Owner?.AccountShort ?? "SYSTEM OR ADMINISTRATOR")
         : IsImmediatePowerOff ? "IMMEDIATE POWER OFF"
         : IsHostLevel ? "HOST-LEVEL" : "";

    /// <summary>What a host-level step does to the machine and whether unlock reverses it, in words. Empty for the others.</summary>
    public string HostLine
    {
        get
        {
            if (!IsHostLevel) return "";
            string effect = IsRunCommand
                ? $"Runs your program or script as {Owner?.AccountPhrase ?? "SYSTEM or the signed-in administrator"}, with that account's full rights."
                : Info.HostEffect ?? "Acts on the whole PC.";
            if (IsImmediatePowerOff) effect = "Powers the PC off at once and tells no program first.";
            return effect + (NeedsUnlock ? " Unlock reverses it." : " Unlock does not reverse it.");
        }
    }

    /// <summary>Why a block will not do anything yet, when that is so (host-level steps switched off, custom commands not ready).</summary>
    public string InactiveNote
    {
        get
        {
            if (Owner is null) return "";
            if (IsRunCommand && !Owner.CustomCommandsReady) return "Skipped until custom commands are on and acknowledged.";
            if (IsHostLevel && !Owner.AllowHostActions) return "Skipped while host-level steps are switched off.";
            return "";
        }
    }

    internal void RaiseOwnerState()
    {
        OnPropertyChanged(nameof(HostBadge));
        OnPropertyChanged(nameof(HostLine));
        OnPropertyChanged(nameof(InactiveNote));
        OnPropertyChanged(nameof(HasInactiveNote));
    }

    public bool HasInactiveNote => InactiveNote.Length > 0;

    public bool ShowMessage => Info.ReadsArg(ScoutArg.Message);
    public bool ShowSessions => Info.ReadsArg(ScoutArg.Sessions);
    public bool ShowAdapters => Info.ReadsArg(ScoutArg.Adapters);
    public bool ShowUsb => Info.ReadsArg(ScoutArg.DenyRemovableStorage);
    public bool ShowAllowOnPhysicalHost => Info.ReadsArg(ScoutArg.AllowOnPhysicalHost);
    public bool ShowImmediate => Info.ReadsArg(ScoutArg.Immediate);
    public bool ShowRecordCache => Info.ReadsArg(ScoutArg.RecordCache);
    public bool ShowMaxMegabytes => Info.ReadsArg(ScoutArg.MaxMegabytes);
    public bool ShowCommand => Info.ReadsArg(ScoutArg.Command);
    public bool ShowArguments => Info.ReadsArg(ScoutArg.Arguments);
    public bool ShowTimeout => Info.ReadsArg(ScoutArg.TimeoutSeconds);
    public bool HasArguments => Info.Reads != ScoutArg.None;

    /// <summary>One line of what the arguments say, so a collapsed block still tells what it will do.</summary>
    public string Summary
    {
        get
        {
            switch (_action)
            {
                case ScoutActions.Log:
                case ScoutActions.MessageUser:
                    string m = _message is { Length: > 0 } ? "\"" + Shorten(_message, 70) + "\"" : "default message";
                    return _action == ScoutActions.MessageUser ? m + ", to " + (_sessions ?? SessionsDefault) + " session(s)" : m;
                case ScoutActions.FlushDns:
                    return _recordCache ? "records the cached names first" : "";
                case ScoutActions.MemoryDump:
                    return $"largest process {_maxMegabytes ?? ScoutLimits.DefaultMaxMegabytes} MB";
                case ScoutActions.LockSession:
                case ScoutActions.LogOffUser:
                    return (_sessions ?? SessionsDefault) + " session(s)";
                case ScoutActions.NetworkCut:
                    return _adapters is { Length: > 0 } ? $"{_adapters.Length} chosen adapter(s)" : "every enabled hardware adapter";
                case ScoutActions.UsbLock:
                    return (_includeConnected ? "includes drives plugged in now" : "new drives only")
                           + (_denyRemovable ? ", denies read and write by policy" : "");
                case ScoutActions.PowerOff:
                    return (_allowPhysical ? "also on a physical PC" : "virtual machines only") + (_immediate ? ", immediate" : "");
                case ScoutActions.RunCommand:
                    return (_command ?? "(no command chosen)") + $", timeout {_timeoutSeconds ?? ScoutLimits.DefaultTimeoutSeconds} s";
                default:
                    return "";
            }
        }
    }

    private static string Shorten(string s, int max) => s.Length <= max ? s : s[..(max - 1)] + "...";

    private void RaiseDerived()
    {
        foreach (var n in new[]
        {
            nameof(Info), nameof(Title), nameof(Glyph), nameof(Sentence), nameof(IsHostLevel), nameof(IsRunCommand),
            nameof(NeedsUnlock), nameof(Look), nameof(HostBadge), nameof(HostLine), nameof(InactiveNote), nameof(HasInactiveNote),
            nameof(ShowMessage), nameof(ShowSessions), nameof(ShowAdapters), nameof(ShowUsb), nameof(ShowAllowOnPhysicalHost),
            nameof(ShowRecordCache), nameof(ShowImmediate), nameof(Immediate), nameof(ShowMaxMegabytes), nameof(ShowCommand), nameof(ShowArguments), nameof(ShowTimeout),
            nameof(HasArguments), nameof(Summary), nameof(AutomationName), nameof(SessionOptions), nameof(SessionsValue),
        })
            OnPropertyChanged(n);
    }

    // -------------------------------------------------------------- where the block sits
    public int Position => _position;
    public int Total => _total;

    internal void SetPlace(int position, int total, int? previousOffset)
    {
        _position = position;
        _total = total;
        _gapFrom = previousOffset ?? -1;
        OnPropertyChanged(nameof(Position));
        OnPropertyChanged(nameof(Total));
        OnPropertyChanged(nameof(GapText));
        OnPropertyChanged(nameof(HasGap));
        OnPropertyChanged(nameof(RulerLabel));
        OnPropertyChanged(nameof(AutomationName));
        OnPropertyChanged(nameof(CanMoveUp));
        OnPropertyChanged(nameof(CanMoveDown));
    }

    public bool CanMoveUp => _position > 1;
    public bool CanMoveDown => _position < _total;

    /// <summary>The time on the ruler beside the block: "0 s", "30 s", "2 min".</summary>
    public string RulerLabel => ScoutTime.Format(_after);

    /// <summary>"+25 s" between this block and the one above it; empty for the first block and for blocks at the same moment.</summary>
    public string GapText => _gapFrom < 0 ? "" : ScoutTime.Gap(_gapFrom, _after);
    public bool HasGap => GapText.Length > 0;

    public string AutomationName
        => $"step {_position} of {_total}, {Title}, at {_after} seconds, host-level {(IsHostLevel ? "yes" : "no")}";

    public bool IsExpanded { get => _expanded; set => Set(ref _expanded, value); }
    public bool IsDropTarget { get => _dropTarget; set => Set(ref _dropTarget, value); }

    // -------------------------------------------------------------- what is wrong with it
    private static readonly string[] FieldSlots =
        { "afterSeconds", "message", "command", "arguments", "timeoutSeconds", "maxMegabytes", "adapters", "sessions" };

    internal void SetIssues(IEnumerable<ScoutIssueLine> issues)
    {
        _issues.Clear();
        _issues.AddRange(issues);
        RaiseIssues();
    }

    private void RaiseIssues()
    {
        foreach (var n in new[]
        {
            nameof(OffsetError), nameof(MessageError), nameof(CommandError), nameof(ArgumentsError), nameof(TimeoutError),
            nameof(MaxMegabytesError), nameof(AdaptersError), nameof(SessionsError), nameof(BlockIssues), nameof(HasBlockIssues),
            nameof(HasErrors),
        })
            OnPropertyChanged(n);
    }

    public IReadOnlyList<ScoutIssueLine> Issues => _issues;
    public bool HasErrors => _issues.Any(i => i.IsError) || _typed.Keys.Any(k => !k.EndsWith(".text", StringComparison.Ordinal));

    public string ErrorFor(string field)
    {
        if (_typed.TryGetValue(field, out var typed)) return typed;
        return _issues.FirstOrDefault(i => i.IsError && i.Field == field)?.Message ?? "";
    }

    public string OffsetError => ErrorFor("afterSeconds");
    public string MessageError => ErrorFor("message");
    public string CommandError => ErrorFor("command");
    public string ArgumentsError => ErrorFor("arguments");
    public string TimeoutError => ErrorFor("timeoutSeconds");
    public string MaxMegabytesError => ErrorFor("maxMegabytes");
    public string AdaptersError => ErrorFor("adapters");
    public string SessionsError => ErrorFor("sessions");

    /// <summary>Warnings, and errors that have no field of their own on this block, listed under it.</summary>
    public IReadOnlyList<ScoutIssueLine> BlockIssues
        => _issues.Where(i => !i.IsError || Array.IndexOf(FieldSlots, i.Field) < 0 || !FieldIsShown(i.Field)).ToList();

    public bool HasBlockIssues => BlockIssues.Count > 0;

    private bool FieldIsShown(string field) => field switch
    {
        "afterSeconds" => true,
        "message" => ShowMessage,
        "command" => ShowCommand,
        "arguments" => ShowArguments,
        "timeoutSeconds" => ShowTimeout,
        "maxMegabytes" => ShowMaxMegabytes,
        "adapters" => ShowAdapters,
        "sessions" => ShowSessions,
        _ => false,
    };
}

/// <summary>One rule: its names, its schedule in run order, and what is wrong with it.</summary>
public sealed class ScoutRuleRow : ScoutObservable
{
    private readonly List<ScoutIssueLine> _issues = new();
    private string _id = "";
    private string _note = "";
    private string _mode = ScoutModes.DryRun;
    private string _armBlocked = "";
    private bool _powerOffOnRunning;
    private int _bootLoopLimit = DefaultBootLoopLimit;
    private string _bootLoopTyped = "";      // what was typed when it could not be read; "" when the limit is fine
    private string _bootLoopError = "";
    private string _firstError = "";

    /// <summary>Raised when anything that is written to the file changed.</summary>
    internal Action? Edited;
    internal Action<ScoutStepRow>? StepOffsetCommitted;
    private ScoutViewModel? _owner;

    /// <summary>The screen that shows this rule. Its steps ask it for the account RunCommand would use and whether switches are on.</summary>
    internal ScoutViewModel? Owner
    {
        get => _owner;
        set
        {
            _owner = value;
            foreach (var s in Steps) s.Owner = value;
        }
    }

    /// <summary>The contract's default <c>bootLoopLimit</c> (a new rule's value).</summary>
    public static readonly int DefaultBootLoopLimit = new ScoutRuleConfig().BootLoopLimit;

    private static string BootLoopRangeError
        => $"Type a whole number from {ScoutLimits.BootLoopLimit.Min} to {ScoutLimits.BootLoopLimit.Max}.";

    private static bool InBootLoopRange(int n) => n >= ScoutLimits.BootLoopLimit.Min && n <= ScoutLimits.BootLoopLimit.Max;

    public ScoutRuleRow() { }

    public ScoutRuleRow(ScoutRuleConfig c)
    {
        _id = c.Id ?? "";
        _note = c.Note ?? "";
        _mode = ScoutValidation.CanonicalMode(c.Mode, c.Mode ?? ScoutModes.DryRun);   // the engine takes any capitals
        _powerOffOnRunning = c.PowerOffOnRunningMatch;
        _bootLoopLimit = c.BootLoopLimit;
        if (!InBootLoopRange(_bootLoopLimit))
        {
            // A file edited by hand can hold any number: show it as typed, with the reason, and refuse to save it.
            _bootLoopTyped = _bootLoopLimit.ToString(System.Globalization.CultureInfo.InvariantCulture);
            _bootLoopError = BootLoopRangeError;
        }
        foreach (var n in c.Names ?? Array.Empty<string>()) Names.Add(new ScoutNameChip(n ?? ""));
        foreach (var s in c.Steps ?? Array.Empty<ScoutStepConfig>())
            if (s is not null) Steps.Add(Wire(new ScoutStepRow(s)));
        // The file may list the blocks in any order. The engine runs them by offset and then by position, so this is the
        // order they run in, and it is the order the screen shows from the first moment.
        Resort();
    }

    public ObservableCollection<ScoutNameChip> Names { get; } = new();
    public ObservableCollection<ScoutStepRow> Steps { get; } = new();

    public string Id
    {
        get => _id;
        set { if (Set(ref _id, value ?? "")) { OnPropertyChanged(nameof(Title)); Edited?.Invoke(); } }
    }

    public string Note
    {
        get => _note;
        set { if (Set(ref _note, value ?? "")) Edited?.Invoke(); }
    }

    /// <summary>off, dryrun or armed, as the file spells it. The screen changes it through <see cref="ScoutViewModel.SetRuleMode"/>.</summary>
    public string Mode
    {
        get => _mode;
        internal set
        {
            if (!Set(ref _mode, value)) return;
            OnPropertyChanged(nameof(IsOff));
            OnPropertyChanged(nameof(IsDryRun));
            OnPropertyChanged(nameof(IsArmed));
            OnPropertyChanged(nameof(ChipText));
            OnPropertyChanged(nameof(ChipLevel));
            Edited?.Invoke();
        }
    }

    public bool IsOff => _mode == ScoutModes.Off;
    public bool IsDryRun => _mode == ScoutModes.DryRun;
    public bool IsArmed => _mode == ScoutModes.Armed;

    public string Title => _id.Length == 0 ? "(no id)" : _id;

    /// <summary>The chip beside the rule: Invalid first, then Off, Dry run or Armed.</summary>
    public string ChipText => IsInvalid ? "Invalid" : _mode switch
    {
        ScoutModes.Armed => "Armed",
        ScoutModes.Off => "Off",
        ScoutModes.DryRun => "Dry run",
        _ => "Unknown mode",
    };

    /// <summary>threat (Invalid), ember (Armed, an alert colour), info (Dry run), plain (Off).</summary>
    public string ChipLevel => IsInvalid ? "threat" : _mode switch
    {
        ScoutModes.Armed => "ember",
        ScoutModes.DryRun => "info",
        ScoutModes.Off => "plain",
        _ => "threat",
    };

    public string NameSummary => Names.Count switch
    {
        0 => "no names yet",
        1 => Names[0].Text,
        2 => Names[0].Text + ", " + Names[1].Text,
        _ => Names[0].Text + ", " + Names[1].Text + " and " + (Names.Count - 2) + " more",
    };

    private bool _isSelected;
    /// <summary>True for the rule shown in the editor; the rules list draws it as chosen.</summary>
    public bool IsSelected { get => _isSelected; internal set => Set(ref _isSelected, value); }

    /// <summary>True when a step of this rule is PowerOff, which is when the running-match and boot limit options mean something.</summary>
    public bool HasPowerOffStep => Steps.Any(s => s.Action == ScoutActions.PowerOff);
    public bool ShowPowerOffOptions => HasPowerOffStep || _powerOffOnRunning;

    public bool HasHostSteps => Steps.Any(s => s.IsHostLevel);
    public bool HasUnlockSteps => Steps.Any(s => s.NeedsUnlock);

    /// <summary>Why this rule cannot be set to Armed now (it needs an unlock password), or "".</summary>
    public string ArmBlockedReason
    {
        get => _armBlocked;
        internal set { if (Set(ref _armBlocked, value)) OnPropertyChanged(nameof(HasArmBlockedReason)); }
    }

    public bool HasArmBlockedReason => _armBlocked.Length > 0;

    public ScoutRuleConfig ToConfig() => new()
    {
        Id = _id,
        Note = _note,
        Mode = _mode,
        Names = Names.Select(n => n.Text).ToArray(),
        Steps = Steps.Select(s => s.ToConfig()).ToArray(),
        PowerOffOnRunningMatch = _powerOffOnRunning,
        BootLoopLimit = _bootLoopLimit,
    };

    /// <summary>
    /// How many boots in a row on which this rule powered the machine off within 10 minutes of start-up Scout waits before it
    /// holds PowerOff back (1 to 10, default 2). Meaningful with the power-off-on-running-match switch.
    /// </summary>
    public int BootLoopLimit => _bootLoopLimit;

    /// <summary>The limit as typed. A whole number from 1 to 10 changes it; anything else is kept as typed, with the reason beside it.</summary>
    public string BootLoopLimitText
    {
        get => _bootLoopError.Length > 0 ? _bootLoopTyped : _bootLoopLimit.ToString(System.Globalization.CultureInfo.InvariantCulture);
        set
        {
            string t = (value ?? "").Trim();
            bool hadError = _bootLoopError.Length > 0;
            bool changed = false;
            if (int.TryParse(t, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out int n)
                && InBootLoopRange(n))
            {
                changed = n != _bootLoopLimit;
                _bootLoopLimit = n;
                _bootLoopError = "";
                _bootLoopTyped = "";
            }
            else
            {
                _bootLoopTyped = value ?? "";
                _bootLoopError = BootLoopRangeError;
            }
            OnPropertyChanged(nameof(BootLoopLimit));
            OnPropertyChanged(nameof(BootLoopLimitText));
            OnPropertyChanged(nameof(BootLoopError));
            OnPropertyChanged(nameof(HasBootLoopError));
            if (changed || hadError != HasBootLoopError || HasBootLoopError) Edited?.Invoke();
        }
    }

    public string BootLoopError => _bootLoopError;
    public bool HasBootLoopError => _bootLoopError.Length > 0;

    /// <summary>Lets PowerOff run for a process that was already running. Turned on only through the acknowledgement (<see cref="ScoutViewModel.RequestPowerOffOnRunningMatch"/>).</summary>
    public bool PowerOffOnRunningMatch
    {
        get => _powerOffOnRunning;
        internal set
        {
            if (!Set(ref _powerOffOnRunning, value)) return;
            OnPropertyChanged(nameof(HasPowerOffChip));
            OnPropertyChanged(nameof(ShowPowerOffOptions));
            Edited?.Invoke();
        }
    }

    public bool HasPowerOffChip => _powerOffOnRunning;
    public string PowerOffChipText => ScoutPowerOffText.RuleChip;
    /// <summary>True when any step is an immediate PowerOff.</summary>
    public bool HasImmediatePowerOff => Steps.Any(s => s.IsImmediatePowerOff);

    /// <summary>
    /// Everything that decides what an armed rule would do: its id, its names and its steps in run order. A rule already armed on disk
    /// with the same content needs no new confirmation; any other change to an armed rule does. The id counts because the engine
    /// knows a rule by it: under a new one it acts at once on programs already running, and a held-back power-off no longer applies.
    /// </summary>
    public string ArmSignature()
    {
        var c = ToConfig();
        c.Id = (c.Id ?? "").Trim().ToLowerInvariant();
        c.Note = "";
        c.Mode = ScoutModes.Armed;
        c.Names = c.Names.Select(n => n.ToLowerInvariant()).OrderBy(n => n, StringComparer.Ordinal).ToArray();
        // The PowerOff options (powerOffOnRunningMatch, bootLoopLimit, a step's immediate) are part of the config, so a rule that
        // gains or changes one is confirmed again.
        return System.Text.Json.JsonSerializer.Serialize(c);
    }

    // -------------------------------------------------------------- the schedule
    private ScoutStepRow Wire(ScoutStepRow row)
    {
        row.Edited = () =>
        {
            OnPropertyChanged(nameof(HasPowerOffStep));
            OnPropertyChanged(nameof(ShowPowerOffOptions));
            Edited?.Invoke();
        };
        row.OffsetCommitted = OnOffsetCommitted;
        row.Owner = _owner;
        return row;
    }

    /// <summary>The rule's hook for the screen: steps created here (or loaded) report edits and committed offsets through it.</summary>
    internal ScoutStepRow Adopt(ScoutStepRow row) => Wire(row);

    private void OnOffsetCommitted(ScoutStepRow row)
    {
        Resort();
        StepOffsetCommitted?.Invoke(row);
    }

    /// <summary>The next id "s1", "s2" ... that no step of this rule uses.</summary>
    public string NextStepId()
    {
        var used = new HashSet<string>(Steps.Select(s => s.Id), StringComparer.OrdinalIgnoreCase);
        for (int i = 1; ; i++)
        {
            string id = "s" + i.ToString(CultureInfo.InvariantCulture);
            if (!used.Contains(id)) return id;
        }
    }

    /// <summary>Adds a block at the bottom. It takes the offset of the block above, so bottom stays bottom and it runs last.</summary>
    public ScoutStepRow AddStep(string action)
    {
        var row = Wire(new ScoutStepRow { Id = NextStepId(), Action = action });
        int after = Steps.Count == 0 ? 0 : Steps[^1].AfterSeconds;
        row.SetAfterSeconds(after);
        Steps.Add(row);
        Renumber();
        Edited?.Invoke();
        return row;
    }

    public bool RemoveStep(ScoutStepRow row)
    {
        if (!Steps.Remove(row)) return false;
        Renumber();
        Edited?.Invoke();
        return true;
    }

    /// <summary>
    /// Up: the block above and this one swap places when they start at the same time; when the one above starts earlier, this
    /// block takes that earlier time and goes in front of it. The order on screen is always the order the steps run in.
    /// </summary>
    public bool MoveUp(ScoutStepRow row)
    {
        int i = Steps.IndexOf(row);
        if (i <= 0) return false;
        var above = Steps[i - 1];
        if (above.AfterSeconds != row.AfterSeconds) row.SetAfterSeconds(above.AfterSeconds);
        Steps.Move(i, i - 1);
        Renumber();
        Edited?.Invoke();
        return true;
    }

    /// <summary>Down is the mirror image: it takes the later time of the block below and goes after it.</summary>
    public bool MoveDown(ScoutStepRow row)
    {
        int i = Steps.IndexOf(row);
        if (i < 0 || i >= Steps.Count - 1) return false;
        var below = Steps[i + 1];
        if (below.AfterSeconds != row.AfterSeconds) row.SetAfterSeconds(below.AfterSeconds);
        Steps.Move(i, i + 1);
        Renumber();
        Edited?.Invoke();
        return true;
    }

    /// <summary>Drag and drop. It is the same moves as the Up and Down buttons, one block at a time, so both paths give one order.</summary>
    public bool MoveTo(ScoutStepRow row, int index)
    {
        int from = Steps.IndexOf(row);
        if (from < 0) return false;
        index = Math.Clamp(index, 0, Steps.Count - 1);
        bool moved = false;
        while (Steps.IndexOf(row) > index) moved |= MoveUp(row);
        while (Steps.IndexOf(row) < index) moved |= MoveDown(row);
        return moved;
    }

    /// <summary>Puts the blocks in run order: ascending offset, equal offsets keep the order they are in (a stable sort).</summary>
    public void Resort()
    {
        var ordered = Steps.Select((s, i) => (s, i)).OrderBy(t => t.s.AfterSeconds).ThenBy(t => t.i).Select(t => t.s).ToList();
        for (int target = 0; target < ordered.Count; target++)
        {
            int at = Steps.IndexOf(ordered[target]);
            if (at != target) Steps.Move(at, target);
        }
        Renumber();
    }

    public void Renumber()
    {
        for (int i = 0; i < Steps.Count; i++)
            Steps[i].SetPlace(i + 1, Steps.Count, i == 0 ? null : Steps[i - 1].AfterSeconds);
        OnPropertyChanged(nameof(HasHostSteps));
        OnPropertyChanged(nameof(HasUnlockSteps));
        OnPropertyChanged(nameof(HasPowerOffStep));
        OnPropertyChanged(nameof(ShowPowerOffOptions));
        OnPropertyChanged(nameof(StepCount));
        OnPropertyChanged(nameof(NoSteps));
    }

    public int StepCount => Steps.Count;
    public bool NoSteps => Steps.Count == 0;

    // -------------------------------------------------------------- names
    public bool HasName(string name) => Names.Any(n => string.Equals(n.Text, name, StringComparison.OrdinalIgnoreCase));

    internal void AddName(string name)
    {
        Names.Add(new ScoutNameChip(name));
        OnPropertyChanged(nameof(NameSummary));
        Edited?.Invoke();
    }

    internal bool RemoveName(ScoutNameChip chip)
    {
        if (!Names.Remove(chip)) return false;
        OnPropertyChanged(nameof(NameSummary));
        Edited?.Invoke();
        return true;
    }

    // -------------------------------------------------------------- what is wrong with it
    public IReadOnlyList<ScoutIssueLine> Issues => _issues;
    public bool IsInvalid => _issues.Any(i => i.IsError) || Steps.Any(s => s.HasErrors) || _bootLoopError.Length > 0;
    public string FirstError => _firstError;
    public bool HasFirstError => _firstError.Length > 0;
    public string NamesError => _issues.FirstOrDefault(i => i.IsError && i.Field == "names")?.Message ?? "";
    public bool HasNamesError => NamesError.Length > 0;

    /// <summary>Findings about the rule as a whole (not one of its steps), shown under its header.</summary>
    public IReadOnlyList<ScoutIssueLine> RuleIssues => _issues.Where(i => i.Field != "names" || !i.IsError).ToList();
    public bool HasRuleIssues => RuleIssues.Count > 0;

    internal void SetIssues(IReadOnlyList<ScoutIssueLine> ruleLevel)
    {
        _issues.Clear();
        _issues.AddRange(ruleLevel);
        _firstError = _issues.FirstOrDefault(i => i.IsError)?.Display
                      ?? Steps.SelectMany(s => s.Issues).FirstOrDefault(i => i.IsError)?.Display
                      ?? Steps.Select(s => s.OffsetError).FirstOrDefault(e => e.Length > 0)
                      ?? (_bootLoopError.Length > 0 ? "Boot limit: " + _bootLoopError : "")
                      ?? "";
        OnPropertyChanged(nameof(Issues));
        OnPropertyChanged(nameof(IsInvalid));
        OnPropertyChanged(nameof(FirstError));
        OnPropertyChanged(nameof(HasFirstError));
        OnPropertyChanged(nameof(NamesError));
        OnPropertyChanged(nameof(HasNamesError));
        OnPropertyChanged(nameof(RuleIssues));
        OnPropertyChanged(nameof(HasRuleIssues));
        OnPropertyChanged(nameof(ChipText));
        OnPropertyChanged(nameof(ChipLevel));
    }
}
