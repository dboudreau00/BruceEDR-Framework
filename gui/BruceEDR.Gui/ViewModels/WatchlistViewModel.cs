using System.Collections.ObjectModel;
using System.IO;
using System.Windows;
using System.Windows.Input;
using BruceEDR.Configuration;
using BruceEDR.Detection;
using BruceEDR.Gui.Services;

namespace BruceEDR.Gui.ViewModels;

/// <summary>One editable watchlist row.</summary>
public sealed class WatchRow : ViewModelBase
{
    /// <summary>What a screen reader says for a row of this kind: its content, not the type name.</summary>
    public override string ToString() => $"{Match} {Value}, {Action}";

    private string _value = "";
    private string _match = "name";
    private string _action = "quarantine";
    private int _score = 50;
    private string _note = "";
    private bool _enabled = true;

    /// <summary>
    /// ATT&amp;CK ids the operator attached to this entry. The editor has no UI for them, so
    /// they are carried through verbatim -- without this, opening the tab and pressing Save
    /// silently stripped the techniques off every hand-authored entry.
    /// </summary>
    public string[] Techniques { get; set; } = Array.Empty<string>();

    /// <summary>
    /// The publisher a path entry's file must be signed by (an Allow from the Dashboard for a per-user install). The editor has no
    /// field for it, so it is carried through like <see cref="Techniques"/>: a Save that dropped it would turn "this path, signed by
    /// this publisher" into "any file at this path".
    /// </summary>
    public string Signer { get; set; } = "";

    /// <summary>The name / path / hash / command-line fragment to look for.</summary>
    public string Value { get => _value; set { if (Set(ref _value, value)) Revalidate(); } }
    public string Match { get => _match; set { if (Set(ref _match, value)) Revalidate(); } }
    public string Action
    {
        get => _action;
        set { if (Set(ref _action, value)) { OnPropertyChanged(nameof(IsScoreAction)); Revalidate(); } }
    }
    public int Score
    {
        get => _score;
        set { _pointsTyped.Forget(); Set(ref _score, Math.Clamp(value, 0, 100)); OnPropertyChanged(nameof(PointsText)); }
    }
    private readonly TypedNumber _pointsTyped = new();
    /// <summary>The points box.</summary>
    public string PointsText { get => _pointsTyped.Text(_score); set { if (_pointsTyped.Take(value, out int n)) Score = n; } }
    /// <summary>Why the points box cannot be saved, or null.</summary>
    public string? PointsProblem => _pointsTyped.Problem($"Points for {Value}");
    public string Note { get => _note; set => Set(ref _note, value); }
    public bool Enabled { get => _enabled; set => Set(ref _enabled, value); }

    /// <summary>Points only matter for the <c>score</c> action; the field is hidden otherwise.</summary>
    public bool IsScoreAction => string.Equals(_action, "score", StringComparison.OrdinalIgnoreCase);

    private string _problem = "";
    /// <summary>Why this entry would be rejected, or "" when it compiles cleanly.</summary>
    public string Problem { get => _problem; private set { if (Set(ref _problem, value)) OnPropertyChanged(nameof(HasProblem)); } }
    public bool HasProblem => _problem.Length > 0;

    /// <summary>The engine would drop this row for an earlier one (<see cref="WatchlistCheck"/>). Stands until the row is checked again.</summary>
    public void DroppedBecause(string why) => Problem = why;

    private string _warning = "";
    /// <summary>Non-fatal caution, e.g. aiming containment at a protected Windows process.</summary>
    public string Warning { get => _warning; private set { if (Set(ref _warning, value)) OnPropertyChanged(nameof(HasWarning)); } }
    public bool HasWarning => _warning.Length > 0;

    public WatchRow() { }

    public WatchRow(WatchlistEntryConfig c)
    {
        _value = c.Value ?? "";
        _match = (c.Match ?? "name").ToLowerInvariant();
        // No default: an entry on disk with no action must show as unfinished, not as a contain-on-sight
        // entry that Save would then write back as one.
        _action = (c.Action ?? "").ToLowerInvariant();
        _score = Math.Clamp(c.Score, 0, 100);
        _note = c.Note ?? "";
        _enabled = c.Enabled;
        Techniques = c.Techniques ?? Array.Empty<string>();
        Signer = (c.Signer ?? "").Trim();
        Revalidate();
    }

    public WatchlistEntryConfig ToConfig() => new()
    {
        Value = Value.Trim(),
        Match = Match,
        Action = Action,
        Score = Score,
        Note = Note.Trim(),
        Techniques = Techniques,
        Signer = Signer,
        Enabled = Enabled,
    };

    /// <summary>
    /// Compiles this single row through the real <see cref="Watchlist"/> compiler, so the
    /// editor rejects exactly what the engine would reject -- no second, drifting copy of
    /// the validation rules.
    /// </summary>
    public void Revalidate()
    {
        Problem = "";
        Warning = "";

        if (Value.Trim().Length == 0) { Problem = "Enter a value."; return; }

        // Validate the row as if it were enabled, so a disabled row still shows its errors
        // instead of looking clean until the day someone switches it on.
        var probe = ToConfig();
        probe.Enabled = true;

        string? err = null;
        var compiled = Watchlist.Compile(new[] { probe }, m => err ??= m);
        if (compiled.Count == 0)
        {
            // Strip the compiler's "entry 'x' skipped: " prefix for a tidier inline message.
            int colon = err?.IndexOf(": ", StringComparison.Ordinal) ?? -1;
            Problem = colon >= 0 ? char.ToUpperInvariant(err![colon + 2]) + err[(colon + 3)..] : (err ?? "Invalid entry.");
            return;
        }

        if (IsScoreAction && Score == 0)
            Warning = "Zero points does nothing on its own; the hit is still reported.";
        else if (string.Equals(Action, "quarantine", StringComparison.OrdinalIgnoreCase)
                 && Watchlist.IsProtected(Value)
                 && !(string.Equals(Match, "path", StringComparison.OrdinalIgnoreCase) && Watchlist.IsLookAlike(Watchlist.WrittenOut(Value, out _))))
            Warning = "Protected Windows process. BruceEDR will report it but refuse to contain it.";
        else if (string.Equals(Action, "allow", StringComparison.OrdinalIgnoreCase)
                 && string.Equals(Match, "path", StringComparison.OrdinalIgnoreCase)
                 && Signer.Length == 0
                 && Driver.KernelPolicy.WriteRisk(Watchlist.WrittenOut(Value, out _)) is not null)
            Warning = "A standard user could put another file at this path and it would be allowed too. Allow it by hash instead.";
    }
}

/// <summary>
/// Editor for the operator watchlist. Reads and writes the same bruce.config.json the
/// engine hot-reloads, so saving here arms the entry within a second or two — no restart.
/// </summary>
public sealed class WatchlistViewModel : ViewModelBase
{
    private readonly string _configPath;
    private BruceConfig _config = new();
    // The page shows what replaced a mistyped value, not what the file says: that must not be written once the file is corrected.
    private bool _readWithMistake;
    private IReadOnlyList<string> _mistypedNames = Array.Empty<string>();

    public ObservableCollection<WatchRow> Rows { get; } = new();

    /// <summary>Match kinds offered in the row editor. Values are what the config expects.</summary>
    public string[] MatchKinds { get; } = { "name", "path", "hash", "cmdline" };
    public string[] Actions { get; } = { "quarantine", "warn", "score", "allow" };

    public WatchlistViewModel(string configPath)
    {
        _configPath = configPath;
        Exceptions = new ExceptionList(configPath)
        {
            Confirm = row => MessageBox.Show(
                $"Count {row.Rule} for {row.Program} again?\n\nThe exception is removed from bruce.config.json now, and the engine scores " +
                "this rule for the program again within a couple of seconds.",
                "Remove exception", MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.No) == MessageBoxResult.Yes,
        };
        AddCommand = new RelayCommand(Add);
        RemoveCommand = new RelayCommandP(p => Remove(p as WatchRow));
        SaveCommand = new RelayCommand(Save);
        ReloadCommand = new RelayCommand(ReloadFromDisk);
        Rows.CollectionChanged += (_, e) =>
        {
            foreach (WatchRow r in e.NewItems ?? Array.Empty<WatchRow>())
                r.PropertyChanged += (_, pe) =>
                {
                    if (pe.PropertyName is nameof(WatchRow.Action) or nameof(WatchRow.Enabled))
                        OnPropertyChanged(nameof(ContainCount));
                };
        };
    }

    public ICommand AddCommand { get; }
    public ICommand RemoveCommand { get; }
    public ICommand SaveCommand { get; }
    public ICommand ReloadCommand { get; }

    /// <summary>The rules stopped for one program (detection.exceptions), listed under the watchlist with Remove.</summary>
    public ExceptionList Exceptions { get; }

    /// <summary>Reads the exceptions again, after the Dashboard added one.</summary>
    public void ReloadExceptions()
    {
        try { Exceptions.Reload(); }
        catch (Exception ex) { AppLog.Error("exceptions reload", ex); }
    }

    public void LoadFrom(BruceConfig c)
    {
        _config = c;
        _readWithMistake = ConfigLoader.EditProblem(c, _configPath, BruceConfig.ScoutRulesSetting) is not null;
        _mistypedNames = c.MistypedNames;
        Rows.Clear();
        foreach (var e in c.Watchlist.Entries ?? Array.Empty<WatchlistEntryConfig>())
            Rows.Add(new WatchRow(e));
        Exceptions.Load(c.Detection.Exceptions);

        Enabled = c.Watchlist.Enabled;
        AlertOnEveryHit = c.Watchlist.AlertOnEveryHit;
        Message = "";
        ArmedCount = c.Watchlist.Enabled ? Rows.Count(r => r.Enabled) : 0;
        OnPropertyChanged(nameof(IsEmpty));
        OnPropertyChanged(nameof(ContainCount));
    }

    private void Add()
    {
        Rows.Add(new WatchRow());
        OnPropertyChanged(nameof(IsEmpty));
        OnPropertyChanged(nameof(ContainCount));
    }

    private void Remove(WatchRow? row)
    {
        if (row is null) return;
        Rows.Remove(row);
        OnPropertyChanged(nameof(IsEmpty));
        OnPropertyChanged(nameof(ContainCount));
    }

    private void ReloadFromDisk()
    {
        try
        {
            LoadFrom(ConfigLoader.Load(_configPath));
            Message = "Reloaded from disk.";
        }
        catch (Exception ex)
        {
            AppLog.Error("watchlist reload", ex);
            Message = "Reload failed: " + ex.Message;
        }
    }

    private void Save()
    {
        try
        {
            foreach (var r in Rows) r.Revalidate();
            var twice = WatchlistCheck.Duplicates(Rows.Select(r => r.ToConfig()).ToArray());
            for (int i = 0; i < twice.Count; i++) if (twice[i].Length > 0) Rows[i].DroppedBecause(twice[i]);
            var bad = Rows.Count(r => r.HasProblem);
            if (bad > 0)
            {
                Message = $"{bad} entr{(bad == 1 ? "y" : "ies")} still invalid. Fix or remove them first.";
                return;
            }

            if (Rows.Select(r => r.PointsProblem).FirstOrDefault(p => p is not null) is { } typed)
            {
                Message = "Not saved. " + typed;
                return;
            }

            // Containment on sight is destructive and easy to mistype, so name the count
            // and make the operator confirm rather than burying it behind a Save button.
            var containing = Rows.Where(r => r.Enabled &&
                string.Equals(r.Action, "quarantine", StringComparison.OrdinalIgnoreCase)).ToList();
            int contain = containing.Count;
            if (contain > 0)
            {
                // Name every entry with its match KIND. "windows" as a name is one process;
                // "windows" as a path fragment is most of the machine, and the operator has
                // to see which one they are about to arm.
                string listing = string.Join("\n", containing.Take(12).Select(r => $"    {r.Match}: {r.Value}"));
                if (contain > 12) listing += $"\n    ... and {contain - 12} more";
                bool enforcing;
                try { enforcing = ConfigLoader.Load(_configPath).Response.IsEnforcing; }
                catch { enforcing = true; }   // unreadable: describe the worst case
                var answer = MessageBox.Show(
                    $"{contain} entr{(contain == 1 ? "y is" : "ies are")} set to CONTAIN ON SIGHT:\n\n{listing}\n\n" +
                    (enforcing
                        ? "Any process matching one will be suspended and network-blocked immediately, " +
                          "even if it is signed by a trusted publisher."
                        : "Monitor mode is on, so a match is reported as 'would contain' and nothing is " +
                          "suspended. Once you switch to enforce, matches are suspended and network-blocked " +
                          "immediately, even if signed by a trusted publisher.") +
                    "\n\nArm the watchlist?",
                    "Confirm watchlist", MessageBoxButton.YesNo, MessageBoxImage.Warning);
                if (answer != MessageBoxResult.Yes) { Message = "Not saved."; return; }
            }

            // Read-modify-write against the file, NOT against the snapshot this editor was
            // opened with. Two editors (Settings and Watchlist) each hold their own config
            // object loaded from the same path; saving a stale snapshot would silently roll
            // back whatever the other one had already written.
            var onDisk = ConfigLoader.LoadToEdit(_configPath);
            _readWithMistake |= SetupChoices.NameCorrected(_mistypedNames, onDisk.MistypedNames);
            if (_readWithMistake) { Message = "Not saved. " + SetupChoices.Corrected; return; }
            onDisk.Watchlist.Enabled = Enabled;
            onDisk.Watchlist.AlertOnEveryHit = AlertOnEveryHit;
            onDisk.Watchlist.Entries = Rows.Select(r => r.ToConfig()).ToArray();

            ConfigLoader.Save(onDisk, _configPath);
            _config = onDisk;
            LoadFrom(_config);
            Message = (Enabled
                ? "Saved. The watchlist is armed within a couple of seconds, no restart needed."
                : "Saved. The watchlist is turned off.") + onDisk.SaveNote;
        }
        catch (Exception ex)
        {
            AppLog.Error("watchlist save", ex);
            Message = "Save failed: " + ex.Message;
        }
    }

    /// <summary>
    /// Adds an allow entry for one program and saves it at once: the Allow action of the Dashboard and Live events
    /// (<see cref="ProgramAllow"/> says how the program is named, and refuses a shell or script host). Other rows being edited
    /// here are left as they are; the new entry is written to the file directly.
    /// </summary>
    public (bool Ok, string Message) AllowProgram(string imagePath, string name)
        => AllowProgram(ProgramAllow.Plan(imagePath, name, DiskProgramFacts.Instance, DateTime.Now), name);

    /// <summary>Writes an entry <see cref="ProgramAllow.Plan"/> made (the caller showed its words first).</summary>
    public (bool Ok, string Message) AllowProgram(AllowPlan plan, string name)
    {
        try
        {
            var (ok, message, added, saved) = ProgramAllow.Write(_configPath, name, plan);
            if (added is not null && saved is not null)
            {
                _config = saved;
                // At the front, as in the file: a later Save writes the rows in this order, and the first matching entry wins.
                foreach (var same in Rows.Where(r => string.Equals(r.Action, "allow", StringComparison.OrdinalIgnoreCase)
                                                     && string.Equals(r.Match, added.Match, StringComparison.OrdinalIgnoreCase)
                                                     && string.Equals(r.Value.Trim(), added.Value, StringComparison.OrdinalIgnoreCase)
                                                     && string.Equals(r.Signer.Trim(), added.Signer, StringComparison.OrdinalIgnoreCase)).ToList())
                    Rows.Remove(same);
                Rows.Insert(0, new WatchRow(added));
                ArmedCount = saved.Watchlist.Enabled ? saved.Watchlist.Entries.Count(e => e.Enabled) : 0;
                OnPropertyChanged(nameof(IsEmpty));
            }
            return (ok, message);
        }
        catch (Exception ex)
        {
            AppLog.Error("allow program", ex);
            return (false, "Not allowed: " + ex.Message);
        }
    }

    private bool _enabled = true;
    public bool Enabled { get => _enabled; set => Set(ref _enabled, value); }

    private bool _alertOnEveryHit = true;
    public bool AlertOnEveryHit { get => _alertOnEveryHit; set => Set(ref _alertOnEveryHit, value); }

    public bool IsEmpty => Rows.Count == 0;

    private int _armedCount;
    /// <summary>Entries armed in the saved config, for the sidebar badge.</summary>
    public int ArmedCount { get => _armedCount; private set => Set(ref _armedCount, value); }

    public int ContainCount => Rows.Count(r => r.Enabled && string.Equals(r.Action, "quarantine", StringComparison.OrdinalIgnoreCase));

    private string _message = "";
    public string Message { get => _message; set { if (Set(ref _message, value)) OnPropertyChanged(nameof(MessageIsError)); } }
    public bool MessageIsError => _message.StartsWith("Not saved", StringComparison.Ordinal)
                               || _message.StartsWith("Save failed", StringComparison.Ordinal)
                               || _message.StartsWith("Reload failed", StringComparison.Ordinal)
                               || _message.Contains("still invalid", StringComparison.Ordinal);
}
