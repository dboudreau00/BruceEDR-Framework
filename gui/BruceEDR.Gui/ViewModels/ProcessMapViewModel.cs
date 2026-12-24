using System.Globalization;
using System.Windows;
using System.Windows.Input;
using System.Windows.Threading;
using BruceEDR.Activity;
using BruceEDR.Gui.Services;
using BruceEDR.Gui.Views;

namespace BruceEDR.Gui.ViewModels;

/// <summary>A labelled number with a bar behind it, for the counts in a detail panel.</summary>
public sealed record StatBar(string Label, int Value, double Fraction, string Level);

/// <summary>One line of a story (a file's history, a process's reasons) for a list in a detail panel.</summary>
public sealed record StoryRow(string Time, string Text, string Level);

/// <summary>Everything the detail panel shows about the selected process.</summary>
public sealed class ProcessDetail
{
    public int Id { get; init; }
    /// <summary>The OS process id, which the Dashboard and the other screens use.</summary>
    public int Pid { get; init; }
    public string Name { get; init; } = "";
    public string Subtitle { get; init; } = "";
    public string Level { get; init; } = "info";
    public string State { get; init; } = "";
    /// <summary>The score the verdict used: what the engine counted, minus what the verdict took off for a trusted publisher's signature (<see cref="VerdictDisplay.Score(ProcessInfo, int)"/>).</summary>
    public int Score { get; init; }
    /// <summary>What the engine counted before any discount.</summary>
    public int RawScore { get; init; }
    /// <summary>A trusted program whose discount brings it to 0 was still flagged: the state and the score stay on the panel.</summary>
    public bool HasScore => RawScore > 0;
    /// <summary>How the score adds up for a trusted program ("85 points of activity, minus 30 ..."), or "".</summary>
    public string ScoreNote { get; init; } = "";
    public bool HasScoreNote => ScoreNote.Length > 0;
    public string Image { get; init; } = "";
    public bool HasImage => Image.Length > 0;
    public string CommandLine { get; init; } = "";
    public bool HasCommandLine => CommandLine.Length > 0;
    public string Parent { get; init; } = "";
    public bool HasParent => Parent.Length > 0;
    /// <summary>Who signed the image ("signed by Mozilla Corporation", "unsigned"), or "" when it was not looked at.</summary>
    public string Signature { get; init; } = "";
    public bool HasSignature => Signature.Length > 0;
    public string Timing { get; init; } = "";
    public IReadOnlyList<string> Reasons { get; init; } = Array.Empty<string>();
    /// <summary>The same reasons with their points, rule ids and the rule's own explanation, each openable.</summary>
    public IReadOnlyList<ReasonRow> ReasonRows { get; init; } = Array.Empty<ReasonRow>();
    public bool HasReasons => Reasons.Count > 0;
    public IReadOnlyList<string> Techniques { get; init; } = Array.Empty<string>();
    public bool HasTechniques => Techniques.Count > 0;
    public IReadOnlyList<StatBar> Activity { get; init; } = Array.Empty<StatBar>();
    public bool HasActivity => Activity.Count > 0;
    public string Files { get; init; } = "";
    public bool HasFiles => Files.Length > 0;
    public int FileCount { get; init; }
    public string Children { get; init; } = "";
}

/// <summary>
/// The process map: the lineage of every process as a mind map, with what the engine flagged and what dropped
/// or removed a file standing out. Filter, search, fold, scrub back in time, click for the detail panel.
/// </summary>
public sealed class ProcessMapViewModel : ViewModelBase
{
    private readonly ActivityHub _hub;
    private readonly SourceWatch _source = new(0);
    private readonly HashSet<string> _collapsed = new();
    private readonly HashSet<string> _expanded = new();
    private readonly DispatcherTimer _debounce;
    private readonly DispatcherTimer _play;
    private ActivitySnapshot _snap = ActivitySnapshot.Empty;
    private Dictionary<int, ProcessInfo> _byId = new();
    // The detail panel is rebuilt on every refresh, so which reasons the reader opened is remembered here.
    private readonly HashSet<string> _openReasons = new();

    /// <summary>What each reason's rule says about itself. Set by the main view model whenever the rules are loaded.</summary>
    public BruceEDR.Detection.ReasonExplainer Explainer { get; set; } = new(null);

    public ProcessMapViewModel(ActivityHub hub)
    {
        _hub = hub;
        _debounce = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(180) };
        _debounce.Tick += (_, _) => { _debounce.Stop(); Rebuild(); };
        _play = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(120) };
        _play.Tick += (_, _) => StepPlay();
        hub.Changed += OnHubChanged;

        SetFilterCommand = new RelayCommandP(p => { if (Enum.TryParse<ProcessFilter>(p as string, out var f)) Filter = f; });
        SetLayoutCommand = new RelayCommandP(p => { if (Enum.TryParse<MapShape>(p as string, true, out var s)) Shape = s; });
        FitCommand = new RelayCommand(() => FitAllRequested?.Invoke());
        ExpandAllCommand = new RelayCommand(ExpandAll);
        CollapseAllCommand = new RelayCommand(CollapseAll);
        ClearSearchCommand = new RelayCommand(() => Search = "", () => Search.Length > 0);
        ShowFilesCommand = new RelayCommand(() => { if (Selected is { } s) _hub.ShowFilesOf?.Invoke(s.Id); }, () => Selected is { FileCount: > 0 });
        ShowOnDashboardCommand = new RelayCommand(() => { if (Selected is { } s) _hub.ShowOnDashboard?.Invoke(s.Pid); },
            () => Selected is { Pid: > 0 } s && (_hub.CanShowOnDashboard?.Invoke(s.Pid) ?? false));
        CopyCommandLineCommand = new RelayCommand(CopyCommandLine, () => Selected is { HasCommandLine: true });
        PlayCommand = new RelayCommand(TogglePlay, () => CanScrub);
        NowCommand = new RelayCommand(() => { StopPlay(); ScrubValue = ScrubMax; }, () => CanScrub && !AtNow);
        OnHubChanged();
    }

    public ActivityHub Hub => _hub;

    public ICommand SetFilterCommand { get; }
    public ICommand SetLayoutCommand { get; }
    public ICommand FitCommand { get; }
    public ICommand ExpandAllCommand { get; }
    public ICommand CollapseAllCommand { get; }
    public ICommand ClearSearchCommand { get; }
    public ICommand ShowFilesCommand { get; }
    /// <summary>Shows the selected process on the Dashboard, the one screen with Suspend, Release and End. Off for a saved run and for a process nobody flagged.</summary>
    public ICommand ShowOnDashboardCommand { get; }
    public ICommand CopyCommandLineCommand { get; }
    public ICommand PlayCommand { get; }
    public ICommand NowCommand { get; }

    /// <summary>The view frames the map at a readable size when this fires (a filter changed, a branch folded).</summary>
    public event Action? FitRequested;

    /// <summary>The Fit button: the view shows the whole map, however small.</summary>
    public event Action? FitAllRequested;

    private MapNode? _root;
    public MapNode? Root { get => _root; private set => Set(ref _root, value); }

    private ProcessFilter _filter = ProcessFilter.Flagged;
    public ProcessFilter Filter
    {
        get => _filter;
        set { if (Set(ref _filter, value)) { OnPropertyChanged(nameof(FilterKey)); Rebuild(); FitRequested?.Invoke(); } }
    }
    public string FilterKey => _filter.ToString();

    // Flow is the reference's opening layout; the whole map is fitted into the card when it opens, and Outline stays one click away for a deep chain.
    private MapShape _shape = MapShape.Flow;
    public MapShape Shape
    {
        get => _shape;
        set { if (Set(ref _shape, value)) OnPropertyChanged(nameof(LayoutKey)); }
    }
    public string LayoutKey => _shape.ToString().ToLowerInvariant();

    private string _search = "";
    public string Search
    {
        get => _search;
        set { if (Set(ref _search, value ?? "")) { OnPropertyChanged(nameof(HasSearch)); _debounce.Stop(); _debounce.Start(); } }
    }
    public bool HasSearch => _search.Length > 0;

    private string _note = "";
    public string Note { get => _note; private set { if (Set(ref _note, value)) OnPropertyChanged(nameof(HasNote)); } }
    public bool HasNote => _note.Length > 0;

    private string _summary = "";
    public string Summary { get => _summary; private set => Set(ref _summary, value); }

    public bool IsEmpty => _snap.Processes.Count == 0;
    public bool HasData => !IsEmpty;

    private string? _selectedKey;
    public string? SelectedKey
    {
        get => _selectedKey;
        set { if (Set(ref _selectedKey, value)) UpdateSelected(); }
    }

    private ProcessDetail? _selected;
    public ProcessDetail? Selected
    {
        get => _selected;
        private set { if (Set(ref _selected, value)) { OnPropertyChanged(nameof(HasSelection)); CommandManager.InvalidateRequerySuggested(); } }
    }
    public bool HasSelection => _selected is not null;

    public IReadOnlyList<LegendItem> Legend { get; } = new LegendItem[]
    {
        new("threat", "Over the contain threshold"), new("watch", "Flagged"), new("safe", "Trusted or ended"), new("info", "Running")
    };

    // ------------------------------------------------------------------ time scrubber

    public const double ScrubMax = 1000;
    private double _scrub = ScrubMax;
    public double ScrubValue
    {
        get => _scrub;
        set
        {
            if (!Set(ref _scrub, Math.Clamp(value, 0, ScrubMax))) return;
            _moment = AtNow || !CanScrub ? null : MomentOf(_scrub);
            OnPropertyChanged(nameof(AtNow));
            OnPropertyChanged(nameof(ScrubLabel));
            _debounce.Stop();
            // While playing, every tick would restart the debounce and it would never fire: rebuild live instead.
            if (_play.IsEnabled) Rebuild(); else _debounce.Start();
            CommandManager.InvalidateRequerySuggested();
        }
    }

    public bool AtNow => _scrub >= ScrubMax;
    public bool CanScrub => _snap.Span.TotalSeconds >= 2 && !IsEmpty;

    // The moment the slider was put on. The slider holds a fraction of the run and a live run goes on, so the moment is what is
    // kept and the fraction moves: the tree then stands still under an unchanged label.
    private DateTime? _moment;

    private DateTime MomentOf(double scrub) => _snap.StartedUtc + TimeSpan.FromTicks((long)(_snap.Span.Ticks * (scrub / ScrubMax)));

    private DateTime? AtUtc => AtNow || !CanScrub ? null : _moment ?? MomentOf(_scrub);

    public string ScrubLabel => AtUtc is { } at
        ? $"{at.ToLocalTime():HH:mm:ss}  ·  {ProcessMapBuilder.Duration(at - _snap.StartedUtc)} in"
        : "now";

    private void TogglePlay()
    {
        if (_play.IsEnabled) { StopPlay(); return; }
        if (AtNow) { _scrub = 0; _moment = null; }
        _play.Start();
        OnPropertyChanged(nameof(IsPlaying));
    }

    private void StepPlay()
    {
        // The whole session in about twelve seconds, however long it was.
        ScrubValue += ScrubMax * 0.12 / 12;
        if (AtNow) StopPlay();
    }

    private void StopPlay()
    {
        _play.Stop();
        OnPropertyChanged(nameof(IsPlaying));
    }

    public bool IsPlaying => _play.IsEnabled;

    // ------------------------------------------------------------------ building

    private void OnHubChanged()
    {
        _snap = _hub.Snapshot;
        _indexDirty = true;
        OnPropertyChanged(nameof(IsEmpty));
        OnPropertyChanged(nameof(HasData));
        OnPropertyChanged(nameof(CanScrub));
        bool otherRun = _source.Changed(_hub.SourceId);
        if (otherRun) { _collapsed.Clear(); _expanded.Clear(); SelectedKey = null; }
        if ((otherRun || !CanScrub) && !AtNow)
        {
            StopPlay();
            _scrub = ScrubMax;
            _moment = null;
            OnPropertyChanged(nameof(ScrubValue));
            OnPropertyChanged(nameof(AtNow));
        }
        else if (!AtNow && _moment is { } held)
        {
            _scrub = Math.Clamp((held - _snap.StartedUtc).Ticks * ScrubMax / _snap.Span.Ticks, 0, ScrubMax);
            OnPropertyChanged(nameof(ScrubValue));
        }
        OnPropertyChanged(nameof(ScrubLabel));
        if (!_viewActive) { _dirty = true; return; }
        Rebuild();
    }

    private bool _viewActive = true;
    private bool _dirty;
    private bool _indexDirty;

    private void EnsureIndexed()
    {
        if (!_indexDirty) return;
        _indexDirty = false;
        _byId = _snap.Processes.ToDictionary(p => p.Id);
    }

    /// <summary>False while the view is mounted but hidden: live ticks then only mark the map stale, and it is rebuilt when shown.
    /// True by default, so a model with no window (the tests) behaves as before.</summary>
    public bool IsViewActive
    {
        get => _viewActive;
        set
        {
            if (_viewActive == value) return;
            _viewActive = value;
            if (value && _dirty) Rebuild();
        }
    }

    private void Rebuild()
    {
        _dirty = false;
        EnsureIndexed();
        var result = ProcessMapBuilder.Build(_snap, new ProcessMapOptions
        {
            Filter = _filter, Search = _search, AtUtc = AtUtc, Collapsed = _collapsed, Expanded = _expanded
        });
        // The builder badges each node with the counted score; the map shows the one the verdict used, like the Dashboard.
        VerdictDisplay.DiscountBadges(result.Root, _hub.TrustDiscount);
        Root = result.Root;
        Note = MapNotes.WithRadialLimit(result.Note, _shape, result.Root);
        Summary = IsEmpty ? ""
            : $"{result.Shown:N0} of {result.Total:N0} process{(result.Total == 1 ? "" : "es")} shown" +
              (_snap.Processes.Count(p => p.Flagged) is var f and > 0 ? $"  ·  {f} flagged" : "");
        UpdateSelected();
    }

    /// <summary>Folds or unfolds the node that was double-clicked.</summary>
    public void Toggle(MapNode node)
    {
        if (node.Kind != MapKind.Process || node.Children.Count == 0) return;
        if (node.Collapsed) { _expanded.Add(node.Key); _collapsed.Remove(node.Key); }
        else { _collapsed.Add(node.Key); _expanded.Remove(node.Key); }
        Rebuild();
    }

    private void ExpandAll()
    {
        _collapsed.Clear();
        if (Root is null) return;
        foreach (var n in Root.Walk(includeHidden: true).Where(n => n.Kind == MapKind.Process && n.Children.Count > 0)) _expanded.Add(n.Key);
        Rebuild();
        FitRequested?.Invoke();
    }

    private void CollapseAll()
    {
        _expanded.Clear();
        if (Root is null) return;
        foreach (var n in Root.Walk(includeHidden: true).Where(n => n.Kind == MapKind.Process && n.Children.Count > 0)) _collapsed.Add(n.Key);
        Rebuild();
        FitRequested?.Invoke();
    }

    /// <summary>Selects a process by node id, widening the view first if it is not in it (the jump from the file map).</summary>
    public void Select(int processId)
    {
        EnsureIndexed();
        if (!_byId.ContainsKey(processId)) return;
        string key = ProcessMapBuilder.KeyOf(processId);
        if (Root is null || !Root.Walk(includeHidden: true).Any(n => n.Key == key))
        {
            _filter = ProcessFilter.All;
            _search = "";
            OnPropertyChanged(nameof(Filter)); OnPropertyChanged(nameof(FilterKey)); OnPropertyChanged(nameof(Search)); OnPropertyChanged(nameof(HasSearch));
            Rebuild();
        }
        // Open the branches above it so it is on screen.
        var hops = new HashSet<int> { processId };
        for (var up = _byId[processId]; up.ParentId != 0 && hops.Count <= 128 && _byId.TryGetValue(up.ParentId, out var parent) && hops.Add(parent.Id); up = parent)
        {
            _collapsed.Remove(ProcessMapBuilder.KeyOf(parent.Id));
            _expanded.Add(ProcessMapBuilder.KeyOf(parent.Id));
        }
        Rebuild();
        SelectedKey = key;
        FitRequested?.Invoke();
    }

    /// <summary>Selects the newest process instance matching an OS <paramref name="pid"/> (used by jumps from the Dashboard).</summary>
    public void SelectPid(int pid)
    {
        if (pid <= 0) return;
        EnsureIndexed();
        var match = _snap.Processes.LastOrDefault(p => p.Pid == pid);
        if (match is not null) Select(match.Id);
    }

    // ------------------------------------------------------------------ selection

    public string? Describe(MapNode n)
    {
        if (n.Tag is not ProcessInfo p) return n.Sub;
        var lines = new List<string>();
        if (p.CommandLine.Length > 0) lines.Add(Clip(p.CommandLine, 260));
        else if (p.Image.Length > 0) lines.Add(p.Image);
        lines.Add(n.Sub);
        if (p.Reasons.Count > 0) lines.Add("» " + Clip(p.Reasons[^1], 120));
        return string.Join("\n", lines);
    }

    private static string Clip(string s, int n) => s.Length <= n ? s : s[..n] + "…";

    private void UpdateSelected()
    {
        if (_selectedKey is null || !_selectedKey.StartsWith('p') || !int.TryParse(_selectedKey.AsSpan(1), NumberStyles.None, CultureInfo.InvariantCulture, out int id)
            || !_byId.TryGetValue(id, out var p))
        {
            Selected = null;
            return;
        }
        Selected = DetailOf(p);
    }

    private IReadOnlyList<ReasonRow> ReasonRowsOf(ProcessInfo p)
    {
        // A saved run from before reasons carried rule ids has only the rendered lines.
        if (p.ReasonLog.Count == 0) return p.Reasons.Select(ReasonRow.FromRendered).ToArray();
        // A reason is identified by when it was scored and what it said, so a row the reader opened stays open
        // when the panel is rebuilt for the next refresh.
        var rows = new List<ReasonRow>(p.ReasonLog.Count);
        for (int i = 0; i < p.ReasonLog.Count; i++)
        {
            var entry = p.ReasonLog[i];
            string key = $"{p.Id}:{entry.TimeUtc.Ticks}:{entry.RuleId}:{entry.Text.GetHashCode()}";
            rows.Add(new ReasonRow(Explainer.Explain(entry), _openReasons.Contains(key),
                open => { if (open) _openReasons.Add(key); else _openReasons.Remove(key); }));
        }
        return rows;
    }

    private ProcessDetail DetailOf(ProcessInfo p)
    {
        var fileOps = _snap.Files.Where(f => f.CreatorId == p.Id || f.RunnerId == p.Id || f.DeleterId == p.Id).ToList();
        int made = fileOps.Count(f => f.CreatorId == p.Id), ran = fileOps.Count(f => f.RunnerId == p.Id);
        int gone = fileOps.Count(f => f.DeleterId == p.Id), melted = fileOps.Count(f => f.IsMelted);
        var parts = new List<string>();
        if (made > 0) parts.Add($"made {made}");
        if (ran > 0) parts.Add($"ran {ran}");
        if (gone > 0) parts.Add($"deleted {gone}");
        if (melted > 0) parts.Add($"{melted} melted");

        int max = Math.Max(1, new[] { ActivityKind.FileCreate, ActivityKind.FileDelete, ActivityKind.FileRename, ActivityKind.Network, ActivityKind.Dns,
            ActivityKind.Registry, ActivityKind.ProcessAccess, ActivityKind.ImageLoad, ActivityKind.ProcessStart }.Max(k => p.Count(k)));
        var bars = new List<StatBar>();
        foreach (var (kind, level) in new[]
                 {
                     (ActivityKind.ProcessStart, "info"), (ActivityKind.FileCreate, "created"), (ActivityKind.FileDelete, "deleted"),
                     (ActivityKind.FileRename, "renamed"), (ActivityKind.Network, "watch"), (ActivityKind.Dns, "watch"),
                     (ActivityKind.Registry, "drop"), (ActivityKind.ProcessAccess, "threat"), (ActivityKind.ImageLoad, "info")
                 })
            if (p.Count(kind) > 0)
                bars.Add(new StatBar(ActivityKinds.Label(kind) + (kind == ActivityKind.ProcessStart ? "s (children)" : ""), p.Count(kind), p.Count(kind) / (double)max, level));

        var parent = p.ParentId != 0 && _byId.TryGetValue(p.ParentId, out var pp) ? pp : null;
        int kids = _snap.Processes.Count(c => c.ParentId == p.Id);
        string timing = p.PreExisting ? "Started before monitoring began"
            : $"Started {p.StartUtc.ToLocalTime():HH:mm:ss}" + (p.ExitUtc is { } e ? $", ended {e.ToLocalTime():HH:mm:ss} (ran {ProcessMapBuilder.Duration(e - p.StartUtc)})" : ", still running");

        return new ProcessDetail
        {
            Id = p.Id,
            Pid = p.Pid,
            Signature = p.Trusted ? (p.Signature.Length > 0 ? p.Signature + " (trusted)" : "trusted publisher")
                      : p.Signature.Length > 0 ? p.Signature : "not checked",
            Name = p.Name.Length > 0 ? p.Name : $"pid {p.Pid}",
            Subtitle = $"pid {p.Pid}" + (p.User.Length > 0 ? " · " + p.User : ""),
            Level = p.Level, State = p.State, Image = p.Image, CommandLine = p.CommandLine,
            Score = VerdictDisplay.Score(p, _hub.TrustDiscount), RawScore = p.Score,
            ScoreNote = VerdictDisplay.ScoreNote(p, _hub.TrustDiscount),
            Parent = parent is null ? (p.ParentPid > 0 ? $"pid {p.ParentPid} (not seen)" : "") : $"{(parent.Name.Length > 0 ? parent.Name : "process")} (pid {parent.Pid})",
            Timing = timing, Reasons = p.Reasons, ReasonRows = ReasonRowsOf(p), Techniques = p.Techniques, Activity = bars,
            Files = string.Join(" · ", parts), FileCount = fileOps.Count,
            Children = kids == 0 ? "" : $"Started {kids} process{(kids == 1 ? "" : "es")}"
        };
    }

    private void CopyCommandLine()
    {
        if (Selected is not { HasCommandLine: true } s) return;
        try { Clipboard.SetText(s.CommandLine); }
        catch (Exception ex) { AppLog.Error("copy command line", ex); }
    }
}
