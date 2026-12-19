using System.Collections.ObjectModel;
using System.Text;
using System.Text.RegularExpressions;
using System.Windows.Input;
using BruceEDR.Activity;
using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Telemetry;

namespace BruceEDR.Gui.ViewModels;

/// <summary>An ATT&amp;CK id with its catalogue name, for detail chips.</summary>
public sealed record TechniqueChip(string Id, string Name, string Url);

/// <summary>
/// One reason under "why it flagged": its points and the engine's words, and, when opened, the check's own
/// explanation: why the behaviour is suspicious and what a harmless program doing the same thing looks like.
/// </summary>
public sealed class ReasonRow : ViewModelBase
{
    private static readonly Regex RenderedLine = new(@"^\[([+-]?\d+)\]\s*(.*)$", RegexOptions.CultureInvariant | RegexOptions.Singleline);

    private readonly Action<bool>? _onToggle;
    private bool _isOpen;

    public ReasonDetail Detail { get; }

    public ReasonRow(ReasonDetail detail, bool isOpen = false, Action<bool>? onToggle = null)
    {
        Detail = detail;
        _isOpen = isOpen;
        _onToggle = onToggle;
        ToggleCommand = new RelayCommand(() => IsOpen = !IsOpen);
    }

    /// <summary>A reason that only exists as the rendered "[+45] text" line: no rule id, so nothing to explain.</summary>
    public static ReasonRow FromRendered(string line)
    {
        var m = RenderedLine.Match(line ?? "");
        int points = m.Success && int.TryParse(m.Groups[1].Value, out int p) ? p : 0;
        return new ReasonRow(new ReasonDetail { Points = points, Text = m.Success ? m.Groups[2].Value : line ?? "" });
    }

    public string Points => Detail.PointsText;
    public string Text => Detail.Text;
    /// <summary>Where the points came from: "rule  lolbin-office-parent", "built-in  builtin-unusual-parent", ...</summary>
    public string Origin => Detail.RuleId.Length == 0 ? "" : (Detail.Source.Length == 0 ? Detail.RuleId : Detail.Source + "  " + Detail.RuleId);
    public bool HasExplanation => Detail.HasExplanation;
    public string Description => Detail.Description.Length > 0
        ? Detail.Description
        : "No description is available for this reason: its rule is not loaded.";
    public bool HasFalsePositives => Detail.FalsePositives.Count > 0;
    public string FalsePositives => string.Join(Environment.NewLine, Detail.FalsePositives.Select(f => "- " + f));
    public string ToggleHint => _isOpen ? "Hide why" : "Show why";

    public bool IsOpen
    {
        get => _isOpen;
        set { if (Set(ref _isOpen, value)) { OnPropertyChanged(nameof(ToggleHint)); _onToggle?.Invoke(value); } }
    }

    public ICommand ToggleCommand { get; }
}

/// <summary>One process in the ancestry chain; the last one is the flagged process itself.</summary>
public sealed record LineageStep(string Name, bool IsSubject);

/// <summary>A single process in the threat table. Severity drives the row signal colour.</summary>
public sealed class ThreatRow : ViewModelBase
{
    /// <summary>What a screen reader says for a row of this kind: its content, not the type name.</summary>
    public override string ToString() => $"{Name}, process id {Pid}, {State}, score {Score}";

    public int Pid { get; }
    /// <summary>
    /// Which process this row is about. A pid names a process only while it runs, and Windows gives it to the next
    /// process soon after, so rows are matched and actions are sent by this, never by the pid alone.
    /// </summary>
    public long Generation { get; }
    /// <summary>The process has exited (or was ended): Suspend and End have nothing left to act on.</summary>
    public bool Ended { get; private set; }
    public string Name { get; private set; } = "";
    /// <summary>The score the verdict used: what the engine counted minus what the verdict took off for a trusted publisher's signature, read from the snapshot (<see cref="VerdictDisplay.Score(ProfileSnapshot)"/>).</summary>
    public int Score { get; private set; }
    /// <summary>What the engine counted before any discount. Equal to <see cref="Score"/> unless a trusted publisher signed the program and the discount applied.</summary>
    public int RawScore { get; private set; }
    /// <summary>"85 points of activity, minus 30 because a trusted publisher signed it. The verdict uses 55." (or how part of it, or none, came off) or "".</summary>
    public string ScoreNote { get; private set; } = "";
    public bool HasScoreNote => ScoreNote.Length > 0;
    public int PeakScore { get; private set; }
    public string State { get; private set; } = "";
    /// <summary>Why the state is "Would not contain" (what enforce mode would do instead), or "".</summary>
    public string StateNote { get; private set; } = "";
    public bool HasStateNote => StateNote.Length > 0;
    public string Severity { get; private set; } = "watch";   // neutral | watch | threat | ended
    public bool Trusted { get; private set; }
    /// <summary>Who signed the image ("signed by Mozilla Corporation", "unsigned"), or "" when it was not looked at.</summary>
    public string Signature { get; private set; } = "";
    /// <summary>
    /// Trusted means the signer is on the operator's trusted-publisher list, which is narrower than signed:
    /// "unsigned" used to be shown for every program signed by anyone else.
    /// </summary>
    public string Trust => Trusted ? (Signature.Length > 0 ? Signature + " (trusted)" : "trusted publisher")
                         : Signature.Length > 0 ? Signature : "not checked";
    public string ImagePath { get; private set; } = "";
    public string CommandLine { get; private set; } = "";
    public string IncidentId { get; private set; } = "";
    public string FirstSeen { get; private set; } = "";
    /// <summary>Who started it: "explorer.exe (1044)", or "pid 1044" when the name is not known, or "".</summary>
    public string Parent { get; private set; } = "";
    public bool HasParent => Parent.Length > 0;
    /// <summary>
    /// When the process started, local time ("14:02:11", or "6 Dec 14:02:11" when it was not today); "before monitoring"
    /// for one that was already running when BruceEDR started; "" when the source did not say.
    /// </summary>
    public string Started { get; private set; } = "";
    public bool HasStarted => Started.Length > 0;
    /// <summary>When the process started (or was first seen, for one that ran before monitoring): the vault lists only its files from then on.</summary>
    public DateTime StartUtc { get; private set; }
    public IReadOnlyList<string> Reasons { get; private set; } = Array.Empty<string>();
    public IReadOnlyList<string> StagedArchives { get; private set; } = Array.Empty<string>();
    /// <summary>MITRE ATT&amp;CK technique ids observed for this process.</summary>
    public IReadOnlyList<string> Techniques { get; private set; } = Array.Empty<string>();
    public IReadOnlyList<TechniqueChip> TechniqueChips { get; private set; } = Array.Empty<TechniqueChip>();
    /// <summary>Ancestry rendered oldest-first, e.g. "explorer.exe > cmd.exe > this.exe".</summary>
    public string Ancestry { get; private set; } = "";
    public IReadOnlyList<LineageStep> Lineage { get; private set; } = Array.Empty<LineageStep>();
    public bool HasAncestry => Lineage.Count > 1;
    public bool HasCommandLine => CommandLine.Length > 0;
    public bool HasTechniques => Techniques.Count > 0;
    public bool HasIncident => IncidentId.Length > 0;

    /// <summary>
    /// What the action buttons may do to this row. Release gives back a process BruceEDR holds, so it is only for
    /// a suspended one; an ended process has nothing left to suspend, release or end.
    /// </summary>
    public bool IsSuspended => State == "Suspended";
    public bool IsEnded => State is "Terminated" or "Ended";
    public bool CanRelease => ActionNotice.CanRelease(State);
    public bool CanSuspend => ActionNotice.CanSuspend(State);
    public bool CanEnd => ActionNotice.CanEnd(State);

    /// <summary>The same reasons as <see cref="Reasons"/>, each openable to show the check's own explanation. Kept between refreshes so an opened one stays open.</summary>
    public ObservableCollection<ReasonRow> ReasonRows { get; } = new();

    public ThreatRow(ProfileSnapshot s, int containAt, bool monitorOnly = true, ReasonExplainer? explainer = null)
    {
        Pid = s.Pid;
        Generation = s.Generation;
        Update(s, containAt, monitorOnly, explainer);
    }

    /// <summary>
    /// A process's reason log only grows, so a refresh adds rows for what is new. A shorter log, or a different first
    /// reason, means the pid now belongs to another process, and the rows start again.
    /// </summary>
    private void SyncReasonRows(ProfileSnapshot s, ReasonExplainer? explainer)
    {
        var log = s.ReasonLog;
        if (log.Count == 0)
        {
            if (ReasonRows.Count != s.Reasons.Count || !ReasonRows.Select(r => r.Text).SequenceEqual(s.Reasons.Select(r => ReasonRow.FromRendered(r).Text)))
            {
                ReasonRows.Clear();
                foreach (var line in s.Reasons) ReasonRows.Add(ReasonRow.FromRendered(line));
            }
            return;
        }
        if (log.Count < ReasonRows.Count || (ReasonRows.Count > 0 && ReasonRows[0].Text != log[0].Text))
            ReasonRows.Clear();
        var detail = explainer ?? new ReasonExplainer(null);
        for (int i = ReasonRows.Count; i < log.Count; i++)
            ReasonRows.Add(new ReasonRow(detail.Explain(log[i])));
    }

    /// <param name="monitorOnly">
    /// A verdict whose containment was skipped "would" be contained in monitor mode; in enforce
    /// mode it was flagged and NOT contained (the playbook only logged or blocked the network, or
    /// the guard refused), and the row must say so rather than "Would contain".
    /// </param>
    public void Update(ProfileSnapshot s, int containAt, bool monitorOnly = true, ReasonExplainer? explainer = null)
    {
        Name = s.ProcessName;
        Score = VerdictDisplay.Score(s);
        RawScore = s.Score;
        ScoreNote = VerdictDisplay.ScoreNote(s);
        PeakScore = s.PeakScore;
        Trusted = s.Trusted;
        Signature = s.Signature;
        ImagePath = s.ImagePath;
        CommandLine = s.CommandLine;
        IncidentId = s.IncidentId;
        FirstSeen = s.FirstSeenUtc.ToLocalTime().ToString("HH:mm:ss");
        Parent = s.Ancestry.Count > 0 ? s.Ancestry[0] : s.ParentPid > 0 ? $"pid {s.ParentPid}" : "";
        Started = s.StartSeen ? StartedText(s.StartedUtc) : "before monitoring";
        StartUtc = s.StartSeen ? s.StartedUtc : s.FirstSeenUtc;
        Ended = s.Terminated || s.Exited;
        Reasons = s.Reasons;
        SyncReasonRows(s, explainer);
        StagedArchives = s.StagedArchives;
        if (!Techniques.SequenceEqual(s.Techniques))
        {
            Techniques = s.Techniques;
            TechniqueChips = s.Techniques
                .Select(id => { var t = AttackCatalog.Lookup(id); return new TechniqueChip(t.Id, t.Name, t.Url); })
                .ToArray();
        }
        var chain = s.Ancestry.Reverse().Append($"{s.ProcessName} ({s.Pid})").ToArray();
        string ancestry = s.Ancestry.Count > 0 ? string.Join(" > ", chain) : "";
        if (ancestry != Ancestry)
        {
            Ancestry = ancestry;
            Lineage = chain.Select((n, i) => new LineageStep(n, i == chain.Length - 1)).ToArray();
        }
        State = VerdictDisplay.State(s, monitorOnly);
        StateNote = VerdictDisplay.StateNote(s, monitorOnly);
        Severity = VerdictDisplay.Severity(s, containAt);

        OnPropertyChanged(string.Empty);
    }

    /// <summary>"14:02:11" for today, "6 Dec 14:02:11" for an earlier day, "" when the source gave no start time.</summary>
    private static string StartedText(DateTime startedUtc)
    {
        if (startedUtc.Year < 2000) return "";
        var local = startedUtc.ToLocalTime();
        return local.Date == DateTime.Now.Date ? local.ToString("HH:mm:ss") : local.ToString("d MMM HH:mm:ss");
    }

    /// <summary>True when the search text matches the name, pid, path or state.</summary>
    public bool Matches(string needle)
        => needle.Length == 0
        || Name.Contains(needle, StringComparison.OrdinalIgnoreCase)
        || State.Contains(needle, StringComparison.OrdinalIgnoreCase)
        || ImagePath.Contains(needle, StringComparison.OrdinalIgnoreCase)
        || Pid.ToString().Contains(needle, StringComparison.Ordinal);

    /// <summary>Plain-text incident report for the clipboard (analyst hand-off).</summary>
    public string ToReport()
    {
        var sb = new StringBuilder();
        sb.AppendLine($"BruceEDR incident report, {DateTime.Now:yyyy-MM-dd HH:mm:ss}");
        sb.AppendLine($"process   : {Name} (pid {Pid}, started {Started})");
        if (IncidentId.Length > 0) sb.AppendLine($"incident  : {IncidentId}");
        sb.AppendLine($"state     : {State}   score {Score} (peak {PeakScore})   {Trust}");
        if (HasScoreNote) sb.AppendLine($"score     : {ScoreNote}");
        if (HasStateNote) sb.AppendLine($"note      : {StateNote}");
        sb.AppendLine($"image     : {ImagePath}");
        if (HasCommandLine) sb.AppendLine($"cmdline   : {CommandLine}");
        if (HasAncestry) sb.AppendLine($"ancestry  : {Ancestry}");
        if (HasTechniques) sb.AppendLine($"techniques: {string.Join(", ", Techniques)}");
        if (Reasons.Count > 0)
        {
            sb.AppendLine("why it flagged:");
            foreach (var r in Reasons) sb.AppendLine("  - " + r);
        }
        if (StagedArchives.Count > 0)
        {
            sb.AppendLine("staged archives:");
            foreach (var a in StagedArchives) sb.AppendLine("  - " + a);
        }
        return sb.ToString();
    }
}

/// <summary>A line in the live event feed. Keeps the raw event for export and copy.</summary>
public sealed class EventRow
{
    public BruceEvent Raw { get; }
    public string Time { get; }
    public string Level { get; }       // QUARANTINE | WARN | ACTION | ERROR | INFO
    public string LevelLabel { get; }
    public string Category { get; }
    public string Text { get; }

    /// <summary>What a screen reader says for the row: its time, level, process and the line, not the type name.</summary>
    public override string ToString() => $"{Time}, {LevelLabel}, {(Process.Length > 0 ? Process + ", " : "")}{Text}";

    public bool HasProcess { get; }
    public string Process { get; }
    public int Pid { get; }
    /// <summary>The pid this row can be followed to: its own, or the one an action line starts with. 0 when it is about no process.</summary>
    public int LinkedPid { get; }
    public bool HasLink => LinkedPid > 0;
    /// <summary>The pid as the row shows it: just the number beside a process name, "pid 4816" when the line gave no name.</summary>
    public string PidText => (Process.Length > 0 ? "" : "pid ") + LinkedPid.ToString(System.Globalization.CultureInfo.InvariantCulture);
    /// <summary>Why the row is there: the reason that added the most points (the newest one for an update), else the signal kind or the message.</summary>
    public string Detail { get; }
    /// <summary>The score the verdict used: the event's counted score minus what the verdict took off for a trusted publisher's signature, as the event records it (<see cref="VerdictDisplay.EventScore(int, int?, IReadOnlyList{string}?)"/>).</summary>
    public int Score { get; }
    /// <summary>A trusted program whose discount brings it to 0 still scored: the number stays on the row.</summary>
    public bool HasScore => Raw.Score > 0;
    /// <summary>"Would contain" or "Would not contain" on the line the engine writes in monitor mode after a contain verdict; "" otherwise.</summary>
    public string StateWord { get; }

    /// <summary>The line names its program by the full path, so Allow can name exactly that file.</summary>
    public bool CanAllow => HasProcess && System.IO.Path.IsPathFullyQualified(Raw.Image ?? "");
    /// <summary>The tooltip of the Allow item on this line: what it does, or why it is off.</summary>
    public string AllowHint => HasProcess
        ? ProgramAllow.Hint(true, false, Raw.Image ?? "", Process)
        : "This line is about BruceEDR itself, not about a program.";

    private readonly DateTime _arrivedUtc = DateTime.UtcNow;
    /// <summary>True for a couple of seconds after arrival, so only new rows flash, not a re-filtered list.</summary>
    public bool IsFresh => DateTime.UtcNow - _arrivedUtc < TimeSpan.FromSeconds(2);

    /// <summary>Everything worth grepping, so the search box finds rules/techniques too.</summary>
    public string SearchText { get; }

    /// <summary>Hover detail: category plus the rule/technique context the row elides.</summary>
    public string Tooltip { get; }

    public EventRow(BruceEvent e)
    {
        Raw = e;
        Time = e.TimeUtc.ToLocalTime().ToString("HH:mm:ss");
        Level = e.Level;
        LevelLabel = EventLabels.Level(e.Level, e.Trigger);
        Category = e.Category;
        HasProcess = e.Pid > 0;
        Pid = e.Pid;
        Process = e.Process;
        LinkedPid = EventReason.PidOf(e.Pid, e.Message);
        // The raw signal kind ("FileCreate (incident update)") says what the engine looked at, not why it scored. The row leads with the reason.
        string signal = HasProcess && !string.IsNullOrEmpty(e.Trigger) ? e.Trigger : e.Message;
        string why = HasProcess ? EventReason.Top(e.Reasons, e.Trigger.EndsWith(EventLabels.IncidentUpdateSuffix, StringComparison.Ordinal)) : "";
        // In monitor mode the engine says what enforce mode would run. The row leads with the word every other screen uses for
        // that verdict, so "would run 'x' -> Log" does not read as a containment that would happen.
        StateWord = VerdictDisplay.MonitorActionWord(e.Message);
        Detail = why.Length > 0 ? why : StateWord.Length > 0 ? StateWord + ": " + signal : signal;
        Score = VerdictDisplay.EventScore(e.Score, e.TrustDiscount, e.Reasons);
        string scoreNote = VerdictDisplay.EventScoreNote(e.Score, e.TrustDiscount, e.Reasons);
        Text = HasProcess
            ? $"pid {e.Pid} {e.Process}: {signal}" + (e.Score > 0 ? $"  (score {Score})" : "")
            : e.Message;

        SearchText = string.Join(' ',
            Text, why, StateWord, e.Category, e.Image,
            string.Join(' ', e.Techniques), string.Join(' ', e.RuleIds));

        var sb = new StringBuilder();
        if (why.Length > 0 && signal.Length > 0) sb.Append("Signal: ").Append(signal).Append('\n');
        sb.Append(e.Category);
        if (e.Techniques.Count > 0) sb.Append("  ·  ").Append(string.Join(", ", e.Techniques));
        if (e.RuleIds.Count > 0) sb.Append("  ·  rules: ").Append(string.Join(", ", e.RuleIds));
        if (HasProcess && !string.IsNullOrEmpty(e.Trigger) && e.Message != e.Trigger) sb.Append('\n').Append(e.Message);
        if (!string.IsNullOrEmpty(e.Image)) sb.Append('\n').Append(e.Image);
        if (scoreNote.Length > 0) sb.Append("\nScore: ").Append(scoreNote);
        if (HasLink) sb.Append("\nClick the process to open it on the Dashboard.");
        Tooltip = sb.ToString();
    }

    /// <summary>One clipboard-ready line.</summary>
    public string ToClipboardLine()
        => $"{Raw.TimeUtc.ToLocalTime():yyyy-MM-dd HH:mm:ss zzz} [{Level}] {Category} {Text}";
}
