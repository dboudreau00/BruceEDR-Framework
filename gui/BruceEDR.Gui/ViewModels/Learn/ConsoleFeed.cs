using System.Collections.ObjectModel;
using System.Collections.Specialized;
using System.ComponentModel;
using System.Globalization;
using System.Text;
using System.Windows.Input;
using BruceEDR.Education;

namespace BruceEDR.Gui.ViewModels;

// Everything under ViewModels/Learn is plain C# with no WPF types, like ViewModels/ScoutEditor and ViewModels/Status: the
// test project compiles these files itself (see BruceEDR.Tests.csproj) and runs the Lab, the Exercises and the console
// window's buffer against fakes and a manual clock. Windows, dialogs, the clipboard and timers live in Views/.

/// <summary>One line of the console window, laid out in columns.</summary>
public sealed class ConsoleLine
{
    /// <summary>Exercise or replay clock, as <c>+hh:mm:ss.f</c>.</summary>
    public string Time { get; init; } = "";
    /// <summary><c>#03</c> for an exercise incident; empty for a Lab replay and for lines about the whole run.</summary>
    public string Incident { get; init; } = "";
    /// <summary><c>name[pid]</c>, or empty.</summary>
    public string Process { get; init; } = "";
    /// <summary>The signal kind (ProcessStart, FileCreate...), <c>verdict</c>, <c>you</c> for the learner, or empty.</summary>
    public string Kind { get; init; } = "";
    public string Event { get; init; } = "";
    /// <summary>Rules that scored on this line, as <c>id +points</c>.</summary>
    public string Rules { get; init; } = "";
    /// <summary><c>+30 = 75</c> when the score moved or a verdict was raised; empty otherwise.</summary>
    public string Score { get; init; } = "";
    /// <summary>WARN, QUARANTINE, or empty.</summary>
    public string Verdict { get; init; } = "";
    /// <summary>
    /// The colour of the line: <c>plain</c>, <c>rule</c> (a rule scored), <c>warn</c>, <c>threat</c> (contain verdict),
    /// <c>learner</c>, <c>safe</c> (an attack stopped) or <c>info</c> (the run itself).
    /// </summary>
    public string Tone { get; init; } = "plain";
    /// <summary>The whole line as the console prints it; what Copy puts on the clipboard.</summary>
    public string Text { get; init; } = "";
    /// <summary>What a screen reader announces for the row: the printed line.</summary>
    public string AutomationName => Text;

    public static ConsoleLine From(ExerciseStreamLine l)
    {
        string verdict = l.Verdict;
        string tone = l.Kind switch
        {
            StreamLineKind.Exercise or StreamLineKind.Incident => "info",
            StreamLineKind.Learner => "learner",
            StreamLineKind.Prevented => "safe",
            _ => verdict.Equals("QUARANTINE", StringComparison.OrdinalIgnoreCase) ? "threat"
               : verdict.Length > 0 ? "warn"
               : l.Rules.Count > 0 ? "rule"
               : "plain"
        };
        bool process = l.Kind is StreamLineKind.Signal or StreamLineKind.Verdict;
        return new ConsoleLine
        {
            Time = ExerciseStreamFormat.Clock(l.At),
            Incident = l.Incident > 0 ? "#" + l.Incident.ToString("00", CultureInfo.InvariantCulture) : "",
            Process = process ? (l.Process.Length > 0 ? l.Process : "pid") + "[" + l.Pid.ToString(CultureInfo.InvariantCulture) + "]" : "",
            Kind = l.Kind switch
            {
                StreamLineKind.Signal => l.SignalKind,
                StreamLineKind.Verdict => "verdict",
                StreamLineKind.Learner => "you",
                _ => ""
            },
            Event = l.Event,
            Rules = string.Join(", ", l.Rules),
            Score = process && (l.ScoreDelta != 0 || verdict.Length > 0)
                ? l.ScoreDelta.ToString("+0;-0;0", CultureInfo.InvariantCulture) + " = " + l.Score.ToString(CultureInfo.InvariantCulture)
                : "",
            Verdict = verdict,
            Tone = tone,
            Text = l.Text,
        };
    }

    /// <summary>A line the console itself adds (a run started, lines were dropped to keep up).</summary>
    public static ConsoleLine Note(string text) => new() { Event = text, Tone = "info", Text = "-- " + text };
}

/// <summary>
/// An observable list that takes a batch of items with one Reset notification, so a list control redraws once per batch
/// and not once per line. The console window adds hundreds of lines a second during a fast replay.
/// </summary>
public sealed class BatchCollection<T> : ObservableCollection<T>
{
    /// <summary>Adds <paramref name="items"/> and keeps at most <paramref name="capacity"/>, dropping the oldest. Returns how many were dropped.</summary>
    public int AddBatch(IReadOnlyList<T> items, int capacity)
    {
        if (items.Count == 0) return 0;
        CheckReentrancy();
        foreach (var item in items) Items.Add(item);
        int drop = Math.Max(0, Items.Count - capacity);
        if (drop > 0 && Items is List<T> list) list.RemoveRange(0, drop);
        else for (int i = 0; i < drop; i++) Items.RemoveAt(0);
        OnPropertyChanged(new PropertyChangedEventArgs(nameof(Count)));
        OnPropertyChanged(new PropertyChangedEventArgs("Item[]"));
        OnCollectionChanged(new NotifyCollectionChangedEventArgs(NotifyCollectionChangedAction.Reset));
        return drop;
    }
}

/// <summary>
/// The console window's buffer: a live, bounded feed of stream lines. Lines are posted from any thread (the exercise
/// player, the Lab's replay) into a waiting queue; the window's timer calls <see cref="Flush"/> on the UI thread a few
/// times a second, which moves them to <see cref="Lines"/> in one batch. Both the queue and the list are bounded, so a
/// fast replay can never grow memory or freeze the window: the oldest lines go, and the status line says how many.
/// </summary>
public sealed class ConsoleFeed : ScoutObservable
{
    /// <summary>Lines the window keeps, and lines that may wait while it is paused or closed.</summary>
    public const int DefaultCapacity = 5000;

    private readonly object _gate = new();
    private readonly Queue<ConsoleLine> _waiting = new();
    private readonly int _capacity;
    private long _droppedWaiting;
    private long _droppedShown;

    public ConsoleFeed(string title, int capacity = DefaultCapacity)
    {
        Title = title;
        _capacity = Math.Max(10, capacity);
        PauseCommand = new ScoutCommand(() => Paused = !Paused);
        ClearCommand = new ScoutCommand(Clear);
        FollowCommand = new ScoutCommand(() => Follow = !Follow);
        UpdateStatus();
    }

    /// <summary>What the window is showing, for its title bar: "Exercise" or "Detection lab".</summary>
    public string Title { get; }

    public int Capacity => _capacity;

    /// <summary>What the window shows, oldest first.</summary>
    public BatchCollection<ConsoleLine> Lines { get; } = new();

    public ICommand PauseCommand { get; }
    public ICommand ClearCommand { get; }
    public ICommand FollowCommand { get; }

    /// <summary>Raised on the UI thread after <see cref="Flush"/> added lines; the window scrolls to the end when <see cref="Follow"/> is on.</summary>
    public event EventHandler? LinesAdded;

    private bool _paused;
    /// <summary>While paused the window stands still; new lines wait (up to the capacity) and show on resume.</summary>
    public bool Paused
    {
        get => _paused;
        set { if (Set(ref _paused, value)) { OnPropertyChanged(nameof(PauseLabel)); UpdateStatus(); } }
    }

    public string PauseLabel => _paused ? "Resume" : "Pause";

    private bool _follow = true;
    /// <summary>Keep the newest line in view. Off, the window stays where you scrolled to.</summary>
    public bool Follow { get => _follow; set => Set(ref _follow, value); }

    private string _status = "";
    public string Status { get => _status; private set => Set(ref _status, value); }

    /// <summary>How many lines are waiting to be shown.</summary>
    public int Waiting { get { lock (_gate) return _waiting.Count; } }

    /// <summary>Queues one stream line. Safe from any thread; never blocks for long and never grows past the capacity.</summary>
    public void Post(ExerciseStreamLine line) => Post(ConsoleLine.From(line));

    public void Post(ConsoleLine line)
    {
        lock (_gate)
        {
            _waiting.Enqueue(line);
            // One place is kept for the line that says how many were skipped, so a full batch never pushes that line out.
            while (_waiting.Count > _capacity - 1)
            {
                _waiting.Dequeue();
                _droppedWaiting++;
            }
        }
    }

    /// <summary>
    /// Moves waiting lines into <see cref="Lines"/> in one batch. Call on the UI thread. Does nothing while paused.
    /// Returns how many lines were added.
    /// </summary>
    public int Flush()
    {
        if (_paused) { UpdateStatus(); return 0; }
        List<ConsoleLine> batch;
        long dropped;
        lock (_gate)
        {
            if (_waiting.Count == 0 && _droppedWaiting == 0) return 0;
            batch = new List<ConsoleLine>(_waiting.Count + 1);
            dropped = _droppedWaiting;
            _droppedWaiting = 0;
            if (dropped > 0)
                batch.Add(ConsoleLine.Note($"{dropped.ToString("N0", CultureInfo.InvariantCulture)} line(s) were skipped here to keep up. " +
                                           "The run itself skipped nothing; the results on the page count every event."));
            while (_waiting.Count > 0) batch.Add(_waiting.Dequeue());
        }
        _droppedShown += Lines.AddBatch(batch, _capacity);
        UpdateStatus();
        LinesAdded?.Invoke(this, EventArgs.Empty);
        return batch.Count;
    }

    /// <summary>Empties the window and what is waiting.</summary>
    public void Clear()
    {
        lock (_gate)
        {
            _waiting.Clear();
            _droppedWaiting = 0;
        }
        _droppedShown = 0;
        Lines.Clear();
        UpdateStatus();
    }

    /// <summary>A new run starts: the window is cleared and says so.</summary>
    public void Restart(string note)
    {
        Clear();
        Post(ConsoleLine.Note(note));
    }

    /// <summary>Every line in the window, as the console prints them, for the clipboard.</summary>
    public string CopyText()
    {
        var sb = new StringBuilder();
        foreach (var l in Lines) sb.AppendLine(l.Text);
        return sb.ToString();
    }

    private void UpdateStatus()
    {
        int waiting = Waiting;
        string shown = $"{Lines.Count.ToString("N0", CultureInfo.InvariantCulture)} line(s)";
        string older = _droppedShown > 0
            ? $"; the oldest {_droppedShown.ToString("N0", CultureInfo.InvariantCulture)} scrolled out (the window keeps {_capacity.ToString("N0", CultureInfo.InvariantCulture)})"
            : "";
        Status = _paused
            ? $"Paused: {shown} shown, {waiting.ToString("N0", CultureInfo.InvariantCulture)} new line(s) waiting. Press Resume to see them."
            : shown + older + ".";
    }
}
