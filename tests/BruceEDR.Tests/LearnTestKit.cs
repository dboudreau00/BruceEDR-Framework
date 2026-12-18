using System.Collections.Concurrent;
using BruceEDR.Education;
using BruceEDR.Gui.Services;
using BruceEDR.Gui.ViewModels;

namespace BruceEDR.Tests;

/// <summary>
/// The progress file for the Learn tests: the real <see cref="ProgressStore"/> in a folder of its own, so what is recorded is what
/// the command line would read back, with a count of each call, the thread each ran on, and a switch that makes the next
/// calls fail the way a full disk does.
/// </summary>
internal sealed class FakeProgress : IEducationProgress, IDisposable
{
    private readonly ProgressStore _store;
    private readonly ConcurrentQueue<int> _threads = new();
    private readonly object _gate = new();
    private int _loads, _reads, _resets;
    private readonly List<LessonResult> _lessons = new();
    private readonly List<ChallengeResult> _challenges = new();
    private readonly List<(ExerciseReport Report, EducationModule? Module)> _reports = new();

    public FakeProgress()
    {
        Folder = Path.Combine(Path.GetTempPath(), "bruce-learn-progress-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(Folder);
        _store = new ProgressStore(Folder, () => new DateTime(2026, 12, 17, 9, 0, 0, DateTimeKind.Utc));
    }

    public string Folder { get; }
    /// <summary>When set, every recording fails with this as its reason and writes nothing.</summary>
    public string? FailWith { get; set; }
    /// <summary>When set, <see cref="Load"/> throws it (a source that fails where it should not).</summary>
    public Exception? LoadThrows { get; set; }
    public string LastError { get; private set; } = "";

    public int Loads => Volatile.Read(ref _loads);
    public int LessonReads => Volatile.Read(ref _reads);
    public int Resets => Volatile.Read(ref _resets);
    public IReadOnlyList<LessonResult> LessonResults { get { lock (_gate) return _lessons.ToList(); } }
    public IReadOnlyList<ChallengeResult> ChallengeResults { get { lock (_gate) return _challenges.ToList(); } }
    public IReadOnlyList<(ExerciseReport Report, EducationModule? Module)> Reports { get { lock (_gate) return _reports.ToList(); } }
    /// <summary>The managed thread each call ran on.</summary>
    public IReadOnlyCollection<int> Threads => _threads.ToArray();

    private bool Fails()
    {
        _threads.Enqueue(Environment.CurrentManagedThreadId);
        if (FailWith is null) { LastError = ""; return false; }
        LastError = FailWith;
        return true;
    }

    public EducationProgress Load()
    {
        _threads.Enqueue(Environment.CurrentManagedThreadId);
        Interlocked.Increment(ref _loads);
        if (LoadThrows is not null) throw LoadThrows;
        return _store.Load();
    }

    public bool RecordLessonRead(string lessonId)
    {
        if (Fails()) return false;
        Interlocked.Increment(ref _reads);
        return Done(_store.RecordLessonRead(lessonId));
    }

    public bool RecordLesson(LessonResult result)
    {
        if (Fails()) return false;
        lock (_gate) _lessons.Add(result);
        return Done(_store.RecordLesson(result));
    }

    public bool RecordChallenge(ChallengeResult result)
    {
        if (Fails()) return false;
        lock (_gate) _challenges.Add(result);
        return Done(_store.RecordChallenge(result));
    }

    public bool RecordReport(ExerciseReport report, EducationModule? module)
    {
        if (Fails()) return false;
        lock (_gate) _reports.Add((report, module));
        return Done(_store.RecordReport(report, module));
    }

    public bool Reset()
    {
        if (Fails()) return false;
        Interlocked.Increment(ref _resets);
        return Done(_store.Reset());
    }

    private bool Done(bool ok)
    {
        LastError = ok ? "" : _store.LastError;
        return ok;
    }

    /// <summary>Records straight into the file, for arranging a state: not counted.</summary>
    public ProgressStore Direct => _store;

    public void Dispose()
    {
        try { Directory.Delete(Folder, recursive: true); } catch { }
    }
}

/// <summary>The shipped lessons, incidents and challenges as the Learn pages load them, read once for all the tests.</summary>
internal static class LearnTestKit
{
    private static readonly Lazy<LearnLibrary> Shipped = new(() =>
    {
        string progress = Path.Combine(Path.GetTempPath(), "bruce-learn-kit-" + Guid.NewGuid().ToString("N"));
        return new LearnSource(progress, null, GuiLearnSourceTests.Shipped()).Load();
    });

    public static LearnLibrary Library => Shipped.Value;

    public static Lesson FirstLesson(EducationModule module) => LessonCatalog.In(module, Library.Lessons)[0];

    /// <summary>The answers that are all right, for a lesson.</summary>
    public static int[] RightAnswers(Lesson lesson) => lesson.Check.Select(q => q.Answer).ToArray();

    /// <summary>A grade for the learner's rule that the fake checker hands back.</summary>
    public static ChallengeGrade Grade(RuleChallenge c, int total, bool passed, DateTime? at = null) => new()
    {
        ChallengeId = c.Id,
        Total = total,
        Passed = passed,
        Parts = new[]
        {
            new ChallengePart("loads", "The rule loads", 15, 15, true, "Your file loaded."),
            new ChallengePart("fires", "It flags the attack", 30, passed ? 30 : 0, passed, passed ? "It flagged the attack." : "No rule of yours flagged the attack process."),
            new ChallengePart("quiet-look-alikes", "It leaves look-alikes alone", 20, 20, true, "No look-alike was flagged."),
            new ChallengePart("quiet-day", "It leaves the benign day alone", 15, 15, true, "The developer day stayed quiet."),
            new ChallengePart("specific", "It is specific", 10, passed ? 10 : 0, passed, "It names the behaviour."),
            new ChallengePart("documented", "It is documented", 5, 5, true, "It has a description and ATT&CK ids."),
            new ChallengePart("score", "Its score is sensible", 5, 5, true, "The score is 40."),
        },
        RuleIds = new[] { "my-rule" },
        AttackPidsFlagged = passed ? c.AttackPids : Array.Empty<int>(),
        AttackPidsMissed = passed ? Array.Empty<int>() : c.AttackPids,
        Result = new ChallengeResult(c.Id, total, passed, at ?? new DateTime(2026, 12, 17, 9, 0, 0, DateTimeKind.Utc)),
    };
}

/// <summary>
/// A thread of its own that runs what it is given one piece at a time and is the synchronization context of what it runs, as the
/// UI thread is: an awaited call returns here, so a test can say which thread did what, and whether this one was ever kept waiting.
/// </summary>
internal sealed class UiThread : IDisposable
{
    private readonly BlockingCollection<Action> _queue = new();
    private readonly Thread _thread;

    public UiThread()
    {
        int id = 0;
        using var ready = new ManualResetEventSlim();
        _thread = new Thread(() =>
        {
            id = Environment.CurrentManagedThreadId;
            SynchronizationContext.SetSynchronizationContext(new Context(this));
            ready.Set();
            foreach (var work in _queue.GetConsumingEnumerable()) work();
        }) { IsBackground = true, Name = "test UI thread" };
        _thread.Start();
        ready.Wait();
        Id = id;
    }

    public int Id { get; }
    public bool IsUiThread => Environment.CurrentManagedThreadId == Id;

    /// <summary>Runs <paramref name="body"/> on this thread; completes when its task does. What it awaits comes back here.</summary>
    public Task Run(Func<Task> body)
    {
        var done = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        _queue.Add(async () =>
        {
            try { await body(); done.SetResult(); }
            catch (Exception ex) { done.SetException(ex); }
        });
        return done.Task;
    }

    /// <summary>True when this thread picks up and runs a piece of work within <paramref name="within"/>: it is not kept waiting.</summary>
    public async Task<bool> RespondsWithinAsync(TimeSpan within)
    {
        var task = Run(() => Task.CompletedTask);
        return await Task.WhenAny(task, Task.Delay(within)) == task;
    }

    public void Dispose()
    {
        _queue.CompleteAdding();
        _thread.Join(TimeSpan.FromSeconds(2));
    }

    private sealed class Context : SynchronizationContext
    {
        private readonly UiThread _ui;
        public Context(UiThread ui) => _ui = ui;
        public override void Post(SendOrPostCallback d, object? state) => _ui._queue.Add(() => d(state));
        public override void Send(SendOrPostCallback d, object? state)
        {
            if (_ui.IsUiThread) { d(state); return; }
            using var done = new ManualResetEventSlim();
            _ui._queue.Add(() => { d(state); done.Set(); });
            done.Wait();
        }
    }
}
