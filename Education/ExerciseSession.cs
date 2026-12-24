using System.Globalization;
using BruceEDR.Detection;
using BruceEDR.Replay;

namespace BruceEDR.Education;

/// <summary>Where an exercise is.</summary>
public enum ExerciseState { NotStarted, Running, Finished }

/// <summary>Where one incident is, as the learner sees it.</summary>
public enum IncidentStatus
{
    /// <summary>Not begun yet.</summary>
    Scheduled,
    /// <summary>Playing, with no alert and no action from the learner yet.</summary>
    Quiet,
    /// <summary>The engine raised an alert nobody has acknowledged.</summary>
    Alerted,
    Acknowledged,
    Triaged,
    /// <summary>Contained: for an attack, the right containment; for the false-positive control, any containment.</summary>
    Contained,
    /// <summary>Recovery started after containment.</summary>
    Recovered,
    /// <summary>The learner closed it as a false positive.</summary>
    MarkedFalsePositive
}

/// <summary>What a learner can do to an incident.</summary>
public enum LearnerActionKind { Acknowledge, Triage, Contain, Recover, MarkFalsePositive }

/// <summary>One thing the learner did, stamped on the exercise clock, and what the exercise made of it.</summary>
public sealed record LearnerAction
{
    public required TimeSpan At { get; init; }
    public required int Incident { get; init; }
    public required LearnerActionKind Kind { get; init; }
    public ContainmentAction? Containment { get; init; }
    public int? Pid { get; init; }
    /// <summary>False when the action was refused (the incident had not started, it was already contained...).</summary>
    public bool Accepted { get; init; }
    /// <summary>For a containment: whether it was one the scenario accepts. Null for the other actions.</summary>
    public bool? Correct { get; init; }
    public string Message { get; init; } = "";
}

/// <summary>The outcome of a learner action, for the console or the GUI to show.</summary>
public sealed record ExerciseActionResult(bool Ok, string Message);

/// <summary>One scenario step as the exercise played it, or as it would have happened had it not been prevented.</summary>
public sealed record PlayedStep(TimeSpan At, TraceStep Step, StepOutcome? Outcome, bool Prevented);

/// <summary>Everything about one incident at one moment: the schedule, the alerts, the learner's actions and what happened.</summary>
public sealed record IncidentProgress
{
    public required ExerciseIncident Incident { get; init; }
    public int Number => Incident.Number;
    /// <summary>
    /// The incident's title names the attack. A GUI that wants the learner to work blind shows the number until the
    /// incident is closed; the console shows only the number while the exercise runs.
    /// </summary>
    public string Title => Incident.Info.Title;
    public required IncidentStatus Status { get; init; }
    /// <summary>Exercise clock at the scenario's offset 0.</summary>
    public required TimeSpan StartsAt { get; init; }
    /// <summary>Exercise clock at the first attack step.</summary>
    public required TimeSpan AttackStartsAt { get; init; }
    /// <summary>Exercise clock at the scenario's last step.</summary>
    public required TimeSpan EndsAt { get; init; }
    public bool Begun { get; init; }
    public TimeSpan? FirstAlertAt { get; init; }
    public ExerciseVerdict? FirstAlert { get; init; }
    public TimeSpan? AcknowledgedAt { get; init; }
    public TimeSpan? TriagedAt { get; init; }
    /// <summary>The first right containment (any containment for the false-positive control).</summary>
    public TimeSpan? ContainedAt { get; init; }
    public ContainmentAction? ContainedWith { get; init; }
    public int? ContainedPid { get; init; }
    /// <summary>For an attack: whether the first containment chosen was right. Null when none was chosen.</summary>
    public bool? FirstContainmentRight { get; init; }
    public int WrongContainments { get; init; }
    public TimeSpan? RecoveryStartedAt { get; init; }
    public TimeSpan? MarkedFalsePositiveAt { get; init; }
    public IReadOnlyList<LearnerAction> Actions { get; init; } = Array.Empty<LearnerAction>();
    public IReadOnlyList<PlayedStep> Steps { get; init; } = Array.Empty<PlayedStep>();
    /// <summary>Whether the step that destroys data happened (it did not if the attack was contained first).</summary>
    public bool DamageDone { get; init; }
    /// <summary>Whether the step after which data left the machine happened.</summary>
    public bool DataExposed { get; init; }
}

/// <summary>Timing of a set.</summary>
public sealed record ExerciseOptions
{
    /// <summary>Quiet time between one incident's last step and the next incident's start.</summary>
    public TimeSpan GapBetweenIncidents { get; init; } = TimeSpan.FromSeconds(30);
    /// <summary>How long the learner has after the last incident's last step before the exercise ends by itself.</summary>
    public TimeSpan ResponseWindow { get; init; } = TimeSpan.FromMinutes(10);
}

/// <summary>
/// A timed exercise: the incidents play one after another on the exercise clock through the real detection engine,
/// and the learner acknowledges, triages, contains, recovers or marks false positives while they run.
/// </summary>
/// <remarks>
/// The session has no timer of its own: time moves only when <see cref="AdvanceTo"/> is called, by
/// <see cref="ExercisePlayer"/> from a real clock at the chosen speed, or by a test or a scripted learner directly.
/// That is what makes it deterministic. Nothing here touches this PC: the engine is the replay engine, the pids are
/// fiction, and a containment is a choice compared with the scenario's answers, never an action on a process.
/// Thread-safe: a GUI may call the learner actions from its own thread while a player advances the clock.
/// Events are raised outside the lock, in order, on the thread that caused them.
/// </remarks>
public sealed class ExerciseSession
{
    private readonly object _gate = new();
    private readonly Track[] _tracks;
    private readonly List<ExerciseStreamLine> _lines = new();
    private TimeSpan _elapsed = TimeSpan.Zero;
    private ExerciseState _state = ExerciseState.NotStarted;

    /// <summary>A line was added to the stream. Raised in stream order.</summary>
    public event EventHandler<ExerciseStreamLine>? LineAdded;

    /// <summary>The clock moved, an incident changed or the exercise started or ended.</summary>
    public event EventHandler? StateChanged;

    public string SetName { get; }
    public bool FullSet { get; }

    /// <summary>The module this exercise plays when it is a module exercise; null for the starter set or a single incident.</summary>
    public EducationModule? Module { get; }
    public ExerciseOptions Options { get; }
    public IReadOnlyList<ExerciseIncident> Incidents { get; }

    /// <summary>Exercise clock at which the exercise ends by itself.</summary>
    public TimeSpan ScheduledEnd { get; }

    /// <param name="incidents">The incidents to play, in order.</param>
    /// <param name="rules">The rule packs the engine loads; the shipped packs for a real exercise.</param>
    /// <param name="fullSet">True when this is the whole starter set or a whole module, which is what earns a certificate.</param>
    /// <param name="module">The module being played in full, or null.</param>
    public ExerciseSession(IReadOnlyList<ExerciseIncident> incidents, RuleSet? rules, string setName, bool fullSet, ExerciseOptions? options = null, EducationModule? module = null)
    {
        ArgumentNullException.ThrowIfNull(incidents);
        if (incidents.Count == 0) throw new ArgumentException("an exercise needs at least one incident", nameof(incidents));
        Options = options ?? new ExerciseOptions();
        Incidents = incidents.ToList();
        SetName = setName;
        FullSet = fullSet;
        Module = module;
        _tracks = new Track[Incidents.Count];
        var at = TimeSpan.Zero;
        for (int i = 0; i < Incidents.Count; i++)
        {
            var inc = Incidents[i];
            _tracks[i] = new Track(inc, at, new IncidentEngine(inc.Scenario, rules));
            at += inc.Scenario.Duration + Options.GapBetweenIncidents;
        }
        ScheduledEnd = _tracks[^1].EndsAt + Options.ResponseWindow;
    }

    /// <summary>
    /// The exercise of one module: its incidents in order, graded as one set, named "BruceEDR &lt;Module&gt; module" in the
    /// report and on the certificate. <paramref name="catalog"/> is every loaded incident; the module's are picked from it.
    /// </summary>
    /// <exception cref="ArgumentException">The catalog has no incident in the module.</exception>
    public static ExerciseSession ForModule(EducationModule module, IReadOnlyList<ExerciseIncident> catalog, RuleSet? rules, ExerciseOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(module);
        ArgumentNullException.ThrowIfNull(catalog);
        var mine = Modules.IncidentsOf(module, catalog);
        if (mine.Count == 0) throw new ArgumentException($"there is no incident in the {module.Name} module", nameof(catalog));
        return new ExerciseSession(mine, rules, module.SetName, fullSet: true, options, module);
    }

    /// <summary>The exercise of the starter set (incidents 1 to 10), which earns the starter set's certificate.</summary>
    /// <exception cref="ArgumentException">The catalog has no starter incident.</exception>
    public static ExerciseSession ForStarterSet(IReadOnlyList<ExerciseIncident> catalog, RuleSet? rules, ExerciseOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(catalog);
        var starter = ExerciseCatalog.StarterSet(catalog);
        if (starter.Count == 0) throw new ArgumentException("there is no starter incident in the catalog", nameof(catalog));
        return new ExerciseSession(starter, rules, ExerciseCatalog.StarterSetName, fullSet: true, options);
    }

    public ExerciseState State { get { lock (_gate) return _state; } }

    /// <summary>The exercise clock: time since the exercise started.</summary>
    public TimeSpan Elapsed { get { lock (_gate) return _elapsed; } }

    /// <summary>The stream so far.</summary>
    public IReadOnlyList<ExerciseStreamLine> Lines { get { lock (_gate) return _lines.ToList(); } }

    /// <summary>When the next scenario step plays, or null when every step has played.</summary>
    public TimeSpan? NextStepAt
    {
        get
        {
            lock (_gate)
                foreach (var t in _tracks)
                    if (t.Next < t.Incident.Scenario.Events.Count && !t.Stopped) return t.StartsAt + t.Incident.Scenario.Events[t.Next].At;
            return null;
        }
    }

    /// <summary>Every incident as it stands now.</summary>
    public IReadOnlyList<IncidentProgress> Progress() { lock (_gate) return _tracks.Select(t => t.Snapshot()).ToList(); }

    /// <summary>One incident as it stands now.</summary>
    public IncidentProgress Progress(int number)
    {
        lock (_gate) return (Find(number) ?? throw new ArgumentOutOfRangeException(nameof(number))).Snapshot();
    }

    public void Start()
    {
        var emitted = new List<ExerciseStreamLine>();
        lock (_gate)
        {
            if (_state != ExerciseState.NotStarted) return;
            _state = ExerciseState.Running;
            emitted.Add(Emit(new ExerciseStreamLine
            {
                At = _elapsed, Kind = StreamLineKind.Exercise,
                Event = $"exercise starts: {SetName}, {_tracks.Length} incident(s); it ends at {ExerciseStreamFormat.Clock(ScheduledEnd)} " +
                        "or as soon as every incident is closed"
            }));
            PlayUntil(_elapsed, emitted);
        }
        Raise(emitted);
    }

    /// <summary>Moves the exercise clock forward by <paramref name="by"/>.</summary>
    public void Advance(TimeSpan by)
    {
        if (by < TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(by), "the exercise clock only moves forward");
        AdvanceTo(Elapsed + by);
    }

    /// <summary>
    /// Moves the exercise clock to <paramref name="elapsed"/>, playing every step due by then. A time in the past is
    /// ignored: the clock never runs backwards. Past the scheduled end, the exercise finishes there.
    /// </summary>
    public void AdvanceTo(TimeSpan elapsed)
    {
        var emitted = new List<ExerciseStreamLine>();
        lock (_gate)
        {
            if (_state == ExerciseState.NotStarted) throw new InvalidOperationException("start the exercise first");
            if (_state == ExerciseState.Finished || elapsed <= _elapsed) return;
            var target = elapsed > ScheduledEnd ? ScheduledEnd : elapsed;
            PlayUntil(target, emitted);
            _elapsed = target;
            if (_elapsed >= ScheduledEnd) End("the time is up", emitted);
            else if (_tracks.All(t => t.StepsDone && t.Closed)) End("every incident is closed", emitted);
        }
        Raise(emitted);
    }

    /// <summary>
    /// Ends the exercise now. The attacks do not stop because the learner left: every step not yet played and not
    /// prevented plays first, so the report shows what an unattended incident would have done.
    /// </summary>
    public void Finish()
    {
        var emitted = new List<ExerciseStreamLine>();
        lock (_gate)
        {
            if (_state != ExerciseState.Running) return;
            var last = _tracks.Max(t => t.EndsAt);
            if (last > _elapsed)
            {
                PlayUntil(last, emitted);
                _elapsed = last;
            }
            End("you finished the exercise", emitted);
        }
        Raise(emitted);
    }

    // ------------------------------------------------------------------ learner actions

    /// <summary>"I have seen this alert and I am on it."</summary>
    public ExerciseActionResult Acknowledge(int incident) => Act(incident, LearnerActionKind.Acknowledge, null, null);

    /// <summary>"I have looked at what happened and decided what it is."</summary>
    public ExerciseActionResult Triage(int incident) => Act(incident, LearnerActionKind.Triage, null, null);

    /// <summary>Contain the incident. <paramref name="pid"/> is needed for the actions that target one process.</summary>
    public ExerciseActionResult Contain(int incident, ContainmentAction action, int? pid = null) => Act(incident, LearnerActionKind.Contain, action, pid);

    /// <summary>Start bringing the machine back into service. Needs a containment first.</summary>
    public ExerciseActionResult Recover(int incident) => Act(incident, LearnerActionKind.Recover, null, null);

    /// <summary>Close the incident as a false positive: not an attack.</summary>
    public ExerciseActionResult MarkFalsePositive(int incident) => Act(incident, LearnerActionKind.MarkFalsePositive, null, null);

    private ExerciseActionResult Act(int number, LearnerActionKind kind, ContainmentAction? action, int? pid)
    {
        var emitted = new List<ExerciseStreamLine>();
        ExerciseActionResult result;
        lock (_gate)
        {
            result = ActLocked(number, kind, action, pid, emitted);
            if (_state == ExerciseState.Running && _tracks.All(t => t.StepsDone && t.Closed))
                End("every incident is closed", emitted);
        }
        Raise(emitted);
        return result;
    }

    private ExerciseActionResult ActLocked(int number, LearnerActionKind kind, ContainmentAction? action, int? pid, List<ExerciseStreamLine> emitted)
    {
        var t = Find(number);
        string verb = Verb(kind, action, pid);
        if (_state != ExerciseState.Running)
            return new ExerciseActionResult(false, _state == ExerciseState.NotStarted ? "The exercise has not started." : "The exercise is over; nothing more can be done.");
        if (t is null)
            return new ExerciseActionResult(false, $"There is no incident {number} in this exercise.");

        ExerciseActionResult Refuse(string why)
        {
            t.Actions.Add(new LearnerAction { At = _elapsed, Incident = number, Kind = kind, Containment = action, Pid = pid, Accepted = false, Message = why });
            emitted.Add(Emit(new ExerciseStreamLine { At = _elapsed, Kind = StreamLineKind.Learner, Incident = number, Event = $"{verb}: refused. {why}" }));
            return new ExerciseActionResult(false, why);
        }

        if (!t.Begun) return Refuse($"Incident {number} has not started yet.");

        bool? correct = null;
        string message;
        switch (kind)
        {
            case LearnerActionKind.Acknowledge:
                if (t.AckAt is not null) return Refuse("It is already acknowledged.");
                message = "acknowledged";
                break;
            case LearnerActionKind.Triage:
                if (t.TriageAt is not null) return Refuse("It is already triaged.");
                t.TriageAt = _elapsed;
                message = "triaged";
                break;
            case LearnerActionKind.MarkFalsePositive:
                if (t.FalsePositiveAt is not null) return Refuse("It is already marked as a false positive.");
                if (t.ContainedAt is not null && !t.Incident.Info.FalsePositive) return Refuse("You contained it as an attack; it cannot also be a false positive.");
                t.FalsePositiveAt = _elapsed;
                message = "marked as a false positive";
                break;
            case LearnerActionKind.Contain:
                if (action is not { } a) return Refuse("Say how to contain it.");
                // Before the first step there is nothing to read, so a choice made then would be a guess graded as a zero-second response.
                // Asked of a harmless incident too, or the refusal would tell the two apart.
                if (_elapsed < t.AttackStartsAt) return Refuse("Nothing to contain has happened in this incident yet: read the console first.");
                if (ExerciseCatalog.NeedsPid(a) && pid is null) return Refuse($"{a} needs the pid of the process.");
                if (t.ContainedAt is not null && !t.Incident.Info.FalsePositive) return Refuse("It is already contained.");
                if (t.Incident.Info.FalsePositive)
                {
                    correct = false;
                    t.ContainedAt ??= _elapsed;
                    t.ContainedWith ??= a;
                    t.ContainedPid ??= pid;
                    message = $"contained with {Describe(a, pid)}";
                    break;
                }
                correct = t.Incident.Info.Accept.Any(x => x.Action == a && (x.Pid is null || x.Pid == pid));
                t.FirstRight ??= correct;
                if (correct == true)
                {
                    t.ContainedAt = _elapsed;
                    t.ContainedWith = a;
                    t.ContainedPid = pid;
                    message = $"contained with {Describe(a, pid)}";
                }
                else
                {
                    t.Wrong++;
                    message = $"tried {Describe(a, pid)}";
                }
                break;
            case LearnerActionKind.Recover:
                if (t.RecoveryAt is not null) return Refuse("Recovery has already started.");
                if (t.ContainedAt is null) return Refuse("Contain it first: recovering a machine the attacker still controls hands it back to them.");
                t.RecoveryAt = _elapsed;
                message = "started recovery";
                break;
            default:
                return Refuse("Unknown action.");
        }

        // Any action means the learner has seen the incident: the first one acknowledges it if nothing did before.
        t.AckAt ??= _elapsed;
        t.Actions.Add(new LearnerAction { At = _elapsed, Incident = number, Kind = kind, Containment = action, Pid = pid, Accepted = true, Correct = correct, Message = message });

        string note = kind == LearnerActionKind.Contain && !t.Incident.Info.FalsePositive
            ? (correct == true ? " (the attack is stopped)" : " (the attack goes on)")
            : "";
        emitted.Add(Emit(new ExerciseStreamLine { At = _elapsed, Kind = StreamLineKind.Learner, Incident = number, Pid = pid ?? 0, Event = $"incident {number} {message}{note}" }));

        if (kind == LearnerActionKind.Contain && correct == true) Prevent(t, emitted);
        return new ExerciseActionResult(true, $"Incident {number} {message}{note}.");
    }

    // ------------------------------------------------------------------ playing

    private void PlayUntil(TimeSpan target, List<ExerciseStreamLine> emitted)
    {
        // Incidents run one after another and never overlap, so playing them in order plays every step in time order.
        foreach (var t in _tracks)
        {
            var events = t.Incident.Scenario.Events;
            while (t.Next < events.Count && !t.Stopped)
            {
                var step = events[t.Next];
                var at = t.StartsAt + step.At;
                if (at > target) break;
                if (!t.Begun)
                {
                    t.Begun = true;
                    emitted.Add(Emit(new ExerciseStreamLine { At = t.StartsAt, Kind = StreamLineKind.Incident, Incident = t.Number, Event = $"incident {t.Number} begins" }));
                }
                var outcome = t.Engine.Feed(step);
                t.Played.Add(new PlayedStep(at, step, outcome, false));
                if (t.Incident.Info.Recovery.DamageAt is { } dmg && step.At >= dmg) t.DamageDone = true;
                if (t.Incident.Info.ExposureAt is { } exp && step.At >= exp) t.Exposed = true;
                foreach (var v in outcome.Verdicts)
                    if (t.FirstAlertAt is null) { t.FirstAlertAt = at; t.FirstAlert = v; }
                emitted.AddRange(LinesFor(t.Number, at, step, outcome).Select(Emit));
                t.Next++;
            }
            if (t.Next >= events.Count && !t.StepsDone && !t.Stopped)
            {
                t.StepsDone = true;
                emitted.Add(Emit(new ExerciseStreamLine { At = t.EndsAt, Kind = StreamLineKind.Incident, Incident = t.Number, Event = $"incident {t.Number}: no more activity" }));
            }
            if (!t.StepsDone && !t.Stopped) break;
        }
    }

    /// <summary>A right containment ends the attack: the steps still to come did not happen.</summary>
    private void Prevent(Track t, List<ExerciseStreamLine> emitted)
    {
        var events = t.Incident.Scenario.Events;
        int count = 0;
        for (int i = t.Next; i < events.Count; i++, count++)
            t.Played.Add(new PlayedStep(t.StartsAt + events[i].At, events[i], null, true));
        t.Next = events.Count;
        t.Stopped = true;
        t.StepsDone = true;
        emitted.Add(Emit(new ExerciseStreamLine
        {
            At = _elapsed, Kind = StreamLineKind.Prevented, Incident = t.Number,
            Event = count == 0
                ? $"incident {t.Number}: the attack had already run its course"
                : $"incident {t.Number}: {count} later attack step(s) did not happen because you contained it"
        }));
    }

    /// <summary>
    /// The stream lines for one step the engine was fed: the signal's own line, then one per other process it scored or
    /// judged. <paramref name="number"/> is the incident, or 0 for a replay that is not an exercise (the Lab page).
    /// </summary>
    public static IEnumerable<ExerciseStreamLine> LinesFor(int number, TimeSpan at, TraceStep step, StepOutcome o)
    {
        var s = step.Signal;
        var own = o.Changes.FirstOrDefault(c => c.Pid == s.Pid);
        var ownVerdict = o.Verdicts.LastOrDefault(v => v.Pid == s.Pid);
        string process = s.ProcessName.Length > 0 ? s.ProcessName : o.Hits.FirstOrDefault(h => h.Pid == s.Pid)?.ProcessName ?? "";
        yield return new ExerciseStreamLine
        {
            At = at, Kind = StreamLineKind.Signal, Incident = number, Pid = s.Pid, Process = process,
            SignalKind = s.Kind.ToString(), Event = ExerciseStreamFormat.Describe(s),
            Rules = o.Hits.Where(h => h.Pid == s.Pid).Select(RuleText).ToList(),
            ScoreDelta = own?.Delta ?? 0,
            Score = ownVerdict?.Score ?? own?.After ?? 0,
            Verdict = ownVerdict?.Verdict.ToUpperInvariant() ?? ""
        };
        // Another process scored or was judged on this signal (an archive matched to its writer, say).
        foreach (var pid in o.Hits.Select(h => h.Pid).Concat(o.Verdicts.Select(v => v.Pid)).Where(p => p != s.Pid).Distinct().OrderBy(p => p))
        {
            var ch = o.Changes.FirstOrDefault(c => c.Pid == pid);
            var v = o.Verdicts.LastOrDefault(x => x.Pid == pid);
            yield return new ExerciseStreamLine
            {
                At = at, Kind = StreamLineKind.Verdict, Incident = number, Pid = pid,
                Process = v?.ProcessName ?? ch?.ProcessName ?? "",
                Rules = o.Hits.Where(h => h.Pid == pid).Select(RuleText).ToList(),
                ScoreDelta = ch?.Delta ?? 0, Score = v?.Score ?? ch?.After ?? 0,
                Verdict = v?.Verdict.ToUpperInvariant() ?? ""
            };
        }
    }

    private static string RuleText(RuleHit h)
        => (h.RuleId.Length > 0 ? h.RuleId : "(no rule id)") + " " + h.Points.ToString("+0;-0;0", CultureInfo.InvariantCulture);

    private void End(string why, List<ExerciseStreamLine> emitted)
    {
        _state = ExerciseState.Finished;
        emitted.Add(Emit(new ExerciseStreamLine { At = _elapsed, Kind = StreamLineKind.Exercise, Event = $"exercise over: {why}" }));
    }

    private ExerciseStreamLine Emit(ExerciseStreamLine line)
    {
        _lines.Add(line);
        return line;
    }

    private void Raise(List<ExerciseStreamLine> emitted)
    {
        foreach (var l in emitted) LineAdded?.Invoke(this, l);
        StateChanged?.Invoke(this, EventArgs.Empty);
    }

    private Track? Find(int number) => _tracks.FirstOrDefault(t => t.Number == number);

    private static string Describe(ContainmentAction a, int? pid) => pid is { } p && ExerciseCatalog.NeedsPid(a) ? $"{a} on pid {p}" : a.ToString();

    private static string Verb(LearnerActionKind k, ContainmentAction? a, int? pid) => k switch
    {
        LearnerActionKind.Contain => "contain" + (a is { } x ? " with " + Describe(x, pid) : ""),
        LearnerActionKind.MarkFalsePositive => "mark as a false positive",
        LearnerActionKind.Acknowledge => "acknowledge",
        LearnerActionKind.Triage => "triage",
        _ => "recover"
    };

    private sealed class Track
    {
        public Track(ExerciseIncident incident, TimeSpan startsAt, IncidentEngine engine)
        {
            Incident = incident;
            StartsAt = startsAt;
            Engine = engine;
        }

        public ExerciseIncident Incident { get; }
        public TimeSpan StartsAt { get; }
        public IncidentEngine Engine { get; }
        public int Number => Incident.Number;
        public TimeSpan EndsAt => StartsAt + Incident.Scenario.Duration;
        public TimeSpan AttackStartsAt => StartsAt + Incident.Info.AttackStart;

        public int Next;
        public bool Begun, StepsDone, Stopped, DamageDone, Exposed;
        public TimeSpan? FirstAlertAt, AckAt, TriageAt, ContainedAt, RecoveryAt, FalsePositiveAt;
        public ExerciseVerdict? FirstAlert;
        public ContainmentAction? ContainedWith;
        public int? ContainedPid;
        public bool? FirstRight;
        public int Wrong;
        public readonly List<LearnerAction> Actions = new();
        public readonly List<PlayedStep> Played = new();

        /// <summary>Nothing more the learner needs to do with it.</summary>
        public bool Closed => RecoveryAt is not null || FalsePositiveAt is not null;

        public IncidentProgress Snapshot() => new()
        {
            Incident = Incident,
            Status = Status(),
            StartsAt = StartsAt,
            AttackStartsAt = AttackStartsAt,
            EndsAt = EndsAt,
            Begun = Begun,
            FirstAlertAt = FirstAlertAt,
            FirstAlert = FirstAlert,
            AcknowledgedAt = AckAt,
            TriagedAt = TriageAt,
            ContainedAt = ContainedAt,
            ContainedWith = ContainedWith,
            ContainedPid = ContainedPid,
            FirstContainmentRight = Incident.Info.FalsePositive ? null : FirstRight,
            WrongContainments = Wrong,
            RecoveryStartedAt = RecoveryAt,
            MarkedFalsePositiveAt = FalsePositiveAt,
            Actions = Actions.ToList(),
            Steps = Played.ToList(),
            DamageDone = DamageDone,
            DataExposed = Exposed,
        };

        private IncidentStatus Status()
        {
            if (!Begun) return IncidentStatus.Scheduled;
            if (RecoveryAt is not null) return IncidentStatus.Recovered;
            if (ContainedAt is not null) return IncidentStatus.Contained;
            if (FalsePositiveAt is not null) return IncidentStatus.MarkedFalsePositive;
            if (TriageAt is not null) return IncidentStatus.Triaged;
            if (AckAt is not null) return IncidentStatus.Acknowledged;
            return FirstAlertAt is not null ? IncidentStatus.Alerted : IncidentStatus.Quiet;
        }
    }
}
