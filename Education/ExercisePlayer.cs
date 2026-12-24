using System.Globalization;
using System.Text.Json;
using BruceEDR.Core;

namespace BruceEDR.Education;

/// <summary>
/// Drives an <see cref="ExerciseSession"/> from a clock: real time, or a whole number of times faster. The clock and
/// the wait are injected, so a test plays a ten-minute exercise in milliseconds and always the same way.
/// </summary>
public sealed class ExercisePlayer
{
    /// <summary>Fastest the console lets the clock run. Faster than this, a learner cannot read the stream.</summary>
    public const double MaxSpeed = 100;

    private readonly ExerciseSession _session;
    private readonly IClock _clock;
    private readonly Func<TimeSpan, CancellationToken, Task> _delay;
    private readonly ScriptedLearner? _learner;
    private double _speed;

    /// <param name="clock">The real clock (a manual one in tests).</param>
    /// <param name="delay">Waits between ticks; a test advances its clock here instead of sleeping.</param>
    /// <param name="learner">Plays scripted actions at their exact times; null when a person is acting.</param>
    public ExercisePlayer(ExerciseSession session, IClock clock, Func<TimeSpan, CancellationToken, Task> delay, double speed = 1, ScriptedLearner? learner = null)
    {
        _session = session ?? throw new ArgumentNullException(nameof(session));
        _clock = clock ?? throw new ArgumentNullException(nameof(clock));
        _delay = delay ?? throw new ArgumentNullException(nameof(delay));
        _learner = learner;
        Speed = speed;
    }

    /// <summary>How many exercise seconds pass per real second, from 1 to <see cref="MaxSpeed"/>. May change while running.</summary>
    public double Speed
    {
        get => Volatile.Read(ref _speed);
        set => Volatile.Write(ref _speed, double.IsFinite(value) ? Math.Clamp(value, 1, MaxSpeed) : 1);
    }

    /// <summary>While paused the exercise clock stands still.</summary>
    public bool Paused { get; set; }

    /// <summary>How often the clock is read.</summary>
    public TimeSpan Tick { get; init; } = TimeSpan.FromMilliseconds(100);

    /// <summary>A longer silence than this between two reads of the clock is the PC asleep, not the learner thinking.</summary>
    private static readonly TimeSpan Asleep = TimeSpan.FromSeconds(5);

    /// <summary>Starts the session and plays it until it finishes or <paramref name="ct"/> is cancelled.</summary>
    public async Task RunAsync(CancellationToken ct = default)
    {
        _session.Start();
        var last = _clock.UtcNow;
        double simulatedTicks = 0;
        try
        {
            while (_session.State == ExerciseState.Running)
            {
                var now = _clock.UtcNow;
                // Time asleep does not count, or waking the PC would play every remaining attack at once.
                if (!Paused && now > last) simulatedTicks += (now - last > Asleep ? Tick : now - last).Ticks * Speed;
                last = now;
                var target = TimeSpan.FromTicks((long)Math.Min(simulatedTicks, TimeSpan.MaxValue.Ticks / 2.0));
                if (_learner is not null) _learner.RunUntil(_session, target);
                else _session.AdvanceTo(target);
                if (_session.State != ExerciseState.Running) break;
                await _delay(Tick, ct).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
    }

    /// <summary>Plays the whole exercise at once, for a scripted learner: no waiting, the same result every time.</summary>
    public static void RunToEnd(ExerciseSession session, ScriptedLearner? learner)
    {
        session.Start();
        if (learner is not null) learner.RunUntil(session, session.ScheduledEnd);
        else session.AdvanceTo(session.ScheduledEnd);
    }
}

/// <summary>One action of a scripted learner. Exactly one of the three times is set.</summary>
public sealed record ScriptedAction
{
    public required int Incident { get; init; }
    public required LearnerActionKind Kind { get; init; }
    public ContainmentAction? Containment { get; init; }
    public int? Pid { get; init; }
    /// <summary>On the exercise clock.</summary>
    public TimeSpan? At { get; init; }
    /// <summary>After the incident's first alert; never happens if it raises none.</summary>
    public TimeSpan? AfterAlert { get; init; }
    /// <summary>After the incident's first attack step.</summary>
    public TimeSpan? AfterStart { get; init; }
}

/// <summary>
/// A learner that follows a script, for tests and demonstrations. Each action runs at its exact time on the exercise
/// clock, however the clock is driven, so a scripted exercise gives the same report every time.
/// </summary>
public sealed class ScriptedLearner
{
    /// <summary>The name <c>--learner</c> takes for the built-in demonstration.</summary>
    public const string ModelAnswerName = "model-answer";

    private readonly List<ScriptedAction> _pending;

    public ScriptedLearner(IEnumerable<ScriptedAction> actions) => _pending = actions.ToList();

    /// <summary>What a calm analyst would do: read the alert, then act on it with the scenario's first accepted answer.</summary>
    public static ScriptedLearner ModelAnswer(IEnumerable<ExerciseIncident> incidents)
    {
        var list = new List<ScriptedAction>();
        foreach (var i in incidents)
        {
            list.Add(new ScriptedAction { Incident = i.Number, Kind = LearnerActionKind.Acknowledge, AfterAlert = TimeSpan.FromSeconds(20) });
            list.Add(new ScriptedAction { Incident = i.Number, Kind = LearnerActionKind.Triage, AfterAlert = TimeSpan.FromSeconds(30) });
            if (i.Info.FalsePositive)
            {
                list.Add(new ScriptedAction { Incident = i.Number, Kind = LearnerActionKind.MarkFalsePositive, AfterAlert = TimeSpan.FromSeconds(45) });
                continue;
            }
            var best = i.Info.Accept[0];
            list.Add(new ScriptedAction { Incident = i.Number, Kind = LearnerActionKind.Contain, Containment = best.Action, Pid = best.Pid, AfterAlert = TimeSpan.FromSeconds(45) });
            list.Add(new ScriptedAction { Incident = i.Number, Kind = LearnerActionKind.Recover, AfterAlert = TimeSpan.FromSeconds(60) });
        }
        return new ScriptedLearner(list);
    }

    /// <summary>
    /// Reads a script: <c>{"actions":[{"incident":1,"do":"contain","action":"KillProcess","pid":1530,"afterAlert":45}]}</c>.
    /// <c>do</c> is acknowledge, triage, contain, recover or false-positive; the time is <c>at</c>, <c>afterAlert</c> or
    /// <c>afterStart</c>, in seconds. Fails closed: any mistake is an error naming the action, not a skipped step.
    /// </summary>
    public static ScriptedLearner Parse(string json)
    {
        using var doc = JsonDocument.Parse(json, new JsonDocumentOptions { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true });
        if (doc.RootElement.ValueKind != JsonValueKind.Object || !doc.RootElement.TryGetProperty("actions", out var arr) || arr.ValueKind != JsonValueKind.Array)
            throw new FormatException("a learner script is an object with an \"actions\" array");
        var list = new List<ScriptedAction>();
        int n = 0;
        foreach (var a in arr.EnumerateArray())
        {
            n++;
            string where = $"action {n}";
            if (a.ValueKind != JsonValueKind.Object) throw new FormatException($"{where} is not an object");
            if (!a.TryGetProperty("incident", out var inc) || inc.ValueKind != JsonValueKind.Number || !inc.TryGetInt32(out int incident) || incident < 1)
                throw new FormatException($"{where} needs \"incident\": the incident number");
            string verb = a.TryGetProperty("do", out var d) && d.ValueKind == JsonValueKind.String ? d.GetString() ?? "" : "";
            LearnerActionKind kind = verb.ToLowerInvariant() switch
            {
                "acknowledge" or "ack" => LearnerActionKind.Acknowledge,
                "triage" => LearnerActionKind.Triage,
                "contain" => LearnerActionKind.Contain,
                "recover" => LearnerActionKind.Recover,
                "false-positive" or "fp" => LearnerActionKind.MarkFalsePositive,
                _ => throw new FormatException($"{where}: \"do\" must be acknowledge, triage, contain, recover or false-positive")
            };
            ContainmentAction? how = null;
            int? pid = null;
            if (kind == LearnerActionKind.Contain)
            {
                string act = a.TryGetProperty("action", out var ae) && ae.ValueKind == JsonValueKind.String ? ae.GetString() ?? "" : "";
                if (!TryParseAction(act, out var parsed))
                    throw new FormatException($"{where}: \"action\" must be one of {string.Join(", ", Enum.GetNames<ContainmentAction>())}");
                how = parsed;
            }
            if (a.TryGetProperty("pid", out var pe))
            {
                if (pe.ValueKind != JsonValueKind.Number || !pe.TryGetInt32(out int p) || p <= 0) throw new FormatException($"{where}: \"pid\" must be a positive whole number");
                pid = p;
            }
            TimeSpan? Seconds(string name)
            {
                if (!a.TryGetProperty(name, out var v)) return null;
                if (v.ValueKind != JsonValueKind.Number || !v.TryGetDouble(out double s) || !double.IsFinite(s) || s < 0 || s > 86400 * 7)
                    throw new FormatException($"{where}: \"{name}\" must be a number of seconds");
                return TimeSpan.FromSeconds(s);
            }
            var at = Seconds("at");
            var afterAlert = Seconds("afterAlert");
            var afterStart = Seconds("afterStart");
            if ((at is null ? 0 : 1) + (afterAlert is null ? 0 : 1) + (afterStart is null ? 0 : 1) != 1)
                throw new FormatException($"{where} needs exactly one of \"at\", \"afterAlert\" or \"afterStart\"");
            list.Add(new ScriptedAction { Incident = incident, Kind = kind, Containment = how, Pid = pid, At = at, AfterAlert = afterAlert, AfterStart = afterStart });
        }
        return new ScriptedLearner(list);
    }

    /// <summary>Parses a containment action name, case-insensitively; numbers are refused.</summary>
    public static bool TryParseAction(string text, out ContainmentAction action)
    {
        string t = (text ?? "").Trim();
        action = default;
        return t.Length > 0 && !t.All(char.IsDigit) && Enum.TryParse(t, true, out action) && Enum.IsDefined(action);
    }

    /// <summary>Moves the session to <paramref name="target"/>, doing every scripted action due on the way at its exact time.</summary>
    public void RunUntil(ExerciseSession session, TimeSpan target)
    {
        for (int guard = 0; guard < 100_000 && session.State == ExerciseState.Running; guard++)
        {
            var progress = session.Progress();
            ScriptedAction? next = null;
            TimeSpan nextAt = TimeSpan.MaxValue;
            foreach (var a in _pending)
            {
                if (Due(a, progress) is { } due && due < nextAt) { next = a; nextAt = due; }
            }
            var step = session.NextStepAt;
            if (next is not null && nextAt <= target && (step is null || nextAt <= step))
            {
                if (nextAt > session.Elapsed) session.AdvanceTo(nextAt);
                if (session.State != ExerciseState.Running) return;
                _pending.Remove(next);
                Perform(session, next);
                continue;
            }
            if (step is { } s && s <= target)
            {
                session.AdvanceTo(s);
                continue;
            }
            session.AdvanceTo(target);
            return;
        }
    }

    private static TimeSpan? Due(ScriptedAction a, IReadOnlyList<IncidentProgress> progress)
    {
        if (a.At is { } at) return at;
        var p = progress.FirstOrDefault(x => x.Number == a.Incident);
        if (p is null) return TimeSpan.Zero;   // performed at once, and refused with a reason the stream shows
        if (a.AfterStart is { } s) return p.AttackStartsAt + s;
        if (a.AfterAlert is { } al && p.FirstAlertAt is { } alert) return alert + al;
        return null;
    }

    private static void Perform(ExerciseSession session, ScriptedAction a)
    {
        _ = a.Kind switch
        {
            LearnerActionKind.Acknowledge => session.Acknowledge(a.Incident),
            LearnerActionKind.Triage => session.Triage(a.Incident),
            LearnerActionKind.Contain => session.Contain(a.Incident, a.Containment ?? ContainmentAction.KillProcess, a.Pid),
            LearnerActionKind.Recover => session.Recover(a.Incident),
            _ => session.MarkFalsePositive(a.Incident),
        };
    }
}
