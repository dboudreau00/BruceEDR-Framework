using System.Globalization;
using System.Text.Json;
using BruceEDR.Replay;

namespace BruceEDR.Education;

/// <summary>How hard an incident is to read, for the learner choosing where to start.</summary>
public enum Difficulty { Beginner, Intermediate, Advanced, Mastery }

/// <summary>
/// What a learner can do to stop an incident. In the lab nothing is done to this PC: the choice is recorded,
/// compared with the scenario's accepted answers, and a right choice ends the attack in the replay.
/// </summary>
public enum ContainmentAction
{
    /// <summary>End a process and the programs it started.</summary>
    KillProcess,
    /// <summary>Freeze a process so it can be examined.</summary>
    SuspendProcess,
    /// <summary>Remove the autostarts (Run values, tasks, services, Startup files) a process created.</summary>
    RemovePersistence,
    /// <summary>Block the machine's network traffic to the outside.</summary>
    BlockNetwork,
    /// <summary>Cut the machine off from every network except the security team's.</summary>
    IsolateHost,
    /// <summary>Disable the user account the attacker is using.</summary>
    DisableAccount
}

/// <summary>One containment the scenario accepts as right. <see cref="Pid"/> is required for the process-level actions.</summary>
public sealed record AcceptedContainment(ContainmentAction Action, int? Pid);

/// <summary>One line of the attack story, at an offset from the scenario start that matches a step.</summary>
public sealed record StoryBeat(TimeSpan At, string Text);

/// <summary>The scenario's stated recovery targets and what they rest on.</summary>
public sealed record RecoveryTargets
{
    /// <summary>Recovery time objective: the longest the machine may be out of service.</summary>
    public TimeSpan Rto { get; init; }
    /// <summary>How long the clean-up takes once recovery starts, when no data was destroyed.</summary>
    public TimeSpan Restore { get; init; }
    /// <summary>How long recovery takes when the attack destroyed data (a restore from backup).</summary>
    public TimeSpan RestoreAfterDamage { get; init; }
    public string RtoReason { get; init; } = "";
    /// <summary>Recovery point objective: the most data, measured in time, the business accepts to lose.</summary>
    public TimeSpan Rpo { get; init; }
    /// <summary>Age of the last good backup when the scenario starts.</summary>
    public TimeSpan BackupAge { get; init; }
    /// <summary>Offset of the first step that destroys data, or null when the attack puts no data at risk.</summary>
    public TimeSpan? DamageAt { get; init; }
    public string RpoReason { get; init; } = "";
}

/// <summary>The teaching side of an incident: everything the exercise and the report say about it.</summary>
public sealed record IncidentInfo
{
    public int Order { get; init; }
    public string Title { get; init; } = "";
    public Difficulty Difficulty { get; init; }
    public IReadOnlyList<string> Techniques { get; init; } = Array.Empty<string>();
    /// <summary>Offset of the first attack step; earlier steps are the scene (a shell already running).</summary>
    public TimeSpan AttackStart { get; init; }
    /// <summary>True for the false-positive control: the right answer is to leave it alone.</summary>
    public bool FalsePositive { get; init; }
    public string Summary { get; init; } = "";
    public IReadOnlyList<string> Notice { get; init; } = Array.Empty<string>();
    public IReadOnlyList<AcceptedContainment> Accept { get; init; } = Array.Empty<AcceptedContainment>();
    public string BestContainment { get; init; } = "";
    public string SocResponse { get; init; } = "";
    public RecoveryTargets Recovery { get; init; } = new();
    /// <summary>Offset of the step after which data has left the machine, or null.</summary>
    public TimeSpan? ExposureAt { get; init; }
    public IReadOnlyList<StoryBeat> Story { get; init; } = Array.Empty<StoryBeat>();
}

/// <summary>One playable incident: the replay scenario and what it teaches.</summary>
public sealed record ExerciseIncident(string Id, string File, TraceScenario Scenario, IncidentInfo Info)
{
    public int Number => Info.Order;

    /// <summary>The module this incident belongs to: its difficulty.</summary>
    public EducationModule Module => Modules.Of(Info.Difficulty);
}

/// <summary>
/// Loads the education incidents. Each is an ordinary replay scenario (so <c>--selftest</c> proves it still
/// detects) with one extra comment record, <c>{"#":"exercise","exercise":{...}}</c>, carrying the teaching
/// metadata. The replay parser ignores any object with a <c>"#"</c> property, so the scenario format is
/// unchanged and an older build replays these files as plain scenarios.
/// </summary>
/// <remarks>
/// Fails closed: a file whose trace or metadata has any problem is not loaded, and every problem is reported,
/// so a broken incident is a visible error rather than an exercise that quietly teaches the wrong thing.
/// </remarks>
public static class ExerciseCatalog
{
    /// <summary>The name the starter set goes by in reports and on certificates.</summary>
    public const string StarterSetName = "BruceEDR starter set";

    /// <summary>The starter set is the incidents numbered 1 to this number: the ten that shipped before the modules.</summary>
    public const int StarterSetLastNumber = 10;

    /// <summary>The incidents of the starter set (numbers 1 to <see cref="StarterSetLastNumber"/>), in order, from a loaded catalog.</summary>
    public static IReadOnlyList<ExerciseIncident> StarterSet(IReadOnlyList<ExerciseIncident> catalog)
        => catalog.Where(i => i.Number >= 1 && i.Number <= StarterSetLastNumber).OrderBy(i => i.Number).ToList();

    /// <summary>Where the incidents ship, relative to the program folder.</summary>
    public const string RelativeDirectory = "Replay/scenarios/education";

    /// <summary>The shipped incidents' folder beside the program, or found by walking up from a source build; null when absent.</summary>
    public static string? DefaultDirectory() => BruceEDR.Hosting.SelfTest.Resolve(null, RelativeDirectory);

    /// <summary>Every incident in <paramref name="dir"/>, in their stated order. Files with problems are left out and named in <paramref name="problems"/>.</summary>
    public static IReadOnlyList<ExerciseIncident> LoadDirectory(string dir, out IReadOnlyList<string> problems)
    {
        var all = new List<string>();
        var list = new List<ExerciseIncident>();
        string[] files;
        try { files = Directory.GetFiles(dir, "*.jsonl", SearchOption.TopDirectoryOnly); }
        catch (Exception ex)
        {
            problems = new[] { $"{dir}: {ex.Message}" };
            return list;
        }
        Array.Sort(files, StringComparer.OrdinalIgnoreCase);
        foreach (var f in files)
        {
            var incident = Load(f, out var p);
            all.AddRange(p.Select(x => $"{Path.GetFileName(f)}: {x}"));
            if (incident is not null) list.Add(incident);
        }
        foreach (var dup in list.GroupBy(i => i.Number).Where(g => g.Count() > 1))
            all.Add($"incident number {dup.Key} is used by {string.Join(" and ", dup.Select(i => Path.GetFileName(i.File)))}");
        problems = all;
        return list.GroupBy(i => i.Number).Where(g => g.Count() == 1).Select(g => g.Single()).OrderBy(i => i.Number).ToList();
    }

    /// <summary>One incident file, or null when it has a problem (all of them in <paramref name="problems"/>).</summary>
    public static ExerciseIncident? Load(string path, out IReadOnlyList<string> problems)
    {
        string[] lines;
        try { lines = System.IO.File.ReadAllLines(path); }
        catch (Exception ex)
        {
            problems = new[] { ex.Message };
            return null;
        }
        return Parse(lines, path, out problems);
    }

    /// <summary>Builds an incident from the lines of a scenario file.</summary>
    public static ExerciseIncident? Parse(IReadOnlyList<string> lines, string path, out IReadOnlyList<string> problems)
    {
        var p = new List<string>();
        var scenario = TraceFormat.Parse(lines, Path.GetFileNameWithoutExtension(path), out var warnings);
        p.AddRange(warnings.Select(w => "trace " + w));
        if (scenario.Events.Count == 0) p.Add("the trace has no steps");
        if (scenario.Expect.Count == 0) p.Add("the trace states no expectations, so --selftest could not prove it detects");

        IncidentInfo? info = null;
        int found = 0;
        for (int i = 0; i < lines.Count; i++)
        {
            string line = (lines[i] ?? "").Trim();
            if (!line.StartsWith('{') || !line.Contains("\"exercise\"", StringComparison.Ordinal)) continue;
            try
            {
                using var doc = JsonDocument.Parse(line);
                var root = doc.RootElement;
                if (root.ValueKind != JsonValueKind.Object || !root.TryGetProperty("#", out var tag) ||
                    tag.ValueKind != JsonValueKind.String || tag.GetString() != "exercise") continue;
                found++;
                if (!root.TryGetProperty("exercise", out var ex) || ex.ValueKind != JsonValueKind.Object)
                {
                    p.Add($"line {i + 1}: the exercise record has no \"exercise\" object");
                    continue;
                }
                info = ReadInfo(ex, i + 1, p);
            }
            catch (JsonException e) { p.Add($"line {i + 1}: the exercise record is not valid JSON ({e.Message})"); }
        }
        if (found == 0) p.Add("no {\"#\":\"exercise\",\"exercise\":{...}} record, so this scenario is not an exercise");
        if (found > 1) p.Add("more than one exercise record");

        if (info is not null) Check(info, scenario, p);
        problems = p;
        if (p.Count > 0 || info is null) return null;
        return new ExerciseIncident(scenario.Name, path, scenario, info);
    }

    /// <summary>
    /// The incident a learner named: its number ("3" or "03"), its scenario name, or its file name without the
    /// extension. Null when nothing matches.
    /// </summary>
    public static ExerciseIncident? Find(IReadOnlyList<ExerciseIncident> incidents, string key)
    {
        string k = (key ?? "").Trim();
        if (k.Length == 0) return null;
        if (int.TryParse(k, NumberStyles.None, CultureInfo.InvariantCulture, out int n))
            return incidents.FirstOrDefault(i => i.Number == n);
        return incidents.FirstOrDefault(i => string.Equals(i.Id, k, StringComparison.OrdinalIgnoreCase) ||
                                             string.Equals(Path.GetFileNameWithoutExtension(i.File), k, StringComparison.OrdinalIgnoreCase));
    }

    // ------------------------------------------------------------------ reading

    private static IncidentInfo ReadInfo(JsonElement e, int lineNo, List<string> p)
    {
        string where = $"line {lineNo}: exercise";
        var known = new HashSet<string>(StringComparer.Ordinal)
        {
            "order", "title", "difficulty", "techniques", "attackStartMs", "falsePositive", "summary", "notice",
            "containment", "recovery", "exposureAtMs", "story"
        };
        foreach (var prop in e.EnumerateObject())
            if (!known.Contains(prop.Name)) p.Add($"{where}.{prop.Name} is not a field the exercise knows");

        var c = Obj(e, "containment", where, p);
        var r = Obj(e, "recovery", where, p);
        TimeSpan restore = r is { } rr ? Minutes(rr, "restoreMinutes", where + ".recovery", p) : TimeSpan.Zero;
        return new IncidentInfo
        {
            Order = Int(e, "order", where, p),
            Title = Str(e, "title", where, p),
            Difficulty = ParseDifficulty(Str(e, "difficulty", where, p), out var d)
                ? d : Bad<Difficulty>(p, $"{where}.difficulty must be beginner, intermediate, advanced or mastery"),
            Techniques = Strings(e, "techniques", where, p),
            AttackStart = TimeSpan.FromMilliseconds(Int(e, "attackStartMs", where, p)),
            FalsePositive = Bool(e, "falsePositive", where, p),
            Summary = Str(e, "summary", where, p),
            Notice = Strings(e, "notice", where, p),
            Accept = c is { } co ? Accepted(co, where + ".containment", p) : Array.Empty<AcceptedContainment>(),
            BestContainment = c is { } cb ? Str(cb, "best", where + ".containment", p) : "",
            SocResponse = c is { } cs ? Str(cs, "soc", where + ".containment", p) : "",
            Recovery = r is not { } ro ? new RecoveryTargets() : new RecoveryTargets
            {
                Rto = Minutes(ro, "rtoMinutes", where + ".recovery", p),
                Restore = restore,
                RestoreAfterDamage = ro.TryGetProperty("restoreAfterDamageMinutes", out _)
                    ? Minutes(ro, "restoreAfterDamageMinutes", where + ".recovery", p) : restore,
                RtoReason = Str(ro, "rtoReason", where + ".recovery", p),
                Rpo = Minutes(ro, "rpoMinutes", where + ".recovery", p),
                BackupAge = Minutes(ro, "backupAgeMinutes", where + ".recovery", p),
                DamageAt = OptionalMs(ro, "damageAtMs", where + ".recovery", p),
                RpoReason = Str(ro, "rpoReason", where + ".recovery", p),
            },
            ExposureAt = OptionalMs(e, "exposureAtMs", where, p),
            Story = Story(e, where, p),
        };
    }

    private static void Check(IncidentInfo info, TraceScenario s, List<string> p)
    {
        if (info.Order < 1 || info.Order > 99) p.Add("exercise.order must be a number from 1 to 99");
        if (info.Title.Trim().Length == 0) p.Add("exercise.title is empty");
        if (info.Summary.Trim().Length == 0) p.Add("exercise.summary is empty");
        if (info.Notice.Count == 0) p.Add("exercise.notice says nothing for the learner to notice");
        if (info.Techniques.Count == 0) p.Add("exercise.techniques is empty");
        if (info.Story.Count == 0) p.Add("exercise.story is empty, so the report has no walkthrough");
        if (info.BestContainment.Trim().Length == 0 || info.SocResponse.Trim().Length == 0)
            p.Add("exercise.containment needs both 'best' and 'soc'");

        var offsets = new HashSet<TimeSpan>(s.Events.Select(st => st.At));
        if (!offsets.Contains(info.AttackStart)) p.Add($"exercise.attackStartMs {info.AttackStart.TotalMilliseconds} matches no step");
        foreach (var beat in info.Story)
            if (!offsets.Contains(beat.At)) p.Add($"exercise.story at {beat.At.TotalMilliseconds} matches no step");
        if (info.Recovery.DamageAt is { } dmg && !offsets.Contains(dmg)) p.Add($"exercise.recovery.damageAtMs {dmg.TotalMilliseconds} matches no step");
        if (info.ExposureAt is { } exp && !offsets.Contains(exp)) p.Add($"exercise.exposureAtMs {exp.TotalMilliseconds} matches no step");

        var pids = new HashSet<int>(s.Events.Select(st => st.Signal.Pid));
        foreach (var a in info.Accept)
        {
            if (NeedsPid(a.Action) && a.Pid is null) p.Add($"exercise.containment: {a.Action} needs a pid");
            if (a.Pid is { } pid && !pids.Contains(pid)) p.Add($"exercise.containment: pid {pid} is not in the trace");
        }
        if (info.FalsePositive && info.Accept.Count > 0)
            p.Add("a false-positive control accepts no containment: the right answer is to leave it alone");
        if (!info.FalsePositive && info.Accept.Count == 0)
            p.Add("an attack incident needs at least one accepted containment");
        if (!info.FalsePositive && info.Recovery.Rto <= TimeSpan.Zero) p.Add("exercise.recovery.rtoMinutes must be above 0 for an attack");
    }

    /// <summary>A difficulty by name, case-insensitively; numbers are refused (they would parse as the enum's values).</summary>
    public static bool ParseDifficulty(string text, out Difficulty difficulty)
    {
        string t = (text ?? "").Trim();
        difficulty = default;
        return t.Length > 0 && !t.All(char.IsDigit) && Enum.TryParse(t, true, out difficulty) && Enum.IsDefined(difficulty);
    }

    /// <summary>True for the actions that act on one process and so need its pid.</summary>
    public static bool NeedsPid(ContainmentAction a)
        => a is ContainmentAction.KillProcess or ContainmentAction.SuspendProcess or ContainmentAction.RemovePersistence;

    private static IReadOnlyList<AcceptedContainment> Accepted(JsonElement c, string where, List<string> p)
    {
        var list = new List<AcceptedContainment>();
        if (!c.TryGetProperty("accept", out var arr) || arr.ValueKind != JsonValueKind.Array)
        {
            p.Add($"{where}.accept must be an array");
            return list;
        }
        foreach (var item in arr.EnumerateArray())
        {
            string action = item.TryGetProperty("action", out var a) && a.ValueKind == JsonValueKind.String ? a.GetString() ?? "" : "";
            if (!Enum.TryParse<ContainmentAction>(action, false, out var act) || !Enum.IsDefined(act) || action.All(char.IsDigit))
            {
                p.Add($"{where}.accept: '{action}' is not one of {string.Join(", ", Enum.GetNames<ContainmentAction>())}");
                continue;
            }
            int? pid = null;
            if (item.TryGetProperty("pid", out var pe))
            {
                if (pe.ValueKind == JsonValueKind.Number && pe.TryGetInt32(out int v) && v > 0) pid = v;
                else p.Add($"{where}.accept: pid must be a positive whole number");
            }
            list.Add(new AcceptedContainment(act, pid));
        }
        return list;
    }

    private static IReadOnlyList<StoryBeat> Story(JsonElement e, string where, List<string> p)
    {
        var list = new List<StoryBeat>();
        if (!e.TryGetProperty("story", out var arr) || arr.ValueKind != JsonValueKind.Array)
        {
            p.Add($"{where}.story must be an array");
            return list;
        }
        foreach (var item in arr.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.Object) { p.Add($"{where}.story: each beat is an object"); continue; }
            int at = Int(item, "at", where + ".story", p);
            string text = Str(item, "text", where + ".story", p);
            list.Add(new StoryBeat(TimeSpan.FromMilliseconds(at), text));
        }
        return list;
    }

    private static JsonElement? Obj(JsonElement e, string name, string where, List<string> p)
    {
        if (e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.Object) return v;
        p.Add($"{where}.{name} must be an object");
        return null;
    }

    private static string Str(JsonElement e, string name, string where, List<string> p)
    {
        if (e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String) return v.GetString() ?? "";
        p.Add($"{where}.{name} must be a string");
        return "";
    }

    private static int Int(JsonElement e, string name, string where, List<string> p)
    {
        if (e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.Number && v.TryGetInt32(out int n) && n >= 0) return n;
        p.Add($"{where}.{name} must be a whole number, 0 or more");
        return 0;
    }

    private static bool Bool(JsonElement e, string name, string where, List<string> p)
    {
        if (e.TryGetProperty(name, out var v) && v.ValueKind is JsonValueKind.True or JsonValueKind.False) return v.GetBoolean();
        p.Add($"{where}.{name} must be true or false");
        return false;
    }

    private static TimeSpan Minutes(JsonElement e, string name, string where, List<string> p)
        => TimeSpan.FromMinutes(Int(e, name, where, p));

    private static TimeSpan? OptionalMs(JsonElement e, string name, string where, List<string> p)
    {
        if (!e.TryGetProperty(name, out var v)) { p.Add($"{where}.{name} is missing (write null when there is none)"); return null; }
        if (v.ValueKind == JsonValueKind.Null) return null;
        if (v.ValueKind == JsonValueKind.Number && v.TryGetInt32(out int n) && n >= 0) return TimeSpan.FromMilliseconds(n);
        p.Add($"{where}.{name} must be milliseconds or null");
        return null;
    }

    private static IReadOnlyList<string> Strings(JsonElement e, string name, string where, List<string> p)
    {
        if (!e.TryGetProperty(name, out var v) || v.ValueKind != JsonValueKind.Array)
        {
            p.Add($"{where}.{name} must be an array of strings");
            return Array.Empty<string>();
        }
        var list = new List<string>();
        foreach (var s in v.EnumerateArray())
        {
            if (s.ValueKind == JsonValueKind.String && (s.GetString() ?? "").Trim().Length > 0) list.Add(s.GetString()!.Trim());
            else p.Add($"{where}.{name} holds an empty or non-string entry");
        }
        return list;
    }

    private static T Bad<T>(List<string> p, string message) where T : struct
    {
        p.Add(message);
        return default;
    }
}
