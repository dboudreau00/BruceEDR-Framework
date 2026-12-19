using System.Diagnostics;
using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Detection.Sigma;
using BruceEDR.Replay;

namespace BruceEDR.Education;

/// <summary>
/// What a progress store keeps about one graded attempt. The checker never reads or writes a progress file itself: a caller
/// hands this record to whatever store it has (see <see cref="IChallengeProgress"/>).
/// </summary>
/// <param name="Id">The challenge id, for example rc-01.</param>
/// <param name="Percent">The grade, 0 to 100.</param>
/// <param name="Passed">True when the grade reached the pass mark and the attack was caught without flagging a look-alike.</param>
/// <param name="WhenUtc">When the attempt was graded.</param>
public sealed record ChallengeResult(string Id, int Percent, bool Passed, DateTime WhenUtc);

/// <summary>Receives each graded attempt. A progress store implements this; a failure inside it never changes the grade.</summary>
public interface IChallengeProgress
{
    void Record(ChallengeResult result);
}

/// <summary>What the checker reads from outside itself; tests replace every part.</summary>
public sealed record RuleChallengeEnvironment
{
    /// <summary>The challenge definitions' folder; null for <c>Education/challenges</c> beside the program.</summary>
    public string? ChallengesDirectory { get; init; }
    /// <summary>The shipped rule packs' folder; null for <c>rules/detection</c> beside the program.</summary>
    public string? RulesDirectory { get; init; }
    /// <summary>The Sigma rules' folder; null for <c>rules/sigma</c> beside the program (skipped when absent).</summary>
    public string? SigmaDirectory { get; init; }
    /// <summary>The <c>Replay/scenarios</c> folder, where the benign developer day lives; null for the shipped one.</summary>
    public string? ScenariosDirectory { get; init; }
    public IClock Clock { get; init; } = SystemClock.Instance;
    /// <summary>Called once with each result. Null records nothing.</summary>
    public IChallengeProgress? Progress { get; init; }
    /// <summary>The most time the replays may take, all together. Slower rules are refused, not waited for.</summary>
    public TimeSpan Budget { get; init; } = TimeSpan.FromSeconds(30);
}

/// <summary>One part of the grade.</summary>
/// <param name="Key">Stable name: loads, fires, quiet-look-alikes, quiet-day, specific, documented, score.</param>
/// <param name="Name">What the part checks, a few words.</param>
/// <param name="Points">What the part is worth.</param>
/// <param name="Earned">What it earned (all or nothing: 0 or <paramref name="Points"/>).</param>
/// <param name="Passed">True when the part earned its points.</param>
/// <param name="Message">One plain sentence (sometimes two) saying why.</param>
public sealed record ChallengePart(string Key, string Name, int Points, int Earned, bool Passed, string Message);

/// <summary>A learner rule scoring a process during a replay.</summary>
/// <param name="Replay">"challenge" or "developer day".</param>
public sealed record ChallengeRuleHit(string Replay, int Pid, string ProcessName, string RuleId, int Points);

/// <summary>The grade for one attempt.</summary>
public sealed record ChallengeGrade
{
    public string ChallengeId { get; init; } = "";
    /// <summary>0 to 100: the points of the parts that passed.</summary>
    public int Total { get; init; }
    public int PassMark { get; init; } = RuleChallengeChecker.PassMark;
    /// <summary>The total reached the pass mark, the attack was flagged, no look-alike was and the benign developer day stayed quiet.</summary>
    public bool Passed { get; init; }
    public IReadOnlyList<ChallengePart> Parts { get; init; } = Array.Empty<ChallengePart>();
    /// <summary>Everything wrong with the rule file, in words, each naming the rule and the field.</summary>
    public IReadOnlyList<string> RuleProblems { get; init; } = Array.Empty<string>();
    /// <summary>Advice that did not stop a rule loading (an unknown ATT&amp;CK id, no falsePositives).</summary>
    public IReadOnlyList<string> Notes { get; init; } = Array.Empty<string>();
    /// <summary>The ids of the rules that loaded.</summary>
    public IReadOnlyList<string> RuleIds { get; init; } = Array.Empty<string>();
    /// <summary>Every time one of the learner's rules scored a process, in either replay.</summary>
    public IReadOnlyList<ChallengeRuleHit> Hits { get; init; } = Array.Empty<ChallengeRuleHit>();
    public IReadOnlyList<int> AttackPidsFlagged { get; init; } = Array.Empty<int>();
    public IReadOnlyList<int> AttackPidsMissed { get; init; } = Array.Empty<int>();
    public IReadOnlyList<int> BenignPidsFlagged { get; init; } = Array.Empty<int>();
    /// <summary>Processes of the benign developer day that a learner rule scored.</summary>
    public IReadOnlyList<int> DayPidsFlagged { get; init; } = Array.Empty<int>();
    /// <summary>What a progress store keeps.</summary>
    public ChallengeResult Result { get; init; } = new("", 0, false, default);
}

/// <summary>
/// Grades a learner's rule file for a <see cref="RuleChallenge"/>. Nothing the learner wrote is executed: the text is
/// parsed by the rule engine's own loader (<see cref="RuleEngine.ParseJson"/>), which turns a rule into data, and the data
/// is then run as rules against replayed events, exactly as <c>--selftest</c> runs the shipped packs.
/// </summary>
/// <remarks>
/// The 100 points: the rule loads and is valid 15; it flags the attack process 30; it leaves the challenge's look-alike
/// processes alone 20; it leaves the benign developer day alone 15; it is specific 10; it has a description and ATT&amp;CK ids 5;
/// its score is sensible for one rule 5. Pass mark 70, and in addition the attack must be flagged, no look-alike may be, and the benign day must stay quiet:
/// a rule on a program name alone, or one that fires on half of Windows, would otherwise collect 70 or more.
/// </remarks>
public static class RuleChallengeChecker
{
    public const int PassMark = 70;
    /// <summary>The most rules one file may hold.</summary>
    public const int MaxRules = 20;
    /// <summary>The largest rule file read, in bytes.</summary>
    public const int MaxBytes = 64 * 1024;
    /// <summary>The longest pattern or value in one condition.</summary>
    public const int MaxPatternLength = 500;
    private const int MaxClauses = 10;
    private const int MaxConditions = 30;
    private const int MaxValues = 100;
    private const int MaxText = 4000;
    private const int MinScore = 20, MaxScore = 60, ContainScore = 70;
    private const string Source = "your rule file";
    private const string DayFile = "benign-developer-day.jsonl";

    /// <summary>The reference rule and why it is specific enough. Call only when the learner asked.</summary>
    public static ChallengeSolution Reveal(RuleChallenge challenge)
    {
        ArgumentNullException.ThrowIfNull(challenge);
        return challenge.Solution;
    }

    /// <summary>
    /// Grades <paramref name="ruleText"/>: one rule object, a bare list of rules, or a rules file with a <c>rules</c> list.
    /// Never throws and never waits longer than the environment's budget: a file the check cannot use comes back as a grade
    /// that says why.
    /// </summary>
    public static ChallengeGrade Check(RuleChallenge challenge, string? ruleText, RuleChallengeEnvironment? env = null)
    {
        ArgumentNullException.ThrowIfNull(challenge);
        env ??= new RuleChallengeEnvironment();
        ChallengeGrade grade;
        try
        {
            grade = CheckCore(challenge, ruleText, env);
        }
        catch (TooSlowException)
        {
            grade = Failed(challenge, loaded: true,
                $"Checking your rules took longer than {env.Budget.TotalSeconds:0} seconds, so they were stopped. A pattern with nested repeats such as (a+)+ can take a very long time on some text; write it with fewer repeats.");
        }
        catch (Exception ex)
        {
            grade = Failed(challenge, loaded: false,
                $"The check could not run ({ex.GetType().Name}: {ex.Message}). Nothing was changed on this PC. Run BruceEDR.exe --selftest to see whether the shipped rules and replays load.");
        }
        grade = grade with { Result = new ChallengeResult(challenge.Id, grade.Total, grade.Passed, env.Clock.UtcNow) };
        try { env.Progress?.Record(grade.Result); }
        catch { /* a progress store that fails must not change the grade */ }
        return grade;
    }

    // ------------------------------------------------------------------ the check

    private sealed class TooSlowException : Exception { }

    private static ChallengeGrade CheckCore(RuleChallenge challenge, string? ruleText, RuleChallengeEnvironment env)
    {
        var clock = Stopwatch.StartNew();

        // 1. Refuse what is too big before anything reads it.
        var limits = LimitProblems(ruleText);
        if (limits.Count > 0) return Rejected(challenge, limits);

        // 2. Parse with the engine's own loader.
        var learner = RuleEngine.ParseJson(ruleText!, Source);
        var problems = learner.BlockingErrors.Select(e => e.ToString()).ToList();
        var notes = learner.Errors.Where(e => !e.IsBlocking).Select(e => e.ToString().Replace(RuleValidationError.NotePrefix, "", StringComparison.Ordinal)).ToList();

        // 3. The shipped packs the rules run beside. A challenge is meaningless without them.
        var shipped = LoadShipped(env);
        var shippedIds = new HashSet<string>(shipped.Rules.Select(r => r.Id), StringComparer.OrdinalIgnoreCase);
        var usable = new List<DetectionRule>();
        foreach (var rule in learner.Rules)
        {
            if (shippedIds.Contains(rule.Id) || rule.Id.StartsWith("builtin-", StringComparison.OrdinalIgnoreCase))
                problems.Add($"{rule.Id}: this id is already used by a shipped rule or built-in check; choose an id of your own ({Source})");
            else usable.Add(rule);
        }

        if (usable.Count == 0 && problems.Count == 0)
            problems.Add($"{Source} holds no rule: write one rule object, or a file with a \"rules\" list");
        var parts = new List<ChallengePart>();
        bool loaded = problems.Count == 0 && usable.Count > 0;
        string loadMessage = loaded
            ? $"Your rule file loaded: {usable.Count} rule{(usable.Count == 1 ? "" : "s")}, no errors{(notes.Count > 0 ? $" ({notes.Count} note{(notes.Count == 1 ? "" : "s")} to read)" : "")}."
            : problems.Count > 0
                ? $"Your rule file has a problem: {problems[0]}" + (problems.Count > 1 ? $" ({problems.Count} problems in all.)" : "")
                : "Your rule file holds no rule.";
        parts.Add(Part("loads", "The rule loads and is valid", 15, loaded, loadMessage));

        if (usable.Count == 0)
        {
            var nothing = new[]
            {
                Part("fires", "It flags the attack process", 30, false, "No rule loaded, so nothing could flag the attack process."),
                Part("quiet-look-alikes", "It leaves the look-alike processes alone", 20, false, "No rule loaded, so there is nothing to check against the look-alikes."),
                Part("quiet-day", "It leaves the benign developer day alone", 15, false, "No rule loaded, so there is nothing to check against the benign day."),
                Part("specific", "It is specific", 10, false, "No rule loaded, so there is nothing to judge."),
                Part("documented", "It has a description and ATT&CK ids", 5, false, "No rule loaded, so there is nothing to read."),
                Part("score", "Its score fits one rule", 5, false, "No rule loaded, so there is no score.")
            };
            parts.AddRange(nothing);
            return Build(challenge, parts, problems, notes, Array.Empty<string>(), Array.Empty<ChallengeRuleHit>(),
                Array.Empty<int>(), challenge.AttackPids, Array.Empty<int>(), Array.Empty<int>());
        }

        // 4. Replay the challenge and the benign day with the shipped packs and the learner's rules together.
        var merged = new RuleSet(shipped.Rules.Concat(usable).ToList(), Array.Empty<RuleValidationError>());
        var ids = usable.Select(r => r.Id).ToHashSet(StringComparer.OrdinalIgnoreCase);

        var scenario = ReplayLoader.LoadScenario(challenge.ScenarioPath);
        string? dayPath = DayScenarioPath(env);
        TraceScenario? day = dayPath is not null && File.Exists(dayPath) ? ReplayLoader.LoadScenario(dayPath) : null;

        var hitsA = Run(scenario, merged, "challenge", ids, clock, env.Budget);
        var hitsB = day is null ? new List<ChallengeRuleHit>() : Run(day, merged, "developer day", ids, clock, env.Budget);
        var hits = hitsA.Concat(hitsB).ToList();

        var names = NameOf(scenario);
        string Who(int pid) => names.TryGetValue(pid, out var n) && n.Length > 0 ? $"pid {pid} ({n})" : $"pid {pid}";
        string WhoDay(int pid) => day is not null && NameOf(day).TryGetValue(pid, out var n) && n.Length > 0 ? $"pid {pid} ({n})" : $"pid {pid}";

        // 5. Fires on the attack.
        var attackFlagged = challenge.AttackPids.Where(p => hitsA.Any(h => h.Pid == p)).ToList();
        var attackMissed = challenge.AttackPids.Except(attackFlagged).ToList();
        bool fires = attackMissed.Count == 0;
        parts.Add(Part("fires", "It flags the attack process", 30, fires, fires
            ? $"Your rule flagged the attack process ({string.Join(" and ", challenge.AttackPids.Select(Who))})."
            : $"Your rules did not flag the attack process ({string.Join(" and ", attackMissed.Select(Who))}). Read its events with --events: which field of it is different from the harmless ones, and does your condition really match that text?"));

        // 6. Quiet on the look-alikes.
        var benignFlagged = challenge.BenignPids.Where(p => hitsA.Any(h => h.Pid == p)).ToList();
        bool quietA = benignFlagged.Count == 0;
        parts.Add(Part("quiet-look-alikes", "It leaves the look-alike processes alone", 20, quietA, quietA
            ? $"Your rules left the {challenge.BenignPids.Count} harmless look-alike processes alone."
            : "Your rules also flagged harmless look-alikes: " + string.Join("; ", benignFlagged.Select(p =>
                  $"{Who(p)} by rule '{hitsA.First(h => h.Pid == p).RuleId}'")) +
              ". A rule has to tell the attack from them: what does the attack have that they do not?"));

        // 7. Quiet on the benign day.
        var dayFlagged = hitsB.Select(h => h.Pid).Distinct().OrderBy(p => p).ToList();
        bool quietB = day is not null && dayFlagged.Count == 0;
        parts.Add(Part("quiet-day", "It leaves the benign developer day alone", 15, quietB,
            day is null ? "The benign developer day replay was not found beside the program, so the rule could not be checked against ordinary work. Reinstall BruceEDR to bring it back."
            : quietB ? "Your rules stayed quiet on the benign developer day: a normal morning of builds, archives and backups."
            : "Your rules flagged ordinary work in the benign developer day: " + string.Join("; ", dayFlagged.Take(4).Select(p =>
                  $"{WhoDay(p)} by rule '{hitsB.First(h => h.Pid == p).RuleId}'")) +
              ". A rule that fires on a normal day alerts on work."));

        // 8. Specific. Judged on the rules that caught the attack, or on all of them when none did.
        var catching = usable.Where(r => hitsA.Any(h => h.RuleId.Equals(r.Id, StringComparison.OrdinalIgnoreCase) && challenge.AttackPids.Contains(h.Pid))).ToList();
        parts.Add(Specific(catching, scenario, day, clock, env.Budget, hitsA, hitsB));

        // 9. Description and ATT&CK ids; score.
        var judged = catching.Count > 0 ? catching : usable;
        parts.Add(Documented(challenge, judged));
        parts.Add(ScoreSense(judged));

        return Build(challenge, parts, problems, notes, usable.Select(r => r.Id).ToList(), hits,
            attackFlagged, attackMissed, benignFlagged, dayFlagged);
    }

    private static ChallengePart Part(string key, string name, int points, bool passed, string message)
        => new(key, name, points, passed ? points : 0, passed, message);

    private static ChallengeGrade Build(RuleChallenge challenge, List<ChallengePart> parts, IReadOnlyList<string> problems, IReadOnlyList<string> notes,
        IReadOnlyList<string> ruleIds, IReadOnlyList<ChallengeRuleHit> hits, IReadOnlyList<int> attackFlagged, IReadOnlyList<int> attackMissed,
        IReadOnlyList<int> benignFlagged, IReadOnlyList<int> dayFlagged)
    {
        int total = parts.Sum(p => p.Earned);
        bool gate = parts.Where(p => p.Key is "fires" or "quiet-look-alikes" or "quiet-day").All(p => p.Passed);
        return new ChallengeGrade
        {
            ChallengeId = challenge.Id,
            Total = total,
            Passed = total >= PassMark && gate,
            Parts = parts,
            RuleProblems = problems,
            Notes = notes,
            RuleIds = ruleIds,
            Hits = hits,
            AttackPidsFlagged = attackFlagged,
            AttackPidsMissed = attackMissed,
            BenignPidsFlagged = benignFlagged,
            DayPidsFlagged = dayFlagged
        };
    }

    private static ChallengeGrade Rejected(RuleChallenge challenge, IReadOnlyList<string> problems)
    {
        var parts = new List<ChallengePart>
        {
            Part("loads", "The rule loads and is valid", 15, false, problems[0] + (problems.Count > 1 ? $" ({problems.Count} problems in all.)" : "")),
            Part("fires", "It flags the attack process", 30, false, "Nothing was run, because the rule file was refused."),
            Part("quiet-look-alikes", "It leaves the look-alike processes alone", 20, false, "Nothing was run, because the rule file was refused."),
            Part("quiet-day", "It leaves the benign developer day alone", 15, false, "Nothing was run, because the rule file was refused."),
            Part("specific", "It is specific", 10, false, "Nothing was run, because the rule file was refused."),
            Part("documented", "It has a description and ATT&CK ids", 5, false, "Nothing was run, because the rule file was refused."),
            Part("score", "Its score fits one rule", 5, false, "Nothing was run, because the rule file was refused.")
        };
        return Build(challenge, parts, problems, new List<string>(), Array.Empty<string>(), Array.Empty<ChallengeRuleHit>(),
            Array.Empty<int>(), challenge.AttackPids, Array.Empty<int>(), Array.Empty<int>());
    }

    private static ChallengeGrade Failed(RuleChallenge challenge, bool loaded, string message)
    {
        var parts = new List<ChallengePart>
        {
            Part("loads", "The rule loads and is valid", 15, loaded, loaded ? "Your rule file loaded." : message),
            Part("fires", "It flags the attack process", 30, false, message),
            Part("quiet-look-alikes", "It leaves the look-alike processes alone", 20, false, message),
            Part("quiet-day", "It leaves the benign developer day alone", 15, false, message),
            Part("specific", "It is specific", 10, false, message),
            Part("documented", "It has a description and ATT&CK ids", 5, false, message),
            Part("score", "Its score fits one rule", 5, false, message)
        };
        return Build(challenge, parts, new List<string> { message }, new List<string>(), Array.Empty<string>(), Array.Empty<ChallengeRuleHit>(),
            Array.Empty<int>(), challenge.AttackPids, Array.Empty<int>(), Array.Empty<int>());
    }

    // ------------------------------------------------------------------ limits

    /// <summary>What makes a rule file too big or too clever to read, before any of it is parsed as rules. Empty when it is fine.</summary>
    public static IReadOnlyList<string> LimitProblems(string? text)
    {
        var problems = new List<string>();
        if (string.IsNullOrWhiteSpace(text))
        {
            problems.Add($"The rule file is empty ({Source}).");
            return problems;
        }
        int bytes = Encoding.UTF8.GetByteCount(text);
        if (bytes > MaxBytes)
        {
            problems.Add($"The rule file is {bytes / 1024} KB; a challenge reads at most {MaxBytes / 1024} KB. A detection rule is a few lines: if yours is much longer, it is probably doing too much.");
            return problems;
        }

        JsonDocument doc;
        try
        {
            doc = JsonDocument.Parse(text, new JsonDocumentOptions { AllowTrailingCommas = true, CommentHandling = JsonCommentHandling.Skip, MaxDepth = 32 });
        }
        catch (Exception)
        {
            return problems;   // the engine's loader reports a file that is not JSON, with the line
        }
        using (doc)
        {
            var entries = new List<JsonElement>();
            var root = doc.RootElement;
            if (root.ValueKind == JsonValueKind.Array) entries.AddRange(root.EnumerateArray());
            else if (root.ValueKind == JsonValueKind.Object && Prop(root, "rules") is { ValueKind: JsonValueKind.Array } arr) entries.AddRange(arr.EnumerateArray());
            else if (root.ValueKind == JsonValueKind.Object) entries.Add(root);

            if (entries.Count > MaxRules)
            {
                problems.Add($"The rule file holds {entries.Count} rules; a challenge reads at most {MaxRules}.");
                return problems;
            }
            for (int i = 0; i < entries.Count; i++)
            {
                var rule = entries[i];
                if (rule.ValueKind != JsonValueKind.Object) continue;
                string label = Prop(rule, "id") is { ValueKind: JsonValueKind.String } idEl && idEl.GetString() is { Length: > 0 } id && id.Length <= 80 ? $"rule '{id}'" : $"rule {i + 1}";
                foreach (var p in rule.EnumerateObject())
                    if (p.Value.ValueKind == JsonValueKind.String && (p.Value.GetString()?.Length ?? 0) > MaxText)
                        problems.Add($"In {label}, the field '{Trunc(p.Name)}' is longer than {MaxText} characters ({Source}).");
                if (Prop(rule, "detection") is not { ValueKind: JsonValueKind.Array } clauses) continue;
                if (clauses.GetArrayLength() > MaxClauses)
                    problems.Add($"In {label}, 'detection' has {clauses.GetArrayLength()} clauses; a challenge reads at most {MaxClauses} ({Source}).");
                int c = 0;
                foreach (var clause in clauses.EnumerateArray())
                {
                    c++;
                    if (clause.ValueKind != JsonValueKind.Object) continue;
                    foreach (string list in new[] { "all", "none" })
                    {
                        if (Prop(clause, list) is not { ValueKind: JsonValueKind.Array } conditions) continue;
                        if (conditions.GetArrayLength() > MaxConditions)
                            problems.Add($"In {label}, detection[{c - 1}].{list} has {conditions.GetArrayLength()} conditions; a challenge reads at most {MaxConditions} ({Source}).");
                        int k = 0;
                        foreach (var cond in conditions.EnumerateArray())
                        {
                            if (cond.ValueKind == JsonValueKind.Object)
                            {
                                if (Prop(cond, "value") is { ValueKind: JsonValueKind.String } v && (v.GetString()?.Length ?? 0) > MaxPatternLength)
                                    problems.Add($"In {label}, detection[{c - 1}].{list}[{k}].value is {v.GetString()!.Length} characters; a pattern or value may be at most {MaxPatternLength}. A long pattern is slow and hard to read: say less ({Source}).");
                                if (Prop(cond, "values") is { ValueKind: JsonValueKind.Array } vs)
                                {
                                    if (vs.GetArrayLength() > MaxValues)
                                        problems.Add($"In {label}, detection[{c - 1}].{list}[{k}].values has {vs.GetArrayLength()} entries; at most {MaxValues} ({Source}).");
                                    foreach (var item in vs.EnumerateArray())
                                        if (item.ValueKind == JsonValueKind.String && (item.GetString()?.Length ?? 0) > MaxPatternLength)
                                        {
                                            problems.Add($"In {label}, detection[{c - 1}].{list}[{k}].values holds an entry longer than {MaxPatternLength} characters ({Source}).");
                                            break;
                                        }
                                }
                            }
                            k++;
                        }
                    }
                }
            }
        }
        return problems.Take(10).ToList();
    }

    private static string Trunc(string s) => s.Length <= 40 ? s : s[..40] + "...";

    private static JsonElement? Prop(JsonElement obj, string name)
    {
        foreach (var p in obj.EnumerateObject())
            if (string.Equals(p.Name, name, StringComparison.OrdinalIgnoreCase)) return p.Value;
        return null;
    }

    // ------------------------------------------------------------------ replays

    private static RuleSet LoadShipped(RuleChallengeEnvironment env)
    {
        string? dir = env.RulesDirectory ?? BruceEDR.Hosting.SelfTest.Resolve(null, "rules/detection");
        if (dir is null || !Directory.Exists(dir))
            throw new InvalidOperationException("the shipped rule packs (rules\\detection) were not found");
        var set = RuleEngine.LoadDirectory(dir);
        if (set.Rules.Count == 0 || set.BlockingErrors.Any())
            throw new InvalidOperationException("the shipped rule packs did not load");
        string? sigmaDir = env.SigmaDirectory ?? BruceEDR.Hosting.SelfTest.Resolve(null, SigmaLoader.DefaultFolder);
        return sigmaDir is not null && Directory.Exists(sigmaDir) ? SigmaLoader.Merge(set, SigmaLoader.LoadDirectory(sigmaDir)) : set;
    }

    private static string? DayScenarioPath(RuleChallengeEnvironment env)
    {
        string? dir = env.ScenariosDirectory ?? RuleChallengeCatalog.DefaultScenariosDirectory();
        return dir is null ? null : Path.Combine(dir, DayFile);
    }

    private static Dictionary<int, string> NameOf(TraceScenario scenario)
    {
        var map = new Dictionary<int, string>();
        foreach (var step in scenario.Events)
            if (step.Signal.Kind == SignalKind.ProcessStart && !map.ContainsKey(step.Signal.Pid)) map[step.Signal.Pid] = step.Signal.ProcessName;
        return map;
    }

    /// <summary>Plays a replay through the engine and returns each time one of <paramref name="ids"/> added points to a process.</summary>
    private static List<ChallengeRuleHit> Run(TraceScenario scenario, RuleSet rules, string label, HashSet<string> ids, Stopwatch clock, TimeSpan budget)
    {
        var engine = new IncidentEngine(scenario, rules);
        var hits = new List<ChallengeRuleHit>();
        foreach (var step in scenario.Events)
        {
            // One signal is bounded by the engine itself (25 ms a pattern, 250 ms a signal); this bounds all of them.
            if (clock.Elapsed > budget) throw new TooSlowException();
            foreach (var h in engine.Feed(step).Hits)
                if (h.Points > 0 && ids.Contains(h.RuleId))
                    hits.Add(new ChallengeRuleHit(label, h.Pid, h.ProcessName, h.RuleId, h.Points));
        }
        return hits;
    }

    // ------------------------------------------------------------------ specific

    /// <summary>
    /// The fields that say what a process is called, where it is or who started it. A condition on one of them describes the
    /// program, not what the program does.
    /// </summary>
    private static bool IsIdentity(string field)
        => RuleFields.TryResolve(field, out var f) && f is RuleField.ProcessName or RuleField.ImagePath or RuleField.FileName
            or RuleField.ParentName or RuleField.Ancestry or RuleField.User or RuleField.Pid or RuleField.ParentPid or RuleField.TargetPid
            or RuleField.Kind or RuleField.Platform or RuleField.Trusted
            // Who signed the program and where it is installed say who it is, not what it did; so do the same facts about its parent.
            or RuleField.Browser or RuleField.SignedProgram or RuleField.InstalledProgram
            or RuleField.ParentPath or RuleField.ParentSigned or RuleField.ParentInstalled;

    /// <summary>
    /// Specific means: take away everything a rule says except names (the program, its path, its parents, who ran it), and it
    /// would flag processes in the two replays that it does not flag now. That is, the rule's other conditions and its
    /// exclusions do work that a name cannot. A rule on a name or a path alone flags exactly what the stripped rule flags and is
    /// not specific; so is a rule whose only other condition is the whole command line of the sample, which is a copy and not
    /// a pattern. A rule with no name at all is stripped to "any event of its kinds", which flags far more, so it is specific.
    /// </summary>
    private static ChallengePart Specific(List<DetectionRule> catching, TraceScenario scenario, TraceScenario? day, Stopwatch clock, TimeSpan budget,
        List<ChallengeRuleHit> hitsA, List<ChallengeRuleHit> hitsB)
    {
        const string name = "It is specific";
        if (catching.Count == 0)
            return Part("specific", name, 10, false, "No rule flagged the attack, so there was nothing to judge.");

        var reduced = new List<DetectionRule>();
        foreach (var rule in catching)
        {
            // The sample's own command line, copied, is not a pattern.
            var behaviour = rule.Detection.SelectMany(c => c.All).Where(c => !IsIdentity(c.Field)).ToList();
            if (behaviour.Count > 0 && behaviour.All(c => RuleFields.TryResolve(c.Field, out var f) && f == RuleField.CommandLine && c.Op is MatchOp.Equals or MatchOp.In))
                return Part("specific", name, 10, false,
                    $"Rule '{rule.Id}' matches one exact command line, which is a copy of this sample and not a pattern. An attacker changes one character and walks past it. Match the part of the line that has to be there.");

            reduced.Add(rule with
            {
                Id = rule.Id + "~names",
                Enabled = true,
                OncePerProcess = true,
                Score = Math.Max(1, rule.Score),
                Detection = rule.Detection.Select(ReduceToNames).ToList()
            });
        }

        var set = new RuleSet(reduced, Array.Empty<RuleValidationError>());
        var ids = reduced.Select(r => r.Id).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var nameHitsA = Run(scenario, set, "challenge", ids, clock, budget);
        var nameHitsB = day is null ? new List<ChallengeRuleHit>() : Run(day, set, "developer day", ids, clock, budget);

        foreach (var rule in catching)
        {
            string reducedId = rule.Id + "~names";
            var own = hitsA.Where(h => h.RuleId.Equals(rule.Id, StringComparison.OrdinalIgnoreCase)).Select(h => ("c", h.Pid))
                .Concat(hitsB.Where(h => h.RuleId.Equals(rule.Id, StringComparison.OrdinalIgnoreCase)).Select(h => ("d", h.Pid))).ToHashSet();
            var stripped = nameHitsA.Where(h => h.RuleId == reducedId).Select(h => ("c", h.Pid))
                .Concat(nameHitsB.Where(h => h.RuleId == reducedId).Select(h => ("d", h.Pid))).ToHashSet();
            int extra = stripped.Count(s => !own.Contains(s));
            if (extra == 0)
                return Part("specific", name, 10, false,
                    $"Rule '{rule.Id}' flags the same processes when everything but names is taken away, so its other conditions change nothing. A program name or a path says what a process is called, not what it does: say what it does.");
        }
        return Part("specific", name, 10, true, catching.Count == 1
            ? $"Rule '{catching[0].Id}' needs more than a name: with its other conditions removed it would flag harmless processes as well."
            : "Every rule that caught the attack needs more than a name: with its other conditions removed it would flag harmless processes as well.");
    }

    private static RuleClause ReduceToNames(RuleClause clause)
    {
        var keep = clause.All.Where(c => IsIdentity(c.Field)).ToList();
        if (keep.Count == 0) keep.Add(new RuleCondition { Field = "kind", Op = MatchOp.Exists });
        return new RuleClause { All = keep, None = Array.Empty<RuleCondition>() };
    }

    // ------------------------------------------------------------------ documented, score

    private static readonly Regex TechniqueId = new(@"^T\d{4}(\.\d{3})?$", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase);

    private static ChallengePart Documented(RuleChallenge challenge, List<DetectionRule> judged)
    {
        const string name = "It has a description and ATT&CK ids";
        foreach (var r in judged)
        {
            if (r.Description.Trim().Length < 30)
                return Part("documented", name, 5, false,
                    $"Rule '{r.Id}' has no real description. Write what it means and what an analyst should check next, in a sentence or two (at least 30 characters).");
            if (!r.Techniques.Any(t => TechniqueId.IsMatch(t.Trim())))
                return Part("documented", name, 5, false,
                    $"Rule '{r.Id}' names no ATT&CK technique. Add the id of the technique it detects to 'techniques', for example [\"{challenge.Techniques[0]}\"].");
        }
        bool matches = judged.Any(r => r.Techniques.Any(t => challenge.Techniques.Any(c => t.Trim().StartsWith(c.Split('.')[0], StringComparison.OrdinalIgnoreCase))));
        return Part("documented", name, 5, true, matches
            ? "Every rule has a description and an ATT&CK technique."
            : $"Every rule has a description and an ATT&CK technique. (This challenge is about {string.Join(" and ", challenge.Techniques)}; check you named the technique you meant.)");
    }

    private static ChallengePart ScoreSense(List<DetectionRule> judged)
    {
        const string name = "Its score fits one rule";
        foreach (var r in judged)
        {
            if (r.Score >= ContainScore)
                return Part("score", name, 5, false,
                    $"Rule '{r.Id}' scores {r.Score}. {ContainScore} is the contain score: a process that reaches it from this one rule is frozen on the strength of a single pattern. Very few patterns justify that; score a single rule {MinScore} to {MaxScore} and let rules that agree add up.");
            if (r.Score > MaxScore)
                return Part("score", name, 5, false,
                    $"Rule '{r.Id}' scores {r.Score}, so one more small hit would reach the contain score ({ContainScore}). Keep a single rule at {MinScore} to {MaxScore}.");
            if (r.Score <= 0)
                return Part("score", name, 5, false,
                    $"Rule '{r.Id}' scores {r.Score}. A rule that adds nothing or takes points away is an exception to other rules, not a detection. Give it {MinScore} to {MaxScore}.");
            if (r.Score < MinScore)
                return Part("score", name, 5, false,
                    $"Rule '{r.Id}' scores {r.Score}, too little to matter on its own: a warning starts at 40 under the aggressive setting. Use {MinScore} to {MaxScore}.");
        }
        return Part("score", name, 5, true,
            judged.Count == 1 ? $"A score of {judged[0].Score} fits a single rule: it asks an analyst to look and cannot contain a process alone."
                              : $"The scores fit single rules ({MinScore} to {MaxScore}): they ask an analyst to look and cannot contain a process alone.");
    }
}
