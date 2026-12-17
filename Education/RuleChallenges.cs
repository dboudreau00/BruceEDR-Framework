using System.Globalization;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.RegularExpressions;
using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Replay;

namespace BruceEDR.Education;

/// <summary>The reference answer to a challenge. Shown only when the learner asks for it (<see cref="RuleChallengeChecker.Reveal"/>).</summary>
/// <param name="RuleJson">A single rule in the rule JSON format, indented. Saved to a file it is a valid input for the checker.</param>
/// <param name="Note">Why the rule is specific enough, and what it still misses.</param>
public sealed record ChallengeSolution(string RuleJson, string Note);

/// <summary>One line of the telemetry a challenge replay shows the learner, in the words of the event.</summary>
/// <param name="At">Time from the start of the replay.</param>
/// <param name="Kind">The signal kind a rule's <c>kinds</c> list names, for example ProcessStart or RegistryWrite.</param>
/// <param name="Pid">The process the event is about.</param>
/// <param name="ParentPid">The process that started it (process starts only; 0 otherwise).</param>
/// <param name="ProcessName">The program's file name.</param>
/// <param name="ImagePath">Where the program's file is (process starts only).</param>
/// <param name="Text">What the event says: the command line, the registry key, the file path.</param>
/// <param name="Value">The registry value name, for a registry write; empty otherwise.</param>
public sealed record ChallengeEvent(TimeSpan At, string Kind, int Pid, int ParentPid, string ProcessName, string ImagePath, string Text, string Value);

/// <summary>
/// One rule-writing challenge: a replayed attack that no shipped rule scores, a brief in plain words, three hints, and the
/// reference rule. <see cref="AttackPids"/>, <see cref="BenignPids"/> and the solution are the answer key: a screen must not
/// show them before the learner asks (<see cref="RuleChallengeChecker.Reveal"/> for the solution).
/// </summary>
public sealed record RuleChallenge
{
    public string Id { get; init; } = "";
    /// <summary>1 to 99; the challenges are shown in this order, easiest first.</summary>
    public int Order { get; init; }
    public string Title { get; init; } = "";
    /// <summary>MITRE ATT&amp;CK ids the behaviour belongs to.</summary>
    public IReadOnlyList<string> Techniques { get; init; } = Array.Empty<string>();
    /// <summary>What happened and what the learner must catch, in plain words. Never the answer.</summary>
    public string Brief { get; init; } = "";
    /// <summary>The replay's file name under <c>Replay/scenarios/challenges</c>.</summary>
    public string Scenario { get; init; } = "";
    /// <summary>The processes the rule must flag. Answer key.</summary>
    public IReadOnlyList<int> AttackPids { get; init; } = Array.Empty<int>();
    /// <summary>Look-alike processes in the same replay that the rule must not flag. Answer key.</summary>
    public IReadOnlyList<int> BenignPids { get; init; } = Array.Empty<int>();
    /// <summary>Exactly three, each more help than the one before; the last is nearly the answer.</summary>
    public IReadOnlyList<string> Hints { get; init; } = Array.Empty<string>();
    public string File { get; init; } = "";
    public string ScenarioPath { get; init; } = "";
    internal ChallengeSolution Solution { get; init; } = new("", "");
}

/// <summary>
/// Loads the rule-writing challenges. A challenge is one JSON file (<c>Education/challenges/rc-NN-slug.json</c>) naming a replay
/// under <c>Replay/scenarios/challenges</c>. Fails closed like <see cref="ExerciseCatalog"/>: a file with any problem is not
/// loaded and every problem is reported with the file and the field.
/// </summary>
/// <remarks>
/// The replays are ordinary trace files, so <c>--selftest</c> replays them (they carry no expectations on purpose). They are
/// not education incidents: <see cref="ExerciseCatalog"/> reads only <c>Replay/scenarios/education</c> and requires an
/// exercise record, and the desktop app's replay list reads only the scenarios folder and that one.
/// </remarks>
public static class RuleChallengeCatalog
{
    /// <summary>Where the challenge definitions ship, relative to the program folder.</summary>
    public const string RelativeDirectory = "Education/challenges";

    /// <summary>Where the replays ship, relative to the program folder.</summary>
    public const string RelativeScenarioDirectory = "Replay/scenarios/challenges";

    /// <summary>The longest definition file read, in bytes.</summary>
    public const int MaxFileBytes = 64 * 1024;

    /// <summary>The shipped definitions folder, or null when absent.</summary>
    public static string? DefaultDirectory() => BruceEDR.Hosting.SelfTest.Resolve(null, RelativeDirectory);

    /// <summary>The shipped <c>Replay/scenarios</c> folder (the challenge replays are in its <c>challenges</c> folder), or null.</summary>
    public static string? DefaultScenariosDirectory() => BruceEDR.Hosting.SelfTest.Resolve(null, "Replay/scenarios");

    private static readonly string[] KnownFields =
    {
        "id", "order", "title", "techniques", "brief", "scenario", "attackPids", "benignPids", "hints", "solution", "solutionNote"
    };

    private static readonly Regex IdPattern = new(@"^rc-\d{2}$", RegexOptions.CultureInvariant);
    private static readonly Regex TechniquePattern = new(@"^T\d{4}(\.\d{3})?$", RegexOptions.CultureInvariant);

    /// <summary>
    /// The challenges shipped beside the program, or found by walking up from a source build. Empty, with the reason in
    /// <paramref name="problems"/>, when the folders are missing.
    /// </summary>
    public static IReadOnlyList<RuleChallenge> LoadShipped(out IReadOnlyList<string> problems) => Load(null, out problems);

    /// <summary>The challenges from the folders <paramref name="env"/> names (the shipped ones where it names none).</summary>
    public static IReadOnlyList<RuleChallenge> Load(RuleChallengeEnvironment? env, out IReadOnlyList<string> problems)
    {
        string? dir = env?.ChallengesDirectory ?? DefaultDirectory();
        string? scenarios = env?.ScenariosDirectory ?? DefaultScenariosDirectory();
        if (dir is null || !Directory.Exists(dir))
        {
            problems = new[] { $"The rule challenges were not found ({RelativeDirectory} beside BruceEDR.exe). Reinstall BruceEDR to bring them back." };
            return Array.Empty<RuleChallenge>();
        }
        if (scenarios is null || !Directory.Exists(scenarios))
        {
            problems = new[] { "The replay scenarios were not found (Replay/scenarios beside BruceEDR.exe). Reinstall BruceEDR to bring them back." };
            return Array.Empty<RuleChallenge>();
        }
        return LoadDirectory(dir, scenarios, out problems);
    }

    /// <summary>Every challenge in <paramref name="dir"/>, in their stated order. Files with problems are left out and named in <paramref name="problems"/>.</summary>
    /// <param name="scenariosDir">The <c>Replay/scenarios</c> folder; each challenge's replay is read from its <c>challenges</c> folder.</param>
    public static IReadOnlyList<RuleChallenge> LoadDirectory(string dir, string scenariosDir, out IReadOnlyList<string> problems)
    {
        var all = new List<string>();
        var list = new List<RuleChallenge>();
        string[] files;
        try { files = Directory.GetFiles(dir, "*.json", SearchOption.TopDirectoryOnly); }
        catch (Exception ex)
        {
            problems = new[] { $"{dir}: {ex.Message}" };
            return list;
        }
        Array.Sort(files, StringComparer.OrdinalIgnoreCase);
        foreach (var f in files)
        {
            string name = Path.GetFileName(f);
            if (name.StartsWith('_')) continue;
            var challenge = Load(f, scenariosDir, out var p);
            all.AddRange(p.Select(x => $"{name}: {x}"));
            if (challenge is not null) list.Add(challenge);
        }
        foreach (var dup in list.GroupBy(c => c.Id, StringComparer.OrdinalIgnoreCase).Where(g => g.Count() > 1))
            all.Add($"challenge id {dup.Key} is used by {string.Join(" and ", dup.Select(c => c.File))}");
        foreach (var dup in list.GroupBy(c => c.Order).Where(g => g.Count() > 1))
            all.Add($"challenge order {dup.Key} is used by {string.Join(" and ", dup.Select(c => c.File))}");
        problems = all;
        var dupIds = list.GroupBy(c => c.Id, StringComparer.OrdinalIgnoreCase).Where(g => g.Count() > 1).Select(g => g.Key).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var dupOrders = list.GroupBy(c => c.Order).Where(g => g.Count() > 1).Select(g => g.Key).ToHashSet();
        return list.Where(c => !dupIds.Contains(c.Id) && !dupOrders.Contains(c.Order)).OrderBy(c => c.Order).ToList();
    }

    /// <summary>One challenge file, or null when it has a problem (all of them in <paramref name="problems"/>).</summary>
    public static RuleChallenge? Load(string path, string scenariosDir, out IReadOnlyList<string> problems)
    {
        var errors = new List<string>();
        string text;
        try
        {
            var info = new FileInfo(path);
            if (info.Length > MaxFileBytes)
            {
                problems = new[] { $"the file is {info.Length} bytes; a challenge file is read up to {MaxFileBytes} bytes" };
                return null;
            }
            text = System.IO.File.ReadAllText(path);
        }
        catch (Exception ex)
        {
            problems = new[] { ex.Message };
            return null;
        }

        var challenge = Parse(text, Path.GetFileName(path), scenariosDir, errors);
        problems = errors;
        return errors.Count == 0 ? challenge : null;
    }

    private static RuleChallenge? Parse(string text, string fileName, string scenariosDir, List<string> errors)
    {
        JsonDocument doc;
        try { doc = JsonDocument.Parse(text, new JsonDocumentOptions { MaxDepth = 16 }); }
        catch (JsonException ex) { errors.Add($"not valid JSON ({ex.Message})"); return null; }

        using (doc)
        {
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                errors.Add("the file must hold one JSON object");
                return null;
            }

            foreach (var p in root.EnumerateObject())
                if (!KnownFields.Contains(p.Name, StringComparer.Ordinal))
                    errors.Add($"{p.Name}: not a field a challenge has (the fields are {string.Join(", ", KnownFields)})");

            string id = Str(root, "id", errors);
            if (id.Length > 0)
            {
                if (!IdPattern.IsMatch(id)) errors.Add("id: must look like rc-01 (rc, a dash and two digits)");
                else if (!fileName.StartsWith(id + "-", StringComparison.Ordinal))
                    errors.Add($"id: the file name must start with the id ({id}-), found {fileName}");
            }

            int order = Int(root, "order", errors, min: 1, max: 99);
            string title = Str(root, "title", errors, maxLength: 80);
            var techniques = StrList(root, "techniques", errors, min: 1, max: 6, maxLength: 12);
            foreach (var t in techniques)
                if (!TechniquePattern.IsMatch(t)) errors.Add($"techniques: '{t}' is not an ATT&CK id such as T1490 or T1059.001");
            string brief = Str(root, "brief", errors, maxLength: 2000);
            if (brief.Length is > 0 and < 120) errors.Add("brief: too short to say what happened and what to catch (at least 120 characters)");
            string scenario = Str(root, "scenario", errors, maxLength: 80);
            if (scenario.Length > 0 && (scenario != Path.GetFileName(scenario) || !scenario.EndsWith(".jsonl", StringComparison.OrdinalIgnoreCase)))
                errors.Add("scenario: must be a plain file name ending in .jsonl, with no folder");
            var attack = IntList(root, "attackPids", errors, min: 1, max: 6);
            var benign = IntList(root, "benignPids", errors, min: 1, max: 12);
            foreach (int p in attack.Intersect(benign)) errors.Add($"attackPids: pid {p} is also in benignPids");
            var hints = StrList(root, "hints", errors, min: 3, max: 3, maxLength: 1200);
            if (root.TryGetProperty("hints", out var hintEl) && hintEl.ValueKind == JsonValueKind.Array && hintEl.GetArrayLength() != 3)
                errors.Add($"hints: there must be exactly 3, found {hintEl.GetArrayLength()}");
            string note = Str(root, "solutionNote", errors, maxLength: 3000);

            // The reference rule has to load through the engine's own loader without a single blocking problem.
            string solutionJson = "";
            if (!root.TryGetProperty("solution", out var sol)) errors.Add("solution: missing");
            else if (sol.ValueKind != JsonValueKind.Object) errors.Add("solution: must be one rule object");
            else
            {
                solutionJson = JsonSerializer.Serialize(sol, new JsonSerializerOptions
                {
                    WriteIndented = true,
                    Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
                });
                var set = RuleEngine.ParseJson(solutionJson, "solution");
                foreach (var e in set.BlockingErrors) errors.Add($"solution: {e}");
                if (set.Rules.Count != 1 && !set.BlockingErrors.Any()) errors.Add("solution: must be exactly one rule");
            }

            // The replay: it must load without a dropped line and hold every pid the challenge names.
            string scenarioPath = scenario.Length == 0 ? "" : Path.Combine(scenariosDir, "challenges", scenario);
            if (scenarioPath.Length > 0 && errors.All(e => !e.StartsWith("scenario:", StringComparison.Ordinal)))
            {
                if (!System.IO.File.Exists(scenarioPath)) errors.Add($"scenario: {scenario} was not found in {Path.Combine(scenariosDir, "challenges")}");
                else
                {
                    try
                    {
                        var loaded = ReplayLoader.Load(scenarioPath);
                        foreach (var w in loaded.Warnings.Take(5)) errors.Add($"scenario: {scenario}: {w}");
                        var started = loaded.Scenario.Events.Where(e => e.Signal.Kind == SignalKind.ProcessStart).Select(e => e.Signal.Pid).ToHashSet();
                        foreach (int p in attack.Where(p => !started.Contains(p))) errors.Add($"attackPids: pid {p} never starts in {scenario}");
                        foreach (int p in benign.Where(p => !started.Contains(p))) errors.Add($"benignPids: pid {p} never starts in {scenario}");
                        if (loaded.Scenario.Events.Count == 0) errors.Add($"scenario: {scenario} holds no event");
                    }
                    catch (Exception ex)
                    {
                        errors.Add($"scenario: {scenario} could not be read ({ex.Message})");
                    }
                }
            }

            if (errors.Count > 0) return null;
            return new RuleChallenge
            {
                Id = id,
                Order = order,
                Title = title,
                Techniques = techniques,
                Brief = brief,
                Scenario = scenario,
                AttackPids = attack,
                BenignPids = benign,
                Hints = hints,
                File = fileName,
                ScenarioPath = scenarioPath,
                Solution = new ChallengeSolution(solutionJson, note)
            };
        }
    }

    // --------------------------------------------------------------- lookups

    /// <summary>
    /// The challenge named <paramref name="key"/>: its id (<c>rc-01</c>, any case) or its number (<c>1</c>, <c>01</c>).
    /// Null when there is none.
    /// </summary>
    public static RuleChallenge? Find(IReadOnlyList<RuleChallenge> challenges, string? key)
    {
        if (challenges is null || string.IsNullOrWhiteSpace(key)) return null;
        key = key.Trim();
        var byId = challenges.FirstOrDefault(c => string.Equals(c.Id, key, StringComparison.OrdinalIgnoreCase));
        if (byId is not null) return byId;
        return int.TryParse(key, NumberStyles.None, CultureInfo.InvariantCulture, out int n) ? challenges.FirstOrDefault(c => c.Order == n) : null;
    }

    /// <summary>Hint <paramref name="number"/> (1 to 3), or null when there is no such hint.</summary>
    public static string? Hint(RuleChallenge challenge, int number)
        => challenge is not null && number >= 1 && number <= challenge.Hints.Count ? challenge.Hints[number - 1] : null;

    /// <summary>
    /// The telemetry the learner reads to write the rule: every event of the replay except process stops, in time order, with
    /// nothing marking which process is the attacker. Empty when the replay cannot be read.
    /// </summary>
    public static IReadOnlyList<ChallengeEvent> Events(RuleChallenge challenge)
    {
        if (challenge is null) return Array.Empty<ChallengeEvent>();
        try
        {
            var scenario = ReplayLoader.LoadScenario(challenge.ScenarioPath);
            var list = new List<ChallengeEvent>();
            foreach (var step in scenario.Events)
            {
                var s = step.Signal;
                if (s.Kind == SignalKind.ProcessStop) continue;
                bool start = s.Kind == SignalKind.ProcessStart;
                string text = s.Kind switch
                {
                    SignalKind.ProcessStart => s.CommandLine,
                    SignalKind.RegistryWrite => s.RegistryKey ?? "",
                    SignalKind.DnsQuery => s.Domain ?? "",
                    SignalKind.NetworkConnect => $"{s.RemoteAddress}:{s.RemotePort}",
                    SignalKind.ScriptContent => s.ScriptText ?? "",
                    SignalKind.NamedPipe => s.PipeName ?? "",
                    _ => s.FilePath ?? ""
                };
                list.Add(new ChallengeEvent(step.At, s.Kind.ToString(), s.Pid, start ? s.ParentPid : 0, s.ProcessName,
                    start ? s.ImagePath : "", text, s.RegistryValue ?? ""));
            }
            return list;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
        {
            return Array.Empty<ChallengeEvent>();
        }
    }

    // --------------------------------------------------------------- field readers

    private static string Str(JsonElement o, string name, List<string> errors, int maxLength = 200)
    {
        if (!o.TryGetProperty(name, out var el)) { errors.Add($"{name}: missing"); return ""; }
        if (el.ValueKind != JsonValueKind.String) { errors.Add($"{name}: must be text"); return ""; }
        string v = el.GetString() ?? "";
        if (string.IsNullOrWhiteSpace(v)) { errors.Add($"{name}: is empty"); return ""; }
        if (v.Length > maxLength) errors.Add($"{name}: is {v.Length} characters; the most is {maxLength}");
        if (v.Contains((char)0x2014) || v.Contains((char)0x2013)) errors.Add($"{name}: contains a long dash; use a plain hyphen or reword");
        return v.Trim();
    }

    private static int Int(JsonElement o, string name, List<string> errors, int min, int max)
    {
        if (!o.TryGetProperty(name, out var el)) { errors.Add($"{name}: missing"); return 0; }
        if (el.ValueKind != JsonValueKind.Number || !el.TryGetInt32(out int v)) { errors.Add($"{name}: must be a whole number"); return 0; }
        if (v < min || v > max) errors.Add($"{name}: {v} is outside {min} to {max}");
        return v;
    }

    private static List<string> StrList(JsonElement o, string name, List<string> errors, int min, int max, int maxLength)
    {
        var list = new List<string>();
        if (!o.TryGetProperty(name, out var el)) { errors.Add($"{name}: missing"); return list; }
        if (el.ValueKind != JsonValueKind.Array) { errors.Add($"{name}: must be a list"); return list; }
        int i = 0;
        foreach (var item in el.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.String || string.IsNullOrWhiteSpace(item.GetString()))
            {
                errors.Add($"{name}[{i}]: must be non-empty text");
            }
            else
            {
                string v = item.GetString()!.Trim();
                if (v.Length > maxLength) errors.Add($"{name}[{i}]: is {v.Length} characters; the most is {maxLength}");
                if (v.Contains((char)0x2014) || v.Contains((char)0x2013)) errors.Add($"{name}[{i}]: contains a long dash; use a plain hyphen or reword");
                list.Add(v);
            }
            i++;
        }
        if (el.GetArrayLength() < min || el.GetArrayLength() > max)
            errors.Add($"{name}: needs {(min == max ? min.ToString(CultureInfo.InvariantCulture) : $"{min} to {max}")} entries, found {el.GetArrayLength()}");
        return list;
    }

    private static List<int> IntList(JsonElement o, string name, List<string> errors, int min, int max)
    {
        var list = new List<int>();
        if (!o.TryGetProperty(name, out var el)) { errors.Add($"{name}: missing"); return list; }
        if (el.ValueKind != JsonValueKind.Array) { errors.Add($"{name}: must be a list of process ids"); return list; }
        int i = 0;
        foreach (var item in el.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.Number || !item.TryGetInt32(out int v) || v <= 0) errors.Add($"{name}[{i}]: must be a process id above zero");
            else if (list.Contains(v)) errors.Add($"{name}[{i}]: pid {v} is listed twice");
            else list.Add(v);
            i++;
        }
        if (el.GetArrayLength() < min || el.GetArrayLength() > max) errors.Add($"{name}: needs {min} to {max} entries, found {el.GetArrayLength()}");
        return list;
    }
}
