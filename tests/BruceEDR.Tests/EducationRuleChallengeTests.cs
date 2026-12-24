using System.Diagnostics;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Xml.Linq;
using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Detection.Sigma;
using BruceEDR.Education;
using BruceEDR.Hosting;
using BruceEDR.Replay;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// The Mastery rule-writing challenges: they load fail-closed, each replay shows an attack that no shipped rule or built-in
/// check scores, the reference rule earns 100, wrong rules fail the right parts, and hostile rule files fail cleanly.
/// In the replay-alone collection: rule regexes have a 25 ms wall-clock budget that a busy parallel run cannot promise.
/// </summary>
[Collection(ReplayAloneCollection.Name)]
public sealed class EducationRuleChallengeTests : IDisposable
{
    private readonly List<string> _temp = new();

    public void Dispose()
    {
        foreach (var d in _temp) try { Directory.Delete(d, recursive: true); } catch { }
    }

    private static string DefsDir() => TeachingFixtures.RepoFile("Education", "challenges");
    private static string ScenariosDir() => TeachingFixtures.RepoFile("Replay", "scenarios");

    private static RuleChallengeEnvironment Env(IChallengeProgress? progress = null, TimeSpan? budget = null) => new()
    {
        ChallengesDirectory = DefsDir(),
        ScenariosDirectory = ScenariosDir(),
        RulesDirectory = TeachingFixtures.RepoFile("rules", "detection"),
        SigmaDirectory = TeachingFixtures.RepoFile("rules", "sigma"),
        Clock = new ManualClock(new DateTime(2026, 12, 17, 9, 0, 0, DateTimeKind.Utc)),
        Progress = progress,
        Budget = budget ?? TimeSpan.FromSeconds(60)
    };

    private static IReadOnlyList<RuleChallenge> Shipped()
    {
        var list = RuleChallengeCatalog.Load(Env(), out var problems);
        Assert.True(problems.Count == 0, string.Join("\n", problems));
        return list;
    }

    private static RuleChallenge Challenge(string id) => RuleChallengeCatalog.Find(Shipped(), id)!;

    private static ChallengePart Part(ChallengeGrade g, string key) => g.Parts.Single(p => p.Key == key);

    private string NewTemp()
    {
        string d = Path.Combine(Path.GetTempPath(), "bruce-rc-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(d);
        _temp.Add(d);
        return d;
    }

    // ------------------------------------------------------------------ the shipped set

    [Fact]
    public void The_five_challenges_load_in_order_each_with_three_hints_and_a_reference_rule_that_loads()
    {
        var all = Shipped();
        Assert.Equal(new[] { "rc-01", "rc-02", "rc-03", "rc-04", "rc-05" }, all.Select(c => c.Id).ToArray());
        Assert.Equal(new[] { 1, 2, 3, 4, 5 }, all.Select(c => c.Order).ToArray());
        foreach (var c in all)
        {
            Assert.Equal(3, c.Hints.Count);
            Assert.NotEmpty(c.AttackPids);
            Assert.NotEmpty(c.BenignPids);
            var solution = RuleChallengeChecker.Reveal(c);
            var set = RuleEngine.ParseJson(solution.RuleJson, c.Id);
            Assert.Empty(set.BlockingErrors);
            Assert.Single(set.Rules);
            Assert.False(string.IsNullOrWhiteSpace(solution.Note));
        }
    }

    [Fact]
    public void The_challenges_are_found_by_id_in_any_case_or_by_number()
    {
        var all = Shipped();
        Assert.Equal("rc-03", RuleChallengeCatalog.Find(all, "RC-03")!.Id);
        Assert.Equal("rc-03", RuleChallengeCatalog.Find(all, "3")!.Id);
        Assert.Equal("rc-03", RuleChallengeCatalog.Find(all, "03")!.Id);
        Assert.Null(RuleChallengeCatalog.Find(all, "rc-09"));
        Assert.Null(RuleChallengeCatalog.Find(all, ""));
        Assert.Null(RuleChallengeCatalog.Find(all, null));
        Assert.Equal(all[0].Hints[1], RuleChallengeCatalog.Hint(all[0], 2));
        Assert.Null(RuleChallengeCatalog.Hint(all[0], 0));
        Assert.Null(RuleChallengeCatalog.Hint(all[0], 4));
    }

    [Fact]
    public void Each_challenge_replay_is_synthetic_carries_no_expectation_and_is_not_an_education_incident()
    {
        string dir = Path.Combine(ScenariosDir(), "challenges");
        foreach (var c in Shipped())
        {
            var scenario = TraceFormat.Load(Path.Combine(dir, c.Scenario), out var warnings);
            Assert.Empty(warnings);
            Assert.Empty(scenario.Expect);                          // --selftest replays the file but asserts nothing about it
            Assert.DoesNotContain(scenario.Events, e => e.Signal.Kind == SignalKind.NetworkConnect);
            string text = File.ReadAllText(Path.Combine(dir, c.Scenario));
            Assert.DoesNotContain("http", text, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain('\u2014', text);
            Assert.DoesNotContain('\u2013', text);
        }

        // The education catalogue reads only its own folder and requires an exercise record: handed this folder it loads nothing.
        var loaded = ExerciseCatalog.LoadDirectory(dir, out var problems);
        Assert.Empty(loaded);
        Assert.NotEmpty(problems);
        var education = ExerciseCatalog.LoadDirectory(Path.Combine(ScenariosDir(), "education"), out _);
        Assert.DoesNotContain(education, i => i.File.Contains("rc-0", StringComparison.Ordinal));
        // The desktop app lists the scenarios folder and the education folder, never this one.
        Assert.DoesNotContain(ReplayLoader.FindShipped(ScenariosDir()), f => f.Contains("rc-0", StringComparison.Ordinal));
    }

    [Fact]
    public void Nothing_shipped_scores_any_attack_process_so_a_rule_that_does_is_the_learners()
    {
        // If this fails, a shipped rule or built-in check now catches the behaviour: the challenge is solved by the shipped
        // pack and must be replaced by one that is not.
        var rules = Shipped_Rules_With_Sigma();
        foreach (var c in Shipped())
        {
            var scenario = ReplayLoader.LoadScenario(c.ScenarioPath);
            var engine = new IncidentEngine(scenario, rules);
            var hits = new List<RuleHit>();
            foreach (var step in scenario.Events) hits.AddRange(engine.Feed(step).Hits);
            foreach (int pid in c.AttackPids)
            {
                Assert.True(hits.All(h => h.Pid != pid),
                    $"{c.Id} is now solved by the shipped pack: pid {pid} is scored by {string.Join(", ", hits.Where(h => h.Pid == pid).Select(h => h.RuleId))}. Replace the challenge.");
                Assert.Equal(0, engine.Scores()[pid]);
            }
            Assert.DoesNotContain(hits, h => h.Points > 0 && c.BenignPids.Contains(h.Pid));
        }
    }

    private static RuleSet Shipped_Rules_With_Sigma()
        => SigmaLoader.Merge(TeachingFixtures.ShippedRules(), SigmaLoader.LoadDirectory(TeachingFixtures.RepoFile("rules", "sigma")));

    [Fact]
    public void The_brief_and_the_first_two_hints_never_hold_the_answer()
    {
        var give = new Dictionary<string, string[]>
        {
            ["rc-01"] = new[] { "resize", "shadowstorage", "(?i)" },
            ["rc-02"] = new[] { "state off", "state\\s", "advfirewall\\s" },
            ["rc-03"] = new[] { "System32", "SysWOW64", "startsWith", "WindowsPowerShell" },
            ["rc-04"] = new[] { "Authentication Packages", "Security Packages", "Notification Packages", "\\Control\\Lsa", "RegistryWrite" },
            ["rc-05"] = new[] { "exrmm-agent.exe", "Example RMM\\scripts", "ancestry contains" }
        };
        foreach (var c in Shipped())
        {
            foreach (string secret in give[c.Id])
            {
                Assert.DoesNotContain(secret, c.Brief, StringComparison.OrdinalIgnoreCase);
                Assert.DoesNotContain(secret, c.Hints[0], StringComparison.OrdinalIgnoreCase);
            }
            var solution = RuleChallengeChecker.Reveal(c);
            Assert.DoesNotContain(solution.RuleJson, string.Join("\n", c.Hints.Take(2)) + c.Brief);
            Assert.DoesNotContain('\u2014', solution.Note);
            Assert.DoesNotContain('\u2013', solution.Note);
        }
    }

    [Fact]
    public void The_events_listing_shows_the_telemetry_without_marking_the_attacker()
    {
        foreach (var c in Shipped())
        {
            var events = RuleChallengeCatalog.Events(c);
            Assert.NotEmpty(events);
            Assert.DoesNotContain(events, e => e.Kind == "ProcessStop");
            foreach (int pid in c.AttackPids.Concat(c.BenignPids))
                Assert.Contains(events, e => e.Pid == pid && e.Kind == "ProcessStart" && e.Text.Length > 0);
        }
        var registry = RuleChallengeCatalog.Events(Challenge("rc-04")).Where(e => e.Kind == "RegistryWrite").ToList();
        Assert.Equal(3, registry.Count);
        Assert.All(registry, e => Assert.StartsWith("HKLM\\", e.Text));
    }

    // ------------------------------------------------------------------ shipping

    [Fact]
    public void The_build_the_release_script_and_the_installer_ship_the_definitions_and_the_replays_by_name()
    {
        string csproj = File.ReadAllText(TeachingFixtures.RepoFile("BruceEDR.csproj"));
        Assert.Contains(@"Update=""Education\challenges\*.json""", csproj);
        Assert.Contains(@"Update=""Replay\scenarios\**\*.jsonl""", csproj);

        string script = File.ReadAllText(TeachingFixtures.RepoFile("publish-release.ps1"));
        Assert.Contains("Education/challenges", script);
        Assert.Contains("(Join-Path $root \"Replay/scenarios\")", script);   // recursive: the challenges folder rides along

        XNamespace wix = "http://wixtoolset.org/schemas/v4/wxs";
        var doc = XDocument.Load(TeachingFixtures.RepoFile("installer", "Package.wxs"));
        XElement Dir(string id) => doc.Descendants(wix + "Directory").Single(d => (string?)d.Attribute("Id") == id);
        Assert.Equal("challenges", (string?)Dir("ShippedChallengeReplaysDir").Attribute("Name"));
        Assert.Equal("ShippedScenariosDir", (string?)Dir("ShippedChallengeReplaysDir").Parent!.Attribute("Id"));
        Assert.Equal("Education", (string?)Dir("ShippedLessonsRootDir").Attribute("Name"));   // one Education folder holds the lessons and the challenges
        Assert.Equal("ShippedLessonsRootDir", (string?)Dir("ShippedChallengesDir").Parent!.Attribute("Id"));
        Assert.Equal("challenges", (string?)Dir("ShippedChallengesDir").Attribute("Name"));

        string[] Removed(string id) => doc.Descendants(wix + "RemoveFile").Where(r => (string?)r.Attribute("Directory") == id)
            .Select(r => (string)r.Attribute("Name")!).OrderBy(n => n, StringComparer.Ordinal).ToArray();
        string[] Files(string dir, string pattern) => Directory.GetFiles(dir, pattern).Select(Path.GetFileName).Select(n => n!).OrderBy(n => n, StringComparer.Ordinal).ToArray();
        Assert.Equal(Files(DefsDir(), "*.json"), Removed("ShippedChallengesDir"));
        Assert.Equal(Files(Path.Combine(ScenariosDir(), "challenges"), "*.jsonl"), Removed("ShippedChallengeReplaysDir"));
    }

    // ------------------------------------------------------------------ the loader fails closed

    private sealed record Sandbox(string Defs, string Scenarios);

    private Sandbox MakeSandbox(Action<JsonObject>? mutate = null, string? fileName = null, Action<string>? scenarioEdit = null, int pad = 0)
    {
        string root = NewTemp();
        string defs = Path.Combine(root, "defs");
        string scenarios = Path.Combine(root, "scenarios");
        Directory.CreateDirectory(defs);
        Directory.CreateDirectory(Path.Combine(scenarios, "challenges"));
        string replay = Path.Combine(scenarios, "challenges", "rc-01-shadow-storage.jsonl");
        File.Copy(Path.Combine(ScenariosDir(), "challenges", "rc-01-shadow-storage.jsonl"), replay);
        scenarioEdit?.Invoke(replay);
        var node = JsonNode.Parse(File.ReadAllText(Path.Combine(DefsDir(), "rc-01-shadow-storage.json")))!.AsObject();
        mutate?.Invoke(node);
        string text = node.ToJsonString(new JsonSerializerOptions { WriteIndented = true, Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping, TypeInfoResolver = new System.Text.Json.Serialization.Metadata.DefaultJsonTypeInfoResolver() });
        File.WriteAllText(Path.Combine(defs, fileName ?? "rc-01-shadow-storage.json"), text + new string(' ', pad));
        return new Sandbox(defs, scenarios);
    }

    [Fact]
    public void An_unmodified_copy_loads_so_the_cases_below_each_fail_for_their_own_reason()
    {
        var box = MakeSandbox();
        var list = RuleChallengeCatalog.LoadDirectory(box.Defs, box.Scenarios, out var problems);
        Assert.Empty(problems);
        Assert.Single(list);
    }

    public static IEnumerable<object[]> BrokenDefinitions()
    {
        object[] Case(string name, string expected, Action<JsonObject>? mutate = null, string? file = null, Action<string>? scenario = null, int pad = 0)
            => new object[] { name, expected, mutate ?? (_ => { }), file ?? "", scenario ?? (_ => { }), pad };

        yield return Case("no title", "title: missing", n => n.Remove("title"));
        yield return Case("two hints", "hints: needs 3 entries, found 2", n => n["hints"]!.AsArray().RemoveAt(2));
        yield return Case("four hints", "hints: needs 3 entries, found 4", n => n["hints"]!.AsArray().Add("one more"));
        yield return Case("an empty hint", "hints[1]: must be non-empty text", n => n["hints"]!.AsArray()[1] = "  ");
        yield return Case("bad id", "id: must look like rc-01", n => n["id"] = "rc-1");
        yield return Case("file name does not start with the id", "id: the file name must start with the id", file: "rc-02-x.json");
        yield return Case("order zero", "order: 0 is outside 1 to 99", n => n["order"] = 0);
        yield return Case("order as text", "order: must be a whole number", n => n["order"] = "one");
        yield return Case("bad technique", "techniques: '1490' is not an ATT&CK id", n => n["techniques"] = new JsonArray("1490"));
        yield return Case("no technique", "techniques: needs 1 to 6 entries", n => n["techniques"] = new JsonArray());
        yield return Case("unknown field", "extra: not a field a challenge has", n => n["extra"] = "x");
        yield return Case("attack pid not in the replay", "attackPids: pid 9999 never starts", n => n["attackPids"] = new JsonArray(9999));
        yield return Case("benign pid not in the replay", "benignPids: pid 9998 never starts", n => n["benignPids"]!.AsArray().Add(9998));
        yield return Case("a pid in both lists", "attackPids: pid 4101 is also in benignPids", n => n["attackPids"] = new JsonArray(4101));
        yield return Case("no attack pid", "attackPids: needs 1 to 6 entries", n => n["attackPids"] = new JsonArray());
        yield return Case("scenario with a folder", "scenario: must be a plain file name", n => n["scenario"] = "../x.jsonl");
        yield return Case("scenario that is not there", "scenario: nope.jsonl was not found", n => n["scenario"] = "nope.jsonl");
        yield return Case("brief too short", "brief: too short", n => n["brief"] = "Short.");
        yield return Case("a long dash", "title: contains a long dash", n => n["title"] = "Shrinking \u2014 the copies");
        yield return Case("no solution", "solution: missing", n => n.Remove("solution"));
        yield return Case("solution is a list", "solution: must be one rule object", n => n["solution"] = new JsonArray());
        yield return Case("solution regex does not compile", "solution: ", n => n["solution"]!["detection"]![0]!["all"]![1]!["value"] = "(unclosed");
        yield return Case("solution has no detection", "solution: ", n => n["solution"]!.AsObject().Remove("detection"));
        yield return Case("no solution note", "solutionNote: is empty", n => n["solutionNote"] = "");
        yield return Case("file too big", "bytes; a challenge file is read up to", pad: 70 * 1024);
        yield return Case("a replay line that is dropped", "scenario: rc-01-shadow-storage.jsonl", scenario: p =>
            File.AppendAllText(p, "{\"at\":99000,\"kind\":\"ProcessStart\",\"pid\":1,\"commandLine\":\"C:\\bad\\path\"}\n"));
    }

    [Theory]
    [MemberData(nameof(BrokenDefinitions))]
    public void A_definition_with_any_problem_is_not_loaded_and_the_problem_names_the_file_and_the_field(
        string name, string expected, Action<JsonObject> mutate, string file, Action<string> scenario, int pad)
    {
        var box = MakeSandbox(mutate, file.Length > 0 ? file : null, scenario, pad);
        var list = RuleChallengeCatalog.LoadDirectory(box.Defs, box.Scenarios, out var problems);
        Assert.True(list.Count == 0, $"{name}: the challenge loaded");
        string expectedFile = file.Length > 0 ? file : "rc-01-shadow-storage.json";
        Assert.Contains(problems, p => p.StartsWith(expectedFile + ": ", StringComparison.Ordinal) && p.Contains(expected, StringComparison.Ordinal));
    }

    [Fact]
    public void A_file_that_is_not_json_or_not_an_object_is_not_loaded_and_the_good_ones_beside_it_still_are()
    {
        var box = MakeSandbox();
        File.WriteAllText(Path.Combine(box.Defs, "rc-02-broken.json"), "{ not json");
        File.WriteAllText(Path.Combine(box.Defs, "rc-03-list.json"), "[1,2]");
        File.WriteAllText(Path.Combine(box.Defs, "_ignored.json"), "garbage");
        var list = RuleChallengeCatalog.LoadDirectory(box.Defs, box.Scenarios, out var problems);
        Assert.Equal(new[] { "rc-01" }, list.Select(c => c.Id).ToArray());
        Assert.Contains(problems, p => p.StartsWith("rc-02-broken.json: not valid JSON", StringComparison.Ordinal));
        Assert.Contains(problems, p => p.StartsWith("rc-03-list.json: the file must hold one JSON object", StringComparison.Ordinal));
        Assert.DoesNotContain(problems, p => p.Contains("_ignored", StringComparison.Ordinal));
    }

    [Fact]
    public void Two_challenges_with_the_same_order_or_id_are_both_left_out_and_said()
    {
        var box = MakeSandbox();
        string copy = File.ReadAllText(Path.Combine(box.Defs, "rc-01-shadow-storage.json"));
        File.WriteAllText(Path.Combine(box.Defs, "rc-01-other.json"), copy);
        var list = RuleChallengeCatalog.LoadDirectory(box.Defs, box.Scenarios, out var problems);
        Assert.Empty(list);
        Assert.Contains(problems, p => p.Contains("challenge id rc-01 is used by", StringComparison.Ordinal));
        Assert.Contains(problems, p => p.Contains("challenge order 1 is used by", StringComparison.Ordinal));
    }

    [Fact]
    public void A_missing_folder_loads_nothing_and_says_so()
    {
        var list = RuleChallengeCatalog.Load(new RuleChallengeEnvironment { ChallengesDirectory = Path.Combine(NewTemp(), "none"), ScenariosDirectory = ScenariosDir() }, out var problems);
        Assert.Empty(list);
        Assert.Contains("were not found", problems.Single(), StringComparison.Ordinal);
    }

    // ------------------------------------------------------------------ the reference rule scores 100

    [Theory]
    [InlineData("rc-01")]
    [InlineData("rc-02")]
    [InlineData("rc-03")]
    [InlineData("rc-04")]
    [InlineData("rc-05")]
    public void The_reference_rule_earns_every_point_and_passes_alone_or_in_a_rules_file(string id)
    {
        var c = Challenge(id);
        var solution = RuleChallengeChecker.Reveal(c);
        var grade = RuleChallengeChecker.Check(c, solution.RuleJson, Env());
        Assert.True(grade.Total == 100, string.Join("\n", grade.Parts.Select(p => $"{p.Key}: {p.Passed} {p.Message}")));
        Assert.True(grade.Passed);
        Assert.All(grade.Parts, p => Assert.True(p.Passed, p.Key + ": " + p.Message));
        Assert.Equal(15 + 30 + 20 + 15 + 10 + 5 + 5, grade.Parts.Sum(p => p.Points));
        Assert.Equal(c.AttackPids.OrderBy(p => p), grade.AttackPidsFlagged.OrderBy(p => p));
        Assert.Empty(grade.AttackPidsMissed);
        Assert.Empty(grade.BenignPidsFlagged);
        Assert.Empty(grade.DayPidsFlagged);
        Assert.Empty(grade.RuleProblems);
        Assert.Single(grade.RuleIds);
        Assert.Equal(new ChallengeResult(id, 100, true, new DateTime(2026, 12, 17, 9, 0, 0, DateTimeKind.Utc)), grade.Result);

        string file = "{ \"name\": \"mine\", \"rules\": [" + solution.RuleJson + "] }";
        Assert.Equal(100, RuleChallengeChecker.Check(c, file, Env()).Total);
        string list = "[" + solution.RuleJson + "]";
        Assert.Equal(100, RuleChallengeChecker.Check(c, list, Env()).Total);
    }

    [Fact]
    public void The_reference_rule_of_one_challenge_does_not_pass_another()
    {
        var one = Challenge("rc-01");
        var two = Challenge("rc-02");
        var grade = RuleChallengeChecker.Check(two, RuleChallengeChecker.Reveal(one).RuleJson, Env());
        Assert.False(grade.Passed);
        Assert.False(Part(grade, "fires").Passed);
    }

    // ------------------------------------------------------------------ wrong rules fail the right parts

    private static string Rule(string id, string detection, int score = 40, string kinds = "[\"ProcessStart\"]", string techniques = "[\"T1490\"]",
        string description = "A rule written for the challenge. It says what the behaviour means and what an analyst should check next.")
        => $$"""
        { "id": "{{id}}", "title": "{{id}} title", "description": "{{description}}", "severity": "high", "score": {{score}},
          "techniques": {{techniques}}, "kinds": {{kinds}}, "detection": {{detection}}, "falsePositives": ["a harmless run"] }
        """;

    public static IEnumerable<object[]> WrongRules()
    {
        object[] W(string challenge, string name, string rule, string failed, string passed, bool overall)
            => new object[] { challenge, name, rule, failed, passed, overall };

        // rc-01
        yield return W("rc-01", "program name only",
            Rule("w01a", """[{"all":[{"field":"processName","op":"in","values":["vssadmin.exe"]}]}]"""),
            "quiet-look-alikes,quiet-day,specific", "loads,fires,documented,score", false);
        yield return W("rc-01", "program name plus who signed it: still a name",
            Rule("w01g", """[{"all":[{"field":"processName","op":"in","values":["vssadmin.exe"]},{"field":"signedProgram","op":"equals","value":"false"}]}]"""),
            "quiet-look-alikes,quiet-day,specific", "loads,fires,documented,score", false);
        yield return W("rc-01", "a copy of the sample line plus whether its parent is signed",
            Rule("w01h", """[{"all":[{"field":"commandLine","op":"equals","value":"vssadmin.exe Resize ShadowStorage /For=C: /On=C: /MaxSize=401MB"},{"field":"parentSigned","op":"equals","value":"false"}]}]"""),
            "specific", "loads,fires,quiet-look-alikes,quiet-day,documented,score", true);
        yield return W("rc-01", "a copy of the sample line plus whether its parent is installed",
            Rule("w01i", """[{"all":[{"field":"commandLine","op":"equals","value":"vssadmin.exe Resize ShadowStorage /For=C: /On=C: /MaxSize=401MB"},{"field":"parentInstalled","op":"equals","value":"false"}]}]"""),
            "specific", "loads,fires,quiet-look-alikes,quiet-day,documented,score", true);
        yield return W("rc-01", "a copy of the sample line plus the folder its parent runs from",
            Rule("w01j", """[{"all":[{"field":"commandLine","op":"equals","value":"vssadmin.exe Resize ShadowStorage /For=C: /On=C: /MaxSize=401MB"},{"field":"parentPath","op":"notEquals","value":"C:\\Program Files\\Contoso\\Agent\\agent.exe"}]}]"""),
            "specific", "loads,fires,quiet-look-alikes,quiet-day,documented,score", true);
        yield return W("rc-01", "too broad: one word",
            Rule("w01b", """[{"all":[{"field":"commandLine","op":"regex","value":"(?i)shadow"}]}]"""),
            "quiet-look-alikes,quiet-day", "loads,fires,specific", false);
        yield return W("rc-01", "too narrow: another drive",
            Rule("w01c", """[{"all":[{"field":"processName","op":"in","values":["vssadmin.exe"]},{"field":"commandLine","op":"regex","value":"(?i)resize\\s+shadowstorage\\s+/for=D:"}]}]"""),
            "fires,specific", "loads,quiet-look-alikes,quiet-day", false);
        yield return W("rc-01", "a copy of the sample line",
            Rule("w01d", """[{"all":[{"field":"commandLine","op":"equals","value":"vssadmin.exe Resize ShadowStorage /For=C: /On=C: /MaxSize=401MB"}]}]"""),
            "specific", "loads,fires,quiet-look-alikes,quiet-day,documented,score", true);
        yield return W("rc-01", "scores as much as a contain",
            Rule("w01e", """[{"all":[{"field":"processName","op":"in","values":["vssadmin.exe"]},{"field":"commandLine","op":"regex","value":"(?i)resize\\s+shadowstorage"}]}]""", score: 100),
            "score", "loads,fires,quiet-look-alikes,quiet-day,specific,documented", true);
        yield return W("rc-01", "no description and no technique",
            Rule("w01f", """[{"all":[{"field":"processName","op":"in","values":["vssadmin.exe"]},{"field":"commandLine","op":"regex","value":"(?i)resize\\s+shadowstorage"}]}]""", techniques: "[]", description: ""),
            "documented", "loads,fires,quiet-look-alikes,quiet-day,specific,score", true);

        // rc-02
        yield return W("rc-02", "program name only",
            Rule("w02a", """[{"all":[{"field":"processName","op":"in","values":["netsh.exe"]}]}]""", techniques: "[\"T1562.004\"]"),
            "quiet-look-alikes,specific", "loads,fires", false);
        yield return W("rc-02", "too broad: any firewall command",
            Rule("w02b", """[{"all":[{"field":"commandLine","op":"contains","value":"advfirewall"}]}]""", techniques: "[\"T1562.004\"]"),
            "quiet-look-alikes", "loads,fires,quiet-day", false);
        yield return W("rc-02", "too narrow: one profile",
            Rule("w02c", """[{"all":[{"field":"processName","op":"in","values":["netsh.exe"]},{"field":"commandLine","op":"regex","value":"(?i)set\\s+currentprofile\\s+state\\s+off"}]}]""", techniques: "[\"T1562.004\"]"),
            "fires", "loads,quiet-look-alikes,quiet-day", false);
        yield return W("rc-02", "the state word alone is enough here",
            Rule("w02d", """[{"all":[{"field":"commandLine","op":"regex","value":"(?i)advfirewall.*\\sstate\\s+off"}]}]""", techniques: "[\"T1562.004\"]"),
            "", "loads,fires,quiet-look-alikes,quiet-day,specific,documented,score", true);

        // rc-03
        yield return W("rc-03", "shell names only",
            Rule("w03a", """[{"all":[{"field":"processName","op":"in","values":["powershell.exe","cmd.exe"]}]}]""", techniques: "[\"T1036.003\"]"),
            "quiet-look-alikes,quiet-day,specific", "loads,fires", false);
        yield return W("rc-03", "a folder alone",
            Rule("w03b", """[{"all":[{"field":"imagePath","op":"startsWith","value":"C:\\Users\\"}]}]""", techniques: "[\"T1036.003\"]"),
            "specific", "loads,fires,quiet-look-alikes", true);
        yield return W("rc-03", "forgets the 32 bit PowerShell",
            Rule("w03c", """[{"all":[{"field":"processName","op":"in","values":["powershell.exe","cmd.exe"]}],"none":[{"field":"imagePath","op":"startsWith","value":"C:\\Windows\\System32\\"}]}]""", techniques: "[\"T1036.003\"]"),
            "quiet-look-alikes", "loads,fires,quiet-day", false);
        yield return W("rc-03", "one pattern for both folders works as well as two prefixes",
            Rule("w03d", """[{"all":[{"field":"processName","op":"in","values":["powershell.exe","cmd.exe"]}],"none":[{"field":"imagePath","op":"regex","value":"(?i)^C:\\\\Windows\\\\(System32|SysWOW64)\\\\"}]}]""", techniques: "[\"T1036.003\"]"),
            "", "loads,fires,quiet-look-alikes,quiet-day,specific,documented,score", true);
        yield return W("rc-03", "anything that does not run from the Windows folder",
            Rule("w03e", """[{"all":[{"field":"imagePath","op":"exists"}],"none":[{"field":"imagePath","op":"regex","value":"(?i)^C:\\\\Windows\\\\"}]}]""", techniques: "[\"T1036.003\"]"),
            "quiet-day", "loads,fires,quiet-look-alikes", false);
        // rc-04
        yield return W("rc-04", "program name only",
            Rule("w04a", """[{"all":[{"field":"processName","op":"in","values":["powershell.exe"]}]}]""", kinds: "[\"RegistryWrite\"]", techniques: "[\"T1547.002\"]"),
            "quiet-look-alikes,specific", "loads,fires", false);
        yield return W("rc-04", "the whole key",
            Rule("w04b", """[{"all":[{"field":"registryKey","op":"contains","value":"\\Control\\Lsa"}]}]""", kinds: "[\"RegistryWrite\"]", techniques: "[\"T1547.002\"]"),
            "quiet-look-alikes", "loads,fires,quiet-day,specific", false);
        yield return W("rc-04", "one list of three",
            Rule("w04c", """[{"all":[{"field":"registryKey","op":"contains","value":"\\Control\\Lsa"},{"field":"registryValue","op":"in","values":["Security Packages"]}]}]""", kinds: "[\"RegistryWrite\"]", techniques: "[\"T1547.002\"]"),
            "fires", "loads,quiet-look-alikes,quiet-day", false);
        yield return W("rc-04", "the value names alone are enough here",
            Rule("w04d", """[{"all":[{"field":"registryValue","op":"in","values":["Authentication Packages","Security Packages","Notification Packages"]}]}]""", kinds: "[\"RegistryWrite\"]", techniques: "[\"T1547.002\"]"),
            "", "loads,fires,quiet-look-alikes,quiet-day,specific,documented,score", true);

        // rc-05
        yield return W("rc-05", "shell names only",
            Rule("w05a", """[{"all":[{"field":"processName","op":"in","values":["cmd.exe","powershell.exe"]}]}]""", techniques: "[\"T1219\"]"),
            "quiet-look-alikes,specific", "loads,fires", false);
        yield return W("rc-05", "lineage without the exclusion",
            Rule("w05b", """[{"all":[{"field":"ancestry","op":"in","values":["exrmm-agent.exe"]},{"field":"processName","op":"in","values":["cmd.exe","powershell.exe"]}]}]""", techniques: "[\"T1219\"]"),
            "quiet-look-alikes,specific", "loads,fires,quiet-day", false);
        yield return W("rc-05", "the command line, which the administrator also ran",
            Rule("w05c", """[{"all":[{"field":"commandLine","op":"regex","value":"(?i)ReadAllText"}]}]""", techniques: "[\"T1219\"]"),
            "quiet-look-alikes", "loads,fires,quiet-day", false);
        yield return W("rc-05", "direct children only",
            Rule("w05d", """[{"all":[{"field":"parentName","op":"equals","value":"exrmm-agent.exe"},{"field":"processName","op":"in","values":["cmd.exe","powershell.exe"]}],"none":[{"field":"commandLine","op":"contains","value":"\\Example RMM\\scripts\\"}]}]""", techniques: "[\"T1219\"]"),
            "fires", "loads,quiet-look-alikes,quiet-day", false);
    }

    [Theory]
    [MemberData(nameof(WrongRules))]
    public void A_wrong_rule_fails_exactly_the_parts_it_should(string challenge, string name, string rule, string failed, string passed, bool overall)
    {
        var c = Challenge(challenge);
        var grade = RuleChallengeChecker.Check(c, rule, Env());
        string detail = $"{challenge} / {name}: total {grade.Total}\n" + string.Join("\n", grade.Parts.Select(p => $"  {p.Key}: {p.Passed} {p.Message}"));
        foreach (string key in failed.Split(',', StringSplitOptions.RemoveEmptyEntries)) Assert.True(!Part(grade, key).Passed, $"{key} should fail. {detail}");
        foreach (string key in passed.Split(',', StringSplitOptions.RemoveEmptyEntries)) Assert.True(Part(grade, key).Passed, $"{key} should pass. {detail}");
        Assert.True(grade.Passed == overall, $"overall should be {overall}. {detail}");
        Assert.Equal(grade.Parts.Sum(p => p.Earned), grade.Total);
        Assert.All(grade.Parts, p => Assert.False(string.IsNullOrWhiteSpace(p.Message)));
    }

    [Fact]
    public void A_look_alike_that_is_flagged_is_named_with_its_process_id_and_the_rule()
    {
        var c = Challenge("rc-01");
        var grade = RuleChallengeChecker.Check(c, Rule("lazy", """[{"all":[{"field":"processName","op":"in","values":["vssadmin.exe"]}]}]"""), Env());
        Assert.Equal(c.BenignPids.OrderBy(p => p), grade.BenignPidsFlagged.OrderBy(p => p));
        Assert.Contains("pid 4101 (vssadmin.exe) by rule 'lazy'", Part(grade, "quiet-look-alikes").Message);
        Assert.Contains(grade.DayPidsFlagged, p => p == 5911);
        Assert.Contains(grade.Hits, h => h.Replay == "developer day" && h.RuleId == "lazy");
        Assert.DoesNotContain("resize", string.Join(" ", grade.Parts.Select(p => p.Message)), StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Several_rules_in_one_file_are_all_judged_and_a_good_one_does_not_hide_a_bad_one()
    {
        var c = Challenge("rc-01");
        string good = RuleChallengeChecker.Reveal(c).RuleJson;
        string lazy = Rule("lazy-extra", """[{"all":[{"field":"processName","op":"in","values":["vssadmin.exe"]}]}]""");
        var grade = RuleChallengeChecker.Check(c, "{\"rules\":[" + good + "," + lazy + "]}", Env());
        Assert.False(Part(grade, "quiet-look-alikes").Passed);
        Assert.False(grade.Passed);
        Assert.Equal(2, grade.RuleIds.Count);
    }

    // ------------------------------------------------------------------ safety

    private static IEnumerable<string> BadFiles()
    {
        yield return "";
        yield return "   \n  ";
        yield return "{{{ not json";
        yield return "123";
        yield return "\"a string\"";
        yield return "[1,2,3]";
        yield return "null";
        yield return "{\"rules\": 5}";
        yield return "{\"rules\": []}";
        yield return "{\"id\":\"x\"}";
        yield return "{\"id\":\"has space\",\"title\":\"t\",\"score\":40,\"detection\":[{\"all\":[{\"field\":\"processName\",\"op\":\"equals\",\"value\":\"a.exe\"}]}]}";
        yield return "{\"id\":\"x1\",\"title\":\"t\",\"score\":\"abc\",\"detection\":[]}";
        yield return "{\"id\":\"x2\",\"title\":\"t\",\"score\":1e308,\"detection\":[{\"all\":[{\"field\":\"nope\",\"op\":\"equals\",\"value\":\"a\"}]}]}";
        yield return "{\"id\":\"x3\",\"title\":\"t\",\"score\":40,\"detection\":[{\"all\":[{\"field\":\"commandLine\",\"op\":\"regex\",\"value\":\"(\"}]}]}";
        yield return "{\"id\":\"x4\",\"title\":\"t\",\"score\":40,\"detection\":[{\"all\":[{\"field\":\"commandLine\",\"op\":\"regex\",\"value\":\".*\"}]}]}";
        yield return "{\"id\":\"x5\",\"title\":\"t\",\"score\":40,\"detection\":[{\"all\":[]}]}";
        yield return "{\"id\":\"x6\",\"title\":\"t\",\"score\":40,\"detection\":[{\"none\":[{\"field\":\"commandLine\",\"op\":\"equals\",\"value\":\"a\"}]}]}";
        yield return "{\"id\":\"recovery-shadow-copies-deleted\",\"title\":\"t\",\"score\":40,\"detection\":[{\"all\":[{\"field\":\"processName\",\"op\":\"equals\",\"value\":\"a.exe\"}]}]}";
        yield return "{\"id\":\"builtin-run-key\",\"title\":\"t\",\"score\":40,\"detection\":[{\"all\":[{\"field\":\"processName\",\"op\":\"equals\",\"value\":\"a.exe\"}]}]}";
        yield return new string('[', 200) + new string(']', 200);                       // nesting far past the limit
        yield return "{\"id\":\"x7\",\"title\":\"" + new string('a', 100) + "\u0000\u0007\",\"score\":40,\"detection\":[]}";
    }

    [Fact]
    public void Files_that_are_empty_broken_or_invalid_fail_cleanly_with_a_reason_and_never_throw()
    {
        var c = Challenge("rc-01");
        foreach (string text in BadFiles())
        {
            var grade = RuleChallengeChecker.Check(c, text, Env());
            Assert.False(grade.Passed);
            Assert.True(grade.Total < RuleChallengeChecker.PassMark);
            Assert.False(Part(grade, "loads").Passed);
            Assert.False(string.IsNullOrWhiteSpace(Part(grade, "loads").Message));
            Assert.NotEmpty(grade.RuleProblems);
        }
        Assert.False(RuleChallengeChecker.Check(c, null, Env()).Passed);
    }

    [Fact]
    public void More_than_twenty_rules_or_more_than_sixty_four_kilobytes_is_refused_before_it_is_read()
    {
        var c = Challenge("rc-01");
        var many = string.Join(",", Enumerable.Range(0, 21).Select(i =>
            Rule("many" + i, """[{"all":[{"field":"processName","op":"in","values":["a.exe"]}]}]""")));
        var grade = RuleChallengeChecker.Check(c, "{\"rules\":[" + many + "]}", Env());
        Assert.Contains("holds 21 rules", Part(grade, "loads").Message);
        Assert.Empty(grade.RuleIds);
        Assert.Contains("at most 20", Part(grade, "loads").Message);

        var twenty = string.Join(",", Enumerable.Range(0, 20).Select(i =>
            Rule("twenty" + i, """[{"all":[{"field":"processName","op":"in","values":["a.exe"]}]}]""")));
        Assert.True(Part(RuleChallengeChecker.Check(c, "{\"rules\":[" + twenty + "]}", Env()), "loads").Passed);

        string big = Rule("big", """[{"all":[{"field":"processName","op":"in","values":["a.exe"]}]}]""", description: new string('d', 70 * 1024));
        var bigGrade = RuleChallengeChecker.Check(c, big, Env());
        Assert.Contains("KB; a challenge reads at most 64 KB", Part(bigGrade, "loads").Message);
        Assert.Empty(bigGrade.RuleIds);
    }

    [Fact]
    public void A_huge_pattern_too_many_clauses_or_too_many_values_are_refused_in_plain_words()
    {
        var c = Challenge("rc-01");
        string huge = new string('a', 600);
        var g1 = RuleChallengeChecker.Check(c, Rule("huge", $$"""[{"all":[{"field":"commandLine","op":"regex","value":"{{huge}}"}]}]"""), Env());
        Assert.Contains("detection[0].all[0].value is 600 characters", Part(g1, "loads").Message);
        Assert.Contains("rule 'huge'", Part(g1, "loads").Message);

        string clauses = string.Join(",", Enumerable.Repeat("""{"all":[{"field":"processName","op":"equals","value":"a.exe"}]}""", 11));
        Assert.Contains("11 clauses", Part(RuleChallengeChecker.Check(c, Rule("clauses", "[" + clauses + "]"), Env()), "loads").Message);

        string values = string.Join(",", Enumerable.Range(0, 101).Select(i => $"\"v{i}.exe\""));
        Assert.Contains("101 entries", Part(RuleChallengeChecker.Check(c, Rule("values", $$"""[{"all":[{"field":"processName","op":"in","values":[{{values}}]}]}]"""), Env()), "loads").Message);

        string conditions = string.Join(",", Enumerable.Repeat("""{"field":"processName","op":"equals","value":"a.exe"}""", 31));
        Assert.Contains("31 conditions", Part(RuleChallengeChecker.Check(c, Rule("many-conditions", $$"""[{"all":[{{conditions}}]}]"""), Env()), "loads").Message);
    }

    [Fact]
    public void A_pattern_that_backtracks_forever_is_cut_off_by_the_engine_and_the_check_still_finishes()
    {
        // The engine gives each pattern 25 ms and each signal 250 ms; the timeouts are the engine's job and exist.
        Assert.True(RuleEngine.RegexBudget <= TimeSpan.FromMilliseconds(100));
        Assert.True(RuleEngine.EvaluationBudget <= TimeSpan.FromSeconds(1));

        string dir = NewTemp();
        string bait = new string('a', 60) + "!";
        string replay = Path.Combine(dir, "bait.jsonl");
        File.WriteAllLines(replay, new[]
        {
            "{\"meta\":{\"name\":\"bait\",\"start\":\"2026-11-02T13:00:00Z\"}}",
            "{\"at\":0,\"kind\":\"ProcessStart\",\"pid\":10,\"parentPid\":1,\"processName\":\"bait.exe\",\"imagePath\":\"C:\\\\Windows\\\\bait.exe\",\"commandLine\":\"" + bait + "\"}",
            "{\"at\":1000,\"kind\":\"ProcessStart\",\"pid\":11,\"parentPid\":1,\"processName\":\"calm.exe\",\"imagePath\":\"C:\\\\Windows\\\\calm.exe\",\"commandLine\":\"calm\"}"
        });
        var c = new RuleChallenge
        {
            Id = "rc-99", Order = 99, Title = "bait", Techniques = new[] { "T1490" }, ScenarioPath = replay, Scenario = "bait.jsonl",
            AttackPids = new[] { 10 }, BenignPids = new[] { 11 }
        };
        string nested = Rule("nested", """[{"all":[{"field":"commandLine","op":"regex","value":"^(a+)+$"}]}]""");
        var watch = Stopwatch.StartNew();
        var grade = RuleChallengeChecker.Check(c, nested, Env());
        watch.Stop();
        Assert.True(watch.Elapsed < TimeSpan.FromSeconds(30), $"took {watch.Elapsed}");
        Assert.False(Part(grade, "fires").Passed);          // the engine timed the pattern out, so it never fired
        Assert.False(grade.Passed);
    }

    [Fact]
    public void A_check_that_runs_out_of_time_stops_and_says_so_instead_of_hanging()
    {
        var c = Challenge("rc-01");
        var grade = RuleChallengeChecker.Check(c, RuleChallengeChecker.Reveal(c).RuleJson, Env(budget: TimeSpan.Zero));
        Assert.False(grade.Passed);
        Assert.Equal(0, grade.Total - Part(grade, "loads").Earned);
        Assert.Contains("took longer than 0 seconds", Part(grade, "fires").Message);
    }

    [Fact]
    public void A_rule_file_that_looks_hostile_is_only_ever_read_as_data()
    {
        string marker = Path.Combine(NewTemp(), "marker.txt");
        string evil = Rule("evil", """[{"all":[{"field":"commandLine","op":"regex","value":"(?i)resize\\s+shadowstorage"}]}]""",
            description: $"$(cmd /c echo x > {marker.Replace("\\", "\\\\")}); `calc.exe`; %COMSPEC% /c calc; ..\\\\..\\\\Windows\\\\System32\\\\cmd.exe; <script>alert(1)</script> {{{{7*7}}}}");
        var withProto = evil.Replace("\"falsePositives\"", "\"__proto__\": {\"polluted\": true}, \"$type\": \"System.Diagnostics.Process\", \"falsePositives\"");
        var c = Challenge("rc-01");
        foreach (string text in new[] { evil, withProto })
        {
            var grade = RuleChallengeChecker.Check(c, text, Env());
            Assert.NotNull(grade);
            Assert.False(File.Exists(marker));
        }
        // Names that try to leave the folder are only a rule id: nothing is opened by them.
        var g = RuleChallengeChecker.Check(c, Rule("..\\..\\evil", """[{"all":[{"field":"processName","op":"equals","value":"a.exe"}]}]"""), Env());
        Assert.False(g.Passed);
    }

    [Fact]
    public void A_rule_that_matches_nothing_loads_but_catches_nothing_and_cannot_pass()
    {
        var c = Challenge("rc-02");
        var grade = RuleChallengeChecker.Check(c, Rule("nothing", """[{"all":[{"field":"processName","op":"in","values":["no-such-program.exe"]}]}]""", techniques: "[\"T1562.004\"]"), Env());
        Assert.True(Part(grade, "loads").Passed);
        Assert.False(Part(grade, "fires").Passed);
        Assert.False(Part(grade, "specific").Passed);
        Assert.Equal(new[] { 5201 }, grade.AttackPidsMissed.ToArray());
        Assert.True(grade.Total <= 60);
        Assert.False(grade.Passed);
    }

    [Fact]
    public void A_rule_that_takes_points_away_never_counts_as_flagging()
    {
        var c = Challenge("rc-01");
        var grade = RuleChallengeChecker.Check(c, Rule("negative", """[{"all":[{"field":"processName","op":"in","values":["vssadmin.exe"]}]}]""", score: -50), Env());
        Assert.False(Part(grade, "fires").Passed);
        Assert.False(Part(grade, "score").Passed);
        Assert.Contains("takes points away", Part(grade, "score").Message);
    }

    [Fact]
    public void A_rule_cannot_borrow_the_id_of_a_shipped_rule_or_a_built_in_check()
    {
        var c = Challenge("rc-01");
        string body = """[{"all":[{"field":"processName","op":"in","values":["vssadmin.exe"]}]}]""";
        foreach (string id in new[] { "recovery-shadow-copies-deleted", "builtin-mass-rename" })
        {
            var grade = RuleChallengeChecker.Check(c, Rule(id, body), Env());
            Assert.False(Part(grade, "loads").Passed);
            Assert.Contains("already used by a shipped rule or built-in check", Part(grade, "loads").Message);
        }
    }

    [Fact]
    public void The_progress_callback_gets_one_result_and_a_failing_store_does_not_change_the_grade()
    {
        var c = Challenge("rc-01");
        var seen = new List<ChallengeResult>();
        var grade = RuleChallengeChecker.Check(c, RuleChallengeChecker.Reveal(c).RuleJson, Env(new Recorder(seen)));
        Assert.Single(seen);
        Assert.Equal(grade.Result, seen[0]);
        Assert.Equal(new ChallengeResult("rc-01", 100, true, new DateTime(2026, 12, 17, 9, 0, 0, DateTimeKind.Utc)), seen[0]);

        var failing = RuleChallengeChecker.Check(c, RuleChallengeChecker.Reveal(c).RuleJson, Env(new Throwing()));
        Assert.Equal(100, failing.Total);

        var wrong = new List<ChallengeResult>();
        RuleChallengeChecker.Check(c, "nonsense", Env(new Recorder(wrong)));
        Assert.Equal(0, wrong.Single().Percent);
        Assert.False(wrong.Single().Passed);
    }

    [Fact]
    public void The_command_says_when_a_pass_could_not_be_saved_and_the_guide_names_what_must_pass()
    {
        string dir = Path.Combine(Path.GetTempPath(), "bruce-rc-progress-" + System.Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            string rule = Path.Combine(dir, "rule.json");
            File.WriteAllText(rule, RuleChallengeChecker.Reveal(Challenge("rc-03")).RuleJson);
            string[] args = { "--rule-challenge", "rc-03", "--rule", rule };
            var saved = new StringWriter();
            RuleChallengeCommandLine.Run(args, saved, Env(new ProgressStore(dir)));
            Assert.Contains("Progress saved", saved.ToString());

            using (new FileStream(Path.Combine(dir, ProgressStore.FileName), FileMode.Open, FileAccess.Read, FileShare.None))
            {
                var held = new StringWriter();
                RuleChallengeCommandLine.Run(args, held, Env(new ProgressStore(dir)));
                Assert.Contains("Your progress could not be saved", held.ToString());
            }
        }
        finally { Directory.Delete(dir, true); }

        Assert.Contains("flag the attack, leave the look-alikes alone and stay quiet on the normal day",
            File.ReadAllText(TeachingFixtures.RepoFile("docs", "EDUCATION.md")));
    }

    private sealed class Recorder : IChallengeProgress
    {
        private readonly List<ChallengeResult> _list;
        public Recorder(List<ChallengeResult> list) => _list = list;
        public void Record(ChallengeResult result) => _list.Add(result);
    }

    private sealed class Throwing : IChallengeProgress
    {
        public void Record(ChallengeResult result) => throw new IOException("disk full");
    }

    [Fact]
    public void Checking_changes_nothing_on_disk_beside_the_temp_folders_the_test_made()
    {
        var c = Challenge("rc-03");
        string before = string.Join("|", Directory.GetFiles(DefsDir()).Concat(Directory.GetFiles(Path.Combine(ScenariosDir(), "challenges"))).OrderBy(f => f));
        RuleChallengeChecker.Check(c, RuleChallengeChecker.Reveal(c).RuleJson, Env());
        string after = string.Join("|", Directory.GetFiles(DefsDir()).Concat(Directory.GetFiles(Path.Combine(ScenariosDir(), "challenges"))).OrderBy(f => f));
        Assert.Equal(before, after);
    }

    // ------------------------------------------------------------------ the command line

    private (int Exit, string Text) Cli(params string[] args)
    {
        var output = new StringWriter();
        int exit = RuleChallengeCommandLine.Run(args, output, Env());
        return (exit, output.ToString());
    }

    private string RuleFile(string text)
    {
        string path = Path.Combine(NewTemp(), "my-rule.json");
        File.WriteAllText(path, text);
        return path;
    }

    [Fact]
    public void The_command_line_arguments_are_accepted_and_resolve_to_the_challenge_mode()
    {
        foreach (var args in new[]
        {
            new[] { "--rule-challenge" }, new[] { "--rule-challenge", "rc-01" }, new[] { "--rule-challenge", "rc-01", "--hint", "2" },
            new[] { "--rule-challenge", "rc-01", "--rule", "x.json" }, new[] { "--rule-challenge", "rc-01", "--reveal" },
            new[] { "--rule-challenge", "rc-01", "--events" }
        })
        {
            Assert.Null(LaunchModes.Problem(args));
            Assert.Equal(LaunchMode.RuleChallenge, LaunchModes.Resolve(args, runningAsService: false));
        }
        Assert.NotNull(LaunchModes.Problem(new[] { "--rule-challenge", "rc-01", "--hint" }));
        Assert.NotNull(LaunchModes.Problem(new[] { "--rule-challenge", "--selftest" }));
        Assert.Equal(LaunchMode.Exercise, LaunchModes.Resolve(new[] { "--exercise", "3" }, runningAsService: false));
        string usage = File.ReadAllText(TeachingFixtures.RepoFile("Program.cs"));
        foreach (string word in new[] { "--rule-challenge [<id>]", "--events", "--hint <n>", "--rule <file>", "--reveal" })
            Assert.Contains(word, usage);
    }

    [Fact]
    public void The_list_names_every_challenge_and_the_brief_shows_neither_a_hint_nor_the_answer()
    {
        var (exit, text) = Cli("--rule-challenge");
        Assert.Equal(0, exit);
        foreach (var c in Shipped()) Assert.Contains($"{c.Id}  {c.Title}", text);

        foreach (var c in Shipped())
        {
            var (e, brief) = Cli("--rule-challenge", c.Id);
            Assert.Equal(0, e);
            Assert.Contains(c.Title, brief);
            Assert.Contains("--hint 1", brief);
            foreach (string hint in c.Hints) Assert.DoesNotContain(hint[..40], brief);
            Assert.DoesNotContain(RuleChallengeChecker.Reveal(c).Note[..40], brief);
            Assert.DoesNotContain("\"detection\"", brief);
            Assert.DoesNotContain("attackPids", brief);
        }
    }

    [Fact]
    public void A_hint_prints_only_that_hint_and_a_number_that_is_not_a_hint_is_refused()
    {
        var c = Challenge("rc-03");
        var (exit, two) = Cli("--rule-challenge", "rc-03", "--hint", "2");
        Assert.Equal(0, exit);
        Assert.Contains(c.Hints[1][..60], two);
        Assert.DoesNotContain(c.Hints[0][..60], two);
        Assert.DoesNotContain(c.Hints[2][..60], two);
        Assert.Contains("--hint 3", two);

        foreach (string bad in new[] { "0", "4", "x", "-1", "1.5" })
            Assert.Equal(2, Cli("--rule-challenge", "rc-03", "--hint", bad).Exit);
    }

    [Fact]
    public void The_events_listing_prints_each_process_with_its_command_line_and_marks_nobody()
    {
        var (exit, text) = Cli("--rule-challenge", "rc-04", "--events");
        Assert.Equal(0, exit);
        Assert.Contains("registryKey    HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\Authentication Packages", text);
        Assert.Contains("commandLine  powershell.exe -File", text);
    }

    [Fact]
    public void Checking_a_rule_file_prints_the_grade_the_parts_and_the_process_ids_and_exits_by_the_result()
    {
        var c = Challenge("rc-01");
        var (good, text) = Cli("--rule-challenge", "rc-01", "--rule", RuleFile(RuleChallengeChecker.Reveal(c).RuleJson));
        Assert.Equal(0, good);
        Assert.Contains("Grade: 100 of 100 (pass mark 70): PASSED", text);
        Assert.Contains("PASS  15/15", text);
        Assert.Contains("Rules that fired: shadow-storage-resized", text);
        Assert.Contains("flagged 4151", text);

        var (bad, lazy) = Cli("--rule-challenge", "rc-01", "--rule", RuleFile(Rule("lazy", """[{"all":[{"field":"processName","op":"in","values":["vssadmin.exe"]}]}]""")));
        Assert.Equal(1, bad);
        Assert.Contains("NOT YET", lazy);
        Assert.Contains("FAIL   0/20", lazy);
        Assert.Contains("look-alikes wrongly flagged", lazy);
        Assert.DoesNotContain("resize", lazy, StringComparison.OrdinalIgnoreCase);

        var (broken, problems) = Cli("--rule-challenge", "rc-01", "--rule", RuleFile("{ nope"));
        Assert.Equal(1, broken);
        Assert.Contains("invalid JSON", problems);
    }

    [Fact]
    public void Reveal_prints_the_reference_rule_and_why_and_only_when_asked()
    {
        var c = Challenge("rc-02");
        var (exit, text) = Cli("--rule-challenge", "rc-02", "--reveal");
        Assert.Equal(0, exit);
        Assert.Contains("\"id\": \"firewall-turned-off\"", text);
        Assert.Contains("Why it is specific enough", text);
        Assert.Contains(RuleChallengeChecker.Reveal(c).Note[..40], text);
        Assert.DoesNotContain("firewall-turned-off", Cli("--rule-challenge", "rc-02").Text);
        Assert.DoesNotContain("firewall-turned-off", Cli("--rule-challenge", "rc-02", "--hint", "3").Text);
    }

    [Fact]
    public void A_wrong_id_two_actions_a_missing_file_a_network_path_and_a_big_file_are_each_refused_with_a_reason()
    {
        Assert.Equal(2, Cli("--rule-challenge", "rc-77").Exit);
        Assert.Contains("There is no challenge 'rc-77'", Cli("--rule-challenge", "rc-77").Text);
        Assert.Equal(2, Cli("--rule-challenge", "rc-01", "--reveal", "--events").Exit);
        Assert.Equal(2, Cli("--rule-challenge", "--reveal").Exit);
        Assert.Contains("was not found", Cli("--rule-challenge", "rc-01", "--rule", Path.Combine(NewTemp(), "none.json")).Text);
        Assert.Contains("network path", Cli("--rule-challenge", "rc-01", "--rule", @"\\server\share\r.json").Text);
        var big = Cli("--rule-challenge", "rc-01", "--rule", RuleFile(new string(' ', 70 * 1024)));
        Assert.Equal(2, big.Exit);
        Assert.Contains("at most 64 KB", big.Text);
        Assert.Equal(2, Cli("--rule-challenge", "rc-01", "--rule", NewTemp()).Exit);   // a folder, not a file
    }

    [Fact]
    public void A_challenge_folder_with_a_problem_stops_the_command_and_lists_it()
    {
        var box = MakeSandbox(n => n.Remove("title"));
        var output = new StringWriter();
        int exit = RuleChallengeCommandLine.Run(new[] { "--rule-challenge" }, output,
            new RuleChallengeEnvironment { ChallengesDirectory = box.Defs, ScenariosDirectory = box.Scenarios });
        Assert.Equal(2, exit);
        Assert.Contains("rc-01-shadow-storage.json: title: missing", output.ToString());
    }

    [Fact]
    public void The_challenge_code_starts_nothing_and_touches_no_monitor()
    {
        string code = File.ReadAllText(TeachingFixtures.RepoFile("Education", "RuleChallenges.cs")) +
                      File.ReadAllText(TeachingFixtures.RepoFile("Education", "RuleChallengeChecker.cs")) +
                      File.ReadAllText(TeachingFixtures.RepoFile("Hosting", "RuleChallengeCommandLine.cs"));
        foreach (string banned in new[] { "Process.Start", "ProcessStartInfo", "Assembly.Load", "Activator.", "CSharpScript", "Monitoring.", "HttpClient", "Registry." })
            Assert.DoesNotContain(banned, code);
    }

    [Fact]
    public void No_challenge_text_holds_a_long_dash()
    {
        foreach (string file in Directory.GetFiles(DefsDir(), "*.json"))
        {
            string text = File.ReadAllText(file);
            Assert.DoesNotContain('\u2014', text);
            Assert.DoesNotContain('\u2013', text);
        }
    }
}
