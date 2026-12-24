using System.Globalization;
using System.Text;
using BruceEDR.Detection;
using BruceEDR.Education;

namespace BruceEDR.Hosting;

/// <summary>
/// <c>--rule-challenge [&lt;id&gt;] [--events | --hint &lt;n&gt; | --rule &lt;file&gt; | --reveal]</c>: the rule-writing challenges of the
/// Mastery module. A replay: it starts no monitor, needs no administrator, executes nothing the learner wrote (the rule
/// file is parsed as data by the engine's own loader) and changes nothing on this PC.
/// </summary>
public static class RuleChallengeCommandLine
{
    private const int Wrap = 100;

    public static int Run(IReadOnlyList<string> args, TextWriter output, RuleChallengeEnvironment? env = null)
    {
        env ??= new RuleChallengeEnvironment();
        // --progress remembers each graded attempt in the same progress file the lessons and incidents use.
        if (env.Progress is null && args.Any(a => string.Equals(a, "--progress", StringComparison.OrdinalIgnoreCase)))
            env = env with { Progress = ProgressStore.OpenDefault() };
        void Say(string s) => output.WriteLine(s);

        var challenges = RuleChallengeCatalog.Load(env, out var problems);
        if (problems.Count > 0 || challenges.Count == 0)
        {
            Say("The rule challenges did not load, so none was started:");
            foreach (var p in problems.Take(20)) Say("  " + p);
            if (problems.Count == 0) Say("  No challenge was found.");
            return 2;
        }

        string? key = LaunchModes.Value(args, "--rule-challenge") is { } v && !v.StartsWith("--", StringComparison.Ordinal) ? v : null;
        bool events = args.Any(a => string.Equals(a, "--events", StringComparison.OrdinalIgnoreCase));
        bool reveal = args.Any(a => string.Equals(a, "--reveal", StringComparison.OrdinalIgnoreCase));
        string? hint = LaunchModes.Value(args, "--hint");
        string? ruleFile = LaunchModes.Value(args, "--rule");
        int actions = (events ? 1 : 0) + (reveal ? 1 : 0) + (hint is not null ? 1 : 0) + (ruleFile is not null ? 1 : 0);

        if (key is null)
        {
            if (actions > 0)
            {
                Say("Say which challenge first, for example: BruceEDR.exe --rule-challenge rc-01 --events");
                return 2;
            }
            List(challenges, Say);
            return 0;
        }

        var challenge = RuleChallengeCatalog.Find(challenges, key);
        if (challenge is null)
        {
            Say($"There is no challenge '{key}'. The challenges are:");
            foreach (var c in challenges) Say($"  {c.Id}  {c.Title}");
            return 2;
        }
        if (actions > 1)
        {
            Say("Choose one of --events, --hint <n>, --rule <file> and --reveal at a time.");
            return 2;
        }

        if (events) return Events(challenge, Say);
        if (hint is not null) return Hint(challenge, hint, Say);
        if (reveal) return Reveal(challenge, Say);
        if (ruleFile is not null) return Grade(challenge, ruleFile, env, Say);
        Brief(challenge, Say);
        return 0;
    }

    // ------------------------------------------------------------------ views

    private static void List(IReadOnlyList<RuleChallenge> challenges, Action<string> say)
    {
        say("BruceEDR rule challenges (Mastery): write a detection rule, and BruceEDR checks it. A replay: nothing runs on this PC.");
        say("");
        foreach (var c in challenges)
            say($"  {c.Id}  {c.Title,-48} {string.Join(", ", c.Techniques)}");
        say("");
        say("Start one:  BruceEDR.exe --rule-challenge rc-01");
    }

    private static void Brief(RuleChallenge c, Action<string> say)
    {
        say($"{c.Id}: {c.Title}");
        say("Technique: " + string.Join(", ", c.Techniques.Select(t =>
        {
            var tech = AttackCatalog.Lookup(t);
            return tech.Name.StartsWith('(') ? t : $"{t} {tech.Name}";
        })));
        say("");
        foreach (var line in Wrapped(c.Brief)) say(line);
        say("");
        say("What to do:");
        say($"  BruceEDR.exe --rule-challenge {c.Id} --events           read the events of the replay: what a rule can match on");
        say($"  BruceEDR.exe --rule-challenge {c.Id} --hint 1           a hint (1 to 3; each helps more than the last)");
        say($"  BruceEDR.exe --rule-challenge {c.Id} --rule <file>      check a rule file you wrote");
        say($"  BruceEDR.exe --rule-challenge {c.Id} --reveal           show the reference rule (try first)");
        say("");
        say("Write one rule, or a rules file, in the JSON format of docs/FIRST_RULE.md (the fields are in rules/detection/README.md).");
        say($"At most {RuleChallengeChecker.MaxRules} rules and {RuleChallengeChecker.MaxBytes / 1024} KB. The pass mark is {RuleChallengeChecker.PassMark} of 100, and the attack must be caught without flagging a harmless look-alike or the benign developer day.");
    }

    private static int Events(RuleChallenge c, Action<string> say)
    {
        var events = RuleChallengeCatalog.Events(c);
        if (events.Count == 0)
        {
            say($"The replay of {c.Id} could not be read. Run BruceEDR.exe --selftest to see why.");
            return 2;
        }
        say($"{c.Id}: the events of the replay, in time order. Every process here is a made-up one; process stops are left out.");
        say("A rule matches one event at a time, on the fields named below (see rules/detection/README.md).");
        say("");
        foreach (var e in events)
        {
            string at = $"+{e.At:mm\\:ss\\.fff}";
            say($"{at}  {e.Kind,-14} pid {e.Pid}{(e.ParentPid > 0 ? $", started by pid {e.ParentPid}" : "")}  {e.ProcessName}");
            switch (e.Kind)
            {
                case "ProcessStart":
                    say($"                 imagePath    {e.ImagePath}");
                    say($"                 commandLine  {e.Text}");
                    break;
                case "RegistryWrite":
                    say($"                 registryKey    {e.Text}");
                    say($"                 registryValue  {e.Value}");
                    break;
                default:
                    say($"                 {(e.Kind.StartsWith("File", StringComparison.Ordinal) ? "filePath" : "detail")}  {e.Text}");
                    break;
            }
        }
        say("");
        say("Which of these is the attack is for you to say. parentName and ancestry are worked out from the process starts above.");
        return 0;
    }

    private static int Hint(RuleChallenge c, string text, Action<string> say)
    {
        if (!int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out int n) || RuleChallengeCatalog.Hint(c, n) is not { } hint)
        {
            say($"--hint takes 1, 2 or 3, for example: BruceEDR.exe --rule-challenge {c.Id} --hint 1");
            return 2;
        }
        say($"{c.Id}, hint {n} of {c.Hints.Count}:");
        say("");
        foreach (var line in Wrapped(hint)) say(line);
        say("");
        say(n < c.Hints.Count
            ? $"Still stuck? --hint {n + 1} says more."
            : $"That is the last hint. Write the rule, then check it: --rule <file>. The reference rule is behind --reveal.");
        return 0;
    }

    private static int Reveal(RuleChallenge c, Action<string> say)
    {
        var solution = RuleChallengeChecker.Reveal(c);
        say($"{c.Id}: the reference rule. Save it to a file and check it with --rule if you like.");
        say("");
        say(solution.RuleJson);
        say("");
        say("Why it is specific enough:");
        foreach (var line in Wrapped(solution.Note)) say(line);
        return 0;
    }

    private static int Grade(RuleChallenge c, string path, RuleChallengeEnvironment env, Action<string> say)
    {
        if (path.StartsWith(@"\\", StringComparison.Ordinal) || path.StartsWith("//", StringComparison.Ordinal))
        {
            say("A rule file on a network path is not read. Copy it to this PC and give that path.");
            return 2;
        }
        string text;
        try
        {
            var info = new FileInfo(path);
            if (!info.Exists)
            {
                say($"The rule file '{path}' was not found. Check the path after --rule.");
                return 2;
            }
            if (info.Length > RuleChallengeChecker.MaxBytes)
            {
                say($"The rule file is {info.Length / 1024} KB; a challenge reads at most {RuleChallengeChecker.MaxBytes / 1024} KB. A detection rule is a few lines.");
                return 2;
            }
            text = File.ReadAllText(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            say($"The rule file '{path}' could not be read: {ex.Message}");
            return 2;
        }

        var grade = RuleChallengeChecker.Check(c, text, env);
        say($"{c.Id}: {c.Title}");
        say($"Grade: {grade.Total} of 100 (pass mark {grade.PassMark}): {(grade.Passed ? "PASSED" : "NOT YET")}");
        // The checker has already recorded the result; only the store knows whether it reached the file.
        if (env.Progress is ProgressStore store)
            say(store.LastError.Length == 0 ? "Progress saved (--progress shows it)." : "Your progress could not be saved: " + store.LastError);
        say("");
        foreach (var p in grade.Parts)
        {
            say($"  {(p.Passed ? "PASS" : "FAIL")}  {p.Earned,2}/{p.Points,-2}  {p.Name}");
            foreach (var line in Wrapped(p.Message, 88)) say("                    " + line);
        }
        if (grade.RuleProblems.Count > 1)
        {
            say("");
            say("Problems in the rule file:");
            foreach (var p in grade.RuleProblems.Take(10)) say("  " + p);
        }
        if (grade.Notes.Count > 0)
        {
            say("");
            say("Notes (they did not stop a rule loading):");
            foreach (var n in grade.Notes.Take(10)) say("  " + n);
        }
        say("");
        say("Processes: attack " + (grade.AttackPidsFlagged.Count > 0 ? "flagged " + string.Join(", ", grade.AttackPidsFlagged) : "none flagged") +
            (grade.AttackPidsMissed.Count > 0 ? "; missed " + string.Join(", ", grade.AttackPidsMissed) : "") +
            (grade.BenignPidsFlagged.Count > 0 ? "; look-alikes wrongly flagged " + string.Join(", ", grade.BenignPidsFlagged) : "") +
            (grade.DayPidsFlagged.Count > 0 ? "; developer day wrongly flagged " + string.Join(", ", grade.DayPidsFlagged) : "") + ".");
        say("Rules loaded: " + (grade.RuleIds.Count == 0 ? "none" : string.Join(", ", grade.RuleIds)) +
            (grade.Hits.Count > 0 ? ". Rules that fired: " + string.Join(", ", grade.Hits.Select(h => h.RuleId).Distinct()) : "") + ".");
        say(grade.Passed
            ? "Well done. The reference rule is behind --reveal if you want to compare."
            : $"Change the rule and check again. A hint is behind --hint 1; the reference rule behind --reveal.");
        return grade.Passed ? 0 : 1;
    }

    // ------------------------------------------------------------------ text

    private static IEnumerable<string> Wrapped(string text, int width = Wrap)
    {
        foreach (string paragraph in text.Replace("\r", "").Split('\n'))
        {
            var line = new StringBuilder();
            foreach (string word in paragraph.Split(' ', StringSplitOptions.RemoveEmptyEntries))
            {
                if (line.Length > 0 && line.Length + 1 + word.Length > width)
                {
                    yield return line.ToString();
                    line.Clear();
                }
                if (line.Length > 0) line.Append(' ');
                line.Append(word);
            }
            if (line.Length > 0) yield return line.ToString();
        }
    }
}
