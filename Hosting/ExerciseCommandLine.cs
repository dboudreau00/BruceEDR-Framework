using System.Collections.Concurrent;
using System.Globalization;
using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Education;

namespace BruceEDR.Hosting;

/// <summary>What the exercise command reads from outside itself; tests replace every part.</summary>
public sealed record ExerciseEnvironment
{
    public IClock Clock { get; init; } = SystemClock.Instance;
    public Func<TimeSpan, CancellationToken, Task> Delay { get; init; } = (t, ct) => Task.Delay(t, ct);
    public Func<MachineIdentity> Machine { get; init; } = MachineIdentifier.ForThisPc;
    /// <summary>The incidents' folder; null for the shipped one.</summary>
    public string? IncidentsDirectory { get; init; }
    /// <summary>The rule packs' folder; null for the shipped one.</summary>
    public string? RulesDirectory { get; init; }
    /// <summary>Where reports go when --out is not given; null for Documents\BruceEDR exercises.</summary>
    public string? DefaultOutDirectory { get; init; }
    /// <summary>The lessons' folder; null for the shipped one.</summary>
    public string? LessonsDirectory { get; init; }
    /// <summary>The folder education-progress.json lives in; null for the app's local data folder.</summary>
    public string? ProgressFolder { get; init; }
}

/// <summary>
/// <c>--exercise [&lt;incident&gt; | --module &lt;name&gt;] [--speed &lt;n&gt;] [--learner &lt;file|model-answer&gt;] [--out &lt;dir&gt;] [--progress]</c>,
/// <c>--verify-certificate &lt;file.pdf&gt;</c>, <c>--lessons [&lt;id&gt; [--answers &lt;list&gt;]]</c> and <c>--progress [--reset]</c>.
/// The exercise is a replay: it starts no monitor, loads no driver, needs no administrator, and changes nothing on this PC;
/// the only files it writes are the report and the certificate, and the learner's progress file when asked to
/// (<c>--module</c> or <c>--progress</c>).
/// </summary>
public static class ExerciseCommandLine
{
    public static int Run(IReadOnlyList<string> args, TextReader input, TextWriter output, ExerciseEnvironment? env = null)
    {
        env ??= new ExerciseEnvironment();
        var write = new object();
        void Say(string s) { lock (write) output.WriteLine(s); }

        // ---- what to play
        string? dir = env.IncidentsDirectory ?? ExerciseCatalog.DefaultDirectory();
        if (dir is null || !Directory.Exists(dir))
        {
            Say($"The education incidents were not found ({ExerciseCatalog.RelativeDirectory} beside BruceEDR.exe). Reinstall BruceEDR to bring them back.");
            return 2;
        }
        var incidents = ExerciseCatalog.LoadDirectory(dir, out var problems);
        if (problems.Count > 0 || incidents.Count == 0)
        {
            Say("The education incidents did not load, so no exercise was started:");
            foreach (var p in problems.Take(20)) Say("  " + p);
            if (incidents.Count == 0 && problems.Count == 0) Say($"  {dir} holds no incident.");
            return 2;
        }

        string? rulesDir = env.RulesDirectory ?? SelfTest.Resolve(null, "rules/detection");
        RuleSet? rules = rulesDir is null ? null : RuleEngine.LoadDirectory(rulesDir);
        if (rules is null || rules.Rules.Count == 0 || rules.BlockingErrors.Any())
        {
            Say("The detection rule packs (rules\\detection) did not load, so the exercise would not show what BruceEDR detects. Run BruceEDR.exe --selftest to see why.");
            return 2;
        }

        string? key = LaunchModes.Value(args, "--exercise") is { } v && !v.StartsWith("--", StringComparison.Ordinal) ? v : null;
        bool wantsModule = HasOption(args, "--module");
        bool wantsProgress = HasOption(args, "--progress");
        EducationModule? module = null;
        string setName = ExerciseCatalog.StarterSetName;
        // No number and no module: the starter set of ten, as before there were modules. The other incidents are played by number or by module.
        IReadOnlyList<ExerciseIncident> chosen = ExerciseCatalog.StarterSet(incidents) is { Count: > 0 } starter ? starter : incidents;
        if (wantsModule)
        {
            if (!HasOption(args, "--exercise"))
            {
                Say("--module goes with --exercise: BruceEDR.exe --exercise --module " + Modules.All[0].Id);
                return 2;
            }
            if (key is not null)
            {
                Say($"Choose one incident number or one module, not both: --exercise {key} plays incident {key}; --exercise --module <name> plays a module.");
                return 2;
            }
            if (!Modules.TryParse(LaunchModes.Value(args, "--module"), out var found))
            {
                Say($"There is no module '{LaunchModes.Value(args, "--module")}'. The modules are {Modules.IdList}.");
                return 2;
            }
            var mine = Modules.IncidentsOf(found, incidents);
            if (mine.Count == 0)
            {
                Say($"The {found.Name} module has no incident installed yet, so there is nothing to play. Try one of the other modules: {Modules.IdList}.");
                return 2;
            }
            module = found;
            chosen = mine;
            setName = found.SetName;
        }
        if (key is not null)
        {
            var one = ExerciseCatalog.Find(incidents, key);
            if (one is null)
            {
                Say($"There is no incident '{key}'. Choose a number from 1 to {incidents.Max(i => i.Number)}, or leave it out to play the whole set:");
                foreach (var i in incidents) Say($"  {i.Number,2}  {i.Info.Title}");
                return 2;
            }
            chosen = new[] { one };
        }

        // ---- how to play
        double speed = 1;
        bool speedGiven = false;
        if (LaunchModes.Value(args, "--speed") is { } sp)
        {
            if (!int.TryParse(sp, NumberStyles.None, CultureInfo.InvariantCulture, out int n) || n < 1 || n > ExercisePlayer.MaxSpeed)
            {
                Say($"--speed takes a whole number from 1 to {ExercisePlayer.MaxSpeed:0}: how many times faster than real time the exercise clock runs.");
                return 2;
            }
            speed = n;
            speedGiven = true;
        }

        ScriptedLearner? learner = null;
        if (LaunchModes.Value(args, "--learner") is { } lv)
        {
            try
            {
                learner = string.Equals(lv, ScriptedLearner.ModelAnswerName, StringComparison.OrdinalIgnoreCase)
                    ? ScriptedLearner.ModelAnswer(chosen)
                    : ScriptedLearner.Parse(File.ReadAllText(lv));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or FormatException or System.Text.Json.JsonException)
            {
                Say($"The learner script '{lv}' could not be used: {ex.Message}");
                return 2;
            }
        }

        string outDir = LaunchModes.Value(args, "--out") ?? env.DefaultOutDirectory ??
                        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments), "BruceEDR exercises");
        try { Directory.CreateDirectory(outDir); }
        catch (Exception ex)
        {
            Say($"The report folder '{outDir}' could not be created: {ex.Message}. Choose another with --out <dir>.");
            return 2;
        }

        // ---- play
        var session = new ExerciseSession(chosen, rules, setName, fullSet: key is null, module: module);
        session.LineAdded += (_, line) => Say(line.Text);

        Say("BruceEDR exercise: a replay. No monitor runs and nothing on this PC is touched.");
        Say($"{chosen.Count} incident(s); the exercise clock runs at {(learner is not null && !speedGiven ? "full speed (scripted learner)" : speed.ToString("0", CultureInfo.InvariantCulture) + "x")}.");
        if (learner is null) Help(Say);
        Say("");

        if (learner is not null && !speedGiven)
        {
            ExercisePlayer.RunToEnd(session, learner);
        }
        else
        {
            ExercisePlayer? player = null;
            var commands = new ConcurrentQueue<string>();
            if (learner is null)
            {
                var reader = new Thread(() =>
                {
                    try { string? l; while ((l = input.ReadLine()) is not null) commands.Enqueue(l); }
                    catch { /* input gone: the exercise plays on to its end */ }
                }) { IsBackground = true, Name = "exercise input" };
                reader.Start();
            }
            var delay = env.Delay;
            // Typed commands run between ticks, on the player's thread, so the stream and the actions stay in order.
            player = new ExercisePlayer(session, env.Clock, async (t, ct) =>
            {
                while (commands.TryDequeue(out var c)) Command(c, session, player, Say);
                await delay(t, ct).ConfigureAwait(false);
            }, speed, learner);
            player.RunAsync().GetAwaiter().GetResult();
        }

        // ---- report
        var now = env.Clock.UtcNow;
        var report = ExerciseReportBuilder.Build(session, DateOnly.FromDateTime(now.ToLocalTime()), Version());
        string stamp = now.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture);
        Say("");
        Say($"Grade: {report.Grade.Letter} ({report.Grade.Percent}%): {report.Grade.Meaning}.");
        foreach (var p in report.Grade.Parts)
            Say($"  {p.Name,-22} {(p.Applicable ? GradeRubric.FormatPoints(p.Points) + " / " + p.MaxPoints : "not scored")}");
        Say($"MTTD {D(report.Metrics.Mttd)}, MTTR {D(report.Metrics.Mttr)}, RTO met {report.Metrics.RtoMet} of {report.Metrics.RtoTotal}, " +
            $"RPO met {report.Metrics.RpoMet} of {report.Metrics.RpoTotal}, misses {report.Metrics.Misses}, false positives contained {report.Metrics.FalsePositivesContained}.");
        // The progress is saved before any file goes to the output folder: that folder may refuse them, and the exercise is over.
        if (module is not null || wantsProgress)
        {
            var store = new ProgressStore(env.ProgressFolder ?? ProgressStore.DefaultFolder(), () => env.Clock.UtcNow, m => Say(m));
            Say(store.RecordReport(report, module)
                ? "Progress saved (--progress shows it)."
                : "Your progress could not be saved: " + store.LastError);
        }

        bool unwritten = false;
        void Write(string label, string path, Action write)
        {
            try
            {
                write();
                Say(label + ": " + path);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                unwritten = true;
                Say($"{label} could not be written to '{path}': {ex.Message} Choose another folder with --out <dir>.");
            }
        }

        string reportPath = Path.Combine(outDir, $"exercise-report-{stamp}.md");
        Write("Report", reportPath, () => File.WriteAllText(reportPath, ExerciseReportMarkdown.Render(report)));
        if (report.FullSet)
        {
            var cert = Certificate.From(report, env.Machine());
            string certPath = Path.Combine(outDir, $"exercise-certificate-{stamp}.pdf");
            Write("Certificate", certPath, () => File.WriteAllBytes(certPath, CertificatePdf.Write(cert)));
            if (cert.MachineIdIsRandom) Say("The certificate's machine ID is random: this PC's own ID could not be read.");
        }
        else
        {
            Say("A certificate is for the whole set or a whole module: run --exercise without an incident number, or with --module <name>, to earn one.");
        }
        Say("These are simulated measurements from a lab replay, for practice. Read the report for the walkthrough of each attack.");
        return unwritten ? 2 : 0;
    }

    private static bool HasOption(IReadOnlyList<string> args, string option)
        => args.Any(a => string.Equals(a, option, StringComparison.OrdinalIgnoreCase));

    // ------------------------------------------------------------------ lessons

    /// <summary>
    /// <c>--lessons</c> lists the lessons, <c>--lessons &lt;id&gt;</c> prints one with its check questions, and
    /// <c>--lessons &lt;id&gt; --answers 1,0,2</c> grades the answers (0 passed, 1 not passed, 2 could not run). Reads files only;
    /// with <c>--progress</c> it also remembers the result (and, in the list, shows where each lesson stands).
    /// </summary>
    public static int Lessons(IReadOnlyList<string> args, TextWriter output, ExerciseEnvironment? env = null)
    {
        env ??= new ExerciseEnvironment();
        void Say(string s) => output.WriteLine(s);
        string? id = LaunchModes.Value(args, "--lessons") is { } v && !v.StartsWith("--", StringComparison.Ordinal) ? v : null;
        string? answers = LaunchModes.Value(args, "--answers");
        bool progress = HasOption(args, "--progress");
        if (!HasOption(args, "--lessons"))
        {
            Say("--answers goes with a lesson: BruceEDR.exe --lessons <id> --answers 1,0,2");
            return 2;
        }
        if (answers is not null && id is null)
        {
            Say("--answers needs the lesson to grade: BruceEDR.exe --lessons <id> --answers 1,0,2 (list the ids with --lessons).");
            return 2;
        }
        if (HasOption(args, "--module") || HasOption(args, "--reset"))
        {
            Say("--lessons cannot be used with --module or --reset.");
            return 2;
        }

        var lessons = LoadLessons(env, Say);
        if (lessons is null) return 2;

        var store = progress ? new ProgressStore(env.ProgressFolder ?? ProgressStore.DefaultFolder(), null, m => Say(m)) : null;
        if (id is null)
        {
            var snapshot = store?.Load();
            Say($"BruceEDR lessons: {lessons.Count} lessons in {Modules.All.Count} modules. Read one with --lessons <id>; grade your answers with --answers.");
            foreach (var m in Modules.All)
            {
                Say("");
                Say($"{m.Name} module: {m.Audience}");
                var mine = LessonCatalog.In(m, lessons);
                if (mine.Count == 0) Say("  (no lessons installed)");
                foreach (var l in mine)
                {
                    string state = snapshot is null ? "" : snapshot.Lessons.TryGetValue(l.Id, out var r) ? (r.Passed ? "  [passed]" : "  [read]") : "  [not started]";
                    Say($"  {l.Id}  {l.Title} ({l.Minutes} min){state}");
                }
            }
            return 0;
        }

        var lesson = LessonCatalog.Find(lessons, id);
        if (lesson is null)
        {
            Say($"There is no lesson '{id}'. The lessons are:");
            foreach (var l in lessons) Say($"  {l.Id}  {l.Title}");
            return 2;
        }

        if (answers is null)
        {
            Print(lesson, Say);
            if (store is not null && !store.RecordLessonRead(lesson.Id)) Say("Your progress could not be saved: " + store.LastError);
            return 0;
        }

        var given = LessonCatalog.ParseAnswers(lesson, answers, out string error);
        if (given is null)
        {
            Say(error);
            return 2;
        }
        var result = LessonCatalog.Grade(lesson, given);
        Say($"Lesson: {lesson.Title} ({lesson.Module.Name} module)");
        foreach (var a in result.Answers)
        {
            var q = lesson.Check[a.Question];
            Say($"Question {a.Question + 1}: {q.Question}");
            Say($"  Your answer: {a.Chosen} ({q.Options[a.Chosen!.Value]}). " + (a.IsRight ? "Right." : $"Not right. The answer is {a.Correct} ({q.Options[a.Correct]})."));
            Say("  Why: " + a.Why);
        }
        Say($"{result.Right} of {result.Total} right. " + (result.Passed
            ? "Lesson passed."
            : $"Not passed yet: you need {LessonCatalog.PassMark} of {result.Total}. Read the lesson again and try once more."));
        if (store is not null)
            Say(store.RecordLesson(result) ? "Progress saved (--progress shows it)." : "Your progress could not be saved: " + store.LastError);
        else
            Say("Add --progress to remember this result.");
        return result.Passed ? 0 : 1;
    }

    private static IReadOnlyList<Lesson>? LoadLessons(ExerciseEnvironment env, Action<string> say)
    {
        string? dir = env.LessonsDirectory ?? LessonCatalog.DefaultDirectory();
        if (dir is null || !Directory.Exists(dir))
        {
            say($"The lessons were not found ({LessonCatalog.RelativeDirectory} beside BruceEDR.exe). Reinstall BruceEDR to bring them back.");
            return null;
        }
        // The incidents are loaded so a lesson that sends the learner to an incident that does not exist is caught.
        string? incidentsDir = env.IncidentsDirectory ?? ExerciseCatalog.DefaultDirectory();
        IReadOnlyList<ExerciseIncident>? incidents = incidentsDir is not null && Directory.Exists(incidentsDir)
            ? ExerciseCatalog.LoadDirectory(incidentsDir, out _) : null;
        var lessons = LessonCatalog.LoadDirectory(dir, incidents, out var problems);
        if (problems.Count > 0 || lessons.Count == 0)
        {
            say("The lessons did not load, so none is shown:");
            foreach (var p in problems.Take(20)) say("  " + p);
            if (lessons.Count == 0 && problems.Count == 0) say($"  {dir} holds no lesson.");
            return null;
        }
        return lessons;
    }

    private static void Print(Lesson l, Action<string> say)
    {
        say($"{l.Title}");
        say($"{l.Module.Name} module, about {l.Minutes} minutes. Lesson id: {l.Id}");
        say(l.Summary);
        foreach (var s in l.Sections)
        {
            say("");
            say(s.Heading);
            foreach (var p in s.Paragraphs) say("  " + p);
        }
        say("");
        say("Keep in mind:");
        foreach (var k in l.KeyPoints) say("  - " + k);
        if (l.Terms.Count > 0)
        {
            say("");
            say("Words used here:");
            foreach (var t in l.Terms) say($"  {t.Term}: {t.Meaning}");
        }
        say("");
        say("Check yourself:");
        for (int i = 0; i < l.Check.Count; i++)
        {
            say($"Question {i + 1}: {l.Check[i].Question}");
            for (int o = 0; o < l.Check[i].Options.Count; o++) say($"  {o}  {l.Check[i].Options[o]}");
        }
        say("");
        say($"Answer with the number of each option you choose, for example: BruceEDR.exe --lessons {l.Id} --answers {string.Join(",", Enumerable.Repeat("0", l.Check.Count))}");
        say($"You pass with {LessonCatalog.PassMark} of {l.Check.Count} right. The answers explain themselves after you give them.");
        if (l.TryIncidents.Count > 0)
            say("Then try: " + string.Join(", ", l.TryIncidents.Select(n => $"BruceEDR.exe --exercise {n}")));
    }

    // ------------------------------------------------------------------ progress

    /// <summary><c>--progress</c> prints the learner's progress in plain words; <c>--progress --reset</c> forgets it. Reads and writes one small file in the app's local data folder.</summary>
    public static int Progress(IReadOnlyList<string> args, TextWriter output, ExerciseEnvironment? env = null)
    {
        env ??= new ExerciseEnvironment();
        void Say(string s) => output.WriteLine(s);
        bool reset = HasOption(args, "--reset");
        if (!HasOption(args, "--progress"))
        {
            Say("--reset goes with --progress: BruceEDR.exe --progress --reset");
            return 2;
        }
        var store = new ProgressStore(env.ProgressFolder ?? ProgressStore.DefaultFolder(), null, m => Say(m));
        if (reset)
        {
            if (!store.Reset())
            {
                Say("Your progress could not be forgotten: " + store.LastError);
                return 2;
            }
            Say("Your education progress was forgotten. Nothing else was changed.");
            return 0;
        }

        // The lessons and incidents are read only to say how much there is; a problem with them does not hide the progress.
        string? incidentsDir = env.IncidentsDirectory ?? ExerciseCatalog.DefaultDirectory();
        var incidents = incidentsDir is not null && Directory.Exists(incidentsDir)
            ? ExerciseCatalog.LoadDirectory(incidentsDir, out _) : Array.Empty<ExerciseIncident>();
        string? lessonsDir = env.LessonsDirectory ?? LessonCatalog.DefaultDirectory();
        var lessons = lessonsDir is not null && Directory.Exists(lessonsDir)
            ? LessonCatalog.LoadDirectory(lessonsDir, incidents, out _) : Array.Empty<Lesson>();
        var progress = store.Load();
        if (progress.IsEmpty) Say("No progress yet: nothing has been recorded on this PC.");
        output.Write(ProgressStore.Describe(progress, lessons, incidents));
        Say($"Kept in {store.FilePath}. It holds lesson ids, incident numbers, grades and dates; no name and no account. --progress --reset forgets it.");
        return 0;
    }

    /// <summary><c>--verify-certificate &lt;file&gt;</c>: 0 genuine, 1 edited, 2 not readable as a BruceEDR certificate.</summary>
    public static int Verify(string path, TextWriter output)
    {
        byte[] bytes;
        try { bytes = File.ReadAllBytes(path); }
        catch (Exception ex)
        {
            output.WriteLine($"Could not read '{path}': {ex.Message}");
            return 2;
        }
        var (result, message, cert) = CertificatePdf.Verify(bytes);
        output.WriteLine(message);
        if (cert is not null)
        {
            output.WriteLine($"  Exercise set : {cert.SetName} ({cert.Incidents} incidents)");
            output.WriteLine($"  Grade        : {cert.Letter} ({cert.Percent}%, {cert.Points} of {cert.MaxPoints} points)");
            output.WriteLine($"  Date         : {cert.Date:yyyy-MM-dd}");
            output.WriteLine($"  Version      : {cert.Version}");
            output.WriteLine($"  Machine ID   : {cert.MachineId}{(cert.MachineIdIsRandom ? " (random)" : "")}");
        }
        output.WriteLine("This check finds casual edits. The key is public in BruceEDR's source, so it cannot rule out a determined forger.");
        return result switch { CertificateCheck.Valid => 0, CertificateCheck.Tampered => 1, _ => 2 };
    }

    private static void Help(Action<string> say)
    {
        say("Type a command and press Enter while the exercise runs (n is the incident number):");
        say("  ack n                      acknowledge: you have seen the alert");
        say("  triage n                   you have looked at it and decided what it is");
        say("  contain n <action> [pid]   actions: " + string.Join(", ", Enum.GetNames<ContainmentAction>()) + " (the first three need a pid)");
        say("  recover n                  start bringing the machine back (after containing it)");
        say("  fp n                       close it as a false positive");
        say("  status | pause | resume | speed <n> | help | finish");
    }

    /// <summary>One typed command. Public for the tests; the console calls it between ticks.</summary>
    public static void Command(string line, ExerciseSession session, ExercisePlayer? player, Action<string> say)
    {
        var w = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        if (w.Length == 0) return;
        string verb = w[0].ToLowerInvariant();
        int Number() => w.Length > 1 && int.TryParse(w[1].TrimStart('#'), NumberStyles.None, CultureInfo.InvariantCulture, out int n) ? n : -1;
        ExerciseActionResult? r = null;
        switch (verb)
        {
            case "ack": case "acknowledge": r = session.Acknowledge(Number()); break;
            case "triage": r = session.Triage(Number()); break;
            case "recover": r = session.Recover(Number()); break;
            case "fp": case "false-positive": r = session.MarkFalsePositive(Number()); break;
            case "contain":
                if (w.Length < 3 || !ScriptedLearner.TryParseAction(w[2], out var action))
                {
                    say("  usage: contain n <action> [pid]; actions: " + string.Join(", ", Enum.GetNames<ContainmentAction>()));
                    return;
                }
                int? pid = w.Length > 3 && int.TryParse(w[3], NumberStyles.None, CultureInfo.InvariantCulture, out int p) ? p : null;
                r = session.Contain(Number(), action, pid);
                break;
            case "status":
                foreach (var i in session.Progress().Where(x => x.Begun))
                    say($"  #{i.Number:00} {i.Status,-20}" + (i.FirstAlert is { } a ? $" first alert {ExerciseStreamFormat.Clock(i.FirstAlertAt!.Value)} {a.Verdict.ToUpperInvariant()} {a.ProcessName}[{a.Pid}]" : " no alert yet"));
                say($"  clock {ExerciseStreamFormat.Clock(session.Elapsed)}, ends at {ExerciseStreamFormat.Clock(session.ScheduledEnd)}");
                return;
            case "pause": if (player is not null) player.Paused = true; say("  paused: type resume to go on"); return;
            case "resume": if (player is not null) player.Paused = false; say("  resumed"); return;
            case "speed":
                if (player is not null && w.Length > 1 && int.TryParse(w[1], NumberStyles.None, CultureInfo.InvariantCulture, out int s) && s >= 1 && s <= ExercisePlayer.MaxSpeed)
                {
                    player.Speed = s;
                    say($"  speed {s}x");
                }
                else say($"  usage: speed <1 to {ExercisePlayer.MaxSpeed:0}>");
                return;
            case "finish": case "quit": case "exit": session.Finish(); return;
            case "help": Help(say); return;
            default: say($"  '{w[0]}' is not a command; type help."); return;
        }
        if (r is { Ok: false }) say("  " + r.Message);
    }

    private static string Version()
    {
        var v = typeof(ExerciseCommandLine).Assembly.GetName().Version;
        return v is null ? "unknown" : $"{v.Major}.{v.Minor}.{v.Build}";
    }

    private static string D(TimeSpan? t) => t is { } v ? ExerciseStreamFormat.Duration(v) : "none";
}
