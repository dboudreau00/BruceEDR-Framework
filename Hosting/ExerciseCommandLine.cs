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
}

/// <summary>
/// <c>--exercise [&lt;incident&gt;] [--speed &lt;n&gt;] [--learner &lt;file|model-answer&gt;] [--out &lt;dir&gt;]</c> and
/// <c>--verify-certificate &lt;file.pdf&gt;</c>. The exercise is a replay: it starts no monitor, loads no driver, needs no
/// administrator, and changes nothing on this PC; the only files it writes are the report and the certificate.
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
        // No number: the starter set of ten, as before there were modules. The other incidents are played by number or by module.
        IReadOnlyList<ExerciseIncident> chosen = ExerciseCatalog.StarterSet(incidents) is { Count: > 0 } starter ? starter : incidents;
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
        var session = new ExerciseSession(chosen, rules, ExerciseCatalog.StarterSetName, fullSet: key is null);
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
        var report = ExerciseReportBuilder.Build(session, DateOnly.FromDateTime(now), Version());
        string stamp = now.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture);
        string reportPath = Path.Combine(outDir, $"exercise-report-{stamp}.md");
        File.WriteAllText(reportPath, ExerciseReportMarkdown.Render(report));

        Say("");
        Say($"Grade: {report.Grade.Letter} ({report.Grade.Percent}%): {report.Grade.Meaning}.");
        foreach (var p in report.Grade.Parts)
            Say($"  {p.Name,-22} {(p.Applicable ? GradeRubric.FormatPoints(p.Points) + " / " + p.MaxPoints : "not scored")}");
        Say($"MTTD {D(report.Metrics.Mttd)}, MTTR {D(report.Metrics.Mttr)}, RTO met {report.Metrics.RtoMet} of {report.Metrics.RtoTotal}, " +
            $"RPO met {report.Metrics.RpoMet} of {report.Metrics.RpoTotal}, misses {report.Metrics.Misses}, false positives contained {report.Metrics.FalsePositivesContained}.");
        Say("Report: " + reportPath);
        if (report.FullSet)
        {
            var cert = Certificate.From(report, env.Machine());
            string certPath = Path.Combine(outDir, $"exercise-certificate-{stamp}.pdf");
            File.WriteAllBytes(certPath, CertificatePdf.Write(cert));
            Say("Certificate: " + certPath + (cert.MachineIdIsRandom ? " (machine ID is random: this PC's own ID could not be read)" : ""));
        }
        else
        {
            Say("A certificate is for the whole set: run --exercise without an incident number to earn one.");
        }
        Say("These are simulated measurements from a lab replay, for practice. Read the report for the walkthrough of each attack.");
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
