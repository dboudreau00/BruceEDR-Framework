using System.IO;
using BruceEDR.Detection;
using BruceEDR.Education;
using BruceEDR.Gui.ViewModels;

namespace BruceEDR.Gui.Services;

/// <summary>
/// The machine's side of the Exercises page (see <see cref="ExercisesViewModel"/>): the shipped incidents and rule packs,
/// as <c>BruceEDR.exe --exercise</c> loads them, the pseudonymous machine ID, and writing the report and the certificate
/// where the learner chose. Nothing here monitors, contains or changes anything. Called off the UI thread.
/// </summary>
internal sealed class ExerciseSource : IExerciseSource
{
    public ExerciseLibrary Load()
    {
        string? dir = ExerciseCatalog.DefaultDirectory();
        if (dir is null || !Directory.Exists(dir))
            return new ExerciseLibrary(Array.Empty<ExerciseIncident>(),
                new[] { $"The education incidents were not found ({ExerciseCatalog.RelativeDirectory} beside BruceEDR)." }, null, "");
        var incidents = ExerciseCatalog.LoadDirectory(dir, out var problems);

        // The shipped packs, as the console exercise plays them: the grade is built around what they detect.
        string rulesDir = Path.Combine(AppContext.BaseDirectory, "rules", "detection");
        RuleSet? rules = null;
        string rulesProblem = "";
        if (!Directory.Exists(rulesDir)) rulesProblem = $"There is no rules\\detection folder beside the app ({rulesDir}).";
        else
        {
            var set = RuleEngine.LoadDirectory(rulesDir);
            if (set.Rules.Count == 0 || set.BlockingErrors.Any()) rulesProblem = "Run BruceEDR.exe --selftest to see why.";
            else rules = set;
        }
        return new ExerciseLibrary(incidents, problems, rules, rulesProblem);
    }

    public MachineIdentity Machine() => MachineIdentifier.ForThisPc();

    public string Version
    {
        get
        {
            var v = typeof(ExerciseCatalog).Assembly.GetName().Version;
            return v is null ? "unknown" : $"{v.Major}.{v.Minor}.{v.Build}";
        }
    }

    public string ReportFolder => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments), "BruceEDR exercises");

    /// <summary>The learner's progress file, in the app's data folder: a finished exercise is remembered here, as the command line does.</summary>
    public IEducationProgress? Progress { get; } = new StoreProgress(AppPaths.DataRoot, AppLog.Info);

    public string? WriteText(string path, string text)
    {
        try { File.WriteAllText(path, text); return null; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException) { return ex.Message; }
    }

    public string? WriteBytes(string path, byte[] bytes)
    {
        try { File.WriteAllBytes(path, bytes); return null; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException) { return ex.Message; }
    }
}
