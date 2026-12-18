using System.Text;
using BruceEDR.Configuration;
using BruceEDR.Hosting;

namespace BruceEDR.Gui.ViewModels;

// Plain C#, no WPF types: compiled into the test project (see BruceEDR.Tests.csproj) and run there against fake checks and a fake PC.

/// <summary>One line of the answer: what was found and what to do, as the doctor says it.</summary>
public sealed record PcCheckFinding(DoctorLevel Level, string Text, string Fix)
{
    /// <summary>The word on the finding's squared tag.</summary>
    public string Word => Level switch
    {
        DoctorLevel.Ok => "OK",
        DoctorLevel.Info => "Note",
        DoctorLevel.Warning => "Warning",
        _ => "Problem",
    };

    /// <summary>safe, info, watch or threat: the tag's colour.</summary>
    public string Tone => Level switch
    {
        DoctorLevel.Ok => "safe",
        DoctorLevel.Info => "info",
        DoctorLevel.Warning => "watch",
        _ => "threat",
    };

    /// <summary>"Fix: ..." for a warning or a problem, "Tip: ..." for a note, "" when there is nothing to do.</summary>
    public string FixLine => Fix.Trim().Length == 0 ? "" : (Level is DoctorLevel.Warning or DoctorLevel.Problem ? "Fix: " : "Tip: ") + Fix.Trim();
}

/// <summary>One check's findings under its heading.</summary>
public sealed record PcCheckSection(string Title, IReadOnlyList<PcCheckFinding> Findings);

/// <summary>Everything one "Check this PC" found.</summary>
public sealed record PcCheckReport(IReadOnlyList<PcCheckSection> Sections, bool Elevated, IReadOnlyList<string> NeedsAdministrator)
{
    public int Warnings => Sections.Sum(s => s.Findings.Count(f => f.Level == DoctorLevel.Warning));
    public int Problems => Sections.Sum(s => s.Findings.Count(f => f.Level == DoctorLevel.Problem));

    /// <summary>The doctor's verdict in a sentence.</summary>
    public string Summary => Problems > 0
        ? $"Not ready: {Count(Problems, "problem")} to fix first{(Warnings > 0 ? $", and {Count(Warnings, "warning")}" : "")}."
        : Warnings > 0 ? $"Ready, with {Count(Warnings, "warning")}. BruceEDR will run; read the warnings below."
        : "Ready.";

    /// <summary>Without administrator rights some checks see less: which ones, and what to do. "" when there is nothing to say.</summary>
    public string AdminNote => Elevated || NeedsAdministrator.Count == 0 ? ""
        : "This app does not run as administrator, so these checks could not see everything: " + string.Join(", ", NeedsAdministrator) +
          ". Open BruceEDR as administrator and check again.";

    /// <summary>The same text <c>BruceEDR.exe --doctor</c> prints, for the clipboard.</summary>
    public string ToText()
    {
        var sb = new StringBuilder();
        sb.AppendLine("BruceEDR, Check this PC (the same checks as BruceEDR.exe --doctor). Read-only: nothing was started, stopped or changed.");
        if (AdminNote.Length > 0) sb.AppendLine(AdminNote);
        foreach (var section in Sections)
        {
            sb.AppendLine();
            sb.AppendLine(section.Title);
            foreach (var f in section.Findings)
            {
                sb.AppendLine($"  [{f.Word}] {f.Text}");
                if (f.FixLine.Length > 0) sb.AppendLine("         " + f.FixLine);
            }
        }
        sb.AppendLine();
        sb.AppendLine("Result: " + Summary);
        return sb.ToString();
    }

    private static string Count(int n, string noun) => n == 1 ? $"1 {noun}" : $"{n} {noun}s";
}

/// <summary>
/// "Check this PC" (usage review U18): the doctor's read-only checks (<see cref="Doctor.Checks"/>, the ones <c>BruceEDR.exe --doctor</c>
/// runs) run in this app and come back as a report the window shows with each fix. A check reads; it starts, stops and changes
/// nothing. A check that fails is a warning, never a pass, and never hides the others.
/// </summary>
public static class PcCheck
{
    /// <summary>The heading of the doctor's check of administrator rights, which says it itself.</summary>
    private const string ElevationTitle = "Administrator rights";

    public static PcCheckReport Run(string configPath, string installDirectory, IDoctorSystem system, IReadOnlyList<IDoctorCheck> checks)
    {
        var context = Context(configPath, installDirectory, system);
        var sections = new List<PcCheckSection>();
        foreach (var check in checks)
        {
            List<PcCheckFinding> findings;
            try { findings = check.Run(context).Select(f => new PcCheckFinding(f.Level, f.Text, f.Fix ?? "")).ToList(); }
            catch (Exception ex)
            {
                findings = new List<PcCheckFinding>
                {
                    new(DoctorLevel.Warning, $"This check could not be completed ({ex.GetType().Name}: {ex.Message}).",
                        "Run BruceEDR.exe --doctor from an administrator prompt; if it still fails, report it with this line."),
                };
            }
            if (findings.Count > 0) sections.Add(new PcCheckSection(Title(check), findings));
        }

        bool elevated;
        try { elevated = system.IsElevated; }
        catch (Exception) { elevated = false; }
        // The doctor says where it could not look without administrator rights; those checks are the ones to name.
        var needsAdmin = elevated ? new List<string>()
            : sections.Where(s => s.Title != ElevationTitle && s.Findings.Any(f => f.Level != DoctorLevel.Ok &&
                    f.Text.Contains("administrator", StringComparison.OrdinalIgnoreCase)))
                .Select(s => s.Title).ToList();
        return new PcCheckReport(sections, elevated, needsAdmin);
    }

    private static string Title(IDoctorCheck check)
    {
        try { return check.Title; }
        catch (Exception) { return check.GetType().Name; }
    }

    /// <summary>What every check is handed: the config as the agent would load it, or the defaults and why it could not be read.</summary>
    internal static DoctorContext Context(string configPath, string installDirectory, IDoctorSystem system)
    {
        bool exists;
        try { exists = system.FileExists(configPath); }
        catch (Exception) { exists = false; }
        string? problem = null;
        BruceConfig config;
        try { config = exists ? ConfigLoader.Load(configPath) : Defaults(); }
        catch (Exception ex)
        {
            problem = ConfigPreflight.Describe(configPath, ex);
            config = Defaults();
        }
        return new DoctorContext
        {
            ConfigPath = configPath, InstallDirectory = installDirectory, Config = config,
            ConfigExists = exists, ConfigProblem = problem, System = system,
        };
    }

    private static BruceConfig Defaults()
    {
        var c = new BruceConfig();
        c.ClampAndValidate();
        return c;
    }
}
