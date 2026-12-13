using BruceEDR.Detection.Sigma;
using BruceEDR.Driver;

namespace BruceEDR.Hosting;

/// <summary>
/// <c>BruceEDR.exe --sigma-report &lt;folder&gt;</c>: every Sigma rule in a folder, loaded or left out, and why. Reads
/// files only; starts no engine and no monitor and needs no administrator. Exit code 0 when every file could be read
/// (whether or not each rule translated), 1 when a file could not be read at all, 2 when the folder is not there.
/// </summary>
public static class SigmaCommandLine
{
    /// <param name="writeRisk">The agent's folder trust check, for the note on files it would refuse; null is the real one.</param>
    public static int Report(string folder, TextWriter w, Func<string, string?>? writeRisk = null)
    {
        if (string.IsNullOrWhiteSpace(folder) || !Directory.Exists(folder))
        {
            w.WriteLine($"No folder '{folder}'. Name the folder that holds the Sigma rules (.yml), for example:");
            w.WriteLine("  BruceEDR.exe --sigma-report rules\\sigma");
            return 2;
        }
        string dir = Path.GetFullPath(folder);
        var result = SigmaLoader.LoadDirectory(dir);

        w.WriteLine($"Sigma rules in {dir}");
        w.WriteLine();
        foreach (var file in result.Outcomes.GroupBy(o => o.File))
        {
            w.WriteLine(file.Key);
            foreach (var o in file)
            {
                string title = o.Title.Length > 0 ? $"'{o.Title}'" : "(no title)";
                if (o.Rule is { } r)
                    w.WriteLine($"  loaded    {r.Id}  {title}  ({o.Category}, {o.Level}, {r.Score} points, " +
                                $"{r.Detection.Count} clause{(r.Detection.Count == 1 ? "" : "s")}" +
                                (r.Techniques.Count > 0 ? ", " + string.Join(" ", r.Techniques) : "") + ")");
                else
                    w.WriteLine($"  left out  {title}: {o.Reason}");
            }
        }
        foreach (var p in result.Unreadable)
        {
            w.WriteLine(p.File);
            w.WriteLine($"  NOT READ  {p.Reason}");
        }

        // The agent loads only files administrators alone can change; say which of these it would refuse, so a rule that
        // loads here and not in the agent is not a mystery. This does not change the exit code.
        var check = writeRisk ?? KernelPolicy.WriteRisk;
        var refused = new List<string>();
        foreach (var o in result.Outcomes.Where(o => o.Loaded).Select(o => o.File).Distinct())
        {
            string? risk;
            try { risk = check(Path.Combine(dir, o)); }
            catch (Exception ex) { risk = $"its permissions could not be read ({ex.GetType().Name})"; }
            if (risk is not null) refused.Add($"  {o}: {risk}");
        }

        w.WriteLine();
        w.WriteLine($"{result.LoadedCount} loaded, {result.LeftOutCount} left out" +
                    (result.Unreadable.Count > 0 ? $", {result.Unreadable.Count} file(s) could not be read" : "") + ".");
        if (result.Outcomes.Count == 0 && result.Unreadable.Count == 0)
            w.WriteLine("No .yml or .yaml file was found in the folder.");
        if (refused.Count > 0)
        {
            w.WriteLine("The agent would not load these files, because a standard user can change them " +
                        "(the agent's own rules\\sigma under Program Files is safe):");
            foreach (var line in refused) w.WriteLine(line);
        }
        if (result.LeftOutCount > 0)
            w.WriteLine("A rule is left out when BruceEDR cannot match exactly what it says; docs/DETECTION_LAB.md lists what translates.");
        return result.Unreadable.Count > 0 ? 1 : 0;
    }
}
