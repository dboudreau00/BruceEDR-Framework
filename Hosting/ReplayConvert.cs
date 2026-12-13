using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using BruceEDR.Replay;

namespace BruceEDR.Hosting;

/// <summary>
/// <c>BruceEDR.exe --convert-replay &lt;in&gt; &lt;out.jsonl&gt;</c>: turns a Windows event recording (.evtx, Sysmon .xml,
/// or a Security-Datasets .json, .jsonl or .zip) into a BruceEDR <c>.jsonl</c> scenario, so it can become a regression test once
/// expectations are added by hand. Starts no engine and no monitor, needs no administrator, and never overwrites a file.
/// </summary>
public static class ReplayConvert
{
    private static readonly JsonSerializerOptions CommentJson = new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    /// <returns>0 when the scenario was written, 2 when nothing was written.</returns>
    public static int Run(string? input, string? output, TextWriter w)
    {
        if (string.IsNullOrWhiteSpace(input) || string.IsNullOrWhiteSpace(output))
        {
            w.WriteLine("Usage: BruceEDR.exe --convert-replay <recording.evtx|.xml|.json|.zip> <scenario.jsonl>");
            return 2;
        }
        string inFull = Path.GetFullPath(input);
        string outFull = Path.GetFullPath(output);

        if (!File.Exists(inFull))
        {
            w.WriteLine($"There is no file '{inFull}'. Check the first path after --convert-replay.");
            return 2;
        }
        if (!ReplayLoader.IsReplayFile(inFull) || !ReplayLoader.IsWindowsEventRecording(inFull))
        {
            w.WriteLine($"'{Path.GetFileName(inFull)}' is not a Windows event recording. --convert-replay reads a .evtx event log, " +
                        "a Sysmon .xml export (wevtutil qe ... /f:xml), or a .json, .jsonl or .zip export of Windows events. " +
                        "A BruceEDR .jsonl scenario needs no converting.");
            return 2;
        }
        if (!outFull.EndsWith(".jsonl", StringComparison.OrdinalIgnoreCase))
        {
            w.WriteLine($"The scenario is written as JSON lines, so its name must end in .jsonl ('{Path.GetFileName(outFull)}' does not).");
            return 2;
        }
        if (File.Exists(outFull))
        {
            w.WriteLine($"'{outFull}' already exists, so nothing was written. Pick another name, or delete that file first.");
            return 2;
        }

        ReplayFile loaded;
        try { loaded = ReplayLoader.Load(inFull); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException or
                                       System.Diagnostics.Eventing.Reader.EventLogException)
        {
            w.WriteLine($"Could not read '{inFull}': {ex.Message}");
            return 2;
        }

        foreach (var note in loaded.Notes) w.WriteLine("  " + note);
        foreach (var warning in loaded.Warnings) w.WriteLine("  warning: " + warning);

        var scenario = loaded.Scenario with { Name = Path.GetFileNameWithoutExtension(outFull) };
        if (scenario.Events.Count == 0)
        {
            w.WriteLine("Nothing was written: no event in the recording became a signal BruceEDR replays.");
            return 2;
        }

        var lines = new List<string>
        {
            Comment($"Converted by BruceEDR --convert-replay from {Path.GetFileName(inFull)}, a recording of real Windows telemetry."),
            Comment("Before you commit it: scrub user, machine and host names, internal paths and anything secret on a command line; " +
                    "replace real addresses with RFC 5737 ones; then add expect entries by hand (see docs/DETECTION_LAB.md).")
        };
        lines.AddRange(loaded.Notes.Select(Comment));
        lines.AddRange(TraceFormat.Write(scenario));

        try
        {
            using var file = new FileStream(outFull, FileMode.CreateNew, FileAccess.Write, FileShare.None);
            using var writer = new StreamWriter(file, new UTF8Encoding(false)) { NewLine = "\n" };
            foreach (var line in lines) writer.WriteLine(line);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            w.WriteLine($"Could not write '{outFull}': {ex.Message}");
            return 2;
        }

        w.WriteLine($"Wrote {scenario.Events.Count} signal(s) to {outFull}.");
        w.WriteLine("Next: scrub it, add expectations such as rule:<id>:pid=<n> to its meta line, then check it with");
        w.WriteLine($"  BruceEDR.exe --selftest --verbose --scenarios \"{Path.GetDirectoryName(outFull)}\"");
        return 0;
    }

    private static string Comment(string text)
        => JsonSerializer.Serialize(new Dictionary<string, string> { ["#"] = text }, CommentJson);
}
