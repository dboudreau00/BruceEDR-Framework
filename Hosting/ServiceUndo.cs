using System.Globalization;
using System.Text.RegularExpressions;
using BruceEDR.Companions;
using BruceEDR.Security;

namespace BruceEDR.Hosting;

/// <summary>One service as the installer found it: enough to register it again and to leave it running or stopped as it was.</summary>
/// <param name="CommandLine">The registered command line, its program in quotes.</param>
/// <param name="Start">The start type, in the word sc.exe takes for it.</param>
/// <param name="Watchdog">The core's watchdog task. A companion has none.</param>
/// <param name="AppMonitored">The desktop app ran the engine, so the service was stopped for that reason. An uninstall ends the app.</param>
internal sealed record ServiceBefore(string Service, string CommandLine, string Start, bool Running, DoctorTaskState Watchdog = DoctorTaskState.NotFound, bool AppMonitored = false)
{
    /// <summary>
    /// The watchdog has to run again: it did, or it could not be told. A service that is stopped while its watchdog runs was not stopped by
    /// its owner. The watchdog stands down for another engine, or it is trying to start a service that fails.
    /// </summary>
    public bool WatchdogRan => Watchdog is DoctorTaskState.Running or DoctorTaskState.Unknown;

    public string Program => ServiceUndo.ProgramOf(CommandLine) ?? "";

    /// <summary>The config the service runs on: the one it was registered with, else the one beside its program.</summary>
    public string Config => ServiceConfigRecord.ConfigOf(CommandLine) ?? Path.Combine(Path.GetDirectoryName(Program) ?? "", "bruce.config.json");
}

/// <summary>
/// What the installer needs to undo a removal or a take-over of a service, beside <see cref="ServiceConfigRecord"/>'s note. Two cases had
/// nothing to go by. An MSI installed while a service ran from another folder (a copy from the zip) took that service over, and a cancel then
/// removed it for good. And an uninstall that was cancelled started a service its owner had stopped, on the config in the install folder.
/// So the step that changes the service writes down how it was registered, under the same key as the other notes, and the rollback registers
/// it again. The package deletes the note when the installation has succeeded (ForgetUndoNotes), so nothing is left behind (#109).
/// A program that a standard user could have replaced by now is never registered again: it would run as SYSTEM.
/// </summary>
internal static class ServiceUndo
{
    /// <summary>The core's note. One name whatever the service is called, so the package can delete it by name.</summary>
    internal const string CoreNote = "BruceEDR.Undo";

    internal static string NoteOf(CompanionDescriptor d) => d.ServiceName + ".Undo";

    /// <summary>The full path of the program in a service's command line, or null when it cannot be told.</summary>
    internal static string? ProgramOf(string? commandLine) => Split(commandLine)?.Program;

    private static (string Program, string Arguments)? Split(string? commandLine)
    {
        var m = Regex.Match(Environment.ExpandEnvironmentVariables(commandLine ?? ""), "^\\s*(?:\"([^\"]+)\"|(\\S.*?\\.exe)(?=\\s|$))(.*)$",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Singleline);
        if (!m.Success) return null;
        string program = m.Groups[1].Success ? m.Groups[1].Value : m.Groups[2].Value;
        try { return Path.IsPathFullyQualified(program) ? (Path.GetFullPath(program), m.Groups[3].Value) : null; }
        catch { return null; }
    }

    /// <summary>
    /// True when a service is registered on a program that is surely not in <paramref name="ownFolder"/>. One whose program cannot be told
    /// is not: the installer then goes on as it does for its own.
    /// </summary>
    internal static bool Elsewhere(string? commandLine, string ownFolder)
        => ProgramOf(commandLine) is { } program && Path.GetDirectoryName(program) is { } folder &&
           !ServiceConfigRecord.Same(folder, Path.TrimEndingDirectorySeparator(ownFolder));

    /// <summary>The command line with the config said, for a service of another folder that was registered without one: it reads the one beside its own program.</summary>
    internal static string? WithConfig(string? commandLine, string ownFolder)
        => commandLine is not null && ServiceConfigRecord.ConfigOf(commandLine) is null && Elsewhere(commandLine, ownFolder)
            ? $"{commandLine} --config \"{Path.Combine(Path.GetDirectoryName(ProgramOf(commandLine))!, "bruce.config.json")}\""
            : commandLine;

    /// <summary>Notes how a service is registered. A failure is said, never thrown.</summary>
    /// <returns>False when nothing was noted.</returns>
    internal static bool Remember(ICompanionServiceMemory memory, string note, ServiceBefore before, DateTime utcNow, TextWriter output)
    {
        // Quoted, whoever registered it: a path with a space in it must not be able to mean C:\Program.exe (CWE-428).
        if (Split(before.CommandLine) is not { } parts) return false;
        try
        {
            memory.Write(note, string.Join('|', utcNow.ToString("O", CultureInfo.InvariantCulture), before.Running ? "running" : "stopped", before.Start,
                before.Watchdog.ToString(), before.AppMonitored ? "app" : "-", before.Service, $"\"{parts.Program}\"{parts.Arguments}"));
            output.WriteLine($"Noted in case this installation is undone: the service '{before.Service}' of {parts.Program}, {(before.Running ? "running" : "stopped")}.");
            return true;
        }
        catch (Exception ex)
        {
            output.WriteLine($"How the service '{before.Service}' was set up could not be noted ({ex.Message}). If this installation is undone, it is not put back as it was.");
            return false;
        }
    }

    /// <summary>Reads the note and drops it. Null for none, one that cannot be trusted or understood, and one too old to be from this installation.</summary>
    internal static ServiceBefore? Take(ICompanionServiceMemory memory, string note, DateTime utcNow, TextWriter output)
    {
        string[] parts;
        try { parts = (memory.Read(note) as string ?? "").Split('|', 7); }
        catch (Exception ex)
        {
            output.WriteLine($"How the service was set up before could not be read ({ex.Message}).");
            parts = Array.Empty<string>();
        }
        Forget(memory, note, output);
        if (parts.Length != 7 || !DateTime.TryParse(parts[0], CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out DateTime when) ||
            when.Kind != DateTimeKind.Utc || parts[1] is not ("running" or "stopped") || !StartWords.Contains(parts[2]) ||
            !Enum.TryParse(parts[3], out DoctorTaskState watchdog) || Split(parts[6]) is null) return null;
        TimeSpan age = utcNow - when;
        if (age > CompanionServiceInstaller.UpgradeRecordLifetime || age < -TimeSpan.FromMinutes(5)) return null;
        return new ServiceBefore(parts[5], parts[6], parts[2], parts[1] == "running", watchdog, parts[4] == "app");
    }

    internal static readonly string[] StartWords = { "auto", "delayed-auto", "demand", "disabled" };

    internal static void Forget(ICompanionServiceMemory memory, string note, TextWriter output)
    {
        try { memory.Delete(note); }
        catch (Exception ex) { output.WriteLine($"The note '{note}' could not be deleted ({ex.Message})."); }
    }

    /// <summary>
    /// Why the service may not be registered on its program again, or null. The folder does not have to be under Program Files, as it must for
    /// an install: it is the owner's own choice, as long as only administrators can change it.
    /// </summary>
    internal static string? Refusal(ServiceBefore before, Func<string, string?> writeRisk)
    {
        try { return SafePaths.FindLink(before.Program) is { } link ? $"{link} is a link" : writeRisk(before.Program); }
        catch (Exception ex) { return $"its folder could not be checked ({ex.Message})"; }
    }

    /// <summary>The sentence for a service that <see cref="Refusal"/> kept out.</summary>
    /// <param name="next">What sets the service up instead, or what the reader has to do for it.</param>
    internal static string RefusedMessage(ServiceBefore before, string why, string next)
        => $"The service '{before.Service}' ran from {before.Program} before this installation. It is not put back there: {why}, so a replaced program would run as SYSTEM. {next}";

    /// <summary>For <see cref="RefusedMessage"/>, when a version in the install folder goes on after this.</summary>
    internal const string OwnServiceNext = "The BruceEDR version in the install folder sets up its own service instead; check that it runs.";
}
