using System.Globalization;
using System.Text.RegularExpressions;
using BruceEDR.Companions;
using BruceEDR.Configuration;
using Microsoft.Win32;

namespace BruceEDR.Hosting;

/// <summary>What <see cref="ServiceControl"/> reaches outside this program to install and remove the service: the tools, the service's registration and the installer's notes.</summary>
internal sealed class ServiceMachine
{
    /// <summary>The one a test lends the code it calls. Null, as always outside a test, is this PC.</summary>
    internal static readonly AsyncLocal<ServiceMachine?> Test = new();

    /// <summary>Runs sc, schtasks or taskkill: the exit code and what it printed. Null runs the real one.</summary>
    public Func<string, string[], (int Code, string Output)>? Tool { get; init; }

    /// <summary>
    /// True for a service that is deleted and stays in the list only until every program that has it open lets go. It still answers, as
    /// stopped, but it says nothing any more about what its owner had.
    /// </summary>
    public Func<string, bool> Deleted { get; init; } = MarkedForDeletion;

    /// <summary>The state of the watchdog task.</summary>
    public Func<string, DoctorTaskState> TaskState { get; init; } = name => new WindowsDoctorSystem().ScheduledTask(name);

    /// <summary>The kind of BruceEDR process that runs the engine now, or null for none.</summary>
    public Func<Core.EngineHolder?> Engine { get; init; } = () => new WindowsDoctorSystem().EngineHolder;

    /// <summary>The command line a service is registered with, or null when there is no such service, it is deleted or it cannot be read.</summary>
    public Func<string, string?> CommandLine { get; init; } = Registered;

    /// <summary>The start type of a service in the word sc.exe takes for it; "auto", what an install sets, when it cannot be read.</summary>
    public Func<string, string> StartType { get; init; } = RegisteredStart;

    /// <summary>The folder of this program. A service registered on a program in another one is not the package's own.</summary>
    public string ProgramFolder { get; init; } = AppContext.BaseDirectory;

    /// <summary>Who besides administrators can change a program or what is above it, or null for nobody.</summary>
    public Func<string, string?> WriteRisk { get; init; } = Driver.KernelPolicy.WriteRiskOfNearest;

    /// <summary>Where the installer's notes are kept, for the minutes between a removal and the install after it.</summary>
    public ICompanionServiceMemory Memory { get; init; } = new RegistryServiceMemory();

    /// <summary>Where the watchdog task's definition is written for schtasks to read. Null is the program's own folder.</summary>
    public string? DefinitionFolder { get; init; }

    /// <summary>Waits until no other process runs a program, for the time given at most, and says what it waited for, or null when there was none.</summary>
    public Func<string, TimeSpan, string?> AwaitExit { get; init; } = OthersEnded;

    /// <summary>How long an install waits for a service that is still being removed. Tests shorten it.</summary>
    public TimeSpan DeleteWait { get; init; } = TimeSpan.FromSeconds(60);

    /// <summary>Writes an error to the Application log, for a command the installer runs without a console. Tests pass a recorder.</summary>
    public Action<string> ReportError { get; init; } = text => System.Diagnostics.EventLog.WriteEntry("BruceEDR", text, System.Diagnostics.EventLogEntryType.Error, 1002);

    public static ServiceMachine Current => Test.Value ?? new ServiceMachine();

    /// <summary>
    /// Windows reports a service as stopped while its process is still ending, and that process holds its program file: an uninstaller that
    /// deletes the file right then has to leave it until the next restart.
    /// </summary>
    internal static string? OthersEnded(string program, TimeSpan limit)
    {
        var clock = System.Diagnostics.Stopwatch.StartNew();
        var waitedFor = new List<int>();
        bool ended = true;
        foreach (var p in System.Diagnostics.Process.GetProcessesByName(Path.GetFileNameWithoutExtension(program)))
        {
            using (p)
            {
                try
                {
                    if (p.Id == Environment.ProcessId || p.HasExited) continue;
                    string? image = null;
                    try { image = p.MainModule?.FileName; }
                    catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException) { }    // ending: it may be ours, so wait
                    if (image is not null && !string.Equals(image, program, StringComparison.OrdinalIgnoreCase)) continue;
                    waitedFor.Add(p.Id);
                    var left = limit - clock.Elapsed;
                    ended &= p.WaitForExit(left > TimeSpan.Zero ? left : TimeSpan.Zero);
                }
                catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException) { }        // it has ended, or cannot be waited for
            }
        }
        if (waitedFor.Count == 0) return null;
        string who = $"{Path.GetFileName(program)} (process {string.Join(", ", waitedFor)})";
        return ended ? $"Waited {clock.ElapsedMilliseconds} ms for {who} to end."
                     : $"{who} still runs after {limit.TotalSeconds:0} s; Windows may keep its file until the next restart.";
    }

    /// <summary>Read from the registry and not from <c>sc qc</c>, whose output loses letters of a path that the console's code page does not have.</summary>
    private static string? Registered(string service)
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + service);
            return key?.GetValue("DeleteFlag") is 1 ? null : key?.GetValue("ImagePath", null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
        }
        catch { return null; }
    }

    private static bool MarkedForDeletion(string service)
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + service);
            return key?.GetValue("DeleteFlag") is 1;
        }
        catch { return false; }
    }

    private static string RegisteredStart(string service)
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + service);
            return key?.GetValue("Start") switch { 3 => "demand", 4 => "disabled", _ => key?.GetValue("DelayedAutostart") is 1 ? "delayed-auto" : "auto" };
        }
        catch { return "auto"; }
    }
}

/// <summary>
/// Keeps the service on the config it was installed with. The path after <c>--config</c> in its registration decides that, and the installer
/// takes the service away and puts it back with a plain <c>--install</c>, on an upgrade and on a repair. A service installed with
/// <c>--install --config D:\EDR\bruce.config.json</c> then ran on the shipped config beside the program: monitor mode, no watchlist, no
/// exceptions, and nothing said so. So the installer's removal (<c>--uninstall --remember-for-upgrade</c>) notes the path where only
/// administrators can write, as the companions note whether they ran, and its install (<c>--install --after-upgrade</c>) uses the note once.
/// A path that is not there any more, that a standard user can change by now or that does not load is not used, and the output says so.
/// </summary>
internal static class ServiceConfigRecord
{
    /// <summary>The name of a service that is not called BruceEDR. The package looks for it (BRUCE_SERVICE_PATH) beside the service's own key.</summary>
    internal const string OtherNameValue = "InstalledServiceName";

    private static string Name(string service) => service + ".Config";

    /// <summary>
    /// Notes the name of an installed service when it is not the usual one (service.serviceName). The package can look up only names it knows,
    /// so an upgrade took such a service away and never put it back, and a repair did not stop it.
    /// </summary>
    public static void NoteInstalled(ICompanionServiceMemory memory, string service, TextWriter output)
    {
        try
        {
            if (string.Equals(service, new ServiceConfig().ServiceName, StringComparison.OrdinalIgnoreCase)) memory.Delete(OtherNameValue);
            else memory.Write(OtherNameValue, service);
        }
        catch (Exception ex)
        {
            output.WriteLine($"The name of the service '{service}' could not be noted for the installer ({ex.Message}). After an upgrade, run --install again.");
        }
    }

    /// <summary>Drops the note of <see cref="NoteInstalled"/> with the service.</summary>
    public static void NoteRemoved(ICompanionServiceMemory memory, TextWriter output)
    {
        try { memory.Delete(OtherNameValue); }
        catch (Exception ex) { output.WriteLine($"The note of the service's name could not be deleted ({ex.Message})."); }
    }

    /// <summary>The value of <c>--config</c> in the command line a service is registered with, or null when it names none.</summary>
    public static string? ConfigOf(string? commandLine)
    {
        var m = Regex.Match(commandLine ?? "", "\\s--config\\s+(?:\"([^\"]+)\"|([^\\s\"]+))", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
        return !m.Success ? null : m.Groups[1].Success ? m.Groups[1].Value : m.Groups[2].Value;
    }

    /// <summary>
    /// Notes the config of a service the installer is about to remove. Nothing is noted for one on the config beside the program
    /// (<paramref name="beside"/>), which is what a plain install uses anyway. With no service (<paramref name="commandLine"/> is null) the
    /// note of an earlier removal stays: a cancelled repair runs a second one, and the install that follows still needs it.
    /// </summary>
    public static void Remember(ICompanionServiceMemory memory, string service, string? commandLine, string beside, DateTime utcNow, TextWriter output,
        string program = "BruceEDR.exe")
    {
        if (commandLine is null) return;
        if (ConfigOf(commandLine) is not { } config || Same(config, beside)) { Forget(memory, service, output); return; }
        try
        {
            memory.Write(Name(service), utcNow.ToString("O", CultureInfo.InvariantCulture) + " " + config);
            output.WriteLine($"Noted for the install that follows: the service '{service}' runs on the config {config}.");
        }
        catch (Exception ex)
        {
            output.WriteLine($"The config of the service '{service}' could not be noted ({ex.Message}). To put the service back on it afterwards: " +
                             $"{program} --install --config \"{config}\"");
        }
    }

    /// <summary>Drops the note. A failure is said, never thrown: a note left behind is too old to be used an hour later.</summary>
    public static void Forget(ICompanionServiceMemory memory, string service, TextWriter output)
    {
        try { memory.Delete(Name(service)); }
        catch (Exception ex) { output.WriteLine($"The note of the config of '{service}' could not be deleted ({ex.Message})."); }
    }

    /// <summary>
    /// The config for an <c>--install</c> that names none, or null for the one beside the program, as ever: the one the service is registered
    /// with (<paramref name="commandLine"/>) when there is a service, and after the installer's removal the one it noted. The note is dropped.
    /// </summary>
    public static string? Choose(ICompanionServiceMemory memory, string service, string? commandLine, bool afterUpgrade, string beside, DateTime utcNow,
        Func<string, string?> trustProblem, TextWriter output, string program = "BruceEDR.exe")
    {
        string? config = ConfigOf(commandLine);
        if (commandLine is null && afterUpgrade)
        {
            try { config = Noted(memory.Read(Name(service)), utcNow); }
            catch (Exception ex)
            {
                output.WriteLine($"Which config the service '{service}' had before could not be read ({ex.Message}), so it is set up on {beside}.");
            }
        }
        Forget(memory, service, output);
        if (config is null || Same(config, beside)) return null;

        if (Problem(config, trustProblem) is { } why)
        {
            output.WriteLine($"The service '{service}' had the config {config}, which is not used: {why}. It is set up on {beside} instead. " +
                             $"Once that is put right: {program} --install --config \"{config}\"");
            return null;
        }
        output.WriteLine($"The service '{service}' keeps its config {config}. For another one: {program} --install --config <path>.");
        return config;
    }

    /// <summary>The path in a note this upgrade or repair made, or null: the removal and the install after it are minutes apart.</summary>
    private static string? Noted(object? value, DateTime utcNow)
    {
        string[] parts = (value as string ?? "").Split(' ', 2);
        if (parts.Length != 2 || !DateTime.TryParse(parts[0], CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out DateTime when) ||
            when.Kind != DateTimeKind.Utc) return null;
        TimeSpan age = utcNow - when;
        return age <= CompanionServiceInstaller.UpgradeRecordLifetime && age >= -TimeSpan.FromMinutes(5) ? parts[1] : null;
    }

    /// <summary>Why a service may not be put on this config, or null. Asked again here because the file may have changed since it was installed with.</summary>
    private static string? Problem(string config, Func<string, string?> trustProblem)
    {
        if (!Path.IsPathFullyQualified(config)) return "it is not a full path";
        if (!File.Exists(config)) return "the file is not there";
        if (trustProblem(config) is { } trust) return trust;
        try { ConfigLoader.Load(config); return null; }
        catch (Exception ex) { return ex.Message; }
    }

    /// <summary>True when both name one file, by their spelling.</summary>
    internal static bool Same(string a, string b)
    {
        try { return string.Equals(Path.GetFullPath(a), Path.GetFullPath(b), StringComparison.OrdinalIgnoreCase); }
        catch { return string.Equals(a, b, StringComparison.OrdinalIgnoreCase); }
    }
}
