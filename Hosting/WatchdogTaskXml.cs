using System.Text;
using System.Xml.Linq;
using BruceEDR.Security;

namespace BruceEDR.Hosting;

/// <summary>
/// The scheduled task that runs the <see cref="Watchdog"/>, written as a Task Scheduler definition. schtasks has no switch for how
/// long a task may run or for battery power, and a task made without them gets Windows' defaults: one that its boot trigger started
/// is ended after 72 hours, it is not started on battery, and it is ended when the charger is pulled. The watchdog is one loop that
/// has to run for as long as the PC does, so from then until the next restart nothing started a hung or stopped service again, and
/// nobody was told. Windows still holds the start back while Battery saver is on; no setting changes that for a SYSTEM task.
/// </summary>
internal static class WatchdogTaskXml
{
    private static readonly XNamespace Schema = "http://schemas.microsoft.com/windows/2004/02/mit/task";

    /// <summary>The definition: started with Windows, as SYSTEM with full rights, with no time limit, on battery as on the charger.</summary>
    internal static string Build(string exe, string config)
    {
        static XElement E(string name, params object[] content) => new(Schema + name, content);
        var task = E("Task", new XAttribute("version", "1.2"),
            E("RegistrationInfo", E("Description", "Starts the BruceEDR service again when it stops monitoring.")),
            E("Triggers", E("BootTrigger", E("Enabled", true))),
            E("Principals", E("Principal", new XAttribute("id", "LocalSystem"), E("UserId", "S-1-5-18"), E("RunLevel", "HighestAvailable"))),
            E("Settings",
                E("DisallowStartIfOnBatteries", false),
                E("StopIfGoingOnBatteries", false),
                E("ExecutionTimeLimit", "PT0S")),
            // The path is quoted, as the service's is: a path with a space in it must not be able to mean C:\Program.exe (CWE-428).
            E("Actions", new XAttribute("Context", "LocalSystem"),
                E("Exec", E("Command", $"\"{exe}\""), E("Arguments", $"--watchdog --config \"{config}\""))));
        return new XDeclaration("1.0", "UTF-16", null) + Environment.NewLine + task;
    }

    /// <summary>
    /// Registers the task through <paramref name="schtasks"/>, which gets the arguments, and returns its exit code (-1 when it could not
    /// be asked). The definition says what SYSTEM runs at every start of Windows, so nobody else may change it before schtasks has read
    /// it. It goes into the program's own folder, which --install has just proved only administrators can write, never into %TEMP%,
    /// which belongs to the person who is signed in; it is private from its first byte, and it is deleted whatever schtasks answers.
    /// </summary>
    /// <param name="folder">Null, as always outside a test, is the folder of <paramref name="exe"/>.</param>
    internal static int Create(string task, string exe, string config, Func<string[], int> schtasks, string? folder = null)
    {
        string file = Path.Combine(folder ?? Path.GetDirectoryName(exe) ?? "", $"watchdog-task.{Guid.NewGuid():N}.xml");
        try
        {
            // UTF-16 with its byte order mark, the form Windows itself exports a task in.
            SecretFiles.CreateProtected(file, Encoding.Unicode.GetPreamble().Concat(Encoding.Unicode.GetBytes(Build(exe, config))).ToArray());
            return schtasks(new[] { "/Create", "/TN", task, "/XML", file, "/F" });
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"The definition of the watchdog task could not be written: {ex.Message}");
            return -1;
        }
        finally
        {
            try { SafePaths.DeleteFile(file); } catch { /* only administrators can read or change what is left, and nothing reads it again */ }
        }
    }
}
