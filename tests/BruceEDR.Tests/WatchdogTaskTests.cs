using System.Text;
using System.Xml.Linq;
using BruceEDR.Hosting;
using BruceEDR.Security;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// The watchdog's scheduled task was created with schtasks switches, which cannot say how long a task may run or what happens on
/// battery power, so it got Windows' defaults: a task its boot trigger started is ended after 72 hours, is not started on battery
/// and is ended when the charger is pulled. It is created from a definition now. These read the definition and the arguments and
/// hand them to a function of their own: schtasks is never started and no task is ever created.
/// </summary>
public sealed class WatchdogTaskTests : IDisposable
{
    private const string Exe = @"C:\Program Files\BruceEDR\BruceEDR.exe";
    private const string Config = @"C:\Program Files\BruceEDR\bruce.config.json";
    private readonly string _dir = Links.NewDir();

    public void Dispose() => Links.Clean(_dir);

    private static XElement Definition(string exe = Exe, string config = Config) => XDocument.Parse(WatchdogTaskXml.Build(exe, config)).Root!;

    private static string Value(XElement task, params string[] path)
    {
        var at = task;
        foreach (string name in path) at = Assert.Single(at.Elements(task.Name.Namespace + name));
        return at.Value;
    }

    [Fact]
    public void Windows_ends_the_watchdog_neither_after_three_days_nor_when_the_charger_is_pulled()
    {
        var task = Definition();
        Assert.Equal("PT0S", Value(task, "Settings", "ExecutionTimeLimit"));
        Assert.Equal("false", Value(task, "Settings", "DisallowStartIfOnBatteries"));
        Assert.Equal("false", Value(task, "Settings", "StopIfGoingOnBatteries"));
    }

    [Fact]
    public void It_starts_with_Windows_as_SYSTEM_with_full_rights()
    {
        var task = Definition();
        Assert.Equal("http://schemas.microsoft.com/windows/2004/02/mit/task", task.Name.NamespaceName);
        Assert.Equal("BootTrigger", Assert.Single(task.Element(task.Name.Namespace + "Triggers")!.Elements()).Name.LocalName);
        Assert.Equal("true", Value(task, "Triggers", "BootTrigger", "Enabled"));
        Assert.Equal("S-1-5-18", Value(task, "Principals", "Principal", "UserId"));
        Assert.Equal("HighestAvailable", Value(task, "Principals", "Principal", "RunLevel"));
        // The action names the principal it runs as, or it would run as whoever registered the task.
        Assert.Equal(task.Descendants(task.Name.Namespace + "Principal").Single().Attribute("id")!.Value,
                     task.Element(task.Name.Namespace + "Actions")!.Attribute("Context")!.Value);
    }

    [Theory]
    [InlineData(Exe, Config)]
    [InlineData(@"C:\Program Files\R&D 'tools'\BruceEDR.exe", @"D:\EDR & more\bruce.config.json")]   // characters XML gives a meaning
    public void It_runs_the_installed_program_on_the_config_it_was_installed_with(string exe, string config)
    {
        var task = Definition(exe, config);
        Assert.Single(task.Element(task.Name.Namespace + "Actions")!.Elements());
        Assert.Equal($"\"{exe}\"", Value(task, "Actions", "Exec", "Command"));   // quoted: no C:\Program.exe can stand in for it
        Assert.Equal($"--watchdog --config \"{config}\"", Value(task, "Actions", "Exec", "Arguments"));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    public void Schtasks_reads_it_from_a_private_file_beside_the_program_that_is_gone_afterwards(int exitCode)
    {
        string exe = Path.Combine(_dir, "BruceEDR.exe");
        string[]? given = null;
        byte[] read = Array.Empty<byte>();
        bool locked = false;
        int rc = WatchdogTaskXml.Create("BruceEDRWatchdog", exe, Config, args =>
        {
            given = args;
            read = File.ReadAllBytes(args[4]);
            locked = SecretFiles.IsProtected(args[4]);
            return exitCode;
        });

        Assert.Equal(exitCode, rc);
        Assert.NotNull(given);
        Assert.Equal(new[] { "/Create", "/TN", "BruceEDRWatchdog", "/XML", given![4], "/F" }, given);
        // The folder --install proved only administrators can write, never a temp folder the signed-in user owns.
        Assert.Equal(_dir, Path.GetDirectoryName(given[4]));
        if (OperatingSystem.IsWindows()) Assert.True(locked, "the definition says what SYSTEM runs, so its file must not inherit the folder's access");
        // The form Windows exports a task in. schtasks refuses a file whose encoding is not the one it declares.
        Assert.Equal(new byte[] { 0xFF, 0xFE }, read[..2]);
        string text = Encoding.Unicode.GetString(read, 2, read.Length - 2);
        Assert.StartsWith("<?xml version=\"1.0\" encoding=\"UTF-16\"?>", text);
        Assert.Equal(WatchdogTaskXml.Build(exe, Config), text);
        Assert.Empty(Directory.GetFileSystemEntries(_dir));
    }

    [Fact]
    public void A_definition_that_cannot_be_written_is_a_failure_that_is_reported_not_a_crash_in_the_middle_of_an_install()
    {
        bool asked = false;
        int rc = WatchdogTaskXml.Create("BruceEDRWatchdog", Path.Combine(_dir, "missing", "BruceEDR.exe"), Config, _ => { asked = true; return 0; });
        Assert.NotEqual(0, rc);
        Assert.False(asked);
    }

    [Fact]
    public void Install_creates_the_task_from_the_definition()
    {
        string hosting = File.ReadAllText(TeachingFixtures.RepoFile("Hosting", "Hosting.cs"));
        Assert.Contains("WatchdogTaskXml.Create(WatchdogTask, exe, fullConfig", hosting);
        Assert.DoesNotContain("\"ONSTART\"", hosting);   // the switches make a task with Windows' three-day limit
        Assert.Contains("WatchdogTask = \"BruceEDRWatchdog\"", hosting);   // the name the guides, the doctor and the uninstaller use
    }
}
