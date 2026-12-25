using System.Diagnostics;
using System.Xml.Linq;
using BruceEDR.Companions;
using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Hosting;
using Microsoft.Win32;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// What an installation that fails or is cancelled leaves behind for a service it had taken over from another folder, and an uninstall for the
/// services it had removed: the same registration, running only if it ran, and no note. The commands are run in the order the package gives them
/// (InstallerUpgradeTests pins that order and the words), against a stand-in for sc.exe and schtasks.exe. Nothing here touches this PC's services.
/// </summary>
public sealed class ServiceUndoTests : IDisposable
{
    private const string Own = @"C:\Program Files\BruceEDR";
    private const string Exe = Own + @"\BruceEDR.exe";
    private const string Beside = Own + @"\bruce.config.json";
    private const string ZipExe = @"D:\Tools\BruceEDR\BruceEDR.exe";

    private readonly string _dir = Path.Combine(Path.GetTempPath(), "bruce-undo-" + Guid.NewGuid().ToString("N"));
    private readonly string _zipConfig;
    private readonly Pc _pc = new();

    public ServiceUndoTests()
    {
        Directory.CreateDirectory(_dir);
        _zipConfig = Path.Combine(_dir, "bruce.config.json");
        File.WriteAllText(_zipConfig, "{ \"response\": { \"mode\": \"enforce\" } }");
    }

    public void Dispose() { ServiceMachine.Test.Value = null; try { Directory.Delete(_dir, recursive: true); } catch { } }

    private sealed class Notes : ICompanionServiceMemory
    {
        public readonly Dictionary<string, object> Values = new();
        public object? Read(string name) => Values.GetValueOrDefault(name);
        public void Write(string name, object value) => Values[name] = value;
        public void Delete(string name) => Values.Remove(name);
    }

    private sealed class Service { public int State = 1; public string CommandLine = ""; public string Start = "auto"; }

    /// <summary>The services and the one watchdog task of a PC, as sc.exe and schtasks.exe answer for them.</summary>
    private sealed class Pc
    {
        public readonly Dictionary<string, Service> Services = new(StringComparer.OrdinalIgnoreCase);
        public string? Task;
        public bool TaskRuns, TaskDisabled;
        /// <summary>Who runs the engine beside the service.</summary>
        public EngineHolder? Engine;
        /// <summary>Another program has every service open: a deleted one stays, stopped, and answers 1072 until it has been asked twice to change.</summary>
        public bool HeldOpen;
        private readonly HashSet<string> _deleted = new(StringComparer.OrdinalIgnoreCase);
        private int _asked;
        public readonly Notes Notes = new();
        public readonly List<string> Reported = new();
        public readonly List<string> Calls = new();
        public Func<string, string?> WriteRisk = _ => null;

        /// <summary>The PC as the program in <paramref name="folder"/> sees it.</summary>
        public ServiceMachine From(string folder) => new()
        {
            Tool = Run, CommandLine = s => _deleted.Contains(s) ? null : Services.GetValueOrDefault(s)?.CommandLine, Deleted = _deleted.Contains, StartType = s => Services[s].Start, Memory = Notes,
            ProgramFolder = folder, WriteRisk = p => WriteRisk(p), ReportError = Reported.Add, DefinitionFolder = Path.GetTempPath(),
            Engine = () => Engine,
            AwaitExit = (program, _) => { Calls.Add("wait for " + program); return null; },
            TaskState = _ => Task is null ? DoctorTaskState.NotFound : TaskDisabled ? DoctorTaskState.Disabled : TaskRuns ? DoctorTaskState.Running : DoctorTaskState.Ready,
        };

        public (int, string) Run(string tool, string[] a)
        {
            Calls.Add(tool + " " + string.Join(' ', a));
            string? After(string name) => Array.IndexOf(a, name) is >= 0 and var i ? a[i + 1] : null;
            if (tool == "schtasks")
            {
                switch (a[0])
                {
                    case "/Query": return (Task is null ? 1 : 0, "");
                    case "/Create": Task = File.ReadAllText(After("/XML")!); TaskRuns = TaskDisabled = false; return (0, "");
                    case "/Change": TaskDisabled = a.Contains("/DISABLE"); return (0, "");
                    case "/Run": TaskRuns = Task is not null; return (Task is null ? 1 : 0, "");
                    case "/End": TaskRuns = false; return (0, "");
                    case "/Delete": Task = null; TaskRuns = false; return (0, "");
                }
                return (0, "");
            }
            if (tool != "sc") return (0, "");
            if (HeldOpen && a[0] == "delete" && Services.ContainsKey(a[1]) && _deleted.Add(a[1])) return (0, "");
            if (_deleted.Contains(a[1]) && a[0] is "config" or "create" or "start" or "delete")
            {
                if (a[0] == "config" && ++_asked >= 2) { Services.Remove(a[1]); _deleted.Remove(a[1]); HeldOpen = false; }
                return (1072, "");
            }
            var s = Services.GetValueOrDefault(a[1]);
            if (a[0] == "create")
            {
                if (s is not null) return (1073, "");
                Services[a[1]] = new Service { CommandLine = After("binPath=")!, Start = After("start=")! };
                return (0, "");
            }
            if (s is null) return (1060, "");
            switch (a[0])
            {
                case "query" or "queryex": return (0, $"SERVICE_NAME: {a[1]}\n        TYPE               : 10  WIN32_OWN_PROCESS\n        STATE              : {s.State}  STATE\n");
                case "config": s.CommandLine = After("binPath=") ?? s.CommandLine; s.Start = After("start=") ?? s.Start; return (0, "");
                case "start" when s.Start == "disabled": return (1058, "");
                case "start" when s.State == 4: return (1056, "");
                case "start": s.State = 4; return (0, "");
                case "stop": s.State = 1; return (0, "");
                case "delete": Services.Remove(a[1]); return (0, "");
                default: return (0, "");
            }
        }

        public string Picture() => string.Join("; ", Services.OrderBy(s => s.Key, StringComparer.Ordinal).Select(s => $"{s.Key} {s.Value.State} {s.Value.Start} {s.Value.CommandLine}")) +
                                   $" | task {(Task is null ? "none" : Task[Task.IndexOf("<Exec>", StringComparison.Ordinal)..])} {TaskRuns} {TaskDisabled}";
    }

    // The package's commands, as Program.cs runs them, by the program in the install folder. Each gets the PC as it is then.

    private int Install(bool takeOver)
    {
        ServiceMachine.Test.Value = _pc.From(Own);
        if (!takeOver && ServiceControl.PutBack(Beside) is { } back) return back;
        // The config in the temp folder of this test is one a standard user can change, so what the program decides by itself is only asked for
        // the registration here (ServiceConfigTests has the choice of the config).
        return ServiceControl.Install(new BruceConfig(), Beside, Exe, out _, takeOver);
    }

    private int Uninstall(bool upgrade = false, bool rememberForUndo = false, bool undo = false, bool oldReturns = false)
    {
        ServiceMachine.Test.Value = _pc.From(Own);
        return ServiceControl.Uninstall(new BruceConfig(), upgrade, rememberForUndo, undo, oldReturns);
    }

    private void Watchdog(string exe, string config, bool runs)
    {
        _pc.Task = WatchdogTaskXml.Build(exe, config);
        _pc.TaskRuns = runs;
    }

    // ------------------------------------------------------------------ an install that takes a service over

    [Theory]
    [InlineData(4, "auto", "runs")]
    [InlineData(1, "auto", "ready")]            // its owner had stopped it, and its watchdog first
    [InlineData(1, "auto", "runs")]             // nobody stopped it: it stands down for another engine, or cannot start and is tried again
    [InlineData(1, "auto", "disabled")]
    [InlineData(1, "disabled", "none")]
    [InlineData(4, "demand", "none")]
    [InlineData(4, "disabled", "runs")]         // disabled while it ran: it runs until it is stopped
    public void A_service_of_another_folder_is_taken_over_and_an_installation_that_is_undone_gives_it_back(int state, string start, string watchdog)
    {
        _pc.Services["BruceEDR"] = new Service { State = state, Start = start, CommandLine = $"\"{ZipExe}\" --config \"{_zipConfig}\"" };
        if (watchdog != "none") Watchdog(ZipExe, _zipConfig, runs: watchdog == "runs");
        _pc.TaskDisabled = watchdog == "disabled";
        string before = _pc.Picture();

        Assert.Equal(0, Install(takeOver: true));                               // RestoreBruceService
        Assert.Equal($"\"{Exe}\" --config \"{Beside}\"", _pc.Services["BruceEDR"].CommandLine);
        Assert.Equal(4, _pc.Services["BruceEDR"].State);
        Assert.Contains(Exe, _pc.Task);
        Assert.Equal(new[] { ServiceUndo.CoreNote }, _pc.Notes.Values.Keys);

        Assert.Equal(0, Uninstall(upgrade: true, undo: true));                  // RollbackRestoreBruceService, while the new files are there
        Assert.Equal(before, _pc.Picture());
        Assert.Empty(_pc.Notes.Values);
        Assert.Empty(_pc.Reported);

        Assert.Equal(0, Install(takeOver: false));                              // PutBackBruceService of an upgrade: not this program's service
        Assert.Equal(before, _pc.Picture());
    }

    [Fact]
    public void A_removal_waits_for_the_programs_process_so_that_its_file_can_be_deleted()
    {
        _pc.Services["BruceEDR"] = new Service { State = 4, CommandLine = $"\"{Exe}\" --config \"{Beside}\"" };
        Watchdog(Exe, Beside, runs: true);
        Assert.Equal(0, Uninstall());
        int Call(string start) => _pc.Calls.FindIndex(c => c.StartsWith(start, StringComparison.Ordinal));
        Assert.InRange(Call("schtasks /End"), 0, Call("sc stop") - 1);
        Assert.InRange(Call("sc stop"), 0, Call("wait for " + Exe) - 1);
        Assert.InRange(Call("wait for " + Exe), 0, Call("sc delete") - 1);
    }

    [Fact]
    public async Task The_wait_ends_with_the_process_and_only_a_process_of_that_very_file_is_waited_for()
    {
        string name = "Wait" + Guid.NewGuid().ToString("N") + ".exe", program = Path.Combine(_dir, name), other = Path.Combine(Directory.CreateDirectory(Path.Combine(_dir, "other")).FullName, name);
        foreach (var f in new[] { program, other }) File.Copy(Path.Combine(Environment.SystemDirectory, "cmd.exe"), f);
        System.Diagnostics.Process Start(string file) => System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(file, "/d /q /k")
            { UseShellExecute = false, CreateNoWindow = true, RedirectStandardInput = true, RedirectStandardOutput = true })!;     // runs until its input ends

        Assert.Null(ServiceMachine.OthersEnded(program, TimeSpan.FromSeconds(5)));
        using var elsewhere = Start(other);
        using var ours = Start(program);
        try
        {
            string stuck = ServiceMachine.OthersEnded(program, TimeSpan.FromMilliseconds(200))!;
            Assert.Contains("still runs", stuck);
            Assert.Contains(ours.Id.ToString(System.Globalization.CultureInfo.InvariantCulture), stuck);
            Assert.DoesNotContain(elsewhere.Id.ToString(System.Globalization.CultureInfo.InvariantCulture) + ",", stuck);

            var ending = Task.Run(async () => { await Task.Delay(300); ours.StandardInput.Close(); });
            Assert.StartsWith("Waited ", ServiceMachine.OthersEnded(program, TimeSpan.FromSeconds(30)));
            File.Delete(program);
            Assert.False(File.Exists(program));
            Assert.False(elsewhere.HasExited);
            await ending;
        }
        finally { foreach (var p in new[] { ours, elsewhere }) try { if (!p.HasExited) p.Kill(); p.WaitForExit(5000); } catch { } }
    }

    [Fact]
    public void An_installation_cancelled_before_the_take_over_leaves_the_service_of_the_other_folder_alone()
    {
        _pc.Services["BruceEDR"] = new Service { State = 4, CommandLine = $"\"{ZipExe}\" --config \"{_zipConfig}\"" };
        Watchdog(ZipExe, _zipConfig, runs: true);
        string before = _pc.Picture();
        Assert.Equal(0, Uninstall(upgrade: true, undo: true));
        Assert.Equal(before, _pc.Picture());
        Assert.DoesNotContain(_pc.Calls, c => c.StartsWith("sc delete", StringComparison.Ordinal) || c.StartsWith("sc stop", StringComparison.Ordinal));
        Assert.Empty(_pc.Notes.Values);
    }

    [Theory]
    [InlineData(true)]                          // before the new files came: the old version's own program undoes its removal
    [InlineData(false)]                         // at the very end: the new one does, and the old one finds nothing to do
    public void An_upgrade_that_is_undone_gives_the_service_of_another_folder_back_too(bool early)
    {
        _pc.Services["BruceEDR"] = new Service { State = 4, CommandLine = $"\"{ZipExe}\" --config \"{_zipConfig}\"" };
        Watchdog(ZipExe, _zipConfig, runs: true);
        string before = _pc.Picture();

        Assert.Equal(0, Uninstall(upgrade: true));                              // RemoveBruceService of the old version
        Assert.Empty(_pc.Services);
        if (!early)
        {
            Assert.Equal(0, Install(takeOver: true));
            Assert.Equal(0, Uninstall(upgrade: true, undo: true));
            Assert.Equal(before, _pc.Picture());
        }
        Assert.Equal(0, Install(takeOver: false));
        Assert.Equal(before, _pc.Picture());
        Assert.DoesNotContain(ServiceUndo.CoreNote, _pc.Notes.Values.Keys);
    }

    [Fact]
    public void A_program_a_standard_user_could_replace_is_never_registered_again_and_the_application_log_says_so()
    {
        _pc.Services["BruceEDR"] = new Service { State = 4, CommandLine = $"\"{ZipExe}\" --config \"{_zipConfig}\"" };
        Watchdog(ZipExe, _zipConfig, runs: true);
        _pc.WriteRisk = p => p.StartsWith(@"D:\Tools", StringComparison.OrdinalIgnoreCase) ? "Users can change it" : null;

        Assert.Equal(0, Install(takeOver: true));                               // the package's own service replaces it all the same
        Assert.Equal(0, Uninstall(upgrade: true, undo: true));
        Assert.Empty(_pc.Services);
        Assert.Null(_pc.Task);
        string said = Assert.Single(_pc.Reported);
        Assert.Contains(ZipExe, said);
        Assert.Contains("Users can change it", said);
        // The package alone creates no service on a PC that has none.
        Assert.Contains("Install the BruceEDR package again and then run from an administrator prompt: BruceEDR.exe --install", said);
        Assert.Empty(_pc.Notes.Values);                                         // nobody is left to read one (#109)

        // In an upgrade the old version is still there, and its own service is better than none.
        _pc.Services["BruceEDR"] = new Service { State = 4, CommandLine = $"\"{ZipExe}\" --config \"{_zipConfig}\"" };
        Assert.Equal(0, Uninstall(upgrade: true));
        Assert.Equal(0, Install(takeOver: true));
        Assert.Equal(0, Uninstall(upgrade: true, undo: true, oldReturns: true));
        Assert.Contains("sets up its own service instead", _pc.Reported.Last());
        Assert.Equal(0, Install(takeOver: false));
        Assert.Equal($"\"{Exe}\" --config \"{Beside}\"", _pc.Services["BruceEDR"].CommandLine);
        Assert.Equal(4, _pc.Services["BruceEDR"].State);
    }

    [Fact]
    public void A_service_of_another_folder_with_a_name_of_its_own_does_not_get_a_second_one_beside_it()
    {
        // Its name is in its own config and in the note its install made; the shipped config in the install folder does not know it.
        _pc.Services["Guard"] = new Service { State = 4, CommandLine = $"\"{ZipExe}\" --config \"{_zipConfig}\"" };
        _pc.Notes.Values[ServiceConfigRecord.OtherNameValue] = "Guard";
        Watchdog(ZipExe, _zipConfig, runs: true);
        string before = _pc.Picture();
        Assert.Equal(0, Install(takeOver: true));
        Assert.Equal(new[] { "BruceEDR" }, _pc.Services.Keys);
        // The old watchdog is ended before its service: it would start it again, and Task Scheduler starts no second one beside it.
        int Turn(string call) => _pc.Calls.FindIndex(c => c.StartsWith(call, StringComparison.Ordinal));
        Assert.InRange(Turn("schtasks /End"), 0, Turn("sc stop Guard"));
        Assert.Equal(0, Uninstall(upgrade: true, undo: true));
        Assert.Equal(before, _pc.Picture());
        Assert.Equal(new[] { ServiceConfigRecord.OtherNameValue }, _pc.Notes.Values.Keys);
    }

    [Fact]
    public void The_config_beside_the_other_program_is_kept_for_a_service_that_was_registered_without_one()
    {
        string bare = $"\"{Path.Combine(_dir, "BruceEDR.exe")}\"";
        Assert.Equal(_zipConfig, ServiceConfigRecord.ConfigOf(ServiceUndo.WithConfig(bare, Own)));
        Assert.Equal($"\"{Exe}\"", ServiceUndo.WithConfig($"\"{Exe}\"", Own));
        Assert.Null(ServiceUndo.WithConfig(null, Own));
    }

    [Theory]
    [InlineData("\"D:\\My Tools\\BruceEDR.exe\" --config x", @"D:\My Tools\BruceEDR.exe", true)]
    [InlineData(@"D:\My Tools\BruceEDR.exe --config x", @"D:\My Tools\BruceEDR.exe", true)]
    [InlineData(@"C:\PROGRAM FILES\BruceEDR\.\BruceEDR.exe", @"C:\PROGRAM FILES\BruceEDR\BruceEDR.exe", false)]
    [InlineData("BruceEDR.exe --config x", null, false)]
    [InlineData("", null, false)]
    [InlineData(null, null, false)]
    public void The_program_of_a_service_is_read_from_its_command_line(string? commandLine, string? program, bool elsewhere)
    {
        Assert.Equal(program, ServiceUndo.ProgramOf(commandLine));
        Assert.Equal(elsewhere, ServiceUndo.Elsewhere(commandLine, Own + "\\"));
    }

    [Fact]
    public void A_note_is_used_once_only_for_an_hour_and_only_when_it_is_understood()
    {
        var now = new DateTime(2026, 12, 25, 10, 0, 0, DateTimeKind.Utc);
        var before = new ServiceBefore("BruceEDR", @"D:\My Tools\BruceEDR.exe --config x", "auto", true, DoctorTaskState.Ready, true);
        ServiceBefore? Take(DateTime at) => ServiceUndo.Take(_pc.Notes, "n", at, TextWriter.Null);
        void Note() => Assert.True(ServiceUndo.Remember(_pc.Notes, "n", before, now, TextWriter.Null));

        Note();
        // Quoted, whoever registered it without: D:\My.exe must not be able to run in its place.
        Assert.Equal(before with { CommandLine = "\"D:\\My Tools\\BruceEDR.exe\" --config x" }, Take(now.AddMinutes(5)));
        Assert.Null(Take(now.AddMinutes(5)));
        Note();
        Assert.Null(Take(now.AddHours(2)));
        Assert.Empty(_pc.Notes.Values);
        foreach (string bad in new[] { "", "x|running|auto|Ready|-|a|\"D:\\a.exe\"", now.ToString("O") + "|running|boot|Ready|-|BruceEDR|\"D:\\a.exe\"",
            now.ToString("O") + "|running|auto|sometimes|-|BruceEDR|\"D:\\a.exe\"", now.ToString("O") + "|running|auto|Ready|-|BruceEDR|a.exe" })
        {
            _pc.Notes.Values["n"] = bad;
            Assert.Null(Take(now));
            Assert.Empty(_pc.Notes.Values);
        }
    }

    // ------------------------------------------------------------------ an uninstall that is undone

    [Theory]
    [InlineData(4, true)]
    [InlineData(1, false)]
    [InlineData(1, true)]                       // stopped, but not by its owner
    public void An_uninstall_that_is_undone_brings_the_core_back_on_its_config_and_running_only_if_it_ran(int state, bool watchdogRuns)
    {
        _pc.Services["BruceEDR"] = new Service { State = state, CommandLine = $"\"{Exe}\" --config \"{_zipConfig}\"" };
        Watchdog(Exe, _zipConfig, runs: watchdogRuns);
        string before = _pc.Picture();
        Assert.Equal(0, Uninstall(rememberForUndo: true));                      // RemoveBruceService
        Assert.Empty(_pc.Services);
        Assert.Null(_pc.Task);
        Assert.Equal(new[] { ServiceUndo.CoreNote }, _pc.Notes.Values.Keys);
        Assert.Equal(0, Install(takeOver: false));                              // RollbackRemoveBruceService
        Assert.Equal(before, _pc.Picture());
        Assert.Empty(_pc.Notes.Values);
    }

    [Theory]
    [InlineData("auto", true, 4)]               // the app that monitored is gone: the service has to
    [InlineData("auto", false, 1)]              // it still runs, so the service would be refused
    [InlineData("disabled", true, 1)]           // the owner's choice stays, and is said
    public void The_service_starts_when_the_uninstall_that_was_undone_closed_the_app_that_monitored(string start, bool closed, int expected)
    {
        // As the README says to do it: the watchdog ended, the service stopped, the app monitors.
        _pc.Services["BruceEDR"] = new Service { State = 1, Start = start, CommandLine = $"\"{Exe}\" --config \"{_zipConfig}\"" };
        Watchdog(Exe, _zipConfig, runs: false);
        _pc.Engine = EngineHolder.DesktopApp;
        Assert.Equal(0, Uninstall(rememberForUndo: true));
        if (closed) _pc.Engine = null;                                          // CloseBruceApp
        Assert.Equal(0, Install(takeOver: false));
        Assert.Equal(expected, _pc.Services["BruceEDR"].State);
        Assert.Equal(expected == 4, _pc.TaskRuns);
        Assert.Equal(start == "disabled" ? 1 : 0, _pc.Reported.Count);
    }

    [Fact]
    public void What_the_removal_noted_counts_and_not_a_deleted_service_that_another_program_still_has_open()
    {
        _pc.Services["BruceEDR"] = new Service { State = 4, CommandLine = $"\"{ZipExe}\" --config \"{_zipConfig}\"" };
        Watchdog(ZipExe, _zipConfig, runs: true);
        string before = _pc.Picture();
        _pc.HeldOpen = true;
        Assert.Equal(0, Uninstall(upgrade: true));                              // the old version's removal: deleted, still listed as stopped
        Assert.Equal(1, _pc.Services["BruceEDR"].State);
        Assert.Equal(0, Install(takeOver: true));
        Assert.Equal(4, _pc.Services["BruceEDR"].State);
        Assert.Equal(0, Uninstall(upgrade: true, undo: true, oldReturns: true));
        Assert.Equal(before, _pc.Picture());
    }

    [Fact]
    public void An_installation_that_cannot_be_undone_leaves_no_note()
    {
        _pc.Services["BruceEDR"] = new Service { State = 4, CommandLine = $"\"{ZipExe}\" --config \"{_zipConfig}\"" };
        ServiceMachine.Test.Value = _pc.From(Own);
        Assert.Equal(0, ServiceControl.Install(new BruceConfig(), Beside, Exe, out _, takeOver: true, noUndo: true));
        Assert.StartsWith($"\"{Exe}\"", _pc.Services["BruceEDR"].CommandLine);
        _pc.Services["BruceEDRScout"] = new Service { State = 4, CommandLine = $"\"{ZipScout}\" --config \"{_zipConfig}\"" };
        Assert.Equal(0, Companion().Install(Scout, ScoutExe, Beside, takeOver: true, noUndo: true));
        Assert.Empty(_pc.Notes.Values);

        // A note some earlier uninstall left, and no service: a first install does not take it for its own.
        _pc.Services.Remove("BruceEDRScout");
        _pc.Notes.Values[ServiceUndo.NoteOf(Scout)] = "left";
        Assert.Equal(0, Companion().Install(Scout, ScoutExe, Beside, takeOver: true));
        Assert.Empty(_pc.Notes.Values);
    }

    [Fact]
    public void A_removal_or_an_install_by_hand_drops_the_note_and_makes_none()
    {
        _pc.Services["BruceEDR"] = new Service { State = 4, CommandLine = $"\"{ZipExe}\" --config \"{_zipConfig}\"" };
        _pc.Notes.Values[ServiceUndo.CoreNote] = "left";
        ServiceMachine.Test.Value = _pc.From(Own);
        Assert.Equal(0, ServiceControl.Install(new BruceConfig(), Beside, Exe));
        Assert.Empty(_pc.Notes.Values);
        _pc.Notes.Values[ServiceUndo.CoreNote] = "left";
        Assert.Equal(0, Uninstall());
        Assert.Empty(_pc.Notes.Values);
    }

    // ------------------------------------------------------------------ the companions

    private static readonly CompanionDescriptor Scout = new("scout", "BruceEDRScout", "BruceEDR Scout", "Scout", "BruceEDR.Scout.exe");
    private const string ScoutExe = Own + @"\companions\BruceEDR.Scout.exe";
    private const string ZipScout = @"D:\Tools\BruceEDR\companions\BruceEDR.Scout.exe";

    private CompanionServiceInstaller Companion() => new(TextWriter.Null, TextWriter.Null, _pc.Run, memory: _pc.Notes) { Machine = _pc.From(Own + @"\companions") };

    [Theory]
    [InlineData(4, "delayed-auto")]
    [InlineData(1, "delayed-auto")]
    [InlineData(1, "disabled")]
    public void An_uninstall_that_is_undone_brings_a_companion_back_as_it_was(int state, string start)
    {
        _pc.Services["BruceEDRScout"] = new Service { State = state, Start = start, CommandLine = $"\"{ScoutExe}\" --config \"D:\\EDR\\bruce.config.json\"" };
        string before = _pc.Picture();
        Assert.Equal(0, Companion().Uninstall(Scout, beside: Beside, rememberForUndo: true));
        Assert.Empty(_pc.Services);
        Assert.Equal(new[] { "BruceEDRScout.Undo" }, _pc.Notes.Values.Keys);
        Assert.Equal(0, Companion().PutBack(Scout));
        Assert.Equal(before, _pc.Picture());
        Assert.Empty(_pc.Notes.Values);
    }

    [Theory]
    [InlineData(4)]
    [InlineData(1)]
    public void A_companion_of_another_folder_is_taken_over_and_given_back_when_the_installation_is_undone(int state)
    {
        _pc.Services["BruceEDRScout"] = new Service { State = state, Start = "delayed-auto", CommandLine = $"\"{ZipScout}\" --config \"{_zipConfig}\"" };
        string before = _pc.Picture();
        Assert.Equal(0, Companion().Install(Scout, ScoutExe, Beside, takeOver: true));
        Assert.Equal($"\"{ScoutExe}\" --config \"{Beside}\"", _pc.Services["BruceEDRScout"].CommandLine);
        Assert.Equal(state, _pc.Services["BruceEDRScout"].State);               // one its owner had stopped stays stopped
        Assert.Equal(state == 4, _pc.Calls.Contains("sc stop BruceEDRScout"));  // else the other folder's program goes on

        Assert.Equal(0, Companion().Uninstall(Scout, undo: true));
        Assert.Equal(before, _pc.Picture());
        Assert.Empty(_pc.Notes.Values);
        Assert.Equal(0, Companion().Uninstall(Scout, undo: true));              // cancelled before a take-over: left alone
        Assert.Equal(0, Companion().PutBack(Scout));
        Assert.Equal(before, _pc.Picture());

        _pc.WriteRisk = _ => "Users can change it";
        Assert.Equal(0, Companion().Install(Scout, ScoutExe, Beside, takeOver: true));
        Assert.Equal(0, Companion().Uninstall(Scout, undo: true));
        Assert.Empty(_pc.Services);
    }

    [Theory]
    [InlineData(4)]
    [InlineData(1)]
    public void An_upgrade_that_finds_a_deleted_companion_still_open_goes_by_what_its_removal_noted(int state)
    {
        _pc.Services["BruceEDRScout"] = new Service { State = state, Start = "delayed-auto", CommandLine = $"\"{ZipScout}\" --config \"{_zipConfig}\"" };
        string before = _pc.Picture();
        _pc.HeldOpen = true;
        Assert.Equal(0, Companion().Uninstall(Scout, rememberForUpgrade: true, beside: Beside));
        Assert.Equal(0, Companion().Install(Scout, ScoutExe, Beside, afterUpgrade: true, takeOver: true));
        Assert.Equal(state, _pc.Services["BruceEDRScout"].State);
        Assert.Equal(0, Companion().Uninstall(Scout, rememberForUpgrade: true, undo: true));
        Assert.Equal(before, _pc.Picture());
    }

    [Fact]
    public void An_upgrade_keeps_a_companion_on_the_config_it_was_registered_with()
    {
        _pc.Services["BruceEDRScout"] = new Service { State = 4, CommandLine = $"\"{ScoutExe}\" --config \"D:\\EDR\\bruce.config.json\"" };
        Assert.Equal(0, Companion().Uninstall(Scout, rememberForUpgrade: true, beside: Beside));
        Assert.EndsWith(@" D:\EDR\bruce.config.json", (string)_pc.Notes.Values["BruceEDRScout.Config"]);
        Assert.Null(Companion().ConfigToKeep(Scout, Beside, afterUpgrade: true));   // that file is not there, so it is not used
        Assert.False(_pc.Notes.Values.ContainsKey("BruceEDRScout.Config"));
        // A plain removal leaves nothing.
        _pc.Notes.Values["BruceEDRScout.Config"] = _pc.Notes.Values["BruceEDRScout.Undo"] = "left";
        Assert.Equal(0, Companion().Uninstall(Scout));
        Assert.Empty(_pc.Notes.Values);
    }

    // ------------------------------------------------------------------ the package

    [Fact]
    public void The_package_deletes_the_notes_when_the_installation_has_succeeded_and_nothing_else()
    {
        XNamespace wix = "http://wixtoolset.org/schemas/v4/wxs";
        var doc = XDocument.Load(TeachingFixtures.RepoFile("installer", "Package.wxs"));
        XElement One(string kind, string attribute, string id) => doc.Descendants(wix + kind).Single(e => (string?)e.Attribute(attribute) == id);
        Assert.Equal("commit", One("CustomAction", "Id", "ForgetUndoNotes").Attribute("Execute")!.Value);
        Assert.Equal("ignore", One("CustomAction", "Id", "ForgetUndoNotes").Attribute("Return")!.Value);
        Assert.Equal("InstallFinalize", One("Custom", "Action", "ForgetUndoNotes").Attribute("Before")!.Value);
        // Not in the removal inside an upgrade: the new version needs the notes.
        Assert.Equal("NOT UPGRADINGPRODUCTCODE", One("Custom", "Action", "ForgetUndoNotes").Attribute("Condition")!.Value);
        Assert.Equal("NOT UPGRADINGPRODUCTCODE AND NOT RollbackDisabled AND NOT DISABLEROLLBACK=1", One("SetProperty", "Id", "BruceUndoArg").Attribute("Condition")!.Value);
        Assert.Equal("RollbackDisabled OR DISABLEROLLBACK=1", One("SetProperty", "Id", "BruceNoUndoArg").Attribute("Condition")!.Value);
        Assert.Equal("WIX_UPGRADE_DETECTED OR Installed", One("SetProperty", "Id", "BruceOldReturnsArg").Attribute("Condition")!.Value);
        string Value(string id) => One("SetProperty", "Id", id).Attribute("Value")!.Value;
        // Set in parts: Windows Installer takes 255 characters for one.
        Assert.All(new[] { "ForgetUndoNotes", "BruceNotes", "BruceKey", "BruceReg", "BruceFind" }, id => Assert.InRange(Value(id).Length, 1, 255));
        string command = System.Text.RegularExpressions.Regex.Replace(Value("ForgetUndoNotes"), @"\[(Bruce\w+)\]", m => Value(m.Groups[1].Value));

        // The real command, on a scratch key instead of HKLM's.
        string scratch = @"Software\BruceEDR-Test-" + Guid.NewGuid();
        string system = Environment.GetFolderPath(Environment.SpecialFolder.System) + @"\";
        Assert.Contains(@"HKLM\" + RegistryServiceMemory.KeyPath, command);
        string run = command.Replace(@"HKLM\SOFTWARE\BruceEDR", @"HKCU\" + scratch, StringComparison.Ordinal).Replace("[System64Folder]", system, StringComparison.Ordinal);
        Assert.DoesNotContain("HKLM", run);
        string start = $"\"{system}cmd.exe\" ";
        Assert.StartsWith(start, run);
        void Forget()
        {
            using var p = Process.Start(new ProcessStartInfo(system + "cmd.exe", run[start.Length..]) { UseShellExecute = false, CreateNoWindow = true })!;
            Assert.True(p.WaitForExit(120_000));
            Assert.Equal(0, p.ExitCode);
        }
        string[] notes = new[] { Scout.ServiceName, "BruceEDRForwarder", "BruceEDRAvBridge" }.SelectMany(s => new[] { s + ".Undo", s + ".BeforeUpgrade", s + ".Config" })
            .Append(ServiceUndo.CoreNote).Append("BruceEDR.Config").ToArray();
        void Write(params string[] names)
        {
            using var key = Registry.CurrentUser.CreateSubKey(scratch + @"\Repair");
            foreach (string name in names) key.SetValue(name, "x");
        }
        try
        {
            // An uninstall: no key is left (#109).
            Write(notes);
            Forget();
            Assert.Null(Registry.CurrentUser.OpenSubKey(scratch));
            Forget();                                                           // nothing there: no failure

            // An install: the version, the name of an installed service and a repair's own note stay.
            Write(notes);
            Write(ServiceConfigRecord.OtherNameValue, Scout.ServiceName);
            using (var key = Registry.CurrentUser.CreateSubKey(scratch)) key.SetValue("Version", "1.0");
            Forget();
            using (var key = Registry.CurrentUser.OpenSubKey(scratch + @"\Repair"))
                Assert.Equal(new[] { Scout.ServiceName, ServiceConfigRecord.OtherNameValue }, key!.GetValueNames().Order(StringComparer.Ordinal));
            using (var key = Registry.CurrentUser.OpenSubKey(scratch)) Assert.Equal("1.0", key!.GetValue("Version"));
        }
        finally { Registry.CurrentUser.DeleteSubKeyTree(scratch, throwOnMissingSubKey: false); }
    }

    [Fact]
    public void The_program_undoes_before_it_chooses_a_config_and_passes_the_installers_words_on()
    {
        string program = File.ReadAllText(TeachingFixtures.RepoFile("Program.cs"));
        int undo = program.IndexOf("ServiceControl.PutBack(configPath)", StringComparison.Ordinal);
        Assert.InRange(undo, 0, program.IndexOf("ServiceControl.ConfigToKeep(configPath", StringComparison.Ordinal));
        Assert.Contains("afterUpgrade && !takeOver && IsElevated() && ServiceControl.PutBack(configPath)", program);
        Assert.Contains("out bool serviceRuns, takeOver,", program);
        Assert.Contains("noUndo: args.Contains(\"--no-undo\"", program);
        Assert.Contains("oldVersionReturns: args.Contains(\"--old-version-returns\"", program);
        Assert.Contains("rememberForUndo: args.Contains(\"--remember-for-undo\"", program);
        Assert.Contains("undo: args.Contains(\"--undo\"", program);
    }
}
