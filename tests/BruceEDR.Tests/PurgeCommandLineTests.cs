using System.Text.Json;
using BruceEDR.Core;
using BruceEDR.Hosting;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// U20: uninstalling left the app's data, ProgramData and the logs, and a reinstall was not a fresh start. <c>BruceEDR.exe --purge</c>
/// deletes BruceEDR's data after listing it and asking, refuses while anything that would need that data runs, and never deletes the
/// config or the program files. Every path here is in a temp folder laid out like an install, and the lock has a Local name of the
/// test's own; nothing touches this PC's folders, registry or lock.
/// </summary>
public sealed class PurgeCommandLineTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "bruce-purge-" + Guid.NewGuid().ToString("N"));
    private readonly string _guard = @"Local\BruceEDR-Test-" + Guid.NewGuid().ToString("N");

    public PurgeCommandLineTests()
    {
        Directory.CreateDirectory(Install);
        Directory.CreateDirectory(Path.Combine(Install, "rules", "detection"));
        File.WriteAllText(Path.Combine(Install, "BruceEDR.exe"), "program");
        File.WriteAllText(Path.Combine(Install, "rules", "detection", "00-core-lolbin.json"), "{}");
        File.WriteAllText(Config, JsonSerializer.Serialize(new { response = new { mode = "monitor" } }));
        Write(Path.Combine(UserData, "ui-state.json"), "{}");
        Write(Path.Combine(UserData, "sessions", "run.json.gz"), "x");
        Write(Path.Combine(MachineData, "heartbeat"), "1");
        Write(Path.Combine(MachineData, "virustotal.key"), "not a real key");
        Write(Path.Combine(Install, "incidents.jsonl"), "{}\n");
        Write(Path.Combine(Install, "incidents.1.jsonl"), "{}\n");
        Write(Path.Combine(Install, "audit.log"), "{}\n");
        Write(Path.Combine(Install, "audit.1.log"), "{}\n");
        Write(Path.Combine(Install, "audit.log.key"), "k");
        Write(Path.Combine(Install, "audit.log.anchor"), "a");
        Write(Path.Combine(Install, "triage", "pkg.zip"), "z");
        Write(Path.Combine(Install, "state", "heartbeat"), "1");
        Write(Path.Combine(Install, "quarantine", "manifest.jsonl"), "{}\n");
    }

    public void Dispose() { try { Directory.Delete(_root, recursive: true); } catch { } }

    private string Install => Path.Combine(_root, "Program Files", "BruceEDR");
    private string Config => Path.Combine(Install, "bruce.config.json");
    private string UserData => Path.Combine(_root, "LocalAppData", "BruceEDR");
    private string MachineData => Path.Combine(_root, "ProgramData", "BruceEDR");

    private static void Write(string path, string text)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, text);
    }

    private sealed class FakeRepairKey : IRepairKey
    {
        public bool Empty { get; set; } = true;
        public bool Deleted { get; private set; }
        public bool ExistsEmpty => Empty && !Deleted;
        public string? Delete() { Deleted = true; return null; }
    }

    private PurgeMachine Pc(FakeRepairKey? key = null) => new()
    {
        UserData = UserData, MachineData = MachineData, InstallDirectory = Install, GuardName = _guard,
        Suspensions = () => (0, 0), ScoutLockdown = () => (false, null), AppOpen = () => false,
        RunningCompanions = () => Array.Empty<string>(), RepairKey = key ?? new FakeRepairKey()
    };

    private (int Exit, string Output) Run(PurgeMachine pc, string answer = "yes", params string[] extra)
    {
        var w = new StringWriter();
        int exit = PurgeCommandLine.Run(Config, new[] { "--purge" }.Concat(extra).ToArray(), new StringReader(answer + Environment.NewLine), w, pc);
        return (exit, w.ToString());
    }

    private bool Kept() => File.Exists(Config) && File.Exists(Path.Combine(Install, "BruceEDR.exe")) &&
                           File.Exists(Path.Combine(Install, "rules", "detection", "00-core-lolbin.json"));

    [Fact]
    public void It_says_exactly_what_it_will_delete_and_keep_and_deletes_it_after_yes()
    {
        var key = new FakeRepairKey();
        var (exit, output) = Run(Pc(key));

        Assert.Equal(0, exit);
        foreach (string listed in new[] { UserData, MachineData, Path.Combine(Install, "incidents.jsonl"), Path.Combine(Install, "audit.log"),
                                          Path.Combine(Install, "triage"), Path.Combine(Install, "state"), @"HKLM\SOFTWARE\BruceEDR\Repair" })
            Assert.Contains(listed, output);
        Assert.Contains("virustotal.key", output);                 // a stored key is named before it goes
        Assert.Contains(Config, output);                           // ...and what it keeps
        Assert.Contains("uninstalling removes the program files and keeps the config", output);   // the config component is Permanent
        Assert.Contains("--include-vault", output);

        Assert.False(Directory.Exists(UserData));
        Assert.False(Directory.Exists(MachineData));
        foreach (string gone in new[] { "incidents.jsonl", "incidents.1.jsonl", "audit.log", "audit.1.log", "audit.log.key", "audit.log.anchor" })
            Assert.False(File.Exists(Path.Combine(Install, gone)), gone);
        Assert.False(Directory.Exists(Path.Combine(Install, "triage")));
        Assert.False(Directory.Exists(Path.Combine(Install, "state")));
        Assert.True(key.Deleted);

        Assert.True(Kept());
        Assert.True(File.Exists(Path.Combine(Install, "quarantine", "manifest.jsonl")));   // the vault only with --include-vault
    }

    [Fact]
    public void The_vault_goes_only_with_include_vault()
    {
        var (exit, output) = Run(Pc(), "yes", "--include-vault");
        Assert.Equal(0, exit);
        Assert.Contains(Path.Combine(Install, "quarantine"), output);
        Assert.False(Directory.Exists(Path.Combine(Install, "quarantine")));
        Assert.True(Kept());
    }

    [Theory]
    [InlineData("no")]
    [InlineData("")]
    [InlineData("y")]
    public void Anything_but_yes_deletes_nothing(string answer)
    {
        var key = new FakeRepairKey();
        var (exit, output) = Run(Pc(key), answer);
        Assert.Equal(1, exit);
        Assert.Contains("Nothing was deleted", output);
        Assert.True(Directory.Exists(UserData));
        Assert.True(File.Exists(Path.Combine(Install, "incidents.jsonl")));
        Assert.False(key.Deleted);
    }

    [Fact]
    public void Yes_on_the_command_line_skips_the_question()
    {
        var w = new StringWriter();
        int exit = PurgeCommandLine.Run(Config, new[] { "--purge", "--yes" }, new StringReader(""), w, Pc());
        Assert.Equal(0, exit);
        Assert.False(Directory.Exists(MachineData));
        Assert.DoesNotContain("Type yes", w.ToString());
    }

    [Theory]
    [InlineData(EngineHolder.DesktopApp, "Stop monitoring")]
    [InlineData(EngineHolder.Service, "sc stop BruceEDR")]
    [InlineData(EngineHolder.Console, "quit")]
    public void It_refuses_while_an_engine_monitors_and_says_how_to_stop_it(EngineHolder holder, string says)
    {
        using var engine = EngineGuard.TryAcquire(holder, out _, _guard);
        Assert.NotNull(engine);
        var (exit, output) = Run(Pc());
        Assert.Equal(2, exit);
        Assert.Contains(says, output);
        Assert.Contains("Nothing was deleted", output);
        Assert.True(Directory.Exists(MachineData));
        Assert.True(File.Exists(Path.Combine(Install, "audit.log")));
    }

    [Fact]
    public void It_refuses_while_processes_it_suspended_are_on_record_a_lockdown_is_in_place_the_app_is_open_or_a_companion_runs()
    {
        var cases = new (Func<PurgeMachine, PurgeMachine> Make, string Says)[]
        {
            (p => p with { Suspensions = () => (2, 0) }, "--cleanup"),
            (p => p with { Suspensions = () => null }, "--cleanup"),
            (p => p with { ScoutLockdown = () => (true, null) }, "--scout-unlock"),
            (p => p with { ScoutLockdown = () => (false, "unreadable") }, "--scout-unlock"),
            (p => p with { AppOpen = () => true }, "Close the BruceEDR app"),
            (p => p with { RunningCompanions = () => new[] { "BruceEDRAvBridge" } }, "sc stop BruceEDRAvBridge"),
        };
        foreach (var (make, says) in cases)
        {
            var (exit, output) = Run(make(Pc()));
            Assert.Equal(2, exit);
            Assert.Contains(says, output);
            Assert.Contains("Nothing was deleted", output);
            Assert.True(Directory.Exists(MachineData), says);
        }
    }

    [Fact]
    public void A_configured_folder_outside_BruceEDR_folders_is_named_and_left_alone()
    {
        string elsewhere = Path.Combine(_root, "Users", "someone", "Documents");
        Write(Path.Combine(elsewhere, "keep.txt"), "the user's own file");
        File.WriteAllText(Config, JsonSerializer.Serialize(new { response = new { mode = "monitor", triageOutputPath = elsewhere } }));

        var (exit, output) = Run(Pc());
        Assert.Equal(0, exit);
        Assert.True(File.Exists(Path.Combine(elsewhere, "keep.txt")));
        Assert.Contains("Not deleted", output);
        Assert.Contains(elsewhere, output);
    }

    [Fact]
    public void A_configured_log_path_that_names_the_config_or_a_program_is_never_deleted()
    {
        File.WriteAllText(Config, JsonSerializer.Serialize(new { response = new { mode = "monitor" }, telemetry = new { jsonlPath = "bruce.config.json", auditPath = "BruceEDR.exe" } }));
        Run(Pc());
        Assert.True(Kept());
    }

    [Fact]
    public void A_repair_key_that_still_holds_a_value_is_kept()
    {
        var key = new FakeRepairKey { Empty = false };
        var (_, output) = Run(Pc(key));
        Assert.False(key.Deleted);
        Assert.DoesNotContain(@"HKLM\SOFTWARE\BruceEDR\Repair", output);
    }

    [Fact]
    public void Nothing_left_to_delete_says_so()
    {
        Run(Pc());
        var (exit, output) = Run(Pc(new FakeRepairKey { Empty = false }));
        Assert.Equal(0, exit);
        Assert.Contains("nothing of BruceEDR's to delete", output);
    }

    [Fact]
    public void The_command_line_knows_purge_and_its_switches()
    {
        Assert.Equal(LaunchMode.Purge, LaunchModes.Resolve(new[] { "--purge", "--include-vault", "--yes" }, runningAsService: false));
        Assert.Null(LaunchModes.Problem(new[] { "--purge", "--include-vault", "--yes", "--config", "c.json" }));
        Assert.Contains("cannot be used together", LaunchModes.Problem(new[] { "--purge", "--cleanup" }));
        Assert.Contains("--purge", LaunchModes.Problem(new[] { "--prge" }));
    }
}
