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

    private (int Exit, string Output) Run(PurgeMachine pc, string answer = "yes", params string[] extra) => RunWith(Config, pc, answer, extra);

    private static (int Exit, string Output) RunWith(string config, PurgeMachine pc, string answer = "yes", params string[] extra)
    {
        var w = new StringWriter();
        int exit = PurgeCommandLine.Run(config, new[] { "--purge" }.Concat(extra).ToArray(), new StringReader(answer + Environment.NewLine), w, pc);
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

    // What the command says it keeps stays wherever it is. The data folders went whole, with a vault or a config an operator keeps in
    // one of them, after the output had said that both stay.

    private string VaultInTheDataFolder()
    {
        string vault = Path.Combine(MachineData, "evidence", "quarantine");
        Write(Path.Combine(vault, "manifest.jsonl"), "{}\n");
        Write(Path.Combine(vault, "vault.key"), "k");
        Write(Path.Combine(MachineData, "sessions", "run.json.gz"), "x");
        File.WriteAllText(Config, JsonSerializer.Serialize(new { response = new { mode = "monitor", quarantineVaultPath = vault } }));
        return vault;
    }

    [Fact]
    public void A_vault_inside_the_data_folder_stays_and_the_rest_of_that_folder_goes()
    {
        string vault = VaultInTheDataFolder();
        var (exit, output) = Run(Pc());

        Assert.Equal(0, exit);
        Assert.True(File.Exists(Path.Combine(vault, "manifest.jsonl")) && File.Exists(Path.Combine(vault, "vault.key")), output);
        Assert.False(File.Exists(Path.Combine(MachineData, "heartbeat")));
        Assert.False(File.Exists(Path.Combine(MachineData, "virustotal.key")));
        Assert.False(Directory.Exists(Path.Combine(MachineData, "sessions")));
        Assert.Contains($"everything in {MachineData} except evidence", output);       // the list says what of the folder goes
        Assert.Contains($"the quarantine vault {vault}", output);
        Assert.False(Directory.Exists(UserData));                                      // the other data folder holds nothing that stays
    }

    [Fact]
    public void A_vault_inside_the_data_folder_goes_with_include_vault()
    {
        VaultInTheDataFolder();
        var (exit, _) = Run(Pc(), "yes", "--include-vault");
        Assert.Equal(0, exit);
        Assert.False(Directory.Exists(MachineData));
        Assert.True(Kept());
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void The_config_it_was_given_stays_when_it_is_inside_a_data_folder(bool includeVault)
    {
        string config = Path.Combine(MachineData, "bruce.config.json");
        Write(config, "{ \"response\": { \"mode\": \"monitor\" } }");
        var (exit, output) = RunWith(config, Pc(), "yes", includeVault ? new[] { "--include-vault" } : Array.Empty<string>());

        Assert.Equal(0, exit);
        Assert.True(File.Exists(config), output);
        Assert.Equal(new[] { config }, Directory.GetFileSystemEntries(MachineData));   // and nothing else does
    }

    [Fact]
    public void A_program_that_runs_from_a_data_folder_is_not_deleted_with_it()
    {
        // A copy unpacked into %LOCALAPPDATA%\BruceEDR: the app's data and the program share one folder.
        Write(Path.Combine(UserData, "BruceEDR.exe"), "program");
        Write(Path.Combine(UserData, "rules", "detection", "00-core-lolbin.json"), "{}");
        Write(Path.Combine(UserData, "triage", "pkg.zip"), "z");
        string config = Path.Combine(UserData, "bruce.config.json");
        Write(config, "{ \"response\": { \"mode\": \"monitor\" } }");
        var (exit, output) = RunWith(config, Pc() with { InstallDirectory = UserData });

        Assert.Equal(0, exit);
        Assert.True(File.Exists(config) && File.Exists(Path.Combine(UserData, "BruceEDR.exe")) &&
                    File.Exists(Path.Combine(UserData, "rules", "detection", "00-core-lolbin.json")), output);
        Assert.Contains("Not deleted: " + UserData, output);
        Assert.False(Directory.Exists(Path.Combine(UserData, "triage")));               // what the config names there still goes
        Assert.False(Directory.Exists(MachineData));
    }

    [Fact]
    public void A_data_folder_that_is_itself_the_vault_is_named_and_left_alone()
    {
        Write(Path.Combine(MachineData, "manifest.jsonl"), "{}\n");
        File.WriteAllText(Config, JsonSerializer.Serialize(new { response = new { mode = "monitor", quarantineVaultPath = MachineData } }));
        var (exit, output) = Run(Pc());
        Assert.Equal(0, exit);
        Assert.True(File.Exists(Path.Combine(MachineData, "manifest.jsonl")) && File.Exists(Path.Combine(MachineData, "heartbeat")), output);
        Assert.Contains("Not deleted: " + MachineData, output);
    }

    [Theory]
    [InlineData("triageOutputPath")]
    [InlineData("sessionsPath")]
    public void A_folder_the_config_names_is_left_alone_while_it_holds_the_vault(string setting)
    {
        string folder = Path.Combine(Install, "evidence"), vault = Path.Combine(folder, "quarantine");
        Write(Path.Combine(vault, "manifest.jsonl"), "{}\n");
        object config = setting == "sessionsPath"
            ? new { response = new { mode = "monitor", quarantineVaultPath = vault }, telemetry = new { sessionsPath = folder } }
            : new { response = new { mode = "monitor", quarantineVaultPath = vault, triageOutputPath = folder } };
        File.WriteAllText(Config, JsonSerializer.Serialize(config));

        var (exit, output) = Run(Pc());
        Assert.Equal(0, exit);
        Assert.True(File.Exists(Path.Combine(vault, "manifest.jsonl")), output);
        Assert.Contains("Not deleted: " + folder, output);

        Assert.Equal(0, Run(Pc(), "yes", "--include-vault").Exit);
        Assert.False(Directory.Exists(vault));
    }

    [Fact]
    public void Something_kept_in_a_data_folder_that_is_a_link_deletes_nothing_behind_the_link()
    {
        // The link itself used to go and its target stay. Listing the folder to leave one entry out would look, and delete, behind it.
        string elsewhere = Path.Combine(_root, "somebody elses folder");
        Write(Path.Combine(elsewhere, "keep.txt"), "not BruceEDR's");
        Directory.Delete(MachineData, recursive: true);
        if (Links.Junction(MachineData, elsewhere) is null) return;                     // this account cannot make one
        string config = Path.Combine(MachineData, "bruce.config.json");
        Write(config, "{ \"response\": { \"mode\": \"monitor\" } }");

        var (_, output) = RunWith(config, Pc());
        Assert.True(File.Exists(Path.Combine(elsewhere, "keep.txt")), output);
        Assert.True(File.Exists(config), output);
        Assert.Contains("is a link", output);
        Directory.Delete(MachineData);
    }

    [Fact]
    public void Files_moved_beside_the_program_while_the_vault_was_off_are_named_and_go_only_with_include_vault()
    {
        // The vault is somewhere else, and containment moved files to the plain folder beside the program while it was switched off.
        string vault = Path.Combine(Install, "vault");
        Write(Path.Combine(vault, "manifest.jsonl"), "{}\n");
        File.WriteAllText(Config, JsonSerializer.Serialize(new { response = new { mode = "monitor", quarantineVaultPath = vault } }));
        string plain = Path.Combine(Install, "quarantine");

        var (_, output) = Run(Pc());
        Assert.Contains("It keeps", output);
        Assert.Contains(plain, output);
        Assert.True(Directory.Exists(plain) && Directory.Exists(vault));

        Run(Pc(), "yes", "--include-vault");
        Assert.False(Directory.Exists(plain) || Directory.Exists(vault));
    }

    [Fact]
    public void Every_rolled_over_log_goes_also_behind_a_number_that_is_missing()
    {
        File.Delete(Path.Combine(Install, "incidents.1.jsonl"));                       // the operator moved it away
        foreach (string log in new[] { "incidents.2.jsonl", "incidents.3.jsonl", "audit.4.log" }) Write(Path.Combine(Install, log), "{}\n");
        var (exit, output) = Run(Pc());
        Assert.Equal(0, exit);
        Assert.Contains("incidents.3.jsonl", output);
        Assert.Empty(Directory.GetFiles(Install, "incidents*"));
        Assert.Empty(Directory.GetFiles(Install, "audit*"));
    }

    [Fact]
    public void A_path_written_as_null_does_not_end_the_command_with_an_exception()
    {
        File.WriteAllText(Config, "{ \"response\": { \"mode\": \"monitor\", \"triageOutputPath\": null }, \"telemetry\": { \"jsonlPath\": null, \"auditPath\": null } }");
        var (exit, _) = Run(Pc());
        Assert.Equal(0, exit);
        Assert.True(Kept());
        Assert.False(Directory.Exists(MachineData));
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
