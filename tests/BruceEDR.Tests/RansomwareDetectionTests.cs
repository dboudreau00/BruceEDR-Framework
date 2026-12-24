using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Education;
using BruceEDR.Hosting;
using BruceEDR.Replay;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// Ransomware (#93): switching off Windows recovery by command line warns on the process that runs the command, a burst of
/// the user's documents renamed to a new extension (or left with a ransom note in their folders) warns on the program that
/// renames them, and the two together, on that program or the one that started the command, reach the contain score under
/// both profiles. Backups, installers, git, builds, safe saves and the Recycle Bin stay quiet. The rules run with the
/// shipped packs, so these are in the replay-alone collection (a rule regex has a wall-clock budget).
/// </summary>
[Collection(ReplayAloneCollection.Name)]
public sealed class RansomwareDetectionTests
{
    private static readonly DateTime T0 = new(2026, 6, 10, 22, 0, 0, DateTimeKind.Utc);
    private const string ShadowRule = "recovery-shadow-copies-deleted";
    private const string CatalogRule = "recovery-backup-catalog-deleted";
    private const string BootRule = "recovery-boot-repair-disabled";
    private const string MassRename = "builtin-mass-rename";
    private const string Chain = "builtin-ransomware-chain";

    private static readonly Lazy<RuleSet> Shipped = new(TeachingFixtures.ShippedRules);

    private sealed class Rig
    {
        public required DetectionEngine Engine { get; init; }
        public required ManualClock Clock { get; init; }
        public readonly List<DetectionResult> Verdicts = new();

        public IReadOnlyList<DetectionResult> Feed(Signal s)
        {
            if (s.TimestampUtc > Clock.UtcNow) Clock.Advance(s.TimestampUtc - Clock.UtcNow);
            var r = Engine.Ingest(s);
            Verdicts.AddRange(r);
            return r;
        }

        public ProfileSnapshot Of(int pid) => Engine.SnapshotOne(pid)!;
        public int Points(int pid, string rule) => Of(pid).ReasonLog.Where(r => r.RuleId == rule).Sum(r => r.Points);
        public bool Scored(int pid, string rule) => Of(pid).ReasonLog.Any(r => r.RuleId == rule);
    }

    private static Rig Make(bool rules = true, int warn = 40, int contain = 70, EngineOptions? options = null, Func<int, bool>? trusted = null)
    {
        var clock = new ManualClock(T0);
        var opt = options ?? new EngineOptions();
        opt = new EngineOptions
        {
            WarnThreshold = warn,
            QuarantineThreshold = contain,
            TrustDiscount = 30,
            MassRenameMinFiles = opt.MassRenameMinFiles,
            MassRenameWindow = opt.MassRenameWindow,
            RansomNoteMinFolders = opt.RansomNoteMinFolders,
            RecoveryInhibitedWindow = opt.RecoveryInhibitedWindow,
        };
        var engine = new DetectionEngine(opt, trusted ?? (_ => false), new EngineDependencies
        {
            Clock = clock,
            Tree = new ProcessTree(clock),
            ResolveProcessName = _ => null,
            Rules = rules ? new RuleEngine(Shipped.Value) : null,
        });
        return new Rig { Engine = engine, Clock = clock };
    }

    private static Signal Start(int pid, int parent, string name, string commandLine, double at, string? image = null) => new()
    {
        Kind = SignalKind.ProcessStart, Pid = pid, ParentPid = parent, ProcessName = name,
        ImagePath = image ?? @"C:\Windows\System32\" + name, CommandLine = commandLine, TimestampUtc = T0.AddSeconds(at)
    };

    private static Signal Rename(int pid, string old, string? to, double at) => new()
    { Kind = SignalKind.FileRename, Pid = pid, FilePath = old, Detail = to, TimestampUtc = T0.AddSeconds(at) };

    private static Signal Create(int pid, string path, double at, string detail = "create") => new()
    { Kind = SignalKind.FileCreate, Pid = pid, FilePath = path, Detail = detail, TimestampUtc = T0.AddSeconds(at) };

    private static Signal Delete(int pid, string path, double at) => new()
    { Kind = SignalKind.FileDelete, Pid = pid, FilePath = path, Detail = "delete", TimestampUtc = T0.AddSeconds(at) };

    private static readonly string[] Names =
    {
        "budget.xlsx", "payroll.xlsx", "minutes.docx", "plan.pptx", "contract.pdf", "notes.txt", "photo-1.jpg",
        "photo-2.jpg", "customers.csv", "handbook.docx", "forecast.xlsx", "scan.png"
    };

    private static string Doc(int i, string folder = "Documents") => $@"C:\Users\alex\{folder}\{Names[i % Names.Length].Replace(".", $"-{i}.")}";

    private const int Encryptor = 7100;

    /// <summary>The encryptor, started from Downloads, whose children switch recovery off.</summary>
    private static void StartEncryptor(Rig rig, double at = 0)
        => rig.Feed(Start(Encryptor, 7004, "invoice.exe", "invoice.exe", at, @"C:\Users\alex\Downloads\invoice.exe"));

    // ================================================================ recovery switched off by command line

    [Theory]
    [InlineData("vssadmin.exe", "vssadmin.exe delete shadows /all /quiet", ShadowRule)]
    [InlineData("vssadmin.exe", "\"C:\\Windows\\system32\\vssadmin.exe\" Delete Shadows /For=C: /All", ShadowRule)]
    [InlineData("vssadmin.exe", "vssadmin delete shadows /for=c: /shadow={6f8b3c2a-1111-2222-3333-444455556666}", ShadowRule)]
    [InlineData("wmic.exe", "wmic.exe shadowcopy delete /nointeractive", ShadowRule)]
    [InlineData("wmic.exe", "wmic shadowcopy where \"ID='{6f8b3c2a}'\" delete", ShadowRule)]
    [InlineData("wmic.exe", "wmic path win32_shadowcopy delete", ShadowRule)]
    [InlineData("wmic.exe", "wmic /namespace:\\\\root\\cimv2 path Win32_ShadowCopy where \"ID like '%'\" delete", ShadowRule)]
    [InlineData("powershell.exe", "powershell.exe -Command \"Get-WmiObject Win32_Shadowcopy | ForEach-Object { $_.Delete() }\"", ShadowRule)]
    [InlineData("powershell.exe", "powershell.exe -NoProfile -Command \"Get-CimInstance Win32_ShadowCopy | Remove-CimInstance\"", ShadowRule)]
    [InlineData("pwsh.exe", "pwsh.exe -c \"Remove-CimInstance -InputObject (Get-CimInstance Win32_ShadowCopy)\"", ShadowRule)]
    [InlineData("wbadmin.exe", "wbadmin.exe delete catalog -quiet", CatalogRule)]
    [InlineData("wbadmin.exe", "wbadmin delete systemstatebackup -keepVersions:0", CatalogRule)]
    [InlineData("wbadmin.exe", "wbadmin delete systemstatebackup -deleteOldest -quiet", CatalogRule)]
    [InlineData("bcdedit.exe", "bcdedit.exe /set {default} recoveryenabled No", BootRule)]
    [InlineData("bcdedit.exe", "bcdedit /set {default} bootstatuspolicy ignoreallfailures", BootRule)]
    public void Each_way_of_switching_off_recovery_warns_alone_and_does_not_contain_under_either_profile(string name, string commandLine, string rule)
    {
        foreach (var (warn, contain) in new[] { (40, 70), (50, 80) })
        {
            var rig = Make(warn: warn, contain: contain);
            var verdicts = rig.Feed(Start(4300, 4000, name, commandLine, 1));

            Assert.Equal(50, rig.Points(4300, rule));
            Assert.Equal(50, rig.Of(4300).Score);                     // one command, one reason: nothing else adds up
            var v = Assert.Single(verdicts);
            Assert.Equal(Verdict.Warn, v.Verdict);
            Assert.Contains("T1490", v.Snapshot.Techniques);
        }
    }

    [Theory]
    [InlineData("vssadmin.exe", "vssadmin.exe list shadows /for=C:")]
    [InlineData("vssadmin.exe", "vssadmin.exe delete shadows /for=C: /oldest /quiet")]   // housekeeping: only the oldest copy
    [InlineData("vssadmin.exe", "vssadmin.exe resize shadowstorage /for=C: /on=C: /maxsize=401MB")]   // not covered: docs/FIRST_RULE.md writes it
    [InlineData("wmic.exe", "wmic.exe shadowcopy call create Volume=C:\\")]
    [InlineData("wmic.exe", "wmic.exe shadowcopy list brief")]
    [InlineData("wmic.exe", "wmic path win32_shadowcopy get id,installdate")]
    [InlineData("powershell.exe", "powershell.exe -Command \"Get-CimInstance Win32_ShadowCopy | Select-Object ID, InstallDate\"")]
    [InlineData("wbadmin.exe", "wbadmin.exe get versions")]
    [InlineData("wbadmin.exe", "wbadmin.exe delete systemstatebackup -keepVersions:3 -quiet")]
    [InlineData("wbadmin.exe", "wbadmin.exe start backup -backupTarget:E: -include:C: -quiet")]
    [InlineData("bcdedit.exe", "bcdedit.exe /enum {default}")]
    [InlineData("bcdedit.exe", "bcdedit.exe /set {default} recoveryenabled Yes")]
    [InlineData("bcdedit.exe", "bcdedit.exe /set {current} bootstatuspolicy displayallfailures")]
    public void The_look_alikes_of_those_commands_score_nothing(string name, string commandLine)
    {
        var rig = Make();
        rig.Feed(Start(4301, 4000, name, commandLine, 1));
        foreach (var rule in new[] { ShadowRule, CatalogRule, BootRule })
            Assert.False(rig.Scored(4301, rule), $"{rule} scored: {commandLine}");
        Assert.Empty(rig.Verdicts);
    }

    // ================================================================ a command prompt that only launches the tool (#111)

    [Theory]
    [InlineData("vssadmin.exe", "vssadmin.exe delete shadows /all /quiet", "cmd.exe /c vssadmin.exe delete shadows /all /quiet & echo done", ShadowRule)]
    [InlineData("wbadmin.exe", "wbadmin.exe delete catalog -quiet", "cmd.exe /c wbadmin.exe delete catalog -quiet", CatalogRule)]
    [InlineData("bcdedit.exe", "bcdedit.exe /set {default} recoveryenabled No", "cmd.exe /c bcdedit.exe /set {default} recoveryenabled No", BootRule)]
    [InlineData("bcdedit.exe", "bcdedit.exe /set {default} bootstatuspolicy ignoreallfailures",
        "cmd.exe /c bcdedit.exe /set {default} bootstatuspolicy ignoreallfailures", BootRule)]
    public void A_command_wrapped_in_cmd_exe_c_is_one_warning_on_the_program_that_runs_it_and_none_on_the_prompt(string tool, string toolLine, string wrapperLine, string rule)
    {
        foreach (var (warn, contain) in new[] { (40, 70), (50, 80) })
        {
            var rig = Make(warn: warn, contain: contain);
            rig.Feed(Start(4300, 4000, "cmd.exe", wrapperLine, 1));
            rig.Feed(Start(4301, 4300, tool, toolLine, 1.2));

            Assert.False(rig.Scored(4300, rule));                       // the prompt only launched it
            Assert.Equal(0, rig.Of(4300).Score);
            Assert.Equal(50, rig.Points(4301, rule));                   // the program that ran the command is what is scored
            var verdict = Assert.Single(rig.Verdicts);                  // one command, one warning
            Assert.Equal(4301, verdict.Snapshot.Pid);
            Assert.Equal(Verdict.Warn, verdict.Verdict);
        }
    }

    [Fact]
    public void The_prompt_between_the_encryptor_and_the_command_does_not_break_the_ransomware_chain()
    {
        // Recovery switched off through cmd /c marks the program that ran it and the two above it, so the chain still joins the
        // encryptor two levels up, though the prompt in the middle scores nothing for it.
        var rig = Make();
        StartEncryptor(rig);
        rig.Feed(Start(7200, Encryptor, "cmd.exe", "cmd.exe /c vssadmin.exe delete shadows /all /quiet", 2));
        rig.Feed(Start(7210, 7200, "vssadmin.exe", "vssadmin.exe delete shadows /all /quiet", 2.2));
        for (int i = 0; i < 10; i++) rig.Feed(Rename(Encryptor, Doc(i), Doc(i) + ".locked", 60 + i * 0.4));

        Assert.False(rig.Scored(7200, ShadowRule));
        Assert.Equal(30, rig.Points(Encryptor, Chain));
        Assert.Contains(rig.Verdicts, v => v.Snapshot.Pid == Encryptor && v.Verdict == Verdict.Quarantine);
    }

    [Theory]
    [InlineData(@"C:\Users\alex\AppData\Local\Temp\cmd.exe")]       // a copy of the prompt in a folder a user can write
    [InlineData(@"C:\Windows\Temp\cmd.exe")]
    [InlineData(@"C:\Windows\System32\wbem\cmd.exe")]
    public void A_cmd_exe_that_is_not_the_genuine_file_still_matches_on_its_own_command_line(string image)
    {
        var rig = Make();
        rig.Feed(Start(4300, 4000, "cmd.exe", "cmd.exe /c vssadmin.exe delete shadows /all /quiet", 1, image));
        Assert.Equal(50, rig.Points(4300, ShadowRule));
    }

    [Fact]
    public void Another_program_that_wraps_the_command_is_still_scored_on_its_own_command_line()
    {
        // Only the command prompt is let off: PowerShell can delete the copies itself, and a script host or a program under any other
        // name that carries the command on its command line is the evidence there is.
        foreach (var (name, line) in new[]
        {
            ("powershell.exe", "powershell.exe -Command \"vssadmin delete shadows /all /quiet\""),
            ("cmd2.exe", "cmd2.exe /c vssadmin.exe delete shadows /all /quiet"),
            ("invoice.exe", "invoice.exe vssadmin.exe delete shadows /all /quiet"),
        })
        {
            var rig = Make();
            rig.Feed(Start(4300, 4000, name, line, 1));
            Assert.Equal(50, rig.Points(4300, ShadowRule));
        }
    }

    [Fact]
    public void A_prompt_that_had_exited_before_its_folder_could_be_read_is_taken_for_the_launcher_it_is()
    {
        // A live process start names only the file; the engine reads the folder from the process, and a prompt that has already
        // gone cannot be read. It is not judged by a folder it has not been shown to be in, as the other path rules do not.
        var rig = Make();
        rig.Feed(Start(4300, 4000, "cmd.exe", "cmd.exe /c vssadmin.exe delete shadows /all /quiet", 1, image: "cmd.exe"));
        Assert.False(rig.Scored(4300, ShadowRule));
    }

    [Fact]
    public void A_shadow_copy_delete_seen_only_in_the_script_AMSI_decoded_is_scored_too()
    {
        var rig = Make();
        rig.Feed(Start(4400, 4000, "powershell.exe", "powershell.exe -NoProfile -EncodedCommand RwBlAHQALQBXAG0AaQBPAGIAagBlAGMAdAA=", 1));
        Assert.False(rig.Scored(4400, ShadowRule));
        rig.Feed(new Signal
        {
            Kind = SignalKind.ScriptContent, Pid = 4400, ProcessName = "powershell.exe", TimestampUtc = T0.AddSeconds(2),
            ScriptText = "$c = Get-WmiObject Win32_ShadowCopy\r\n$c | ForEach-Object { $_.Delete() }"
        });
        Assert.Equal(50, rig.Points(4400, ShadowRule));
    }

    [Fact]
    public void A_trusted_signer_does_not_hide_switching_off_recovery_but_still_discounts_everything_else()
    {
        // vssadmin, wbadmin and bcdedit are signed by Microsoft: the signer's discount must not bring their 50 points below the warn line.
        var rig = Make(trusted: _ => true);
        rig.Feed(Start(4600, 4000, "vssadmin.exe", "vssadmin.exe delete shadows /all /quiet", 1, image: @"C:\Windows\System32\vssadmin.exe"));
        var verdict = Assert.Single(rig.Verdicts);
        Assert.Equal(Verdict.Warn, verdict.Verdict);
        var snapshot = rig.Of(4600);
        Assert.True(snapshot.Trusted);
        Assert.Equal(50, snapshot.Score);
        Assert.Equal(50, snapshot.VerdictScore);

        // A trusted program that only renames documents keeps its discount: 50 less 30 is under the warn line.
        var renamer = Make(rules: false, trusted: _ => true);
        StartEncryptor(renamer);
        for (int i = 0; i < 12; i++) renamer.Feed(Rename(Encryptor, Doc(i), Doc(i) + ".locked", 10 + i * 0.5));
        Assert.True(renamer.Scored(Encryptor, MassRename));
        Assert.Empty(renamer.Verdicts);
        Assert.Equal(20, renamer.Of(Encryptor).VerdictScore);

        // The documents are renamed by a trusted program whose child switched off recovery: the program has none of those points
        // itself, and the chain still contains it, the signer does not save it.
        var chain = Make(trusted: _ => true);
        chain.Feed(Start(Encryptor, 4000, "powershell.exe", "powershell.exe -NoProfile -File run.ps1", 1, image: @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"));
        chain.Feed(Start(7101, Encryptor, "vssadmin.exe", "vssadmin.exe delete shadows /all /quiet", 2, image: @"C:\Windows\System32\vssadmin.exe"));
        for (int i = 0; i < 12; i++) chain.Feed(Rename(Encryptor, Doc(i), Doc(i) + ".locked", 10 + i * 0.5));
        Assert.True(chain.Scored(Encryptor, Chain));
        Assert.Contains(chain.Verdicts, v => v.Verdict == Verdict.Quarantine && v.Snapshot.Pid == Encryptor);
        Assert.Equal(chain.Of(Encryptor).Score, chain.Of(Encryptor).VerdictScore);
    }

    // ================================================================ the mass-rename check

    [Fact]
    public void Ten_documents_renamed_to_a_new_extension_in_a_minute_warn_on_the_program_and_nine_do_not()
    {
        var rig = Make(rules: false);
        StartEncryptor(rig);
        for (int i = 0; i < 9; i++) rig.Feed(Rename(Encryptor, Doc(i), Doc(i) + ".locked", 10 + i * 0.5));
        Assert.False(rig.Scored(Encryptor, MassRename));
        Assert.Empty(rig.Verdicts);

        var verdicts = rig.Feed(Rename(Encryptor, Doc(9), Doc(9) + ".locked", 14.5));

        var reason = Assert.Single(rig.Of(Encryptor).ReasonLog, r => r.RuleId == MassRename);
        Assert.Equal(50, reason.Points);
        Assert.Contains("10 of the user's documents", reason.Text);
        Assert.Contains(".locked", reason.Text);
        Assert.Contains("T1486", reason.Techniques);
        var v = Assert.Single(verdicts);
        Assert.Equal(Verdict.Warn, v.Verdict);                        // alone it warns; it does not contain

        rig.Feed(Rename(Encryptor, Doc(10), Doc(10) + ".locked", 15));
        Assert.Single(rig.Of(Encryptor).ReasonLog, r => r.RuleId == MassRename);   // once per process
    }

    [Fact]
    public void Live_renames_without_the_new_name_count_when_the_program_then_opens_each_file_under_its_new_extension()
    {
        var rig = Make(rules: false);
        StartEncryptor(rig);
        for (int i = 0; i < 10; i++)
        {
            rig.Feed(Rename(Encryptor, Doc(i), null, 10 + i));                       // what the kernel reports: the old name only
            rig.Feed(Create(Encryptor, Doc(i) + ".krypt", 10.2 + i, detail: "open"));  // the encryptor opens it to write
        }
        Assert.Equal(50, rig.Points(Encryptor, MassRename));
        Assert.Contains(".krypt", rig.Of(Encryptor).ReasonLog.Single(r => r.RuleId == MassRename).Text);
    }

    [Fact]
    public void Live_renames_with_the_same_note_left_in_three_of_their_folders_count_and_two_folders_do_not()
    {
        string[] folders = { "Documents", "Desktop", "Pictures" };
        foreach (int noteFolders in new[] { 3, 2 })
        {
            var rig = Make(rules: false);
            StartEncryptor(rig);
            double at = 10;
            for (int f = 0; f < 3; f++)
            {
                if (f < noteFolders) rig.Feed(Create(Encryptor, $@"C:\Users\alex\{folders[f]}\HOW_TO_RECOVER.txt", at += 0.1));
                for (int i = 0; i < 4; i++) rig.Feed(Rename(Encryptor, Doc(f * 4 + i, folders[f]), null, at += 0.3));
            }
            if (noteFolders == 3)
                Assert.Contains("HOW_TO_RECOVER.txt in 3 folders", rig.Of(Encryptor).ReasonLog.Single(r => r.RuleId == MassRename).Text);
            else
                Assert.False(rig.Scored(Encryptor, MassRename));
        }
    }

    [Fact]
    public void A_note_written_into_folders_whose_documents_were_not_renamed_is_not_a_ransom_note()
    {
        // A backup job rotates last night's copies in one folder and writes the same info file into every backup folder.
        var rig = Make(rules: false);
        rig.Feed(Start(8100, 700, "backupagent.exe", "backupagent.exe", 0, @"C:\Program Files\Contoso Backup\backupagent.exe"));
        for (int i = 0; i < 12; i++) rig.Feed(Rename(8100, Doc(i, @"Backups\Documents"), null, 10 + i * 0.2));
        foreach (var f in new[] { "Documents", "Pictures", "Desktop" })
            rig.Feed(Create(8100, $@"C:\Users\alex\Backups\{f}\backup-info.txt", 13));
        Assert.False(rig.Scored(8100, MassRename));
    }

    [Fact]
    public void A_copy_under_a_new_extension_and_the_original_deleted_is_a_rename_in_either_order()
    {
        foreach (bool deleteFirst in new[] { false, true })
        {
            var rig = Make(rules: false);
            StartEncryptor(rig);
            for (int i = 0; i < 10; i++)
            {
                double at = 10 + i;
                if (deleteFirst)
                {
                    // Deleting a document counts only once the program is known for touching documents: the first is a rename.
                    if (i == 0) rig.Feed(Rename(Encryptor, Doc(99), null, at - 0.5));
                    rig.Feed(Delete(Encryptor, Doc(i), at));
                    rig.Feed(Create(Encryptor, Doc(i) + ".enc", at + 0.1));
                }
                else
                {
                    rig.Feed(Create(Encryptor, Doc(i) + ".enc", at));
                    rig.Feed(Delete(Encryptor, Doc(i), at + 0.1));
                }
            }
            Assert.Equal(50, rig.Points(Encryptor, MassRename));
            Assert.Contains(".enc", rig.Of(Encryptor).ReasonLog.Single(r => r.RuleId == MassRename).Text);
        }
    }

    public static IEnumerable<object[]> QuietRenames()
    {
        // (description, old path, new path or null, written again under its own name afterwards)
        yield return new object[] { "moved to the Recycle Bin", @"C:\Users\alex\Documents\{0}", @"C:\$Recycle.Bin\S-1-5-21\$R{1}.docx", false };
        yield return new object[] { "a backup rotating to .bak", @"C:\Users\alex\Documents\{0}", @"C:\Users\alex\Documents\{0}.bak", false };
        yield return new object[] { "a temporary suffix", @"C:\Users\alex\Documents\{0}", @"C:\Users\alex\Documents\{0}.tmp", false };
        yield return new object[] { "an IDE's safe save", @"C:\Users\alex\Documents\{0}", @"C:\Users\alex\Documents\{0}___jb_old___", true };
        yield return new object[] { "an editor's backup", @"C:\Users\alex\Documents\{0}", @"C:\Users\alex\Documents\{0}~", true };
        yield return new object[] { "a photo organiser", @"C:\Users\alex\Pictures\IMG_{1}.jpeg", @"C:\Users\alex\Pictures\2026\beach-{1}.jpg", false };
        yield return new object[] { "a converter to another document type", @"C:\Users\alex\Documents\{0}", @"C:\Users\alex\Documents\{0}.pdf", false };
        yield return new object[] { "program data under AppData", @"C:\Users\alex\AppData\Roaming\App\{0}", @"C:\Users\alex\AppData\Roaming\App\{0}.locked", false };
        yield return new object[] { "a program folder", @"C:\Program Files\App\{0}", @"C:\Program Files\App\{0}.locked", false };
        yield return new object[] { "a safe save with a new extension, written again", @"C:\Users\alex\Documents\{0}", @"C:\Users\alex\Documents\{0}.sb12", true };
    }

    [Theory]
    [MemberData(nameof(QuietRenames))]
    public void Ordinary_bursts_of_renames_stay_quiet(string what, string oldPattern, string newPattern, bool writtenAgain)
    {
        var rig = Make(rules: false);
        rig.Feed(Start(8200, 7004, "tool.exe", "tool.exe", 0, @"C:\Program Files\Tool\tool.exe"));
        for (int i = 0; i < 20; i++)
        {
            string name = Path.GetFileName(Doc(i));
            string old = string.Format(oldPattern, name, i.ToString("D4"));
            rig.Feed(Rename(8200, old, string.Format(newPattern, name, i.ToString("D4")), 10 + i * 0.2));
            if (writtenAgain) rig.Feed(Create(8200, old, 10.1 + i * 0.2));
        }
        Assert.False(rig.Scored(8200, MassRename), what);
        Assert.Empty(rig.Verdicts);
    }

    [Fact]
    public void Ten_renames_spread_over_more_than_the_window_do_not_count_as_a_burst()
    {
        var rig = Make(rules: false);
        StartEncryptor(rig);
        for (int i = 0; i < 12; i++) rig.Feed(Rename(Encryptor, Doc(i), Doc(i) + ".locked", 10 + i * 7));   // 77 s
        Assert.False(rig.Scored(Encryptor, MassRename));
    }

    [Fact]
    public void The_System_process_is_not_scored_for_renames_it_makes_for_remote_clients()
    {
        var rig = Make(rules: false);
        for (int i = 0; i < 12; i++) rig.Feed(Rename(4, Doc(i), Doc(i) + ".locked", 10 + i * 0.2));
        Assert.Empty(rig.Verdicts);
        Assert.Equal(0, rig.Engine.SnapshotOne(4)?.Score ?? 0);
    }

    [Fact]
    public void A_new_process_on_the_pid_starts_the_count_again()
    {
        var rig = Make(rules: false);
        StartEncryptor(rig);
        for (int i = 0; i < 9; i++) rig.Feed(Rename(Encryptor, Doc(i), Doc(i) + ".locked", 10 + i * 0.2));
        rig.Feed(Start(Encryptor, 7004, "notepad.exe", "notepad.exe", 12));
        rig.Feed(Rename(Encryptor, Doc(9), Doc(9) + ".locked", 12.5));
        Assert.False(rig.Scored(Encryptor, MassRename));
        Assert.Empty(rig.Verdicts);
    }

    [Fact]
    public void The_thresholds_come_from_the_options()
    {
        var rig = Make(rules: false, options: new EngineOptions { MassRenameMinFiles = 5, MassRenameWindow = TimeSpan.FromSeconds(10) });
        StartEncryptor(rig);
        for (int i = 0; i < 5; i++) rig.Feed(Rename(Encryptor, Doc(i), Doc(i) + ".locked", 10 + i));
        Assert.True(rig.Scored(Encryptor, MassRename));

        var slow = Make(rules: false, options: new EngineOptions { MassRenameMinFiles = 5, MassRenameWindow = TimeSpan.FromSeconds(10) });
        StartEncryptor(slow);
        for (int i = 0; i < 5; i++) slow.Feed(Rename(Encryptor, Doc(i), Doc(i) + ".locked", 10 + i * 3));   // 12 s
        Assert.False(slow.Scored(Encryptor, MassRename));
    }

    [Fact]
    public void The_config_reaches_the_engine_options_and_out_of_range_values_are_pulled_in()
    {
        var cfg = new BruceConfig();
        Assert.Equal(10, cfg.Detection.MassRenameMinFiles);
        Assert.Equal(60, cfg.Detection.MassRenameWindowSeconds);
        Assert.Equal(3, cfg.Detection.RansomNoteMinFolders);
        Assert.Equal(3600, cfg.Detection.RecoveryInhibitedWindowSeconds);

        cfg.Detection.MassRenameMinFiles = 25;
        cfg.Detection.MassRenameWindowSeconds = 120;
        cfg.Detection.RansomNoteMinFolders = 4;
        cfg.Detection.RecoveryInhibitedWindowSeconds = 600;
        var o = Composition.BuildEngineOptions(cfg, autoKill: false);
        Assert.Equal(25, o.MassRenameMinFiles);
        Assert.Equal(TimeSpan.FromSeconds(120), o.MassRenameWindow);
        Assert.Equal(4, o.RansomNoteMinFolders);
        Assert.Equal(TimeSpan.FromMinutes(10), o.RecoveryInhibitedWindow);
    }

    // ================================================================ the two together

    [Fact]
    public void Shadow_copies_deleted_by_a_child_then_a_mass_rename_by_the_parent_contains_the_parent_under_both_profiles()
    {
        foreach (var (warn, contain) in new[] { (40, 70), (50, 80) })
        {
            var rig = Make(warn: warn, contain: contain);
            StartEncryptor(rig);
            rig.Feed(Start(7210, Encryptor, "vssadmin.exe", "vssadmin.exe delete shadows /all /quiet", 2));
            rig.Feed(new Signal { Kind = SignalKind.ProcessStop, Pid = 7210, ProcessName = "vssadmin.exe", TimestampUtc = T0.AddSeconds(2.5) });
            Assert.Equal(Verdict.Warn, rig.Verdicts.Single(v => v.Snapshot.Pid == 7210).Verdict);
            Assert.Equal(0, rig.Of(Encryptor).Score);                 // the command's points stay on vssadmin

            for (int i = 0; i < 10; i++) rig.Feed(Rename(Encryptor, Doc(i), Doc(i) + ".locked", 60 + i * 0.4));

            var parent = rig.Of(Encryptor);
            Assert.Equal(50, rig.Points(Encryptor, MassRename));
            Assert.Equal(30, rig.Points(Encryptor, Chain));
            Assert.Equal(80, parent.Score);
            Assert.Contains("vssadmin.exe (pid 7210)", parent.ReasonLog.Single(r => r.RuleId == Chain).Text);
            Assert.Equal(Verdict.Quarantine, rig.Verdicts.Single(v => v.Snapshot.Pid == Encryptor && v.Verdict == Verdict.Quarantine).Verdict);
            Assert.DoesNotContain(rig.Verdicts, v => v.Snapshot.Pid == 7210 && v.Verdict == Verdict.Quarantine);
        }
    }

    [Fact]
    public void A_mass_rename_first_and_the_shadow_copies_deleted_after_joins_too_and_the_verdict_on_the_parent_is_handed_out()
    {
        var rig = Make(warn: 50, contain: 80);
        StartEncryptor(rig);
        for (int i = 0; i < 10; i++) rig.Feed(Rename(Encryptor, Doc(i), Doc(i) + ".locked", 10 + i * 0.4));
        Assert.Equal(Verdict.Warn, rig.Verdicts.Single(v => v.Snapshot.Pid == Encryptor).Verdict);

        var verdicts = rig.Feed(Start(7210, Encryptor, "vssadmin.exe", "vssadmin.exe delete shadows /all /quiet", 30));

        Assert.Contains(verdicts, v => v.Snapshot.Pid == 7210 && v.Verdict == Verdict.Warn);
        var onParent = Assert.Single(verdicts, v => v.Snapshot.Pid == Encryptor);
        Assert.Equal(Verdict.Quarantine, onParent.Verdict);
        Assert.Equal("RansomwareChain", onParent.Trigger);
        Assert.Equal(80, onParent.Snapshot.Score);
    }

    [Fact]
    public void The_command_two_levels_down_counts_and_an_unrelated_program_deleting_shadow_copies_does_not()
    {
        var rig = Make();
        StartEncryptor(rig);
        rig.Feed(Start(7200, Encryptor, "cmd.exe", "cmd.exe /c run.bat", 2));
        rig.Feed(Start(7210, 7200, "vssadmin.exe", "vssadmin.exe delete shadows /all /quiet", 3));
        rig.Feed(Start(8800, 7004, "otherjob.exe", "otherjob.exe", 4, @"C:\Users\alex\Downloads\otherjob.exe"));
        rig.Feed(Start(8810, 8800, "bcdedit.exe", "bcdedit.exe /set {default} recoveryenabled No", 5));
        rig.Feed(Start(9900, 7004, "renamer.exe", "renamer.exe", 6, @"C:\Users\alex\Downloads\renamer.exe"));

        for (int i = 0; i < 10; i++)
        {
            rig.Feed(Rename(Encryptor, Doc(i), Doc(i) + ".locked", 60 + i * 0.4));
            rig.Feed(Rename(9900, Doc(20 + i, "Desktop"), Doc(20 + i, "Desktop") + ".locked", 60.1 + i * 0.4));
        }

        Assert.Equal(30, rig.Points(Encryptor, Chain));               // its grandchild switched recovery off
        Assert.True(rig.Scored(9900, MassRename));
        Assert.False(rig.Scored(9900, Chain));                         // a program it did not start did
        Assert.Equal(50, rig.Of(9900).Score);
    }

    [Fact]
    public void The_join_survives_the_encryptor_going_quiet_long_enough_for_its_record_to_be_pruned()
    {
        // An encryptor scores nothing while it reads the disk, so its record is pruned after ten quiet minutes and made
        // again from the process tree when it renames. What was counted for it is kept by its start time.
        var rig = Make();
        StartEncryptor(rig);
        rig.Feed(Start(7210, Encryptor, "vssadmin.exe", "vssadmin.exe delete shadows /all /quiet", 2));
        long before = rig.Of(Encryptor).Generation;
        for (int i = 0; i < 10; i++) rig.Feed(Rename(Encryptor, Doc(i), Doc(i) + ".locked", 20 * 60 + i * 0.4));

        Assert.NotEqual(before, rig.Of(Encryptor).Generation);       // the record was made again
        Assert.Equal(30, rig.Points(Encryptor, Chain));
        Assert.Contains(rig.Verdicts, v => v.Snapshot.Pid == Encryptor && v.Verdict == Verdict.Quarantine);
    }

    [Fact]
    public void Recovery_switched_off_longer_ago_than_the_window_is_not_joined()
    {
        var rig = Make(options: new EngineOptions { RecoveryInhibitedWindow = TimeSpan.FromMinutes(30) });
        StartEncryptor(rig);
        rig.Feed(Start(7210, Encryptor, "vssadmin.exe", "vssadmin.exe delete shadows /all /quiet", 2));
        for (int i = 0; i < 10; i++) rig.Feed(Rename(Encryptor, Doc(i), Doc(i) + ".locked", 2 + 31 * 60 + i * 0.4));
        Assert.True(rig.Scored(Encryptor, MassRename));
        Assert.False(rig.Scored(Encryptor, Chain));
    }

    // ================================================================ memory stays bounded

    [Fact]
    public void The_analyzer_keeps_state_for_a_bounded_number_of_processes_and_documents()
    {
        var a = new FileBurstAnalyzer(10, TimeSpan.FromSeconds(60), 3, TimeSpan.FromHours(1));
        for (int pid = 1000; pid < 1000 + FileBurstAnalyzer.MaxProcesses * 3; pid++)
            a.OnRename(pid, generation: pid, Doc(pid), null, T0.AddMilliseconds(pid));
        Assert.Equal(FileBurstAnalyzer.MaxProcesses, a.Tracked);

        // Opens that are not documents under an appended extension allocate nothing.
        var quiet = new FileBurstAnalyzer(10, TimeSpan.FromSeconds(60), 3, TimeSpan.FromHours(1));
        for (int i = 0; i < 5000; i++)
            quiet.OnCreate(i, i, $@"C:\Users\alex\AppData\Local\Cache\entry-{i}.dat", created: true, T0);
        Assert.Equal(0, quiet.Tracked);

        // One process: no more than MaxEntries documents are held, however many it renames.
        var big = new FileBurstAnalyzer(FileBurstAnalyzer.MaxEntries, TimeSpan.FromHours(1), 3, TimeSpan.FromHours(1));
        FileBurstFinding? found = null;
        for (int i = 0; i < 3000 && found is null; i++)
            found = big.OnRename(7, 1, $@"C:\Users\alex\Documents\f{i}.docx", null, T0.AddMilliseconds(i));
        Assert.Null(found);                                           // nothing says new extension or note: no finding
        found = big.OnRename(7, 1, @"C:\Users\alex\Documents\last.docx", @"C:\Users\alex\Documents\last.docx.locked", T0.AddSeconds(5));
        Assert.Null(found);                                           // one new extension is not three

        // Stale processes go at a prune.
        a.Prune(T0.AddHours(3));
        Assert.Equal(0, a.Tracked);
    }

    // ================================================================ the replays

    [Fact]
    public void The_ransomware_incident_warns_on_vssadmin_and_contains_the_encryptor_at_the_tenth_rename_before_the_note()
    {
        var incident = ExerciseCatalog.Load(TeachingFixtures.RepoFile("Replay", "scenarios", "education", "10-ransomware-mass-rename.jsonl"), out var problems);
        Assert.True(problems.Count == 0, string.Join("\n", problems));
        var run = TeachingFixtures.Replay(incident!.Scenario, Shipped.Value);

        var start = incident.Scenario.StartUtc;
        var vss = Assert.Single(run.Verdicts, v => v.Snapshot.Pid == 10540);
        Assert.Equal(Verdict.Warn, vss.Verdict);
        var contain = Assert.Single(run.Verdicts, v => v.Snapshot.Pid == 10320 && v.Verdict == Verdict.Quarantine);
        Assert.Equal("FileRename", contain.Trigger);
        Assert.Equal(TimeSpan.FromMilliseconds(64500), contain.Snapshot.LastUpdatedUtc - start);   // the tenth of twelve renames
        var note = incident.Scenario.Events.Single(e => (e.Signal.FilePath ?? "").EndsWith("HOW_TO_RECOVER_FILES.txt")).At;
        Assert.True(TimeSpan.FromMilliseconds(64500) < note);
        // The story says when it happens, and no longer that nothing scores the encryption.
        Assert.Contains(incident.Info.Story, b => b.At == TimeSpan.FromMilliseconds(64500) && b.Text.Contains("contain verdict"));
        Assert.DoesNotContain(incident.Info.Notice, n => n.Contains("scores nothing", StringComparison.OrdinalIgnoreCase) || n.Contains("none of them scores", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain("scores nothing", incident.Info.Summary);
        Assert.DoesNotContain("no rule that counts mass renames", incident.Info.Summary);
    }

    [Fact]
    public void The_ransomware_and_benign_replays_pass_the_self_test_with_the_shipped_rules()
    {
        // The full ransomware chain (every recovery command, renames as the live monitor reports them, notes) and the benign
        // bursts (backup, installer, git, build, photo organiser, Recycle Bin, safe save, downloads) as --selftest runs them.
        var w = new StringWriter();
        int exit = SelfTest.Run(TeachingFixtures.RepoFile("rules", "detection"), TeachingFixtures.RepoFile("tests", "BruceEDR.Tests", "Fixtures"), w, allowEmpty: true);
        string output = w.ToString();
        Assert.True(exit == 0, output);
        Assert.Contains("ransomware-recovery-wipe.jsonl", output);
        Assert.Contains("benign-file-bursts.jsonl", output);
    }

    [Fact]
    public void The_shipped_scenarios_say_what_the_checks_now_do()
    {
        string education = File.ReadAllText(TeachingFixtures.RepoFile("docs", "EDUCATION.md"));
        Assert.DoesNotContain("mass renames score nothing", education);
        Assert.DoesNotContain("the encryption itself scores nothing", education);
        string melted = File.ReadAllText(TeachingFixtures.RepoFile("Replay", "scenarios", "melted-dropper.jsonl"));
        Assert.Contains("the built-in mass-rename check starts at ten", melted);
        string firstHour = File.ReadAllText(TeachingFixtures.RepoFile("docs", "FIRST_HOUR.md"));
        Assert.Contains("the built-in mass-rename check starts at ten", firstHour);
    }

    // ------------------------------------------------------------------ names, notes and time

    [Theory]
    [InlineData(".id[9ECFA84E-2803].[help@mail.example].8base", ".8base")]
    [InlineData(".id-1E857D00.[help@mail.example].harma", ".harma")]
    [InlineData(".[1E857D00].[help@mail.example].makop", ".makop")]
    public void Copies_that_carry_an_id_and_a_mail_address_in_their_name_count(string suffix, string ext)
    {
        foreach (bool copies in new[] { true, false })
        {
            var rig = Make(rules: false);
            StartEncryptor(rig);
            for (int i = 0; i < 10; i++)
            {
                rig.Feed(copies ? Create(Encryptor, Doc(i) + suffix, 10 + i) : Rename(Encryptor, Doc(i), null, 10 + i));
                rig.Feed(copies ? Delete(Encryptor, Doc(i), 10.1 + i) : Create(Encryptor, Doc(i) + suffix, 10.1 + i, detail: "open"));
            }
            Assert.Contains(" of them to the new extension " + ext, rig.Of(Encryptor).ReasonLog.Single(r => r.RuleId == MassRename).Text);
        }
    }

    [Theory]
    [InlineData(".xz")]
    [InlineData(".bz2")]
    [InlineData(".zst")]
    public void Compressing_files_one_by_one_is_not_ransomware(string ext)
    {
        var rig = Make(rules: false);
        rig.Feed(Start(8300, 7004, "xz.exe", "xz.exe *.csv", 0, @"C:\Tools\xz.exe"));
        for (int i = 0; i < 20; i++)
        {
            rig.Feed(Create(8300, Doc(i) + ext, 10 + i));
            rig.Feed(Delete(8300, Doc(i), 10.2 + i));
        }
        Assert.Empty(rig.Verdicts);
    }

    [Theory]
    [InlineData(false, ".arika")]
    [InlineData(true, ".tmpenc")]
    [InlineData(false, ".xmp")]     // the extension of a photo's side file gives a document no way out
    [InlineData(true, ".tmp")]      // a working name that is no evidence by itself, with the final name known
    public void Documents_renamed_twice_a_working_extension_first_are_still_counted(bool newNamesKnown, string working)
    {
        var a = new FileBurstAnalyzer(20, TimeSpan.FromSeconds(60), 3, TimeSpan.FromHours(1));
        var at = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        FileBurstFinding? found = null;
        for (int i = 0; i < 40 && found is null; i++)
        {
            string document = $@"C:\Users\alex\Documents\report{i}.docx";
            at = at.AddMilliseconds(50);
            found = a.OnRename(9, 1, document, newNamesKnown ? document + working : null, at)
                    ?? a.OnCreate(9, 1, document + working, created: false, at)
                    ?? a.OnRename(9, 1, document + working, newNamesKnown ? document + ".locked" : null, at);
        }
        Assert.NotNull(found);
        Assert.InRange(found.Documents, 20, 21);
        Assert.Contains(found.Extension, new[] { working, ".locked" });
    }

    [Theory]
    [InlineData(".xmp")]
    [InlineData(".aae")]
    [InlineData(".thm")]
    [InlineData(".pp3")]
    [InlineData(".dop")]
    [InlineData(".json")]
    public void Photos_moved_with_their_side_files_are_quiet_with_and_without_the_new_names(string side)
    {
        foreach (bool named in new[] { false, true })
        {
            var a = new FileBurstAnalyzer(20, TimeSpan.FromSeconds(60), 3, TimeSpan.FromHours(1));
            var at = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);
            for (int i = 0; i < 100; i++)
            {
                string photo = $@"C:\Users\alex\Pictures\IMG_{i:D4}.CR2", moved = $@"C:\Users\alex\Pictures\2026\IMG_{i:D4}.CR2";
                at = at.AddMilliseconds(50);
                Assert.Null(a.OnRename(9, 1, photo, named ? moved : null, at));
                Assert.Null(a.OnCreate(9, 1, photo + side, created: false, at));
                Assert.Null(a.OnRename(9, 1, photo + side, named ? moved + side : null, at));
            }
        }
    }

    [Fact]
    public void Moving_photos_together_with_the_side_files_kept_beside_them_is_not_ransomware()
    {
        var rig = Make(rules: false);
        rig.Feed(Start(8300, 7004, "darktable.exe", "darktable.exe", 0, @"C:\Program Files\darktable\bin\darktable.exe"));
        for (int i = 0; i < 30; i++)
        {
            string photo = $@"C:\Users\alex\Pictures\IMG_{i:D4}.CR2";
            rig.Feed(Create(8300, photo, 10 + i, detail: "open"));
            rig.Feed(Rename(8300, photo, null, 10.1 + i));
            rig.Feed(Create(8300, photo + ".xmp", 10.2 + i, detail: "open"));
            rig.Feed(Rename(8300, photo + ".xmp", null, 10.3 + i));
        }
        Assert.Empty(rig.Verdicts);
    }

    [Theory]
    [InlineData(true, false)]       // folders without documents come first
    [InlineData(false, true)]       // every .txt is rewritten before it is renamed
    public void A_note_in_every_folder_is_counted_however_many_other_folders_and_files_come_first(bool emptyFolders, bool rewritten)
    {
        var rig = Make(rules: false);
        StartEncryptor(rig);
        double at = 10;
        if (emptyFolders)
            foreach (string f in new[] { @"AppData\Local", @"AppData\Roaming", "Contacts", "Downloads", "Favorites", "Links", "Music", "Searches", "Saved Games" })
                rig.Feed(Create(Encryptor, $@"C:\Users\alex\{f}\READ_ME.txt", at += 0.1));
        foreach (string f in new[] { "Documents", "Pictures", "Videos" })
        {
            for (int i = 0; i < 40; i++)
            {
                string doc = rewritten ? $@"C:\Users\alex\{f}\{f}-notes-{i}.txt" : Doc(i, f);
                if (rewritten) rig.Feed(Create(Encryptor, doc, at += 0.05));
                rig.Feed(Rename(Encryptor, doc, null, at += 0.05));
            }
            rig.Feed(Create(Encryptor, $@"C:\Users\alex\{f}\READ_ME.txt", at += 0.1));
        }
        Assert.Contains("READ_ME.txt in 3 folders", rig.Of(Encryptor).ReasonLog.Single(r => r.RuleId == MassRename).Text);
    }

    [Theory]
    [InlineData(12, true)]
    [InlineData(30, true)]
    [InlineData(59, true)]
    [InlineData(15, false)]         // it paused in between
    public void The_warning_stays_while_the_program_goes_on_and_shadow_copies_deleted_later_still_contain_it(int minutes, bool goesOn)
    {
        var rig = Make(warn: 50, contain: 80);
        StartEncryptor(rig);
        for (int i = 0; i < 10; i++) rig.Feed(Rename(Encryptor, Doc(i), Doc(i) + ".locked", 10 + i));
        for (int s = 30; s < minutes * 60; s += 10)
            rig.Feed(goesOn ? Rename(Encryptor, Doc(s), Doc(s) + ".locked", s)
                            : Create(9000, @"C:\Windows\Temp\x.log", s));
        Assert.Contains(rig.Engine.Snapshot(onlyContained: false), p => p.Pid == Encryptor && p.Score == 50);

        rig.Feed(Start(7210, Encryptor, "vssadmin.exe", "vssadmin.exe delete shadows /all /quiet", minutes * 60));
        Assert.Contains(rig.Verdicts, v => v.Snapshot.Pid == Encryptor && v.Verdict == Verdict.Quarantine);
    }
}
