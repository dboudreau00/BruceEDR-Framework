using BruceEDR.Core;
using Xunit;
using static BruceEDR.Tests.FirstInstallScoreTests;

namespace BruceEDR.Tests;

/// <summary>
/// The relief for "signed and installed where only administrators write" is for security, monitoring and overlay
/// software. PowerShell and rundll32 are signed and sit in System32 too, but they run whatever they are handed, so the
/// injection check and the memory scan count for them again (they scored nothing). Ending a process is not changing
/// it: Stop-Process stays quiet. Pids and paths are invented; nothing on this PC is opened.
/// </summary>
public sealed class HostReliefTests
{
    private const string Explorer = @"C:\Windows\explorer.exe";
    private const string Notepad = @"C:\Windows\System32\notepad.exe";
    private const string Ps = @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
    private const string Rundll = @"C:\Windows\System32\rundll32.exe";
    private const string Agent = @"C:\Program Files\Vendor\Agent\agent.exe";
    private const uint WriteAndThread = 0x0000_0028 | 0x0000_0002;   // VM_WRITE | VM_OPERATION | CREATE_THREAD
    private const uint FullAccess = 0x001F_0FFF;
    private const uint Terminate = 0x0000_0001;

    private static Sim Desktop()
    {
        var sim = new Sim(Neutral);
        sim.Start(900, 4, "explorer.exe", Explorer, SignedAdmin("Microsoft Windows", Explorer), trusted: true);
        sim.Start(1500, 900, "notepad.exe", Notepad, SignedAdmin("Microsoft Windows", Notepad), trusted: true);
        return sim;
    }

    private static int PointsOf(Sim sim, int pid, string ruleId)
        => sim.Engine.SnapshotOne(pid)?.ReasonLog.Where(r => r.RuleId == ruleId).Sum(r => r.Points) ?? 0;

    [Fact]
    public void PowerShell_opening_other_processes_with_write_and_thread_rights_is_scored_as_injection()
    {
        var sim = Desktop();
        sim.Start(1000, 900, "powershell.exe", Ps, SignedAdmin("Microsoft Windows", Ps), "powershell.exe -nop", trusted: true);
        sim.Open(1000, 900, WriteAndThread);
        sim.Open(1000, 1500, FullAccess);
        Assert.Equal(50, PointsOf(sim, 1000, "builtin-cross-process-access"));   // was 0
    }

    [Fact]
    public void Rundll32_writing_into_explorer_is_scored_as_injection()
    {
        var sim = Desktop();
        sim.Start(1000, 900, "rundll32.exe", Rundll, SignedAdmin("Microsoft Windows", Rundll),
            "rundll32.exe C:\\Users\\alex\\AppData\\Roaming\\x\\lib.dll,Start", trusted: true);
        sim.Open(1000, 900, FullAccess);
        Assert.Equal(25, PointsOf(sim, 1000, "builtin-cross-process-access"));   // was 0
    }

    [Fact]
    public void PowerShell_holding_stealer_strings_in_memory_is_scored()
    {
        var sim = Desktop();
        sim.Start(1000, 900, "powershell.exe", Ps, SignedAdmin("Microsoft Windows", Ps), "powershell.exe -nop", trusted: true);
        sim.Engine.ApplyMemoryHits(1000, new[] { "select * from logins", "encrypted_key", @"chrome\user data" });
        Assert.Equal(35, PointsOf(sim, 1000, "builtin-memory-ioc"));             // was 0
    }

    // ===================================================================== a script host's memory holds whatever text it handled (#130)

    private static readonly string[] CommonWords = { "grabber", "stealer", "exfil", "keylog", "setwindowshookex", "getasynckeystate", "keybd_event" };

    private static Sim HostWith(string name, string image)
    {
        var sim = Desktop();
        sim.Start(1000, 900, name, image, SignedAdmin("Microsoft Windows", image), name + " -nop", trusted: true);
        return sim;
    }

    [Theory]
    [InlineData("powershell.exe", Ps)]
    [InlineData("pwsh.exe", @"C:\Program Files\PowerShell\7\pwsh.exe")]
    [InlineData("cmd.exe", @"C:\Windows\System32\cmd.exe")]
    [InlineData("wscript.exe", @"C:\Windows\System32\wscript.exe")]
    [InlineData("rundll32.exe", Rundll)]
    [InlineData("python.exe", @"C:\Program Files\Python312\python.exe")]
    public void A_script_host_holding_only_common_words_in_memory_scores_nothing_however_many(string name, string image)
    {
        foreach (int count in new[] { 1, 3, CommonWords.Length })
        {
            var sim = HostWith(name, image);
            sim.Engine.ApplyMemoryHits(1000, CommonWords.Take(count).ToArray());
            Assert.Equal(0, PointsOf(sim, 1000, "builtin-memory-ioc"));
        }
    }

    [Fact]
    public void A_script_host_needs_one_stealer_specific_string_and_only_the_specific_ones_count()
    {
        // The lab's finding: getasynckeystate, exfil and encrypted_key in a flagged PowerShell scored 35, though the words are only
        // what its memory held; the one specific string scores 20 + 5, and the two common words add nothing.
        var sim = HostWith("powershell.exe", Ps);
        sim.Engine.ApplyMemoryHits(1000, new[] { "getasynckeystate", "exfil", "encrypted_key" });
        Assert.Equal(25, PointsOf(sim, 1000, "builtin-memory-ioc"));

        var many = HostWith("powershell.exe", Ps);
        many.Engine.ApplyMemoryHits(1000, CommonWords.Concat(new[] { "encrypted_key" }).ToArray());
        Assert.Equal(25, PointsOf(many, 1000, "builtin-memory-ioc"));       // seven common words around one specific one: still 25

        var two = HostWith("powershell.exe", Ps);
        two.Engine.ApplyMemoryHits(1000, new[] { "exfil", "select * from logins", "encrypted_key" });
        Assert.Equal(30, PointsOf(two, 1000, "builtin-memory-ioc"));
    }

    [Fact]
    public void A_yara_rule_hit_is_specific_for_a_script_host_as_it_is_for_any_program()
    {
        var sim = HostWith("powershell.exe", Ps);
        sim.Engine.ApplyMemoryHits(1000, new[] { "exfil", "Infostealer_Generic" });
        Assert.Equal(25, PointsOf(sim, 1000, "builtin-memory-ioc"));
    }

    [Fact]
    public void The_reason_lists_what_counted_and_says_what_did_not()
    {
        var sim = HostWith("powershell.exe", Ps);
        sim.Engine.ApplyMemoryHits(1000, new[] { "getasynckeystate", "exfil", "encrypted_key" });
        string line = sim.Engine.SnapshotOne(1000)!.ReasonLog.Single(r => r.RuleId == "builtin-memory-ioc").Text;
        Assert.Contains("e[n]crypted_key", line);                                      // defanged, as the other lines are
        Assert.Contains("not counted in a script host's memory", line);
        Assert.Contains("e[x]fil", line);
        Assert.DoesNotContain("encrypted_key", line);                                  // never written as the scanner would find it
        Assert.DoesNotContain("exfil", line);
    }

    [Fact]
    public void A_program_that_is_not_a_host_is_scored_for_memory_strings_as_before()
    {
        const string Tool = @"C:\Users\alex\AppData\Local\Vendor\tool.exe";
        foreach (var (hits, points) in new[]
        {
            (new[] { "exfil" }, 0),                                          // one common word: nothing
            (new[] { "stealer", "exfil" }, 0),                               // two: nothing
            (new[] { "stealer", "exfil", "keylog" }, 35),                    // three common words together
            (CommonWords, 50),                                               // all seven: 20 + 5 * 6
            (new[] { "exfil", "encrypted_key" }, 30),                        // a specific string with a common word: both count
            (new[] { "select * from logins" }, 25),
        })
        {
            var sim = Desktop();
            sim.Start(1000, 900, "tool.exe", Tool, SignedUser("Vendor Ltd", Tool));
            sim.Engine.ApplyMemoryHits(1000, hits);
            Assert.Equal(points, PointsOf(sim, 1000, "builtin-memory-ioc"));
        }
    }

    [Fact]
    public void A_host_that_holds_stealer_strings_still_scores_so_the_hole_3_11_0_closed_stays_closed()
    {
        foreach (var hits in new[]
        {
            new[] { "select * from logins", "encrypted_key", @"chrome\user data" },
            new[] { "select * from logins" },
            new[] { @"chrome\user data", "keylog" },
        })
        {
            var sim = HostWith("powershell.exe", Ps);
            sim.Engine.ApplyMemoryHits(1000, hits);
            Assert.True(PointsOf(sim, 1000, "builtin-memory-ioc") >= 25, string.Join(", ", hits));
        }
    }

    [Fact]
    public void Ending_a_process_is_not_changing_it_so_Stop_Process_stays_quiet()
    {
        var sim = Desktop();
        sim.Start(1000, 900, "powershell.exe", Ps, SignedAdmin("Microsoft Windows", Ps), "powershell.exe -Command Stop-Process -Name notepad", trusted: true);
        sim.Open(1000, 1500, Terminate);
        Assert.Equal(0, PointsOf(sim, 1000, "builtin-cross-process-access"));
    }

    [Fact]
    public void A_signed_program_installed_where_only_administrators_write_keeps_its_relief()
    {
        var sim = Desktop();
        sim.Start(1000, 700, "agent.exe", Agent, SignedAdmin("Vendor Security Ltd", Agent));
        sim.Open(1000, 900, FullAccess);
        sim.Open(1000, 1500, FullAccess);
        sim.Engine.ApplyMemoryHits(1000, new[] { "select * from logins", "encrypted_key" });
        Assert.Equal(0, sim.Score(1000));
    }
}
