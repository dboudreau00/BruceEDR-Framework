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
