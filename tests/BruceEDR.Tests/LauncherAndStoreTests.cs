using BruceEDR.Core;
using BruceEDR.Security;
using Xunit;
using static BruceEDR.Tests.FirstInstallScoreTests;

namespace BruceEDR.Tests;

/// <summary>
/// The owner's decisions D1 and D2 for 3.11. D1: a signed launcher (not a script host) opening a program it started is
/// its own business when that program is not a Windows program, not a host and not a Windows component (Steam and its
/// games); hollowing a Windows process or a host still scores. D2: a signed, installed program (not a script host) that
/// reads credential stores (a backup agent, a scanner not on the vendor list) is counted once for it per process, so it
/// can warn and cannot reach contain on that alone; a stealer is unchanged. Pids and paths are invented.
/// </summary>
public sealed class LauncherAndStoreTests
{
    private const uint FullAccess = 0x001F_0FFF;
    private const string Steam = @"C:\Program Files (x86)\Steam\steam.exe";
    private const string GameA = @"C:\Program Files (x86)\Steam\steamapps\common\GameA\GameA.exe";
    private const string Notepad = @"C:\Windows\System32\notepad.exe";
    private const string Cmd = @"C:\Windows\System32\cmd.exe";
    private const string RegAsm = @"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\RegAsm.exe";
    private const string PackagedNotepad = @"C:\Program Files\WindowsApps\Microsoft.WindowsNotepad_11.2410.21.0_x64__8wekyb3d8bbwe\Notepad\Notepad.exe";
    private const string Ps = @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";

    private static int Injection(Sim sim, int pid)
        => sim.Engine.SnapshotOne(pid)?.ReasonLog.Where(r => r.RuleId == "builtin-cross-process-access").Sum(r => r.Points) ?? 0;

    private static Sim WithSteam()
    {
        var sim = new Sim(Neutral);
        sim.Start(1000, 900, "steam.exe", Steam, SignedUser("Valve Corp.", Steam), "steam.exe -silent");
        return sim;
    }

    // ------------------------------------------------------------------ D1 launchers (E13)

    [Fact]
    public void A_signed_launcher_opening_the_games_it_started_is_not_injection()
    {
        var sim = WithSteam();
        string gameB = @"D:\SteamLibrary\steamapps\common\GameB\GameB.exe";
        sim.Start(1100, 1000, "GameA.exe", GameA, Unsigned(false, GameA));
        sim.Start(1200, 1000, "GameB.exe", gameB, Unsigned(false, gameB));
        sim.Open(1000, 1100, FullAccess);
        sim.Open(1000, 1200, FullAccess);
        Assert.Equal(0, Injection(sim, 1000));                             // was 50
    }

    [Theory]
    [InlineData("notepad.exe", Notepad)]
    [InlineData("cmd.exe", Cmd)]
    [InlineData("RegAsm.exe", RegAsm)]
    [InlineData("Notepad.exe", PackagedNotepad)]
    public void A_signed_launcher_writing_into_a_windows_program_or_a_host_it_started_is_still_injection(string name, string image)
    {
        var sim = WithSteam();
        sim.Start(1100, 1000, name, image, SignedAdmin("Microsoft Windows", image));
        sim.Open(1000, 1100, FullAccess);
        Assert.Equal(25, Injection(sim, 1000));
    }

    [Fact]
    public void An_unsigned_launcher_or_a_script_host_gets_no_launcher_excuse()
    {
        string launcher = @"C:\Users\alex\AppData\Local\Launcher\launcher.exe";
        var unsigned = new Sim(Neutral);
        unsigned.Start(1000, 900, "launcher.exe", launcher, Unsigned(false, launcher));
        unsigned.Start(1100, 1000, "GameA.exe", GameA, Unsigned(false, GameA));
        unsigned.Open(1000, 1100, FullAccess);
        Assert.Equal(25, Injection(unsigned, 1000));

        var host = new Sim(Neutral);
        host.Start(1000, 900, "powershell.exe", Ps, SignedAdmin("Microsoft Windows", Ps), "powershell.exe -File run.ps1", trusted: true);
        host.Start(1100, 1000, "GameA.exe", GameA, Unsigned(false, GameA));
        host.Open(1000, 1100, FullAccess);
        Assert.Equal(25, Injection(host, 1000));
    }

    [Fact]
    public void A_signed_launcher_opening_a_program_it_did_not_start_is_still_injection()
    {
        var sim = WithSteam();
        sim.Start(1100, 900, "GameA.exe", GameA, Unsigned(false, GameA));   // started by Explorer, not by Steam
        sim.Open(1000, 1100, FullAccess);
        Assert.Equal(25, Injection(sim, 1000));

        // Nor one that holds a pid Steam's child had before Steam started (a recycled pid).
        var early = new Sim(Neutral);
        early.Start(1100, 1000, "GameA.exe", GameA, Unsigned(false, GameA));
        early.Start(1000, 900, "steam.exe", Steam, SignedUser("Valve Corp.", Steam), "steam.exe -silent");
        early.Open(1000, 1100, FullAccess);
        Assert.Equal(25, Injection(early, 1000));
    }
}
