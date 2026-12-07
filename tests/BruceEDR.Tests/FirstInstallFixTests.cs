using BruceEDR.Core;
using BruceEDR.Security;
using Xunit;
using static BruceEDR.Tests.FirstInstallScoreTests;

namespace BruceEDR.Tests;

/// <summary>
/// The false positives a Windows 11 VM showed on its first day with ordinary software installed, each next to the
/// attack the rule is there for. Sequences are the ones the VM recorded; signatures and install locations are the ones
/// those files had there.
/// </summary>
public sealed class FirstInstallFixTests
{
    private const uint FullAccess = 0x001F_0FFF;
    private const string Discord = @"C:\Users\lab\AppData\Local\Discord\app-1.0.9271\Discord.exe";

    // ===================================================== a program's own helper opening its siblings

    /// <summary>Discord's main process, its crashpad handler and three other helpers, all the same file.</summary>
    private static Sim DiscordLaunch(Prof profile, ImageStanding standing, string image = Discord)
    {
        var sim = new Sim(profile);
        sim.Start(3788, 4664, "Discord.exe", image, standing);
        sim.Start(3248, 3788, "Discord.exe", image, standing, "Discord.exe --type=crashpad-handler");
        sim.Start(7760, 3788, "Discord.exe", image, standing, "Discord.exe --type=utility");
        sim.Start(6288, 3788, "Discord.exe", image, standing, "Discord.exe --type=gpu-process");
        sim.Start(7628, 3788, "Discord.exe", image, standing, "Discord.exe --type=renderer");
        return sim;
    }

    [Theory]
    [InlineData("aggressive")]
    [InlineData("neutral")]
    public void A_signed_crash_handler_opening_the_other_helpers_of_its_own_program_is_not_scored(string profile)
    {
        var sim = DiscordLaunch(profile == "neutral" ? Neutral : Aggressive, SignedUser("Discord Inc.", Discord));
        foreach (int sibling in new[] { 7760, 7628, 6288 }) sim.Open(3248, sibling, FullAccess);
        Assert.Equal(0, sim.Score(3248));               // was 75 in both profiles: 25 per sibling
    }

    [Fact]
    public void The_same_handler_opening_its_parent_or_another_program_is_still_scored()
    {
        var sim = DiscordLaunch(Aggressive, SignedUser("Discord Inc.", Discord));
        sim.Start(5000, 4664, "notepad.exe", @"C:\Windows\System32\notepad.exe", SignedAdmin("Microsoft Windows", @"C:\Windows\System32\notepad.exe"));
        sim.Open(3248, 3788, FullAccess);               // the main process is not a sibling
        sim.Open(3248, 5000, FullAccess);               // nor is another program
        Assert.Equal(50, sim.Score(3248));
    }

    [Fact]
    public void An_unsigned_program_cannot_excuse_itself_by_starting_copies_of_itself()
    {
        const string Tool = @"C:\Users\lab\AppData\Local\Temp\tool.exe";
        var sim = DiscordLaunch(Aggressive, Unsigned(false, Tool), Tool);
        foreach (int sibling in new[] { 7760, 7628, 6288 }) sim.Open(3248, sibling, FullAccess);
        Assert.Equal(75, sim.Score(3248));
    }

    [Fact]
    public void A_sibling_running_a_different_file_is_not_the_programs_own_helper()
    {
        var sim = DiscordLaunch(Aggressive, SignedUser("Discord Inc.", Discord));
        const string Other = @"C:\Users\lab\AppData\Local\Temp\Discord.exe";
        sim.Start(7900, 3788, "Discord.exe", Other, SignedUser("Discord Inc.", Other));
        sim.Open(3248, 7900, FullAccess);
        Assert.Equal(25, sim.Score(3248));
    }
}
