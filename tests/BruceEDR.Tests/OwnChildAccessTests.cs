using BruceEDR.Core;
using BruceEDR.Security;
using Xunit;
using static BruceEDR.Tests.FirstInstallScoreTests;

namespace BruceEDR.Tests;

/// <summary>
/// #85: a program that opens its own child processes with full access scored as injection. A parent opening a child it
/// started, running the same file or a file signed by the same publisher, is how browsers, Electron apps, installers,
/// build tools and test runners manage their helpers. A handle to an unrelated process, to a process that is not its
/// child, to a child of another signer, or to a child that another program has since opened with rights that change it,
/// still scores. No name is exempted: the parent, the child and the signer are judged by the tree and the signatures.
/// </summary>
public sealed class OwnChildAccessTests
{
    private const uint FullAccess = 0x001F_0FFF;
    private const string App = @"C:\Users\lab\AppData\Local\ContosoChat\app-4.2.1\ContosoChat.exe";
    private const string Updater = @"C:\Users\lab\AppData\Local\ContosoChat\Update.exe";
    private const string Discord = @"C:\Users\lab\AppData\Local\Discord\app-1.0.9271\Discord.exe";
    private const string Cmd = @"C:\Windows\System32\cmd.exe";

    private static ImageStanding Contoso(string path) => SignedUser("Contoso Ltd", path);

    /// <summary>A per-user app (signed, in a folder the user can write: not "installed") and its updater, same publisher.</summary>
    private static Sim ChatWithUpdater(Prof profile)
    {
        var sim = new Sim(profile);
        sim.Start(4100, 4664, "ContosoChat.exe", App, Contoso(App));
        sim.Start(4200, 4100, "Update.exe", Updater, Contoso(Updater), "Update.exe --checkForUpdate");
        return sim;
    }

    [Theory]
    [InlineData("aggressive")]
    [InlineData("neutral")]
    public void A_parent_opening_its_own_child_of_another_file_signed_by_the_same_publisher_is_not_injection(string profile)
    {
        var sim = ChatWithUpdater(profile == "neutral" ? Neutral : Aggressive);
        sim.Open(4100, 4200, FullAccess);
        Assert.Equal(0, sim.Score(4100));                 // was 25: "Opened pid 4200 with injection-capable rights"
    }

    [Fact]
    public void A_parent_opening_its_own_children_running_its_own_file_as_the_kernel_names_them_is_not_injection()
    {
        // The kernel's process start names the file only ("Discord.exe"); the full path comes from the image's signature lookup.
        var sim = new Sim(Aggressive);
        var standing = SignedUser("Discord Inc.", Discord);
        sim.Start(6228, 4664, "Discord.exe", "Discord.exe", standing);
        foreach (int child in new[] { 9696, 8936, 7012 }) sim.Start(child, 6228, "Discord.exe", "Discord.exe", standing, "Discord.exe --type=renderer");
        foreach (int child in new[] { 9696, 8936, 7012 }) sim.Open(6228, child, FullAccess);
        Assert.Equal(0, sim.Score(6228));
    }

    [Fact]
    public void A_crash_handler_opening_its_siblings_as_the_kernel_names_them_is_not_injection()
    {
        // The same as FirstInstallFixTests' crash handler, with process starts that carry only the file name, as live ETW
        // gives them. The sibling check compared the tree's paths, which were names, so it never held on a live machine.
        var sim = new Sim(Aggressive);
        var standing = SignedUser("Discord Inc.", Discord);
        sim.Start(3788, 4664, "Discord.exe", "Discord.exe", standing);
        sim.Start(3248, 3788, "Discord.exe", "Discord.exe", standing, "Discord.exe --type=crashpad-handler");
        foreach (int helper in new[] { 7760, 6288, 7628 }) sim.Start(helper, 3788, "Discord.exe", "Discord.exe", standing, "Discord.exe --type=utility");
        foreach (int helper in new[] { 7760, 6288, 7628 }) sim.Open(3248, helper, FullAccess);
        Assert.Equal(0, sim.Score(3248));                 // was 75
    }

    [Fact]
    public void A_child_of_another_signer_is_still_scored()
    {
        // A per-user program writing into a cmd.exe it started is how hollowing starts.
        var sim = new Sim(Aggressive);
        sim.Start(4100, 4664, "ContosoChat.exe", App, Contoso(App));
        sim.Start(4300, 4100, "cmd.exe", Cmd, SignedAdmin("Microsoft Windows", Cmd), "cmd.exe /c ver");
        sim.Open(4100, 4300, FullAccess);
        Assert.Equal(25, sim.Score(4100));
    }

    [Fact]
    public void An_unsigned_parent_and_an_unsigned_child_of_another_file_are_not_the_same_signer()
    {
        const string Dropper = @"C:\Users\lab\AppData\Local\Temp\setup.exe";
        const string Payload = @"C:\Users\lab\AppData\Local\Temp\svc.exe";
        var sim = new Sim(Aggressive);
        sim.Start(5100, 4664, "setup.exe", Dropper, Unsigned(false, Dropper));
        sim.Start(5200, 5100, "svc.exe", Payload, Unsigned(false, Payload));
        sim.Open(5100, 5200, FullAccess);
        Assert.Equal(25, sim.Score(5100));
    }

    [Fact]
    public void A_process_that_is_not_its_child_is_still_scored_even_when_the_publisher_is_the_same()
    {
        var sim = ChatWithUpdater(Aggressive);
        const string Other = @"C:\Users\lab\AppData\Local\ContosoMeet\meet.exe";
        sim.Start(4500, 4664, "meet.exe", Other, Contoso(Other));          // the same publisher, started by Explorer
        sim.Open(4100, 4500, FullAccess);                                  // not its child
        sim.Open(4200, 4100, FullAccess);                                  // the child opening its parent
        Assert.Equal(25, sim.Score(4100));
        Assert.Equal(25, sim.Score(4200));
    }

    [Fact]
    public void A_child_on_a_pid_that_started_before_the_parent_did_is_not_its_child()
    {
        var sim = new Sim(Aggressive);
        sim.Start(4200, 9999, "Update.exe", Updater, Contoso(Updater));    // already running, on a pid ...
        sim.Tick(5);
        sim.Start(4100, 4664, "ContosoChat.exe", App, Contoso(App));       // ... that a later process names as its child
        sim.Feed(new Signal { Kind = SignalKind.ProcessStart, Pid = 4201, ParentPid = 4100, ProcessName = "x.exe", ImagePath = @"C:\x.exe" });
        sim.Open(4100, 4200, FullAccess);
        Assert.Equal(25, sim.Score(4100));
    }

    [Theory]
    [InlineData(false)]   // a child of another file, signed by the same publisher
    [InlineData(true)]    // a child running the parent's own file
    public void A_child_another_program_has_opened_with_rights_that_change_it_is_no_longer_excused(bool sameFile)
    {
        var sim = new Sim(Aggressive);
        sim.Start(4100, 4664, "ContosoChat.exe", App, Contoso(App));
        string childImage = sameFile ? App : Updater;
        sim.Start(4200, 4100, Path.GetFileName(childImage), childImage, Contoso(childImage));
        sim.Open(4100, 4200, FullAccess);
        Assert.Equal(0, sim.Score(4100));                                  // its own child: excused

        const string Injector = @"C:\Users\lab\AppData\Local\Temp\inj.exe";
        sim.Start(6600, 4664, "inj.exe", Injector, Unsigned(false, Injector));
        sim.Open(6600, 4200, 0x0000_002A);                                 // VM_WRITE | VM_OPERATION | CREATE_THREAD
        Assert.Equal(25, sim.Score(6600));

        sim.Tick(6);                                                       // past the monitor's five-second repeat filter
        sim.Open(4100, 4200, FullAccess);                                  // the parent's next handle to it
        Assert.Equal(25, sim.Score(4100));
    }

    [Fact]
    public void A_tool_that_opens_every_process_voids_the_excuse_only_for_the_few_handles_it_is_scored_for()
    {
        // An unsigned monitoring tool opens all five helpers with full rights. It is scored for three (the per-process cap),
        // and only those three are no longer the parent's own business: the parent's handles to the other two stay excused.
        var sim = new Sim(Aggressive);
        var standing = SignedUser("Discord Inc.", Discord);
        sim.Start(6228, 4664, "Discord.exe", Discord, standing);
        int[] helpers = { 9601, 9602, 9603, 9604, 9605 };
        foreach (int h in helpers) sim.Start(h, 6228, "Discord.exe", Discord, standing, "Discord.exe --type=renderer");
        const string Tool = @"C:\Users\lab\Downloads\procmon-lite.exe";
        sim.Start(7300, 4664, "procmon-lite.exe", Tool, Unsigned(false, Tool));
        foreach (int h in helpers) sim.Open(7300, h, FullAccess);
        Assert.Equal(75, sim.Score(7300));

        sim.Open(6228, 9604, FullAccess);
        sim.Open(6228, 9605, FullAccess);
        Assert.Equal(0, sim.Score(6228));
        sim.Open(6228, 9601, FullAccess);
        Assert.Equal(25, sim.Score(6228));
    }
}
