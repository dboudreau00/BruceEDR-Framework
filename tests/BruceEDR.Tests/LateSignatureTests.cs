using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Security;
using Xunit;
using static BruceEDR.Tests.FirstInstallScoreTests;

namespace BruceEDR.Tests;

/// <summary>
/// A program whose signature takes longer to read than the detection thread waits. At a sign-in Discord (234 MB, a cold disk) was scored for
/// opening its own token and cookie stores, 115 points, and in enforce mode it would have been frozen.
/// </summary>
public class LateSignatureTests
{
    private const int P = 7264;
    private const string Local = @"C:\Users\alex\AppData\Local\", Roaming = @"C:\Users\alex\AppData\Roaming\";
    private const string Discord = Local + @"Discord\app-1.0.9271\Discord.exe";
    private const string Chrome = Local + @"Google\Chrome\User Data\";

    private static ImageStanding Reading(string image) => new(false, "", false, false, image, true) { Pending = true };

    /// <summary>The program as the kernel reports it, with its signature still being read.</summary>
    private static Sim Started(string image, Prof? profile = null)
    {
        var s = new Sim(profile ?? Neutral);
        s.StartLive(P, 5380, Path.GetFileName(image), image, Reading(image), $"\"{image}\" --start-inactive");
        return s;
    }

    /// <summary>What the lab recorded, in its order.</summary>
    private static Sim OpensItsOwnStores(Sim s)
    {
        s.File(P, Roaming + @"discord\Local State");
        s.File(P, Roaming + @"discord\Local Storage\leveldb__tmp_for_rebuild");
        s.File(P, Roaming + @"discord\Cookies-journal");
        return s;
    }

    /// <summary>The engine asks again for a signature it did not get after one second of real time.</summary>
    private static void SignatureArrives(Sim s, ImageStanding standing)
    {
        s.Standings[P] = standing;
        Thread.Sleep(1_100);
        SomethingElseHappens(s);
    }

    private static void SomethingElseHappens(Sim s) => s.Net(4321, "192.0.2.10");

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void The_genuine_program_is_not_scored_for_its_own_stores_while_its_signature_is_read(bool aggressive)
    {
        var s = OpensItsOwnStores(Started(Discord, aggressive ? Aggressive : Neutral));
        Assert.Equal(0, s.Score(P));
        SignatureArrives(s, new ImageStanding(true, "Discord Inc.", false, false, Discord));
        OpensItsOwnStores(s);
        Assert.Equal(0, s.Score(P));
        Assert.Empty(s.Verdicts);
    }

    [Theory]
    [InlineData(false, "")]
    [InlineData(true, "Somebody Else Ltd")]             // Discord's stores belong to Discord's signature only
    public void Another_program_in_that_folder_is_scored_in_full_as_soon_as_the_signature_is_known(bool signed, string publisher)
    {
        var s = OpensItsOwnStores(Started(Discord));
        SignatureArrives(s, new ImageStanding(signed, publisher, false, false, Discord));
        AssertContained(s);
    }

    [Fact]
    public void A_signature_that_never_comes_buys_the_wait_and_no_more()
    {
        var s = OpensItsOwnStores(Started(Discord));
        s.Tick(DetectionEngine.SignatureWait.TotalSeconds - 5);
        SomethingElseHappens(s);
        Assert.Equal(0, s.Score(P));
        s.Tick(6);
        SomethingElseHappens(s);
        AssertContained(s);
        int score = s.Score(P);
        s.File(P, Roaming + @"discord\Login Data");
        Assert.True(s.Score(P) > score, "a second wait was given");
    }

    [Fact]
    public void A_program_that_ends_before_its_signature_is_read_is_scored_in_full()
    {
        var s = OpensItsOwnStores(Started(Discord));
        s.Stop(P);
        SomethingElseHappens(s);
        Assert.Contains(s.Verdicts, v => v.Snapshot.Pid == P && v.Snapshot.Score >= Neutral.Quarantine);
    }

    [Fact]
    public void Another_programs_store_and_a_program_that_owns_none_are_scored_at_once()
    {
        var thief = Started(Discord);
        thief.File(P, Chrome + @"Default\Login Data");
        Assert.True(thief.Score(P) >= 35, "a browser's passwords waited");

        var dropped = OpensItsOwnStores(Started(@"C:\Users\alex\AppData\Local\Temp\update.exe"));
        AssertContained(dropped);

        // Beside a read that waits, too.
        var both = OpensItsOwnStores(Started(Discord));
        both.File(P, Chrome + @"Default\Login Data");
        Assert.True(both.Score(P) >= 35, "a browser's passwords waited beside its own stores");
    }

    [Theory]
    [InlineData(Local + @"Google\Chrome\x.exe", Chrome + @"Default\Login Data", false)]
    [InlineData(Local + @"Google\Chrome\x.exe", Chrome + @"Default\Login Data", true)]
    [InlineData(Discord, Roaming + @"discord\Local State", false)]
    [InlineData(Discord, Roaming + @"discord\Local State", true)]
    public void An_archive_ends_the_wait_so_that_collecting_staging_and_sending_are_still_joined(string image, string store, bool archiveFirst)
    {
        int Total(ImageStanding standing)
        {
            var s = new Sim(Neutral);
            s.StartLive(P, 5380, Path.GetFileName(image), image, standing, $"\"{image}\"");
            if (archiveFirst) s.File(P, Local + @"Temp\out.zip", "create");      // as a zip library does: opened first, filled later
            s.File(P, store);
            s.Tick(2);
            if (!archiveFirst) s.File(P, Local + @"Temp\out.zip", "create");
            s.Net(P, "93.184.216.34");
            Assert.Contains(s.Verdicts, v => v.Snapshot.Pid == P && v.Verdict == Verdict.Quarantine);
            return s.Score(P);
        }
        Assert.Equal(Total(new ImageStanding(false, "", false, false, image)), Total(Reading(image)));
    }

    [Fact]
    public void Many_harmless_files_do_not_push_the_others_out()
    {
        var s = Started(Discord);
        for (int i = 0; i < ThreatProfile.MaxWaitingReads; i++)
        {
            s.File(P, Roaming + $@"discord\Local Storage\leveldb\{i:000000}.log");
            s.Tick(-0.195);                                         // all within the wait
        }
        Assert.Equal(0, s.Score(P));
        s.File(P, Roaming + @"discord\Local State");               // no room: scored now
        Assert.Equal(35, s.Score(P));
        s.File(P, Roaming + @"discord\Local Storage\leveldb\000001.log");
        s.Tick(DetectionEngine.SignatureWait.TotalSeconds + 1);
        SomethingElseHappens(s);
        Assert.True(s.Score(P) >= 75, $"score {s.Score(P)}");
    }

    [Fact]
    public void A_program_that_is_suspicious_already_gets_no_wait()
    {
        var s = Started(Discord);
        s.File(P, Roaming + @"discord\Local State");
        s.File(P, Chrome + @"Default\Login Data");
        s.File(P, Chrome + "Local State");
        SomethingElseHappens(s);
        AssertContained(s);
    }

    [Fact]
    public void A_waiting_program_is_not_forgotten_by_the_clean_up_of_quiet_ones()
    {
        var s = Started(Discord);
        s.Tick(575);
        SomethingElseHappens(s);
        s.Tick(35);
        OpensItsOwnStores(s);
        s.Tick(15);
        SomethingElseHappens(s);                                    // the minute clean-up: no points for over ten minutes
        SignatureArrives(s, new ImageStanding(true, "Discord Inc.", false, false, Discord));
        Assert.Equal(0, s.Score(P));
        Assert.Empty(s.Verdicts);
        Assert.NotNull(s.Engine.SnapshotOne(P));
    }

    [Fact]
    public void A_read_that_was_kept_back_does_not_make_a_later_one_look_old()
    {
        var s = Started(Discord);
        s.File(P, Roaming + @"discord\Local State");
        s.Tick(18);
        s.File(P, Chrome + @"Default\Login Data");                   // scored at once
        s.Tick(8);
        SomethingElseHappens(s);                                    // the wait is over
        s.Tick(6);
        s.File(P, Local + @"Temp\out.zip", "create");
        Assert.Contains(s.Engine.SnapshotOne(P)!.ReasonLog, r => r.RuleId == "builtin-collect-then-stage");
    }

    [Theory]
    [InlineData(Discord, Roaming + @"discord\Cookies", true)]
    [InlineData(Local + @"Google\Chrome\Application\chrome.exe", Chrome + @"Default\Login Data", true)]
    [InlineData(Discord, Chrome + @"Default\Login Data", false)]
    [InlineData(@"C:\Users\alex\Downloads\Discord.exe", Chrome + "Local State", false)]
    [InlineData(@"C:\Users\alex\AppData\Local\Temp\x.exe", Roaming + @"discord\Cookies", false)]
    [InlineData(@"C:\Windows\System32\cmd.exe", Roaming + @"discord\Cookies", false)]
    [InlineData("", Roaming + @"discord\Cookies", false)]
    [InlineData(Discord, "", false)]
    public void Only_a_store_the_program_would_own_is_worth_the_wait(string image, string file, bool worth)
        => Assert.Equal(worth, OwnStores.WouldBeImageOwn(image, file));

    private static void AssertContained(Sim s)
    {
        Assert.True(s.Score(P) >= Neutral.Quarantine, $"score {s.Score(P)}");
        Assert.Contains(s.Verdicts, v => v.Snapshot.Pid == P && v.Verdict == Verdict.Quarantine);
    }
}
