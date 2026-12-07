using System.Text.RegularExpressions;
using BruceEDR.Security;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// The publishers the first-start scan ticks on the set-up screen. In 3.4.6 they lived only in the text box: a replay,
/// Stop monitoring or reopening set-up re-read the config and they were gone, and the scan never proposed them again.
/// </summary>
public sealed class PublisherProposalTests
{
    private static readonly string Shipped = string.Join(Environment.NewLine, "Microsoft Windows", "Microsoft Corporation");
    private static readonly string[] Verified = { "Microsoft Corporation", "Google LLC", "Valve Corp.", "Mozilla Corporation" };

    [Fact]
    public void A_replay_or_stop_that_reloads_the_config_keeps_the_scans_publishers_on_screen_unsaved()
    {
        var proposal = new PublisherProposal();
        proposal.Propose(Verified, Shipped);
        string box = proposal.ApplyTo(Shipped);
        Assert.Equal(new[] { "Microsoft Windows", "Microsoft Corporation", "Google LLC", "Valve Corp.", "Mozilla Corporation" },
                     box.Split(Environment.NewLine));

        // The replay ends: the screen reads the config again, which never had them.
        Assert.Equal(box, proposal.ApplyTo(Shipped));
        Assert.Equal(new[] { "Google LLC", "Valve Corp.", "Mozilla Corporation" }, proposal.Pending);
    }

    [Fact]
    public void A_publisher_the_user_took_out_is_not_put_back()
    {
        var proposal = new PublisherProposal();
        proposal.Propose(Verified, Shipped);
        string box = proposal.ApplyTo(Shipped);
        proposal.UserEdited(box.Replace(Environment.NewLine + "Valve Corp.", ""));
        Assert.DoesNotContain("Valve Corp.", proposal.ApplyTo(Shipped));
        Assert.Contains("Google LLC", proposal.ApplyTo(Shipped));
    }

    [Fact]
    public void Saving_them_ends_the_proposal_and_saving_without_them_does_not()
    {
        var proposal = new PublisherProposal();
        proposal.Propose(Verified, Shipped);

        // Start pressed before the scan came back: what was saved did not include them.
        Assert.False(proposal.Saved(new[] { "Microsoft Windows", "Microsoft Corporation" }));
        Assert.Equal(3, proposal.Pending.Count);

        Assert.True(proposal.Saved(proposal.ApplyTo(Shipped).Split(Environment.NewLine)));
        Assert.True(proposal.IsEmpty);
        Assert.Equal(Shipped, proposal.ApplyTo(Shipped));
    }

    [Fact]
    public void The_set_up_screen_puts_the_proposal_back_on_every_reload_and_ends_the_first_start_only_on_save()
    {
        string? gui = null;
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        for (int i = 0; i < 10 && dir is not null && gui is null; i++, dir = dir.Parent)
        {
            var probe = Path.Combine(dir.FullName, "gui", "BruceEDR.Gui", "ViewModels", "SetupViewModel.cs");
            if (File.Exists(probe)) gui = probe;
        }
        if (gui is null) return;   // a published layout without sources
        string source = File.ReadAllText(gui);

        string load = Regex.Match(source, @"public void Load\(\)(.|\n)*?\n    }").Value;
        Assert.Contains("_proposal.ApplyTo(Publishers)", load);
        string scan = Regex.Match(source, @"internal void ApplyScanResult\((.|\n)*?\n    }").Value;
        Assert.DoesNotContain("BaselineInitialized = true", scan);
        string save = Regex.Match(source, @"public bool Save\(\)(.|\n)*?\n    }").Value;
        Assert.Contains("_proposal.Saved(", save);
    }
}
