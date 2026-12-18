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

    // ------------------------------------------------------------------ 3.11: nothing is trusted without being seen

    [Fact]
    public void Proposed_publishers_are_not_saved_until_they_were_seen_and_stay_proposed()
    {
        var proposal = new PublisherProposal();
        proposal.Propose(Verified, Shipped);
        string box = proposal.ApplyTo(Shipped);

        // Start pressed without a look at them: the box is saved without the proposals, which stay proposed.
        Assert.Equal(new[] { "Microsoft Windows", "Microsoft Corporation" }, proposal.ToSave(box));
        Assert.False(proposal.Saved(proposal.ToSave(box)));
        Assert.Equal(new[] { "Google LLC", "Valve Corp.", "Mozilla Corporation" }, proposal.Pending);

        // Seen (the review page, or the tick): the next save writes them and the proposal is done.
        proposal.Accept();
        Assert.Equal(box.Split(Environment.NewLine), proposal.ToSave(box));
        Assert.True(proposal.Saved(proposal.ToSave(box)));
        Assert.True(proposal.IsEmpty);
    }

    [Fact]
    public void Taking_the_tick_back_leaves_them_out_again_and_new_names_need_a_new_look()
    {
        var proposal = new PublisherProposal();
        proposal.Propose(Verified, Shipped);
        proposal.Accept();
        proposal.Accept(false);
        Assert.DoesNotContain("Google LLC", proposal.ToSave(proposal.ApplyTo(Shipped)));

        proposal.Accept();
        proposal.Propose(new[] { "Discord Inc." }, proposal.ApplyTo(Shipped));   // Set up again found another vendor
        Assert.False(proposal.Accepted);
        Assert.DoesNotContain("Discord Inc.", proposal.ToSave(proposal.ApplyTo(Shipped)));
    }

    [Fact]
    public void The_set_up_page_names_who_is_trusted_and_who_was_found()
    {
        var proposal = new PublisherProposal();
        Assert.Equal("Trusted: Microsoft Windows and Microsoft Corporation.", proposal.Describe(Shipped));
        Assert.Equal("No publisher is trusted yet: every program is scored in full.", proposal.Describe(""));

        proposal.Propose(Verified.Concat(new[] { "Discord Inc.", "Valve Corp.", "Zoom Video Communications, Inc." }), Shipped);
        string box = proposal.ApplyTo(Shipped);
        Assert.Equal("Trusted: Microsoft Windows and Microsoft Corporation. Found on this PC and not trusted yet: Google LLC, Valve Corp., " +
                     "Mozilla Corporation and 2 more. Tick the box, or review them, to trust them.", proposal.Describe(box));

        proposal.Accept();
        Assert.Equal("Trusted when you start: Microsoft Windows, Microsoft Corporation, Google LLC and 4 more.", proposal.Describe(box));
    }

    [Fact]
    public void The_set_up_page_saves_only_what_was_seen_and_the_review_page_counts_as_seen()
    {
        string Read(params string[] parts) => File.ReadAllText(TeachingFixtures.RepoFile(new[] { "gui", "BruceEDR.Gui" }.Concat(parts).ToArray()));
        string vm = Read("ViewModels", "SetupViewModel.cs");
        string save = Regex.Match(vm, @"public bool Save\(\)(.|\n)*?\n    }").Value;
        Assert.Contains("onDisk.Allowlist.Publishers = _proposal.ToSave(Publishers);", save);
        Assert.Contains("|| !_proposal.ToSave(Publishers).SequenceEqual(SplitLines(_loadedPublishers))", vm);
        Assert.Contains("vm.Setup.MarkPublishersSeen();", Read("Views", "SetupView.xaml.cs"));

        string xaml = Read("Views", "SetupView.xaml");
        Assert.Contains("Text=\"{Binding Setup.PublisherSummary}\"", xaml);
        Assert.Contains("IsChecked=\"{Binding Setup.TrustProposedPublishers, Mode=TwoWay}\"", xaml);
        Assert.Contains("AutomationProperties.Name=\"{Binding Setup.TrustProposedLabel}\"", xaml);
    }
}
