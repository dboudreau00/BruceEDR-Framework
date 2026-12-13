using BruceEDR.Detection.Sigma;
using BruceEDR.Gui.ViewModels;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// The set-up page's rule summary counts the Sigma rules beside the packs (gui/.../ViewModels/Learn/RuleSummary.cs), read the
/// way the agent reads them: a file a standard user can change is refused, and the line turns into a caution.
/// </summary>
public sealed class GuiSetupSigmaTests
{
    private static string Gui(params string[] parts)
        => File.ReadAllText(TeachingFixtures.RepoFile(new[] { "gui", "BruceEDR.Gui" }.Concat(parts).ToArray()));

    [Fact]
    public void The_setup_summary_counts_sigma_rules_and_a_refused_file_is_a_caution()
    {
        var one = SigmaLoader.Parse(File.ReadAllText(TeachingFixtures.RepoFile("rules", "sigma", "bruce-example-event-log-cleared.yml")), "a.yml");
        Assert.Equal((" Sigma rules: 1 loaded, 0 left out because BruceEDR cannot match them exactly.", false), RuleSummary.Sigma(one, @"C:\x\rules\sigma", false));

        var refused = one with { Untrusted = new[] { new SigmaFileProblem("mine.yml", "BUILTIN\\Users can change it") } };
        var (text, caution) = RuleSummary.Sigma(refused, @"C:\x\rules\sigma", false);
        Assert.True(caution);
        Assert.Contains("1 file refused because a standard user can change it", text);
        Assert.Contains("The Detection lab page lists each one and why.", text);

        Assert.Equal((" Sigma rules are turned off (detection.sigmaRulesPath is empty).", false), RuleSummary.Sigma(null, "", true));
        Assert.Equal((@" No Sigma rules folder at C:\x\rules\sigma, so no Sigma rule runs.", false), RuleSummary.Sigma(null, @"C:\x\rules\sigma", false));
        Assert.Equal((" The Sigma rules folder holds no rule.", false), RuleSummary.Sigma(SigmaLoadResult.Empty, "f", false));
    }

    [Fact]
    public void The_setup_page_reads_the_sigma_folder_as_the_agent_does_and_adds_it_to_the_coverage_rules()
    {
        string setup = Gui("ViewModels", "SetupViewModel.cs");
        Assert.Contains("SigmaLoader.LoadDirectory(sigmaDir, BruceEDR.Driver.KernelPolicy.WriteRisk)", setup);
        Assert.Contains("RuleSummary.Sigma(sigma, sigmaDir, sigmaOff)", setup);
        Assert.Contains("RulesSummary += sigmaText;", setup);
        Assert.Contains("if (sigmaCaution) RulesMissing = true;", setup);
        Assert.Contains("SigmaLoader.Merge(Rules ?? RuleSet.Empty, sigma)", setup);

        string summary = Gui("ViewModels", "Learn", "RuleSummary.cs");
        Assert.DoesNotContain(((char)0x2014).ToString(), summary);
        foreach (var forbidden in new[] { "File.", "Directory.", "Registry" })
            Assert.DoesNotContain(forbidden, summary);
    }
}
