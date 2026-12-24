using System.Text.RegularExpressions;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>Sentences in the guides that were false: each is pinned to what the product does.</summary>
public sealed class GuideFactsTests
{
    private static string Doc(string path) => Regex.Replace(DocsExampleTests.Read(path), @"\s+", " ");

    [Fact]
    public void The_guides_count_the_projects_and_name_what_the_installer_selects()
    {
        int projects = Regex.Matches(DocsExampleTests.Read("BruceEDR.sln"), @"^Project\(", RegexOptions.Multiline).Count;
        Assert.Contains($"Build: {projects} succeeded", Doc("GETTING_STARTED.md"));
        Assert.DoesNotContain("defaults to Core on new PCs", Doc("README.md"));
    }

    [Theory]
    [InlineData("README.md", "does nothing for those")]
    [InlineData("docs/AV_COEXISTENCE.md", "copy of the suspicious file")]
    [InlineData("docs/SCOUT.md", "under the desktop app")]
    [InlineData("GETTING_STARTED.md", "four checks")]
    public void A_sentence_that_was_false_stays_gone(string file, string sentence)
        => Assert.DoesNotContain(sentence, Doc(file));

    [Theory]
    [InlineData("GETTING_STARTED.md", "in monitor mode, the default, it is only reported")]
    [InlineData("README.md", "it is only reported as *would contain*")]
    [InlineData("docs/AV_COEXISTENCE.md", "service account")]
    [InlineData("docs/INTEGRATIONS.md", "service account")]
    [InlineData("docs/GLOSSARY.md", "service account")]
    public void A_condition_the_reader_needs_is_said(string file, string words)
        => Assert.Contains(words, Doc(file));

    [Fact]
    public void The_way_out_of_a_lockdown_stops_the_engine_before_the_cleanup()
    {
        string scout = Doc("docs/SCOUT.md");
        int stop = scout.IndexOf("BruceEDRWatchdog", StringComparison.Ordinal);
        Assert.InRange(stop, 0, scout.IndexOf("BruceEDR.exe --cleanup` (it removes the isolation", StringComparison.Ordinal));
    }
}
