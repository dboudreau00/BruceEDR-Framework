using BruceEDR.Detection.Sigma;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>The Sigma section of docs/DETECTION_LAB.md states the tables the code uses, and FIRST_RULE.md points at it.</summary>
public class SigmaDocsTests
{
    private static string LabDoc() => File.ReadAllText(TeachingFixtures.RepoFile("docs", "DETECTION_LAB.md"));

    [Fact]
    public void The_guide_states_the_level_table_the_code_uses()
    {
        string doc = LabDoc();
        foreach (var (level, score) in SigmaLevels.Table)
            Assert.Contains($"| {level} | {level} | {score} |", doc);
    }

    [Fact]
    public void The_guide_lists_every_category_and_every_field_the_code_translates()
    {
        string doc = LabDoc();
        foreach (var category in SigmaTaxonomy.Categories)
        {
            Assert.Contains($"| {category.Name} | {category.Kind} |", doc);
            foreach (var field in category.Fields)
                Assert.Contains($"| {field.SigmaField} |", doc);
        }
        foreach (string modifier in new[] { "contains", "startswith", "endswith", "all", "re", "cidr", "windash", "exists", "cased" })
            Assert.Contains(modifier, doc);
        Assert.DoesNotContain('\u2013', doc);
        Assert.DoesNotContain('\u2014', doc);
        Assert.Contains("DETECTION_LAB.md#sigma-rules", File.ReadAllText(TeachingFixtures.RepoFile("docs", "FIRST_RULE.md")));
        Assert.Contains("## Sigma rules", doc);
    }
}
