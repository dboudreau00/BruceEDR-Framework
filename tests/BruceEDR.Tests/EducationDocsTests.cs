using BruceEDR.Education;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>docs/EDUCATION.md publishes the rubric and the incidents; it must say what the code does.</summary>
public class EducationDocsTests
{
    private static string Doc() => File.ReadAllText(TeachingFixtures.RepoFile("docs", "EDUCATION.md"));

    [Fact]
    public void The_page_prints_the_rubric_and_the_bands_the_code_grades_with()
    {
        string doc = Doc();
        foreach (var p in GradeRubric.Parts) Assert.Contains($"| {p.Name} | {p.Points} | {p.HowScored} |", doc);
        foreach (var b in GradeRubric.Bands) Assert.Contains($"| {b.Letter} | {b.MinPercent}% | {b.Meaning} |", doc);
    }

    [Fact]
    public void The_page_lists_every_incident_by_its_title_and_every_option_the_command_takes()
    {
        string doc = Doc();
        var incidents = ExerciseCatalog.LoadDirectory(TeachingFixtures.RepoFile("Replay", "scenarios", "education"), out _);
        var starter = ExerciseCatalog.StarterSet(incidents);
        Assert.Equal(10, starter.Count);   // the starter set the page documents; incidents added later are documented with their module
        foreach (var i in starter) Assert.Contains($"| {i.Number} | {i.Info.Title} | {i.Info.Difficulty.ToString().ToLowerInvariant()} |", doc);
        foreach (var o in new[] { "--exercise", "--speed", "--learner", "--out", "--verify-certificate", "model-answer" }) Assert.Contains(o, doc);
        foreach (var a in Enum.GetNames<ContainmentAction>()) Assert.Contains(a, doc);
    }

    [Fact]
    public void The_page_is_honest_about_the_machine_id_and_the_verification_code()
    {
        string doc = Doc();
        Assert.Contains("There is no name field", doc);
        Assert.Contains("cannot be turned back into the MachineGuid", doc);
        Assert.Contains("cannot stop a determined forger", doc);
        Assert.Contains("simulated measurements in a lab", doc);
        Assert.DoesNotContain('\u2014', doc);
        Assert.DoesNotContain('\u2013', doc);
    }
}
