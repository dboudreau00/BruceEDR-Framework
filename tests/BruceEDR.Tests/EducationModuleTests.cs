using BruceEDR.Education;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>The four modules: Beginner, Intermediate, Advanced, Mastery. A module is an incident's difficulty.</summary>
public class EducationModuleTests
{
    private static IReadOnlyList<ExerciseIncident> WithDifficulties(params string[] difficulties)
    {
        var list = new List<ExerciseIncident>();
        for (int n = 0; n < difficulties.Length; n++)
        {
            var lines = EducationExerciseTests.AttackLines
                .Select(l => l.Replace("\"difficulty\":\"beginner\"", $"\"difficulty\":\"{difficulties[n]}\"").Replace("\"order\":1,", $"\"order\":{n + 1},"))
                .ToArray();
            var incident = ExerciseCatalog.Parse(lines, $"t-{n + 1}.jsonl", out var problems);
            Assert.Empty(problems);
            list.Add(incident!);
        }
        return list;
    }

    [Fact]
    public void There_are_four_modules_in_the_order_a_learner_meets_them()
    {
        Assert.Equal(new[] { "beginner", "intermediate", "advanced", "mastery" }, Modules.All.Select(m => m.Id));
        Assert.Equal(new[] { "Beginner", "Intermediate", "Advanced", "Mastery" }, Modules.All.Select(m => m.Name));
        Assert.Equal(Enum.GetValues<Difficulty>(), Modules.All.Select(m => m.Level));
        Assert.Equal("BruceEDR Beginner module", Modules.Of(Difficulty.Beginner).SetName);
        Assert.Equal("BruceEDR Mastery module", Modules.Of(Difficulty.Mastery).SetName);
        Assert.Equal("beginner, intermediate, advanced or mastery", Modules.IdList);
    }

    [Fact]
    public void Every_module_says_in_one_sentence_who_it_is_for_in_plain_words()
    {
        foreach (var m in Modules.All)
        {
            Assert.EndsWith(".", m.Audience);
            Assert.True(m.Audience.Length is > 30 and < 200, m.Id);
            Assert.DoesNotContain('\u2014', m.Audience);
            Assert.DoesNotContain('\u2013', m.Audience);
            Assert.DoesNotContain(". ", m.Audience);
        }
    }

    [Theory]
    [InlineData("beginner", "Beginner")]
    [InlineData(" MASTERY ", "Mastery")]
    [InlineData("Advanced", "Advanced")]
    public void A_module_is_found_by_id_or_name_in_any_case(string text, string name)
    {
        Assert.True(Modules.TryParse(text, out var m));
        Assert.Equal(name, m.Name);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("expert")]
    [InlineData("0")]
    [InlineData("3")]
    public void An_unknown_module_name_or_a_number_is_not_a_module(string text)
        => Assert.False(Modules.TryParse(text, out _));

    [Fact]
    public void The_difficulty_mastery_is_read_and_a_number_is_still_refused()
    {
        var ok = EducationExerciseTests.AttackLines.Select(l => l.Replace("\"difficulty\":\"beginner\"", "\"difficulty\":\"Mastery\"")).ToArray();
        var incident = ExerciseCatalog.Parse(ok, "m.jsonl", out var problems);
        Assert.Empty(problems);
        Assert.Equal(Difficulty.Mastery, incident!.Info.Difficulty);
        Assert.Equal("Mastery", incident.Module.Name);

        // "3" is Mastery's value in the enum: it must still be refused, as the other numbers always were.
        var numeric = EducationExerciseTests.AttackLines.Select(l => l.Replace("\"difficulty\":\"beginner\"", "\"difficulty\":\"3\"")).ToArray();
        Assert.Null(ExerciseCatalog.Parse(numeric, "n.jsonl", out var bad));
        Assert.Contains(bad, p => p.Contains("difficulty must be beginner, intermediate, advanced or mastery"));
    }

    [Fact]
    public void A_module_lists_its_incidents_from_the_catalog_in_incident_number_order()
    {
        var catalog = WithDifficulties("mastery", "beginner", "advanced", "beginner", "mastery");
        Assert.Equal(new[] { 2, 4 }, Modules.NumbersOf(Modules.Of(Difficulty.Beginner), catalog));
        Assert.Equal(new[] { 1, 5 }, Modules.NumbersOf(Modules.Of(Difficulty.Mastery), catalog));
        Assert.Equal(new[] { 3 }, Modules.IncidentsOf(Modules.Of(Difficulty.Advanced), catalog).Select(i => i.Number));
        Assert.Empty(Modules.IncidentsOf(Modules.Of(Difficulty.Intermediate), catalog));
        Assert.Equal(Difficulty.Advanced, catalog[2].Module.Level);
    }

    [Fact]
    public void The_report_names_the_difficulty_of_a_mastery_incident()
    {
        var catalog = WithDifficulties("mastery");
        var s = new ExerciseSession(catalog, null, "x", fullSet: false);
        ExercisePlayer.RunToEnd(s, null);
        string md = ExerciseReportMarkdown.Render(ExerciseReportBuilder.Build(s, new DateOnly(2026, 12, 17), "9.9.9"));
        Assert.Contains("Difficulty: mastery.", md);
    }

    [Fact]
    public void A_module_session_plays_the_modules_incidents_in_order_and_its_report_and_certificate_carry_the_module_name()
    {
        var catalog = WithDifficulties("mastery", "beginner", "advanced", "beginner", "mastery");
        var session = ExerciseSession.ForModule(Modules.Of(Difficulty.Beginner), catalog, null);
        Assert.Equal(new[] { 2, 4 }, session.Incidents.Select(i => i.Number));
        Assert.Equal("BruceEDR Beginner module", session.SetName);
        Assert.True(session.FullSet);
        Assert.Equal("beginner", session.Module!.Id);

        ExercisePlayer.RunToEnd(session, ScriptedLearner.ModelAnswer(session.Incidents));
        var report = ExerciseReportBuilder.Build(session, new DateOnly(2026, 12, 17), "3.10.0");
        Assert.Equal(("BruceEDR Beginner module", "beginner", true), (report.SetName, report.ModuleId, report.FullSet));
        Assert.Contains("- Module: Beginner", ExerciseReportMarkdown.Render(report));

        var cert = Certificate.From(report, new MachineIdentity("0123-4567-89AB-CDEF", false));
        Assert.Equal(("BruceEDR Beginner module", 2), (cert.SetName, cert.Incidents));
        var (check, _, read) = CertificatePdf.Verify(CertificatePdf.Write(cert));
        Assert.Equal(CertificateCheck.Valid, check);
        Assert.Equal("BruceEDR Beginner module", read!.SetName);
    }

    [Fact]
    public void A_module_without_incidents_or_a_catalog_without_a_starter_set_is_refused_not_played_empty()
    {
        var catalog = WithDifficulties("beginner");
        Assert.Throws<ArgumentException>(() => ExerciseSession.ForModule(Modules.Of(Difficulty.Mastery), catalog, null));
        Assert.Throws<ArgumentException>(() => ExerciseSession.ForStarterSet(Array.Empty<ExerciseIncident>(), null));
        var starter = ExerciseSession.ForStarterSet(WithDifficulties(Enumerable.Repeat("beginner", 12).ToArray()), null);
        Assert.Equal(("BruceEDR starter set", 10, true), (starter.SetName, starter.Incidents.Count, starter.FullSet));
        Assert.Null(starter.Module);
    }

    [Fact]
    public void The_starter_set_is_the_incidents_numbered_one_to_ten_whatever_else_the_catalog_holds()
    {
        var catalog = WithDifficulties(Enumerable.Repeat("beginner", 12).ToArray());
        Assert.Equal(Enumerable.Range(1, 10), ExerciseCatalog.StarterSet(catalog).Select(i => i.Number));
        Assert.Empty(ExerciseCatalog.StarterSet(Array.Empty<ExerciseIncident>()));
    }
}
