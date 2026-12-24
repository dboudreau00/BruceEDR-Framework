using BruceEDR.Assistant;
using BruceEDR.Gui.ViewModels;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// "Explain in incident triage" matched any stored case with the same pid, so another program's incident opened as the explanation,
/// and with the service as the engine it led nowhere. A case deleted while its run went on was back within two seconds.
/// </summary>
public class GuiTriageCaseTests
{
    private static IncidentCase Case(string key, string incident, string image, params string[] techniques)
        => new() { Key = key, IncidentId = incident, ImagePath = image, Pid = 4242, Techniques = techniques };

    [Fact]
    public void Another_Programs_Case_With_The_Same_Pid_Is_Never_The_Explanation()
    {
        var library = new[] { Case("old-run|4242|1", "BR-1", @"C:\a\other.exe") };

        Assert.Null(CaseLookup.Find(library, c => c, Case("now|4242|2", "BR-2", @"C:\a\tool.exe")));
        // Incident ids can repeat from one run to the next: the program must match as well.
        Assert.Null(CaseLookup.Find(library, c => c, Case("now|4242|2", "BR-1", @"C:\a\tool.exe")));
        Assert.Same(library[0], CaseLookup.Find(library, c => c, Case("now|4242|2", "BR-1", @"C:\A\OTHER.EXE")));
        Assert.Same(library[0], CaseLookup.Find(library, c => c, Case("old-run|4242|1", "", "")));
    }

    [Fact]
    public void A_Deleted_Case_Stays_Deleted_Until_The_Process_Does_Something_New()
    {
        var removed = new RemovedCases();
        removed.Add(Case("run|1", "BR-1", "tool.exe", "T1003"));

        Assert.True(removed.StaysRemoved(Case("run|1", "BR-1", "tool.exe", "T1003")));
        Assert.False(removed.StaysRemoved(Case("run|2", "BR-2", "tool.exe", "T1003")));
        Assert.False(removed.StaysRemoved(Case("run|1", "BR-1", "tool.exe", "T1003", "T1041")));
        Assert.False(removed.StaysRemoved(Case("run|1", "BR-1", "tool.exe", "T1003", "T1041")));   // kept from then on

        removed.Add(Case("run|1", "BR-1", "tool.exe", "T1003"));
        removed.Forget("run|1");
        Assert.False(removed.StaysRemoved(Case("run|1", "BR-1", "tool.exe", "T1003")));
    }

    [Fact]
    public void The_Window_Uses_These_Rules()
    {
        static string Vm(string file) => File.ReadAllText(TeachingFixtures.RepoFile("gui", "BruceEDR.Gui", "ViewModels", file));

        string main = Vm("MainViewModel.cs");
        Assert.Contains("CaseLookup.Find(Triage.Incidents, i => i.Case, wanted)", main);
        Assert.Contains("_serviceFeed?.Book.Snapshots(", main);
        Assert.Contains("() => HasSelection && !FollowsService);", main);
        Assert.DoesNotContain("|| i.Pid == row.Pid", main);
        Assert.Contains("_removed.StaysRemoved(c)", Vm("TriageViewModel.cs"));
        // A generation under way when a case is deleted or the history cleared is cancelled and saves nothing.
        Assert.Contains("foreach (var run in _runs.Values.ToList()) run.Cancel.Cancel();", Vm("TriageViewModel.cs"));
        Assert.Contains("!run.Cancel.IsCancellationRequested && Incidents.Contains(run.Item)", Vm("TriageViewModel.cs"));
        // A Refresh that fails puts the saved answer back under the error instead of an empty page.
        Assert.Contains("var saved = SavedAnswer(run.Item.Key, run.Persona.Id);", Vm("TriageViewModel.cs"));
    }
}
