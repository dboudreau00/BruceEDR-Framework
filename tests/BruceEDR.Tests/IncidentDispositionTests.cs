using BruceEDR.Assistant;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// "Mark reviewed (false positive)" tags the incident in the incident library (Assistant/Triage.cs, TriageServices.cs). The tag is kept
/// on disk, and a tagged incident is the first to go when the library is over its cap, so a program that keeps misfiring cannot push
/// real incidents out. The store lives in a temporary folder.
/// </summary>
public sealed class IncidentDispositionTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "bruce-disposition-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        try { Directory.Delete(_root, recursive: true); } catch { }
    }

    private static IncidentCase Case(string key, DateTime updated, string disposition = "") => new()
    {
        Key = key, IncidentId = "BR-" + key, ProcessName = "app.exe", ImagePath = @"C:\Users\alex\AppData\Local\Vendor\app.exe",
        FirstSeenUtc = updated, UpdatedUtc = updated, Score = 85, ContainAt = 80, State = "Would contain", Disposition = disposition,
    };

    [Fact]
    public void The_false_positive_tag_is_kept_on_disk()
    {
        var store = new TriageStore(_root);
        var t = new DateTime(2026, 12, 18, 10, 0, 0, DateTimeKind.Utc);
        store.SaveIncident(Case("k1", t, IncidentCase.FalsePositive));
        store.SaveIncident(Case("k2", t));
        var loaded = new TriageStore(_root).LoadIncidents().ToDictionary(c => c.Key);
        Assert.Equal(IncidentCase.FalsePositive, loaded["k1"].Disposition);
        Assert.Equal("", loaded["k2"].Disposition);
    }

    [Fact]
    public void Over_the_cap_reviewed_false_positives_go_before_any_real_incident()
    {
        var store = new TriageStore(_root);
        var t = new DateTime(2026, 12, 18, 10, 0, 0, DateTimeKind.Utc);
        // The oldest five are real incidents; then a program that keeps misfiring fills the library with reviewed repeats.
        for (int i = 0; i < 5; i++)
        {
            store.SaveIncident(Case("real" + i, t.AddMinutes(i)));
            File.SetLastWriteTimeUtc(Path.Combine(_root, "incidents", "real" + i + ".json"), t.AddMinutes(i));
        }
        for (int i = 0; i < TriageStore.MaxIncidents; i++)
            store.SaveIncident(Case("fp" + i, t.AddHours(1).AddMinutes(i), IncidentCase.FalsePositive));

        var kept = store.LoadIncidents();
        Assert.Equal(TriageStore.MaxIncidents, kept.Count);
        for (int i = 0; i < 5; i++) Assert.Contains(kept, c => c.Key == "real" + i);
    }

    [Fact]
    public void An_untagged_incident_is_pruned_by_age_as_before()
    {
        var store = new TriageStore(_root);
        for (int i = 0; i < TriageStore.MaxIncidents + 3; i++) store.SaveIncident(Case("k" + i, DateTime.UtcNow));
        Assert.Equal(TriageStore.MaxIncidents, store.LoadIncidents().Count);
    }
}
