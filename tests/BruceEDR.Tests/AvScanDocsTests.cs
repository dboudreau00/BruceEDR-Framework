using System.Text.Json;
using BruceEDR.Configuration;
using BruceEDR.Response;
using BruceEDR.Security.Scan;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>docs/AV_SCANNING.md teaches by example, so its examples go through the real loaders.</summary>
public sealed class AvScanDocsTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "bruce-avdoc-" + Guid.NewGuid().ToString("N"));

    public AvScanDocsTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch { }
    }

    [Fact]
    public void The_Examples_In_The_Document_Load_Without_A_Finding()
    {
        var fences = DocsExampleTests.Fences("docs/AV_SCANNING.md").Where(f => f.Lang == "json").ToList();
        var section = fences.Single(f => f.Text.Contains("\"integrations\""));
        string path = Path.Combine(_dir, "doc.config.json");
        File.WriteAllText(path, "{" + section.Text + "}");
        var cfg = ConfigLoader.Load(path);
        Assert.DoesNotContain(cfg.Issues, i => i.Message.Contains("integrations"));
        var clam = Assert.Single(cfg.Integrations.Scan.Scanners);
        Assert.True(clam.Enabled);
        Assert.Equal("ClamAV", clam.Name);
        // The example's top-level settings are the defaults the code has, so the page and the code cannot drift apart.
        var defaults = new ScanConfig();
        Assert.Equal(defaults.MaxFileBytes, cfg.Integrations.Scan.MaxFileBytes);
        Assert.Equal(defaults.TimeoutSeconds, cfg.Integrations.Scan.TimeoutSeconds);
        Assert.Equal(defaults.DetectedScore, cfg.Integrations.Scan.DetectedScore);

        var second = fences.Single(f => f.Text.Contains("Example scanner"));
        var entry = JsonSerializer.Deserialize<ExternalScannerConfig>(second.Text, new JsonSerializerOptions { PropertyNameCaseInsensitive = true })!;
        Assert.Null(ExternalScannerConfig.Problem(entry));

        var playbook = fences.Single(f => f.Text.Contains("ScanWithAntivirus"));
        var loaded = Playbook.FromJson(playbook.Text, out var errors);
        Assert.Empty(errors);
        Assert.Contains(PlaybookAction.ScanWithAntivirus, Assert.Single(loaded.Rules).Actions);
    }
}
