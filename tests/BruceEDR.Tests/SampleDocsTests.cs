using BruceEDR.Configuration;
using BruceEDR.Hosting;
using BruceEDR.Security.Samples;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>docs/SAMPLE_SUBMISSION.md: its config example is the shipped default and loads clean, and every command it names exists.</summary>
public sealed class SampleDocsTests : IDisposable
{
    private const string HexKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "bruce-sampledocs-" + Guid.NewGuid().ToString("N"));

    public SampleDocsTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch { }
    }

    private BruceConfig Load(string json)
    {
        string path = Path.Combine(_dir, "bruce.config.json");
        File.WriteAllText(path, json);
        return ConfigLoader.Load(path);
    }

    [Fact]
    public void The_Guide_Shows_The_Shipped_Defaults_Loads_Without_A_Finding_And_Names_Real_Commands()
    {
        var fence = DocsExampleTests.Fences("docs/SAMPLE_SUBMISSION.md").Single(f => f.Lang == "json");
        var c = Load(fence.Text);
        Assert.Empty(c.Issues);
        var shipped = ConfigLoader.Load(TeachingFixtures.RepoFile("bruce.config.json")).Integrations.Samples;
        Assert.Equal(System.Text.Json.JsonSerializer.Serialize(shipped), System.Text.Json.JsonSerializer.Serialize(c.Integrations.Samples));
        Assert.Equal(System.Text.Json.JsonSerializer.Serialize(new SamplesConfig()), System.Text.Json.JsonSerializer.Serialize(shipped));

        string text = DocsExampleTests.Read("docs/SAMPLE_SUBMISSION.md");
        foreach (var args in new[]
                 {
                     new[] { "--set-virustotal-key" }, new[] { "--set-unpacme-key" }, new[] { "--lookup", HexKey },
                     new[] { "--submit", @"C:\x\file.exe", "--service", "virustotal" }, new[] { "--submit", @"C:\x\file.exe", "--service", "virustotal", "--yes" },
                 })
        {
            Assert.Contains(args[0], text);
            Assert.Null(LaunchModes.Problem(args));
        }
        Assert.Contains("No live service is called by the test suite", text);
        Assert.Contains("UnpacMe could not be confirmed", text);
        Assert.DoesNotContain("\u2014", text);
        Assert.DoesNotContain("\u2013", text);
    }

    [Fact]
    public void The_Integrations_Map_Points_At_The_Guide()
    {
        string text = DocsExampleTests.Read("docs/INTEGRATIONS.md");
        Assert.Contains("| Sample lookup and submission (VirusTotal, UnpacMe) | off; sends nothing | [SAMPLE_SUBMISSION.md](SAMPLE_SUBMISSION.md) |", text);
        Assert.Contains("### Sample lookup and submission", text);
    }
}
