using System.Text.Json;
using System.Xml.Linq;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// The desktop app asks for administrator rights and keeps the environment of the user who started it. .NET runs the code that
/// DOTNET_STARTUP_HOOKS names before the program's first line, so any program of that user could run as administrator that way.
/// </summary>
public sealed class StartupHookTests
{
    [Fact]
    public void Every_shipped_program_turns_startup_hooks_off()
    {
        string root = Path.GetDirectoryName(TeachingFixtures.RepoFile("BruceEDR.csproj"))!;
        var projects = new[] { "Companions", "gui" }.SelectMany(d => Directory.GetFiles(Path.Combine(root, d), "*.csproj", SearchOption.AllDirectories))
            .Append(Path.Combine(root, "BruceEDR.csproj"))
            .Where(p => XDocument.Load(p).Descendants("OutputType").Any(o => o.Value.EndsWith("Exe", StringComparison.OrdinalIgnoreCase))).ToArray();

        Assert.Equal(5, projects.Length);
        foreach (string project in projects)
            Assert.Equal("false", Assert.Single(XDocument.Load(project).Descendants("StartupHookSupport")).Value);
    }

    [Fact]
    public void The_switch_reaches_the_settings_the_runtime_reads()
    {
        // These programs' settings files are copied beside the tests with them.
        foreach (string program in new[] { "BruceEDR", "BruceEDR.Scout", "BruceEDR.Forwarder", "BruceEDR.AvBridge" })
        {
            string file = Path.Combine(AppContext.BaseDirectory, program + ".runtimeconfig.json");
            Assert.True(File.Exists(file), file);
            using var settings = JsonDocument.Parse(File.ReadAllText(file));
            Assert.False(settings.RootElement.GetProperty("runtimeOptions").GetProperty("configProperties")
                .GetProperty("System.StartupHookProvider.IsSupported").GetBoolean());
        }
    }
}
