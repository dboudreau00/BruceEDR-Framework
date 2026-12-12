using BruceEDR.Configuration;
using BruceEDR.Hosting;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// A config with a missing comma ended <c>--console</c> in "Fatal error during startup" and a .NET stack trace, and
/// <c>--install</c> in an unhandled exception. Both now print the file, the line, the reason and the next step.
/// </summary>
public sealed class ConfigPreflightTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "bruce-preflight-" + Guid.NewGuid().ToString("N"));

    public ConfigPreflightTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch { }
    }

    private string Write(string text)
    {
        string path = Path.Combine(_dir, "bruce.config.json");
        File.WriteAllText(path, text);
        return path;
    }

    [Fact]
    public void A_config_with_a_missing_comma_gets_a_message_with_the_line_and_no_stack_trace()
    {
        string path = Write("{\n  \"detection\": {\n    \"warnThreshold\": 50\n    \"quarantineThreshold\": 80\n  }\n}\n");

        string? problem = ConfigPreflight.Problem(path);

        Assert.NotNull(problem);
        Assert.StartsWith("BruceEDR did not start: its config file could not be read", problem);
        Assert.Contains("File:  " + path, problem);
        Assert.Contains("Where: line 4, character 5", problem);
        Assert.Contains("Why:   ", problem);
        Assert.Contains("missing comma", problem);
        Assert.Contains("--selftest --config", problem);
        // Nothing a .NET exception prints: no frames, no type names, no parser position fields.
        Assert.DoesNotContain("   at ", problem);
        Assert.DoesNotContain("Exception", problem);
        Assert.DoesNotContain("BytePositionInLine", problem);
        Assert.DoesNotContain("System.", problem);
    }

    [Theory]
    [InlineData("")]
    [InlineData("null")]
    [InlineData("{ \"detection\": ")]
    [InlineData("this is not json")]
    [InlineData("{ \"detection\": { \"warnThreshold\": \"fifty\" } }")]
    public void Every_config_the_loader_refuses_gets_the_plain_message(string text)
    {
        string path = Write(text);
        Assert.Throws<InvalidOperationException>(() => ConfigLoader.Load(path));   // the loader still refuses it

        string? problem = ConfigPreflight.Problem(path);
        Assert.NotNull(problem);
        Assert.Contains("File:  " + path, problem);
        Assert.Contains("Why:   ", problem);
        Assert.DoesNotContain("   at ", problem);
        Assert.DoesNotContain("System.", problem);
    }

    [Fact]
    public void A_wrong_kind_of_value_is_named_in_plain_words_with_its_setting()
    {
        string? problem = ConfigPreflight.Problem(Write("{ \"detection\": { \"warnThreshold\": \"fifty\" } }"));
        Assert.Contains("could not be converted to a whole number", problem);
        Assert.Contains("(setting detection.warnThreshold)", problem);
    }

    [Fact]
    public void A_config_that_loads_and_a_missing_one_have_no_problem()
    {
        Assert.Null(ConfigPreflight.Problem(Write("{ \"response\": { \"mode\": \"monitor\" } }")));
        Assert.Null(ConfigPreflight.Problem(Path.Combine(_dir, "not-there.json")));   // a first run: defaults
    }

    [Fact]
    public void Only_the_loaders_refusal_counts_as_a_config_failure()
    {
        string path = Write("{");
        var refusal = Assert.Throws<InvalidOperationException>(() => ConfigLoader.Load(path));
        Assert.True(ConfigPreflight.IsConfigFailure(refusal));
        Assert.False(ConfigPreflight.IsConfigFailure(new InvalidOperationException("something else broke")));
        Assert.False(ConfigPreflight.IsConfigFailure(new IOException("config 'x'")));
    }

    [Fact]
    public void The_console_and_install_modes_check_the_config_before_they_start_and_never_print_its_stack_trace()
    {
        string program = File.ReadAllText(TeachingFixtures.RepoFile("Program.cs"));
        int check = program.IndexOf("mode is LaunchMode.Console or LaunchMode.Install && ConfigPreflight.Problem(configPath)", StringComparison.Ordinal);
        Assert.True(check > 0, "Program.cs no longer checks the config before --console and --install");
        Assert.True(check < program.IndexOf("if (mode == LaunchMode.Install)", StringComparison.Ordinal));
        Assert.True(check < program.IndexOf("Composition.BuildForMonitoring", StringComparison.Ordinal));
        // A config that breaks after the check is caught before the catch that prints a stack trace.
        int plain = program.IndexOf("catch (Exception ex) when (ConfigPreflight.IsConfigFailure(ex))", StringComparison.Ordinal);
        Assert.True(plain > 0 && plain < program.IndexOf("Console.Error.WriteLine(ex.StackTrace);", StringComparison.Ordinal));
    }
}
