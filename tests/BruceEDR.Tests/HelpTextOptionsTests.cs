using System.Text.RegularExpressions;
using BruceEDR.Hosting;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// The command line refuses an option it does not know, so a flag that the help text documents but the argument check
/// has not been told about is refused with "not an option BruceEDR has". That happened to <c>--verbose</c> when two
/// changes met, and no test on either side could see it: each only called the code under test directly.
/// </summary>
public class HelpTextOptionsTests
{
    [Fact]
    public void Every_Option_The_Help_Text_Documents_Is_One_The_Command_Line_Accepts()
    {
        string program = File.ReadAllText(TeachingFixtures.RepoFile("Program.cs"));
        int start = program.IndexOf("static void PrintUsage()", StringComparison.Ordinal);
        Assert.True(start > 0, "PrintUsage was not found in Program.cs");
        int end = program.IndexOf("static class NativeConsole", start, StringComparison.Ordinal);
        string usage = program[start..end];

        // "--rules <dir>" takes a value; "--verbose" does not.
        var documented = Regex.Matches(usage, @"(?<![\w-])(--[a-z][a-z-]*)( <[^>]+>)?")
            .Select(m => (Option: m.Groups[1].Value, TakesValue: m.Groups[2].Success))
            .DistinctBy(o => o.Option)
            .ToList();
        Assert.True(documented.Count >= 8, "the help text should document the commands and options");

        foreach (var (option, takesValue) in documented)
        {
            var args = takesValue ? new[] { option, "value" } : new[] { option };
            Assert.True(LaunchModes.Problem(args) is null, $"the help text documents {option}, but the command line refuses it");
        }
    }

    [Fact]
    public void Verbose_Is_Accepted_Beside_The_Self_Test()
    {
        Assert.Null(LaunchModes.Problem(new[] { "--selftest", "--verbose" }));
        Assert.Equal(LaunchMode.SelfTest, LaunchModes.Resolve(new[] { "--selftest", "--verbose" }, runningAsService: false));
    }
}
