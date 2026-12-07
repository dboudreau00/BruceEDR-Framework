using BruceEDR.Hosting;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>What BruceEDR.exe does with an argument it does not know, or one that is missing its value.</summary>
public sealed partial class StrictInputTests
{
    private static LaunchMode Mode(params string[] args) => LaunchModes.Resolve(args, runningAsService: false);

    [Theory]
    [InlineData("--consle", "--console")]
    [InlineData("--instal", "--install")]
    [InlineData("--self-test", "--selftest")]
    [InlineData("-console", "--console")]
    [InlineData("help", "--help")]
    [InlineData("--unistall", "--uninstall")]
    public void A_mistyped_option_is_refused_with_the_nearest_real_one_not_taken_for_a_bare_launch(string typed, string suggestion)
    {
        Assert.Equal(LaunchMode.Invalid, Mode(typed));

        string problem = LaunchModes.Problem(new[] { typed })!;
        Assert.Contains($"'{typed}' is not an option BruceEDR has", problem);
        Assert.Contains($"did you mean '{suggestion}'?", problem);
    }

    [Theory]
    [InlineData("--bogus")]
    [InlineData("/?")]
    [InlineData("--config=C:/x.json")]
    public void An_option_nothing_resembles_is_refused_without_a_guess(string typed)
    {
        Assert.Equal(LaunchMode.Invalid, Mode(typed));
        Assert.Contains($"'{typed}' is not an option BruceEDR has", LaunchModes.Problem(new[] { typed }));
    }

    [Fact]
    public void An_equals_sign_in_an_option_says_to_use_a_space()
        => Assert.Contains("write the value after a space: --config <path>", LaunchModes.Problem(new[] { "--config=C:/x.json" }));

    [Theory]
    [InlineData("--config")]
    [InlineData("--rules")]
    [InlineData("--scenarios")]
    public void An_option_with_no_value_is_refused_and_does_not_swallow_the_next_option(string option)
    {
        Assert.Equal(LaunchMode.Invalid, Mode(option));
        Assert.Equal(LaunchMode.Invalid, Mode(option, "--console"));
        Assert.Contains($"'{option}' needs a value", LaunchModes.Problem(new[] { option, "--console" }));
    }

    [Fact]
    public void A_selftest_with_rules_and_scenarios_given_in_a_row_is_a_missing_value_not_a_rules_folder_called_scenarios()
    {
        Assert.Equal(LaunchMode.Invalid, Mode("--selftest", "--rules", "--scenarios", @"C:\x"));
        Assert.Equal(LaunchMode.SelfTest, Mode("--selftest", "--rules", @"C:\r", "--scenarios", @"C:\x"));
    }

    [Theory]
    [InlineData("--install", "--uninstall")]
    [InlineData("--uninstall", "--selftest")]
    [InlineData("--watchdog", "--cleanup")]
    public void Two_commands_that_cannot_both_run_are_refused_instead_of_running_the_first_in_a_fixed_order(string a, string b)
    {
        Assert.Equal(LaunchMode.Invalid, Mode(a, b));
        Assert.Contains("cannot be used together", LaunchModes.Problem(new[] { a, b }));
    }

    [Fact]
    public void Help_always_wins_and_the_documented_ways_of_starting_the_agent_are_all_still_valid()
    {
        Assert.Equal(LaunchMode.Help, Mode("--bogus", "--help"));
        Assert.Equal(LaunchMode.Help, Mode("--install", "--uninstall", "-h"));

        // The Windows installer and the scheduled task run these exact command lines.
        Assert.Equal(LaunchMode.Uninstall, Mode("--uninstall", "--no-pause"));
        Assert.Equal(LaunchMode.Cleanup, Mode("--cleanup", "--no-pause"));
        Assert.Equal(LaunchMode.Watchdog, Mode("--watchdog", "--config", @"C:\ProgramData\BruceEDR\bruce.config.json"));
        Assert.Equal(LaunchMode.SelfTest, Mode("--selftest", "--allow-empty", "--config", "c.json"));
        Assert.Equal(LaunchMode.Console, Mode("--console", "--config", "c.json"));
        Assert.Equal(LaunchMode.DesktopApp, Mode());
        Assert.Null(LaunchModes.Problem(new[] { "--install", "--config", "c.json", "--no-pause" }));
    }

    [Fact]
    public void The_service_host_is_never_refused_for_an_argument_the_service_control_manager_added()
        => Assert.Equal(LaunchMode.Service, LaunchModes.Resolve(new[] { "--config", "c.json", "--whatever-the-scm-adds" }, runningAsService: true));
}
