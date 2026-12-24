using System.Text.Json;
using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Response;
using BruceEDR.Telemetry;
using BruceEDR.Gui.ViewModels;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>What the window says and keeps while it follows the service: an unreadable log format, a frozen process, a built-in rule.</summary>
public sealed class GuiAuditServiceTests
{
    private static readonly DateTime T0 = new(2026, 12, 18, 10, 0, 0, DateTimeKind.Utc);

    private static BruceEvent Verdict(string[] ruleIds, params string[] reasons) => new()
    {
        Level = "QUARANTINE", Category = "detection", TimeUtc = T0, Pid = 5120, Process = "tool.exe", Image = @"C:\Tools\tool.exe",
        Score = 85, Trigger = "FileRead", IncidentId = "inc-1", Reasons = reasons, RuleIds = ruleIds,
    };

    [Theory]
    [InlineData("ecs")]
    [InlineData("cef")]
    public void A_log_this_window_cannot_read_is_said_not_to_be_followed(string format)
    {
        var config = new BruceConfig();
        config.Telemetry.Format = format;
        // The audit log always has BruceEDR's own form and is read instead, so only without it is there nothing to follow.
        Assert.Equal("", ServiceWatch.Describe(true, TimeSpan.FromSeconds(1), ServiceWatchSettings.From(config, @"C:\Agent")).UnreadFormat);
        config.Telemetry.AuditPath = "";
        var state = ServiceWatch.Describe(true, TimeSpan.FromSeconds(1), ServiceWatchSettings.From(config, @"C:\Agent"));
        Assert.Contains("cannot read", state.Detail);
        Assert.DoesNotContain("appears here", state.Detail);
        var said = state with { UnreadFormat = format };
        Assert.Contains("cannot read", said.EmptyListNote);
        Assert.Equal(format, state.UnreadFormat);
    }

    [Fact]
    public void Allowing_a_program_keeps_the_row_of_a_frozen_process()
    {
        var book = new ServiceIncidentBook();
        book.Observe(Verdict(new[] { "a-rule" }, "[+85] x"));
        book.Observe(new BruceEvent
        {
            Level = "ACTION", Category = "response", TimeUtc = T0, Pid = 5120, IncidentId = "inc-1",
            Trigger = ResponseManager.ContainedTrigger, Message = "tool.exe: frozen (suspended)",
        });
        Assert.Equal(0, book.Forget(@"C:\Tools\tool.exe"));
        Assert.Single(book.Snapshots());
    }

    [Fact]
    public void The_one_rule_left_on_a_line_names_the_reasons_of_a_built_in_check()
    {
        var book = new ServiceIncidentBook();
        book.Observe(Verdict(new[] { "builtin-run-key" }, "[+50] Run value written", "[+35] Run value written"));
        Assert.All(Assert.Single(book.Snapshots()).ReasonLog, r => Assert.Equal("builtin-run-key", r.RuleId));

        var two = new ServiceIncidentBook();
        two.Observe(Verdict(new[] { "builtin-run-key", "builtin-beacon" }, "[+50] Run value written", "[+35] Beacon"));
        Assert.All(Assert.Single(two.Snapshots()).ReasonLog, r => Assert.Equal("", r.RuleId));
    }

    [Fact]
    public void A_port_that_is_not_a_number_is_refused_instead_of_saving_the_old_one()
    {
        var outputs = new OutputsEditor();
        outputs.SyslogPortText = "65l4";
        Assert.Equal("65l4", outputs.SyslogPortText);
        Assert.Contains("is not a whole number", outputs.Problem());
        outputs.SyslogPortText = "6514";
        Assert.Equal(6514, outputs.SyslogPort);
        Assert.Null(outputs.Problem());
    }

    [Fact]
    public void A_map_forgets_its_focus_only_when_another_run_is_shown()
    {
        var watch = new SourceWatch(0);
        Assert.False(watch.Changed(0));
        Assert.True(watch.Changed(1));
        Assert.False(watch.Changed(1));
        foreach (var map in new[] { "FileMapViewModel", "ProcessMapViewModel" })
            Assert.Contains("_source.Changed(_hub.SourceId)",
                File.ReadAllText(TeachingFixtures.RepoFile("gui", "BruceEDR.Gui", "ViewModels", map + ".cs")));
    }
}
