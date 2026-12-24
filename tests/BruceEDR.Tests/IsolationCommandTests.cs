using BruceEDR.Core;
using BruceEDR.Response;
using BruceEDR.Telemetry;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>Isolating a PC, command by command, with stand-ins for netsh, the registry marker and the policy check. Nothing here touches the firewall.</summary>
public sealed class IsolationCommandTests
{
    /// <summary>netsh with a memory: "set rule" answers exit code 1 while there is no such rule.</summary>
    private sealed class FakeNetsh
    {
        public readonly List<string> Ran = new();
        public readonly Dictionary<string, string> Rules = new();
        public string? FailOn;
        public bool Blocked;
        public (bool, string, int) Run(string[] args)
        {
            string line = string.Join(" ", args);
            Ran.Add(line);
            if (FailOn is not null && line.Contains(FailOn)) return (false, "netsh timed out", -1);
            string Value(string key) => args.First(a => a.StartsWith(key)).Substring(key.Length);
            if (line.Contains("set rule"))
            {
                if (!Rules.ContainsKey(Value("name="))) return (false, "No rules match the specified criteria.", 1);
                Rules[Value("name=")] = Value("remoteip=");
            }
            if (line.Contains("add rule")) Rules[Value("name=")] = Rules.TryGetValue(Value("name="), out var old) ? old + " and " + Value("remoteip=") : Value("remoteip=");
            if (line.Contains("blockoutbound")) Blocked = true;
            return (true, "", 0);
        }
    }

    private static NetworkIsolation New(FakeNetsh netsh, Func<bool>? marked = null, bool markerWorks = true, string? ignored = null)
        => new(new Logger(new CompositeSink(Array.Empty<IEventSink>()), TextWriter.Null, null))
        {
            NetshCommand = netsh.Run, WriteMarker = () => markerWorks, ReadMarker = marked ?? (() => false), LocalRulesIgnored = () => ignored
        };

    [Fact]
    public void Where_group_policy_ignores_local_rules_isolating_is_refused_and_changes_nothing()
    {
        var netsh = new FakeNetsh();
        var r = New(netsh, ignored: "Group Policy controls the firewall of this PC and ignores the rules made on it").Isolate(new[] { "10.0.0.5" });
        Assert.False(r.Ok);
        Assert.Contains("Group Policy", r.Message);
        Assert.Contains("Nothing was changed", r.Message);
        Assert.Empty(netsh.Ran);
    }

    [Fact]
    public void Isolating_again_with_another_allowlist_replaces_the_first_one()
    {
        var netsh = new FakeNetsh();
        var isolation = New(netsh);
        Assert.True(isolation.Isolate(new[] { "10.0.0.5", "10.0.0.6" }).Ok);
        Assert.All(netsh.Rules.Values, v => Assert.Equal("10.0.0.5,10.0.0.6", v));

        netsh.Ran.Clear();
        Assert.True(isolation.Isolate(new[] { "10.0.0.7" }).Ok);

        Assert.Equal(2, netsh.Rules.Count);
        Assert.All(netsh.Rules.Values, v => Assert.Equal("10.0.0.7", v));   // the old addresses used to stay allowed
        Assert.DoesNotContain(netsh.Ran, line => line.Contains("add rule") || line.Contains("delete"));
        Assert.Contains("blockoutbound", netsh.Ran[^1]);                    // still last
    }

    [Theory]
    [InlineData("set rule")]
    [InlineData("dir=in")]
    public void An_allow_rule_that_cannot_be_set_never_reaches_the_block(string failOn)
    {
        var netsh = new FakeNetsh { FailOn = failOn };
        Assert.False(New(netsh).Isolate(new[] { "10.0.0.5" }).Ok);
        Assert.False(netsh.Blocked);
    }

    [Fact]
    public void Whether_the_pc_is_isolated_is_read_from_the_marker_not_from_memory()
    {
        bool marker = true;
        Assert.True(New(new FakeNetsh(), () => marker).HostIsolated);        // isolated by an earlier run

        var isolation = New(new FakeNetsh(), () => marker);
        Assert.True(isolation.Isolate(new[] { "10.0.0.5" }).Ok);
        Assert.True(isolation.HostIsolated);
        marker = false;                                                     // another BruceEDR program lifted it
        Assert.False(isolation.HostIsolated);

        var unmarked = New(new FakeNetsh(), () => false, markerWorks: false);
        Assert.False(unmarked.HostIsolated);
        Assert.True(unmarked.Isolate(new[] { "10.0.0.5" }).Ok);
        Assert.True(unmarked.HostIsolated);                                 // the marker could not be written: memory is all there is
    }
}
