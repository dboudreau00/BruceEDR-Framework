using System.Runtime.InteropServices;
using BruceEDR.Core;
using BruceEDR.Monitoring;
using Xunit;

namespace BruceEDR.Tests;

public sealed class RegistryFallbackTests
{
    private static Exception Exhausted() => new COMException("test", unchecked((int)0x800705AA));

    [Fact]
    public void The_registry_event_provider_is_tried_first_and_the_kernel_session_when_it_cannot_start()
    {
        using var monitor = new RegistryMonitor(_ => { }, new Logger());
        var calls = new List<bool>();
        monitor.StartWithRetry(manifest => calls.Add(manifest));
        Assert.Equal(new[] { true }, calls);
        Assert.True(monitor.Health.Alive);

        using var fallback = new RegistryMonitor(_ => { }, new Logger());
        calls.Clear();
        fallback.StartWithRetry(manifest =>
        {
            calls.Add(manifest);
            if (manifest) throw Exhausted();
        });
        Assert.Equal(new[] { true, false }, calls);
        Assert.True(fallback.Health.Alive);

        // Not being allowed to trace is not a reason to try another way: it throws as it did.
        Assert.Throws<UnauthorizedAccessException>(() => monitor.StartWithRetry(_ => throw new UnauthorizedAccessException()));
    }

    [Fact]
    public void Exhaustion_reports_retries_and_disposal_prevents_another_start()
    {
        using var monitor = new RegistryMonitor(_ => { }, new Logger());
        monitor.StartWithRetry(_ => throw Exhausted());
        Assert.Equal(MonitorState.Restarting, monitor.Health.State);
        Assert.Contains("Registry writes are not monitored", monitor.Health.Problem);
        monitor.Dispose();
        monitor.StartWithRetry(_ => throw new InvalidOperationException());
    }

    [Fact]
    public void Repeated_exhaustion_is_bounded_and_recovery_clears_the_problem()
    {
        using var monitor = new RegistryMonitor(_ => { }, new Logger());
        monitor.StartWithRetry(_ => throw Exhausted(), 3);
        Assert.Equal(MonitorState.Down, monitor.Health.State);
        Assert.Contains("restart monitoring", monitor.Health.Problem);
        monitor.StartWithRetry(_ => { }, 1);
        Assert.True(monitor.Health.Alive);
        Assert.Empty(monitor.Health.Problem);
    }

    [Fact]
    public void Key_paths_follow_relative_opens_and_forget_closed_handles()
    {
        var keys = new RegistryMonitor.RegistryPaths();
        keys.Open(1, 0, null, @"\REGISTRY\USER\Example");
        keys.Open(2, 1, "", @"Software\CurrentVersion");
        keys.Open(3, 2, null, "RuntimeTest");
        keys.Close(2);
        Assert.Equal(@"\REGISTRY\USER\Example\Software\CurrentVersion\RuntimeTest", keys.Get(3));
        Assert.Null(keys.Get(2));
        keys.Open(3, 1, null, @"\Other");
        Assert.Equal(@"\Other", keys.Get(3));
        keys.Close(3);
        Assert.Null(keys.Get(3));
    }

    [Fact]
    public void A_handle_closed_and_reopened_as_another_key_is_never_placed_on_the_old_key()
    {
        var keys = new RegistryMonitor.RegistryPaths();
        keys.Open(7, 0, null, @"\REGISTRY\MACHINE\Old");
        keys.Close(7);
        Assert.Null(keys.Get(7));

        // The same handle value comes back for another key, then for one whose path cannot be resolved.
        keys.Open(7, 0, null, @"\REGISTRY\MACHINE\New");
        Assert.Equal(@"\REGISTRY\MACHINE\New", keys.Get(7));
        keys.Close(7);
        Assert.Equal("", keys.Open(7, 0, null, null));
        Assert.Null(keys.Get(7));

        // Across the generation rollover too: closing drops the name from both generations.
        var small = new RegistryMonitor.RegistryPaths(2);
        small.Open(1, 0, null, @"\A");
        small.Open(2, 0, null, @"\B");
        small.Open(3, 0, null, @"\C");   // rolls the generation, 1 and 2 are now the previous one
        small.Close(1);
        small.Open(1, 0, null, @"\D");
        Assert.Equal(@"\D", small.Get(1));
        small.Close(2);
        Assert.Null(small.Get(2));
    }

    [Fact]
    public void Key_names_survive_past_sixteen_thousand_open_handles()
    {
        var keys = new RegistryMonitor.RegistryPaths();
        keys.Open(1, 0, null, @"\REGISTRY\MACHINE\Early");
        for (ulong h = 2; h < 20000; h++) keys.Open(h, 0, null, @"\REGISTRY\MACHINE\K" + h);
        Assert.Equal(@"\REGISTRY\MACHINE\Early", keys.Get(1));
        Assert.Equal(@"\REGISTRY\MACHINE\K19999", keys.Get(19999));

        // Beyond two full generations the oldest names are let go, so the table stays bounded.
        var small = new RegistryMonitor.RegistryPaths(4);
        for (ulong h = 1; h <= 12; h++) small.Open(h, 0, null, @"\K" + h);
        Assert.Null(small.Get(1));
        Assert.Equal(@"\K12", small.Get(12));
        Assert.Equal(@"\K9", small.Get(9));
    }

    [Fact]
    public void Both_sources_share_the_filter_timestamp_and_duplicate_suppression()
    {
        var events = new List<Signal>();
        using var monitor = new RegistryMonitor(events.Add, new Logger());
        var when = DateTime.UtcNow;
        const string key = @"\REGISTRY\MACHINE\SOFTWARE\Example\CurrentVersion\RuntimeTest";
        monitor.Record(Environment.ProcessId, "self", when, key, "marker", "set-value");
        monitor.Record(73, "fixture", when, @"\Example", "marker", "set-value");
        for (int i = 0; i < 2; i++) monitor.Record(73, "fixture", when, key, "marker", "set-value");
        var signal = Assert.Single(events);
        Assert.Equal(73, signal.Pid);
        Assert.Equal("marker", signal.RegistryValue);
        Assert.Equal(when, signal.TimestampUtc);
        Assert.Equal(SignalKind.RegistryWrite, signal.Kind);
    }
}
