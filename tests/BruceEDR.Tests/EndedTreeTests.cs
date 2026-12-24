using System.Diagnostics;
using System.Runtime.InteropServices;
using BruceEDR.Activity;
using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Memory;
using BruceEDR.Native;
using BruceEDR.Response;
using BruceEDR.Security;
using BruceEDR.Telemetry;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// Ending a process ends what it had started as well. The containment guard was asked about the process only, so an Explorer an installer
/// had restarted, or a backup agent its updater had launched, was ended with it, although BruceEDR refuses to end either when asked
/// directly. Real processes, all of them cmd.exe and ping.exe children of this test.
/// </summary>
[Collection("Exclusive suspension ledger")]
public sealed class EndedTreeTests : IDisposable
{
    private readonly List<BruceHost> _hosts = new();
    private readonly List<Process> _children = new();

    public void Dispose()
    {
        foreach (var h in _hosts) { try { h.Dispose(); } catch { } }
        foreach (var c in _children)
        {
            try { ResponseManager.ResumeProcess(c.Id); } catch { }
            try { if (!c.HasExited) c.Kill(entireProcessTree: true); } catch { }
            c.Dispose();
        }
    }

    private sealed class Sink : IEventSink
    {
        private readonly List<BruceEvent> _events = new();
        public void Emit(BruceEvent e) { lock (_events) _events.Add(e); }
        public BruceEvent[] All() { lock (_events) return _events.ToArray(); }
        public void Dispose() { }
    }

    private sealed class NullScanner : IMemoryScanner { public IReadOnlyList<string> Scan(int pid) => Array.Empty<string>(); }

    private static bool Until(Func<bool> condition, int ms = 15_000)
    {
        var sw = Stopwatch.StartNew();
        while (sw.ElapsedMilliseconds < ms)
        {
            if (condition()) return true;
            Thread.Sleep(20);
        }
        return condition();
    }

    private Process StartCmd(string arguments)
    {
        var p = Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "cmd.exe"), arguments) { CreateNoWindow = true, UseShellExecute = false })!;
        _children.Add(p);
        return p;
    }

    private static int ParentOf(int pid)
    {
        IntPtr h = NativeMethods.OpenProcess(NativeMethods.PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (h == IntPtr.Zero) return 0;
        try
        {
            return NativeMethods.NtQueryInformationProcess(h, 0, out NativeMethods.PROCESS_BASIC_INFORMATION info,
                Marshal.SizeOf<NativeMethods.PROCESS_BASIC_INFORMATION>(), out _) == 0 ? (int)info.InheritedFromUniqueProcessId : 0;
        }
        finally { NativeMethods.CloseHandle(h); }
    }

    /// <summary>The processes named <paramref name="name"/> that <paramref name="parent"/> has started, once there are <paramref name="count"/>.</summary>
    private Process[] ChildrenOf(Process parent, string name, int count)
    {
        var found = Array.Empty<Process>();
        Assert.True(Until(() => (found = Process.GetProcessesByName(name).Where(p => ParentOf(p.Id) == parent.Id).ToArray()).Length == count),
            $"{found.Length} of {count} {name} children started");
        _children.AddRange(found);
        return found;
    }

    private BruceHost NewHost(Sink sink, Func<int, string?> refuse)
    {
        var log = new Logger(sink, TextWriter.Null, null);
        var engine = new DetectionEngine(new EngineOptions { WarnThreshold = 40, QuarantineThreshold = 70, TrustDiscount = 30 }, _ => false,
            new EngineDependencies { ResolveProcessName = null });
        var host = new BruceHost(engine, new ResponseManager(log, new AuthenticodeVerifier(new AllowlistConfig())), new NullScanner(), log, new BruceHostOptions
        {
            StartMonitors = false, EnableExtendedMonitors = false, MonitorOnly = false, RefuseContainment = refuse,
            Playbook = new Playbook(new[] { new PlaybookRule { Name = "t", MinScore = 70, Actions = new[] { PlaybookAction.Suspend, PlaybookAction.Kill } } })
        });
        _hosts.Add(host);
        host.Start();
        return host;
    }

    private static void Convict(BruceHost host, Process p)
    {
        var start = p.StartTime.ToUniversalTime();
        host.Submit(new Signal { Kind = SignalKind.ProcessStart, Pid = p.Id, ProcessName = "cmd.exe", TimestampUtc = start });
        host.Submit(new Signal { Kind = SignalKind.FileCreate, Pid = p.Id, TimestampUtc = start.AddMilliseconds(1), FilePath = @"C:\Users\u\AppData\Local\Google\Chrome\User Data\Default\Login Data" });
        host.Submit(new Signal { Kind = SignalKind.FileCreate, Pid = p.Id, TimestampUtc = start.AddMilliseconds(2), FilePath = @"C:\Users\u\AppData\Local\Temp\loot.zip" });
    }

    [Fact]
    public void A_child_the_guard_refuses_is_left_running_when_a_containment_ends_its_parent()
    {
        var parent = StartCmd("/d /s /c \"start /b ping -n 120 127.0.0.1 >nul & ping -n 119 127.0.0.1 >nul\"");
        var kids = ChildrenOf(parent, "ping", 2);
        var (kept, other) = (kids[0], kids[1]);
        var sink = new Sink();
        var host = NewHost(sink, p => p == kept.Id ? "it is on the safe-process list" : null);
        Assert.False(host.Kill(kept.Id).Ok);                              // asked about it directly, BruceEDR refuses

        Convict(host, parent);

        Assert.True(Until(() => sink.All().Any(e => e.Trigger == ResponseManager.ContainedTrigger)),
            string.Join(" | ", sink.All().Select(e => e.Message)));
        Assert.True(parent.WaitForExit(10_000), "the contained process was not ended");
        Assert.True(other.WaitForExit(10_000), "the rest of what it had started was not ended");
        Assert.False(kept.WaitForExit(500), "a program BruceEDR promises never to end was ended with its parent");
        string closing = sink.All().Last(e => e.Trigger == ResponseManager.ContainedTrigger).Message;
        Assert.Contains($"pid {kept.Id}", closing);
        Assert.Contains("it is on the safe-process list", closing);
    }

    [Fact]
    public void End_names_what_it_left_and_leaves_everything_below_it()
    {
        // cmd > cmd > ping. The one in the middle is refused, so the ping it started is not ended either.
        var parent = StartCmd("/d /c cmd /d /c ping -n 120 127.0.0.1");
        var middle = ChildrenOf(parent, "cmd", 1)[0];
        var below = ChildrenOf(middle, "ping", 1)[0];
        var host = NewHost(new Sink(), p => p == middle.Id ? "it is a protected Windows process" : null);

        var r = host.Kill(parent.Id);

        Assert.True(r.Ok, r.Message);
        Assert.True(parent.WaitForExit(10_000));
        Assert.False(middle.WaitForExit(500), "the refused child was ended");
        Assert.False(below.HasExited, "what the refused child had started was ended");
        Assert.Contains($"pid {parent.Id} terminated", r.Message);
        Assert.Contains($"pid {middle.Id}", r.Message);
        Assert.Contains("it is a protected Windows process", r.Message);
        // The console window the three share is the ended one's child too, and Windows ends a console's programs with its host.
        Assert.Contains("a program left running may be using its console", r.Message);
        Assert.Equal(NoticeLevel.Warning, ActionNotice.Classify(r.Ok, r.Message));
    }

    [Fact]
    public void Without_a_refusal_the_whole_tree_is_ended_as_before()
    {
        var parent = StartCmd("/d /c cmd /d /c ping -n 120 127.0.0.1");
        var middle = ChildrenOf(parent, "cmd", 1)[0];
        var below = ChildrenOf(middle, "ping", 1)[0];
        var bystander = StartCmd("/d /c ping -n 120 127.0.0.1");
        var host = NewHost(new Sink(), _ => null);

        var r = host.Kill(parent.Id);

        Assert.Equal($"pid {parent.Id} terminated", r.Message);
        Assert.True(parent.WaitForExit(10_000) && middle.WaitForExit(10_000) && below.WaitForExit(10_000), "part of the tree runs on");
        Assert.False(bystander.HasExited, "a process of another tree was ended");
    }
}
