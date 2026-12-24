using System.Collections.Concurrent;
using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Scout;
using BruceEDR.Telemetry;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// Actuators that change nothing: each call is recorded, and the reversible primitives keep their state in memory. No
/// Scout test ever gets the real ones.
/// </summary>
internal sealed class FakeScoutActuators : IScoutActuators
{
    public readonly ConcurrentQueue<string> Calls = new();
    public Func<string, ScoutActResult>? Answer;
    public Action<string>? OnCall;
    public int Concurrent, MaxConcurrent;
    public TimeSpan HostDelay = TimeSpan.Zero;
    public TimeSpan UptimeValue = TimeSpan.FromHours(1);
    public HypervisorFacts Facts = new()
    {
        CpuIdSupported = true, HypervisorBit = true, HypervisorVendor = "VMwareVMware", SmbiosManufacturer = "VMware, Inc.", SmbiosProduct = "VMware7,1"
    };
    public bool? DiskOnUsb = false;
    public readonly Dictionary<string, string> Ifeo = new(StringComparer.OrdinalIgnoreCase);
    public bool Isolated;
    public readonly List<ScoutAdapter> AdapterList = new()
    {
        new() { InterfaceGuid = Guid.Parse("11111111-1111-1111-1111-111111111111"), Alias = "Ethernet0", IfType = 6, Hardware = true, AdminUp = true },
        new() { InterfaceGuid = Guid.Parse("22222222-2222-2222-2222-222222222222"), Alias = "vEthernet (WSL)", IfType = 6, Hardware = false, AdminUp = true },
        new() { InterfaceGuid = Guid.Parse("33333333-3333-3333-3333-333333333333"), Alias = "Loopback", IfType = 24, Hardware = false, AdminUp = true },
    };
    public readonly HashSet<Guid> DisabledAdapters = new();
    public readonly Dictionary<string, int?> Services = new(StringComparer.OrdinalIgnoreCase) { ["USBSTOR"] = 3, ["UASPStor"] = 3 };
    public readonly List<ScoutDevice> DeviceList = new()
    {
        new(@"USB\VID_046D&PID_C52B\5&1", "HidUsb", "HIDClass"),
        new(@"HID\VID_046D&PID_C52B&MI_00\7&2", "kbdhid", "Keyboard"),
        new(@"USB\VID_046D&PID_C52B\6&3", "usbccgp", "USB"),
        new(@"USB\ROOT_HUB30\4&4", "USBHUB3", "USB"),
        new(@"USBSTOR\DISK&VEN_SANDISK\1234", "USBSTOR", "DiskDrive"),
        new(@"SCSI\DISK&VEN_SAMSUNG&PROD_T7\5678", "UASPStor", "DiskDrive"),
    };
    public readonly HashSet<string> DisabledDevices = new(StringComparer.OrdinalIgnoreCase);
    public readonly Dictionary<string, int?> Policy = new(StringComparer.OrdinalIgnoreCase);
    public readonly List<int> Sessions = new() { 1, 2 };
    public readonly FakeLauncher FakeLaunch = new();

    public string Account => "the BruceEDR service (SYSTEM)";
    public IScoutProcessLauncher Launcher => FakeLaunch;

    private ScoutActResult Call(string what, bool host = false)
    {
        Calls.Enqueue(what);
        OnCall?.Invoke(what);
        if (host)
        {
            int now = Interlocked.Increment(ref Concurrent);
            int max;
            do { max = MaxConcurrent; } while (now > max && Interlocked.CompareExchange(ref MaxConcurrent, now, max) != max);
            if (HostDelay > TimeSpan.Zero) Thread.Sleep(HostDelay);
            Interlocked.Decrement(ref Concurrent);
        }
        return Answer?.Invoke(what) ?? ScoutActResult.Done(what + " done");
    }

    public bool Called(string prefix) => Calls.Any(c => c.StartsWith(prefix, StringComparison.Ordinal));

    public ScoutActResult Suspend(ScoutMatch m) => Call($"Suspend {m.Pid}");
    public ScoutActResult Kill(ScoutMatch m) => Call($"Kill {m.Pid}");
    public ScoutActResult CollectTriage(ScoutMatch m) => Call($"CollectTriage {m.Pid}");
    public ScoutActResult MemoryDump(ScoutMatch m, int maxMegabytes) => Call($"MemoryDump {m.Pid} {maxMegabytes}");
    public ScoutActResult FirewallBlock(ScoutMatch m) => Call($"FirewallBlock {m.Pid}");
    public ScoutActResult QuarantineImage(ScoutMatch m) => Call($"QuarantineImage {m.Pid}");
    public IReadOnlyList<int> ActiveSessions() => Sessions;
    public ScoutActResult MessageUser(int session, string title, string text) => Call($"MessageUser {session} {text}");
    public ScoutActResult LockSession(int session) => Call($"LockSession {session}");
    public ScoutActResult LogOffUser(int session) => Call($"LogOffUser {session}", host: true);
    public ScoutActResult FlushDns(bool recordCache, out IReadOnlyList<string> names) { names = recordCache ? new[] { "example.test" } : Array.Empty<string>(); return Call("FlushDns"); }
    public ScoutActResult PowerOff(string message, bool immediate) => Call(immediate ? "PowerOff immediate" : "PowerOff forced", host: true);
    public TimeSpan Uptime() => UptimeValue;
    public HypervisorFacts Hypervisor() => Facts;
    public string? ImageDebugger(string name, bool wow64) => Ifeo.TryGetValue((wow64 ? "32\\" : "64\\") + name, out var v) ? v : null;
    public void SetImageDebugger(string name, bool wow64, string value) { Call($"SetImageDebugger {name} {wow64}", host: true); Ifeo[(wow64 ? "32\\" : "64\\") + name] = value; }
    public void DeleteImageDebugger(string name, bool wow64) { Call($"DeleteImageDebugger {name} {wow64}"); Ifeo.Remove((wow64 ? "32\\" : "64\\") + name); }
    public ScoutActResult Isolate(IReadOnlyList<string> allowlist) { var r = Call("Isolate", host: true); if (r.Ok) Isolated = true; return r; }
    public ScoutActResult ReleaseIsolation() { var r = Call("ReleaseIsolation"); if (r.Ok) Isolated = false; return r; }
    public bool? IsIsolated() => Isolated;
    /// <summary>True: an adapter that is disabled is missing from the list, as Windows may do it.</summary>
    public bool HideDisabledAdapters;
    public IReadOnlyList<ScoutAdapter> Adapters() => HideDisabledAdapters ? AdapterList.Where(a => AdapterDisabled(a.InterfaceGuid) != true).ToList() : AdapterList;
    public ScoutActResult DisableAdapter(ScoutAdapter adapter) { var r = Call($"DisableAdapter {adapter.Alias}", host: true); if (r.Ok) lock (DisabledAdapters) DisabledAdapters.Add(adapter.InterfaceGuid); return r; }
    public ScoutActResult EnableAdapter(Guid g, string alias) { var r = Call($"EnableAdapter {alias}"); if (r.Ok) lock (DisabledAdapters) DisabledAdapters.Remove(g); return r; }
    public bool? AdapterDisabled(Guid g) { lock (DisabledAdapters) return DisabledAdapters.Contains(g); }
    public int? ServiceStart(string service) => Services.TryGetValue(service, out var v) ? v : null;
    public void SetServiceStart(string service, int value) { Call($"SetServiceStart {service} {value}", host: true); Services[service] = value; }
    public IReadOnlyList<ScoutDevice> Devices() => DeviceList;
    /// <summary>A device in use: Windows says it will disable it at the next restart, and it works until then.</summary>
    public bool DevicesInUse;
    public ScoutActResult DisableDevice(string id, out bool needsRestart) { needsRestart = DevicesInUse; if (DevicesInUse) return Call($"DisableDevice {id}", host: true); var r = Call($"DisableDevice {id}", host: true); if (r.Ok) DisabledDevices.Add(id); return r; }
    public ScoutActResult EnableDevice(string id) { var r = Call($"EnableDevice {id}"); if (r.Ok) DisabledDevices.Remove(id); return r; }
    public bool? DeviceDisabled(string id) => DisabledDevices.Contains(id);
    public int? StoragePolicy(string cls, string value) => Policy.TryGetValue(cls + "\\" + value, out var v) ? v : null;
    public void SetStoragePolicy(string cls, string value, int? v) { Call($"SetStoragePolicy {cls} {value} {v}"); if (v is null) Policy.Remove(cls + "\\" + value); else Policy[cls + "\\" + value] = v; }
    public bool? SystemDiskOnUsb(out string detail) { detail = "fake disk"; return DiskOnUsb; }
    public IDisposable? WatchDiskArrivals(Action onArrival) => null;
    public IDisposable? WatchAdapterChanges(Action onChange) => null;
}

/// <summary>Records every plan it is given and starts nothing.</summary>
internal sealed class FakeLauncher : IScoutProcessLauncher
{
    public readonly ConcurrentQueue<ScoutLaunchPlan> Plans = new();
    public Action? OnRun;
    public ScoutLaunchResult Result = new() { Started = true, ExitCode = 0, ProcessesInJob = 1, Output = "ok" };

    public ScoutLaunchResult Run(ScoutLaunchPlan plan, CancellationToken cancel)
    {
        Plans.Enqueue(plan);
        OnRun?.Invoke();
        return Result;
    }
}

internal sealed class FakeProcessReader : IScoutProcessReader
{
    public List<ScoutRunningProcess> List = new();
    public Dictionary<int, string> FullNames = new();
    public int FullNameCalls;
    public int? CallerThread;
    /// <summary>When set, <see cref="Running"/> throws with it, like a process list that cannot be read.</summary>
    public string? Problem;

    public IReadOnlyList<ScoutRunningProcess> Running() => Problem is null ? List : throw new InvalidOperationException(Problem);

    public string? FullImageName(int pid, DateTime? expectedStart)
    {
        Interlocked.Increment(ref FullNameCalls);
        CallerThread = Environment.CurrentManagedThreadId;
        return FullNames.TryGetValue(pid, out var n) ? n : null;
    }

    public int SessionOf(int pid) => 1;
}

internal sealed class FakeCommandFiles : IScoutCommandFiles
{
    public string? Problem;
    public ScoutCommandLease? Open(string fullPath, out string? problem)
    {
        problem = Problem;
        return Problem is null ? new ScoutCommandLease(new MemoryStream(), "AB12CD34", "BUILTIN\\Administrators", 42, DateTime.UtcNow) : null;
    }
}

/// <summary>An engine on a temp folder with fakes; captures every event.</summary>
internal sealed class ScoutRig : IDisposable
{
    public readonly string Dir = Links.NewDir();
    public readonly FakeScoutActuators Act = new();
    public readonly FakeProcessReader Reader = new();
    public readonly FakeCommandFiles Files = new();
    public readonly ConcurrentQueue<BruceEvent> Events = new();
    public ScoutPaths Paths;
    public ScoutEngine Engine;
    public Func<string, string?> FolderCheck = _ => null;
    /// <summary>The PC's clock as the engine reads it; a test sets it wrong or right again.</summary>
    public Func<DateTime> Clock = () => DateTime.UtcNow;
    /// <summary>Where the engine says it runs (ScoutEngineHosts); takes effect at the next Build or Restart.</summary>
    public string EngineHost = ScoutEngineHosts.Service;
    public string? CommandProblem;
    public PasswordUnlockFactor Password;
    private ScoutConfig _scout;
    private ResponseConfig _response;

    public ScoutRig(ScoutConfig scout, ResponseConfig? response = null, bool password = true)
    {
        _scout = scout;
        _response = response ?? new ResponseConfig { IsolationAllowlist = new[] { "10.0.0.5" } };
        Paths = new ScoutPaths(Path.Combine(Dir, "scout"), "Local\\BruceEDR-Scout-Test-" + Guid.NewGuid().ToString("N"),
            p => { Directory.CreateDirectory(p); return FolderCheck(p); });
        Password = new PasswordUnlockFactor(Paths, 1000);
        if (password) Assert.True(Password.Set(null, ScoutRigSecrets.Password, DateTime.UtcNow).Ok);
        Engine = Build();
    }

    public ScoutEngine Build() => new(new ScoutEngineOptions
    {
        Actuators = Act, Paths = Paths, Emit = Events.Enqueue, Processes = Reader, CommandFiles = Files, Background = false,
        InstallDirectory = Dir, CommandFileProblem = _ => CommandProblem, Unlock = Password, EngineHost = EngineHost, Now = () => Clock()
    }, _scout, _response);

    public void Restart() { Engine.Dispose(); Engine = Build(); }

    public void Start(int pid, string name, DateTime? created = null, bool rundown = false, string? image = null)
        => Engine.Observe(new Signal
        {
            Kind = SignalKind.ProcessStart, Pid = pid, ProcessName = name, ImagePath = image ?? @"C:\Users\x\Downloads\" + name,
            TimestampUtc = DateTime.UtcNow, ProcessCreatedUtc = created, Detail = rundown ? ProcessRundown.Detail : null
        });

    /// <summary>Waits until <paramref name="runs"/> runs have finished (their closing event).</summary>
    public void WaitRuns(int runs, int ms = 60_000)
    {
        var until = DateTime.UtcNow.AddMilliseconds(ms);
        while (DateTime.UtcNow < until && Events.Count(e => e.Trigger == "Scout run finished") < runs) Thread.Sleep(20);
        Assert.True(Events.Count(e => e.Trigger == "Scout run finished") >= runs, $"expected {runs} finished run(s); events: " +
            string.Join(" | ", Events.Select(e => e.Trigger + ": " + e.Message)));
    }

    public IReadOnlyList<ScoutRun> Runs() => Engine.History(100);

    public ScoutStepResult StepOf(ScoutRun run, string id) => run.Steps.Single(s => s.StepId == id);

    public void Dispose()
    {
        Engine.Dispose();
        Links.Clean(Dir);
    }
}

internal static class ScoutRigSecrets
{
    /// <summary>The test password. Every test that captures events checks it never appears in one.</summary>
    public const string Password = "correct horse battery staple 42";
}
