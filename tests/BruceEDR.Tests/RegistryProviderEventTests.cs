using BruceEDR.Core;
using BruceEDR.Monitoring;
using BruceEDR.Telemetry;
using Xunit;
using static BruceEDR.Tests.FirstInstallScoreTests;

namespace BruceEDR.Tests;

/// <summary>
/// The Windows registry event provider's events, through the monitor, to the signal the engine scores (#132).
///
/// The 3.11.1 lab pass showed that the kernel session cannot place a write through a key that was already open when the
/// session began, and Windows refuses a live session the list of them: an unsigned program that opened the Run key itself and
/// wrote a value scored nothing. The provider names the key object of every open, create, write and close, so the monitor
/// places a write by the open that made its handle, as the lab's own trace of such a program showed: its open of the user's
/// hive by whole name, its open of the Run key under that, and its write on the same key object.
/// </summary>
public sealed class RegistryProviderEventTests
{
    private const string Sid = "S-1-5-21-1111111111-2222222222-3333333333-1001";
    private const int Create = 1, Open = 2, DeleteKey = 3, SetValue = 5, DeleteValue = 6, Close = 13;

    private sealed class CaptureSink : IEventSink
    {
        private readonly List<string> _messages = new();
        public void Emit(BruceEvent e) { lock (_messages) _messages.Add(e.Message); }
        public List<string> Messages { get { lock (_messages) return _messages.ToList(); } }
        public void Dispose() { }
    }

    private sealed class Rig
    {
        public static readonly DateTime T0 = new(2026, 12, 19, 1, 0, 0, DateTimeKind.Utc);
        public readonly List<Signal> Signals = new();
        public readonly ManualClock Clock = new(T0);
        public readonly CaptureSink Log = new();
        public readonly RegistryMonitor Monitor;
        public readonly RegistryMonitor.RegistryPaths Keys = new();

        public Rig()
        {
            Monitor = new RegistryMonitor(Signals.Add, new Logger(Log, TextWriter.Null, null), Clock);
            Monitor.StartWithRetry(_ => { });   // the provider is the source, as in a live start
        }

        private void Send(int id, int pid, ulong key = 0, ulong baseKey = 0, string? baseName = null, string? relative = null,
                          string? keyName = null, string? value = null, uint status = 0, uint disposition = 0, string process = "tool")
            => Monitor.OnProviderEvent(new ProviderRegistryEvent(id, pid, process, Clock.UtcNow, key, baseKey, baseName, relative,
                keyName, value, status, disposition), Keys);

        public void OpenKey(int pid, ulong key, ulong baseKey, string relative) => Send(Open, pid, key, baseKey, null, relative);
        public void CreateKey(int pid, ulong key, ulong baseKey, string relative, uint disposition)
            => Send(Create, pid, key, baseKey, null, relative, disposition: disposition);
        public void Set(int pid, ulong key, string value, uint status = 0) => Send(SetValue, pid, key, value: value, status: status);
        public void DeleteValueOf(int pid, ulong key, string value) => Send(DeleteValue, pid, key, value: value);
        public void DeleteTheKey(int pid, ulong key, string keyName) => Send(DeleteKey, pid, key, keyName: keyName);
        public void CloseKey(int pid, ulong key) => Send(Close, pid, key);
    }

    [Fact]
    public void A_program_that_opens_the_Run_key_itself_and_writes_a_value_is_placed_by_the_whole_path()
    {
        // What the lab's own trace of such a program showed, in the order it showed it.
        var rig = new Rig();
        rig.OpenKey(4100, key: 0xA1, baseKey: 0x01, relative: @"\REGISTRY\USER\" + Sid);
        rig.OpenKey(4100, key: 0xA2, baseKey: 0xA1, relative: @"Software\Microsoft\Windows\CurrentVersion\Run");
        rig.Set(4100, key: 0xA2, value: "Updater");

        var s = Assert.Single(rig.Signals);
        Assert.Equal(SignalKind.RegistryWrite, s.Kind);
        Assert.Equal(4100, s.Pid);
        Assert.Equal("set-value", s.Detail);
        Assert.Equal("Updater", s.RegistryValue);
        Assert.Equal(@"HKU\" + Sid + @"\Software\Microsoft\Windows\CurrentVersion\Run\Updater", s.RegistryKey);
    }

    [Fact]
    public void A_key_opened_under_a_hive_the_monitor_never_saw_opened_is_placed_from_the_first_name_it_saw()
    {
        var rig = new Rig();
        rig.OpenKey(77, key: 0xB1, baseKey: 0x99, relative: @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run");
        rig.Set(77, key: 0xB1, value: "Tool");

        var s = Assert.Single(rig.Signals);
        Assert.EndsWith(@"\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\Tool", s.RegistryKey);
    }

    [Fact]
    public void A_write_through_a_key_never_seen_opened_is_counted_and_dropped_never_guessed()
    {
        var rig = new Rig();
        rig.Set(500, key: 0xC1, value: "Updater");
        rig.Set(500, key: 0xC1, value: "Other");

        Assert.Empty(rig.Signals);
        Assert.Equal(2, rig.Monitor.NameStats.ValueWrites);
        Assert.Equal(2, rig.Monitor.NameStats.ValueWritesWithoutKey);
    }

    [Fact]
    public void A_closed_key_is_forgotten_so_a_reused_object_is_not_placed_on_the_old_key()
    {
        var rig = new Rig();
        rig.OpenKey(9, key: 0xD1, baseKey: 0x01, relative: @"\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run");
        rig.CloseKey(9, 0xD1);
        rig.Set(9, key: 0xD1, value: "Late");
        Assert.Empty(rig.Signals);
        Assert.Equal(1, rig.Monitor.NameStats.ValueWritesWithoutKey);

        // The same object opened as another key afterwards is that key.
        rig.OpenKey(10, key: 0xD1, baseKey: 0x01, relative: @"\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce");
        rig.Set(10, key: 0xD1, value: "Once");
        var s = Assert.Single(rig.Signals);
        Assert.Equal(@"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce\Once", s.RegistryKey);
    }

    [Fact]
    public void A_write_that_failed_is_not_a_write()
    {
        var rig = new Rig();
        rig.OpenKey(3, key: 0xE1, baseKey: 0x01, relative: @"\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run");
        rig.Set(3, key: 0xE1, value: "Denied", status: 0xC0000022);
        Assert.Empty(rig.Signals);
        Assert.Equal(0, rig.Monitor.NameStats.ValueWrites);
    }

    [Fact]
    public void A_key_that_is_created_is_signalled_and_one_that_is_only_opened_through_create_is_not()
    {
        var rig = new Rig();
        // REG_CREATED_NEW_KEY (1): a key now exists that did not. REG_OPENED_EXISTING_KEY (2): the same call on a key that did.
        rig.CreateKey(21, key: 0xF1, baseKey: 0x01, relative: @"\REGISTRY\USER\" + Sid + @"\Software\Classes\CLSID\{00000000-0000-0000-0000-000000000001}\InprocServer32", disposition: 1);
        rig.CreateKey(21, key: 0xF2, baseKey: 0x01, relative: @"\REGISTRY\USER\" + Sid + @"\Software\Microsoft\Windows\CurrentVersion\Run", disposition: 2);

        var s = Assert.Single(rig.Signals);
        Assert.Equal("create-key", s.Detail);
        Assert.Equal(@"HKU\" + Sid + @"\Software\Classes\CLSID\{00000000-0000-0000-0000-000000000001}\InprocServer32", s.RegistryKey);

        // The key that was only opened is known all the same: a write through it is placed.
        rig.Set(21, key: 0xF2, value: "Updater");
        Assert.Equal(2, rig.Signals.Count);
        Assert.EndsWith(@"\CurrentVersion\Run\Updater", rig.Signals[1].RegistryKey);
    }

    [Fact]
    public void A_deleted_value_and_a_deleted_key_are_placed_the_same_way()
    {
        var rig = new Rig();
        rig.OpenKey(31, key: 0x71, baseKey: 0x01, relative: @"\REGISTRY\MACHINE\SYSTEM\CurrentControlSet\Services\Evil");
        rig.DeleteValueOf(31, 0x71, "ImagePath");
        rig.DeleteTheKey(31, 0x71, @"\REGISTRY\MACHINE\SYSTEM\CurrentControlSet\Services\Evil\Parameters");

        Assert.Equal(new[] { "delete-value", "delete-key" }, rig.Signals.Select(x => x.Detail).ToArray());
        Assert.EndsWith(@"\Services\Evil\ImagePath", rig.Signals[0].RegistryKey);
    }

    [Fact]
    public void The_log_says_how_many_writes_could_not_be_placed_and_why()
    {
        var rig = new Rig();
        Assert.True(rig.Monitor.ViaProvider);
        rig.OpenKey(1, key: 0x31, baseKey: 0x01, relative: @"\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run");
        rig.Set(1, key: 0x31, value: "A");
        rig.Set(1, key: 0x32, value: "B");   // a key opened before monitoring began

        rig.Clock.Advance(TimeSpan.FromSeconds(31));
        rig.CloseKey(1, 0x31);   // any event after the first half minute brings the line
        var line = Assert.Single(rig.Log.Messages, m => m.StartsWith("Registry:", StringComparison.Ordinal));
        Assert.Equal("Registry: 2 value writes seen, 1 with no key name (not scored): the key is not known. " +
            "It was opened before monitoring began, or forgotten because very many keys were open.", line);

        // Nothing is said again while no write has come in, and ten minutes on it is said again once there is one.
        rig.Clock.Advance(TimeSpan.FromMinutes(11));
        rig.CloseKey(1, 0x31);
        Assert.Single(rig.Log.Messages, m => m.StartsWith("Registry:", StringComparison.Ordinal));
        rig.Set(1, key: 0x31, value: "C");
        rig.Clock.Advance(TimeSpan.FromMinutes(11));
        rig.CloseKey(1, 0x99);
        Assert.Equal(2, rig.Log.Messages.Count(m => m.StartsWith("Registry:", StringComparison.Ordinal)));
    }

    [Fact]
    public void The_kernel_session_is_the_source_only_when_the_provider_could_not_start()
    {
        using var monitor = new RegistryMonitor(_ => { }, new Logger());
        monitor.StartWithRetry(manifest => { if (manifest) throw new InvalidOperationException("no provider"); });
        Assert.False(monitor.ViaProvider);

        using var other = new RegistryMonitor(_ => { }, new Logger());
        other.StartWithRetry(_ => { });
        Assert.True(other.ViaProvider);
    }
}
