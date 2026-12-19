using BruceEDR.Core;
using BruceEDR.Monitoring;
using BruceEDR.Telemetry;
using Xunit;
using static BruceEDR.Tests.FirstInstallScoreTests;

namespace BruceEDR.Tests;

/// <summary>
/// The kernel's registry events as a live session delivers them, through the monitor, to the signal the engine scores.
///
/// A value write carries the handle of its key and the value's name, and in a live session TraceEvent hands over no key
/// name for it: the 3.11.0 lab saw an unsigned program write a Run value and score nothing (issue 132). The monitor now
/// learns what each handle is from the events that name keys (the list of open keys at the start of the session, and
/// each key created after), and places a write by its handle. A write whose key the system never named is dropped and
/// counted, never guessed.
///
/// What this cannot show is the live delivery: that the kernel really sends those name events with full paths, and when. The
/// lab pass checks it (the summary line this monitor writes to the log says what was received).
/// </summary>
public sealed class RegistryKernelEventTests
{
    private const string Sid = "S-1-5-21-1111111111-2222222222-3333333333-1001";
    private const string UserRun = @"\REGISTRY\USER\" + Sid + @"\Software\Microsoft\Windows\CurrentVersion\Run";
    private const string UserRunShown = @"HKU\" + Sid + @"\Software\Microsoft\Windows\CurrentVersion\Run";
    private const string MachineRun = @"\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
    private const string Explorer = @"\REGISTRY\USER\" + Sid + @"\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced";

    private sealed class CaptureSink : IEventSink
    {
        private readonly List<string> _messages = new();
        public void Emit(BruceEvent e) { lock (_messages) _messages.Add(e.Message); }
        public List<string> Messages { get { lock (_messages) return _messages.ToList(); } }
        public void Dispose() { }
    }

    private sealed class Rig
    {
        public static readonly DateTime T0 = new(2026, 12, 18, 12, 0, 0, DateTimeKind.Utc);
        public readonly List<Signal> Signals = new();
        public readonly ManualClock Clock = new(T0);
        public readonly CaptureSink Log = new();
        public readonly RegistryMonitor Monitor;

        public Rig() => Monitor = new RegistryMonitor(Signals.Add, new Logger(Log, TextWriter.Null, null), Clock);

        /// <summary>The system listing a key that was already open when the session began.</summary>
        public void Listed(ulong handle, string name) => Name(RegistryEventKind.KeyListed, handle, name);
        /// <summary>The system announcing a key it created after the session began.</summary>
        public void Created(ulong handle, string name) => Name(RegistryEventKind.KeyCreated, handle, name);
        public void Gone(ulong handle) => Name(RegistryEventKind.KeyGone, handle, null);

        private void Name(RegistryEventKind kind, ulong handle, string? name)
            => Monitor.OnKernelEvent(RegistryEvent.Named(kind, handle, name));

        /// <summary>A value write as a live session delivers it: the key's handle and the value's name, and no key name.</summary>
        public void Set(int pid, ulong handle, string value, string process = "tool")
            => Monitor.OnKernelEvent(new RegistryEvent(RegistryEventKind.SetValue, pid, process, Clock.UtcNow, handle, "", value));

        public void DeleteValue(int pid, ulong handle, string value)
            => Monitor.OnKernelEvent(new RegistryEvent(RegistryEventKind.DeleteValue, pid, "tool", Clock.UtcNow, handle, "", value));

        public void Create(int pid, string key)
            => Monitor.OnKernelEvent(new RegistryEvent(RegistryEventKind.CreateKey, pid, "tool", Clock.UtcNow, 0, key, ""));

        public void DeleteKey(int pid, ulong handle, string key)
            => Monitor.OnKernelEvent(new RegistryEvent(RegistryEventKind.DeleteKey, pid, "tool", Clock.UtcNow, handle, key, ""));
    }

    // ------------------------------------------------------------ issue 132: the write is placed and signalled

    [Fact]
    public void A_value_written_into_a_Run_key_the_system_listed_at_the_start_is_placed_and_signalled()
    {
        var rig = new Rig();
        rig.Listed(0xFFFF_A001, UserRun);

        rig.Set(4242, 0xFFFF_A001, "Updater", process: "dropper");

        var s = Assert.Single(rig.Signals);
        Assert.Equal(SignalKind.RegistryWrite, s.Kind);
        Assert.Equal(4242, s.Pid);
        Assert.Equal("dropper", s.ProcessName);
        Assert.Equal(UserRunShown + @"\Updater", s.RegistryKey);
        Assert.Equal("Updater", s.RegistryValue);
        Assert.Equal("set-value", s.Detail);
        Assert.Equal(Rig.T0, s.TimestampUtc);
        Assert.True(MonitorSupport.IsRunKeyPath(s.RegistryKey));
    }

    [Fact]
    public void A_key_the_system_announced_after_the_start_is_placed_the_same_way()
    {
        var rig = new Rig();
        rig.Created(0xFFFF_A002, MachineRun);

        rig.Set(77, 0xFFFF_A002, "Agent");

        var s = Assert.Single(rig.Signals);
        Assert.Equal(@"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\Agent", s.RegistryKey);
    }

    [Theory]
    [InlineData(MachineRun, "Updater", @"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\Updater")]
    [InlineData(@"\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", "x", @"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce\x")]
    [InlineData(@"\REGISTRY\MACHINE\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "x", @"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run\x")]
    [InlineData(@"\Registry\Machine\Software\Microsoft\Windows\CurrentVersion\Run", "x", @"HKLM\Software\Microsoft\Windows\CurrentVersion\Run\x")]
    [InlineData(@"\REGISTRY\USER\" + Sid + @"\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", "1", @"HKU\" + Sid + @"\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run\1")]
    [InlineData(@"\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\Evil", "ImagePath", @"HKLM\SYSTEM\ControlSet001\Services\Evil\ImagePath")]
    [InlineData(@"\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe", "Debugger", @"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe\Debugger")]
    [InlineData(@"\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "Userinit", @"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Userinit")]
    [InlineData(@"\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows", "AppInit_DLLs", @"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows\AppInit_DLLs")]
    [InlineData(@"\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths", @"C:\Temp", @"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\C:\Temp")]
    [InlineData(@"\REGISTRY\MACHINE\SYSTEM\CurrentControlSet\Control\Lsa", "Security Packages", @"HKLM\SYSTEM\CurrentControlSet\Control\Lsa\Security Packages")]
    [InlineData(@"\REGISTRY\USER\" + Sid + @"\Environment", "UserInitMprLogonScript", @"HKU\" + Sid + @"\Environment\UserInitMprLogonScript")]
    public void Every_kind_of_key_the_monitor_watches_is_placed_from_its_handle(string kernelName, string value, string shown)
    {
        var rig = new Rig();
        rig.Listed(9, kernelName);

        rig.Set(100, 9, value);

        Assert.Equal(shown, Assert.Single(rig.Signals).RegistryKey);
    }

    [Fact]
    public void A_user_class_key_is_shown_as_the_Software_Classes_key_the_rule_packs_name()
    {
        // HKCU\Software\Classes is the user's _Classes hive. The kernel names it that way; com-hijack-user-hive and
        // uac-bypass-auto-elevate-hijack are written for \Software\Classes.
        const string server = @"\REGISTRY\USER\" + Sid + @"_Classes\CLSID\{11111111-2222-3333-4444-555555555555}\InprocServer32";
        const string settings = @"\REGISTRY\USER\" + Sid + @"_Classes\ms-settings\Shell\Open\Command";
        var rig = new Rig();
        rig.Listed(1, server);
        rig.Listed(2, settings);

        rig.Set(100, 1, "", process: "reg");               // the key's default value
        rig.Set(100, 2, "DelegateExecute", process: "reg");

        Assert.Collection(rig.Signals,
            s =>
            {
                Assert.Equal(@"HKU\" + Sid + @"\Software\Classes\CLSID\{11111111-2222-3333-4444-555555555555}\InprocServer32", s.RegistryKey);
                Assert.Null(s.RegistryValue);
            },
            s => Assert.Equal(@"HKU\" + Sid + @"\Software\Classes\ms-settings\Shell\Open\Command\DelegateExecute", s.RegistryKey));
    }

    // ------------------------------------------------------------ what is dropped, and counted

    [Fact]
    public void A_write_into_a_key_the_system_never_named_is_dropped_not_guessed_and_counted()
    {
        var rig = new Rig();

        rig.Set(100, 0xFFFF_DEAD, "Updater");
        rig.Set(100, 0xFFFF_DEAD, "Other");

        Assert.Empty(rig.Signals);
        var stats = rig.Monitor.NameStats;
        Assert.Equal(2, stats.ValueWrites);
        Assert.Equal(2, stats.ValueWritesWithoutKey);
    }

    [Fact]
    public void A_value_name_that_is_itself_the_marker_is_still_signalled_without_its_key_and_still_counted()
    {
        // appinit-dll-write matches on the value's name alone; the monitor has always passed such a write on.
        var rig = new Rig();

        rig.Set(100, 0xFFFF_DEAD, "AppInit_DLLs");

        var s = Assert.Single(rig.Signals);
        Assert.Equal("AppInit_DLLs", s.RegistryKey);
        Assert.Equal(1, rig.Monitor.NameStats.ValueWritesWithoutKey);
    }

    [Fact]
    public void A_write_into_a_key_that_is_named_and_not_a_watched_one_is_dropped_and_is_not_counted_as_unplaced()
    {
        var rig = new Rig();
        rig.Listed(5, Explorer);

        rig.Set(100, 5, "ShowStatusBar");

        Assert.Empty(rig.Signals);
        var stats = rig.Monitor.NameStats;
        Assert.Equal(1, stats.ValueWrites);
        Assert.Equal(0, stats.ValueWritesWithoutKey);
    }

    [Fact]
    public void A_key_that_the_system_says_is_gone_is_forgotten_so_its_handle_names_nothing()
    {
        var rig = new Rig();
        rig.Listed(5, UserRun);
        rig.Gone(5);

        rig.Set(100, 5, "Updater");

        Assert.Empty(rig.Signals);
        Assert.Equal(1, rig.Monitor.NameStats.ValueWritesWithoutKey);
    }

    [Fact]
    public void A_handle_the_kernel_reuses_for_another_key_is_not_given_the_old_one_even_when_the_delete_was_missed()
    {
        var rig = new Rig();
        rig.Listed(5, UserRun);
        rig.Created(5, Explorer);                          // the same address, another key; the delete event never came

        rig.Set(100, 5, "ShowStatusBar");
        rig.Set(100, 5, "Updater");

        Assert.Empty(rig.Signals);                         // not the Run key: its name was replaced
    }

    [Fact]
    public void A_name_that_is_only_the_end_of_a_path_places_a_write_that_names_enough_and_is_counted_either_way()
    {
        var rig = new Rig();
        rig.Created(1, @"CurrentVersion\Run");             // starts at a label, as a partial name can
        rig.Created(2, "Run");                             // only the leaf: nothing to tell it from any other Run

        rig.Set(100, 1, "Evil");
        rig.Set(100, 2, "Evil");

        var s = Assert.Single(rig.Signals);
        Assert.Equal(@"\CurrentVersion\Run\Evil", s.RegistryKey);   // the pack rules look for \CurrentVersion\Run
        Assert.True(MonitorSupport.IsRunKeyPath(s.RegistryKey));
        Assert.Equal(2, rig.Monitor.NameStats.Tails);
    }

    [Fact]
    public void Names_are_counted_by_how_they_arrived()
    {
        var rig = new Rig();
        rig.Listed(1, UserRun);
        rig.Listed(2, MachineRun);
        rig.Created(3, Explorer);
        rig.Listed(0, UserRun);                            // no handle: nothing learned
        rig.Created(4, "  ");                              // no name: nothing learned

        var stats = rig.Monitor.NameStats;
        Assert.Equal(2, stats.Listed);
        Assert.Equal(1, stats.Created);
        Assert.Equal(0, stats.Tails);
    }

    // ------------------------------------------------------------ the other operations, and the old rules

    [Fact]
    public void Deleting_a_value_is_placed_the_same_way()
    {
        var rig = new Rig();
        rig.Listed(1, UserRun);

        rig.DeleteValue(100, 1, "Updater");

        var s = Assert.Single(rig.Signals);
        Assert.Equal("delete-value", s.Detail);
        Assert.Equal(UserRunShown + @"\Updater", s.RegistryKey);
        Assert.Equal(1, rig.Monitor.NameStats.ValueWrites);
    }

    [Fact]
    public void A_key_operation_keeps_the_name_it_carried_and_is_not_counted_as_a_value_write()
    {
        var rig = new Rig();

        rig.Create(100, UserRun);
        rig.Create(101, @"Software\Microsoft\Windows\CurrentVersion\Run");   // relative to the key it was opened under

        Assert.Collection(rig.Signals,
            s => { Assert.Equal(UserRunShown, s.RegistryKey); Assert.Equal("create-key", s.Detail); Assert.Null(s.RegistryValue); },
            s => Assert.Equal(@"\Software\Microsoft\Windows\CurrentVersion\Run", s.RegistryKey));
        Assert.Equal(0, rig.Monitor.NameStats.ValueWrites);
    }

    [Fact]
    public void Deleting_a_key_without_a_name_in_the_event_takes_the_name_of_its_handle()
    {
        var rig = new Rig();
        rig.Listed(1, MachineRun);

        rig.DeleteKey(100, 1, "");

        var s = Assert.Single(rig.Signals);
        Assert.Equal("delete-key", s.Detail);
        Assert.Equal(@"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run", s.RegistryKey);
    }

    [Fact]
    public void The_agents_own_writes_are_not_reported_and_the_same_write_twice_in_five_seconds_is_one_signal()
    {
        var rig = new Rig();
        rig.Listed(1, UserRun);

        rig.Set(Environment.ProcessId, 1, "Own");
        rig.Set(100, 1, "Updater");
        rig.Set(100, 1, "Updater");
        Assert.Single(rig.Signals);

        rig.Clock.Advance(TimeSpan.FromSeconds(6));
        rig.Set(100, 1, "Updater");
        Assert.Equal(2, rig.Signals.Count);
    }

    // ------------------------------------------------------------ the log line the lab reads

    [Fact]
    public void The_log_says_how_many_keys_the_system_named_30_seconds_after_the_start_and_not_before()
    {
        var rig = new Rig();
        rig.Listed(1, UserRun);
        rig.Created(2, MachineRun);
        rig.Set(100, 1, "Updater");
        Assert.Empty(rig.Log.Messages);

        rig.Clock.Advance(TimeSpan.FromSeconds(31));
        rig.Set(100, 2, "Other");

        string line = Assert.Single(rig.Log.Messages);
        Assert.Contains("Windows named 2 registry keys", line);
        Assert.Contains("1 already open when monitoring began, 1 opened since", line);
        Assert.Contains("2 value writes seen, 0 with no key name", line);
        Assert.DoesNotContain("did not list", line);
    }

    [Fact]
    public void The_first_log_line_says_so_when_the_system_listed_no_open_keys_and_counts_the_writes_it_could_not_place()
    {
        var rig = new Rig();
        rig.Created(2, MachineRun);
        rig.Set(100, 0xFFFF_DEAD, "Updater");

        rig.Clock.Advance(TimeSpan.FromSeconds(31));
        rig.Set(100, 2, "Other");

        string line = Assert.Single(rig.Log.Messages);
        Assert.Contains("0 already open when monitoring began", line);
        Assert.Contains("1 with no key name (not scored)", line);
        Assert.Contains("did not list the keys already open", line);
    }

    [Fact]
    public void A_later_log_line_comes_only_every_ten_minutes_and_only_when_value_writes_arrived()
    {
        var rig = new Rig();
        rig.Listed(1, UserRun);
        rig.Clock.Advance(TimeSpan.FromSeconds(31));
        rig.Set(100, 1, "A");
        Assert.Single(rig.Log.Messages);                   // the first line

        rig.Clock.Advance(TimeSpan.FromMinutes(11));
        rig.Created(9, Explorer);                          // due, but no value write since: nothing to say
        Assert.Single(rig.Log.Messages);

        rig.Clock.Advance(TimeSpan.FromMinutes(5));
        rig.Set(100, 1, "B");                              // writes arrived, but the next line is not due yet
        Assert.Single(rig.Log.Messages);

        rig.Clock.Advance(TimeSpan.FromMinutes(6));
        rig.Set(100, 1, "C");                              // due, and writes arrived since the last line
        Assert.Equal(2, rig.Log.Messages.Count);
        Assert.Contains("3 value writes seen", rig.Log.Messages[1]);
        Assert.DoesNotContain("did not list", rig.Log.Messages[1]);
    }

    // ------------------------------------------------------------ the whole way: raw events to a score

    [Fact]
    public void An_unsigned_program_that_writes_a_Run_value_scores_40_and_a_signed_one_25()
    {
        const string dropper = @"C:\Users\lab\AppData\Local\Temp\dropper.exe";
        const string agent = @"C:\Program Files\Contoso\agent.exe";
        var rig = new Rig();
        rig.Listed(1, UserRun);
        var sim = new Sim(Aggressive);
        sim.Start(900, 4, "dropper.exe", dropper, Unsigned(false, dropper));
        sim.Start(901, 4, "agent.exe", agent, SignedAdmin("Contoso Ltd", agent));

        rig.Set(900, 1, "Updater", process: "dropper");
        rig.Set(901, 1, "Agent", process: "agent");
        foreach (var s in rig.Signals) sim.Feed(s);

        Assert.Equal(2, rig.Signals.Count);
        Assert.Equal(40, sim.Score(900));
        Assert.Equal(25, sim.Score(901));
        Assert.Contains(sim.Engine.SnapshotOne(900)!.Reasons, r => r.Contains(@"CurrentVersion\Run\Updater", StringComparison.Ordinal));
    }
}
