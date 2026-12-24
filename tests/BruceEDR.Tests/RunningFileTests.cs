using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Memory;
using BruceEDR.Response;
using BruceEDR.Security;
using BruceEDR.Telemetry;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// A process is the file the kernel started, whatever it does to that file's name or to its own memory afterwards. A rename used to make
/// BruceEDR refuse to suspend, end or release it ("pid reused"), and a signed file put in its place, or a signed name written over its
/// own, made it trusted. Every process is a changed copy of ping.exe that this test started.
/// </summary>
[Collection("Exclusive suspension ledger")]
public sealed class RunningFileTests : IDisposable
{
    private static readonly string Ping = Path.Combine(Environment.SystemDirectory, "ping.exe");
    private readonly string _dir = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "bruce-running-file-" + Guid.NewGuid().ToString("N"))).FullName;
    private readonly List<Process> _children = new();
    private readonly List<BruceHost> _hosts = new();

    public void Dispose()
    {
        foreach (var h in _hosts) { try { h.Dispose(); } catch { } }
        foreach (var c in _children)
        {
            try { ResponseManager.ResumeProcess(c.Id); } catch { }
            try { if (!c.HasExited) { c.Kill(); c.WaitForExit(5000); } } catch { }
            c.Dispose();
        }
        try { Directory.Delete(_dir, recursive: true); } catch { }
    }

    private string At(string name) => Path.Combine(_dir, name);

    /// <summary>ping.exe with bytes added at its end: it runs, and no signature covers it any more.</summary>
    private Process StartUnsigned(string name)
    {
        File.Copy(Ping, At(name));
        using (var fs = new FileStream(At(name), FileMode.Append)) fs.Write(new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 });
        var child = Process.Start(new ProcessStartInfo(At(name), "-n 120 127.0.0.1") { CreateNoWindow = true, UseShellExecute = false })!;
        _children.Add(child);
        Assert.True(SpinWait.SpinUntil(() => ResponseManager.IsFrozen(child.Id) == false, 10_000));
        return child;
    }

    private static DateTime Created(Process p) => ContainmentGuard.CreatedUtc(p.Id)!.Value;
    private static string Sha(string file) => Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(file)));

    /// <summary>A signed program of this PC under a name of its own, running; null when a copy of none counts as signed here.</summary>
    private Process? StartSigned(string name)
    {
        File.Copy(Ping, At(name));
        if (AuthenticodeVerifier.Inspect(At(name)).State != SignatureState.Signed) return null;
        var child = Process.Start(new ProcessStartInfo(At(name), "-n 120 127.0.0.1") { CreateNoWindow = true, UseShellExecute = false })!;
        _children.Add(child);
        Assert.True(SpinWait.SpinUntil(() => ResponseManager.IsFrozen(child.Id) == false, 10_000));
        return child;
    }

    [Fact]
    public void A_signature_counts_for_a_process_only_when_its_own_file_carries_it()
    {
        // While its signature was read, a program could put a genuine file at its path and its own back afterwards: the path was the
        // same before and after. What is read then is the genuine file, for a process that is not running it.
        var evil = StartUnsigned("evil.exe");
        var genuine = StartSigned("genuine.exe");
        if (genuine is null) return;
        var ofEvil = RunningImageFile.Of(evil.Id)!;

        Assert.Equal((SignatureState.Unverified, (string?)null), AuthenticodeVerifier.Inspect(At("genuine.exe"), ofEvil));
        Assert.True(ofEvil.WasAnother);
        Assert.Equal(SignatureState.NotSigned, AuthenticodeVerifier.Inspect(At("evil.exe"), RunningImageFile.Of(evil.Id)).State);

        var ofGenuine = RunningImageFile.Of(genuine.Id)!;
        Assert.Equal(SignatureState.Signed, AuthenticodeVerifier.Inspect(At("genuine.exe"), ofGenuine).State);
        Assert.False(ofGenuine.WasAnother);
    }

    [Fact]
    public void A_file_that_may_be_read_and_not_executed_in_a_folder_a_user_can_write_is_not_taken_for_the_process()
    {
        // The way out of the comparison: the genuine file put at the path gets an access list that refuses the handle the kernel wants.
        var genuine = StartSigned("genuine.exe");
        if (genuine is null) return;
        var file = new FileInfo(At("genuine.exe"));
        var access = file.GetAccessControl();
        access.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(System.Security.Principal.WindowsIdentity.GetCurrent().User!,
            System.Security.AccessControl.FileSystemRights.ExecuteFile, System.Security.AccessControl.AccessControlType.Deny));
        file.SetAccessControl(access);
        Assert.Equal(SignatureState.Unverified, AuthenticodeVerifier.Inspect(At("genuine.exe"), RunningImageFile.Of(genuine.Id)).State);
    }

    [Fact]
    public void An_ordinary_signed_program_keeps_its_standing_from_the_file_and_from_the_cache_and_when_it_is_renamed()
    {
        var child = StartSigned("tool.exe");
        if (child is null) return;
        Assert.True(ImageStanding.Of(0, At("tool.exe")).Signed);   // read by path alone first: not enough for the running one, which is read itself
        for (int i = 0; i < 3; i++)
        {
            var standing = ImageStanding.Of(child.Id, "");
            Assert.True(standing.Signed, standing.Describe());
        }
        File.Move(At("tool.exe"), At("renamed.exe"));
        Assert.True(ImageStanding.Of(child.Id, "").Signed);
    }

    [Fact]
    public void The_question_is_answered_for_a_file_and_left_open_for_a_process_that_is_gone()
    {
        var evil = StartUnsigned("one.exe");
        File.Copy(At("one.exe"), At("same-bytes.exe"));
        using var own = File.OpenHandle(At("one.exe"), FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        using var copy = File.OpenHandle(At("same-bytes.exe"), FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        var created = Created(evil);
        Assert.True(RunningImageFile.Compare(evil.Id, created, own, out _));
        Assert.False(RunningImageFile.Compare(evil.Id, created, copy, out _));
        Assert.Null(RunningImageFile.Compare(evil.Id, created.AddSeconds(-30), copy, out _));   // another process has the pid now
        Assert.Null(RunningImageFile.Compare(3_930_000, null, copy, out _));
    }

    [Fact]
    public void A_program_that_renamed_its_running_file_is_still_suspended_released_and_ended()
    {
        var child = StartUnsigned("evil.exe");
        var identity = new ProcessIdentity("evil.exe", Created(child));
        File.Move(At("evil.exe"), At("x1.tmp"));

        var suspended = ResponseManager.SuspendProcess(child.Id, identity);
        Assert.True(suspended.Ok, suspended.Message);
        Assert.True(SpinWait.SpinUntil(() => ResponseManager.IsFrozen(child.Id) == true, 10_000));
        var released = ResponseManager.ResumeProcess(child.Id, identity);
        Assert.True(released.Ok, released.Message);
        Assert.True(SpinWait.SpinUntil(() => ResponseManager.IsFrozen(child.Id) == false, 10_000));

        // The name alone still tells another program from it, and so does the start time.
        Assert.False(ResponseManager.KillProcess(child.Id, new ProcessIdentity("other.exe", Created(child))).Ok);
        Assert.False(ResponseManager.KillProcess(child.Id, new ProcessIdentity("evil.exe", Created(child).AddMinutes(-5))).Ok);
        Assert.False(child.HasExited);

        var ended = ResponseManager.KillProcess(child.Id, identity);
        Assert.True(ended.Ok, ended.Message);
        Assert.True(child.WaitForExit(10_000));
    }

    [Fact]
    public void A_signed_file_put_where_the_running_one_was_does_not_vouch_for_it()
    {
        var child = StartUnsigned("app.exe");
        string sha = Sha(At("app.exe"));
        File.Move(At("app.exe"), At("app.old"));
        File.Copy(Ping, At("app.exe"));
        var verifier = new AuthenticodeVerifier(new AllowlistConfig { Publishers = new[] { "Microsoft Windows" } });
        Assert.True(verifier.IsTrustedFile(At("app.exe")), "the file in its place has to be a trusted one for this test to mean anything");

        Assert.NotEqual(true, verifier.TrustOfProcess(child.Id));
        Assert.False(ImageStanding.Of(child.Id, "").Signed);
        Assert.Contains(sha, TriageCollector.RenderImageHash(child.Id, null));
        Assert.Contains("app.old", TriageCollector.RenderProcessSummary(child.Id, DateTime.UtcNow));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Enforce_mode_contains_a_program_that_renamed_itself_whatever_lies_at_its_old_path(bool signedFileInItsPlace)
    {
        var child = StartUnsigned("evil.exe");
        string sha = Sha(At("evil.exe"));
        File.Move(At("evil.exe"), At("x2.tmp"));
        if (signedFileInItsPlace) File.Copy(Ping, At("evil.exe"));
        var sink = new Sink();
        var host = Enforcing(sink);

        var start = Created(child);
        host.Submit(new Signal { Kind = SignalKind.ProcessStart, Pid = child.Id, ProcessName = "evil.exe", ImagePath = At("evil.exe"), TimestampUtc = start });
        host.Submit(new Signal { Kind = SignalKind.FileCreate, Pid = child.Id, TimestampUtc = start.AddMilliseconds(1), FilePath = @"C:\Users\u\AppData\Local\Google\Chrome\User Data\Default\Login Data" });
        host.Submit(new Signal { Kind = SignalKind.FileCreate, Pid = child.Id, TimestampUtc = start.AddMilliseconds(2), FilePath = @"C:\Users\u\AppData\Local\Temp\loot.zip" });

        Assert.True(SpinWait.SpinUntil(() => ResponseManager.IsFrozen(child.Id) == true, 15_000), "it was not frozen: " + Threads(child.Id) + " | " + sink.Text());
        var row = host.ListProfiles(false).First(p => p.Pid == child.Id);
        Assert.False(row.Trusted);
        Assert.Equal("unsigned", row.Signature);
        Assert.Equal(sha, row.Sha256, ignoreCase: true);
    }

    private static string Threads(int pid)
    {
        try
        {
            using var p = Process.GetProcessById(pid);
            return $"exited={p.HasExited} " + string.Join(",", p.Threads.Cast<ProcessThread>().Select(t => { try { return $"{t.Id}:{t.ThreadState}/{(t.ThreadState == System.Diagnostics.ThreadState.Wait ? t.WaitReason.ToString() : "")}"; } catch (Exception ex) { return ex.GetType().Name; } }));
        }
        catch (Exception ex) { return ex.Message; }
    }

    /// <summary>The engine with the lookups the service uses, and the shipped rule for a high score with the suspend only: no firewall.</summary>
    private BruceHost Enforcing(Sink sink)
    {
        var log = new Logger(sink, TextWriter.Null, null);
        var verifier = new AuthenticodeVerifier(new AllowlistConfig { Publishers = new[] { "Microsoft Windows" } });
        var engine = new DetectionEngine(new EngineOptions { WarnThreshold = 40, QuarantineThreshold = 70, TrustDiscount = 30 }, verifier.IsTrusted, new EngineDependencies
        {
            ResolveProcessName = null, Standing = ImageStanding.Of, ProcessCreated = ContainmentGuard.CreatedUtc, RunningImage = ContainmentGuard.RunningImage,
            ProcessTrust = verifier.TrustOfProcess, TrustedPublisher = verifier.IsAllowlistedPublisher,
            ImageHash = path => File.Exists(path) ? Sha(path) : null
        });
        var host = new BruceHost(engine, new ResponseManager(log, verifier), new NullScanner(), log, new BruceHostOptions
        {
            StartMonitors = false, EnableExtendedMonitors = false, MonitorOnly = false,
            Playbook = new Playbook(new[] { new PlaybookRule { Name = "t", MinScore = 70, RequireUntrusted = true, Actions = new[] { PlaybookAction.Suspend } } })
        });
        _hosts.Add(host);
        host.Start();
        return host;
    }

    private sealed class NullScanner : IMemoryScanner { public IReadOnlyList<string> Scan(int pid) => Array.Empty<string>(); }

    private sealed class Sink : IEventSink
    {
        private readonly List<BruceEvent> _events = new();
        public void Emit(BruceEvent e) { lock (_events) _events.Add(e); }
        public string Text() { lock (_events) return string.Join(" | ", _events.Select(e => $"{e.Level} {e.Trigger} {e.Score} {e.Message}")); }
        public void Dispose() { }
    }

    // ---- the name a process keeps in its own memory

    [StructLayout(LayoutKind.Sequential)]
    private struct BasicInformation { public IntPtr Exit, Peb, Affinity, Priority, Pid, Parent; }
    [DllImport("ntdll.dll")]
    private static extern int NtQueryInformationProcess(IntPtr process, int kind, out BasicInformation info, int length, out int returned);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool ReadProcessMemory(IntPtr process, IntPtr at, byte[] buffer, nint size, out nint read);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool WriteProcessMemory(IntPtr process, IntPtr at, byte[] buffer, nint size, out nint written);

    private static byte[] Read(Process p, IntPtr at, int size)
    {
        var buffer = new byte[size];
        Assert.True(ReadProcessMemory(p.Handle, at, buffer, size, out _), "the child's memory could not be read");
        return buffer;
    }

    private static IntPtr Pointer(Process p, IntPtr at) => (IntPtr)BitConverter.ToInt64(Read(p, at, 8));

    [Fact]
    public void A_signed_name_a_process_writes_over_its_own_does_not_make_it_trusted()
    {
        // A program does this to itself; here the test writes the same bytes into its own child.
        var child = StartUnsigned("a-program-whose-path-is-longer-than-the-one-it-claims.exe");
        var verifier = new AuthenticodeVerifier(new AllowlistConfig { Publishers = new[] { "Microsoft Windows" } });
        Assert.True(verifier.IsTrustedFile(Ping));
        Assert.Equal(false, verifier.TrustOfProcess(child.Id));

        IntPtr entry = IntPtr.Zero;
        Assert.True(SpinWait.SpinUntil(() =>
        {
            Assert.Equal(0, NtQueryInformationProcess(child.Handle, 0, out var info, Marshal.SizeOf<BasicInformation>(), out _));
            IntPtr loader = Pointer(child, info.Peb + 0x18);
            return loader != IntPtr.Zero && (entry = Pointer(child, loader + 0x10)) != IntPtr.Zero && Pointer(child, entry + 0x50) != IntPtr.Zero;
        }, 10_000), "the child never loaded");
        byte[] claim = System.Text.Encoding.Unicode.GetBytes(Ping + "\0");
        Assert.True(BitConverter.ToInt16(Read(child, entry + 0x48, 2)) > claim.Length);
        Assert.True(WriteProcessMemory(child.Handle, Pointer(child, entry + 0x50), claim, claim.Length, out _));
        Assert.True(WriteProcessMemory(child.Handle, entry + 0x48, BitConverter.GetBytes((short)(claim.Length - 2)), 2, out _));
        using (var asked = Process.GetProcessById(child.Id)) Assert.Equal(Ping, asked.MainModule!.FileName, ignoreCase: true);

        Assert.Equal(false, verifier.TrustOfProcess(child.Id));
        Assert.False(ImageStanding.Of(child.Id, "").Signed);
    }

    // ---- which file the engine reads

    [Fact]
    public void The_engine_reads_the_running_file_and_for_a_pid_that_passed_on_the_file_its_own_events_named()
    {
        const int pid = 71234;
        const string started = @"C:\Users\u\app.exe", moved = @"C:\Users\u\app.old", other = @"C:\Users\u\other.exe";
        var t0 = new DateTime(2026, 12, 20, 9, 0, 0, DateTimeKind.Utc);
        foreach (var (live, expected) in new ((string?, DateTime)?, string)[]
        {
            ((moved, t0), moved),
            ((other, t0.AddMinutes(1)), started),   // created later: the pid belongs to another process
            ((null, t0), ""),                       // it runs and its file cannot be named: nothing is read
            (null, started),                        // it has ended
        })
        {
            var read = new List<string>();
            var engine = new DetectionEngine(new EngineOptions { WarnThreshold = 20, QuarantineThreshold = 200 }, _ => false, new EngineDependencies
            {
                ResolveProcessName = null, RunningImage = _ => live, ImageHash = path => { read.Add(path); return "AA"; }
            });
            engine.Ingest(new Signal { Kind = SignalKind.ProcessStart, Pid = pid, ProcessName = "app.exe", ImagePath = started, TimestampUtc = t0 });
            engine.Ingest(new Signal { Kind = SignalKind.FileCreate, Pid = pid, TimestampUtc = t0.AddSeconds(1), FilePath = @"C:\Users\u\AppData\Local\Google\Chrome\User Data\Default\Login Data" });

            Assert.True(engine.SnapshotOne(pid)!.Score >= 20);
            Assert.Equal(expected, string.Join(",", read.Distinct()));
        }
    }
}
