using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Driver;
using BruceEDR.Response;
using BruceEDR.Security;
using BruceEDR.Telemetry;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>Takes every reader of the process, so nothing else may run beside it.</summary>
[CollectionDefinition("Every reader is busy", DisableParallelization = true)]
public sealed class BusyReadersCollection { }

/// <summary>
/// A program that locks 32 files of its own and starts them keeps every reader of <see cref="BoundedRead"/> busy. The containment guard
/// then took Windows' own programs for look-alikes that may be contained, and archives were not vaulted.
/// </summary>
[Collection("Every reader is busy")]
public sealed class BusyReadersTests : IDisposable
{
    private readonly string _dir = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "bruce-busy-" + Guid.NewGuid().ToString("N"))).FullName;
    public void Dispose() { try { Directory.Delete(_dir, recursive: true); } catch { } }

    [Fact]
    public void The_guard_and_the_vault_do_not_need_a_free_reader()
    {
        string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows), svchost = Path.Combine(Environment.SystemDirectory, "svchost.exe");
        string loot = Path.Combine(_dir, "loot.zip");
        File.WriteAllText(loot, "loot");
        using var letGo = new ManualResetEventSlim();
        var askers = Enumerable.Range(0, 32).Select(i => new Thread(() => BoundedRead.Try<string>($"busy|{_dir}\\{i}", () =>
        {
            letGo.Wait(TimeSpan.FromMinutes(2));
            throw new IOException("it never let go");
        }, out _)) { IsBackground = true }).ToArray();
        try
        {
            foreach (var a in askers) a.Start();
            // Reads that earlier tests left behind may hold a few places, so not all of these have one.
            Assert.True(SpinWait.SpinUntil(() => !BoundedRead.Try("busy|another", () => "read", out _), TimeSpan.FromSeconds(30)),
                "a reader was still free, so this test shows nothing");

            Assert.Null(ContainmentGuard.RiskInTime(svchost));
            Assert.Contains("protected Windows process", ContainmentGuard.Refusal(777_960, 1, new LiveProcess("explorer", Path.Combine(windows, "explorer.exe")), ContainmentGuard.RiskInTime));
            Assert.NotNull(ContainmentGuard.RiskInTime(loot));

            using var vault = new QuarantineVault(Path.Combine(_dir, "vault"));
            var response = new ResponseManager(new Logger(new NoSink(), TextWriter.Null, null), new AuthenticodeVerifier(new AllowlistConfig()), vault);
            Assert.Contains("1 of 1 staged archive(s) quarantined", response.Contain(new ProfileSnapshot
            {
                Pid = 3_820_200, ProcessName = "thief.exe", ImagePath = "", Score = 90, Trusted = false, Contained = true, SuspendedByAnalyst = true, Terminated = false,
                Reasons = Array.Empty<string>(), StagedArchives = new[] { loot }, FirstSeenUtc = DateTime.UtcNow, LastUpdatedUtc = DateTime.UtcNow
            }, alreadySuspended: true, autoKill: false, firewall: false).Summary);
            // Their callers have gone on without an answer before the reads end.
            foreach (var a in askers) Assert.True(a.Join(TimeSpan.FromSeconds(60)));
        }
        finally { letGo.Set(); }

        // Reads that ended without an answer do not keep the others out for the next minute.
        Assert.True(SpinWait.SpinUntil(() => BoundedRead.Try("busy|once more", () => "read", out string? answer) && answer == "read", TimeSpan.FromSeconds(30)));
    }

    [Fact]
    public void Who_can_write_into_the_folder_tells_a_windows_program_from_a_look_alike()
    {
        Assert.Null(KernelPolicy.WriteRiskOfFolder(Environment.SystemDirectory));
        Assert.Null(KernelPolicy.WriteRiskOfFolder(Environment.GetFolderPath(Environment.SpecialFolder.Windows)));
        Assert.NotNull(KernelPolicy.WriteRiskOfFolder(_dir));
        Assert.NotNull(KernelPolicy.WriteRiskOfFolder(Path.Combine(Environment.SystemDirectory, "no-such-folder-" + Guid.NewGuid().ToString("N"))));
        Assert.NotNull(KernelPolicy.WriteRiskOfFolder(@"C:\Windows.\System32"));
    }

    private sealed class NoSink : IEventSink { public void Emit(BruceEvent e) { } public void Dispose() { } }
}
