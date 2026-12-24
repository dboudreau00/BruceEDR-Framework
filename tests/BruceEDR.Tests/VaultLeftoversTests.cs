using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Response;
using BruceEDR.Security;
using BruceEDR.Telemetry;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>What the vault says it took is gone from its place, and what it took is still there after a restart.</summary>
public sealed class VaultLeftoversTests : IDisposable
{
    private readonly string _dir = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "bruce-vault-left-" + Guid.NewGuid().ToString("N"))).FullName;
    private string VaultDir => Path.Combine(_dir, "vault");

    public void Dispose()
    {
        try { foreach (var f in Directory.EnumerateFiles(_dir, "*", SearchOption.AllDirectories)) File.SetAttributes(f, FileAttributes.Normal); } catch { }
        try { Directory.Delete(_dir, recursive: true); } catch { }
    }

    private string Write(string name, string text)
    {
        string path = Path.Combine(_dir, name);
        File.WriteAllText(path, text);
        return path;
    }

    private static ContainmentOutcome Contain(QuarantineVault vault, string archive)
        => new ResponseManager(new Logger(new NoSink(), TextWriter.Null, null), new AuthenticodeVerifier(new AllowlistConfig()), vault).Contain(new ProfileSnapshot
        {
            Pid = 3_820_300, ProcessName = "thief.exe", ImagePath = "", Score = 90, Trusted = false, Contained = true, SuspendedByAnalyst = true, Terminated = false,
            Reasons = Array.Empty<string>(), StagedArchives = new[] { archive }, FirstSeenUtc = DateTime.UtcNow, LastUpdatedUtc = DateTime.UtcNow
        }, alreadySuspended: true, autoKill: false, firewall: false);

    [Fact]
    public void A_read_only_archive_is_moved_to_the_vault_like_any_other()
    {
        string loot = Write("loot.zip", "stolen things");
        File.SetAttributes(loot, FileAttributes.ReadOnly);
        using var vault = new QuarantineVault(VaultDir);

        var outcome = Contain(vault, loot);

        Assert.False(File.Exists(loot));
        Assert.Equal(0, outcome.FailedSteps);
        Assert.Contains("1 of 1 staged archive(s) quarantined", outcome.Summary);
    }

    [Fact]
    public void An_archive_that_could_not_be_deleted_is_not_called_quarantined()
    {
        string loot = Write("loot.zip", "stolen things");
        using var vault = new QuarantineVault(VaultDir);
        // A file mapped into memory as a program's data cannot be deleted, although everybody shares it.
        using var fs = new FileStream(loot, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite | FileShare.Delete);
        using var map = System.IO.MemoryMappedFiles.MemoryMappedFile.CreateFromFile(fs, null, 0, System.IO.MemoryMappedFiles.MemoryMappedFileAccess.ReadWrite, HandleInheritability.None, leaveOpen: true);
        using var view = map.CreateViewAccessor();

        var outcome = Contain(vault, loot);

        Assert.True(File.Exists(loot), "the file could be deleted after all, so this test shows nothing");
        Assert.Equal(1, outcome.FailedSteps);
        Assert.Contains("0 of 1 staged archive(s) quarantined", outcome.Summary);
    }

    [Fact]
    public void An_item_stored_after_a_torn_last_line_can_be_restored_after_a_restart()
    {
        using (var v = new QuarantineVault(VaultDir)) Assert.NotNull(v.Store(Write("a.zip", "one"), "r", 1, "p.exe"));
        string manifest = Path.Combine(VaultDir, "manifest.jsonl");
        Assert.True(File.Exists(manifest));
        File.AppendAllText(manifest, "{\"Entry\":{\"Id\":\"2026");   // what a power cut in the middle of a row leaves
        string original = Write("documents.zip", "two"), id;
        using (var v = new QuarantineVault(VaultDir))
        {
            id = v.Store(original, "r", 2, "p.exe")!.Id;
            Assert.False(File.Exists(original));
        }

        using var again = new QuarantineVault(VaultDir);
        Assert.Equal(2, again.List().Count);
        Assert.Equal(1, again.MalformedManifestLines);
        Assert.True(again.Restore(id, original, out string why), why);
        Assert.Equal("two", File.ReadAllText(original));
    }

    private sealed class NoSink : IEventSink { public void Emit(BruceEvent e) { } public void Dispose() { } }
}
