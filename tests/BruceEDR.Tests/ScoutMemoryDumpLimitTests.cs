using System.Diagnostics;
using System.IO.MemoryMappedFiles;
using BruceEDR.Scout;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// A full memory dump holds the files a process maps as well as its own memory, so its size is judged by both. Only this test process
/// is measured here, and nothing is dumped.
/// </summary>
public sealed class ScoutMemoryDumpLimitTests : IDisposable
{
    private const long Mb = 1024 * 1024;
    private readonly string _dir = Links.NewDir();
    public void Dispose() => Links.Clean(_dir);

    [Theory]
    [InlineData(40, 300, 100_000, 128, null)]                 // an ordinary program: its images and mapped files are not its size
    [InlineData(200, 300, 100_000, 128, "private memory")]
    [InlineData(40, 513, 100_000, 128, "a dump would hold")]  // little memory of its own, one huge mapped file
    [InlineData(40, 300, 1_500, 128, "the disk has")]
    [InlineData(40, 300, null, 128, null)]
    public void A_dump_is_refused_for_what_it_would_really_hold(long privateMb, long committedMb, int? freeMb, int limitMb, string? why)
    {
        string? refusal = ScoutProcessActions.DumpRefusal(privateMb * Mb, committedMb * Mb, freeMb * Mb, limitMb);
        if (why is null) Assert.Null(refusal);
        else Assert.Contains(why, refusal);
    }

    [Fact]
    public void A_mapped_file_counts()
    {
        using var me = Process.GetCurrentProcess();
        using var map = MemoryMappedFile.CreateFromFile(Path.Combine(_dir, "mapped.bin"), FileMode.CreateNew, null, 300 * Mb);
        long before = ScoutProcessActions.CommittedBytes(me.SafeHandle)!.Value;
        using var view = map.CreateViewAccessor();
        long after = ScoutProcessActions.CommittedBytes(me.SafeHandle)!.Value;
        // Other tests allocate and free at the same time; 300 MB is far more than they move.
        Assert.InRange(after - before, 100 * Mb, 2000 * Mb);
    }

    [Fact]
    public void Only_the_newest_five_dump_files_stay()
    {
        for (int i = 0; i < 8; i++)
        {
            string f = Path.Combine(_dir, $"run-{i}.dmp");
            File.WriteAllText(f, "x");
            File.SetLastWriteTimeUtc(f, DateTime.UtcNow.AddMinutes(i - 10));
        }
        File.WriteAllText(Path.Combine(_dir, "other.txt"), "x");
        ScoutProcessActions.PruneDumpFiles(_dir);
        Assert.Equal(new[] { "other.txt", "run-3.dmp", "run-4.dmp", "run-5.dmp", "run-6.dmp", "run-7.dmp" },
            Directory.GetFiles(_dir).Select(Path.GetFileName).OrderBy(n => n, StringComparer.Ordinal));
    }
}
