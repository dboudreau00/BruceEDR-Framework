using BruceEDR.Activity;
using BruceEDR.Core;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>The history the maps draw: processes listed at start, programs in churn folders, files made again, calmed verdicts.</summary>
public sealed class GuiAuditMapTests
{
    private static readonly DateTime T0 = new(2026, 12, 18, 12, 0, 0, DateTimeKind.Utc);
    private static readonly DateTime Boot = T0.AddDays(-3);

    private static Signal Rundown(int pid, string name, int ppid = 0) => new()
    {
        Kind = SignalKind.ProcessStart, Detail = ProcessRundown.Detail, Pid = pid, ParentPid = ppid, ProcessName = name,
        ImagePath = @"C:\Tools\" + name, CommandLine = name + " --serve", TimestampUtc = Boot, ProcessCreatedUtc = Boot,
    };

    private static Signal Start(int pid, int ppid, string name, double at, string? image = null) => new()
    {
        Kind = SignalKind.ProcessStart, Pid = pid, ParentPid = ppid, ProcessName = name, ImagePath = image ?? "",
        TimestampUtc = T0.AddSeconds(at),
    };

    private static Signal File(SignalKind kind, int pid, string path, double at) => new()
    {
        Kind = kind, Pid = pid, FilePath = path, Detail = kind == SignalKind.FileCreate ? "create" : "delete", TimestampUtc = T0.AddSeconds(at),
    };

    private static ActivitySnapshot Feed(params Signal[] signals)
    {
        var model = new ActivityModel();
        foreach (var s in signals) model.Observe(s);
        return model.Snapshot();
    }

    [Theory]
    [InlineData(0)]   // the list entry first
    [InlineData(1)]   // a child of the process first
    [InlineData(2)]   // one of its own events first
    public void A_process_running_before_monitoring_has_its_real_start_in_every_order(int order)
    {
        var listed = Rundown(500, "implant.exe");
        var child = Start(900, 500, "cmd.exe", 1);
        var own = File(SignalKind.FileCreate, 500, @"C:\Temp\a.bin", 1);
        var snap = order == 0 ? Feed(listed, child) : order == 1 ? Feed(child, listed) : Feed(own, listed);

        var node = Assert.Single(snap.Processes, p => p.Pid == 500);
        Assert.Equal(Boot, node.StartUtc);
        Assert.Equal("implant.exe --serve", node.CommandLine);
    }

    [Fact]
    public void The_run_starts_with_its_first_activity_not_when_the_oldest_process_did()
    {
        var snap = Feed(Rundown(500, "old.exe"), Start(900, 500, "new.exe", 5), Start(901, 500, "newer.exe", 8));
        Assert.Equal(T0.AddSeconds(5), snap.StartedUtc);
    }

    [Theory]
    [InlineData(@"C:\Users\u\AppData\Local\Cache\evil.exe")]
    [InlineData(@"C:\$Recycle.Bin\evil.exe")]
    public void A_program_that_ran_is_shown_whatever_its_folder_is_called(string path)
    {
        var snap = Feed(Start(900, 0, "evil.exe", 1, path), File(SignalKind.FileDelete, 900, path, 5));
        var file = Assert.Single(snap.Files, f => f.Path == path);
        Assert.False(file.Noisy);
        Assert.Equal(1, FileMapBuilder.Count(snap).Melted);
    }

    [Fact]
    public void A_file_deleted_and_made_again_is_not_drawn_as_gone()
    {
        const string path = @"C:\Source\main.cs";
        var snap = Feed(Start(900, 0, "git.exe", 0), File(SignalKind.FileDelete, 900, path, 1), File(SignalKind.FileCreate, 900, path, 2));
        var file = Assert.Single(snap.Files, f => f.Path == path);
        var leaf = FileMapBuilder.LeafFor(file, snap.Processes.ToDictionary(p => p.Id));
        Assert.False(leaf.Strike);
        Assert.False(leaf.Ghost);
        Assert.EndsWith(", then made again", leaf.Sub);
    }

    [Fact]
    public void A_signed_program_the_signature_calmed_is_not_counted_as_flagged()
    {
        Assert.False(ProcessInfo.IsFlagged(60, true, "safe", "Flagged"));
        Assert.True(ProcessInfo.IsFlagged(60, true, "watch", "Flagged"));
        Assert.True(ProcessInfo.IsFlagged(60, false, "watch", "Flagged"));
        Assert.True(ProcessInfo.IsFlagged(60, true, "safe", "Terminated"));
    }
}
