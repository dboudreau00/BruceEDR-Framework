using BruceEDR.Activity;
using BruceEDR.Core;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// "Group by Program" on the file map made one group per process that touched a shown file and drew them all: 2,000
/// compilers that each wrote and deleted a file were 15,000 nodes, a 3.3 second freeze per refresh and a picture 700,000
/// px tall. The groups are capped like every other grouping, the map stays near a node budget, and Radial, whose world grows
/// with the leaves (1.3 million px across at that size), turns itself into an outline above 300 nodes.
/// </summary>
public class FileMapCapTests
{
    private static readonly DateTime T0 = new(2026, 12, 7, 9, 0, 0, DateTimeKind.Utc);

    private static Signal Start(int pid, string name, double at)
        => new() { Kind = SignalKind.ProcessStart, Pid = pid, ParentPid = 0, ProcessName = name, TimestampUtc = T0.AddSeconds(at) };
    private static Signal Create(int pid, string path, double at)
        => new() { Kind = SignalKind.FileCreate, Pid = pid, FilePath = path, Detail = "create", TimestampUtc = T0.AddSeconds(at) };
    private static Signal Delete(int pid, string path, double at)
        => new() { Kind = SignalKind.FileDelete, Pid = pid, FilePath = path, Detail = "delete", TimestampUtc = T0.AddSeconds(at) };

    /// <summary>A build that starts <paramref name="programs"/> short-lived processes, each of which writes and deletes some files.</summary>
    private static ActivitySnapshot Build(int programs, Func<int, int> filesOf)
    {
        var m = new ActivityModel();
        for (int p = 1; p <= programs; p++)
        {
            int pid = 1000 + p * 4;
            m.Observe(Start(pid, $"cl{p % 37}.exe", p * 0.01));
            for (int i = 0; i < filesOf(p); i++)
            {
                string path = $@"C:\build\obj\p{p}\f{i}.obj";
                m.Observe(Create(pid, path, p * 0.01 + i * 0.001));
                m.Observe(Delete(pid, path, p * 0.01 + i * 0.001 + 0.0005));
            }
        }
        return m.Snapshot();
    }

    /// <summary>How many programs have a file on the map: one group each.</summary>
    private static int Programs(ActivitySnapshot snap) => snap.Files.Select(f => f.CreatorId).Distinct().Count();

    private static MapResult ByProgram(ActivitySnapshot snap, IReadOnlySet<string>? expanded = null)
        => FileMapBuilder.Build(snap, new FileMapOptions { GroupBy = FileGroupBy.Process, Filter = FileFilter.All, Expanded = expanded });

    [Fact]
    public void Two_Thousand_Programs_Make_Sixty_Groups_And_A_More_Node()
    {
        var snap = Build(2000, p => p == 1700 ? 15 : 10);   // about 18,000 files (the model keeps at most 20,000); the busiest program ran late
        Assert.True(snap.Files.Count >= 15000, $"setup made {snap.Files.Count} files");
        Assert.True(snap.Processes.Count >= 2000, $"setup made {snap.Processes.Count} processes");

        var r = ByProgram(snap);
        var groups = r.Root.Children.Where(c => c.Kind == MapKind.Group).ToList();
        var more = Assert.Single(r.Root.Children, c => c.Kind == MapKind.More);

        int programs = Programs(snap);
        Assert.True(programs >= 1500, $"setup made {programs} programs with files");
        Assert.Equal(60, groups.Count);
        Assert.Equal($"+{programs - 60:N0} more programs", more.Label);
        Assert.Equal(FileMapBuilder.MoreProgramsKey, more.Tag);
        Assert.Equal($"Showing 60 of {programs:N0} programs. Search or filter to narrow it.", r.Note);
        // The groups are ordered, so the cap keeps the programs worth reading: the one with the most files made the cut.
        Assert.Contains("pid " + (1000 + 1700 * 4), groups[0].Sub);
    }

    [Fact]
    public void The_Whole_Map_Stays_Near_The_Node_Budget_However_Many_Programs_There_Are()
    {
        var snap = Build(2000, _ => 10);

        int closed = ByProgram(snap).Root.Count();
        int opened = ByProgram(snap, new HashSet<string> { FileMapBuilder.MoreProgramsKey }).Root.Count();

        // Before: one group per program and 24 files each, 15,401 nodes at 20,000 files and 4,901 at 5,000.
        Assert.InRange(closed, 100, 1700);
        Assert.InRange(opened, 100, 1800);
    }

    [Fact]
    public void Opening_More_Programs_Stops_At_The_Hard_Cap_And_Says_So()
    {
        var snap = Build(2000, _ => 10);

        var r = ByProgram(snap, new HashSet<string> { FileMapBuilder.MoreProgramsKey });
        var more = Assert.Single(r.Root.Children, c => c.Kind == MapKind.More);

        int programs = Programs(snap);
        Assert.Equal(FileMapBuilder.MaxOpenedGroups, r.Root.Children.Count(c => c.Kind == MapKind.Group));
        Assert.Equal($"+{programs - 250:N0} more programs", more.Label);
        Assert.Contains("showing the first 250", more.Sub);
        Assert.Equal($"Showing 250 of {programs:N0} programs. Search or filter to narrow it.", r.Note);
    }

    [Fact]
    public void A_Session_With_Few_Programs_Is_Drawn_As_It_Always_Was()
    {
        var snap = Build(5, _ => 30);

        var r = ByProgram(snap);

        Assert.Equal(5, r.Root.Children.Count);
        Assert.DoesNotContain(r.Root.Children, c => c.Kind == MapKind.More);
        Assert.Equal("", r.Note);
        // Each group still keeps its 24 files and a "+N more" for the rest.
        Assert.All(r.Root.Children, g => Assert.Equal(24, g.Children.Count(c => c.Kind == MapKind.File)));
    }

    [Fact]
    public void Narrowing_The_Search_Brings_The_Programs_Back_Under_The_Cap()
    {
        var snap = Build(2000, _ => 10);

        var r = FileMapBuilder.Build(snap, new FileMapOptions { GroupBy = FileGroupBy.Process, Filter = FileFilter.All, Search = @"\p77\" });

        Assert.Single(r.Root.Children);
        Assert.Equal("", r.Note);
    }

    // ------------------------------------------------------------ Radial

    private static MapNode Fan(int children)
    {
        var root = new MapNode { Key = "root", Kind = MapKind.Root, Label = "root" };
        for (int i = 0; i < children; i++) root.Add(new MapNode { Key = "n" + i, Kind = MapKind.File, Label = "n" + i });
        return root;
    }

    private static (double, double) Box(MapNode n) => (n.Kind == MapKind.Root ? 150 : 120, 36);

    [Fact]
    public void Radial_Is_Laid_Out_As_An_Outline_Above_Three_Hundred_Nodes()
    {
        Assert.Equal(MapShape.Radial, MapLayout.EffectiveShape(MapShape.Radial, MapLayout.RadialMaxNodes));
        Assert.Equal(MapShape.Outline, MapLayout.EffectiveShape(MapShape.Radial, MapLayout.RadialMaxNodes + 1));
        Assert.Equal(MapShape.Flow, MapLayout.EffectiveShape(MapShape.Flow, 100000));
        Assert.Equal(MapShape.Outline, MapLayout.EffectiveShape(MapShape.Outline, 100000));

        var big = Fan(MapLayout.RadialMaxNodes);            // root + 300 = 301 nodes
        var asked = MapLayout.Arrange(MapShape.Radial, big, Box);
        var outline = MapLayout.Outline(Fan(MapLayout.RadialMaxNodes), Box);
        Assert.Equal(outline, asked);                        // what was drawn is the outline, not a ring 100,000 px wide
        Assert.True(asked.Width < 400, $"an outline is narrow, this was {asked.Width:F0} px");
    }

    [Fact]
    public void A_Small_Radial_Map_Is_Still_Radial()
    {
        var small = Fan(MapLayout.RadialMaxNodes - 1);       // 300 nodes
        var asked = MapLayout.Arrange(MapShape.Radial, small, Box);

        Assert.Equal(MapLayout.Radial(Fan(MapLayout.RadialMaxNodes - 1), Box), asked);
        Assert.True(asked.Width > 600);
    }

    [Fact]
    public void A_Hidden_Branch_Does_Not_Count_Toward_The_Limit()
    {
        var root = Fan(10);
        foreach (var c in root.Children) for (int i = 0; i < 40; i++) c.Add(new MapNode { Key = c.Key + "." + i, Kind = MapKind.File, Label = "x" });
        foreach (var c in root.Children) c.Collapsed = true;   // 411 nodes in the tree, 11 drawn

        Assert.Equal("", MapNotes.WithRadialLimit("", MapShape.Radial, root));
        Assert.Equal(MapShape.Radial, MapLayout.EffectiveShape(MapShape.Radial, root.Walk().Count()));
    }

    [Fact]
    public void The_Banner_Says_When_Radial_Was_Turned_Into_An_Outline()
    {
        var big = Fan(400);

        Assert.Equal("Radial is off above 300 nodes (this map has 401), so it is drawn as an outline.", MapNotes.WithRadialLimit("", MapShape.Radial, big));
        Assert.Equal("Showing 60 of 2,000 programs. Search or filter to narrow it. Radial is off above 300 nodes (this map has 401), so it is drawn as an outline.",
            MapNotes.WithRadialLimit("Showing 60 of 2,000 programs. Search or filter to narrow it.", MapShape.Radial, big));
        Assert.Equal("unchanged", MapNotes.WithRadialLimit("unchanged", MapShape.Outline, big));
        Assert.Equal("", MapNotes.WithRadialLimit("", MapShape.Radial, Fan(50)));
    }

    [Fact]
    public void Both_Maps_Say_It_And_The_Canvas_Stops_Pulsing_Above_Two_Thousand_Nodes()
    {
        string dir = Path.Combine(TeachingFixtures.RepoRoot(), "gui", "BruceEDR.Gui");
        Assert.Contains("MapNotes.WithRadialLimit(result.Note, _shape, result.Root)", File.ReadAllText(Path.Combine(dir, "ViewModels", "FileMapViewModel.cs")));
        Assert.Contains("MapNotes.WithRadialLimit(result.Note, _shape, result.Root)", File.ReadAllText(Path.Combine(dir, "ViewModels", "ProcessMapViewModel.cs")));

        // A flagged or melted node pulses for ever and each frame walks every node: past this many the map is still.
        string canvas = File.ReadAllText(Path.Combine(dir, "Views", "MapCanvas.cs"));
        Assert.Contains("private const int PulseMaxNodes = 2000;", canvas);
        Assert.Contains("Animate && _hasPulse && _nodes.Count < PulseMaxNodes", canvas);
    }
}
