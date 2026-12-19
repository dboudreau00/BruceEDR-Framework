using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Security;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// The agent's own file events must cost no disk access. In the 3.11.1 lab pass the idle agent ran at one full core: the
/// engine named the path of every file event it saw with <c>Path.GetFullPath</c>, which for a name with a tilde in it (every
/// Windows catalog file has some) asks the file system to expand a possible short name and so opens the file and each folder
/// above it. Those opens are file events of the agent's own, which came back as signals, which were named the same way.
/// </summary>
public sealed class OwnFileEventsTests
{
    private static DateTime At(int seconds) => new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc).AddSeconds(seconds);

    [Fact]
    public void A_spelled_path_resolves_dots_and_separators_and_nothing_else()
    {
        Assert.Equal(@"C:\ProgramData\BruceEDR\loot.zip", SafePaths.SpelledFullPath(@"C:\ProgramData\BruceEDR\..\BruceEDR\loot.zip"));
        Assert.Equal(@"C:\a\c\x", SafePaths.SpelledFullPath(@"C:\a\b\..\c\.\x"));
        // The same answer as Path.GetFullPath for a path with no tilde in it.
        string plain = @"C:\Windows\System32\drivers\etc\hosts";
        Assert.Equal(Path.GetFullPath(plain), SafePaths.SpelledFullPath(plain));
        // A tilde is kept as it is written, wherever it stands, and ".." still resolves around it.
        Assert.Equal(@"C:\Windows\System32\CatRoot\{F750E6C3}\Required-Package051420~31bf3856ad364e35~amd64~~10.0.22621.2283.cat",
            SafePaths.SpelledFullPath(@"C:\Windows\System32\..\System32\CatRoot\{F750E6C3}\Required-Package051420~31bf3856ad364e35~amd64~~10.0.22621.2283.cat"));
        // The character the call is given in a tilde's place is never one the path already holds.
        Assert.Equal("C:\\a\\\uE000~\uE001", SafePaths.SpelledFullPath("C:\\a\\\uE000~\uE001"));
    }

    [Fact]
    public void A_spelled_path_does_not_ask_the_file_system_for_a_short_name()
    {
        // The long name of a folder the file system has made a short alias for (BRUCED~1) is what the usual call turns the
        // alias into, by opening it. Where short names are not made (the volume has them off) there is nothing to expand and
        // the check below has nothing to show: it stops there.
        string root = Path.Combine(Path.GetTempPath(), "BruceEDR-own-file-" + Guid.NewGuid().ToString("N"));
        string longName = "BruceEDR-a-long-folder-name-for-a-short-alias";
        string folder = Path.Combine(root, longName);
        Directory.CreateDirectory(folder);
        try
        {
            string alias = Path.Combine(root, longName[..6].ToUpperInvariant() + "~1");
            string viaAlias = Path.Combine(alias, "file.bin");
            if (!Directory.Exists(alias)) return;
            if (string.Equals(Path.GetFullPath(viaAlias), viaAlias, StringComparison.OrdinalIgnoreCase)) return;   // not expanded here: no short names

            Assert.Equal(viaAlias, SafePaths.SpelledFullPath(viaAlias));
            Assert.DoesNotContain(longName, SafePaths.SpelledFullPath(viaAlias), StringComparison.OrdinalIgnoreCase);
        }
        finally { try { Directory.Delete(root, recursive: true); } catch { } }
    }

    [Fact]
    public void The_agents_own_file_events_are_dropped_before_their_path_is_read_and_score_nothing()
    {
        const int self = 4242;
        var engine = new DetectionEngine(new EngineOptions { WarnThreshold = 40, QuarantineThreshold = 70,
                OwnFolders = new[] { @"C:\ProgramData\BruceEDR" } }, _ => false,
            new EngineDependencies { ResolveProcessName = null, SelfPid = self });

        string catalog = @"C:\Windows\System32\CatRoot\{F750E6C3-38EE-11D1-85E5-00C04FC295EE}\Microsoft-Windows-Client-Desktop-Required-Package051420~31bf3856ad364e35~amd64~~10.0.22621.2283.cat";
        foreach (string path in new[] { catalog, catalog + ":WofCompressedData", @"C:\Users\lab\AppData\Local\Temp\loot.zip", @"C:\ProgramData\BruceEDR\sessions\a.gz" })
            Assert.Empty(engine.Ingest(new Signal { Kind = SignalKind.FileCreate, Pid = self, FilePath = path, Detail = "create", TimestampUtc = At(1) }));

        // The agent is not tracked as a program that did something.
        Assert.Null(engine.SnapshotOne(self));
    }
}
