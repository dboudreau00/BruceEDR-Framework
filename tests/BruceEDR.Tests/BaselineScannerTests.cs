using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Intel;
using BruceEDR.Security;
using Xunit;

namespace BruceEDR.Tests;

public sealed class BaselineScannerTests
{
    [Fact]
    public void BaselineScanner_Discovers_Live_Tree_Publishers_And_Builds_Safe_Watchlist_Rules()
    {
        var scan = BaselineScanner.Scan();
        Assert.NotEmpty(scan.Entries);
        Assert.True(scan.RunningProcessCount > 0);
        Assert.Contains(scan.Publishers, p => p.VerifiedAdminInstall && p.Name.Contains("Microsoft", StringComparison.OrdinalIgnoreCase));

        string tempFile = Path.Combine(Path.GetTempPath(), $"bruce-baseline-test-{Guid.NewGuid():N}.exe");
        File.WriteAllBytes(tempFile, new byte[] { 0x4D, 0x5A, 0x90, 0x00 });
        try
        {
            var adminApp = new BaselineEntry
            {
                ProcessName = "firefox.exe",
                DisplayName = "Mozilla Firefox",
                ImagePath = @"C:\Program Files\Mozilla Firefox\firefox.exe",
                IsRunning = true,
                IsInstalledApp = true,
                Signed = true,
                Publisher = "Mozilla Corporation",
                AdminOnly = true,
                ProtectedSystem = false
            };

            var userWritableApp = new BaselineEntry
            {
                ProcessName = Path.GetFileName(tempFile),
                DisplayName = "Portable Utility",
                ImagePath = tempFile,
                IsRunning = true,
                Signed = false,
                AdminOnly = false,
                ProtectedSystem = false
            };

            var sketchApp = new BaselineEntry
            {
                ProcessName = "sketchy-updater.exe",
                DisplayName = "Sketchy Updater",
                ImagePath = @"C:\ProgramData\Sketchy\sketchy-updater.exe",
                IsRunning = true,
                Signed = false,
                AdminOnly = false,
                ProtectedSystem = false
            };

            var protectedOs = new BaselineEntry
            {
                ProcessName = "csrss.exe",
                DisplayName = "Client Server Runtime Process",
                ImagePath = @"C:\Windows\System32\csrss.exe",
                IsRunning = true,
                Signed = true,
                Publisher = "Microsoft Windows",
                AdminOnly = true,
                ProtectedSystem = true
            };

            var existingTemplate = new WatchlistEntryConfig
            {
                Match = "name",
                Value = "mimikatz",
                Action = "quarantine",
                Enabled = false,
                Note = "template"
            };

            var merged = BaselineScanner.MergeWatchlistEntries(
                new[] { existingTemplate },
                new[]
                {
                    (adminApp, BaselineTrustChoice.Trusted),
                    (userWritableApp, BaselineTrustChoice.Trusted),
                    (sketchApp, BaselineTrustChoice.Untrusted),
                    (protectedOs, BaselineTrustChoice.Untrusted),
                });

            // Preserves existing template
            Assert.Contains(merged, e => e.Value == "mimikatz" && !e.Enabled);

            // Admin-only app trusted by path
            Assert.Contains(merged, e => e.Action == "allow" && e.Match == "path" && e.Value == adminApp.ImagePath);

            // User-writable app trusted by SHA-256 hash (never by hijacked path!)
            Assert.Contains(merged, e => e.Action == "allow" && e.Match == "hash" && e.Value.Length == 64);

            // Untrusted app quarantined on sight
            Assert.Contains(merged, e => e.Action == "quarantine" && e.Match == "path" && e.Value == sketchApp.ImagePath);

            // Protected system process refused for Untrusted
            Assert.DoesNotContain(merged, e => e.Value.Contains("csrss.exe", StringComparison.OrdinalIgnoreCase));

            // Every enabled entry compiles cleanly with 0 errors in Watchlist.Compile
            var errors = new List<string>();
            var compiled = Watchlist.Compile(merged, errors.Add);
            Assert.Empty(errors);
            Assert.Equal(3, compiled.Count);

            // InferExistingChoice round-trips all 3 states accurately
            Assert.Equal(BaselineTrustChoice.Trusted, BaselineScanner.InferExistingChoice(adminApp, merged));
            Assert.Equal(BaselineTrustChoice.Trusted, BaselineScanner.InferExistingChoice(userWritableApp, merged));
            Assert.Equal(BaselineTrustChoice.Untrusted, BaselineScanner.InferExistingChoice(sketchApp, merged));
            Assert.Equal(BaselineTrustChoice.Default, BaselineScanner.InferExistingChoice(protectedOs, merged));
        }
        finally
        {
            try { File.Delete(tempFile); } catch { }
        }
    }

    // ------------------------------------------------------------------ the operator's own watchlist rules

    private static BaselineEntry App(string name, string path, string publisher = "Contoso Ltd") => new()
    {
        ProcessName = name, DisplayName = name, ImagePath = path, IsRunning = true, IsInstalledApp = true,
        Signed = true, Publisher = publisher, AdminOnly = true,
    };

    private static WatchlistEntryConfig Rule(string match, string value, string action, int score = 0, bool enabled = true, string note = "mine")
        => new() { Match = match, Value = value, Action = action, Score = score, Enabled = enabled, Note = note };

    private static readonly BaselineEntry AnyDesk = App("AnyDesk.exe", @"C:\Program Files (x86)\AnyDesk\AnyDesk.exe");
    private static readonly BaselineEntry Firefox = App("firefox.exe", @"C:\Program Files\Mozilla Firefox\firefox.exe", "Mozilla Corporation");

    private static WatchAction? Decides(BaselineEntry program, IEnumerable<WatchlistEntryConfig> entries)
        => Watchlist.Compile(entries).Match(program.ProcessName, program.ImagePath, "", null, () => (program.Signed, program.Publisher))?.Action;

    [Fact]
    public void Marking_one_program_leaves_every_rule_the_operator_wrote_for_the_others_as_it_was()
    {
        // The set-up page lists what runs or is installed, so all of these are rows on it; only Firefox is marked.
        var own = new[]
        {
            Rule("path", AnyDesk.ImagePath, "warn", note: "tell me when it runs"),
            Rule("name", "rustdesk", "warn", note: "tell me when it runs"),
            Rule("path", @"C:\Program Files\Tool\tool.exe", "score", 20),
            Rule("path", @"C:\Program Files\Off\off.exe", "quarantine", enabled: false, note: "switched off by me"),
        };
        var rows = new[]
        {
            AnyDesk, App("rustdesk.exe", @"C:\Program Files\RustDesk\rustdesk.exe"), App("tool.exe", @"C:\Program Files\Tool\tool.exe"),
            App("off.exe", @"C:\Program Files\Off\off.exe"), Firefox,
        };
        // None of those rules is a mark this page makes, so the page shows none of these programs as Allowed or Untrusted.
        Assert.All(rows, r => Assert.Equal(BaselineTrustChoice.Default, BaselineScanner.InferExistingChoice(r, own)));

        var saved = BaselineScanner.MergeWatchlistEntries(own, new[] { (Firefox, BaselineTrustChoice.Trusted) });
        Assert.Equal(own, saved.Skip(1));                       // the same entries, in the same order
        // Before them: the first entry that matches decides, so a mark at the end would lose to a rule of the operator's for its name.
        Assert.Equal(("path", Firefox.ImagePath, "allow"), (saved[0].Match, saved[0].Value, saved[0].Action));
        Assert.Equal(5, saved.Length);
        Assert.Equal(WatchAction.Warn, Decides(AnyDesk, saved));   // it was contained on sight: the row's guess was written back as a rule
    }

    [Fact]
    public void Set_up_passes_only_the_programs_whose_mark_was_changed()
    {
        string vm = File.ReadAllText(TeachingFixtures.RepoFile("gui", "BruceEDR.Gui", "ViewModels", "SetupViewModel.cs"));
        Assert.Contains("BaselineItems.Where(r => r.Choice != r.LoadedChoice).Select(r => (r.Entry, r.Choice))", vm);
    }

    [Fact]
    public void A_new_mark_decides_for_its_program_and_taking_it_back_leaves_the_operators_own_rules()
    {
        // The first entry that matches decides: the operator's rules in force for this file make way.
        var own = new[]
        {
            Rule("path", AnyDesk.ImagePath, "warn"), Rule("path", AnyDesk.ImagePath, "score", 20),
            Rule("path", AnyDesk.ImagePath, "quarantine", enabled: false, note: "switched off by me"),
        };
        var allowed = BaselineScanner.MergeWatchlistEntries(own, new[] { (AnyDesk, BaselineTrustChoice.Trusted) });
        Assert.Equal(WatchAction.Allow, Decides(AnyDesk, allowed));
        Assert.Same(own[2], allowed[1]);                        // one that is switched off decides nothing, so it is kept
        Assert.Equal(2, allowed.Length);

        // Taken back: the mark goes, and a warn rule written beside it stays.
        var beside = allowed.Append(own[0]).ToArray();
        Assert.Equal(BaselineTrustChoice.Trusted, BaselineScanner.InferExistingChoice(AnyDesk, beside));
        Assert.Equal(new[] { own[2], own[0] }, BaselineScanner.MergeWatchlistEntries(beside, new[] { (AnyDesk, BaselineTrustChoice.Default) }));

        // A mark that was switched off on the Watchlist page is replaced by a new one, not kept beside it.
        var off = BaselineScanner.BuildWatchlistEntry(AnyDesk, BaselineTrustChoice.Trusted)!;
        off.Enabled = false;
        Assert.True(Assert.Single(BaselineScanner.MergeWatchlistEntries(new[] { off }, new[] { (AnyDesk, BaselineTrustChoice.Trusted) })).Enabled);
    }

    // ------------------------------------------------------------------ SHA-256 entries

    [Fact]
    public void A_hash_entry_costs_reading_the_one_file_it_was_made_from_and_no_other()
    {
        string dir = Path.Combine(Path.GetTempPath(), "bruce-baseline-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            string tool = Path.Combine(dir, "tool.exe"), other = Path.Combine(dir, "other.exe");
            File.WriteAllText(tool, "tool");
            File.WriteAllText(other, "other");
            BaselineEntry Unsigned(string path) => new() { ProcessName = Path.GetFileName(path), DisplayName = "x", ImagePath = path, IsRunning = true };

            // Both writers of a hash entry put the file's path in its note: the set-up page and the Dashboard's Allow.
            var bySetup = BaselineScanner.BuildWatchlistEntry(Unsigned(tool), BaselineTrustChoice.Trusted)!;
            var byDashboard = Rule("hash", bySetup.Value, "allow", note: tool + ": " + SetupReset.DashboardAllowNote + " on 2026-12-23");
            foreach (var entry in new[] { bySetup, byDashboard })
            {
                var read = new List<string>();
                string Sha(string path) { read.Add(path); return path == tool ? bySetup.Value : new string('b', 64); }
                Assert.Equal(BaselineTrustChoice.Trusted, BaselineScanner.InferExistingChoice(Unsigned(tool), new[] { entry }, Sha));
                Assert.Equal(BaselineTrustChoice.Default, BaselineScanner.InferExistingChoice(Unsigned(other), new[] { entry }, Sha));
                Assert.Equal(new[] { tool }, read);             // set-up asks this for every program on the PC, on the window's thread

                // The file changed since: the entry does not cover it any more, and the page says so.
                Assert.Equal(BaselineTrustChoice.Default, BaselineScanner.InferExistingChoice(Unsigned(tool), new[] { entry }, _ => new string('c', 64)));

                // Another mark for that program takes the old one with it, or the first entry would still allow it.
                var untrusted = BaselineScanner.MergeWatchlistEntries(new[] { entry }, new[] { (Unsigned(tool), BaselineTrustChoice.Untrusted) });
                Assert.Equal("quarantine", Assert.Single(untrusted).Action);
            }

            // One written by hand names no file: it is not looked up, and it is kept as it is.
            var byHand = Rule("hash", new string('a', 64), "allow", note: "build 12");
            Assert.Equal(BaselineTrustChoice.Default, BaselineScanner.InferExistingChoice(Unsigned(tool), new[] { byHand }, _ => throw new InvalidOperationException("read")));
            Assert.Same(byHand, BaselineScanner.MergeWatchlistEntries(new[] { byHand }, new[] { (Unsigned(tool), BaselineTrustChoice.Untrusted) })[0]);
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }
}
