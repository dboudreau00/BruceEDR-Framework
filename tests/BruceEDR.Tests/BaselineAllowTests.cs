using System.Xml.Linq;
using BruceEDR.Configuration;
using BruceEDR.Detection;
using BruceEDR.Security;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// The set-up page's per-program "Allowed (never scored)" mark (BaselineScanner.BuildWatchlistEntry) and its "Allow signed apps"
/// button: they never cover a program that runs scripts, and a signed per-user program is named by its path and publisher, as the
/// Dashboard's Allow names it. Entries are built from invented paths; nothing is scanned.
/// </summary>
public sealed class BaselineAllowTests
{
    private static BaselineEntry Entry(string path, bool signed, string publisher = "", bool adminOnly = false) => new()
    {
        ProcessName = Path.GetFileName(path), DisplayName = Path.GetFileNameWithoutExtension(path), ImagePath = path,
        IsRunning = true, Signed = signed, Publisher = publisher, AdminOnly = adminOnly,
    };

    [Theory]
    [InlineData(@"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", true)]
    [InlineData(@"C:\Windows\System32\msiexec.exe", true)]
    [InlineData(@"C:\Users\alex\AppData\Local\Programs\Python\Python312\python.exe", false)]
    [InlineData(@"C:\Program Files\nodejs\node.exe", true)]
    public void A_program_that_runs_scripts_is_never_marked_allowed_even_signed_and_installed(string path, bool adminOnly)
    {
        var entry = Entry(path, signed: true, publisher: "Some Publisher", adminOnly: adminOnly);
        Assert.True(entry.RunsScripts);
        Assert.Null(BaselineScanner.BuildWatchlistEntry(entry, BaselineTrustChoice.Trusted));
        Assert.Empty(BaselineScanner.MergeWatchlistEntries(null, new[] { (entry, BaselineTrustChoice.Trusted) }));
    }

    [Fact]
    public void A_signed_per_user_program_is_allowed_by_its_path_and_publisher_so_its_updates_stay_allowed()
    {
        var entry = Entry(@"C:\Users\alex\AppData\Local\Discord\app-1.0.9\Discord.exe", signed: true, publisher: "Discord Inc.");
        Assert.False(entry.RunsScripts);
        var built = BaselineScanner.BuildWatchlistEntry(entry, BaselineTrustChoice.Trusted)!;
        Assert.Equal(("path", entry.ImagePath, "Discord Inc.", "allow"), (built.Match, built.Value, built.Signer, built.Action));
        Assert.Contains(SetupReset.BaselineNoteTag, built.Note);
        Assert.Contains("signed by Discord Inc.", built.Note);
        Assert.Equal(1, Watchlist.Compile(new[] { built }).Count);
        // Read back as the mark it is, so the set-up page shows it Allowed again.
        Assert.Equal(BaselineTrustChoice.Trusted, BaselineScanner.InferExistingChoice(entry, new[] { built }));
    }

    [Fact]
    public void An_admin_installed_program_keeps_its_plain_path_entry()
    {
        var built = BaselineScanner.BuildWatchlistEntry(Entry(@"C:\Program Files\Mozilla Firefox\firefox.exe", true, "Mozilla Corporation", adminOnly: true),
                                                        BaselineTrustChoice.Trusted)!;
        Assert.Equal(("path", ""), (built.Match, built.Signer));
    }

    [Fact]
    public void Untrusted_is_unchanged_a_program_that_runs_scripts_can_still_be_contained_on_sight()
    {
        var built = BaselineScanner.BuildWatchlistEntry(Entry(@"C:\Tools\autohotkey.exe", signed: false), BaselineTrustChoice.Untrusted)!;
        Assert.Equal("quarantine", built.Action);
    }

    private static string Gui(params string[] parts)
        => File.ReadAllText(TeachingFixtures.RepoFile(new[] { "gui", "BruceEDR.Gui" }.Concat(parts).ToArray()));

    [Fact]
    public void The_set_up_page_says_what_the_mark_does_and_never_offers_it_for_a_program_that_runs_scripts()
    {
        XNamespace wpf = "http://schemas.microsoft.com/winfx/2006/xaml/presentation";
        var setup = XDocument.Parse(Gui("Views", "SetupView.xaml"));
        var chip = setup.Descendants(wpf + "Button").Single(b => (string?)b.Attribute("Command") == "{Binding SetTrustedCommand}");
        Assert.Equal("Allowed (never scored)", (string?)chip.Attribute("Content"));
        Assert.Equal("Allowed (never scored)", (string?)chip.Attribute("AutomationProperties.Name"));
        Assert.Equal("{Binding TrustedTooltip}", (string?)chip.Attribute("ToolTip"));
        Assert.Equal("True", (string?)chip.Attribute("ToolTipService.ShowOnDisabled"));
        Assert.DoesNotContain(setup.Descendants(wpf + "Button"), b => (string?)b.Attribute("Content") == "Trusted");
        Assert.Contains(setup.Descendants(wpf + "TextBlock"), t => (string?)t.Attribute("Text") == "Allow signed apps");

        string vm = Gui("ViewModels", "SetupViewModel.cs");
        Assert.Contains("if (value == BaselineTrustChoice.Trusted && _entry.RunsScripts) return;", vm);
        Assert.Contains("if (row.Entry.RunsScripts) continue;", vm);
        Assert.Contains("public bool CanMarkTrusted => !_entry.RunsScripts;", vm);
    }
}
