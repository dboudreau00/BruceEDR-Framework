using BruceEDR.Activity;
using BruceEDR.Core;
using BruceEDR.Gui.ViewModels;
using BruceEDR.Response;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// Releasing a contained process did not bring back the files containment had moved to the vault, and nothing in the app listed them
/// (usage review U12). The inspector now lists the selected process's vaulted files and restores them through the vault, and Release
/// says when there are some. ViewModels/Status/VaultFiles.cs is compiled into this project; these use a real vault in a temp folder
/// with harmless files and invented pids.
/// </summary>
public sealed class GuiVaultFilesTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "gui-vault-" + Guid.NewGuid().ToString("N"));
    private static readonly DateTime T0 = new(2026, 12, 18, 9, 0, 0, DateTimeKind.Utc);
    private const int Pid = 48_211;            // invented: never a live process here

    public GuiVaultFilesTests() => Directory.CreateDirectory(_root);
    public void Dispose() { try { Directory.Delete(_root, true); } catch { /* a temp folder */ } }

    private string Staged(string name, string content = "quarterly numbers")
    {
        string dir = Path.Combine(_root, "staging");
        Directory.CreateDirectory(dir);
        string path = Path.Combine(dir, name);
        File.WriteAllText(path, content);
        return path;
    }

    private (QuarantineVault Vault, ManualClock Clock) NewVault()
    {
        var clock = new ManualClock(T0);
        return (new QuarantineVault(Path.Combine(_root, "vault"), clock), clock);
    }

    [Fact]
    public void Only_This_Processes_Files_Since_It_Started_And_Not_Yet_Restored_Are_Listed()
    {
        var (vault, clock) = NewVault();
        using var owned = vault;
        vault.Store(Staged("before.zip"), "staged by pid 48211", Pid, "tool.exe");            // an earlier process with the same pid
        clock.Advance(TimeSpan.FromMinutes(10));
        var mine = vault.Store(Staged("mine.zip"), "staged by pid 48211", Pid, "tool.exe")!;
        vault.Store(Staged("other.zip"), "staged by pid 48212", Pid + 1, "other.exe");
        var restored = vault.Store(Staged("done.zip"), "staged by pid 48211", Pid, "tool.exe")!;
        Assert.True(vault.Restore(restored.Id, restored.OriginalPath, out _));

        var listed = VaultFiles.Of(vault.List(), Pid, T0.AddMinutes(9));
        Assert.Equal(mine.Id, Assert.Single(listed).Id);
        Assert.Empty(VaultFiles.Of(vault.List(), 0, T0));                                     // no pid, no files
    }

    [Fact]
    public async Task Restore_Files_Asks_First_Then_Puts_Each_File_Back_Through_The_Vault_And_Says_What_Happened()
    {
        var (vault, _) = NewVault();
        using var __ = vault;
        string a = Staged("a.zip", "first"), b = Staged("b.zip", "second");
        vault.Store(a, "staged", Pid, "tool.exe");
        vault.Store(b, "staged", Pid, "tool.exe");
        Assert.False(File.Exists(a));
        File.WriteAllText(b, "a new file now sits where b was");                            // restore never overwrites

        IReadOnlyList<VaultFileRow>? asked = null;
        bool answer = false;
        var panel = new VaultFilesViewModel { Confirm = files => { asked = files; return Task.FromResult(answer); } };
        await panel.ShowAsync(new EngineVault(vault), Pid, T0, "BruceEDR");
        Assert.Equal(new[] { "a.zip", "b.zip" }, panel.Files.Select(f => f.Name));
        Assert.Equal(a, panel.Files[0].OriginalPath);
        Assert.True(panel.ShowRestore && panel.CanRestore);
        Assert.Equal(VaultFiles.EngineNote, panel.Note);
        Assert.Equal("2 files this process staged are in the vault.", panel.Heading);

        await panel.RestoreAsync();                                                           // answered Cancel
        Assert.NotNull(asked);
        Assert.False(File.Exists(a));
        Assert.Equal("", panel.Result);

        answer = true;
        await panel.RestoreAsync();
        Assert.Equal("first", File.ReadAllText(a));
        Assert.Equal("a new file now sits where b was", File.ReadAllText(b));
        Assert.Contains("a.zip: restored to " + a, panel.Result);
        Assert.Contains("b.zip: not restored: destination already exists", panel.Result);
        Assert.Equal(new[] { "b.zip" }, panel.Files.Select(f => f.Name));                     // the restored one left the list
    }

    [Fact]
    public async Task Files_Moved_After_The_Row_Was_Selected_Appear_And_The_Section_Stays_With_What_The_Restore_Did()
    {
        var (vault, _) = NewVault();
        using var __ = vault;
        var access = new EngineVault(vault);
        var question = new TaskCompletionSource<bool>();
        var panel = new VaultFilesViewModel { Confirm = _ => question.Task };
        var raised = new List<string?>();
        panel.PropertyChanged += (_, e) => raised.Add(e.PropertyName);

        await panel.ShowAsync(access, Pid, T0, "BruceEDR");                   // selected when its verdict arrived
        Assert.False(panel.HasSection);
        string file = Staged("report.zip");
        vault.Store(file, "staged", Pid, "tool.exe");                         // containment gets to the files afterwards
        await panel.ShowAsync(access, Pid, T0, "BruceEDR");
        Assert.True(panel.HasSection && panel.CanRestore);

        var restoring = panel.RestoreAsync();
        await panel.ShowAsync(access, Pid, T0, "BruceEDR");                   // the row's state changed while the question was open
        question.SetResult(true);
        await restoring;
        Assert.True(File.Exists(file));
        Assert.False(panel.HasFiles || panel.ShowRestore);
        Assert.True(panel.HasSection);
        Assert.Contains("restored to " + file, panel.Result);
        Assert.Equal("No file this process staged is in the vault any more.", panel.Heading);
        Assert.Contains(nameof(panel.HasSection), raised);

        await panel.ShowAsync(access, Pid, T0, "BruceEDR");
        Assert.True(panel.HasSection);                                        // read again: still the same process
        await panel.ShowAsync(access, Pid, T0.AddHours(1), "BruceEDR");
        Assert.False(panel.HasSection);                                       // the next process with that pid
    }

    [Fact]
    public async Task The_Services_Vault_Is_Read_From_Its_Manifest_Listed_And_Never_Restored_Here()
    {
        var (vault, _) = NewVault();
        string dir = vault.VaultDirectory;
        vault.Store(Staged("kept.zip"), "staged", Pid, "tool.exe");
        var gone = vault.Store(Staged("purged.zip"), "staged", Pid, "tool.exe")!;
        Assert.True(vault.Purge(gone.Id, out _));
        vault.Dispose();
        File.AppendAllText(Path.Combine(dir, VaultManifest.FileName), "not a row\r\n");
        var before = Directory.GetFileSystemEntries(dir, "*", SearchOption.AllDirectories).Select(f => (f, File.GetLastWriteTimeUtc(f))).ToList();

        var listed = VaultManifest.Read(dir);
        Assert.Equal("kept.zip", Path.GetFileName(Assert.Single(listed).OriginalPath));
        Assert.Equal(before, Directory.GetFileSystemEntries(dir, "*", SearchOption.AllDirectories).Select(f => (f, File.GetLastWriteTimeUtc(f))).ToList());
        Assert.Empty(VaultManifest.Read(Path.Combine(_root, "no-vault-here")));                 // nothing vaulted yet
        Assert.False(Directory.Exists(Path.Combine(_root, "no-vault-here")));                   // and nothing made to look

        var panel = new VaultFilesViewModel { Confirm = _ => throw new InvalidOperationException("never asked") };
        await panel.ShowAsync(new ServiceVault(dir), Pid, T0, "BruceEDR");
        Assert.Single(panel.Files);
        Assert.False(panel.ShowRestore);
        Assert.False(panel.CanRestore);
        Assert.Contains("the BruceEDR service's vault", panel.Note);
        Assert.Contains("schtasks /End /TN BruceEDRWatchdog, then sc stop BruceEDR", panel.Note);
        Assert.Contains("BruceEDR.exe --vault restore <id>", panel.Note);
        await panel.RestoreAsync();                                                           // does nothing, asks nothing
        Assert.False(new ServiceVault(dir).Restore("x", "y", out string why));
        Assert.Contains("service", why);
    }

    [Fact]
    public async Task A_Vault_That_Cannot_Be_Read_Hides_The_Section_And_Is_Logged()
    {
        var logged = new List<string>();
        var panel = new VaultFilesViewModel { Log = logged.Add };
        await panel.ShowAsync(new Broken(), Pid, T0, "BruceEDR");
        Assert.False(panel.HasFiles);
        Assert.Single(logged);
        await panel.ShowAsync(null, Pid, T0, "BruceEDR");
        Assert.False(panel.HasFiles);
    }

    private sealed class Broken : IVaultAccess
    {
        public IReadOnlyList<VaultEntry> List() => throw new IOException("access to the path is denied");
        public bool CanRestore => true;
        public bool Restore(string id, string destination, out string error) { error = "no"; return false; }
    }

    [Fact]
    public void Release_Says_When_Files_Stay_In_The_Vault_And_The_Inspector_Holds_The_Section()
    {
        Assert.Equal("1 file it staged is still in the vault: Restore files, under the process, puts it back.", VaultFiles.ReleaseOffer(1));
        Assert.StartsWith("3 files it staged", VaultFiles.ReleaseOffer(3));
        Assert.Equal(NoticeLevel.Done, ActionNotice.Classify(true, "pid 48211 resumed. " + VaultFiles.ReleaseOffer(1)));   // a release that worked stays green
        Assert.Equal(new[] { "Cancel", "Restore files" }, VaultFiles.ConfirmLabels);               // Cancel first: the default
        Assert.Equal("Restore files", VaultFiles.ConfirmLabels[VaultFiles.RestoreIndex]);

        string vm = File.ReadAllText(TeachingFixtures.RepoFile("gui", "BruceEDR.Gui", "ViewModels", "MainViewModel.cs"));
        Assert.Contains("ReleaseCommand = new RelayCommand(ReleaseSelected,", vm);
        string service = File.ReadAllText(TeachingFixtures.RepoFile("gui", "BruceEDR.Gui", "ViewModels", "MainViewModel.Service.cs"));
        Assert.Contains("VaultFiles.ReleaseOffer(files)", service);
        Assert.Contains("if (_composition?.Vault is { } own) return AccessTo(own, () => new EngineVault(own));", service);   // the vault of the engine that holds it
        Assert.Contains("return AccessTo(folder, () => new ServiceVault(folder));", service);
        Assert.Contains("defaultIndex: 0, cancelIndex: 0) == VaultFiles.RestoreIndex", service);

        string dash = File.ReadAllText(TeachingFixtures.RepoFile("gui", "BruceEDR.Gui", "Views", "DashboardView.xaml"));
        Assert.Contains("<v:VaultFilesPanel DataContext=\"{Binding DataContext.Vault, RelativeSource={RelativeSource AncestorType=UserControl}}\"/>", dash);
        string panel = File.ReadAllText(TeachingFixtures.RepoFile("gui", "BruceEDR.Gui", "Views", "VaultFilesPanel.xaml"));
        Assert.Contains("Command=\"{Binding RestoreCommand}\"", panel);
        Assert.Contains("Visibility=\"{Binding HasSection, Converter={StaticResource BoolToVis}}\"", panel);
        Assert.Contains("VaultFollowsState();", vm);
        Assert.Contains("&& e.Pid == SelectedThreat?.Pid) _ = ShowVaultFilesAsync();", vm);
        Assert.Contains("AutomationProperties.Name=\"Restore files\"", panel);
        Assert.Contains("Visibility=\"{Binding ShowRestore, Converter={StaticResource BoolToVis}}\"", panel);
        Assert.Contains("Text=\"{Binding OriginalPath}\"", panel);
    }
}
