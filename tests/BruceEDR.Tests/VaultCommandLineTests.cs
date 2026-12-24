using System.Text.Json;
using BruceEDR.Core;
using BruceEDR.Hosting;
using BruceEDR.Response;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// U12: <c>BruceEDR.exe --vault list</c> and <c>--vault restore &lt;id&gt;</c> with no engine running. Before, the only restore was the
/// console agent's, which cannot start while the app or the service monitors. A temp vault with a harmless text file, a config that
/// points at it, and a Local guard name of the test's own; nothing here touches the machine's lock or folders.
/// </summary>
public sealed class VaultCommandLineTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "bruce-vaultcli-" + Guid.NewGuid().ToString("N"));
    private readonly string _guard = @"Local\BruceEDR-Test-" + Guid.NewGuid().ToString("N");

    public VaultCommandLineTests() => Directory.CreateDirectory(_dir);

    public void Dispose() { try { Directory.Delete(_dir, recursive: true); } catch { } }

    private string VaultDir => Path.Combine(_dir, "quarantine");

    private string Config(bool vaultOn = true)
    {
        string path = Path.Combine(_dir, "bruce.config.json");
        File.WriteAllText(path, JsonSerializer.Serialize(new
        {
            response = new { mode = "monitor", useEncryptedVault = vaultOn, quarantineVaultPath = VaultDir }
        }));
        return path;
    }

    /// <summary>A harmless file put in the vault the way containment does it; returns its id and where it was.</summary>
    private (string Id, string Original) Vaulted(string name = "staged.zip", string text = "not a real archive")
    {
        string original = Path.Combine(_dir, "downloads", name);
        Directory.CreateDirectory(Path.GetDirectoryName(original)!);
        File.WriteAllText(original, text);
        using var vault = new QuarantineVault(VaultDir);
        var entry = vault.Store(original, "staged archive", 4242, "invented.exe");
        Assert.NotNull(entry);
        Assert.False(File.Exists(original));
        return (entry!.Id, original);
    }

    private (int Exit, string Output) Run(params string[] args)
    {
        var w = new StringWriter();
        int exit = VaultCommandLine.Run(Config(), args, w, _guard);
        return (exit, w.ToString());
    }

    [Fact]
    public void List_shows_each_item_with_its_id_and_where_it_came_from()
    {
        var (id, original) = Vaulted();
        var (exit, output) = Run("--vault", "list");

        Assert.Equal(0, exit);
        Assert.Contains(id, output);
        Assert.Contains(original, output);
        Assert.Contains("invented.exe", output);
        Assert.Contains("BruceEDR.exe --vault restore <id>", output);
    }

    [Fact]
    public void Items_taken_while_the_vault_was_on_are_listed_and_restored_after_it_was_switched_off()
    {
        var (id, original) = Vaulted();
        string config = Config();
        string json = File.ReadAllText(config);
        var node = System.Text.Json.Nodes.JsonNode.Parse(json)!.AsObject();
        node["response"]!["useEncryptedVault"] = false;
        File.WriteAllText(config, node.ToJsonString());
        int Ask(StringWriter w, params string[] args) => VaultCommandLine.Run(config, args, w, _guard);

        var said = new StringWriter();
        Assert.Equal(0, Ask(said, "--vault", "list"));
        Assert.Contains(id, said.ToString());
        Assert.Contains("switched off now", said.ToString());
        Assert.Equal(0, Ask(new StringWriter(), "--vault", "restore", id));
        Assert.True(File.Exists(original));
    }

    [Fact]
    public void An_empty_or_missing_vault_says_so_and_creates_nothing()
    {
        var (exit, output) = Run("--vault", "list");
        Assert.Equal(0, exit);
        Assert.Contains("empty", output);
        Assert.False(Directory.Exists(VaultDir));
    }

    [Fact]
    public void Restore_puts_the_file_back_where_it_was()
    {
        var (id, original) = Vaulted(text: "the bytes that were taken");
        var (exit, output) = Run("--vault", "restore", id);

        Assert.Equal(0, exit);
        Assert.Equal("the bytes that were taken", File.ReadAllText(original));
        Assert.Contains("Restored " + original, output);
        using var vault = new QuarantineVault(VaultDir);
        Assert.True(vault.Get(id)!.Restored);
    }

    [Fact]
    public void Restore_refuses_a_file_that_is_already_there_unless_forced_and_then_keeps_it_aside()
    {
        var (id, original) = Vaulted(text: "from the vault");
        File.WriteAllText(original, "a newer file the user put here");

        var (exit, output) = Run("--vault", "restore", id);
        Assert.Equal(1, exit);
        Assert.Contains("already", output);
        Assert.Contains("--force", output);
        Assert.Equal("a newer file the user put here", File.ReadAllText(original));

        (exit, output) = Run("--vault", "restore", id, "--force");
        Assert.Equal(0, exit);
        Assert.Equal("from the vault", File.ReadAllText(original));
        string aside = Assert.Single(Directory.GetFiles(Path.GetDirectoryName(original)!, "staged.zip.before-restore-*"));
        Assert.Equal("a newer file the user put here", File.ReadAllText(aside));
        Assert.Contains(aside, output);
    }

    [Fact]
    public void An_id_the_vault_does_not_hold_is_refused()
    {
        Vaulted();
        var (exit, output) = Run("--vault", "restore", "20200101T000000.0000000Z-00000099-deadbeef");
        Assert.Equal(1, exit);
        Assert.Contains("no item", output);
        Assert.Contains("--vault list", output);
    }

    [Theory]
    [InlineData(EngineHolder.DesktopApp, "Restore files")]
    [InlineData(EngineHolder.Service, "sc stop BruceEDR")]
    [InlineData(EngineHolder.Console, "vault restore")]
    public void While_an_engine_holds_the_vault_nothing_is_read_or_restored_and_it_says_where_to_restore_instead(EngineHolder holder, string says)
    {
        var (id, original) = Vaulted();
        using var engine = EngineGuard.TryAcquire(holder, out _, _guard);
        Assert.NotNull(engine);

        foreach (var verb in new[] { new[] { "--vault", "list" }, new[] { "--vault", "restore", id } })
        {
            var (exit, output) = Run(verb);
            Assert.Equal(2, exit);
            Assert.Contains(says, output);
            Assert.DoesNotContain(id, output);
        }
        Assert.False(File.Exists(original));
    }

    [Fact]
    public void A_vault_switched_off_in_the_config_says_so()
    {
        var w = new StringWriter();
        Assert.Equal(1, VaultCommandLine.Run(Config(vaultOn: false), new[] { "--vault", "restore", "x" }, w, _guard));
        Assert.Contains("response.useEncryptedVault", w.ToString());
    }

    [Fact]
    public void The_command_line_knows_vault_and_its_verbs()
    {
        Assert.Equal(LaunchMode.Vault, LaunchModes.Resolve(new[] { "--vault", "list" }, runningAsService: false));
        Assert.Equal(LaunchMode.Vault, LaunchModes.Resolve(new[] { "--vault", "restore", "abc", "--force" }, runningAsService: false));
        Assert.Null(LaunchModes.Problem(new[] { "--vault", "restore", "abc", "--force", "--config", "x.json" }));
        Assert.Contains("list or restore", LaunchModes.Problem(new[] { "--vault" }));
        Assert.Contains("needs the id", LaunchModes.Problem(new[] { "--vault", "restore" }));
        // Any other word is the vault command's to refuse, with the two it has.
        var w = new StringWriter();
        Assert.Equal(2, VaultCommandLine.Run(Config(), new[] { "--vault", "purge" }, w, _guard));
        Assert.Contains("list or restore", w.ToString());
        Assert.Contains("cannot be used together", LaunchModes.Problem(new[] { "--vault", "list", "--doctor" }));
    }
}
