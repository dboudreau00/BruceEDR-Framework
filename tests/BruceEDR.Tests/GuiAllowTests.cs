using BruceEDR.Configuration;
using BruceEDR.Detection;
using BruceEDR.Gui.ViewModels;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// The Allow action of the Dashboard and Live events (ViewModels/Exceptions/ProgramAllow.cs, compiled into this project). Paths are
/// invented and the file facts are a fake: nothing on this PC is read, and the config lives in a temporary folder.
/// </summary>
public sealed class GuiAllowTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "bruce-allow-" + Guid.NewGuid().ToString("N"));
    private readonly string _config;
    private static readonly DateTime Today = new(2026, 12, 18, 10, 0, 0);

    private const string AdminTool = @"C:\Program Files\Vendor\Agent\agent.exe";
    private const string UserApp = @"C:\Users\alex\AppData\Local\Vendor\app.exe";
    private const string UserTool = @"C:\Users\alex\Downloads\tool.exe";
    private const string Hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    public GuiAllowTests()
    {
        Directory.CreateDirectory(_dir);
        _config = Path.Combine(_dir, "bruce.config.json");
        ConfigLoader.Save(new BruceConfig(), _config);
    }

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch { }
    }

    /// <summary>A file system made of answers: admin-only under Program Files and Windows, signed when the test says so.</summary>
    internal sealed class FakeFacts : IProgramFacts
    {
        public const string DefaultHash = GuiAllowTests.Hash;
        public readonly Dictionary<string, string> Publishers = new(StringComparer.OrdinalIgnoreCase);
        public string Hash = DefaultHash;
        public bool Missing;
        public bool Exists(string path) => !Missing;
        public bool AdminOnly(string path) => path.StartsWith(@"C:\Program Files", StringComparison.OrdinalIgnoreCase)
                                             || path.StartsWith(@"C:\Windows", StringComparison.OrdinalIgnoreCase);
        public (bool Signed, string Publisher) Signature(string path)
            => Publishers.TryGetValue(path, out var p) ? (true, p) : (false, "");
        public string Sha256(string path) => Hash;
    }

    private WatchlistEntryConfig[] Saved() => ConfigLoader.Load(_config).Watchlist.Entries;

    [Fact]
    public void A_program_only_administrators_can_change_is_allowed_by_its_path()
    {
        var plan = ProgramAllow.Plan(AdminTool, "agent.exe", new FakeFacts(), Today);
        Assert.Equal("path", plan.Entry!.Match);
        Assert.Equal(AdminTool, plan.Entry.Value);
        Assert.Equal("", plan.Entry.Signer);
        Assert.Equal("by its path", plan.How);

        var (ok, message, _, _) = ProgramAllow.Write(_config, "agent.exe", plan);
        Assert.True(ok);
        Assert.Contains("agent.exe is allowed by its path", message);
        var entry = Assert.Single(Saved(), e => e.Action == "allow");
        Assert.Equal(AdminTool, entry.Value);
        Assert.Equal("Allowed from the dashboard on 2026-12-18", entry.Note);
    }

    [Fact]
    public void A_signed_per_user_program_is_allowed_by_path_and_publisher_so_its_updates_stay_allowed()
    {
        var facts = new FakeFacts();
        facts.Publishers[UserApp] = "Vendor Ltd";
        var plan = ProgramAllow.Plan(UserApp, "app.exe", facts, Today);

        Assert.Equal("path", plan.Entry!.Match);
        Assert.Equal(UserApp, plan.Entry.Value);
        Assert.Equal("Vendor Ltd", plan.Entry.Signer);
        Assert.Contains("Vendor Ltd", plan.Entry.Note);

        var (ok, message, _, _) = ProgramAllow.Write(_config, "app.exe", plan);
        Assert.True(ok);
        Assert.Contains("by its path and its publisher (Vendor Ltd), so its updates stay allowed", message);
        // What reached the file is a path with its signer, not a hash an update would break.
        var entry = Assert.Single(Saved(), e => e.Action == "allow");
        Assert.Equal(("path", UserApp, "Vendor Ltd"), (entry.Match, entry.Value, entry.Signer));
        Assert.Equal(1, Watchlist.Compile(new[] { entry }).Count);
    }

    [Fact]
    public void An_unsigned_per_user_program_is_allowed_by_its_hash_only()
    {
        var plan = ProgramAllow.Plan(UserTool, "tool.exe", new FakeFacts(), Today);
        Assert.Equal("hash", plan.Entry!.Match);
        Assert.Equal(Hash, plan.Entry.Value);
        Assert.Contains("needs allowing again after an update", plan.How);
        // The note keeps the path, which a hash does not say.
        Assert.StartsWith(UserTool, plan.Entry.Note);

        Assert.True(ProgramAllow.Write(_config, "tool.exe", plan).Ok);
        Assert.Equal("hash", Assert.Single(Saved(), e => e.Action == "allow").Match);
    }

    [Theory]
    [InlineData(@"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "powershell.exe")]
    [InlineData(@"C:\Windows\System32\cmd.exe", "cmd.exe")]
    [InlineData(@"C:\Windows\System32\msiexec.exe", "msiexec.exe")]
    [InlineData(@"C:\Windows\System32\rundll32.exe", "rundll32.exe")]
    [InlineData(@"C:\Users\alex\AppData\Local\Programs\Python\Python312\python.exe", "python.exe")]
    [InlineData(@"C:\Program Files\nodejs\node.exe", "node.exe")]
    public void A_shell_script_engine_or_interpreter_is_never_allowed_and_nothing_is_written(string path, string name)
    {
        var facts = new FakeFacts();
        facts.Publishers[path] = "Microsoft Windows";
        var plan = ProgramAllow.Plan(path, name, facts, Today);

        Assert.True(plan.IsHost);
        Assert.Null(plan.Entry);
        Assert.Contains("runs whatever script or command it is given", plan.Refusal);
        Assert.Contains("Stop one rule for this program instead", plan.Refusal);

        var (ok, _, added, _) = ProgramAllow.Write(_config, name, plan);
        Assert.False(ok);
        Assert.Null(added);
        Assert.DoesNotContain(Saved(), e => e.Action == "allow");
    }

    [Fact]
    public void A_host_is_refused_by_the_name_it_was_started_under_too()
        => Assert.True(ProgramAllow.Plan(@"C:\Tools\renamed.exe", "pwsh.exe", new FakeFacts(), Today).IsHost);

    [Fact]
    public void Allowing_the_same_program_twice_adds_one_entry()
    {
        var facts = new FakeFacts();
        facts.Publishers[UserApp] = "Vendor Ltd";
        Assert.NotNull(ProgramAllow.Write(_config, "app.exe", ProgramAllow.Plan(UserApp, "app.exe", facts, Today)).Added);
        var again = ProgramAllow.Write(_config, "app.exe", ProgramAllow.Plan(UserApp, "app.exe", facts, Today));
        Assert.True(again.Ok);
        Assert.Null(again.Added);
        Assert.Contains("already allowed", again.Message);
        Assert.Single(Saved(), e => e.Action == "allow");
    }

    [Fact]
    public void A_file_that_cannot_be_found_or_read_is_not_allowed()
    {
        Assert.Contains("could not be found", ProgramAllow.Plan(UserTool, "tool.exe", new FakeFacts { Missing = true }, Today).Refusal);
        Assert.Contains("could not be found", ProgramAllow.Plan("tool.exe", "tool.exe", new FakeFacts(), Today).Refusal);
        Assert.Contains("could not be read", ProgramAllow.Plan(UserTool, "tool.exe", new FakeFacts { Hash = "" }, Today).Refusal);
    }

    [Fact]
    public void Every_kind_of_allow_is_a_trust_mark_set_up_again_can_clear()
    {
        var facts = new FakeFacts();
        facts.Publishers[UserApp] = "Vendor Ltd";
        foreach (var path in new[] { AdminTool, UserApp, UserTool })
            Assert.True(SetupReset.IsTrustMark(ProgramAllow.Plan(path, Path.GetFileName(path), facts, Today).Entry!), path);
    }

    [Fact]
    public void The_watchlist_editor_keeps_the_signer_when_it_saves_its_rows()
    {
        // The editor has no field for the signer. A Save & arm that dropped it would turn "this path, signed by this publisher" into
        // "any file at this path", which is the hiding place the signer exists to close.
        string vm = File.ReadAllText(TeachingFixtures.RepoFile("gui", "BruceEDR.Gui", "ViewModels", "WatchlistViewModel.cs"));
        Assert.Contains("Signer = (c.Signer ?? \"\").Trim();", vm);
        Assert.Contains("Signer = Signer,", vm);
        Assert.Contains("&& Signer.Length == 0", vm);   // no "allow it by hash instead" warning for a path that carries its signer
        Assert.Contains("ProgramAllow.Plan(imagePath, name, DiskProgramFacts.Instance, DateTime.Now)", vm);
    }
}
