using BruceEDR.Configuration;
using BruceEDR.Detection;
using BruceEDR.Security;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// detection.exceptions: one rule stops counting for one program. What an entry must name so it never becomes a hiding
/// place, and how it matches. Paths are invented; nothing on this PC is opened (the admin-only judgement is a fake).
/// </summary>
public class DetectionExceptionsTests
{
    private const string AdminTool = @"C:\Program Files\Vendor\Agent\agent.exe";
    private const string UserTool = @"C:\Users\alex\AppData\Local\Vendor\app.exe";
    private const string Ps = @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
    private const string Hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    private static bool AdminOnly(string path) =>
        path.StartsWith(@"C:\Program Files", StringComparison.OrdinalIgnoreCase) ||
        path.StartsWith(@"C:\Windows", StringComparison.OrdinalIgnoreCase);

    private static DetectionExceptionConfig E(string rule, string path = "", string signer = "", string sha = "",
                                              string parent = "", string cmd = "") =>
        new() { Rule = rule, Path = path, Signer = signer, Sha256 = sha, Parent = parent, CommandLineContains = cmd };

    private static ExceptionSubject S(string name, string image, string parent = "", string cmd = "",
                                      string? sha = null, bool signed = false, string publisher = "") => new()
    {
        ProcessName = name, ImagePath = image, ParentImagePath = parent, CommandLine = cmd,
        Sha256 = () => sha, Signature = () => (signed, publisher),
    };

    [Fact]
    public void An_admin_installed_program_needs_only_its_path()
    {
        Assert.Null(DetectionExceptionList.Problem(E("builtin-beacon", AdminTool), AdminOnly));
        var list = DetectionExceptionList.Compile(new[] { E("builtin-beacon", AdminTool) }, AdminOnly);
        Assert.NotNull(list.Find("builtin-beacon", S("agent.exe", AdminTool)));
        Assert.Null(list.Find("builtin-beacon", S("agent.exe", @"C:\Users\alex\Downloads\agent.exe")));
        Assert.Null(list.Find("builtin-run-key", S("agent.exe", AdminTool)));
    }

    [Theory]
    [InlineData("", "it names no rule")]
    [InlineData("*", "is not a rule id")]
    [InlineData("two words", "is not a rule id")]
    public void An_entry_names_exactly_one_rule(string rule, string why)
        => Assert.Contains(why, DetectionExceptionList.Problem(E(rule, AdminTool), AdminOnly));

    [Theory]
    [InlineData("agent.exe")]
    [InlineData(@"C:\Program Files\Vendor\*\agent.exe")]
    public void A_name_or_a_wildcard_is_not_a_program(string path)
        => Assert.Contains("is not the full path of one file", DetectionExceptionList.Problem(E("builtin-beacon", path), AdminOnly));

    [Fact]
    public void A_user_writable_program_also_needs_its_signer_or_hash()
    {
        Assert.Contains("a standard user can write", DetectionExceptionList.Problem(E("builtin-beacon", UserTool), AdminOnly));
        Assert.Null(DetectionExceptionList.Problem(E("builtin-beacon", UserTool, signer: "Vendor Ltd"), AdminOnly));
        Assert.Null(DetectionExceptionList.Problem(E("builtin-beacon", UserTool, sha: Hash), AdminOnly));

        var list = DetectionExceptionList.Compile(new[] { E("builtin-beacon", UserTool, signer: "Vendor Ltd") }, AdminOnly);
        Assert.NotNull(list.Find("builtin-beacon", S("app.exe", UserTool, signed: true, publisher: "Vendor Ltd")));
        Assert.Null(list.Find("builtin-beacon", S("app.exe", UserTool, signed: false)));
        Assert.Null(list.Find("builtin-beacon", S("app.exe", UserTool, signed: true, publisher: "Someone Else")));
    }

    [Fact]
    public void A_script_host_needs_its_parent_or_part_of_its_command_line()
    {
        Assert.Contains("runs whatever script it is given", DetectionExceptionList.Problem(E("powershell-stealth-flags", Ps), AdminOnly));
        Assert.Null(DetectionExceptionList.Problem(E("powershell-stealth-flags", Ps, cmd: @"\Scripts\nightly-report.ps1"), AdminOnly));

        var list = DetectionExceptionList.Compile(new[]
        {
            E("powershell-stealth-flags", Ps, parent: @"C:\Program Files (x86)\Microsoft Intune Management Extension\AgentExecutor.exe"),
        }, AdminOnly);
        Assert.NotNull(list.Find("powershell-stealth-flags", S("powershell.exe", Ps,
            parent: @"C:\Program Files (x86)\Microsoft Intune Management Extension\AgentExecutor.exe")));
        Assert.Null(list.Find("powershell-stealth-flags", S("powershell.exe", Ps, parent: @"C:\Windows\explorer.exe")));
    }

    [Fact]
    public void A_hash_only_exception_still_never_covers_a_whole_script_host()
    {
        var list = DetectionExceptionList.Compile(new[] { E("powershell-stealth-flags", sha: Hash) }, AdminOnly);
        Assert.Equal(1, list.Count);
        Assert.Null(list.Find("powershell-stealth-flags", S("powershell.exe", Ps, sha: Hash)));
        Assert.NotNull(list.Find("powershell-stealth-flags", S("tool.exe", @"C:\Tools\tool.exe", sha: Hash)));
    }

    [Fact]
    public void A_short_command_line_part_is_refused()
        => Assert.Contains("shorter than", DetectionExceptionList.Problem(E("x-rule", Ps, cmd: "-e"), AdminOnly));

    [Fact]
    public void A_per_user_variable_is_refused_in_the_log_the_doctor_and_the_app_with_what_to_write_instead()
    {
        var entry = new DetectionExceptionConfig { Rule = "builtin-beacon", Path = @"%LOCALAPPDATA%\Tool\tool.exe", Signer = "Vendor" };
        const string instead = @"Write the full path instead, such as C:\Users\<name>\AppData\Local\";
        var log = new List<string>();
        Assert.Equal(0, DetectionExceptionList.Compile(new[] { entry }, _ => true, log.Add).Count);
        Assert.Contains(instead, Assert.Single(log));
        // The doctor and the self-test read this list; the row on the Watchlist page shows the row's Problem.
        var cfg = new BruceConfig { Detection = new DetectionConfig { Exceptions = new[] { entry } } };
        Assert.Contains(BruceEDR.Hosting.PolicyRefusals.Of(cfg, Path.GetTempPath(), _ => true), r => r.Text.Contains(instead));
        Assert.Contains(instead, new BruceEDR.Gui.ViewModels.ExceptionRow(entry, _ => true).Problem);
    }

    [Fact]
    public void Compile_skips_and_reports_each_bad_entry_and_keeps_the_good_ones()
    {
        var errors = new List<string>();
        var list = DetectionExceptionList.Compile(new[]
        {
            E("builtin-beacon", AdminTool),
            E("", AdminTool),
            E("builtin-beacon", "agent.exe"),
            new DetectionExceptionConfig { Rule = "builtin-beacon", Path = UserTool, Enabled = false },
        }, AdminOnly, errors.Add);
        Assert.Equal(1, list.Count);
        Assert.Equal(2, errors.Count);
        Assert.All(errors, e => Assert.StartsWith("exception for rule", e));
    }

    [Fact]
    public void An_exception_needs_the_full_path_of_the_process_it_judges()
    {
        var list = DetectionExceptionList.Compile(new[] { E("builtin-beacon", AdminTool) }, AdminOnly);
        Assert.Null(list.Find("builtin-beacon", S("agent.exe", "agent.exe")));
        Assert.Null(list.Find("builtin-beacon", S("agent.exe", "")));
    }

    [Fact]
    public void Every_compile_gets_a_new_version_so_a_holder_sees_the_change()
    {
        var a = DetectionExceptionList.Compile(new[] { E("builtin-beacon", AdminTool) }, AdminOnly);
        var b = DetectionExceptionList.Compile(new[] { E("builtin-beacon", AdminTool) }, AdminOnly);
        Assert.NotEqual(a.Version, b.Version);
        Assert.True(a.Names("builtin-beacon"));
        Assert.False(a.Names("builtin-run-key"));
    }

    [Theory]
    [InlineData("powershell.exe", true)]
    [InlineData(@"C:\Windows\System32\rundll32.exe", true)]
    [InlineData("\"C:\\Python312\\python.exe\"", true)]
    [InlineData("msiexec.exe", true)]
    [InlineData("chrome.exe", false)]
    [InlineData(@"C:\Program Files\Vendor\agent.exe", false)]
    [InlineData("", false)]
    public void The_host_list_judges_the_file_name(string nameOrPath, bool host)
        => Assert.Equal(host, ProgramHosts.IsHost(nameOrPath));

    [Fact]
    public void The_safe_process_lists_refuse_every_program_on_the_shared_host_list()
    {
        foreach (var name in ProgramHosts.Names)
            Assert.True(BruceEDR.Response.SafeProcesses.IsScriptHost(name), name);
    }
}
