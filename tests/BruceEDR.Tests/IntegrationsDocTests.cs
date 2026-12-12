using System.Text.Json;
using BruceEDR.Api;
using BruceEDR.Configuration;
using BruceEDR.Security;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// docs/INTEGRATIONS.md is the one page a newcomer opens to see what BruceEDR plugs into, and its "Add your own"
/// half teaches by example. Every example there goes through the loader the agent uses, so a third party that copies
/// one gets something that loads. (That the JSON parses, the PowerShell parses and the links resolve is checked for
/// every document by <see cref="DocsExampleTests"/>.)
/// </summary>
public sealed class IntegrationsDocTests : IDisposable
{
    private const string Doc = "docs/INTEGRATIONS.md";

    private readonly string _dir = Path.Combine(Path.GetTempPath(), "bruce-intdoc-" + Guid.NewGuid().ToString("N"));

    public IntegrationsDocTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch { }
    }

    private static List<DocsExampleTests.Fence> Json() => DocsExampleTests.Fences(Doc).Where(f => f.Lang == "json").ToList();

    /// <summary>A config fragment from the page ("section": { ... }) loaded as a whole config file, strictly.</summary>
    private BruceConfig LoadFragment(DocsExampleTests.Fence fence)
    {
        string path = Path.Combine(_dir, "doc-" + fence.Line + ".config.json");
        File.WriteAllText(path, "{" + fence.Text + "}");
        return ConfigLoader.Load(path);
    }

    // ------------------------------------------------------------------ the map

    [Fact]
    public void The_Page_Maps_Every_Integration_Point_With_What_It_Is_And_When_To_Use_It()
    {
        string text = DocsExampleTests.Read(Doc).Replace("\r\n", "\n");
        var sections = System.Text.RegularExpressions.Regex.Split(text, @"(?m)^### ").Skip(1)
            .ToDictionary(s => s.Split('\n')[0].Trim(), s => s, StringComparer.Ordinal);

        foreach (string point in new[]
                 {
                     "Antivirus coexistence", "Microsoft Defender detections", "Antivirus second opinion", "SIEM outputs", "SIEM content",
                     "Control API", "Playbooks", "Watchlist", "Scout and RunCommand", "Rule packs",
                     "Safe-process lists and the security vendor list", "Intel feeds", "YARA", "Replay scenarios"
                 })
        {
            Assert.True(sections.TryGetValue(point, out string? body), $"the map has no entry '{point}'");
            Assert.Contains("**What it is.**", body);
            Assert.Contains("**When to use it.**", body);
            Assert.True(System.Text.RegularExpressions.Regex.IsMatch(body!, @"\]\([^)\s]+\)"), $"'{point}' links to no page");
            // The table at the top names it too, so the page can be scanned.
            Assert.Contains("| " + point, text);
        }
    }

    [Fact]
    public void The_Page_Says_What_Was_Not_Tested()
    {
        string text = DocsExampleTests.Read(Doc);
        Assert.Contains("only Microsoft Defender Antivirus on Windows 11 was exercised on a live machine", text);
        Assert.Contains("written from each product's documentation and not run against a live instance", text);
        Assert.Contains("was not run against a live ClamAV install", text);
    }

    [Fact]
    public void Every_Command_The_Page_Names_Is_A_Real_Command()
    {
        string text = DocsExampleTests.Read(Doc);
        var named = System.Text.RegularExpressions.Regex.Matches(text, @"BruceEDR\.exe (--[a-z-]+)").Select(m => m.Groups[1].Value).Distinct().ToList();
        foreach (string expected in new[] { "--doctor", "--security-products", "--scan", "--test-outputs", "--set-webhook-secret", "--selftest" })
            Assert.Contains(expected, named);
        foreach (string command in named)
        {
            var args = command == "--scan" ? new[] { command, @"C:\x\file.exe" } : new[] { command };
            Assert.True(BruceEDR.Hosting.LaunchModes.Problem(args) is null, $"the page names '{command}', which BruceEDR.exe does not accept");
            Assert.NotEqual(BruceEDR.Hosting.LaunchMode.Invalid, BruceEDR.Hosting.LaunchModes.Resolve(args, runningAsService: false));
        }
    }

    // ------------------------------------------------------------------ the pages that lead here

    /// <summary>
    /// A newcomer reads the README, then the getting-started guide or the first hour. Each has to say that the
    /// doctor comes first and name the three commands that check one integration each.
    /// </summary>
    [Theory]
    [InlineData("README.md")]
    [InlineData("GETTING_STARTED.md")]
    [InlineData("docs/FIRST_HOUR.md")]
    public void The_Pages_A_Newcomer_Reads_Name_The_Doctor_And_The_Three_Integration_Commands(string page)
    {
        string text = DocsExampleTests.Read(page);
        foreach (string command in new[] { "--doctor", "--security-products", "--scan", "--test-outputs" })
            Assert.Contains(command, text);
        Assert.Contains("INTEGRATIONS.md", text);
    }

    [Fact]
    public void The_Readme_Puts_The_Integrations_Near_The_Top_And_The_Doctor_First_After_Install()
    {
        string readme = DocsExampleTests.Read("README.md").Replace("\r\n", "\n");
        int section = readme.IndexOf("## Works with your antivirus and your SIEM", StringComparison.Ordinal);
        Assert.True(section > 0, "the README has no 'Works with your antivirus and your SIEM' section");
        Assert.True(section < readme.IndexOf("## What's here", StringComparison.Ordinal), "the integrations section is below the feature table");
        string body = readme[section..readme.IndexOf("\n## ", section + 10, StringComparison.Ordinal)];
        foreach (string link in new[] { "docs/INTEGRATIONS.md", "docs/AV_COEXISTENCE.md", "docs/AV_SCANNING.md", "docs/SIEM.md", "docs/CONTROL_API.md" })
            Assert.Contains("(" + link + ")", body);
        // Honest about what was run live, where the claim is made.
        Assert.Contains("only Microsoft Defender on Windows 11 was exercised on a live machine", body);
        Assert.Contains("not run against a live", body.Replace("\n", " "));
        // Said once: the feature table points at the section and does not repeat it.
        Assert.DoesNotContain("| **Beside your antivirus** |", readme);
        Assert.DoesNotContain("| **Antivirus second opinion** |", readme);

        int install = readme.IndexOf("### Install", StringComparison.Ordinal);
        int doctor = readme.IndexOf("--doctor", install, StringComparison.Ordinal);
        int nextHeading = readme.IndexOf("\n### ", install + 10, StringComparison.Ordinal);
        Assert.True(doctor > install && doctor < nextHeading, "the install section does not mention --doctor");
        Assert.Contains("Step one after installing", readme[install..doctor]);
        // It is the first command the section tells the reader to run.
        Assert.DoesNotContain("BruceEDR.exe --", readme[install..readme.IndexOf("Step one after installing", install, StringComparison.Ordinal)]);
    }

    [Fact]
    public void The_Readme_Scout_Section_Says_Off_By_Default_And_Its_Rule_Loads_As_A_Dry_Run()
    {
        string readme = DocsExampleTests.Read("README.md").Replace("\r\n", "\n");
        int section = readme.IndexOf("\n## Scout\n", StringComparison.Ordinal);
        Assert.True(section > 0, "the README has no Scout section of its own");
        string body = readme[section..readme.IndexOf("\n## ", section + 10, StringComparison.Ordinal)];
        Assert.Contains("Scout is off by default", body);
        Assert.Contains("(docs/SCOUT.md)", body);

        var fence = Assert.Single(DocsExampleTests.Fences("README.md"), f => f.Lang == "json" && f.Text.Contains("\"scout\"", StringComparison.Ordinal));
        var cfg = LoadFragment(fence);
        Assert.Empty(cfg.Issues);
        Assert.Equal(ScoutModes.DryRun, cfg.Scout.Mode);
        var rule = Assert.Single(cfg.Scout.Rules);
        Assert.Equal(ScoutModes.DryRun, rule.Mode);
        Assert.Equal(new[] { "anydesk.exe" }, rule.Names);
        Assert.Equal(new[] { "Notify", "Log" }, rule.Steps.Select(s => s.Action));
        Assert.False(cfg.Scout.AllowHostActions);
        Assert.False(cfg.Scout.AllowCustomCommands);
        Assert.Contains("--scout-test " + rule.Id, body);

        // And the claim itself: the config a release ships has Scout off, with no rule.
        var shipped = ConfigLoader.Load(TeachingFixtures.RepoFile("bruce.config.json"));
        Assert.Equal(ScoutModes.Off, shipped.Scout.Mode);
        Assert.Empty(shipped.Scout.Rules);
    }

    // ------------------------------------------------------------------ 1. the scanner entry

    [Fact]
    public void The_Scanner_Example_Loads_Without_A_Finding_And_Is_A_Usable_Entry()
    {
        var cfg = LoadFragment(Json().Single(f => f.Text.Contains("\"scanners\"", StringComparison.Ordinal)));

        Assert.Empty(cfg.Issues);
        var scanner = Assert.Single(cfg.Integrations.Scan.Scanners);
        Assert.Equal("ClamAV", scanner.Name);
        Assert.True(scanner.Enabled);
        Assert.Null(ExternalScannerConfig.Problem(scanner));
        Assert.Contains(scanner.Arguments, a => a.Contains(ScanLimits.FilePlaceholder, StringComparison.Ordinal));
        Assert.True(cfg.Integrations.Scan.ScansOnVerdict);
        // What the page promises about the built-in scanners staying on is the default, not something the example sets.
        Assert.True(cfg.Integrations.Scan.UseAmsi);
        Assert.True(cfg.Integrations.Scan.UseDefender);
    }

    // ------------------------------------------------------------------ 2. the vendor list entry

    [Fact]
    public void The_Vendor_List_Example_Loads_Through_The_Real_Parser_With_No_Entry_Left_Out()
    {
        var fence = Json().Single(f => f.Text.Contains("\"vendors\"", StringComparison.Ordinal));
        var notes = new List<string>();

        var vendors = SecurityVendors.Parse("security-vendors.local.json", fence.Text, notes.Add);

        Assert.Empty(notes);
        Assert.Equal(new[] { "Example Security Ltd", "Big Vendor Corporation" }, vendors.Select(v => v.Publisher));
        Assert.Empty(vendors[0].Folders);
        Assert.Single(vendors[1].Folders);

        // And it does what the page says: the publisher counts wherever it is installed, the scoped one only in its folder.
        var list = SecurityVendors.Of(vendors.ToArray());
        string programFiles = Environment.GetEnvironmentVariable("ProgramFiles") ?? @"C:\Program Files";
        Assert.NotNull(list.Match("Example Security Ltd", Path.Combine(programFiles, "Example", "agent.exe")));
        Assert.NotNull(list.Match("Big Vendor Corporation", Path.Combine(programFiles, "Big Vendor", "Antivirus", "av.exe")));
        Assert.Null(list.Match("Big Vendor Corporation", Path.Combine(programFiles, "Big Vendor", "Office", "word.exe")));
        Assert.Null(list.Match("Example Security Ltd", Path.Combine(programFiles, "Example", "powershell.exe")));   // never a script host
    }

    // ------------------------------------------------------------------ 3. the webhook receiver

    [Fact]
    public void The_Webhook_Example_Loads_Without_A_Finding_And_Keeps_The_Secret_Out_Of_The_Config()
    {
        var fence = Json().Single(f => f.Text.Contains("\"webhook\"", StringComparison.Ordinal));
        var cfg = LoadFragment(fence);

        Assert.Empty(cfg.Issues);
        var w = cfg.Telemetry.Webhook;
        Assert.True(w.Enabled);
        Assert.StartsWith("https://", w.Url);
        Assert.Equal("Authorization", w.SecretHeader);
        Assert.Equal("Bearer ", w.SecretPrefix);
        Assert.False(string.IsNullOrWhiteSpace(w.SecretFile));
        Assert.False(w.AllowSecretOverHttp);
        var header = Assert.Single(w.Headers);
        Assert.Equal("X-Source", header.Name);
        // The example carries where the secret is, never the secret.
        Assert.DoesNotContain("\"secret\":", fence.Text, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("\"token\"", fence.Text, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void The_Event_The_Page_Shows_A_Receiver_Is_A_Line_Of_The_Generated_Samples()
    {
        var shown = DocsExampleTests.Fences(Doc).Single(f => f.Lang == "jsonl").Text.Trim();
        Assert.Contains(shown, SiemSamplesTests.SampleLines("native.jsonl"));

        using var doc = JsonDocument.Parse(shown);
        foreach (string property in new[] { "Level", "Category", "TimeUtc", "Pid", "Process", "Score", "Trigger", "IncidentId" })
            Assert.True(doc.RootElement.TryGetProperty(property, out _), property);
        // The levels the page lists are the levels the samples show.
        string text = DocsExampleTests.Read(Doc);
        foreach (string level in SiemSamplesTests.Events().Select(e => e.Level).Distinct())
            Assert.Contains("`" + level + "`", text);
    }

    // ------------------------------------------------------------------ 4. the control API client

    [Fact]
    public void The_Control_Api_Example_Loads_Read_Only_On_Loopback_With_No_Token_In_The_File()
    {
        var cfg = LoadFragment(Json().Single(f => f.Text.Contains("\"control\"", StringComparison.Ordinal)));

        Assert.Empty(cfg.Issues);
        var api = cfg.Api.Control;
        Assert.True(api.Enabled);
        Assert.False(api.AllowActions);
        Assert.Equal("", api.Token);
        Assert.True(ControlServer.IsLoopbackPrefix($"http://{api.Address}:{api.Port}/", out _));
    }

    [Fact]
    public void Every_Route_The_Client_Example_Calls_Exists_And_Needs_The_Token_Except_Health()
    {
        var script = DocsExampleTests.Fences(Doc).Single(f => f.Lang == "powershell" && f.Text.Contains("Invoke-RestMethod", StringComparison.Ordinal)).Text;
        var routes = System.Text.RegularExpressions.Regex.Matches(script, "\"\\$api(/[^\"]+)\"").Select(m => m.Groups[1].Value).ToList();
        Assert.Equal(new[] { "/health", "/api/v1/status", "/api/v1/profiles?contained=true", "/api/v1/events?limit=20" }, routes);

        const string token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        foreach (string route in routes.Append("/api/v1/metrics"))
        {
            string[] parts = route.Split('?', 2);
            string? query = parts.Length > 1 ? "?" + parts[1] : null;
            var withToken = ControlServer.Handle("GET", parts[0], query, "Bearer " + token, token, new ApiControlFakeBackend(), allowActions: false);
            Assert.True(withToken.status == 200, $"{route} answered {withToken.status}");

            var without = ControlServer.Handle("GET", parts[0], query, null, token, new ApiControlFakeBackend(), allowActions: false);
            Assert.Equal(parts[0] == "/health" ? 200 : 401, without.status);
        }

        // The fields the example reads are fields the status carries.
        string backend = File.ReadAllText(TeachingFixtures.RepoFile("Hosting", "ControlBackend.cs"));
        foreach (string field in new[] { "engineAlive", "notMonitoring", "monitorProblems", "sinkProblems", "coverageGaps" })
        {
            Assert.Contains(field + " =", backend);
            Assert.Contains(field, DocsExampleTests.Read(Doc));
        }
    }
}
