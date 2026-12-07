using System.Diagnostics;
using System.Text.Json;
using System.Text.RegularExpressions;
using BruceEDR.Configuration;
using BruceEDR.Detection;
using BruceEDR.Response;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// The documents teach by example, so every example in them has to be real. An invalid JSON escape in the README's
/// watchlist example, two paths that lost their backslashes and a rule that duplicated shipped content each went
/// unnoticed because nothing read the documents. These read them: every JSON block parses, every rule loads through
/// the real loader, every PowerShell block parses, every link resolves, the glossary covers the terms a learner
/// meets, and the architecture page names only code that exists.
///
/// Which test covers which document:
///   README.md, GETTING_STARTED.md, docs/*.md, the three folder READMEs: JSON parses, links resolve, PowerShell parses.
///   README.md "Writing detections" and rules/detection/README.md: the rule examples load through RuleEngine.ParseJson.
///   README.md "Or just name the thing": the watchlist example is accepted by ConfigLoader and Watchlist.Compile.
///   docs/ARCHITECTURE.md: the playbook example loads through Playbook.FromJson, the default-ladder table matches
///     Playbook.Default(), and every file or method it names exists.
///   docs/GLOSSARY.md: it defines every term in the list below.
///   docs/FIRST_RULE.md: FirstRuleTutorialTests runs the tutorial as written.
/// </summary>
public class DocsExampleTests
{
    internal sealed record Fence(string File, string Lang, string Text, string Before, int Line);

    private static readonly string[] DocFiles =
    {
        "README.md", "GETTING_STARTED.md",
        "Replay/scenarios/README.md", "rules/detection/README.md", "safe-processes/README.md", "intel/feeds/README.md",
    };

    internal static IReadOnlyList<string> AllDocs()
    {
        var list = DocFiles.Where(f => File.Exists(TeachingFixtures.RepoFile(f.Split('/')))).ToList();
        list.AddRange(Directory.GetFiles(TeachingFixtures.RepoFile("docs"), "*.md").Select(p => "docs/" + Path.GetFileName(p)).OrderBy(p => p, StringComparer.Ordinal));
        return list;
    }

    internal static string Read(string relative) => File.ReadAllText(TeachingFixtures.RepoFile(relative.Split('/')));

    internal static IReadOnlyList<Fence> Fences(string relative)
    {
        var lines = Read(relative).Replace("\r\n", "\n").Split('\n');
        var result = new List<Fence>();
        for (int i = 0; i < lines.Length; i++)
        {
            var open = Regex.Match(lines[i], @"^\s*```(\w*)\s*$");
            if (!open.Success) continue;
            string before = "";
            for (int b = i - 1; b >= 0; b--)
                if (lines[b].Trim().Length > 0) { before = lines[b].Trim(); break; }
            int start = i + 1;
            int end = start;
            while (end < lines.Length && !Regex.IsMatch(lines[end], @"^\s*```\s*$")) end++;
            result.Add(new Fence(relative, open.Groups[1].Value.ToLowerInvariant(), string.Join("\n", lines[start..end]), before, start + 1));
            i = end;
        }
        return result;
    }

    private static readonly JsonDocumentOptions Lenient = new() { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true };

    /// <summary>JSON with comments, and fragments that start at a property ("api": { ... }) wrapped in braces.</summary>
    internal static JsonDocument ParseJson(string text)
    {
        string t = text.Trim();
        if (t.StartsWith('"')) t = "{" + t + "}";
        return JsonDocument.Parse(t, Lenient);
    }

    // Blocks that deliberately show the SHAPE of a thing with "..." where content goes. They are not examples to run.
    private static bool IsShapeOnly(string text) => Regex.IsMatch(text, @"\[\s*\.\.\.\s*\]|\{\s*\.\.\.\s*\}|^\s*\.\.\.\s*$", RegexOptions.Multiline);

    [Fact]
    public void Every_Json_Block_In_The_Documents_Parses()
    {
        int seen = 0;
        var bad = new List<string>();
        foreach (var file in AllDocs())
            foreach (var f in Fences(file).Where(f => f.Lang is "json" or "jsonc"))
            {
                if (IsShapeOnly(f.Text)) continue;
                seen++;
                try { using var _ = ParseJson(f.Text); }
                catch (JsonException ex) { bad.Add($"{f.File}:{f.Line}: {ex.Message}"); }
            }
        Assert.True(seen > 10, "found only " + seen + " JSON blocks: has the fence reader broken?");
        Assert.True(bad.Count == 0, string.Join("\n", bad));
    }

    [Fact]
    public void Every_Line_Of_Every_Jsonl_Block_Is_A_Json_Object()
    {
        int seen = 0;
        var bad = new List<string>();
        foreach (var file in AllDocs())
            foreach (var f in Fences(file).Where(f => f.Lang == "jsonl"))
            {
                int n = 0;
                foreach (var line in f.Text.Split('\n').Where(l => l.Trim().Length > 0))
                {
                    n++;
                    try { using var d = JsonDocument.Parse(line); if (d.RootElement.ValueKind != JsonValueKind.Object) bad.Add($"{f.File}:{f.Line + n - 1}: not an object"); }
                    catch (JsonException ex) { bad.Add($"{f.File}:{f.Line + n - 1}: {ex.Message}"); }
                }
                seen++;
            }
        Assert.True(bad.Count == 0, string.Join("\n", bad));
        Assert.True(seen >= 0);
    }

    [Fact]
    public void Every_Rule_In_The_Documents_Loads_Through_The_Real_Loader()
    {
        int rules = 0;
        var bad = new List<string>();
        foreach (var file in AllDocs())
            foreach (var f in Fences(file).Where(f => f.Lang == "json" && !IsShapeOnly(f.Text)))
            {
                using var doc = ParseJson(f.Text);
                // A rule pack, a bare rule, or an array of rules: anything that carries a "detection" list.
                if (!f.Text.Contains("\"detection\"", StringComparison.Ordinal)) continue;
                var set = RuleEngine.ParseJson(f.Text, f.File);
                rules += set.Rules.Count;
                foreach (var e in set.BlockingErrors) bad.Add($"{f.File}:{f.Line}: {e}");
                if (set.Rules.Count == 0) bad.Add($"{f.File}:{f.Line}: the block mentions \"detection\" but loaded no rule");
            }
        Assert.True(rules >= 2, "found " + rules + " rules in the documents: has the fence reader broken?");
        Assert.True(bad.Count == 0, string.Join("\n", bad));
    }

    [Theory]
    [InlineData("README.md")]
    [InlineData("GETTING_STARTED.md")]
    public void The_Watchlist_Example_Is_Accepted_By_The_Real_Config_Loader_And_Watchlist(string document)
    {
        var fence = Fences(document).Single(f => f.Lang == "jsonc" && f.Text.Contains("\"watchlist\""));
        string dir = Path.Combine(Path.GetTempPath(), "bruce-doc-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            string path = Path.Combine(dir, "bruce.config.json");
            File.WriteAllText(path, "{" + fence.Text.Trim().TrimEnd(',') + "}");
            var cfg = ConfigLoader.Load(path);
            var errors = new List<string>();
            var list = Watchlist.Compile(cfg.Watchlist.Entries, errors.Add);

            Assert.Empty(errors);
            Assert.Equal(cfg.Watchlist.Entries.Length, list.Count);
            Assert.True(list.Count >= 4);
            Assert.Contains(cfg.Watchlist.Entries, e => e.Value == @"\appdata\local\temp\");
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }

    // ---------------------------------------------------------------- powershell

    [Fact]
    public void Every_PowerShell_Block_In_The_Documents_Parses()
    {
        var blocks = AllDocs().SelectMany(Fences).Where(f => f.Lang is "powershell" or "pwsh" or "ps1").ToList();
        if (blocks.Count == 0) return;

        string dir = Path.Combine(Path.GetTempPath(), "bruce-ps-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            string checker = Path.Combine(dir, "check.ps1");
            File.WriteAllText(checker,
                "param([string]$Path)\n$tokens = $null\n$errors = $null\n" +
                "[void][System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tokens, [ref]$errors)\n" +
                "if ($errors.Count -gt 0) { $errors | ForEach-Object { Write-Output $_.Message }; exit 1 }\n");

            var bad = new List<string>();
            int n = 0;
            foreach (var b in blocks)
            {
                string script = Path.Combine(dir, $"block{n++}.ps1");
                File.WriteAllText(script, b.Text);
                var psi = new ProcessStartInfo("powershell.exe",
                    $"-NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"{checker}\" -Path \"{script}\"")
                { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false, CreateNoWindow = true };
                using var p = Process.Start(psi)!;
                string output = p.StandardOutput.ReadToEnd();
                p.WaitForExit();
                if (p.ExitCode != 0) bad.Add($"{b.File}:{b.Line}: {output.Trim()}");
            }
            Assert.True(bad.Count == 0, string.Join("\n", bad));
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }

    // --------------------------------------------------------------------- links

    [Fact]
    public void Every_Relative_Link_In_The_Documents_Points_At_A_File_That_Exists()
    {
        var bad = new List<string>();
        foreach (var file in AllDocs())
        {
            string dir = Path.GetDirectoryName(TeachingFixtures.RepoFile(file.Split('/')))!;
            // Links inside code fences are examples, not links.
            string text = Regex.Replace(Read(file), @"```.*?```", "", RegexOptions.Singleline);
            foreach (Match m in Regex.Matches(text, @"\]\(([^)\s]+)\)"))
            {
                string target = m.Groups[1].Value;
                if (target.StartsWith("http", StringComparison.OrdinalIgnoreCase) || target.StartsWith("mailto:", StringComparison.OrdinalIgnoreCase) || target.StartsWith('#')) continue;
                string path = target.Split('#')[0];
                if (path.Length == 0) continue;
                string full = Path.GetFullPath(Path.Combine(dir, path.Replace('/', Path.DirectorySeparatorChar)));
                if (!File.Exists(full) && !Directory.Exists(full)) bad.Add($"{file}: [{m.Groups[0].Value}] -> {path} does not exist");
            }
        }
        Assert.True(bad.Count == 0, string.Join("\n", bad));
    }

    // ------------------------------------------------------------------- hygiene

    [Fact]
    public void The_Docs_Folder_Carries_No_Local_Path_Em_Dash_Or_Machine_Name()
    {
        // publish-release.ps1 copies docs/ wholesale into the release, so nothing in it may be one person's machine.
        var bad = new List<string>();
        foreach (var path in Directory.GetFiles(TeachingFixtures.RepoFile("docs"), "*.md"))
        {
            string name = Path.GetFileName(path);
            string text = File.ReadAllText(path);
            if (text.Contains((char)0x2014)) bad.Add($"{name}: an em dash");
            foreach (Match m in Regex.Matches(text, @"[A-Za-z]:\\Users\\(?!<|%)[^\s\\]+"))
                bad.Add($"{name}: a user-profile path '{m.Value}'");
            foreach (var needle in new[] { "cfagent", "vmwar", "\\Backups\\", "Desktop\\" })
                if (text.Contains(needle, StringComparison.OrdinalIgnoreCase)) bad.Add($"{name}: '{needle}'");
        }
        Assert.True(bad.Count == 0, string.Join("\n", bad));
    }

    // ------------------------------------------------------------------ glossary

    // Every term a learner meets that no document defined, plus the pipeline words and the six overloaded ones.
    private static readonly string[] GlossaryTerms =
    {
        "quarantine", "contain", "triage", "profile", "trusted", "covered", "signed", "allowed", "safe process", "watchlist",
        "signal", "event", "reason", "score", "verdict", "trigger", "incident", "detection", "action", "playbook", "posture", "pid",
        "EDR", "SOC", "SIEM", "TA", "telemetry", "ETW", "IOC", "LOLBin", "AMSI", "C2", "DGA", "beacon", "DPAPI", "LSASS",
        "Authenticode", "catalog signing", "thumbprint pinning", "PPL", "ELAM", "WHQL", "altitude", "WMI", "PE", "imphash", "entropy",
        "ECS", "OCSF", "CEF", "HMAC", "YARA", "exfil", "staging", "persistence", "Run key", "tactic", "technique", "minifilter",
        "false positive", "vault", "melt", "lineage", "dynamic DNS",
    };

    [Fact]
    public void The_Glossary_Defines_Every_Term_A_Learner_Meets()
    {
        string glossary = Read("docs/GLOSSARY.md");
        var bold = Regex.Matches(glossary, @"\*\*([^*]+)\*\*").Select(m => m.Groups[1].Value).ToList();
        var missing = GlossaryTerms.Where(t => !bold.Any(b => Regex.IsMatch(b, @"(^|[^A-Za-z])" + Regex.Escape(t) + @"([^A-Za-z]|$)", RegexOptions.IgnoreCase))).ToList();

        Assert.True(missing.Count == 0, "not defined in docs/GLOSSARY.md: " + string.Join(", ", missing));
    }

    [Fact]
    public void The_Glossary_Fixes_One_Meaning_For_Each_Overloaded_Word_And_Says_Where_The_Others_Still_Appear()
    {
        string g = Read("docs/GLOSSARY.md");

        Assert.Contains("Moving a file into the encrypted **vault**", g);
        Assert.Contains("**contain verdict**", g);
        Assert.Contains("`[QUARANTINE]`", g);
        Assert.Contains("`quarantineThreshold`", g);
        Assert.Contains("A process counts as **contained** only when it was actually suspended or ended", g);
        Assert.Contains("`triage N`", g);
        Assert.Contains("**monitoring profile**", g);
        Assert.Contains("**process record**", g);
        Assert.Contains("trusted-publisher list", g);
        Assert.Contains("**at least one loaded rule cites its ATT&CK id**", g);
        Assert.Contains("names a process only while it runs", g);
    }

    // -------------------------------------------------------------- architecture

    [Fact]
    public void The_Architecture_Page_Names_Only_Files_And_Methods_That_Exist()
    {
        string text = Read("docs/ARCHITECTURE.md");
        string root = TeachingFixtures.RepoRoot();
        // Only the source tree: a staged release under artifacts\ can hold a folder this account may not read (an
        // earlier staged self-test leaves a locked quarantine folder there), and that must not fail a docs test.
        var skipped = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "obj", "bin", "artifacts", "graphify-out", ".git" };
        var sources = new List<string>();
        var pending = new Stack<string>();
        pending.Push(root);
        while (pending.Count > 0)
        {
            string dir = pending.Pop();
            foreach (var file in Directory.GetFiles(dir, "*.cs")) sources.Add(File.ReadAllText(file));
            foreach (var sub in Directory.GetDirectories(dir))
                if (!skipped.Contains(Path.GetFileName(sub))) pending.Push(sub);   // never walk into a skipped folder
        }
        var bad = new List<string>();
        int files = 0, symbols = 0;

        foreach (Match m in Regex.Matches(text, @"`([^`\n]+)`"))
        {
            string token = m.Groups[1].Value;
            // A path such as Core/BruceHost.cs or Response/ContainmentGuard.cs.
            if (Regex.IsMatch(token, @"^[A-Za-z][\w./-]*\.(cs|md|json)$") && token.Contains('/'))
            {
                files++;
                if (!File.Exists(Path.Combine(root, token.Replace('/', Path.DirectorySeparatorChar)))) bad.Add("file " + token);
                continue;
            }
            // Type.Method (or a bare identifier ending in a method-looking name) used as code.
            var tm = Regex.Match(token, @"^([A-Z]\w+)\.([A-Z]\w+)$");
            if (tm.Success && !token.EndsWith(".cs", StringComparison.Ordinal) && !token.EndsWith(".md", StringComparison.Ordinal) && !token.EndsWith(".json", StringComparison.Ordinal))
            {
                symbols++;
                string type = tm.Groups[1].Value, member = tm.Groups[2].Value;
                bool typeFound = sources.Any(s => Regex.IsMatch(s, @"\b(class|record|struct|enum|interface)\s+" + type + @"\b"));
                bool memberFound = sources.Any(s => Regex.IsMatch(s, @"\b" + member + @"\b"));
                if (!typeFound || !memberFound) bad.Add("symbol " + token);
            }
        }
        Assert.True(files >= 5 && symbols >= 5, $"checked {files} files and {symbols} symbols: has the page lost its references?");
        Assert.True(bad.Count == 0, "not found in the source: " + string.Join(", ", bad));
    }

    [Fact]
    public void The_Playbook_Example_Loads_Through_The_Real_Parser_And_Behaves_As_The_Page_Says()
    {
        var fence = Fences("docs/ARCHITECTURE.md").Single(f => f.Lang == "json" && f.Text.Contains("\"requiredTechniques\""));
        var pb = Playbook.FromJson(fence.Text, out var errors);

        Assert.Empty(errors);
        Assert.Equal(new[] { "known-good-backup", "credential-theft", "contain-and-vault", "observe" }, pb.Rules.Select(r => r.Name));
        Assert.True(pb.Rules[0].Stop);
        Assert.Empty(pb.Rules[0].Actions);          // the suppression idiom: it orders nothing
        Assert.Contains(PlaybookAction.Kill, pb.Rules[1].Actions);
        Assert.True(pb.Rules[2].RequireUntrusted);
    }

    [Fact]
    public void The_Default_Ladder_Table_Matches_The_Built_In_Playbook()
    {
        string text = Read("docs/ARCHITECTURE.md");
        var ladder = Playbook.Default().Rules;

        Assert.Equal(new[] { "credential-theft-critical", "high-score-untrusted", "script-host-credential-theft", "scripting-host-suspicious", "observe" }, ladder.Select(r => r.Name));
        Assert.Equal(new[] { 90, 70, 70, 40, 1 }, ladder.Select(r => r.MinScore));
        Assert.Equal(new[] { true, false, true, false, false }, ladder.Select(r => r.Stop));
        Assert.Equal(new[] { true, true, false, false, false }, ladder.Select(r => r.RequireUntrusted));
        Assert.Equal(new[] { "T1003" }, ladder[0].RequiredTechniques);
        Assert.Equal(new[] { "T1555" }, ladder[2].RequiredTechniques);
        Assert.Equal(
            new[] { PlaybookAction.Suspend, PlaybookAction.CollectTriage, PlaybookAction.FirewallBlock, PlaybookAction.QuarantineFiles, PlaybookAction.NotifyWebhook, PlaybookAction.Kill },
            ladder[0].Actions);
        Assert.Equal(new[] { PlaybookAction.Log, PlaybookAction.Suspend, PlaybookAction.CollectTriage, PlaybookAction.FirewallBlock, PlaybookAction.QuarantineFiles, PlaybookAction.NotifyWebhook }, ladder[1].Actions);
        Assert.Equal(new[] { PlaybookAction.Log, PlaybookAction.Suspend, PlaybookAction.CollectTriage, PlaybookAction.NotifyWebhook }, ladder[2].Actions);
        Assert.Equal(new[] { PlaybookAction.Log, PlaybookAction.FirewallBlock }, ladder[3].Actions);
        Assert.Equal(new[] { PlaybookAction.Log }, ladder[4].Actions);
        Assert.DoesNotContain(PlaybookAction.IsolateHost, ladder.SelectMany(r => r.Actions));

        // The page's table names each rule, its threshold and its first actions in the order the code has them.
        foreach (var r in ladder)
        {
            Assert.Contains("`" + r.Name + "`", text);
            Assert.Contains(string.Join(", ", r.Actions.Select(a => a.ToString())), text);
        }
        Assert.Contains("score 90 or more", text);
        Assert.Contains("score 70 or more", text);
        Assert.Contains("score 40 or more", text);
        Assert.Contains("score 1 or more", text);
    }
}
