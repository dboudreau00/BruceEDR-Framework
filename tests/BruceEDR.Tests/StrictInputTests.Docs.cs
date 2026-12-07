using System.Text.Json;
using BruceEDR.Configuration;
using BruceEDR.Detection;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// The JSON a reader copies out of the documentation. Every example must be valid JSON, and a config or rule example
/// must pass the same validation the agent applies to it, or the first thing a learner does is trip a warning.
/// </summary>
public sealed partial class StrictInputTests
{
    private static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        for (int i = 0; i < 12 && dir is not null; i++, dir = dir.Parent)
            if (File.Exists(Path.Combine(dir.FullName, "BruceEDR.sln")) && File.Exists(Path.Combine(dir.FullName, "README.md")))
                return dir.FullName;
        throw new DirectoryNotFoundException("BruceEDR.sln was not found above " + AppContext.BaseDirectory);
    }

    /// <summary>The fenced json and jsonc blocks of a markdown file, with the line each starts on.</summary>
    private static List<(int Line, string Body)> JsonBlocks(string file)
    {
        var blocks = new List<(int, string)>();
        var lines = File.ReadAllLines(Path.Combine(RepoRoot(), file));
        for (int i = 0; i < lines.Length; i++)
        {
            string fence = lines[i].TrimEnd();
            if (!fence.StartsWith("```", StringComparison.Ordinal)) continue;
            int start = i + 1;
            var body = new List<string>();
            for (i++; i < lines.Length && !lines[i].StartsWith("```", StringComparison.Ordinal); i++) body.Add(lines[i]);
            string lang = fence[3..].Trim();
            if (lang is "json" or "jsonc") blocks.Add((start, string.Join("\n", body)));
        }
        return blocks;
    }

    private static readonly JsonDocumentOptions Lenient = new() { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true };

    public static IEnumerable<object[]> DocumentedJsonBlocks()
    {
        foreach (var file in new[] { "README.md", "GETTING_STARTED.md" })
            foreach (var (line, _) in JsonBlocks(file))
                yield return new object[] { file, line };
    }

    [Theory]
    [MemberData(nameof(DocumentedJsonBlocks))]
    public void Every_json_example_in_the_docs_is_valid_json_and_passes_the_validation_the_agent_applies(string file, int line)
    {
        string body = JsonBlocks(file).Single(b => b.Line == line).Body.Trim();
        // A fragment of the config ("watchlist": { ... }) is a section; wrap it so it reads as a document.
        string document = body.StartsWith('"') ? "{" + body + "}" : body;

        using var parsed = JsonDocument.Parse(document, Lenient);   // throws, naming the line, when the example is not JSON

        if (parsed.RootElement.ValueKind != JsonValueKind.Object) return;
        bool isRule = parsed.RootElement.TryGetProperty("id", out _) && parsed.RootElement.TryGetProperty("detection", out _);
        if (isRule)
        {
            var set = RuleEngine.ParseJson(document, file);
            Assert.True(set.RejectedRules == 0 && !set.BlockingErrors.Any(),
                $"{file} line {line}: the rule example is rejected: " + string.Join("; ", set.BlockingErrors));
            return;
        }

        string path = WriteConfig(document);
        var cfg = ConfigLoader.Load(path);
        Assert.True(cfg.Issues.Count == 0,
            $"{file} line {line}: the config example draws findings: " + string.Join("; ", cfg.Issues.Select(i => i.Message)));
    }

    [Fact]
    public void The_docs_still_have_json_examples_for_this_test_to_check()
        => Assert.NotEmpty(DocumentedJsonBlocks());
}
