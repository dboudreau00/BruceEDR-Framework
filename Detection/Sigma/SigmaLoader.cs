using YamlDotNet.Core;
using YamlDotNet.RepresentationModel;

namespace BruceEDR.Detection.Sigma;

/// <summary>
/// Reads Sigma rules (the open SigmaHQ YAML format) from a folder or a text, and translates each into BruceEDR's rule
/// model. Every rule ends up loaded or left out with a reason; nothing here throws for a bad file.
/// </summary>
public static class SigmaLoader
{
    /// <summary>The folder, beside the agent, that Sigma rules are read from unless the config names another.</summary>
    public const string DefaultFolder = "rules/sigma";

    /// <summary>A Sigma rule is a few kilobytes; a file this large is not one, and is refused before it is parsed.</summary>
    public const int MaxFileBytes = 256 * 1024;

    /// <summary>Deeper than this, in brackets or indentation, is no Sigma rule either; refused before the parser recurses into it.</summary>
    private const int MaxNesting = 64;
    private const int MaxIndent = 200;

    /// <summary>
    /// Loads every <c>*.yml</c> and <c>*.yaml</c> under <paramref name="dir"/> (recursively, in ordinal file-name order;
    /// a name starting with <c>_</c> is skipped, as for the JSON packs).
    /// </summary>
    /// <param name="writeRisk">
    /// Null for a file only administrators can change, otherwise why not (<see cref="BruceEDR.Driver.KernelPolicy.WriteRisk"/>).
    /// A file it objects to is not loaded: a rule a standard user can write would let them score, and in enforce mode
    /// contain, any process they like. Pass null to skip the check (the self-test and the report read a source tree).
    /// </param>
    public static SigmaLoadResult LoadDirectory(string dir, Func<string, string?>? writeRisk = null) => LoadDirectory(dir, writeRisk, null);

    /// <param name="held">Reads the files, and knows afterwards which ones another program held. Null does not wait for any.</param>
    internal static SigmaLoadResult LoadDirectory(string dir, Func<string, string?>? writeRisk, BruceEDR.Security.HeldFiles? held)
    {
        held ??= new BruceEDR.Security.HeldFiles(TimeSpan.Zero);
        var outcomes = new List<SigmaOutcome>();
        var unreadable = new List<SigmaFileProblem>();
        var untrusted = new List<SigmaFileProblem>();
        var notes = new List<RuleValidationError>();

        if (string.IsNullOrWhiteSpace(dir) || !Directory.Exists(dir))
        {
            unreadable.Add(new SigmaFileProblem(dir ?? "", "the folder does not exist"));
            return new SigmaLoadResult { Directory = dir ?? "", Unreadable = unreadable };
        }

        string[] files;
        try
        {
            files = held.GetFiles(dir, "*.*", SearchOption.AllDirectories)
                .Where(f => f.EndsWith(".yml", StringComparison.OrdinalIgnoreCase) || f.EndsWith(".yaml", StringComparison.OrdinalIgnoreCase))
                .Where(f => !Path.GetFileName(f).StartsWith('_'))
                .ToArray();
        }
        catch (Exception ex)
        {
            unreadable.Add(new SigmaFileProblem(dir, $"the folder cannot be listed ({ex.Message})"));
            return new SigmaLoadResult { Directory = dir, Unreadable = unreadable };
        }
        Array.Sort(files, StringComparer.OrdinalIgnoreCase);

        foreach (string path in files)
        {
            string name = Path.GetRelativePath(dir, path);
            if (writeRisk is not null)
            {
                string? risk;
                try { risk = writeRisk(path); }
                catch (Exception ex) { risk = $"its permissions could not be read ({ex.GetType().Name})"; }
                if (risk is not null) { untrusted.Add(new SigmaFileProblem(name, risk)); continue; }
            }

            string text;
            try
            {
                var info = new FileInfo(path);
                if (info.Length > MaxFileBytes)
                {
                    unreadable.Add(new SigmaFileProblem(name, $"it is {info.Length} bytes; a Sigma rule file over {MaxFileBytes} bytes is not read"));
                    continue;
                }
                text = held.ReadAllText(path);
            }
            catch (Exception ex)
            {
                unreadable.Add(new SigmaFileProblem(name, $"it cannot be read ({ex.Message})"));
                continue;
            }

            var one = Parse(text, name);
            outcomes.AddRange(one.Outcomes);
            unreadable.AddRange(one.Unreadable);
            notes.AddRange(one.Notes);
        }

        return Finish(dir, outcomes, unreadable, untrusted, notes);
    }

    /// <summary>Parses one file's text. <paramref name="source"/> names it in every outcome and message.</summary>
    public static SigmaLoadResult Parse(string yaml, string source)
    {
        source = string.IsNullOrWhiteSpace(source) ? "(inline)" : source;
        var outcomes = new List<SigmaOutcome>();
        var notes = new List<RuleValidationError>();

        if (string.IsNullOrWhiteSpace(yaml))
            return new SigmaLoadResult { Unreadable = new[] { new SigmaFileProblem(source, "the file is empty") } };
        if (yaml.Length > MaxFileBytes)
            return new SigmaLoadResult { Unreadable = new[] { new SigmaFileProblem(source, $"it is over {MaxFileBytes} characters; a Sigma rule file that large is not read") } };
        if (TooDeep(yaml) is { } deep)
            return new SigmaLoadResult { Unreadable = new[] { new SigmaFileProblem(source, deep) } };

        var stream = new YamlStream();
        try
        {
            stream.Load(new StringReader(yaml));
        }
        catch (YamlException ex)
        {
            return new SigmaLoadResult
            {
                Unreadable = new[] { new SigmaFileProblem(source, $"it is not valid YAML (line {ex.Start.Line}, column {ex.Start.Column}: {ex.Message})") }
            };
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            return new SigmaLoadResult { Unreadable = new[] { new SigmaFileProblem(source, $"it is not valid YAML ({ex.Message})") } };
        }

        if (stream.Documents.Count == 0)
            return new SigmaLoadResult { Unreadable = new[] { new SigmaFileProblem(source, "the file holds no YAML document") } };

        for (int i = 0; i < stream.Documents.Count; i++)
            outcomes.Add(SigmaTranslator.Translate(stream.Documents[i].RootNode, source, i, notes));

        return Finish("", outcomes, new List<SigmaFileProblem>(), new List<SigmaFileProblem>(), notes);
    }

    /// <summary>
    /// The JSON packs and the Sigma rules as one set for the engine. A Sigma rule whose id a JSON pack already uses is
    /// dropped and counted as rejected, with the reason; the JSON pack keeps its rule.
    /// </summary>
    public static RuleSet Merge(RuleSet packs, SigmaLoadResult sigma)
    {
        ArgumentNullException.ThrowIfNull(packs);
        ArgumentNullException.ThrowIfNull(sigma);
        if (sigma.LoadedCount == 0 && sigma.Notes.Count == 0) return packs;

        var ids = new HashSet<string>(packs.Rules.Select(r => r.Id), StringComparer.OrdinalIgnoreCase);
        var rules = new List<DetectionRule>(packs.Rules);
        var errors = new List<RuleValidationError>(packs.Errors);
        int rejected = packs.RejectedRules;
        foreach (var o in sigma.Outcomes.Where(o => o.Rule is not null))
        {
            if (!ids.Add(o.Rule!.Id))
            {
                errors.Add(new RuleValidationError(o.Rule.Id, $"duplicate rule id: a JSON pack already defines it, so the Sigma rule in {o.File} was dropped"));
                rejected++;
                continue;
            }
            rules.Add(o.Rule);
        }
        errors.AddRange(sigma.Notes);
        return new RuleSet(rules, errors) { RejectedRules = rejected };
    }

    private static SigmaLoadResult Finish(string dir, List<SigmaOutcome> outcomes, List<SigmaFileProblem> unreadable,
        List<SigmaFileProblem> untrusted, List<RuleValidationError> notes)
    {
        // Two Sigma rules with one id: the first in file order keeps it, as for the JSON packs.
        var owners = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < outcomes.Count; i++)
        {
            var rule = outcomes[i].Rule;
            if (rule is null) continue;
            if (owners.TryGetValue(rule.Id, out var first))
            {
                outcomes[i] = outcomes[i] with { Rule = null, Reason = $"its id is already used by the rule in {first}" };
                notes.RemoveAll(n => string.Equals(n.RuleId, rule.Id, StringComparison.OrdinalIgnoreCase) && n.Message.EndsWith($"({outcomes[i].File})", StringComparison.Ordinal));
                continue;
            }
            owners[rule.Id] = outcomes[i].File;
        }
        return new SigmaLoadResult { Directory = dir, Outcomes = outcomes, Unreadable = unreadable, Untrusted = untrusted, Notes = notes };
    }

    /// <summary>A reason when the text nests deeper than any Sigma rule, so the YAML parser never recurses into it.</summary>
    private static string? TooDeep(string yaml)
    {
        int depth = 0;
        foreach (char c in yaml)
        {
            if (c is '[' or '{') { if (++depth > MaxNesting) return $"it nests brackets more than {MaxNesting} deep; no Sigma rule does"; }
            else if (c is ']' or '}') { if (depth > 0) depth--; }
        }
        foreach (var line in yaml.Split('\n'))
        {
            int indent = 0;
            while (indent < line.Length && line[indent] == ' ') indent++;
            if (indent > MaxIndent) return $"it indents a line more than {MaxIndent} spaces; no Sigma rule does";
        }
        return null;
    }
}
