using System.Globalization;
using System.Text.RegularExpressions;
using BruceEDR.Core;
using YamlDotNet.RepresentationModel;

namespace BruceEDR.Detection.Sigma;

/// <summary>
/// Translates one Sigma rule (one YAML document) into a <see cref="DetectionRule"/>, or says why it cannot. The
/// translation is exact or it does not happen: an unknown field, a modifier that does not map, a correlation, a log
/// source BruceEDR has no signal for, all leave the rule out with the reason.
/// </summary>
internal static class SigmaTranslator
{
    /// <summary>A document that expands past this many nodes (YAML anchors can multiply a small file) is refused.</summary>
    private const int MaxNodes = 20_000;

    private static readonly Regex TechniqueTag = new(@"^attack\.(t\d{4}(?:\.\d{3})?)$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    public static SigmaOutcome Translate(YamlNode root, string file, int document, List<RuleValidationError> notes)
    {
        var outcome = new SigmaOutcome { File = file, Document = document };
        if (root is not YamlMappingNode map)
            return outcome with { Reason = "the document is not a Sigma rule (a YAML mapping with title, logsource and detection)" };

        string title = Text(map, "title");
        string id = Text(map, "id");
        string level = Text(map, "level").ToLowerInvariant();
        string category = map.Children.TryGetValue(new YamlScalarNode("logsource"), out var ls) && ls is YamlMappingNode lsm
            ? Text(lsm, "category").ToLowerInvariant() : "";
        outcome = outcome with
        {
            SigmaId = id,
            Title = title,
            Level = level,
            Category = category,
            References = List(map, "references")
        };

        try
        {
            CountNodes(root);
            var rule = Build(map, file, document, title, id, level, category);
            var problems = RuleEngine.Validate(rule);
            var blocking = problems.Where(p => p.IsBlocking).ToList();
            if (blocking.Count > 0)
                return outcome with { Reason = "the translated rule fails BruceEDR's rule checks: " + string.Join("; ", blocking.Select(b => b.Message)) };
            foreach (var p in problems)
                notes.Add(new RuleValidationError(rule.Id, $"{p.Message} ({file})"));
            return outcome with { Rule = rule };
        }
        catch (SigmaRefusal r)
        {
            return outcome with { Reason = r.Message };
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // Defence in depth: a document shape nobody anticipated is a rule left out, never a failed load.
            return outcome with { Reason = $"the rule could not be read ({ex.GetType().Name}: {ex.Message})" };
        }
    }

    private static DetectionRule Build(YamlMappingNode map, string file, int document, string title, string id, string level, string category)
    {
        foreach (string key in new[] { "correlation", "action", "filter", "rules" })
            if (Has(map, key))
                throw new SigmaRefusal(key switch
                {
                    "correlation" => "it is a correlation rule, which counts or orders several events; BruceEDR's rules look at one event at a time",
                    "action" => "it is part of a rule collection (action: global, reset or repeat); write the rule out in full in one document",
                    _ => "it is a Sigma filter or meta rule, not a detection rule"
                });

        if (title.Length == 0) throw new SigmaRefusal("it has no title");
        if (id.Length > 0 && id.AsSpan().IndexOfAny(" \t\r\n") >= 0) throw new SigmaRefusal($"its id '{id}' contains white space");

        string status = Text(map, "status").ToLowerInvariant();
        if (status is "deprecated" or "unsupported")
            throw new SigmaRefusal($"its status is '{status}': its authors say it should not be used");

        if (level.Length == 0) throw new SigmaRefusal("it has no level, so there is no score to give it (informational, low, medium, high or critical)");
        int score = SigmaLevels.ScoreFor(level) ?? throw new SigmaRefusal($"its level '{level}' is not a Sigma level (informational, low, medium, high, critical)");

        if (!map.Children.TryGetValue(new YamlScalarNode("logsource"), out var lsNode) || lsNode is not YamlMappingNode logsource)
            throw new SigmaRefusal("it has no logsource");
        string product = Text(logsource, "product").ToLowerInvariant();
        string service = Text(logsource, "service");
        if (product.Length == 0) throw new SigmaRefusal("its logsource names no product; BruceEDR translates product: windows");
        if (product != "windows") throw new SigmaRefusal($"its logsource is product '{product}'; BruceEDR translates product: windows");
        if (service.Length > 0)
            throw new SigmaRefusal($"its logsource is the '{service}' service; BruceEDR translates the category log sources " +
                                   $"({string.Join(", ", SigmaTaxonomy.Specs.Select(s => s.Name))})");
        if (category.Length == 0) throw new SigmaRefusal("its logsource names no category");
        var spec = SigmaTaxonomy.Find(category)
                   ?? throw new SigmaRefusal($"BruceEDR has no signal for the logsource category '{category}'");

        if (!map.Children.TryGetValue(new YamlScalarNode("detection"), out var detNode) || detNode is not YamlMappingNode detection)
            throw new SigmaRefusal("it has no detection");

        var clauses = Clauses(detection, spec);

        string ruleId = "sigma-" + (id.Length > 0 ? id : Stem(file) + (document > 0 ? "-" + (document + 1).ToString(CultureInfo.InvariantCulture) : ""));
        var techniques = List(map, "tags")
            .Select(t => TechniqueTag.Match(t.Trim()))
            .Where(m => m.Success)
            .Select(m => m.Groups[1].Value.ToUpperInvariant())
            .Distinct(StringComparer.Ordinal)
            .ToArray();

        return new DetectionRule
        {
            Id = ruleId,
            Title = title,
            Description = Text(map, "description"),
            Author = Text(map, "author"),
            Severity = level,
            Score = score,
            Techniques = techniques,
            References = List(map, "references"),
            Enabled = true,
            // A Sigma rule says one event is suspicious; the same process doing it again is the same finding.
            OncePerProcess = true,
            Kinds = new[] { spec.Kind.ToString() },
            Detection = clauses,
            FalsePositives = List(map, "falsepositives")
        };
    }

    private static string Stem(string file)
    {
        string stem = Path.GetFileNameWithoutExtension(file);
        var chars = stem.Select(c => char.IsWhiteSpace(c) ? '-' : c).ToArray();
        return new string(chars);
    }

    // ------------------------------------------------------------------ detection

    private static IReadOnlyList<RuleClause> Clauses(YamlMappingNode detection, CategorySpec spec)
    {
        if (Has(detection, "timeframe"))
            throw new SigmaRefusal("its detection has a timeframe, which spans several events; BruceEDR's rules look at one event at a time");

        var identifiers = new List<string>();
        var searches = new Dictionary<string, YamlNode>(StringComparer.Ordinal);
        YamlNode? conditionNode = null;
        foreach (var (k, v) in detection.Children)
        {
            string name = (k as YamlScalarNode)?.Value ?? "";
            if (name == "condition") { conditionNode = v; continue; }
            if (name.Length == 0) throw new SigmaRefusal("its detection has a key that is not a name");
            identifiers.Add(name);
            searches[name] = v;
        }
        if (conditionNode is null) throw new SigmaRefusal("its detection has no condition");

        var conditions = conditionNode switch
        {
            YamlScalarNode s => new List<string> { s.Value ?? "" },
            YamlSequenceNode seq when seq.Children.All(c => c is YamlScalarNode) => seq.Children.Select(c => ((YamlScalarNode)c).Value ?? "").ToList(),
            _ => throw new SigmaRefusal("its condition is neither text nor a list of text")
        };
        if (conditions.Count == 0) throw new SigmaRefusal("its condition is an empty list");

        var cache = new Dictionary<string, SigmaExpr>(StringComparer.Ordinal);
        SigmaExpr Resolve(string name)
        {
            if (!cache.TryGetValue(name, out var e))
            {
                e = Search(name, searches[name], spec);
                cache[name] = e;
            }
            return e;
        }

        // A list of conditions is an OR of them.
        var parsed = conditions.Select(c => SigmaConditionParser.Parse(c, identifiers, Resolve)).ToList();
        SigmaExpr whole = parsed.Count == 1 ? parsed[0] : new SigmaOr(parsed);

        var dnf = SigmaNormalForm.Clauses(SigmaNormalForm.PushNot(whole));
        var (extraAll, extraNone) = CategoryConditions(spec);
        var kindOnly = new RuleCondition { Field = "kind", Op = MatchOp.Equals, Value = spec.Kind.ToString() };

        var result = new List<RuleClause>();
        foreach (var literals in dnf)
        {
            var all = new List<RuleCondition>();
            var none = new List<RuleCondition>();
            bool contradiction = false;
            foreach (var lit in literals)
            {
                var (cond, negated) = Positive(lit);
                var mine = negated ? none : all;
                var other = negated ? all : none;
                if (other.Any(c => ReferenceEquals(c, cond))) { contradiction = true; break; }
                if (!mine.Any(c => ReferenceEquals(c, cond))) mine.Add(cond);
            }
            if (contradiction) continue;   // "x and not x" can never match
            // A filter leaves something out by a fact the signal must carry. A live process start can name only the file, and no
            // live signal names a user: without this the filter fails and the rule fires on the very thing it leaves out.
            if (none.Any(c => c.Field == "imagePath")) all.Add(FullImagePath);
            if (none.Any(c => c.Field == "user") && !all.Any(c => c.Field == "user")) all.Add(new RuleCondition { Field = "user", Op = MatchOp.Exists });
            all.AddRange(extraAll);
            none.AddRange(extraNone);
            // A clause that only says what must not be there matches every other signal of the kind, as the Sigma
            // rule says; the model needs one positive test, and the kind is the one that is always true here.
            if (all.Count == 0) all.Add(kindOnly);
            result.Add(new RuleClause { All = all, None = none });
        }
        if (result.Count == 0) throw new SigmaRefusal("its condition can never be true for a signal BruceEDR sees");
        return result;
    }

    /// <summary>A path with its folder (C:\..., \\server\..., \Device\...), not only a file name.</summary>
    private static readonly RuleCondition FullImagePath = new() { Field = "imagePath", Op = MatchOp.Regex, Value = @"^(?:[A-Za-z]:)?\\" };

    /// <summary>"not exists" is "missing" and "not missing" is "exists": both read better as a test that must hold.</summary>
    private static (RuleCondition, bool Negated) Positive(SigmaLiteral lit)
    {
        if (!lit.Negated) return (lit.Condition, false);
        return lit.Condition.Op switch
        {
            MatchOp.Exists => (lit.Condition with { Op = MatchOp.NotExists }, false),
            MatchOp.NotExists => (lit.Condition with { Op = MatchOp.Exists }, false),
            _ => (lit.Condition, true)
        };
    }

    /// <summary>
    /// What makes a signal of the kind an event of the Sigma category. The kernel reports every file open as a file
    /// signal; only a creation or overwrite is a Sysmon file_event. The process list BruceEDR reads at start is not a
    /// process creation. registry_set, registry_add and registry_delete are one operation each.
    /// </summary>
    private static (RuleCondition[] All, RuleCondition[] None) CategoryConditions(CategorySpec spec)
    {
        static RuleCondition Detail(MatchOp op, params string[] values) => values.Length == 1
            ? new RuleCondition { Field = "detail", Op = op, Value = values[0] }
            : new RuleCondition { Field = "detail", Op = op, Values = values };

        return spec.Name switch
        {
            "process_creation" => (Array.Empty<RuleCondition>(), new[] { Detail(MatchOp.Equals, ProcessRundown.Detail) }),
            "file_event" => (Array.Empty<RuleCondition>(), new[] { Detail(MatchOp.In, "open", "dir") }),
            "registry_set" => (new[] { Detail(MatchOp.Equals, "set-value") }, Array.Empty<RuleCondition>()),
            "registry_add" => (new[] { Detail(MatchOp.Equals, "create-key") }, Array.Empty<RuleCondition>()),
            "registry_delete" => (new[] { Detail(MatchOp.In, "delete-key", "delete-value") }, Array.Empty<RuleCondition>()),
            _ => (Array.Empty<RuleCondition>(), Array.Empty<RuleCondition>())
        };
    }

    private static SigmaExpr Search(string name, YamlNode node, CategorySpec spec)
    {
        switch (node)
        {
            case YamlMappingNode m:
                return Map(name, m, spec);
            case YamlSequenceNode seq when seq.Children.Count == 0:
                throw new SigmaRefusal($"'{name}' is an empty list");
            case YamlSequenceNode seq when seq.Children.All(c => c is YamlMappingNode):
            {
                var parts = seq.Children.Select(c => Map(name, (YamlMappingNode)c, spec)).ToList();
                return parts.Count == 1 ? parts[0] : new SigmaOr(parts);
            }
            case YamlSequenceNode seq when seq.Children.All(c => c is YamlScalarNode):
                throw new SigmaRefusal($"'{name}' is a list of keywords searched anywhere in the event; BruceEDR's signals have no raw event text to search");
            case YamlScalarNode:
                throw new SigmaRefusal($"'{name}' is a keyword searched anywhere in the event; BruceEDR's signals have no raw event text to search");
            default:
                throw new SigmaRefusal($"'{name}' mixes field maps and keywords in one list");
        }
    }

    private static SigmaExpr Map(string name, YamlMappingNode m, CategorySpec spec)
    {
        if (m.Children.Count == 0) throw new SigmaRefusal($"'{name}' is empty");
        var parts = new List<SigmaExpr>();
        foreach (var (k, v) in m.Children)
        {
            string key = (k as YamlScalarNode)?.Value ?? "";
            var split = key.Split('|');
            string field = split[0].Trim();
            if (field.Length == 0)
                throw new SigmaRefusal($"'{name}' searches keywords ('{key}') anywhere in the event; BruceEDR's signals have no raw event text to search");

            var fieldSpec = Array.Find(spec.Fields, f => string.Equals(f.Sigma, field, StringComparison.OrdinalIgnoreCase));
            if (fieldSpec is null)
            {
                string why = SigmaTaxonomy.NotTranslated.TryGetValue(field, out var reason)
                    ? reason
                    : $"BruceEDR has no field for it in {spec.Name} rules (it translates {string.Join(", ", spec.Fields.Select(f => f.Sigma))})";
                throw new SigmaRefusal($"'{name}' tests the field '{field}': {why}");
            }

            bool asList = v is YamlSequenceNode;
            var values = v switch
            {
                YamlScalarNode s => new List<SigmaScalar> { Scalar(s) },
                YamlSequenceNode seq when seq.Children.All(c => c is YamlScalarNode) => seq.Children.Select(c => Scalar((YamlScalarNode)c)).ToList(),
                _ => throw new SigmaRefusal($"'{name}' gives '{key}' a value that is neither text nor a list of text")
            };
            parts.Add(SigmaValues.Translate(fieldSpec, key, split.Skip(1).ToArray(), values, asList));
        }
        return parts.Count == 1 ? parts[0] : new SigmaAnd(parts);
    }

    private static readonly Regex Decimal = new(@"^[-+]?[0-9]+$", RegexOptions.CultureInvariant);
    private static readonly Regex Hex = new(@"^0x[0-9a-fA-F]+$", RegexOptions.CultureInvariant);

    /// <summary>A YAML scalar as YAML types it: an unquoted 443 is a number, an unquoted null or ~ is null.</summary>
    internal static SigmaScalar Scalar(YamlScalarNode s)
    {
        string text = s.Value ?? "";
        if (s.Style is not (YamlDotNet.Core.ScalarStyle.Plain or YamlDotNet.Core.ScalarStyle.Any))
            return new SigmaScalar(ScalarKind.String, text);
        if (text.Length == 0 || text is "~" or "null" or "Null" or "NULL") return new SigmaScalar(ScalarKind.Null, "");
        if (text is "true" or "True" or "TRUE") return new SigmaScalar(ScalarKind.Bool, "true");
        if (text is "false" or "False" or "FALSE") return new SigmaScalar(ScalarKind.Bool, "false");
        if (Decimal.IsMatch(text) && long.TryParse(text, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out long n))
            return new SigmaScalar(ScalarKind.Number, n.ToString(CultureInfo.InvariantCulture));
        // A YAML 0x number is kept as written: GrantedAccess reads it as a mask, and a text field compares the text.
        if (Hex.IsMatch(text)) return new SigmaScalar(ScalarKind.Number, text);
        return new SigmaScalar(ScalarKind.String, text);
    }

    // ------------------------------------------------------------------ YAML helpers

    private static bool Has(YamlMappingNode map, string key) => map.Children.ContainsKey(new YamlScalarNode(key));

    private static string Text(YamlMappingNode map, string key)
        => map.Children.TryGetValue(new YamlScalarNode(key), out var v) && v is YamlScalarNode s ? (s.Value ?? "").Trim() : "";

    private static IReadOnlyList<string> List(YamlMappingNode map, string key)
    {
        if (!map.Children.TryGetValue(new YamlScalarNode(key), out var v)) return Array.Empty<string>();
        return v switch
        {
            YamlScalarNode s when !string.IsNullOrWhiteSpace(s.Value) => new[] { s.Value!.Trim() },
            YamlSequenceNode seq => seq.Children.OfType<YamlScalarNode>().Select(c => (c.Value ?? "").Trim()).Where(t => t.Length > 0).ToArray(),
            _ => Array.Empty<string>()
        };
    }

    private static void CountNodes(YamlNode root)
    {
        int count = 0;
        var stack = new Stack<YamlNode>();
        stack.Push(root);
        while (stack.Count > 0)
        {
            var n = stack.Pop();
            if (++count > MaxNodes)
                throw new SigmaRefusal($"the rule is larger than {MaxNodes} YAML nodes once its anchors are expanded");
            switch (n)
            {
                case YamlMappingNode m:
                    foreach (var (k, v) in m.Children) { stack.Push(k); stack.Push(v); }
                    break;
                case YamlSequenceNode s:
                    foreach (var c in s.Children) stack.Push(c);
                    break;
            }
        }
    }
}
