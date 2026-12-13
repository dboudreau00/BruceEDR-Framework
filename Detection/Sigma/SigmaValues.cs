using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace BruceEDR.Detection.Sigma;

internal enum ScalarKind { Null, Bool, Number, String }

/// <summary>One YAML scalar from a Sigma rule: its type as YAML reads it (a plain <c>443</c> is a number) and its text.</summary>
internal readonly record struct SigmaScalar(ScalarKind Kind, string Text);

/// <summary>
/// Turns one Sigma field test (<c>Field|modifier|modifier: value or values</c>) into rule conditions that match exactly
/// what the Sigma rule says, or refuses. The modifiers that translate are contains, startswith, endswith, all, re (with
/// i, m, s), cidr, windash, exists and cased; any other leaves the rule out.
/// </summary>
internal static class SigmaValues
{
    /// <summary>The characters windash lets a switch start with: hyphen-minus, slash, en dash, em dash, horizontal bar.</summary>
    internal const string WindashClass = "[-/\u2013\u2014\u2015]";

    /// <summary>pySigma refuses a value with more dash positions than this (5^3 variants).</summary>
    private const int MaxWindashPositions = 3;

    private static readonly Dictionary<string, string> Refused = new(StringComparer.OrdinalIgnoreCase)
    {
        ["base64"] = "matches the base64 form of the value, which BruceEDR does not translate",
        ["base64offset"] = "matches the value at any of three base64 alignments, which BruceEDR does not translate",
        ["utf16le"] = "matches the UTF-16 bytes of the value; BruceEDR's signals carry text, not bytes",
        ["utf16be"] = "matches the UTF-16 bytes of the value; BruceEDR's signals carry text, not bytes",
        ["utf16"] = "matches the UTF-16 bytes of the value; BruceEDR's signals carry text, not bytes",
        ["wide"] = "matches the UTF-16 bytes of the value; BruceEDR's signals carry text, not bytes",
        ["expand"] = "fills in placeholders from a processing pipeline, which BruceEDR does not have",
        ["fieldref"] = "compares two fields of one event, which BruceEDR's rules cannot do",
        ["gt"] = "compares numbers, which BruceEDR does not translate",
        ["gte"] = "compares numbers, which BruceEDR does not translate",
        ["lt"] = "compares numbers, which BruceEDR does not translate",
        ["lte"] = "compares numbers, which BruceEDR does not translate",
        ["neq"] = "is not translated",
        ["minute"] = "reads part of a date, which BruceEDR does not translate",
        ["hour"] = "reads part of a date, which BruceEDR does not translate",
        ["day"] = "reads part of a date, which BruceEDR does not translate",
        ["week"] = "reads part of a date, which BruceEDR does not translate",
        ["month"] = "reads part of a date, which BruceEDR does not translate",
        ["year"] = "reads part of a date, which BruceEDR does not translate",
    };

    private static readonly HashSet<string> Known = new(StringComparer.OrdinalIgnoreCase)
    {
        "contains", "startswith", "endswith", "all", "re", "i", "ignorecase", "m", "multiline", "s", "dotall",
        "cidr", "windash", "exists", "cased"
    };

    private sealed class Modifiers
    {
        public string? Position;          // contains | startswith | endswith
        public bool All, Re, IgnoreCase, Multiline, DotAll, Cidr, Windash, Exists, Cased;
    }

    /// <param name="key">The key as written, such as <c>CommandLine|contains|all</c>, for messages.</param>
    public static SigmaExpr Translate(FieldSpec spec, string key, IReadOnlyList<string> modifierNames,
        IReadOnlyList<SigmaScalar> values, bool writtenAsList)
    {
        var mods = ReadModifiers(key, modifierNames);
        if (values.Count == 0) throw new SigmaRefusal($"'{key}' has an empty list of values");
        if (values.Any(v => v.Kind == ScalarKind.Null) && (values.Count > 1 || writtenAsList))
            throw new SigmaRefusal($"'{key}' has null in a list; Sigma allows null only on its own");

        if (mods.Exists) return Exists(spec, key, mods, values);

        switch (spec.Handling)
        {
            case FieldHandling.Initiated: return Initiated(key, mods, values);
            case FieldHandling.RegistryEventType: return EventType(key, mods, values);
            case FieldHandling.GrantedAccess: return GrantedAccess(key, mods, values);
        }

        if (values[0].Kind == ScalarKind.Null)
        {
            if (HasAnyModifier(mods)) throw new SigmaRefusal($"'{key}' puts a modifier on null");
            // null: the field is not there. BruceEDR's signals do not tell an empty field from a missing one.
            return Literal(spec.BruceField, MatchOp.NotExists, "", false);
        }

        if (mods.Cidr) return Cidr(spec, key, mods, values);
        if (mods.Re) return Regexes(spec, key, mods, values);

        var pieces = values.Select(v => Piece(spec, key, mods, v.Text)).ToList();
        if (mods.All)
            return pieces.Count == 1 ? pieces[0].ToLiteral() : new SigmaAnd(pieces.Select(p => (SigmaExpr)p.ToLiteral()).ToArray());
        return Combine(pieces);
    }

    private static Modifiers ReadModifiers(string key, IReadOnlyList<string> names)
    {
        var m = new Modifiers();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (string raw in names)
        {
            string name = raw.Trim();
            if (name.Length == 0) throw new SigmaRefusal($"'{key}' has an empty modifier");
            if (Refused.TryGetValue(name, out var why)) throw new SigmaRefusal($"'{key}' uses the '{name}' modifier, which {why}");
            if (!Known.Contains(name)) throw new SigmaRefusal($"'{key}' uses '{name}', which is not a Sigma modifier BruceEDR knows");
            string canonical = name.ToLowerInvariant() switch { "ignorecase" => "i", "multiline" => "m", "dotall" => "s", var n => n };
            if (!seen.Add(canonical)) throw new SigmaRefusal($"'{key}' names the '{canonical}' modifier twice");
            switch (canonical)
            {
                case "contains" or "startswith" or "endswith":
                    if (m.Position is not null) throw new SigmaRefusal($"'{key}' combines '{m.Position}' and '{canonical}'");
                    m.Position = canonical;
                    break;
                case "all": m.All = true; break;
                case "re": m.Re = true; break;
                case "i": m.IgnoreCase = true; break;
                case "m": m.Multiline = true; break;
                case "s": m.DotAll = true; break;
                case "cidr": m.Cidr = true; break;
                case "windash": m.Windash = true; break;
                case "exists": m.Exists = true; break;
                case "cased": m.Cased = true; break;
            }
        }
        if ((m.IgnoreCase || m.Multiline || m.DotAll) && !m.Re)
            throw new SigmaRefusal($"'{key}' uses a regular expression flag (i, m or s) without 're'");
        if (m.Re && (m.Position is not null || m.Windash || m.Cidr))
            throw new SigmaRefusal($"'{key}' combines 're' with a modifier that changes the value; Sigma leaves that undefined");
        if (m.Cidr && (m.Position is not null || m.Windash || m.All || m.Cased))
            throw new SigmaRefusal($"'{key}' combines 'cidr' with another modifier");
        if (m.Exists && names.Count > 1)
            throw new SigmaRefusal($"'{key}' combines 'exists' with another modifier");
        return m;
    }

    private static bool HasAnyModifier(Modifiers m)
        => m.Position is not null || m.All || m.Re || m.Cidr || m.Windash || m.Exists || m.Cased;

    private static SigmaLiteral Literal(string field, MatchOp op, string value, bool caseSensitive, IReadOnlyList<string>? values = null)
        => new(new RuleCondition { Field = field, Op = op, Value = value, Values = values ?? Array.Empty<string>(), CaseSensitive = caseSensitive }, false);

    private static SigmaExpr Exists(FieldSpec spec, string key, Modifiers m, IReadOnlyList<SigmaScalar> values)
    {
        if (values.Count != 1 || !TryBool(values[0], out bool present))
            throw new SigmaRefusal($"'{key}' needs true or false");
        if (spec.Handling is FieldHandling.Initiated or FieldHandling.RegistryEventType)
            throw new SigmaRefusal($"'{key}' asks whether a field exists that BruceEDR does not carry as text");
        return Literal(spec.BruceField, present ? MatchOp.Exists : MatchOp.NotExists, "", false);
    }

    private static bool TryBool(SigmaScalar v, out bool value)
    {
        value = false;
        if (v.Kind is ScalarKind.Null) return false;
        if (string.Equals(v.Text, "true", StringComparison.OrdinalIgnoreCase)) { value = true; return true; }
        return string.Equals(v.Text, "false", StringComparison.OrdinalIgnoreCase);
    }

    private static SigmaExpr Initiated(string key, Modifiers m, IReadOnlyList<SigmaScalar> values)
    {
        if (HasAnyModifier(m)) throw new SigmaRefusal($"'{key}' puts a modifier on Initiated");
        var parts = new List<SigmaExpr>();
        foreach (var v in values)
        {
            if (!TryBool(v, out bool initiated)) throw new SigmaRefusal($"'{key}' must be 'true' or 'false'");
            parts.Add(new SigmaConst(initiated));
        }
        return parts.Count == 1 ? parts[0] : new SigmaOr(parts);
    }

    /// <summary>Sysmon's registry operations and the detail the registry monitor writes for each.</summary>
    internal static readonly IReadOnlyDictionary<string, string> RegistryOperations = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
    {
        ["SetValue"] = "set-value",
        ["CreateKey"] = "create-key",
        ["DeleteKey"] = "delete-key",
        ["DeleteValue"] = "delete-value",
        // The live monitor does not report renames; a Sysmon recording replayed through BruceEDR does.
        ["RenameKey"] = "rename-key",
        ["RenameValue"] = "rename-value",
    };

    private static SigmaExpr EventType(string key, Modifiers m, IReadOnlyList<SigmaScalar> values)
    {
        if (HasAnyModifier(m)) throw new SigmaRefusal($"'{key}' puts a modifier on EventType; only exact operation names translate");
        var details = new List<string>();
        foreach (var v in values)
        {
            if (!RegistryOperations.TryGetValue(v.Text, out var detail))
                throw new SigmaRefusal($"'{key}' asks for '{v.Text}'; the operations BruceEDR sees are {string.Join(", ", RegistryOperations.Keys)}");
            details.Add(detail);
        }
        return details.Count == 1
            ? Literal("detail", MatchOp.Equals, details[0], false)
            : Literal("detail", MatchOp.In, "", false, details);
    }

    private static SigmaExpr GrantedAccess(string key, Modifiers m, IReadOnlyList<SigmaScalar> values)
    {
        if (HasAnyModifier(m))
            throw new SigmaRefusal($"'{key}' puts a modifier on GrantedAccess; only exact access masks (0x1010) translate");
        var masks = new List<string>();
        foreach (var v in values)
        {
            if (!TryMask(v.Text, out uint mask))
                throw new SigmaRefusal($"'{key}' has '{v.Text}', which is not an access mask; only exact masks (0x1010) translate");
            masks.Add("0x" + mask.ToString("X", CultureInfo.InvariantCulture));
        }
        return masks.Count == 1
            ? Literal("desiredAccess", MatchOp.Equals, masks[0], false)
            : Literal("desiredAccess", MatchOp.In, "", false, masks);
    }

    private static bool TryMask(string text, out uint mask)
    {
        mask = 0;
        string t = text.Trim();
        if (t.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
            return t.Length > 2 && uint.TryParse(t.AsSpan(2), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out mask);
        return uint.TryParse(t, NumberStyles.None, CultureInfo.InvariantCulture, out mask);
    }

    private static SigmaExpr Cidr(FieldSpec spec, string key, Modifiers m, IReadOnlyList<SigmaScalar> values)
    {
        if (spec.Handling != FieldHandling.Plain) throw new SigmaRefusal($"'{key}' uses cidr on a field that is not an address");
        foreach (var v in values)
            if (!CidrRange.TryParse(v.Text, out _)) throw new SigmaRefusal($"'{key}' has '{v.Text}', which is not a network range");
        return Literal(spec.BruceField, MatchOp.CidrIn, "", false, values.Select(v => v.Text.Trim()).ToArray());
    }

    private static SigmaExpr Regexes(FieldSpec spec, string key, Modifiers m, IReadOnlyList<SigmaScalar> values)
    {
        if (spec.Handling == FieldHandling.ParentImage)
            throw new SigmaRefusal($"'{key}' matches the parent's full path with a regular expression; BruceEDR knows the parent by its file name only");
        string flags = (m.Multiline ? "m" : "") + (m.DotAll ? "s" : "");
        string prefix = flags.Length > 0 ? $"(?{flags})" : "";
        var parts = new List<SigmaExpr>();
        foreach (var v in values)
        {
            if (v.Text.Length == 0) throw new SigmaRefusal($"'{key}' has an empty regular expression");
            // Sigma regular expressions are case-sensitive unless 'i' says otherwise.
            parts.Add(Literal(spec.BruceField, MatchOp.Regex, prefix + v.Text, caseSensitive: !m.IgnoreCase));
        }
        if (parts.Count == 1) return parts[0];
        return m.All ? new SigmaAnd(parts) : new SigmaOr(parts);
    }

    // ------------------------------------------------------------------ plain and wildcard values

    private enum TokKind { Char, Star, Question }

    private readonly record struct Tok(TokKind Kind, char C, bool Dash = false);

    /// <summary>
    /// One value as a match on one field: its native operator when it has one, and the anchored regular expression it
    /// is equal to, used to join several values of one field into one condition.
    /// </summary>
    private sealed record PieceOf(string Field, MatchOp Op, string Value, bool CaseSensitive, string Pattern)
    {
        public SigmaLiteral ToLiteral() => Op == MatchOp.Regex
            ? Literal(Field, MatchOp.Regex, "(?s)" + Pattern, CaseSensitive)
            : Literal(Field, Op, Value, CaseSensitive);
    }

    private static PieceOf Piece(FieldSpec spec, string key, Modifiers m, string text)
    {
        var toks = Parse(text);
        if (m.Position is "contains" or "endswith") toks.Insert(0, new Tok(TokKind.Star, '*'));
        if (m.Position is "contains" or "startswith") toks.Add(new Tok(TokKind.Star, '*'));
        toks = CollapseStars(toks);
        if (m.Windash) MarkDashes(toks, key);

        bool cased = m.Cased;
        if (toks.Count == 0)
        {
            // '' with no modifier: the field has no text, which in BruceEDR's signals is the same as not there.
            return new PieceOf(spec.BruceField, MatchOp.NotExists, "", false, @"\A\z");
        }
        if (toks.All(t => t.Kind == TokKind.Star))
            throw new SigmaRefusal($"'{key}' has a value that matches any text; write 'exists: true' if that is what you mean");

        if (spec.Handling is FieldHandling.Image or FieldHandling.ParentImage && FileNameForm(toks, out var nameOp, out var name))
        {
            string nameField = spec.Handling == FieldHandling.ParentImage ? "parentName" : "processName";
            var nameToks = name.Select(c => new Tok(TokKind.Char, c)).ToList();
            if (nameOp == MatchOp.EndsWith) nameToks.Insert(0, new Tok(TokKind.Star, '*'));
            return new PieceOf(nameField, nameOp, name, cased, Pattern(nameToks));
        }
        if (spec.Handling == FieldHandling.ParentImage)
            throw new SigmaRefusal($"'{key}' matches the parent's path ('{text}'); BruceEDR knows the parent by its file name only, " +
                                   "so only 'endswith' a file name (\\name.exe) translates");

        string pattern = Pattern(toks);
        bool hasInnerWild = toks.Any(t => t.Kind == TokKind.Question || t.Dash) ||
                            toks.Skip(1).Take(Math.Max(0, toks.Count - 2)).Any(t => t.Kind == TokKind.Star);
        if (!hasInnerWild)
        {
            bool lead = toks[0].Kind == TokKind.Star, trail = toks[^1].Kind == TokKind.Star;
            string literal = new(toks.Where(t => t.Kind == TokKind.Char).Select(t => t.C).ToArray());
            var op = (lead, trail) switch
            {
                (false, false) => MatchOp.Equals,
                (true, true) => MatchOp.Contains,
                (false, true) => MatchOp.StartsWith,
                _ => MatchOp.EndsWith
            };
            return new PieceOf(spec.BruceField, op, literal, cased, pattern);
        }
        return new PieceOf(spec.BruceField, MatchOp.Regex, "", cased, pattern);
    }

    /// <summary>
    /// A path that ends in a file name and says nothing else (<c>*\cmd.exe</c>, <c>*cmd.exe</c>) is a test on the file
    /// name alone: a path ends with <c>\cmd.exe</c> exactly when its file name is <c>cmd.exe</c>, and ends with
    /// <c>md.exe</c> exactly when its file name does. BruceEDR always knows a process's file name, and not always its
    /// full path (the kernel's process-start event names only the file), so these are matched on the name.
    /// </summary>
    private static bool FileNameForm(List<Tok> toks, out MatchOp op, out string name)
    {
        op = default;
        name = "";
        if (toks.Count < 2 || toks[0].Kind != TokKind.Star) return false;
        if (toks.Skip(1).Any(t => t.Kind != TokKind.Char || t.Dash)) return false;
        string text = new(toks.Skip(1).Select(t => t.C).ToArray());
        if (text.Length > 1 && text[0] == '\\' && text.IndexOfAny(new[] { '\\', '/' }, 1) < 0)
        {
            op = MatchOp.Equals;
            name = text[1..];
            return true;
        }
        if (text.IndexOfAny(new[] { '\\', '/' }) < 0)
        {
            op = MatchOp.EndsWith;
            name = text;
            return true;
        }
        return false;
    }

    /// <summary>
    /// Sigma's string syntax: <c>*</c> any text, <c>?</c> one character, and a backslash escapes only <c>*</c>, <c>?</c>
    /// and itself (<c>\*</c> a star, <c>\\</c> one backslash); any other backslash is itself.
    /// </summary>
    private static List<Tok> Parse(string text)
    {
        var list = new List<Tok>(text.Length);
        for (int i = 0; i < text.Length; i++)
        {
            char c = text[i];
            if (c == '\\' && i + 1 < text.Length && text[i + 1] is '*' or '?' or '\\')
            {
                list.Add(new Tok(TokKind.Char, text[i + 1]));
                i++;
            }
            else if (c == '*') list.Add(new Tok(TokKind.Star, c));
            else if (c == '?') list.Add(new Tok(TokKind.Question, c));
            else list.Add(new Tok(TokKind.Char, c));
        }
        return list;
    }

    private static List<Tok> CollapseStars(List<Tok> toks)
    {
        var list = new List<Tok>(toks.Count);
        foreach (var t in toks)
            if (!(t.Kind == TokKind.Star && list.Count > 0 && list[^1].Kind == TokKind.Star)) list.Add(t);
        return list;
    }

    /// <summary>
    /// windash, as pySigma does it: a '-' or '/' that starts a word (no letter, digit or underscore before it, one
    /// after it) may be any of '-', '/', en dash, em dash or horizontal bar. More than three such places is refused.
    /// </summary>
    private static void MarkDashes(List<Tok> toks, string key)
    {
        int marked = 0;
        for (int i = 0; i < toks.Count; i++)
        {
            var t = toks[i];
            if (t.Kind != TokKind.Char || t.C is not ('-' or '/')) continue;
            bool before = i > 0 && toks[i - 1].Kind == TokKind.Char && IsWord(toks[i - 1].C);
            bool after = i + 1 < toks.Count && toks[i + 1].Kind == TokKind.Char && IsWord(toks[i + 1].C);
            if (before || !after) continue;
            toks[i] = t with { Dash = true };
            marked++;
        }
        if (marked > MaxWindashPositions)
            throw new SigmaRefusal($"'{key}' has {marked} switches for windash to vary; Sigma allows at most {MaxWindashPositions} in one value");
    }

    private static bool IsWord(char c) => char.IsLetterOrDigit(c) || c == '_';

    /// <summary>The value as an anchored .NET pattern, meant to run with dot matching newlines.</summary>
    private static string Pattern(List<Tok> toks)
    {
        var sb = new StringBuilder();
        int start = 0, end = toks.Count;
        if (end > 0 && toks[0].Kind == TokKind.Star) start = 1; else sb.Append(@"\A");
        bool trailing = end > start && toks[end - 1].Kind == TokKind.Star;
        if (trailing) end--;
        for (int i = start; i < end; i++)
        {
            var t = toks[i];
            sb.Append(t.Kind switch
            {
                TokKind.Star => ".*",
                TokKind.Question => ".",
                _ when t.Dash => WindashClass,
                _ => Regex.Escape(t.C.ToString())
            });
        }
        if (!trailing) sb.Append(@"\z");
        return sb.ToString();
    }

    /// <summary>
    /// Several values of one field are an OR. Values that land on one rule field with the same case rule become one
    /// condition (a set for exact values, one pattern otherwise); values on different fields (a path and a file name)
    /// stay separate alternatives.
    /// </summary>
    private static SigmaExpr Combine(List<PieceOf> pieces)
    {
        if (pieces.Count == 1) return pieces[0].ToLiteral();
        var parts = new List<SigmaExpr>();
        foreach (var group in pieces.GroupBy(p => (p.Field.ToLowerInvariant(), p.CaseSensitive, p.Op is MatchOp.NotExists)))
        {
            var list = group.ToList();
            if (list.Count == 1) { parts.Add(list[0].ToLiteral()); continue; }
            if (group.Key.Item3) { parts.Add(list[0].ToLiteral()); continue; }
            if (list.All(p => p.Op == MatchOp.Equals))
            {
                parts.Add(Literal(list[0].Field, MatchOp.In, "", list[0].CaseSensitive,
                    list.Select(p => p.Value).Distinct(list[0].CaseSensitive ? StringComparer.Ordinal : StringComparer.OrdinalIgnoreCase).ToArray()));
                continue;
            }
            string joined = "(?s)(?:" + string.Join("|", list.Select(p => p.Pattern).Distinct(StringComparer.Ordinal)) + ")";
            parts.Add(Literal(list[0].Field, MatchOp.Regex, joined, list[0].CaseSensitive));
        }
        return parts.Count == 1 ? parts[0] : new SigmaOr(parts);
    }
}
