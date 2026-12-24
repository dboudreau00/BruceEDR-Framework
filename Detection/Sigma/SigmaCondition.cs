using System.Text.RegularExpressions;

namespace BruceEDR.Detection.Sigma;

/// <summary>Why one Sigma rule could not be translated exactly. Caught per rule; never escapes the loader.</summary>
internal sealed class SigmaRefusal : Exception
{
    public SigmaRefusal(string reason) : base(reason) { }
}

/// <summary>A boolean expression over rule conditions: what a Sigma detection means, before it is laid out as clauses.</summary>
internal abstract record SigmaExpr;

/// <summary>One rule condition, true when the condition matches (or, negated, when it does not).</summary>
internal sealed record SigmaLiteral(RuleCondition Condition, bool Negated) : SigmaExpr;
internal sealed record SigmaAnd(IReadOnlyList<SigmaExpr> Items) : SigmaExpr;
internal sealed record SigmaOr(IReadOnlyList<SigmaExpr> Items) : SigmaExpr;
internal sealed record SigmaNot(SigmaExpr Inner) : SigmaExpr;
/// <summary>A test whose answer is known for every signal of the category, such as <c>Initiated: 'true'</c> on a network signal.</summary>
internal sealed record SigmaConst(bool Value) : SigmaExpr;

/// <summary>
/// The Sigma condition language: <c>and</c>, <c>or</c>, <c>not</c>, parentheses, <c>1 of</c> and <c>all of</c> a search
/// identifier or a pattern of them (<c>selection_*</c>), and <c>them</c>. Precedence from loosest: or, and, not, x of,
/// parentheses. An aggregation (<c>| count() ...</c>) or <c>near</c> is refused: it needs more than one event.
/// </summary>
internal sealed class SigmaConditionParser
{
    private readonly List<string> _tokens;
    private readonly IReadOnlyList<string> _identifiers;
    private readonly Func<string, SigmaExpr> _resolve;
    private int _pos;
    private int _depth;

    /// <summary>
    /// How many parentheses and 'not' may stand inside each other. Each one is a level of recursion here and in
    /// <see cref="SigmaNormalForm"/>, and a stack overflow ends the process: no catch can turn it into a rule left out.
    /// </summary>
    private const int MaxDepth = 64;

    private SigmaConditionParser(List<string> tokens, IReadOnlyList<string> identifiers, Func<string, SigmaExpr> resolve)
    {
        _tokens = tokens;
        _identifiers = identifiers;
        _resolve = resolve;
    }

    /// <param name="identifiers">The search identifiers the detection defines, in file order.</param>
    /// <param name="resolve">Translates one search identifier; called only for the ones the condition uses.</param>
    public static SigmaExpr Parse(string condition, IReadOnlyList<string> identifiers, Func<string, SigmaExpr> resolve)
    {
        if (string.IsNullOrWhiteSpace(condition)) throw new SigmaRefusal("the condition is empty");
        if (condition.Contains('|'))
            throw new SigmaRefusal("the condition aggregates events ('| count()' and the like); BruceEDR's rules look at one event at a time");
        var parser = new SigmaConditionParser(Tokenize(condition), identifiers, resolve);
        var expr = parser.ParseOr();
        if (parser._pos < parser._tokens.Count)
            throw new SigmaRefusal($"the condition has '{parser._tokens[parser._pos]}' where it should end");
        return expr;
    }

    private static readonly Regex Token = new(@"\s*(\(|\)|[^\s()]+)", RegexOptions.CultureInvariant);

    private static List<string> Tokenize(string text)
    {
        var list = new List<string>();
        foreach (Match m in Token.Matches(text))
            if (m.Groups[1].Value.Length > 0) list.Add(m.Groups[1].Value);
        return list;
    }

    private string? Peek => _pos < _tokens.Count ? _tokens[_pos] : null;
    private bool PeekIs(string word) => string.Equals(Peek, word, StringComparison.OrdinalIgnoreCase);

    private SigmaExpr ParseOr()
    {
        var items = new List<SigmaExpr> { ParseAnd() };
        while (PeekIs("or")) { _pos++; items.Add(ParseAnd()); }
        return items.Count == 1 ? items[0] : new SigmaOr(items);
    }

    private SigmaExpr ParseAnd()
    {
        var items = new List<SigmaExpr> { ParseNot() };
        while (PeekIs("and")) { _pos++; items.Add(ParseNot()); }
        return items.Count == 1 ? items[0] : new SigmaAnd(items);
    }

    private SigmaExpr ParseNot()
    {
        if (!PeekIs("not")) return ParsePrimary();
        _pos++;
        Deeper();
        var inner = ParseNot();
        _depth--;
        return new SigmaNot(inner);
    }

    private void Deeper()
    {
        if (++_depth > MaxDepth) throw new SigmaRefusal($"the condition nests deeper than {MaxDepth} levels; no Sigma rule does");
    }

    private SigmaExpr ParsePrimary()
    {
        string? t = Peek;
        if (t is null) throw new SigmaRefusal("the condition ends where it expects a search identifier");
        if (t == "(")
        {
            _pos++;
            Deeper();
            var inner = ParseOr();
            _depth--;
            if (Peek != ")") throw new SigmaRefusal("the condition has a '(' that is never closed");
            _pos++;
            return inner;
        }
        if (t == ")") throw new SigmaRefusal("the condition has a ')' with no '(' before it");
        if (string.Equals(t, "and", StringComparison.OrdinalIgnoreCase) || string.Equals(t, "or", StringComparison.OrdinalIgnoreCase))
            throw new SigmaRefusal($"the condition has '{t}' where it expects a search identifier");
        if (string.Equals(t, "near", StringComparison.OrdinalIgnoreCase))
            throw new SigmaRefusal("the condition uses 'near', which needs more than one event");

        if (_pos + 1 < _tokens.Count && string.Equals(_tokens[_pos + 1], "of", StringComparison.OrdinalIgnoreCase))
        {
            bool all;
            if (t == "1") all = false;
            else if (string.Equals(t, "all", StringComparison.OrdinalIgnoreCase)) all = true;
            else throw new SigmaRefusal($"the condition uses '{t} of'; only '1 of' and 'all of' translate");
            _pos += 2;
            string? target = Peek ?? throw new SigmaRefusal($"the condition ends after '{t} of'");
            _pos++;
            var names = Matching(target);
            var parts = names.Select(_resolve).ToList();
            if (parts.Count == 1) return parts[0];
            return all ? new SigmaAnd(parts) : new SigmaOr(parts);
        }

        _pos++;
        if (t.Contains('*'))
            throw new SigmaRefusal($"the condition names '{t}' on its own; a pattern of search identifiers needs '1 of' or 'all of' before it");
        string? found = _identifiers.FirstOrDefault(i => string.Equals(i, t, StringComparison.Ordinal));
        if (found is null) throw new SigmaRefusal($"the condition names '{t}', which the detection does not define");
        return _resolve(found);
    }

    private IReadOnlyList<string> Matching(string target)
    {
        if (string.Equals(target, "them", StringComparison.OrdinalIgnoreCase))
        {
            var them = _identifiers.Where(i => !i.StartsWith('_')).ToList();
            if (them.Count == 0) throw new SigmaRefusal("the condition says 'them', but the detection defines no search identifier");
            return them;
        }
        if (!target.Contains('*'))
        {
            string? one = _identifiers.FirstOrDefault(i => string.Equals(i, target, StringComparison.Ordinal));
            return one is null
                ? throw new SigmaRefusal($"the condition names '{target}', which the detection does not define")
                : new[] { one };
        }
        var rx = new Regex("^" + Regex.Escape(target).Replace(@"\*", ".*") + "$", RegexOptions.CultureInvariant | RegexOptions.Singleline);
        var matched = _identifiers.Where(i => rx.IsMatch(i)).ToList();
        if (matched.Count == 0) throw new SigmaRefusal($"the condition's pattern '{target}' matches no search identifier");
        return matched;
    }
}

/// <summary>
/// Lays a condition out as BruceEDR's rule model needs it: OR of clauses, each an AND of conditions that must match
/// and conditions that must not. That is disjunctive normal form, which can be much longer than the condition
/// (<c>not (a and b)</c> becomes two clauses), so it stops at <see cref="MaxClauses"/> and the rule is left out
/// rather than cut short.
/// </summary>
internal static class SigmaNormalForm
{
    public const int MaxClauses = 256;

    /// <summary>Negations pushed down to the conditions, constants folded away where they decide a branch.</summary>
    public static SigmaExpr PushNot(SigmaExpr e, bool negate = false) => e switch
    {
        SigmaNot n => PushNot(n.Inner, !negate),
        SigmaConst c => new SigmaConst(c.Value ^ negate),
        SigmaLiteral l => negate ? l with { Negated = !l.Negated } : l,
        SigmaAnd a => negate ? new SigmaOr(a.Items.Select(i => PushNot(i, true)).ToArray())
                             : new SigmaAnd(a.Items.Select(i => PushNot(i, false)).ToArray()),
        SigmaOr o => negate ? new SigmaAnd(o.Items.Select(i => PushNot(i, true)).ToArray())
                            : new SigmaOr(o.Items.Select(i => PushNot(i, false)).ToArray()),
        _ => throw new SigmaRefusal("the condition could not be read")
    };

    /// <summary>The clauses of an expression in which every negation sits on a literal (see <see cref="PushNot"/>).</summary>
    public static List<List<SigmaLiteral>> Clauses(SigmaExpr e)
    {
        switch (e)
        {
            case SigmaConst c:
                return c.Value ? new List<List<SigmaLiteral>> { new() } : new List<List<SigmaLiteral>>();
            case SigmaLiteral l:
                return new List<List<SigmaLiteral>> { new() { l } };
            case SigmaOr o:
            {
                var all = new List<List<SigmaLiteral>>();
                foreach (var item in o.Items)
                {
                    all.AddRange(Clauses(item));
                    Check(all.Count);
                }
                return all;
            }
            case SigmaAnd a:
            {
                var acc = new List<List<SigmaLiteral>> { new() };
                foreach (var item in a.Items)
                {
                    var next = Clauses(item);
                    if (next.Count == 0) return next;   // one part can never be true, so neither can the whole
                    Check((long)acc.Count * next.Count);
                    var product = new List<List<SigmaLiteral>>(acc.Count * next.Count);
                    foreach (var left in acc)
                        foreach (var right in next)
                        {
                            var merged = new List<SigmaLiteral>(left.Count + right.Count);
                            merged.AddRange(left);
                            merged.AddRange(right);
                            product.Add(merged);
                        }
                    acc = product;
                }
                return acc;
            }
            default:
                throw new SigmaRefusal("the condition could not be read");
        }
    }

    private static void Check(long count)
    {
        if (count > MaxClauses)
            throw new SigmaRefusal($"the condition becomes more than {MaxClauses} alternatives in BruceEDR's rule model " +
                                   "(each 'not' over several fields doubles them); split the rule or simplify its filters");
    }
}
