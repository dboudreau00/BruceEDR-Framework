using System.Reflection;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace BruceEDR.Configuration;

/// <summary>
/// Finds the settings in a config file that the agent does not know. The loader reads the file
/// case-insensitively and skips what it does not recognise, so without this a mistyped key
/// ("warnThreshhold", "mod", "publisher", "actoin") is simply not applied and nothing says so.
/// A key an older version used is accepted without a word while it holds that version's default,
/// so existing files keep loading quietly.
/// </summary>
public static class ConfigKeyCheck
{
    /// <summary>
    /// Settings removed from the config over the years, with the value the old default had. They are
    /// accepted silently at that value and noted at any other, because it no longer does anything.
    /// </summary>
    private static readonly Dictionary<string, (string Default, string Why)> Removed = new(StringComparer.OrdinalIgnoreCase)
    {
        ["allowlist.requireValidChain"] = ("true", "a program is only ever trusted when its signature chain is valid"),
        ["response.collectTriageOnContain"] = ("false", "a triage zip is collected by the playbook's CollectTriage action"),
        ["api.studio.workspacePath"] = ("\"apistudio\"", "API Studio no longer has a workspace folder setting"),
    };

    /// <summary>Warnings for every unknown, removed-but-set or repeated key in <paramref name="json"/>.</summary>
    public static IReadOnlyList<ConfigIssue> Inspect(string json)
    {
        var issues = new List<ConfigIssue>();
        try
        {
            using var doc = JsonDocument.Parse(json, new JsonDocumentOptions
            {
                CommentHandling = JsonCommentHandling.Skip,
                AllowTrailingCommas = true
            });
            Walk(typeof(BruceConfig), doc.RootElement, "", issues);
        }
        catch (JsonException) { /* the strict parse already reported this */ }
        return issues;
    }

    private static void Walk(Type type, JsonElement el, string path, List<ConfigIssue> issues)
    {
        if (el.ValueKind == JsonValueKind.Array)
        {
            var element = ElementType(type);
            if (element is null || !IsSection(element)) return;
            int i = 0;
            foreach (var item in el.EnumerateArray()) Walk(element, item, $"{path}[{i++}]", issues);
            return;
        }
        if (el.ValueKind != JsonValueKind.Object || !IsSection(type)) return;

        var props = Settings(type);
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var member in el.EnumerateObject())
        {
            string where = path.Length == 0 ? member.Name : path + "." + member.Name;
            if (!seen.Add(member.Name))
                issues.Add(new ConfigIssue(ConfigSeverity.Warning,
                    $"'{where}' is written more than once; only the last one is used"));

            if (props.TryGetValue(member.Name, out var prop))
            {
                Walk(prop.PropertyType, member.Value, where, issues);
                continue;
            }

            string generic = Generic(where);
            if (Removed.TryGetValue(generic, out var old))
            {
                if (member.Value.GetRawText() != old.Default)
                    issues.Add(new ConfigIssue(ConfigSeverity.Warning,
                        $"'{where}' is a setting from an older version and does nothing now ({old.Why}); you can delete it"));
                continue;
            }

            // Spelled the way the file spells them (camelCase), not the way the C# properties are.
            string? near = Nearest(member.Name, props.Values.Select(p => JsonNamingPolicy.CamelCase.ConvertName(p.Name)));
            issues.Add(new ConfigIssue(ConfigSeverity.Warning,
                $"unknown setting '{where}' is ignored" +
                (near is null ? "" : $" (did you mean '{near}'?)")) { Setting = where, NameMistyped = near is not null && LooksMistyped(member.Name, near) });
        }
    }

    /// <summary>The path with list indexes removed, so a removed setting is found whichever entry carries it.</summary>
    internal static string Generic(string path)
    {
        int open;
        while ((open = path.IndexOf('[')) >= 0)
        {
            int close = path.IndexOf(']', open);
            if (close < 0) break;
            path = path.Remove(open, close - open + 1);
        }
        return path;
    }

    private static bool IsSection(Type t)
        => t.IsClass && t != typeof(string) && !t.IsArray && !typeof(System.Collections.IEnumerable).IsAssignableFrom(t);

    private static Type? ElementType(Type t) => t.IsArray ? t.GetElementType() : null;

    private static Dictionary<string, PropertyInfo> Settings(Type t)
        => t.GetProperties(BindingFlags.Public | BindingFlags.Instance)
            .Where(p => p.CanWrite && p.GetCustomAttribute<JsonIgnoreAttribute>() is null)
            .ToDictionary(p => p.Name, StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// The valid name closest to <paramref name="typed"/>, or null when nothing is close enough to be a
    /// fair guess. Counts a swapped pair of letters ("actoin") as one slip.
    /// </summary>
    public static string? Nearest(string typed, IEnumerable<string> valid)
    {
        string? best = null;
        int bestDistance = int.MaxValue;
        foreach (var name in valid)
        {
            int d = Distance(typed.ToLowerInvariant(), name.ToLowerInvariant());
            if (d < bestDistance) { bestDistance = d; best = name; }
        }
        int allowed = Math.Max(2, typed.Length / 3);
        return best is not null && bestDistance <= allowed ? best : null;
    }

    /// <summary>
    /// Whether an unknown name is sure enough a slip of <paramref name="near"/> to say so after every save, and to refuse one that
    /// could not keep it. The hint in the warning may guess; this may not, because "note", "todo" and "date" are two letters from a setting and are people's own notes.
    /// So a short name counts for one slip only, and one that starts like a comment ("_", "$", "/") never does.
    /// </summary>
    private static bool LooksMistyped(string typed, string near)
        => !(typed.Length > 0 && typed[0] is '_' or '$' or '/')
           && (typed.Length > 5 || Distance(typed.ToLowerInvariant(), near.ToLowerInvariant()) <= 1);

    // Optimal string alignment distance: insert, delete, replace, or swap two neighbours.
    private static int Distance(string a, string b)
    {
        var d = new int[a.Length + 1, b.Length + 1];
        for (int i = 0; i <= a.Length; i++) d[i, 0] = i;
        for (int j = 0; j <= b.Length; j++) d[0, j] = j;
        for (int i = 1; i <= a.Length; i++)
        {
            for (int j = 1; j <= b.Length; j++)
            {
                int cost = a[i - 1] == b[j - 1] ? 0 : 1;
                d[i, j] = Math.Min(Math.Min(d[i - 1, j] + 1, d[i, j - 1] + 1), d[i - 1, j - 1] + cost);
                if (i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1])
                    d[i, j] = Math.Min(d[i, j], d[i - 2, j - 2] + 1);
            }
        }
        return d[a.Length, b.Length];
    }
}
