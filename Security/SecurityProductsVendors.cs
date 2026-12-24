using System.Text.Json;
using BruceEDR.Response;

namespace BruceEDR.Security;

/// <summary>One publisher on the security vendor list.</summary>
/// <param name="Publisher">The name a valid Authenticode signature carries, exactly as Windows shows it.</param>
/// <param name="Product">What the vendor makes, for the log line.</param>
/// <param name="Folders">When not empty, the program must sit under one of these folders for the entry to count.</param>
public sealed record SecurityVendor(string Publisher, string Product, IReadOnlyList<string> Folders);

/// <summary>
/// The publishers of antivirus, anti-malware and EDR products (integrations/security-vendors.json). BruceEDR never
/// suspends, kills, firewall-blocks or quarantines a process whose program carries a VALID signature from one of
/// them and sits where only administrators can write; see <see cref="ContainmentGuard"/>. Detection still scores
/// the process and the verdict is still recorded.
///
/// The list is a file an administrator can extend, so it is held to the same rules as the safe-process lists: a
/// file a standard user could edit is not loaded at all, and an entry that would put too much beyond containment
/// is ignored and said. Microsoft signs Windows itself, PowerShell included, so a Microsoft publisher only counts
/// with the folders its security product lives in.
/// </summary>
public sealed class SecurityVendors
{
    public static SecurityVendors Empty { get; } = new(Array.Empty<SecurityVendor>());

    private readonly Dictionary<string, List<SecurityVendor>> _byPublisher = new(StringComparer.OrdinalIgnoreCase);

    private SecurityVendors(IEnumerable<SecurityVendor> vendors)
    {
        foreach (var v in vendors)
        {
            if (!_byPublisher.TryGetValue(v.Publisher, out var list)) _byPublisher[v.Publisher] = list = new List<SecurityVendor>();
            list.Add(v);
        }
    }

    /// <summary>Distinct publishers on the list.</summary>
    public int Count => _byPublisher.Count;

    public IReadOnlyCollection<string> Publishers => _byPublisher.Keys;

    internal static SecurityVendors Of(params SecurityVendor[] vendors) => new(vendors);

    /// <summary>
    /// The entry that covers a program signed by <paramref name="publisher"/> at <paramref name="imagePath"/>, or
    /// null. Script hosts never match, whoever signed them: everything one of them ran would be beyond containment.
    /// </summary>
    public SecurityVendor? Match(string? publisher, string? imagePath)
    {
        if (string.IsNullOrWhiteSpace(publisher) || string.IsNullOrWhiteSpace(imagePath)) return null;
        if (!_byPublisher.TryGetValue(publisher.Trim(), out var entries)) return null;
        string? full = SafeProcesses.FullPath(imagePath);
        if (full is null || SafeProcesses.IsScriptHost(Path.GetFileName(full))) return null;
        foreach (var entry in entries)
        {
            if (entry.Folders.Count == 0) return entry;
            foreach (var folder in entry.Folders)
                if (full.StartsWith(folder, StringComparison.OrdinalIgnoreCase)) return entry;
        }
        return null;
    }

    /// <summary>
    /// The list file and every <c>security-vendors.*.json</c> beside it (an administrator's own additions, which an
    /// upgrade never replaces). <paramref name="writeRisk"/> is null for a file only administrators can change; any
    /// other file is skipped and noted.
    /// </summary>
    public static SecurityVendors Load(string file, Func<string, string?> writeRisk, Action<string> note) => Load(file, writeRisk, note, null);

    /// <param name="held">Reads the files, and knows afterwards which ones another program held. Null does not wait for any.</param>
    internal static SecurityVendors Load(string file, Func<string, string?> writeRisk, Action<string> note, HeldFiles? held)
    {
        held ??= new HeldFiles(TimeSpan.Zero);
        var files = new List<string>();
        if (File.Exists(file)) files.Add(file);
        else note($"{Path.GetFileName(file)} not found at {file}");
        try
        {
            string? dir = Path.GetDirectoryName(Path.GetFullPath(file));
            if (dir is not null && Directory.Exists(dir))
                files.AddRange(held.GetFiles(dir, "security-vendors.*.json")
                    .Where(f => !string.Equals(Path.GetFullPath(f), Path.GetFullPath(file), StringComparison.OrdinalIgnoreCase))
                    .Order(StringComparer.OrdinalIgnoreCase));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            note($"the folder of {Path.GetFileName(file)} could not be listed: {ex.Message}");
        }

        var vendors = new List<SecurityVendor>();
        foreach (var path in files)
        {
            string name = Path.GetFileName(path);
            if (writeRisk(path) is { } risk)
            {
                note($"{name} not loaded: {risk}");
                continue;
            }
            try { vendors.AddRange(Parse(name, held.ReadAllText(path), note)); }
            catch (IOException ex) { note($"{name} not loaded: {ex.Message}"); }
            catch (UnauthorizedAccessException ex) { note($"{name} not loaded: {ex.Message}"); }
        }
        return new SecurityVendors(vendors);
    }

    /// <summary>
    /// The entries of one list file:
    /// <c>{ "vendors": [ { "publisher": "...", "product": "...", "folders": [ "..." ], "note": "..." } ] }</c>.
    /// </summary>
    internal static IReadOnlyList<SecurityVendor> Parse(string source, string json, Action<string> note)
    {
        JsonDocument doc;
        try
        {
            doc = JsonDocument.Parse(json, new JsonDocumentOptions
            {
                CommentHandling = JsonCommentHandling.Skip,
                AllowTrailingCommas = true
            });
        }
        catch (JsonException ex)
        {
            note($"{source} not loaded: not valid JSON ({ex.Message})");
            return Array.Empty<SecurityVendor>();
        }

        using (doc)
        {
            if (doc.RootElement.ValueKind != JsonValueKind.Object ||
                !doc.RootElement.TryGetProperty("vendors", out var list) || list.ValueKind != JsonValueKind.Array)
            {
                note($"{source} not loaded: it has no \"vendors\" array");
                return Array.Empty<SecurityVendor>();
            }

            var found = new List<SecurityVendor>();
            foreach (var entry in list.EnumerateArray())
            {
                string publisher = Text(entry, "publisher").Trim();
                if (publisher.Length == 0)
                {
                    note($"{source}: an entry has no \"publisher\"; ignored");
                    continue;
                }
                // A name with a wildcard would be a pattern, and nothing here matches by pattern: say so instead of
                // leaving an entry that can never match.
                if (publisher.IndexOfAny(new[] { '*', '?' }) >= 0)
                {
                    note($"{source}: publisher '{publisher}' has a wildcard; a publisher is matched by its exact name, so the entry is ignored");
                    continue;
                }

                var folders = new List<string>();
                bool badFolder = false;
                string? variable = null;
                if (entry.TryGetProperty("folders", out var f) && f.ValueKind != JsonValueKind.Null)
                {
                    if (f.ValueKind != JsonValueKind.Array) badFolder = true;
                    else
                        foreach (var item in f.EnumerateArray())
                        {
                            string? problem = null;
                            string? folder = item.ValueKind == JsonValueKind.String ? SafeProcesses.Normalize(item.GetString(), out problem) : null;
                            variable ??= problem;
                            // The root of a drive is not a product's folder: it would cover every program on it.
                            if (folder is null || Path.GetPathRoot(folder) is { } root && root.TrimEnd('\\').Length >= folder.TrimEnd('\\').Length)
                            {
                                badFolder = true;
                                continue;
                            }
                            folders.Add(folder.TrimEnd('\\') + "\\");
                        }
                }
                // Fail closed: one unusable folder drops the entry, because without it the entry would cover more
                // than its author wrote.
                if (badFolder)
                {
                    note($"{source}: publisher '{publisher}' has a folder that is not a full folder path{(variable is null ? "" : ": " + variable)}; the entry is ignored");
                    continue;
                }
                if (folders.Count == 0 && publisher.StartsWith("Microsoft", StringComparison.OrdinalIgnoreCase))
                {
                    note($"{source}: publisher '{publisher}' signs Windows itself, PowerShell included, so it only counts with " +
                         "\"folders\" naming where its security product is installed; the entry is ignored");
                    continue;
                }
                found.Add(new SecurityVendor(publisher, Text(entry, "product").Trim(), folders));
            }
            return found;
        }
    }

    private static string Text(JsonElement entry, string name)
        => entry.ValueKind == JsonValueKind.Object && entry.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String
            ? value.GetString() ?? ""
            : "";
}
