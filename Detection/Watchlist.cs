using System.Text;
using BruceEDR.Configuration;

namespace BruceEDR.Detection;

/// <summary>How a watchlist entry identifies a process.</summary>
public enum WatchMatchKind
{
    /// <summary>Process image name, e.g. <c>mimikatz.exe</c>. Supports <c>*</c>/<c>?</c> globs.</summary>
    Name,
    /// <summary>Full image path. Substring by default; globs when the pattern contains <c>*</c>/<c>?</c>.</summary>
    Path,
    /// <summary>SHA-256 of the image, hex. Exact match.</summary>
    Hash,
    /// <summary>Substring of the process command line.</summary>
    CommandLine,
}

/// <summary>What BruceEDR does when a watchlist entry matches.</summary>
public enum WatchAction
{
    /// <summary>Add points and let the normal thresholds decide. The gentlest option.</summary>
    Score,
    /// <summary>Force at least a Warn verdict regardless of score.</summary>
    Warn,
    /// <summary>Force containment on sight, bypassing the trusted-publisher discount.</summary>
    Quarantine,
    /// <summary>
    /// Never score this program and leave it off the verdict list. Only for one exact file: a full image
    /// path, or a SHA-256 for a program in a folder a standard user could write to.
    /// </summary>
    Allow,
}

/// <summary>One compiled, validated watchlist rule.</summary>
public sealed class WatchlistEntry
{
    public required WatchMatchKind Kind { get; init; }
    /// <summary>Normalised pattern (lower-cased; names carry an implicit <c>.exe</c>).</summary>
    public required string Pattern { get; init; }
    /// <summary>The pattern exactly as the operator typed it, for display and audit.</summary>
    public required string RawPattern { get; init; }
    public required WatchAction Action { get; init; }
    /// <summary>Points added when <see cref="Action"/> is <see cref="WatchAction.Score"/>.</summary>
    public int Score { get; init; }
    /// <summary>Free-text operator note carried into the alert ("known red-team tool").</summary>
    public string Note { get; init; } = "";
    /// <summary>Stable rule id, e.g. <c>watchlist:name:mimikatz.exe</c>.</summary>
    public string RuleId { get; init; } = "";
    /// <summary>ATT&amp;CK techniques attributed to a hit, if the operator supplied any.</summary>
    public IReadOnlyList<string> Techniques { get; init; } = Array.Empty<string>();
    /// <summary>
    /// The publisher whose valid signature the file must carry for the entry to match, or "" for any file. Lets an allow
    /// entry name a per-user program by its path and survive the program's updates, while a different or unsigned file put
    /// at that path does not match.
    /// </summary>
    public string Signer { get; init; } = "";

    private readonly bool _isGlob;

    public WatchlistEntry() { }

    internal WatchlistEntry(bool isGlob) => _isGlob = isGlob;

    internal bool IsGlob => _isGlob;
}

/// <summary>A watchlist entry that fired, plus the human-readable reason.</summary>
public sealed record WatchHit(WatchlistEntry Entry, string Reason, WatchAction Action, bool Downgraded);

/// <summary>
/// Operator-defined "if you ever see this, act" list — the custom-detection surface.
///
/// The declarative JSON rule packs express behaviour ("a LOLBin spawned from Office"); this
/// expresses identity ("this exact tool is not allowed on my estate"), which is what an
/// operator reaches for when they already know the name of the thing they are hunting.
/// A hit does not have to out-score anything: <see cref="WatchAction.Quarantine"/> contains
/// on sight and deliberately bypasses the trusted-publisher discount, because "signed" is
/// not a defence when the operator has named the binary itself.
///
/// Immutable once compiled, so the owner thread reads it without a lock and a hot reload
/// swaps in a whole new instance.
/// </summary>
public sealed class Watchlist
{
    public static readonly Watchlist Empty = new(Array.Empty<WatchlistEntry>());

    private static int _nextVersion;

    private readonly WatchlistEntry[] _entries;
    /// <summary>True when any entry matches on hash, so the engine only pays for hashing then.</summary>
    public bool NeedsHash { get; }

    /// <summary>
    /// Identity of this compiled list, unique per instance. The engine caches which list it
    /// last evaluated a process against; without a version, a process that missed under the
    /// OLD list would never be re-checked against a newly loaded one, and a hot reload would
    /// silently fail to arm for everything already running.
    /// </summary>
    public int Version { get; }

    /// <summary>
    /// Report a <c>score</c>-action hit even when the process never crosses a threshold.
    /// Lives on the compiled list (not on the engine's start-up options) so that changing it
    /// takes effect on reload rather than at the next restart.
    /// </summary>
    public bool AlertOnEveryHit { get; private init; } = true;

    public IReadOnlyList<WatchlistEntry> Entries => _entries;
    public int Count => _entries.Length;

    private Watchlist(WatchlistEntry[] entries)
    {
        _entries = entries;
        NeedsHash = entries.Any(e => e.Kind == WatchMatchKind.Hash);
        Version = Interlocked.Increment(ref _nextVersion);
    }

    /// <summary>
    /// Windows processes that must never be suspended or killed. Suspending lsass, csrss,
    /// wininit, smss or services bugchecks the machine outright; the rest are close enough
    /// that stopping one takes the desktop with it. An operator can still watchlist these
    /// names -- the hit is reported -- but the action is downgraded to Warn so a typo in a
    /// containment rule cannot brick the host it is protecting.
    /// </summary>
    public static readonly IReadOnlySet<string> ProtectedProcesses =
        new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "system", "idle", "registry", "memcompression", "memory compression",
            "ntoskrnl.exe", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe",
            "services.exe", "lsass.exe", "lsaiso.exe", "svchost.exe", "dwm.exe",
            "fontdrvhost.exe", "sihost.exe", "logonui.exe", "ctfmon.exe",
            // The shell. Freezing any of these takes the desktop with it.
            "explorer.exe", "searchhost.exe", "startmenuexperiencehost.exe", "runtimebroker.exe",
            // The security stack. An EDR that can be pointed at the AV is a weapon.
            "msmpeng.exe", "nissrv.exe", "securityhealthservice.exe", "mssense.exe", "sgrmbroker.exe",
        };

    /// <summary>
    /// The same set put through <see cref="NormaliseName"/>, which is what lookups actually
    /// compare against. This matters: NormaliseName appends ".exe" to any name without a dot,
    /// so the five extension-less kernel processes above ("System", "Registry", "Memory
    /// Compression", ...) could never be found in the raw set and the guard silently did not
    /// cover them.
    /// </summary>
    private static readonly HashSet<string> ProtectedNormalised =
        ProtectedProcesses.Select(NormaliseName).ToHashSet(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Patterns so broad they would match most of the machine. Refused outright rather than
    /// compiled, because "quarantine *" is never what an operator meant to type.
    /// </summary>
    private static bool IsTooBroad(WatchMatchKind kind, string pattern)
    {
        if (pattern.Length == 0) return true;

        // What the pattern actually pins down once wildcards and dots are gone. "*exe"
        // leaves "exe", which matches every executable; "*" leaves nothing.
        string literal = pattern.Replace("*", "").Replace("?", "").Trim('.');
        if (literal.Length == 0) return true;
        if (literal is "exe" or "dll" or "com" or "scr" or "bat" or "cmd" or "ps1") return true;

        bool glob = pattern.Contains('*') || pattern.Contains('?');
        switch (kind)
        {
            case WatchMatchKind.Name:
                // An exact name is as narrow as it gets; a glob needs some real substance.
                return glob && literal.Length < 3;

            case WatchMatchKind.Path:
                // Substring/glob over full paths. A fragment with no separator or extension
                // ("windows", "c:") is a word, not a location, and matches everything under it.
                if (literal.Length < 4) return true;
                return !(pattern.Contains('\\') || pattern.Contains('/') || pattern.Contains('.'));

            case WatchMatchKind.CommandLine:
                // Switch-style patterns ("-nop") are matched on token boundaries so they can
                // be short; anything else is a raw substring and needs some length.
                bool isSwitch = pattern[0] is '-' or '/';
                return isSwitch ? literal.TrimStart('-', '/').Length < 2 : literal.Length < 4;

            default:
                return false;
        }
    }

    /// <summary>
    /// Compiles operator config into a validated watchlist. Bad entries are reported through
    /// <paramref name="onError"/> and skipped -- one typo must not discard the whole list.
    /// </summary>
    public static Watchlist Compile(IEnumerable<WatchlistEntryConfig>? config, Action<string>? onError = null,
                                    bool alertOnEveryHit = true)
    {
        if (config is null) return Empty;

        var list = new List<WatchlistEntry>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var c in config)
        {
            if (c is null || !c.Enabled) continue;

            string raw = (c.Value ?? "").Trim();
            if (raw.Length == 0)
            {
                onError?.Invoke("watchlist entry skipped: empty value");
                continue;
            }

            if (!TryParseKind(c.Match, out var kind))
            {
                onError?.Invoke($"watchlist entry '{raw}' skipped: unknown match type '{c.Match}'");
                continue;
            }
            if (!TryParseAction(c.Action, out var action))
            {
                onError?.Invoke(string.IsNullOrWhiteSpace(c.Action)
                    ? $"watchlist entry '{raw}' skipped: it has no action (expected quarantine, warn, score or allow). " +
                      "Nothing is done to a program that matches it; add an \"action\" to arm it"
                    : $"watchlist entry '{raw}' skipped: unknown action '{c.Action}' (expected quarantine, warn, score or allow). " +
                      "Nothing is done to a program that matches it");
                continue;
            }

            // A path is written out before anything judges it: the engine compares it with the path Windows gives, letter by letter.
            string written = raw;
            if (kind == WatchMatchKind.Path)
            {
                written = WrittenOut(raw, out string? unfit);
                if (unfit is not null)
                {
                    onError?.Invoke($"watchlist entry '{raw}' skipped: {unfit}");
                    continue;
                }
            }

            // An allow entry stops detection for whatever matches it, so it names one file and nothing that
            // can be copied: a process name or a command line is anybody's to use.
            if (action == WatchAction.Allow && kind is not (WatchMatchKind.Path or WatchMatchKind.Hash))
            {
                onError?.Invoke($"watchlist entry '{raw}' skipped: allow needs a full image path or a SHA-256, " +
                                "not a name or a command line, which any program can copy");
                continue;
            }
            if (action == WatchAction.Allow && kind == WatchMatchKind.Path &&
                (!Path.IsPathFullyQualified(written) || written.Contains('*') || written.Contains('?')))
            {
                onError?.Invoke($"watchlist entry '{raw}' skipped: allow needs the full path of one file, without wildcards");
                continue;
            }
            // A shell, script engine, interpreter or proxy program runs whatever it is given: allowing it would stop
            // detection for every script on the PC. The safe-process lists refuse the same programs in the same words.
            if (action == WatchAction.Allow && kind == WatchMatchKind.Path && Security.ProgramHosts.IsHost(written))
            {
                onError?.Invoke($"watchlist entry '{raw}' skipped: {Path.GetFileName(written)} runs whatever it is given, so it can " +
                                "never be allowed. Stop the one rule it trips for it with an exception instead");
                continue;
            }

            string pattern = Normalise(kind, written);
            string signer = (c.Signer ?? "").Trim();

            if (kind == WatchMatchKind.Hash && !IsSha256(pattern))
            {
                onError?.Invoke($"watchlist entry '{raw}' skipped: not a SHA-256 hex digest");
                continue;
            }
            if (kind != WatchMatchKind.Hash && IsTooBroad(kind, pattern))
            {
                onError?.Invoke($"watchlist entry '{raw}' skipped: pattern is too broad " +
                                "(it matches everything, or most of the machine)");
                continue;
            }

            string key = kind + "|" + pattern + "|" + signer.ToLowerInvariant();
            if (!seen.Add(key))
            {
                onError?.Invoke($"watchlist entry '{raw}' skipped: duplicate of an earlier entry");
                continue;
            }

            bool glob = kind != WatchMatchKind.Hash && (pattern.Contains('*') || pattern.Contains('?'));
            list.Add(new WatchlistEntry(glob)
            {
                Kind = kind,
                Pattern = pattern,
                RawPattern = raw,
                Action = action,
                // The points are what the entry says, 0 included (a hit that is only reported, as the watchlist
                // editor tells the operator). They used to be replaced by 50 in silence; a missing score is
                // already 50 in the config, and one out of range is clamped and reported when the config loads.
                Score = action == WatchAction.Score ? Math.Clamp(c.Score, 0, 100) : action == WatchAction.Allow ? 0 : c.Score,
                Note = (c.Note ?? "").Trim(),
                Signer = signer,
                RuleId = $"watchlist:{kind.ToString().ToLowerInvariant()}:{pattern}",
                Techniques = (c.Techniques ?? Array.Empty<string>())
                    .Where(t => !string.IsNullOrWhiteSpace(t))
                    .Select(t => t.Trim())
                    .ToArray(),
            });
        }

        // An empty list still gets a fresh instance when the policy differs, so the engine
        // sees a version change and re-evaluates.
        return list.Count == 0 && alertOnEveryHit
            ? Empty
            : new Watchlist(list.ToArray()) { AlertOnEveryHit = alertOnEveryHit };
    }

    /// <summary>
    /// First matching entry for a process identity, or null. Entries are evaluated in
    /// configured order, so an operator can put a specific allow-ish Score entry above a
    /// broader Quarantine one and have it win. <paramref name="signature"/> says whether a valid
    /// signature covers the image and who it names; it is asked only for an entry that names a
    /// signer, and without it such an entry does not match.
    /// </summary>
    public WatchHit? Match(string processName, string imagePath, string commandLine, string? sha256,
                           Func<(bool Signed, string Publisher)>? signature = null)
    {
        if (_entries.Length == 0) return null;

        string name = NormaliseName(processName);
        string path = (imagePath ?? "").ToLowerInvariant();
        string cmd = (commandLine ?? "").ToLowerInvariant();
        string hash = (sha256 ?? "").ToLowerInvariant();
        bool host = Security.ProgramHosts.IsHost(processName) || Security.ProgramHosts.IsHost(imagePath);
        (bool Signed, string Publisher)? signed = null;

        foreach (var e in _entries)
        {
            bool hit = e.Kind switch
            {
                WatchMatchKind.Name => name.Length > 0 && Matches(e, name),
                WatchMatchKind.Path => path.Length > 0 && Matches(e, path),
                WatchMatchKind.CommandLine => cmd.Length > 0 && Matches(e, cmd),
                WatchMatchKind.Hash => hash.Length > 0 && string.Equals(hash, e.Pattern, StringComparison.Ordinal),
                _ => false,
            };
            if (!hit) continue;
            // No allow entry covers a process running as a shell, script engine or proxy program, by hash included.
            if (e.Action == WatchAction.Allow && host) continue;
            if (e.Signer.Length > 0)
            {
                if (signature is null) continue;
                if (signed is null)
                {
                    try { signed = signature(); }
                    catch { signed = (false, ""); }
                }
                if (!signed.Value.Signed ||
                    !string.Equals(e.Signer, (signed.Value.Publisher ?? "").Trim(), StringComparison.OrdinalIgnoreCase)) continue;
            }

            // Safety valve: never hand a containment action for a core OS process to the
            // response worker. Report it, loudly, as a Warn instead. An entry that names one file by path or hash is
            // carried out when a standard user could have put that file there: that is no Windows process, only its name.
            bool downgrade = e.Action == WatchAction.Quarantine && IsProtected(name) &&
                             !(e.Kind is WatchMatchKind.Path or WatchMatchKind.Hash && IsLookAlike(path));
            var action = downgrade ? WatchAction.Warn : e.Action;
            return new WatchHit(e, Describe(e, downgrade), action, downgrade);
        }
        return null;
    }

    /// <summary>
    /// A file under a protected name that Windows cannot have put there, judged as the containment guard judges it before it acts.
    /// Without a full path nothing is known, so the name decides. Asked on the detection thread, about a file its program may have locked.
    /// </summary>
    public static bool IsLookAlike(string imagePath)
        => Path.IsPathFullyQualified(imagePath) && Response.ContainmentGuard.RiskInTime(imagePath) is not null;

    /// <summary>True when the name is a Windows process that must never be contained.</summary>
    public static bool IsProtected(string processName)
        => ProtectedNormalised.Contains(NormaliseName(processName));

    private static bool Matches(WatchlistEntry e, string subject)
    {
        // An allow entry is the whole path or nothing: a fragment would let anything under it through.
        if (e.Action == WatchAction.Allow) return string.Equals(subject, e.Pattern, StringComparison.Ordinal);
        if (e.IsGlob) return Glob(e.Pattern, subject);
        return e.Kind switch
        {
            WatchMatchKind.Name => string.Equals(subject, e.Pattern, StringComparison.Ordinal),
            WatchMatchKind.CommandLine => DetectionEngine.CommandLineContains(subject, e.Pattern),
            _ => subject.Contains(e.Pattern, StringComparison.Ordinal),
        };
    }

    private static string Describe(WatchlistEntry e, bool downgraded)
    {
        var sb = new StringBuilder();
        if (e.Action == WatchAction.Allow)
        {
            sb.Append(e.Kind == WatchMatchKind.Hash ? "Allowed by the operator: image hash '" : "Allowed by the operator: '")
              .Append(e.RawPattern).Append('\'');
            if (e.Signer.Length > 0) sb.Append(" signed by ").Append(e.Signer);
            if (e.Note.Length > 0) sb.Append(" (").Append(e.Note).Append(')');
            return sb.ToString();
        }
        sb.Append(e.Kind switch
        {
            WatchMatchKind.Name => "Watchlisted process name",
            WatchMatchKind.Path => "Watchlisted image path",
            WatchMatchKind.Hash => "Watchlisted image hash",
            WatchMatchKind.CommandLine => "Watchlisted command line",
            _ => "Watchlist match",
        });
        sb.Append(" '").Append(e.RawPattern).Append('\'');
        if (e.Note.Length > 0) sb.Append(" — ").Append(e.Note);
        if (downgraded)
            sb.Append(" [containment withheld: protected Windows process — reported only]");
        return sb.ToString();
    }

    /// <summary>
    /// Case-insensitive <c>*</c>/<c>?</c> glob. Iterative with backtracking, so it cannot
    /// blow the stack or go exponential on a hostile pattern the way a naive regex can.
    /// </summary>
    internal static bool Glob(string pattern, string subject)
    {
        int p = 0, s = 0, star = -1, mark = 0;
        while (s < subject.Length)
        {
            if (p < pattern.Length && (pattern[p] == '?' || pattern[p] == subject[s])) { p++; s++; }
            else if (p < pattern.Length && pattern[p] == '*') { star = p++; mark = s; }
            else if (star >= 0) { p = star + 1; s = ++mark; }
            else return false;
        }
        while (p < pattern.Length && pattern[p] == '*') p++;
        return p == pattern.Length;
    }

    /// <summary>
    /// A path entry as Windows writes paths: without quotes, with backslashes, single ones, and with the variables that are the same
    /// for every user expanded. <paramref name="unfit"/> says why no program's path could ever match it, or is null.
    /// </summary>
    public static string WrittenOut(string raw, out string? unfit)
    {
        string path = Security.PathVariables.Expand(raw.Trim().Trim('"').Trim().Replace('/', '\\'), out unfit);
        if (unfit is not null) return raw;
        for (int at; (at = path.IndexOf(@"\\", Math.Min(1, path.Length), StringComparison.Ordinal)) >= 0;) path = path.Remove(at, 1);

        int odd = path.IndexOfAny(new[] { '"', '<', '>', '|' });
        if (odd >= 0)
            unfit = $"no file name can contain {path[odd]}, so it could never match. Write the full path as File Explorer shows it";
        else if (path.Split('\\').Any(part => part is "." or ".."))
            unfit = "a program's path never contains . or .. folders, so it could never match. Write the full path instead";
        return path;
    }

    private static string Normalise(WatchMatchKind kind, string raw)
    {
        string v = raw.ToLowerInvariant();
        return kind switch
        {
            WatchMatchKind.Name => NormaliseName(v),
            WatchMatchKind.Hash => v.Replace(" ", "").Replace(":", ""),
            _ => v,
        };
    }

    /// <summary>
    /// Reduces an image path or bare name to a comparable process name, and appends the
    /// implicit <c>.exe</c> so an operator can type either "mimikatz" or "mimikatz.exe".
    /// Glob patterns keep whatever the operator wrote.
    /// </summary>
    private static string NormaliseName(string value)
    {
        string v = (value ?? "").Trim().ToLowerInvariant();
        if (v.Length == 0) return "";
        int slash = v.LastIndexOfAny(new[] { '\\', '/' });
        if (slash >= 0) v = v[(slash + 1)..];
        if (v.Contains('*') || v.Contains('?')) return v;
        if (!v.Contains('.')) v += ".exe";
        return v;
    }

    private static bool IsSha256(string s)
        => s.Length == 64 && s.All(c => (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'));

    private static bool TryParseKind(string? s, out WatchMatchKind kind)
    {
        switch ((s ?? "name").Trim().ToLowerInvariant())
        {
            case "" or "name" or "process" or "processname": kind = WatchMatchKind.Name; return true;
            case "path" or "imagepath" or "image": kind = WatchMatchKind.Path; return true;
            case "hash" or "sha256": kind = WatchMatchKind.Hash; return true;
            case "cmdline" or "commandline" or "command": kind = WatchMatchKind.CommandLine; return true;
            default: kind = WatchMatchKind.Name; return false;
        }
    }

    /// <summary>
    /// There is no default action. An entry that forgets its action, or mistypes the key
    /// ("actoin"), used to be armed as <c>quarantine</c>, which suspends and firewalls whatever
    /// matches it in enforce mode. Doing nothing to the process is the only safe answer to an
    /// entry nobody finished writing.
    /// </summary>
    private static bool TryParseAction(string? s, out WatchAction action)
    {
        switch ((s ?? "").Trim().ToLowerInvariant())
        {
            case "quarantine" or "contain" or "block": action = WatchAction.Quarantine; return true;
            case "warn" or "alert": action = WatchAction.Warn; return true;
            case "score" or "points": action = WatchAction.Score; return true;
            case "allow" or "trust" or "ignore" or "whitelist": action = WatchAction.Allow; return true;
            default: action = WatchAction.Quarantine; return false;
        }
    }
}
