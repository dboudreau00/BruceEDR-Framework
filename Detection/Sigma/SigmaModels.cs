using BruceEDR.Core;

namespace BruceEDR.Detection.Sigma;

/// <summary>
/// One Sigma rule (one YAML document) and what became of it: the <see cref="DetectionRule"/> it was translated into,
/// or the reason it was left out. A rule is translated whole or not at all: nothing here ever holds a rule that
/// fires more widely or more narrowly than the Sigma rule says.
/// </summary>
public sealed record SigmaOutcome
{
    /// <summary>File name the rule came from, without its folder.</summary>
    public required string File { get; init; }
    /// <summary>Zero-based index of the YAML document in the file (a file may hold several, separated by ---).</summary>
    public int Document { get; init; }
    /// <summary>The Sigma rule's own <c>id</c>, or empty when it has none.</summary>
    public string SigmaId { get; init; } = "";
    public string Title { get; init; } = "";
    /// <summary>The Sigma <c>level</c> as written, lower case.</summary>
    public string Level { get; init; } = "";
    /// <summary>The Sigma <c>logsource</c> category as written, lower case.</summary>
    public string Category { get; init; } = "";
    public IReadOnlyList<string> References { get; init; } = Array.Empty<string>();
    /// <summary>The translated rule, or null when the rule was left out.</summary>
    public DetectionRule? Rule { get; init; }
    /// <summary>Why the rule was left out, in a sentence for the person who wrote it. Null when it loaded.</summary>
    public string? Reason { get; init; }

    public bool Loaded => Rule is not null;
}

/// <summary>A Sigma file that could not be used at all: not readable, not YAML, too large, or refused by the folder trust check.</summary>
public sealed record SigmaFileProblem(string File, string Reason)
{
    public override string ToString() => $"{File}: {Reason}";
}

/// <summary>What loading one Sigma folder (or one text) produced.</summary>
public sealed record SigmaLoadResult
{
    public static readonly SigmaLoadResult Empty = new();

    /// <summary>The folder the rules were read from, or empty for a text parsed on its own.</summary>
    public string Directory { get; init; } = "";
    /// <summary>Every rule found, loaded or left out, in file and document order.</summary>
    public IReadOnlyList<SigmaOutcome> Outcomes { get; init; } = Array.Empty<SigmaOutcome>();
    /// <summary>Files that could not be read or parsed at all.</summary>
    public IReadOnlyList<SigmaFileProblem> Unreadable { get; init; } = Array.Empty<SigmaFileProblem>();
    /// <summary>Files skipped because an account other than SYSTEM, Administrators or TrustedInstaller can change them.</summary>
    public IReadOnlyList<SigmaFileProblem> Untrusted { get; init; } = Array.Empty<SigmaFileProblem>();
    /// <summary>Advisory notes on loaded rules (an ATT&amp;CK id the local table does not know, no false positives listed).</summary>
    public IReadOnlyList<RuleValidationError> Notes { get; init; } = Array.Empty<RuleValidationError>();

    public IReadOnlyList<DetectionRule> Rules => Outcomes.Where(o => o.Rule is not null).Select(o => o.Rule!).ToArray();
    public int LoadedCount => Outcomes.Count(o => o.Loaded);
    public int LeftOutCount => Outcomes.Count(o => !o.Loaded);

    /// <summary>The loaded rules as a rule set the engine runs, with the advisory notes.</summary>
    public RuleSet ToRuleSet() => new(Rules, Notes);

    /// <summary>"3 loaded, 2 left out", plus the files that could not be used.</summary>
    public string Describe()
    {
        string text = $"{LoadedCount} loaded, {LeftOutCount} left out";
        if (Unreadable.Count > 0) text += $", {Unreadable.Count} file(s) could not be read";
        if (Untrusted.Count > 0) text += $", {Untrusted.Count} file(s) refused because a standard user can change them";
        return text;
    }
}

/// <summary>
/// The Sigma <c>level</c> to score table. A Sigma rule says how bad one event is; BruceEDR adds points to the process
/// that did it. The highest level stays below the default contain line (70), so one Sigma rule alone warns but never
/// contains a process: that takes a second piece of evidence, as it does for the JSON packs.
/// </summary>
public static class SigmaLevels
{
    /// <summary>Level, severity and points, in rising order.</summary>
    public static readonly IReadOnlyList<(string Level, int Score)> Table = new[]
    {
        ("informational", 5),
        ("low", 15),
        ("medium", 30),
        ("high", 45),
        ("critical", 60)
    };

    /// <summary>Points for a level, or null for a level Sigma does not define.</summary>
    public static int? ScoreFor(string? level)
    {
        if (string.IsNullOrWhiteSpace(level)) return null;
        foreach (var (name, score) in Table)
            if (string.Equals(name, level.Trim(), StringComparison.OrdinalIgnoreCase)) return score;
        return null;
    }
}

/// <summary>One Sigma field BruceEDR can match, and the rule field it becomes.</summary>
public sealed record SigmaFieldMapping(string SigmaField, string BruceField, string Note);

/// <summary>One Sigma log source category BruceEDR has a signal for.</summary>
public sealed record SigmaCategory(string Name, SignalKind Kind, IReadOnlyList<SigmaFieldMapping> Fields, string Note);
