using System.Globalization;
using System.IO;
using BruceEDR.Configuration;
using BruceEDR.Detection;
using BruceEDR.Security;

namespace BruceEDR.Gui.ViewModels;

// Plain C#, no WPF types (see the note at the top of ProgramAllow.cs). The dialog card that shows this is Views/RuleExceptionDialog.

/// <summary>One rule a process scored by, as the "Stop one rule" dialog offers it: its id, the points it gave, how often.</summary>
public sealed record RuleChoice(string RuleId, int Points, int Times, string Text)
{
    public string Label => Times > 1
        ? $"{RuleId}: +{Points.ToString(CultureInfo.InvariantCulture)} ({Times.ToString(CultureInfo.InvariantCulture)} times), {Text}"
        : $"{RuleId}: +{Points.ToString(CultureInfo.InvariantCulture)}, {Text}";

    /// <summary>What a screen reader says for the choice: its words, not the type name.</summary>
    public override string ToString() => Label;
}

/// <summary>The flagged process the dialog is about, as the Dashboard row knows it.</summary>
public sealed record ExceptionTarget
{
    public required string ProcessName { get; init; }
    /// <summary>The full image path, or only a name when that is all BruceEDR knows (then nothing can be excepted).</summary>
    public required string ImagePath { get; init; }
    /// <summary>The full image path of the program that started it, when the process tree knows it; "" otherwise.</summary>
    public string ParentImagePath { get; init; } = "";
    public string CommandLine { get; init; } = "";
    /// <summary>The score the verdict used, and the warn score it is compared with.</summary>
    public int Score { get; init; }
    public int WarnAt { get; init; }
    /// <summary>Every reason the process scored, as (rule id, points, the engine's words).</summary>
    public IReadOnlyList<(string RuleId, int Points, string Text)> Reasons { get; init; } = Array.Empty<(string, int, string)>();
}

/// <summary>
/// The "Stop one rule for this program" dialog: one rule, chosen from the reasons the process really scored, stops counting for one
/// program, named the way <see cref="DetectionExceptionList"/> demands (its path where only administrators write; its path and
/// publisher, or its SHA-256, elsewhere; and for a program that runs scripts, also what starts it or a part of its command line).
/// Every other rule keeps watching the program, and the rule keeps watching every other program. The entry is checked with the
/// engine's own <see cref="DetectionExceptionList.Problem"/> before it is written, and its words are shown when it is refused.
/// </summary>
public sealed class RuleExceptionEditor : ScoutObservable
{
    private readonly string _configPath;
    private readonly Func<string, bool> _isAdminOnly;
    private readonly ExceptionTarget _target;
    private readonly bool _adminOnly;
    private readonly string _signer = "";
    private readonly string _sha256 = "";
    private readonly string _date;

    /// <param name="facts">The file's standing; production passes <see cref="DiskProgramFacts"/>, whose admin-only judgement is the engine's.</param>
    public RuleExceptionEditor(ExceptionTarget target, string configPath, IProgramFacts facts, DateTime now, string preselectRuleId = "")
    {
        _target = target;
        _configPath = configPath;
        _isAdminOnly = facts.AdminOnly;
        _date = now.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
        ProcessName = target.ProcessName;
        ImagePath = (target.ImagePath ?? "").Trim();
        HasPath = Path.IsPathFullyQualified(ImagePath);
        IsHost = ProgramHosts.IsHost(target.ProcessName) || ProgramHosts.IsHost(ImagePath);

        Rules = target.Reasons
            .Where(r => r.Points > 0 && IsExceptable(r.RuleId))
            .GroupBy(r => r.RuleId.Trim(), StringComparer.OrdinalIgnoreCase)
            .Select(g => new RuleChoice(g.Key, g.Sum(r => r.Points), g.Count(), g.First().Text))
            .OrderByDescending(c => c.Points)
            .ThenBy(c => c.RuleId, StringComparer.OrdinalIgnoreCase)
            .ToArray();

        if (HasPath)
        {
            _adminOnly = Safe(() => facts.AdminOnly(ImagePath), false);
            if (!_adminOnly)
            {
                var (signed, publisher) = facts.Signature(ImagePath);
                if (signed && publisher.Length > 0) _signer = publisher;
                else _sha256 = facts.Sha256(ImagePath);
            }
        }
        Identity = !HasPath ? $"BruceEDR knows {Name} only by its name, so no exception can name it: any program can copy a name."
            : _adminOnly ? "Named by its path. Only administrators can change files in that folder."
            : _signer.Length > 0 ? $"Named by its path and its publisher ({_signer}). An update still matches; another or an unsigned file put there does not."
            : _sha256.Length == 64 ? "Named by its SHA-256, because it is unsigned and a standard user can change files in that folder. An update needs a new exception."
            : $"{Name}'s file could not be read, so it cannot be named exactly.";

        if (IsHost)
        {
            _parent = (target.ParentImagePath ?? "").Trim();
            _commandLinePart = ScriptPart(target.CommandLine);
        }
        _note = $"Added from the dashboard on {_date}";
        _selected = Rules.FirstOrDefault(r => string.Equals(r.RuleId, preselectRuleId, StringComparison.OrdinalIgnoreCase)) ?? Rules.FirstOrDefault();
        Revalidate();
    }

    /// <summary>Rules an exception may name: an id a reason carried, not the operator's own watchlist entries (edit those on the Watchlist page).</summary>
    private static bool IsExceptable(string? ruleId)
        => !string.IsNullOrWhiteSpace(ruleId) && !ruleId.StartsWith("watchlist:", StringComparison.OrdinalIgnoreCase);

    public string ProcessName { get; }
    public string ImagePath { get; }
    private string Name => ProcessName.Length > 0 ? ProcessName : Path.GetFileName(ImagePath);
    public bool HasPath { get; }

    /// <summary>The program runs whatever script it is given: the exception must also name what starts it or part of its command line.</summary>
    public bool IsHost { get; }
    public string HostNote => $"{Name} runs whatever script it is given. So that the exception does not cover every script on this PC, " +
                              "it must also name the program that starts it, or a part of its command line (at least " +
                              $"{DetectionExceptionList.MinCommandLinePart} characters, such as the script's path). It applies only when that matches.";

    /// <summary>How the exception will name the program.</summary>
    public string Identity { get; }

    public IReadOnlyList<RuleChoice> Rules { get; }
    public bool HasRules => Rules.Count > 0;

    /// <summary>Why there is nothing to choose, when the process scored by no rule an exception can name.</summary>
    public string NoRulesReason => $"{Name} scored by no rule that an exception can name. Allow it, or mark it reviewed, instead.";

    private RuleChoice? _selected;
    public RuleChoice? SelectedRule
    {
        get => _selected;
        set { if (Set(ref _selected, value)) Revalidate(); }
    }

    private string _parent = "";
    /// <summary>The full path of the program that must have started it (a host only). Pre-filled from the process tree.</summary>
    public string Parent
    {
        get => _parent;
        set { if (Set(ref _parent, value ?? "")) Revalidate(); }
    }

    private string _commandLinePart = "";
    /// <summary>Text its command line must contain (a host only). Pre-filled with the script it was given, when one is named.</summary>
    public string CommandLinePart
    {
        get => _commandLinePart;
        set { if (Set(ref _commandLinePart, value ?? "")) Revalidate(); }
    }

    private string _note = "";
    public string Note { get => _note; set => Set(ref _note, value ?? ""); }

    private string _problem = "";
    /// <summary>Why the exception as it stands would be refused, in the engine's words; "" when it can be saved.</summary>
    public string Problem
    {
        get => _problem;
        private set { if (Set(ref _problem, value)) { OnPropertyChanged(nameof(HasProblem)); OnPropertyChanged(nameof(CanSave)); } }
    }
    public bool HasProblem => _problem.Length > 0;
    public bool CanSave => HasRules && _selected is not null && _problem.Length == 0;

    /// <summary>The score the process would have without the chosen rule.</summary>
    public int RemainingScore => Math.Max(0, _target.Score - (_selected?.Points ?? 0));

    /// <summary>What the exception does to this row: whether it leaves the list.</summary>
    public string Outcome => _selected is null ? ""
        : RemainingScore < _target.WarnAt
            ? $"Without this rule {Name} scores about {RemainingScore}, under the warn score of {_target.WarnAt}, so it leaves the list."
            : $"Without this rule {Name} scores about {RemainingScore}, so it stays on the list for its other reasons.";

    /// <summary>What saving said, for the notice beside the process controls; "" before a save.</summary>
    public string SavedMessage { get; private set; } = "";

    /// <summary>The entry as the dialog stands. A program that runs scripts carries the narrowing; any other names only itself.</summary>
    public DetectionExceptionConfig Build() => new()
    {
        Rule = _selected?.RuleId ?? "",
        Path = HasPath ? ImagePath : "",
        Signer = _signer,
        Sha256 = _sha256,
        Parent = IsHost ? _parent.Trim() : "",
        CommandLineContains = IsHost ? _commandLinePart.Trim() : "",
        Note = _note.Trim(),
        Enabled = true,
    };

    private void Revalidate()
    {
        OnPropertyChanged(nameof(Outcome));
        OnPropertyChanged(nameof(RemainingScore));
        if (!HasRules) { Problem = NoRulesReason; return; }
        if (!HasPath) { Problem = Identity; return; }
        if (_selected is null) { Problem = "Choose the rule to stop."; return; }
        Problem = DetectionExceptionList.Problem(Build(), _isAdminOnly) is { } why ? "It would be refused: " + why + "." : "";
    }

    /// <summary>Checks the entry once more and writes it to the config. False, with <see cref="Problem"/> saying why, when refused.</summary>
    public bool Save()
    {
        Revalidate();
        if (!CanSave) return false;
        var (ok, message, _) = ExceptionFile.Add(_configPath, Build(), _isAdminOnly, Name);
        if (!ok) { Problem = message; return false; }
        SavedMessage = message;
        return true;
    }

    /// <summary>
    /// The script or module a host was handed on its command line (a .ps1, .vbs, .py or .dll path and the like), as written there, or ""
    /// when none is named. It is only a suggestion for the narrowing; the person can change it.
    /// </summary>
    public static string ScriptPart(string? commandLine)
    {
        var tokens = Tokens(commandLine ?? "");
        foreach (var raw in tokens.Skip(1))
        {
            string token = raw.Trim().Trim('"');
            int comma = token.IndexOf(',');                       // rundll32 C:\x\y.dll,Entry
            if (comma > 0) token = token[..comma];
            string ext = Path.GetExtension(token);
            if (token.Length >= DetectionExceptionList.MinCommandLinePart && ScriptExtensions.Contains(ext)) return token;
        }
        return "";
    }

    private static readonly HashSet<string> ScriptExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".py", ".pyw", ".bat", ".cmd", ".dll", ".cpl", ".hta", ".jar",
        ".msi", ".rb", ".pl", ".php", ".ahk", ".au3", ".sct",
    };

    private static List<string> Tokens(string line)
    {
        var list = new List<string>();
        var current = new System.Text.StringBuilder();
        bool quoted = false;
        foreach (char ch in line)
        {
            if (ch == '"') { quoted = !quoted; current.Append(ch); continue; }
            if (char.IsWhiteSpace(ch) && !quoted)
            {
                if (current.Length > 0) { list.Add(current.ToString()); current.Clear(); }
                continue;
            }
            current.Append(ch);
        }
        if (current.Length > 0) list.Add(current.ToString());
        return list;
    }

    private static T Safe<T>(Func<T> read, T fallback)
    {
        try { return read(); } catch (Exception) { return fallback; }
    }
}

/// <summary>
/// The <c>detection.exceptions</c> of one bruce.config.json: read, add and remove, each a read-modify-write of the whole file like every
/// editor here, so what another page saved is kept. The engine reloads the file and applies the change to running processes.
/// </summary>
public static class ExceptionFile
{
    public static IReadOnlyList<DetectionExceptionConfig> Read(string configPath)
        => (ConfigLoader.Load(configPath).Detection.Exceptions ?? Array.Empty<DetectionExceptionConfig>()).Where(e => e is not null).ToArray();

    /// <summary>Adds <paramref name="entry"/> after the engine's own check. An entry that is already there is not added twice.</summary>
    public static (bool Ok, string Message, bool Added) Add(string configPath, DetectionExceptionConfig entry, Func<string, bool> isAdminOnly,
                                                           string programName)
    {
        if (DetectionExceptionList.Problem(entry, isAdminOnly) is { } why) return (false, "Not saved: " + why + ".", false);
        var onDisk = ConfigLoader.Load(configPath);
        var list = (onDisk.Detection.Exceptions ?? Array.Empty<DetectionExceptionConfig>()).Where(e => e is not null).ToList();
        string rule = entry.Rule.Trim();
        if (list.Any(e => e.Enabled && Same(e, entry)))
            return (true, $"{rule} is already stopped for {programName}.", false);
        list.Add(entry);
        onDisk.Detection.Exceptions = list.ToArray();
        ConfigLoader.Save(onDisk, configPath);
        return (true, $"{rule} no longer counts for {programName}; every other rule still watches it. Undo it on the Watchlist tab.", true);
    }

    /// <summary>Removes the first entry that names the same rule and program the same way. False when none does.</summary>
    public static bool Remove(string configPath, DetectionExceptionConfig entry)
    {
        var onDisk = ConfigLoader.Load(configPath);
        var list = (onDisk.Detection.Exceptions ?? Array.Empty<DetectionExceptionConfig>()).Where(e => e is not null).ToList();
        int at = list.FindIndex(e => Same(e, entry) && e.Enabled == entry.Enabled);
        if (at < 0) return false;
        list.RemoveAt(at);
        onDisk.Detection.Exceptions = list.ToArray();
        ConfigLoader.Save(onDisk, configPath);
        return true;
    }

    /// <summary>The same rule for the same program, named the same way and narrowed the same way (the note does not count).</summary>
    public static bool Same(DetectionExceptionConfig a, DetectionExceptionConfig b)
        => Eq(a.Rule, b.Rule) && Eq(a.Path, b.Path) && Eq(a.Signer, b.Signer) && Eq(a.Sha256, b.Sha256)
           && Eq(a.Parent, b.Parent) && Eq(a.CommandLineContains, b.CommandLineContains);

    private static bool Eq(string? a, string? b) => string.Equals((a ?? "").Trim(), (b ?? "").Trim(), StringComparison.OrdinalIgnoreCase);
}
