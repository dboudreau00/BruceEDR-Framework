using System.Globalization;
using System.IO;
using System.Text.RegularExpressions;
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
    /// <summary>The rules among them that are about a credential store (<see cref="DetectionExceptionList.IsAboutStores"/>).</summary>
    public IReadOnlyCollection<string> StoreRules { get; init; } = Array.Empty<string>();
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
    private readonly IProgramFacts _facts;
    private readonly Func<string, bool> _isAdminOnly;
    private readonly ExceptionTarget _target;
    private readonly bool _adminOnly;
    private readonly string _signer = "";
    private readonly string _sha256 = "";
    private readonly string _date;
    private readonly bool _tooLarge;
    private readonly string[] _storeRules = Array.Empty<string>();
    private readonly Func<string, bool> _keepsItsPoints;
    private int? _unchanged;

    /// <param name="facts">The file's standing; production passes <see cref="DiskProgramFacts"/>, whose admin-only judgement is the engine's.</param>
    /// <param name="keepsItsPoints">Whether a signature never excuses a rule's points; null asks the rule packs the config names.</param>
    public RuleExceptionEditor(ExceptionTarget target, string configPath, IProgramFacts facts, DateTime now, string preselectRuleId = "",
                               Func<string, bool>? keepsItsPoints = null)
    {
        _target = target;
        _configPath = configPath;
        _isAdminOnly = facts.AdminOnly;
        _facts = facts;
        _date = now.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
        ProcessName = target.ProcessName;
        ImagePath = (target.ImagePath ?? "").Trim();
        HasPath = Path.IsPathFullyQualified(ImagePath);
        IsHost = ProgramHosts.IsHost(target.ProcessName) || ProgramHosts.IsHost(ImagePath);

        // Every line of a rule counts, the "Taken back" one of an exception included: a rule already stopped sums to nothing.
        Rules = target.Reasons
            .Where(r => IsExceptable(r.RuleId))
            .GroupBy(r => r.RuleId.Trim(), StringComparer.OrdinalIgnoreCase)
            .Where(g => g.Sum(r => r.Points) > 0)
            .Select(g => new RuleChoice(g.Key, g.Sum(r => r.Points), g.Count(r => r.Points > 0), g.First(r => r.Points > 0).Text))
            .OrderByDescending(c => c.Points)
            .ThenBy(c => c.RuleId, StringComparer.OrdinalIgnoreCase)
            .ToArray();
        // "This program, this folder": one entry for every rule about credential stores. Offered first when the engine itself says the
        // folder looks like the program's own profile. Never for a program that runs scripts.
        var stores = Rules.Where(r => target.StoreRules.Contains(r.RuleId, StringComparer.OrdinalIgnoreCase)).ToArray();
        if (stores.Length > 0 && !IsHost)
        {
            _storeRules = stores.Select(r => r.RuleId).ToArray();
            _folder = OwnFolder(target, out bool looksOwn);
            var choice = new RuleChoice(DetectionExceptionList.CredentialStores, stores.Sum(r => r.Points), 1,
                                        "every rule about stored passwords and cookies, only below one folder");
            Rules = looksOwn ? Rules.Prepend(choice).ToArray() : Rules.Append(choice).ToArray();
        }

        if (HasPath)
        {
            _adminOnly = Safe(() => facts.AdminOnly(ImagePath), false);
            if (!_adminOnly)
            {
                var (signed, publisher) = facts.Signature(ImagePath);
                if (signed && publisher.Length > 0) _signer = publisher;
                else if (Safe(() => facts.TooLargeToHash(ImagePath), false)) _tooLarge = true;
                else _sha256 = facts.Sha256(ImagePath);
            }
        }
        Identity = !HasPath ? $"BruceEDR knows {Name} only by its name, so no exception can name it: any program can copy a name."
            : _adminOnly ? "Named by its path. Only administrators can change files in that folder."
            : _signer.Length > 0 ? $"Named by its path and its publisher ({_signer}). An update still matches; another or an unsigned file put there does not."
            : _sha256.Length == 64 ? "Named by its SHA-256, because it is unsigned and a standard user can change files in that folder. An update needs a new exception."
            : _tooLarge ? ProgramAllow.TooLargeToName(Name)
            : $"{Name}'s file could not be read, so it cannot be named exactly.";
        if (HasPath && ProgramAllow.HasVersionFolder(ImagePath) && (_adminOnly || _signer.Length > 0))
            Identity = (_adminOnly ? "Named by its path" : $"Named by its path and its publisher ({_signer})") +
                       ". Its folder carries a version number, so it needs a new exception after an update.";
        // Which rules a signature never excuses is asked only for a program the signature discount applies to.
        bool discounted = target.Reasons.Any(r => r.Points < 0 && r.Text.StartsWith("Signed by a trusted publisher", StringComparison.Ordinal));
        _keepsItsPoints = keepsItsPoints ?? (discounted ? UnexcusedRules(configPath) : static _ => false);

        if (IsHost)
        {
            // A parent the engine would refuse (unsigned, in a folder a standard user can write) is not offered.
            string parent = (target.ParentImagePath ?? "").Trim();
            if (parent.Length > 0 && (ParentSignerOf(parent).Length > 0 || Safe(() => facts.AdminOnly(parent), false))) _parent = parent;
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
        set { if (Set(ref _selected, value)) { OnPropertyChanged(nameof(NeedsFolder)); Revalidate(); } }
    }

    /// <summary>The chosen entry stops every rule about credential stores, so it must name the one folder it is for.</summary>
    public bool NeedsFolder => IsStores(_selected?.RuleId);
    private static bool IsStores(string? rule) => string.Equals(rule, DetectionExceptionList.CredentialStores, StringComparison.OrdinalIgnoreCase);

    private string _folder = "";
    /// <summary>The folder whose credential stores the program may read. Pre-filled with the profile it read, when that is known.</summary>
    public string Folder
    {
        get => _folder;
        set { if (Set(ref _folder, value ?? "")) Revalidate(); }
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

    /// <summary>
    /// The score the engine will decide on without the chosen rule: the verdict score less the rule's points, but never under what
    /// the other rules a signature does not excuse gave. After a save that changes nothing for this process (the rule was stopped
    /// already, or the narrowing does not fit it) it is at least the warn score, so the row is not taken off the list.
    /// </summary>
    public int RemainingScore
    {
        get
        {
            if (_unchanged is { } kept) return kept;
            if (_selected is null) return Math.Max(0, _target.Score);
            int unexcused = _target.Reasons
                .Where(r => r.RuleId.Trim().Length > 0 && !string.Equals(r.RuleId.Trim(), _selected.RuleId, StringComparison.OrdinalIgnoreCase)
                            && !(NeedsFolder && _storeRules.Contains(r.RuleId.Trim(), StringComparer.OrdinalIgnoreCase))
                            && _keepsItsPoints(r.RuleId.Trim()))
                .Sum(r => r.Points);
            return Math.Max(Math.Max(0, _target.Score - _selected.Points), Math.Min(_target.Score, unexcused));
        }
    }

    /// <summary>The rules of the config's packs that a trusted signature takes nothing off: those marked undiscounted, and recovery ones.</summary>
    private static Func<string, bool> UnexcusedRules(string configPath)
    {
        var ids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            string rules = ConfigLoader.Load(configPath).Detection.RulesPath;
            string dir = Path.IsPathRooted(rules) ? rules : Path.Combine(AppContext.BaseDirectory, rules);
            if (Directory.Exists(dir))
                foreach (var rule in RuleEngine.LoadDirectory(dir).Rules)
                    if (rule.Undiscounted || rule.Techniques.Contains("T1490", StringComparer.OrdinalIgnoreCase)) ids.Add(rule.Id);
        }
        catch (Exception) { /* Without the packs the sum is the plain one. */ }
        return ids.Contains;
    }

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
        ParentSigner = IsHost ? ParentSignerOf(_parent.Trim()) : "",
        CommandLineContains = IsHost ? _commandLinePart.Trim() : "",
        Folder = NeedsFolder ? _folder.Trim() : "",
        Note = _note.Trim(),
        Enabled = true,
    };

    private (string Path, string Signer) _parentSigner = ("", "");

    /// <summary>Who signed a parent that lies in a folder a standard user can write; "" when only administrators can or it is unsigned.</summary>
    private string ParentSignerOf(string parent)
    {
        if (string.Equals(_parentSigner.Path, parent, StringComparison.OrdinalIgnoreCase)) return _parentSigner.Signer;
        string signer = "";
        if (Path.IsPathFullyQualified(parent) && !Safe(() => _facts.AdminOnly(parent), false))
        {
            var (signed, publisher) = Safe(() => _facts.Signature(parent), (false, ""));
            if (signed) signer = publisher;
        }
        _parentSigner = (parent, signer);
        return signer;
    }

    /// <summary>What the service's log puts in place of names and secrets: no real command line contains it.</summary>
    private static readonly Regex Redacted = new(@"<user>|<host>|\[secret removed\]|\.\.\.\[(?:cut|encoded), \d+ chars\]",
                                                RegexOptions.CultureInvariant);

    /// <summary>Why the command line part could never match as the person means it, or null.</summary>
    private string? CommandLinePartProblem()
    {
        string part = _commandLinePart.Trim();
        if (!IsHost || part.Length == 0) return null;
        if (Redacted.Match(part) is { Success: true } mark)
            return $"{mark.Value} stands for text BruceEDR left out of its log; the real command line has other text there. Keep a part without it.";
        if (part.AsSpan().IndexOfAny('*', '?') >= 0 && !_target.CommandLine.Contains(part, StringComparison.OrdinalIgnoreCase))
            return "The command line part is compared as plain text: * and ? are not wildcards. Give a part the command line really contains.";
        return null;
    }

    // The files the reasons name: the profile the engine calls the program's own, and what a rule quotes of a path.
    private static readonly Regex OwnProfileText = new(@"own profile, ([A-Za-z]:\\.+?)\. Reading only that", RegexOptions.CultureInvariant);
    private static readonly Regex QuotedPath = new(@"filePath=([A-Za-z]:\\[^\];]+)", RegexOptions.CultureInvariant);

    /// <summary>The files and folders of credential stores the reasons name in full, the name of the signed-in person put back in.</summary>
    private static IEnumerable<string> StorePaths(ExceptionTarget target)
    {
        foreach (var (rule, _, text) in target.Reasons)
        {
            var found = OwnProfileText.Match(text);
            if (!found.Success && target.StoreRules.Contains(rule.Trim(), StringComparer.OrdinalIgnoreCase)) found = QuotedPath.Match(text);
            if (!found.Success) continue;
            // The log leaves the user's name out. It is only a suggestion, so the person who is signed in is the best guess.
            string home = Path.GetFileName(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile));
            string path = found.Groups[1].Value.Replace(@"\Users\<user>\", $@"\Users\{home}\", StringComparison.OrdinalIgnoreCase);
            if (!Redacted.IsMatch(path)) yield return path;
        }
    }

    /// <summary>The profile folder to suggest, or ""; <paramref name="looksOwn"/> is true when the engine called it the program's own.</summary>
    private static string OwnFolder(ExceptionTarget target, out bool looksOwn)
    {
        looksOwn = target.Reasons.Any(r => OwnProfileText.IsMatch(r.Text));
        if (looksOwn) return StorePaths(target with { StoreRules = Array.Empty<string>() }).FirstOrDefault() ?? "";
        const string profiles = @"\User Data";
        foreach (string path in StorePaths(target))
            if (path.IndexOf(profiles + "\\", StringComparison.OrdinalIgnoreCase) is >= 0 and var at) return path[..(at + profiles.Length)];
        return "";
    }

    /// <summary>False when the reasons name files and none of them is below the folder (a path a reason cuts short still tells its start).</summary>
    private bool FolderFits()
    {
        string folder = _folder.Trim().Trim('"').Replace('/', '\\').TrimEnd('\\');
        var known = StorePaths(_target).ToArray();
        return known.Length == 0 || known.Any(k => (k.TrimEnd('.', '\\') + "\\").StartsWith(folder + "\\", StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>Whether the narrowing as written fits the process the dialog was opened for (an unknown parent cannot be checked).</summary>
    private bool FitsThisProcess()
    {
        if (NeedsFolder) return FolderFits();
        if (!IsHost) return true;
        string part = _commandLinePart.Trim(), parent = Environment.ExpandEnvironmentVariables(_parent.Trim());
        return (part.Length == 0 || _target.CommandLine.Contains(part, StringComparison.OrdinalIgnoreCase))
               && (parent.Length == 0 || _target.ParentImagePath.Length == 0
                   || string.Equals(parent, _target.ParentImagePath, StringComparison.OrdinalIgnoreCase));
    }

    private void Revalidate()
    {
        _unchanged = null;
        OnPropertyChanged(nameof(Outcome));
        OnPropertyChanged(nameof(RemainingScore));
        if (!HasRules) { Problem = NoRulesReason; return; }
        if (!HasPath) { Problem = Identity; return; }
        if (_selected is null) { Problem = "Choose the rule to stop."; return; }
        if (_tooLarge) { Problem = Identity; return; }
        if (CommandLinePartProblem() is { } unfit) { Problem = unfit; return; }
        Problem = DetectionExceptionList.Problem(Build(), _isAdminOnly) is { } why ? "It would be refused: " + why + "." : "";
    }

    /// <summary>Checks the entry once more and writes it to the config. False, with <see cref="Problem"/> saying why, when refused.</summary>
    public bool Save()
    {
        Revalidate();
        if (!CanSave) return false;
        string note = "";
        var (ok, message, added) = ExceptionFile.Add(_configPath, Build(), _isAdminOnly, Name, n => note = n);
        if (!ok) { Problem = message; return false; }
        bool fits = FitsThisProcess();
        if (!fits && NeedsFolder)
            message = $"Saved, but no store {Name} was scored for is below that folder, so this row stays. Undo it on the Watchlist tab." + note;
        else if (!fits)
            message = $"Saved, but {Name} as it runs now does not match the parent or command line text you gave" +
                      (Redacted.IsMatch(_target.CommandLine) ? " (the log leaves names out, so this could not be checked)" : "") +
                      ", so it may only apply to other starts and this row stays. Undo it on the Watchlist tab." + note;
        if (!fits || !added) _unchanged = Math.Max(_target.Score, _target.WarnAt);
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
            if (!ScriptExtensions.Contains(ext)) continue;
            // The log writes <user> and the like over names: keep the end after the last such mark, which the real line has too.
            token = Redacted.Split(token)[^1];
            if (token.Length >= DetectionExceptionList.MinCommandLinePart) return token;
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
/// The <c>detection.exceptions</c> of one bruce.config.json: read, add and remove, each a read-modify-write like every
/// editor here, so what another page saved is kept. The engine reloads the file and applies the change to running processes.
/// </summary>
public static class ExceptionFile
{
    public static IReadOnlyList<DetectionExceptionConfig> Read(string configPath)
        => (ConfigLoader.Load(configPath).Detection.Exceptions ?? Array.Empty<DetectionExceptionConfig>()).Where(e => e is not null).ToArray();

    /// <summary>Adds <paramref name="entry"/> after the engine's own check. An entry that is already there is not added twice.</summary>
    /// <param name="noted">Gets <see cref="BruceConfig.SaveNote"/>, which the message also ends with.</param>
    public static (bool Ok, string Message, bool Added) Add(string configPath, DetectionExceptionConfig entry, Func<string, bool> isAdminOnly,
                                                           string programName, Action<string>? noted = null)
    {
        if (DetectionExceptionList.Problem(entry, isAdminOnly) is { } why) return (false, "Not saved: " + why + ".", false);
        var onDisk = ConfigLoader.Load(configPath);
        if (ConfigLoader.EditProblem(onDisk, configPath) is { } problem) return (false, "Not saved: " + problem, false);
        var list = (onDisk.Detection.Exceptions ?? Array.Empty<DetectionExceptionConfig>()).Where(e => e is not null).ToList();
        string rule = entry.Rule.Trim();
        if (list.Any(e => e.Enabled && Same(e, entry)))
            return (true, $"{rule} is already stopped for {programName}.", false);
        list.Add(entry);
        onDisk.Detection.Exceptions = list.ToArray();
        ConfigLoader.Save(onDisk, configPath);
        noted?.Invoke(onDisk.SaveNote);
        if ((entry.Folder ?? "").Trim() is { Length: > 0 } folder)
            return (true, $"{programName} may read the credential stores below {folder}; every other rule still watches it, and these count for any " +
                          "other folder. Undo it on the Watchlist tab." + onDisk.SaveNote, true);
        return (true, $"{rule} no longer counts for {programName}; every other rule still watches it. Undo it on the Watchlist tab." + onDisk.SaveNote, true);
    }

    /// <summary>Removes the first entry that names the same rule and program the same way. False when none does.</summary>
    public static bool Remove(string configPath, DetectionExceptionConfig entry, Action<string>? noted = null)
    {
        var onDisk = ConfigLoader.LoadToEdit(configPath);
        var list = (onDisk.Detection.Exceptions ?? Array.Empty<DetectionExceptionConfig>()).Where(e => e is not null).ToList();
        int at = list.FindIndex(e => Same(e, entry) && e.Enabled == entry.Enabled);
        if (at < 0) return false;
        list.RemoveAt(at);
        onDisk.Detection.Exceptions = list.ToArray();
        ConfigLoader.Save(onDisk, configPath);
        noted?.Invoke(onDisk.SaveNote);
        return true;
    }

    /// <summary>The same rule for the same program, named the same way and narrowed the same way (the note does not count).</summary>
    public static bool Same(DetectionExceptionConfig a, DetectionExceptionConfig b)
        => Eq(a.Rule, b.Rule) && Eq(a.Path, b.Path) && Eq(a.Signer, b.Signer) && Eq(a.Sha256, b.Sha256)
           && Eq(a.Parent, b.Parent) && Eq(a.ParentSigner, b.ParentSigner) && Eq(a.CommandLineContains, b.CommandLineContains)
           && Eq(a.Folder, b.Folder);

    private static bool Eq(string? a, string? b) => string.Equals((a ?? "").Trim(), (b ?? "").Trim(), StringComparison.OrdinalIgnoreCase);
}
