using System.Text.RegularExpressions;
using BruceEDR.Configuration;
using BruceEDR.Security;

namespace BruceEDR.Detection;

/// <summary>
/// The program a reason was about to be counted for, as an exception sees it. The signature and the hash are asked for
/// only when an exception names them, because both read the file.
/// </summary>
public sealed class ExceptionSubject
{
    /// <summary>The name the process was started under, for example <c>powershell.exe</c>.</summary>
    public required string ProcessName { get; init; }
    /// <summary>The full image path, or "" when only a name is known (then no path or signer exception can match).</summary>
    public required string ImagePath { get; init; }
    /// <summary>The full image path of the program that started it, or "" when unknown.</summary>
    public string ParentImagePath { get; init; } = "";
    public string CommandLine { get; init; } = "";
    /// <summary>The file's SHA-256, or null when it cannot be read.</summary>
    public Func<string?> Sha256 { get; init; } = static () => null;
    /// <summary>Whether a valid signature covers the file, and the publisher it names.</summary>
    public Func<(bool Signed, string Publisher)> Signature { get; init; } = static () => (false, "");
    /// <summary>The same for the program that started it; no signature when that program can no longer be asked.</summary>
    public Func<(bool Signed, string Publisher)> ParentSignature { get; init; } = static () => (false, "");
}

/// <summary>One compiled exception. <see cref="Matches"/> holds only when every field it names holds.</summary>
public sealed record DetectionException(string RuleId, string ImagePath, string Signer, string Sha256, string Parent,
                                        string CommandLineContains, string Note, string ParentSigner = "", string Folder = "")
{
    /// <summary>Narrowed past the program itself: a parent or a part of the command line is named.</summary>
    public bool Narrowed => Parent.Length > 0 || CommandLineContains.Length > 0;

    public bool Matches(ExceptionSubject s)
    {
        // A host runs whatever it is given: an exception that names only the program would cover every script.
        if ((!Narrowed || Folder.Length > 0) && (ProgramHosts.IsHost(s.ProcessName) || ProgramHosts.IsHost(s.ImagePath))) return false;
        if (ImagePath.Length > 0 && !SamePath(ImagePath, s.ImagePath)) return false;
        if (Parent.Length > 0 && !SamePath(Parent, s.ParentImagePath)) return false;
        if (CommandLineContains.Length > 0 &&
            !(s.CommandLine ?? "").Contains(CommandLineContains, StringComparison.OrdinalIgnoreCase)) return false;
        if (Sha256.Length > 0 && !string.Equals(Sha256, s.Sha256() ?? "", StringComparison.OrdinalIgnoreCase)) return false;
        if (Signer.Length > 0 && !SignedBy(Signer, s.Signature())) return false;
        return ParentSigner.Length == 0 || SignedBy(ParentSigner, s.ParentSignature());
    }

    /// <summary>
    /// True when <paramref name="filePath"/> lies below <see cref="Folder"/>. Judged from the text alone: the usual full path would read
    /// the disk for a short name. A path with ".." in it, or a name Windows opens as another file, is in no folder.
    /// </summary>
    public bool Covers(string filePath)
    {
        string path = (filePath ?? "").Replace('/', '\\');
        return Folder.Length > 0 && path.StartsWith(Folder + "\\", StringComparison.OrdinalIgnoreCase) &&
               !path.Contains(@"\..\", StringComparison.Ordinal) && !SafePaths.OpensAnotherFile(path);
    }

    private static bool SignedBy(string signer, (bool Signed, string Publisher) file)
        => file.Signed && string.Equals(signer, (file.Publisher ?? "").Trim(), StringComparison.OrdinalIgnoreCase);

    /// <summary>One line for a reason or a list: which rule, for which program, narrowed how.</summary>
    public string Describe()
    {
        string who = ImagePath.Length > 0 ? ImagePath : "the file with SHA-256 " + Sha256;
        var parts = new List<string> { $"{RuleId} for {who}" };
        if (Signer.Length > 0) parts.Add("signed by " + Signer);
        if (ImagePath.Length > 0 && Sha256.Length > 0) parts.Add("this build only");
        if (Parent.Length > 0) parts.Add("started by " + Parent + (ParentSigner.Length > 0 ? " signed by " + ParentSigner : ""));
        if (CommandLineContains.Length > 0) parts.Add($"command line containing \"{CommandLineContains}\"");
        if (Folder.Length > 0) parts.Add("only below " + Folder);
        return string.Join(", ", parts);
    }

    private static bool SamePath(string expected, string actual)
    {
        if (string.IsNullOrEmpty(actual) || !System.IO.Path.IsPathFullyQualified(actual) || Security.SafePaths.OpensAnotherFile(actual)) return false;
        try { return string.Equals(System.IO.Path.GetFullPath(expected), System.IO.Path.GetFullPath(actual), StringComparison.OrdinalIgnoreCase); }
        catch { return false; }
    }
}

/// <summary>
/// The operator's exceptions (<c>detection.exceptions</c>), compiled. An exception names one rule id and one program, so it is
/// narrower than allowing the program, which stops all scoring: the rule stops counting for that program and every other rule
/// keeps watching it. What an entry must name, so that it never becomes a hiding place:
/// <list type="bullet">
/// <item>one rule id, never a wildcard;</item>
/// <item>the program by full path or SHA-256, never by a name, which any program can copy;</item>
/// <item>with a path a standard user can write, also the signer or the SHA-256, so a file dropped at that path does not match;</item>
/// <item>for a script host or interpreter (<see cref="ProgramHosts"/>), also its parent program or a part of its command line,
/// because the host itself runs every script on the PC;</item>
/// <item>with a parent a standard user can write, also the parent's signer, for the same reason as the program's own.</item>
/// </list>
/// One entry stands for more than one rule: <see cref="CredentialStores"/> with a folder stops every rule about credential stores, the
/// built-in check and those of the packs, for the files below that folder. It is how the owner says "this program, this folder" for a
/// browser nobody signed. The same rules count for a store anywhere else, and a script host can never have one.
/// An entry that names too little is skipped and the reason is reported, never widened or guessed.
/// </summary>
public sealed class DetectionExceptionList
{
    public static DetectionExceptionList Empty { get; } = new(Array.Empty<DetectionException>());

    private static long _versions;

    private readonly Dictionary<string, List<DetectionException>> _byRule = new(StringComparer.OrdinalIgnoreCase);

    private DetectionExceptionList(IReadOnlyList<DetectionException> entries)
    {
        Entries = entries;
        Version = Interlocked.Increment(ref _versions);
        NamesHash = entries.Any(e => e.Sha256.Length > 0);
        NamesFolders = entries.Any(e => e.Folder.Length > 0);
        foreach (var e in entries)
        {
            if (e.Folder.Length > 0) continue;   // these are asked with the file (FindForStore)
            if (!_byRule.TryGetValue(e.RuleId, out var list)) _byRule[e.RuleId] = list = new List<DetectionException>();
            list.Add(e);
        }
    }

    /// <summary>Changes with every compile, so a holder can tell the operator changed something.</summary>
    public long Version { get; }
    public IReadOnlyList<DetectionException> Entries { get; }
    public int Count => Entries.Count;

    /// <summary>True when some exception names a program by its SHA-256.</summary>
    internal bool NamesHash { get; }

    /// <summary>True when some exception lets a program read the credential stores below a folder.</summary>
    public bool NamesFolders { get; }

    /// <summary>What <see cref="DetectionExceptionConfig.Rule"/> says for every rule about credential stores; it needs a folder.</summary>
    public const string CredentialStores = "credential-stores";

    /// <summary>True when some exception names <paramref name="ruleId"/>: the cheap test before a subject is built.</summary>
    public bool Names(string ruleId) => ruleId.Length > 0 && _byRule.ContainsKey(ruleId);

    /// <summary>The first exception for <paramref name="ruleId"/> that matches <paramref name="subject"/>, or null.</summary>
    public DetectionException? Find(string ruleId, ExceptionSubject subject)
    {
        if (!_byRule.TryGetValue(ruleId, out var list)) return null;
        foreach (var e in list)
            if (e.Matches(subject)) return e;
        return null;
    }

    /// <summary>Credentials from password stores, web session cookies, unsecured credentials in files and the registry.</summary>
    internal static bool IsStoreTechnique(string t)
        => InFamily(t, "T1555") || t.Equals("T1539", StringComparison.OrdinalIgnoreCase) || InFamily(t, "T1552");

    private static bool InFamily(string technique, string family)
        => technique.Equals(family, StringComparison.OrdinalIgnoreCase) || technique.StartsWith(family + ".", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// True for a reason that <see cref="CredentialStores"/> would have stopped: the built-in check, or a rule with such a technique that
    /// quotes the file it saw. A rule that read a command line has the technique and no file.
    /// </summary>
    public static bool IsAboutStores(string ruleId, string text, IEnumerable<string>? techniques)
        => ruleId.Equals("builtin-credential-store", StringComparison.OrdinalIgnoreCase) ||
           ((techniques ?? Array.Empty<string>()).Any(IsStoreTechnique) &&
            (text.Contains("[filePath=", StringComparison.Ordinal) || text.Contains("[fileName=", StringComparison.Ordinal)));

    /// <summary>The first exception that lets <paramref name="subject"/> read the credential store <paramref name="filePath"/>, or null.</summary>
    public DetectionException? FindForStore(ExceptionSubject subject, string filePath)
    {
        if (!NamesFolders) return null;
        foreach (var e in Entries)
            if (e.Covers(filePath) && e.Matches(subject)) return e;
        return null;
    }

    private static readonly Regex RuleIdShape = new(@"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$", RegexOptions.CultureInvariant);
    private static readonly Regex Sha256Shape = new(@"^[0-9A-Fa-f]{64}$", RegexOptions.CultureInvariant);

    /// <summary>The shortest command-line part an exception may name: shorter ones ("-e", "/c") match almost anything.</summary>
    public const int MinCommandLinePart = 6;

    /// <summary>
    /// The largest program file the engine hashes. An entry or exception that names a larger file by its SHA-256 can never match, so
    /// the app must not write one and say it works. A file over 64 MB is hashed in the background, so its entry counts a moment after
    /// the first start of that version.
    /// </summary>
    public const long MaxHashedBytes = 1024L * 1024 * 1024;

    /// <summary>
    /// Why <paramref name="c"/> cannot be used, in words for the person who wrote it, or null when it can. The desktop app asks
    /// before saving an entry; <see cref="Compile"/> asks for each entry in the file. <paramref name="isAdminOnlyPath"/> says
    /// whether only SYSTEM, Administrators or TrustedInstaller can change the file at a path (a missing file is judged by the
    /// nearest folder that exists).
    /// </summary>
    public static string? Problem(DetectionExceptionConfig c, Func<string, bool> isAdminOnlyPath)
    {
        string rule = (c.Rule ?? "").Trim();
        if (rule.Length == 0) return "it names no rule. An exception stops one rule for one program; to stop all scoring for a program, allow it instead";
        if (rule == "*" || !RuleIdShape.IsMatch(rule)) return $"'{rule}' is not a rule id. Use the id a reason shows, for example builtin-beacon";

        string path = Expand(c.Path, out string? variable);
        string sha = (c.Sha256 ?? "").Trim();
        string signer = (c.Signer ?? "").Trim();
        string parent = Expand(c.Parent, out string? parentVariable);
        string cmd = (c.CommandLineContains ?? "").Trim();

        if (FolderProblem(c, rule) is { } wrongFolder) return wrongFolder;
        if (variable is not null) return $"in the path '{c.Path}', {variable}";
        if (parentVariable is not null) return $"in the parent '{c.Parent}', {parentVariable}";
        if (path.Length == 0 && sha.Length == 0) return "it names no program. Give the program's full path, or its SHA-256";
        if (path.Length > 0 && (!System.IO.Path.IsPathFullyQualified(path) || path.IndexOfAny(new[] { '*', '?' }) >= 0))
            return $"'{c.Path}' is not the full path of one file (no wildcards). A name is not enough: any program can copy it";
        if (sha.Length > 0 && !Sha256Shape.IsMatch(sha)) return $"'{sha}' is not a SHA-256 (64 hexadecimal characters)";
        if (parent.Length > 0 && (!System.IO.Path.IsPathFullyQualified(parent) || parent.IndexOfAny(new[] { '*', '?' }) >= 0))
            return $"the parent '{c.Parent}' is not the full path of one file";
        if (parent.Length > 0 && (c.ParentSigner ?? "").Trim().Length == 0 && !IsAdminOnly(parent, isAdminOnlyPath))
            return $"the parent {parent} is in a folder a standard user can write, so the exception also needs the parent's signer: otherwise any file put there could start the program unseen. If the parent is not signed, leave it out and name a part of the command line";
        if (cmd.Length > 0 && cmd.Length < MinCommandLinePart)
            return $"the command-line part '{cmd}' is shorter than {MinCommandLinePart} characters and would match almost any command line";
        if (path.Length > 0 && sha.Length == 0 && signer.Length == 0 && !IsAdminOnly(path, isAdminOnlyPath))
            return $"{path} is in a folder a standard user can write, so the exception also needs the program's signer or its SHA-256: otherwise any file put there would match";
        if (ProgramHosts.IsHost(path) && rule.Equals(CredentialStores, StringComparison.OrdinalIgnoreCase))
            return $"{System.IO.Path.GetFileName(path)} runs whatever script it is given, so it cannot be excepted for credential stores: every script could read them";
        if (ProgramHosts.IsHost(path) && parent.Length == 0 && cmd.Length == 0)
            return $"{System.IO.Path.GetFileName(path)} runs whatever script it is given, so an exception for it must also name the program that starts it or a part of its command line: otherwise it would cover every script on the PC";
        return null;
    }

    // Folders that hold the data of many programs. An exception below one of them would let the program read every browser.
    private static readonly Regex SharedFolder = new(
        @"^[a-z]:(?:\\(?:windows|program files|program files \(x86\)|programdata|users(?:\\[^\\]+)?))?$" +
        @"|\\appdata(?:\\(?:local|locallow|roaming)(?:\\(?:temp|programs|packages))?)?$",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    /// <summary>What is wrong with the folder of an entry, or null. A folder goes with <see cref="CredentialStores"/>, and that with a folder.</summary>
    private static string? FolderProblem(DetectionExceptionConfig c, string rule)
    {
        bool stores = rule.Equals(CredentialStores, StringComparison.OrdinalIgnoreCase);
        string folder = ExpandFolder(c.Folder, out string? variable);
        if (folder.Length == 0)
            return stores ? $"{CredentialStores} stops every rule about stored passwords and cookies, so it must also name the folder it is for" : null;
        if (!stores) return $"a folder goes only with the rule {CredentialStores}. Use that rule, or leave the folder out";
        if (variable is not null) return $"in the folder '{c.Folder}', {variable}";
        if (folder.Length < 2 || !char.IsAsciiLetter(folder[0]) || folder[1] != ':' || !System.IO.Path.IsPathFullyQualified(folder + "\\") ||
            folder.AsSpan(2).IndexOfAny("*?<>|\":") >= 0 || SafePaths.OpensAnotherFile(folder))
            return $"'{c.Folder}' is not the full path of a folder on this PC (no wildcards)";
        if (folder.Split('\\').FirstOrDefault(part => Monitoring.ShortNames.IsShort(part)) is { } shortName)
            return $"the folder '{c.Folder}' has the short name {shortName} in it, and BruceEDR sees files under their long names. Write the long name";
        if (SharedFolder.IsMatch(folder))
            return $"{folder} holds the data of many programs. Name the folder of this one program's own data, such as ...\\Chromium\\User Data";
        return null;
    }

    private static string ExpandFolder(string? raw, out string? problem)
    {
        string folder = Expand((raw ?? "").Replace('/', '\\'), out problem);
        return folder.TrimEnd('\\');
    }

    private static bool IsAdminOnly(string path, Func<string, bool> ask)
    {
        try { return ask(path); } catch { return false; }
    }

    /// <summary>
    /// Compiles the enabled entries. Each one <see cref="Problem"/> refuses is skipped and reported through
    /// <paramref name="onError"/>, never widened. Disabled entries are skipped silently.
    /// </summary>
    public static DetectionExceptionList Compile(IEnumerable<DetectionExceptionConfig>? configs, Func<string, bool> isAdminOnlyPath,
                                                 Action<string>? onError = null)
    {
        var list = new List<DetectionException>();
        foreach (var c in configs ?? Array.Empty<DetectionExceptionConfig>())
        {
            if (c is null || !c.Enabled) continue;
            if (Problem(c, isAdminOnlyPath) is { } why)
            {
                onError?.Invoke($"exception for rule '{(c.Rule ?? "").Trim()}' skipped: {why}");
                continue;
            }
            list.Add(new DetectionException(
                (c.Rule ?? "").Trim(), Expand(c.Path, out _), (c.Signer ?? "").Trim(), (c.Sha256 ?? "").Trim().ToLowerInvariant(),
                Expand(c.Parent, out _), (c.CommandLineContains ?? "").Trim(), (c.Note ?? "").Trim(), (c.ParentSigner ?? "").Trim(), ExpandFolder(c.Folder, out _)));
        }
        return list.Count == 0 ? Empty : new DetectionExceptionList(list);
    }

    /// <summary>The production judgement of a path: nobody but SYSTEM, Administrators or TrustedInstaller can change it.</summary>
    public static bool AdminOnly(string path) => Driver.KernelPolicy.WriteRiskOfNearest(path) is null;

    private static string Expand(string? raw, out string? problem)
    {
        problem = null;
        string s = (raw ?? "").Trim().Trim('"');
        if (s.Length == 0) return "";
        // Not Environment.ExpandEnvironmentVariables: in the service %LOCALAPPDATA% is the SYSTEM profile, so the exception was
        // accepted and excepted nothing for the user who wrote it.
        s = PathVariables.Expand(s, out problem);
        if (!System.IO.Path.IsPathFullyQualified(s)) return s;
        try { return System.IO.Path.GetFullPath(s); } catch { return s; }
    }
}
