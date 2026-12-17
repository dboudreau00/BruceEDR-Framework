using System.Globalization;
using BruceEDR.Education;

namespace BruceEDR.Gui.ViewModels;

/// <summary>
/// The addresses of the Learn pages, for the page finder (Ctrl+K), the set-up page's replay list and any deep link:
/// <c>learn:home</c>, <c>learn:module/beginner</c>, <c>learn:lesson/&lt;lesson id&gt;</c>, <c>learn:challenge/rc-01</c>,
/// <c>learn:incident/3</c> (opens the Exercises page on that incident) and <c>learn:play/beginner</c> (the Exercises page on that
/// module). <see cref="LearnViewModel.OpenTargetAsync"/> opens one.
/// </summary>
public static class LearnLinks
{
    public const string Scheme = "learn:";
    public const string Home = "learn:home";

    public const string KindHome = "home";
    public const string KindModule = "module";
    public const string KindLesson = "lesson";
    public const string KindChallenge = "challenge";
    public const string KindIncident = "incident";
    public const string KindPlay = "play";

    public static string Module(string moduleId) => $"{Scheme}{KindModule}/{moduleId}";
    public static string Lesson(string lessonId) => $"{Scheme}{KindLesson}/{lessonId}";
    public static string Challenge(string challengeId) => $"{Scheme}{KindChallenge}/{challengeId}";
    public static string Incident(int number) => $"{Scheme}{KindIncident}/{number.ToString(CultureInfo.InvariantCulture)}";
    public static string Play(string moduleId) => $"{Scheme}{KindPlay}/{moduleId}";

    /// <summary>Reads an address: its kind (one of the <c>Kind</c> words) and its key (an id or a number; empty for home).</summary>
    public static bool TryParse(string? target, out string kind, out string key)
    {
        kind = "";
        key = "";
        string t = (target ?? "").Trim();
        if (!t.StartsWith(Scheme, StringComparison.OrdinalIgnoreCase)) return false;
        string rest = t[Scheme.Length..];
        int slash = rest.IndexOf('/');
        string word = (slash < 0 ? rest : rest[..slash]).ToLowerInvariant();
        string value = slash < 0 ? "" : rest[(slash + 1)..].Trim();
        switch (word)
        {
            case KindHome when value.Length == 0:
                kind = word;
                return true;
            case KindModule or KindLesson or KindChallenge or KindIncident or KindPlay when value.Length > 0 && !value.Contains('/'):
                kind = word;
                key = value;
                return true;
            default:
                return false;
        }
    }
}

/// <summary>One line of the page finder for a Learn page: what to show, what kind of page it is, and the address to open.</summary>
public sealed record LearnFinderEntry(string Title, string Kind, string Target)
{
    public override string ToString() => Title;
}

/// <summary>A group of problems found in one folder, shown the way the command line prints them.</summary>
/// <param name="Heading">One sentence: what did not load, and what that means.</param>
/// <param name="Lines">The problems, at most twenty, each naming the file and what is wrong.</param>
/// <param name="More">"and 3 more" when there were more than twenty; empty otherwise.</param>
public sealed record LearnProblemGroup(string Heading, IReadOnlyList<string> Lines, string More)
{
    public bool HasLines => Lines.Count > 0;
    public bool HasMore => More.Length > 0;

    /// <summary>The command line shows twenty problems of a broken folder.</summary>
    public const int Shown = 20;

    internal static LearnProblemGroup Of(string heading, IReadOnlyList<string> problems)
    {
        // A folder that is simply not there is one sentence that already says what to do.
        if (problems.Count == 1 && problems[0].Contains("Reinstall BruceEDR", StringComparison.Ordinal))
            return new LearnProblemGroup(problems[0], Array.Empty<string>(), "");
        int extra = problems.Count - Shown;
        return new LearnProblemGroup(heading, problems.Take(Shown).ToList(),
            extra > 0 ? $"and {extra.ToString(CultureInfo.InvariantCulture)} more" : "");
    }
}
