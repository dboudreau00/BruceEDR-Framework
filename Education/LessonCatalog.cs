using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace BruceEDR.Education;

/// <summary>One part of a lesson: a heading and its text. Paragraphs are separated by a blank line.</summary>
public sealed record LessonSection(string Heading, string Text)
{
    /// <summary>The text split at blank lines, each paragraph trimmed, none empty.</summary>
    public IReadOnlyList<string> Paragraphs => Text.Replace("\r\n", "\n").Split("\n\n", StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
}

/// <summary>One check question: the options, which one is right (0-based) and the explanation shown after answering.</summary>
public sealed record LessonQuestion(string Question, IReadOnlyList<string> Options, int Answer, string Why);

/// <summary>A word the lesson introduces, in plain words.</summary>
public sealed record LessonTerm(string Term, string Meaning);

/// <summary>One lesson: read the sections, answer three questions, then try the incidents it names.</summary>
public sealed record Lesson(
    string Id,
    EducationModule Module,
    int Order,
    string Title,
    int Minutes,
    string Summary,
    IReadOnlyList<LessonSection> Sections,
    IReadOnlyList<string> KeyPoints,
    IReadOnlyList<LessonQuestion> Check,
    IReadOnlyList<int> TryIncidents,
    IReadOnlyList<LessonTerm> Terms,
    string File);

/// <summary>How one answer was graded.</summary>
/// <param name="Question">0-based index of the question.</param>
/// <param name="Chosen">The option the learner chose, or null when the question was left unanswered.</param>
/// <param name="Correct">The index of the right option.</param>
/// <param name="IsRight">True only when <paramref name="Chosen"/> is the right option.</param>
/// <param name="Why">The lesson's explanation of the right answer, shown whether or not the learner was right.</param>
public sealed record LessonAnswerResult(int Question, int? Chosen, int Correct, bool IsRight, string Why);

/// <summary>The grade of one set of answers to a lesson's check questions.</summary>
public sealed record LessonResult(string LessonId, IReadOnlyList<LessonAnswerResult> Answers, int Right, int Total, bool Passed)
{
    /// <summary>The answers as given, in question order; -1 for a question left unanswered. What the progress file keeps.</summary>
    public IReadOnlyList<int> Given => Answers.Select(a => a.Chosen ?? -1).ToList();
}

/// <summary>
/// Loads the lessons: JSON files, one lesson each, in <c>Education/lessons/&lt;module&gt;/NN-slug.json</c>, and grades a
/// learner's answers to a lesson's check questions.
/// </summary>
/// <remarks>
/// Fails closed, like <see cref="ExerciseCatalog"/>: a file with any problem is not loaded, and every problem is
/// reported with the file and the field. An unknown field is a problem, so a misspelt field is not silently ignored.
/// A lesson is data: nothing in it is ever executed or opened.
/// </remarks>
public static class LessonCatalog
{
    /// <summary>Where the lessons ship, relative to the program folder.</summary>
    public const string RelativeDirectory = "Education/lessons";

    /// <summary>Every lesson has this many check questions.</summary>
    public const int QuestionsPerLesson = 3;

    /// <summary>A lesson is passed with at least this many of its <see cref="QuestionsPerLesson"/> questions right (2 of 3: all but one).</summary>
    public const int PassMark = 2;

    /// <summary>A lesson file larger than this is refused unread.</summary>
    public const int MaxFileBytes = 256 * 1024;

    private static readonly Regex IdShape = new("^[a-z0-9][a-z0-9-]{1,58}[a-z0-9]$", RegexOptions.CultureInvariant);

    /// <summary>The shipped lessons' folder beside the program, or found by walking up from a source build; null when absent.</summary>
    public static string? DefaultDirectory() => BruceEDR.Hosting.SelfTest.Resolve(null, RelativeDirectory);

    /// <summary>True for an id the catalog accepts: lower-case letters, digits and hyphens, 3 to 60 characters.</summary>
    public static bool IsValidId(string? id) => id is not null && IdShape.IsMatch(id);

    /// <summary>
    /// Every lesson under <paramref name="dir"/> (one subfolder per module), ordered by module and then by their order.
    /// Files with problems are left out and named in <paramref name="problems"/>.
    /// </summary>
    /// <param name="incidents">When given, every <c>tryIncidents</c> number must be an incident of this catalog.</param>
    public static IReadOnlyList<Lesson> LoadDirectory(string dir, IReadOnlyList<ExerciseIncident>? incidents, out IReadOnlyList<string> problems)
    {
        var all = new List<string>();
        var list = new List<Lesson>();
        string[] sub;
        try { sub = Directory.GetDirectories(dir); }
        catch (Exception ex)
        {
            problems = new[] { $"{dir}: {ex.Message}" };
            return list;
        }
        Array.Sort(sub, StringComparer.OrdinalIgnoreCase);
        try
        {
            foreach (var stray in Directory.GetFiles(dir, "*.json")) all.Add($"{Path.GetFileName(stray)}: lessons belong in a folder named for their module ({Modules.IdList}), not here");
        }
        catch (Exception ex) { all.Add($"{dir}: {ex.Message}"); }

        foreach (var folder in sub)
        {
            string name = Path.GetFileName(folder);
            if (!Modules.TryParse(name, out var module) || module.Id != name)
            {
                all.Add($"{name}: not a module folder (expected {Modules.IdList})");
                continue;
            }
            string[] files;
            try { files = Directory.GetFiles(folder, "*", SearchOption.TopDirectoryOnly); }
            catch (Exception ex) { all.Add($"{name}: {ex.Message}"); continue; }
            Array.Sort(files, StringComparer.OrdinalIgnoreCase);
            foreach (var f in files)
            {
                if (!f.EndsWith(".json", StringComparison.OrdinalIgnoreCase)) continue;   // only .json files are lessons
                string label = name + "/" + Path.GetFileName(f);
                var lesson = Load(f, incidents, out var p);
                all.AddRange(p.Select(x => $"{label}: {x}"));
                if (lesson is null) continue;
                if (lesson.Module.Id != name)
                {
                    all.Add($"{label}: module is '{lesson.Module.Id}' but the file is in the {name} folder");
                    continue;
                }
                list.Add(lesson);
            }
        }

        var dupIds = list.GroupBy(l => l.Id, StringComparer.Ordinal).Where(g => g.Count() > 1).Select(g => g.Key).ToHashSet(StringComparer.Ordinal);
        foreach (var id in dupIds)
            all.Add($"lesson id '{id}' is used by {string.Join(" and ", list.Where(l => l.Id == id).Select(l => Path.GetFileName(l.File)))}");
        var dupOrders = list.GroupBy(l => (l.Module.Id, l.Order)).Where(g => g.Count() > 1).Select(g => g.Key).ToHashSet();
        foreach (var key in dupOrders)
            all.Add($"order {key.Order} in the {key.Id} module is used by {string.Join(" and ", list.Where(l => l.Module.Id == key.Id && l.Order == key.Order).Select(l => Path.GetFileName(l.File)))}");

        problems = all;
        return list.Where(l => !dupIds.Contains(l.Id) && !dupOrders.Contains((l.Module.Id, l.Order)))
            .OrderBy(l => Modules.All.ToList().IndexOf(l.Module)).ThenBy(l => l.Order).ToList();
    }

    /// <summary>One lesson file, or null when it has a problem (all of them in <paramref name="problems"/>).</summary>
    public static Lesson? Load(string path, IReadOnlyList<ExerciseIncident>? incidents, out IReadOnlyList<string> problems)
    {
        string text;
        try
        {
            if (new FileInfo(path).Length > MaxFileBytes)
            {
                problems = new[] { $"the file is larger than {MaxFileBytes / 1024} KB, so it was not read" };
                return null;
            }
            text = System.IO.File.ReadAllText(path);
        }
        catch (Exception ex)
        {
            problems = new[] { ex.Message };
            return null;
        }
        return Parse(text, path, incidents, out problems);
    }

    /// <summary>Builds a lesson from its JSON text. <paramref name="path"/> only names the file in the result.</summary>
    public static Lesson? Parse(string json, string path, IReadOnlyList<ExerciseIncident>? incidents, out IReadOnlyList<string> problems)
    {
        var p = new List<string>();
        problems = p;
        JsonDocument doc;
        try { doc = JsonDocument.Parse(json, new JsonDocumentOptions { CommentHandling = JsonCommentHandling.Disallow, AllowTrailingCommas = false }); }
        catch (JsonException e) { p.Add($"not valid JSON ({e.Message})"); return null; }

        using (doc)
        {
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object) { p.Add("a lesson is one JSON object"); return null; }
            Known(root, "lesson", p, "id", "module", "order", "title", "minutes", "summary", "sections", "keyPoints", "check", "tryIncidents", "terms");

            string id = Str(root, "id", "id", p);
            if (id.Length > 0 && !IsValidId(id)) p.Add("id must be 3 to 60 characters: lower-case letters, digits and hyphens");
            string moduleText = Str(root, "module", "module", p);
            EducationModule? module = null;
            if (moduleText.Length > 0)
            {
                if (Modules.TryParse(moduleText, out var m) && m.Id == moduleText) module = m;
                else p.Add($"module must be {Modules.IdList}");
            }
            int order = Int(root, "order", "order", 1, 99, p);
            string title = Str(root, "title", "title", p);
            int minutes = Int(root, "minutes", "minutes", 1, 60, p);
            string summary = Str(root, "summary", "summary", p);

            var sections = new List<LessonSection>();
            foreach (var (item, at) in Items(root, "sections", 3, 6, p))
            {
                Known(item, at, p, "heading", "text");
                sections.Add(new LessonSection(Str(item, "heading", at + ".heading", p), Str(item, "text", at + ".text", p)));
            }

            var keyPoints = new List<string>();
            foreach (var (item, at) in Items(root, "keyPoints", 3, 5, p))
            {
                if (item.ValueKind == JsonValueKind.String && (item.GetString() ?? "").Trim().Length > 0) keyPoints.Add(item.GetString()!.Trim());
                else p.Add($"{at} must be a non-empty string");
            }

            var check = new List<LessonQuestion>();
            foreach (var (item, at) in Items(root, "check", QuestionsPerLesson, QuestionsPerLesson, p))
            {
                Known(item, at, p, "question", "options", "answer", "why");
                string q = Str(item, "question", at + ".question", p);
                var options = new List<string>();
                foreach (var (o, oat) in Items(item, "options", 3, 4, p, at + "."))
                {
                    if (o.ValueKind == JsonValueKind.String && (o.GetString() ?? "").Trim().Length > 0) options.Add(o.GetString()!.Trim());
                    else p.Add($"{oat} must be a non-empty string");
                }
                if (options.Count != options.Distinct(StringComparer.OrdinalIgnoreCase).Count()) p.Add($"{at}.options has two options that are the same");
                int answer = Int(item, "answer", at + ".answer", 0, 99, p);
                if (options.Count >= 3 && answer >= options.Count) p.Add($"{at}.answer is {answer} but there are {options.Count} options (the first is 0)");
                check.Add(new LessonQuestion(q, options, answer, Str(item, "why", at + ".why", p)));
            }

            var tryIncidents = new List<int>();
            foreach (var (item, at) in Items(root, "tryIncidents", 0, 10, p))
            {
                if (item.ValueKind == JsonValueKind.Number && item.TryGetInt32(out int n) && n >= 1 && n <= 99)
                {
                    if (tryIncidents.Contains(n)) p.Add($"{at} repeats incident {n}");
                    // An incident that is not installed (an antivirus may have removed its file) only drops its "Try it" link: the lesson still loads.
                    else if (incidents is not null && !incidents.Any(i => i.Number == n)) { }
                    else tryIncidents.Add(n);
                }
                else p.Add($"{at} must be an incident number from 1 to 99");
            }

            var terms = new List<LessonTerm>();
            if (root.TryGetProperty("terms", out _))
            {
                foreach (var (item, at) in Items(root, "terms", 0, 12, p))
                {
                    Known(item, at, p, "term", "meaning");
                    terms.Add(new LessonTerm(Str(item, "term", at + ".term", p), Str(item, "meaning", at + ".meaning", p)));
                }
            }

            if (p.Count > 0 || module is null) return null;
            return new Lesson(id, module, order, title, minutes, summary, sections, keyPoints, check, tryIncidents, terms, path);
        }
    }

    // ------------------------------------------------------------------ finding

    /// <summary>One module's lessons, in their order.</summary>
    public static IReadOnlyList<Lesson> In(EducationModule module, IReadOnlyList<Lesson> lessons)
        => lessons.Where(l => l.Module.Level == module.Level).OrderBy(l => l.Order).ToList();

    /// <summary>The lesson with this id (case-insensitive), or null.</summary>
    public static Lesson? Find(IReadOnlyList<Lesson> lessons, string? id)
    {
        string k = (id ?? "").Trim();
        return k.Length == 0 ? null : lessons.FirstOrDefault(l => string.Equals(l.Id, k, StringComparison.OrdinalIgnoreCase));
    }

    // ------------------------------------------------------------------ grading

    /// <summary>
    /// Grades the answers to a lesson's check questions: per question right or wrong, the lesson's explanation, and
    /// whether the lesson is passed (<see cref="PassMark"/> of <see cref="QuestionsPerLesson"/> right).
    /// </summary>
    /// <param name="answers">One entry per question, in order: the 0-based option chosen, or null for a question left unanswered.
    /// An option that does not exist counts as wrong, never as an error.</param>
    /// <exception cref="ArgumentException">There is not exactly one entry per question.</exception>
    public static LessonResult Grade(Lesson lesson, IReadOnlyList<int?> answers)
    {
        ArgumentNullException.ThrowIfNull(lesson);
        ArgumentNullException.ThrowIfNull(answers);
        if (answers.Count != lesson.Check.Count)
            throw new ArgumentException($"the lesson has {lesson.Check.Count} questions but {answers.Count} answers were given", nameof(answers));
        var graded = new List<LessonAnswerResult>();
        for (int i = 0; i < lesson.Check.Count; i++)
        {
            var q = lesson.Check[i];
            int? chosen = answers[i] is { } c && c >= 0 && c < q.Options.Count ? c : null;
            graded.Add(new LessonAnswerResult(i, chosen, q.Answer, chosen == q.Answer, q.Why));
        }
        int right = graded.Count(a => a.IsRight);
        return new LessonResult(lesson.Id, graded, right, graded.Count, right >= PassMark);
    }

    /// <summary><see cref="Grade(Lesson, IReadOnlyList{int?})"/> for whole numbers; a negative number means unanswered.</summary>
    public static LessonResult Grade(Lesson lesson, IReadOnlyList<int> answers)
        => Grade(lesson, answers.Select(a => a < 0 ? (int?)null : a).ToList());

    /// <summary>
    /// Reads the <c>--answers</c> text: the number of the chosen option for each question, separated by commas, counted from 0
    /// as the lesson prints them ("1,0,2"). Returns the list, or null with the reason in <paramref name="error"/>.
    /// </summary>
    public static IReadOnlyList<int>? ParseAnswers(Lesson lesson, string text, out string error)
    {
        var parts = (text ?? "").Split(',', StringSplitOptions.TrimEntries);
        if (parts.Length != lesson.Check.Count)
        {
            error = $"This lesson has {lesson.Check.Count} questions: give {lesson.Check.Count} numbers separated by commas, for example {string.Join(",", Enumerable.Repeat("0", lesson.Check.Count))}.";
            return null;
        }
        var list = new List<int>();
        for (int i = 0; i < parts.Length; i++)
        {
            int options = lesson.Check[i].Options.Count;
            if (!int.TryParse(parts[i], NumberStyles.None, CultureInfo.InvariantCulture, out int n) || n >= options)
            {
                error = $"Answer {i + 1} must be a number from 0 to {options - 1} (the number printed before the option you choose), not '{parts[i]}'.";
                return null;
            }
            list.Add(n);
        }
        error = "";
        return list;
    }

    // ------------------------------------------------------------------ reading

    private static void Known(JsonElement e, string where, List<string> p, params string[] names)
    {
        if (e.ValueKind != JsonValueKind.Object)
        {
            p.Add($"{where} must be an object");
            return;
        }
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var prop in e.EnumerateObject())
        {
            if (!names.Contains(prop.Name, StringComparer.Ordinal)) p.Add($"{(where == "lesson" ? "" : where + ".")}{prop.Name} is not a field a lesson knows");
            if (!seen.Add(prop.Name)) p.Add($"{(where == "lesson" ? "" : where + ".")}{prop.Name} is written twice");
        }
    }

    private static string Str(JsonElement e, string name, string where, List<string> p)
    {
        if (e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String)
        {
            string s = (v.GetString() ?? "").Trim();
            if (s.Length > 0) return s;
            p.Add($"{where} is empty");
            return "";
        }
        p.Add($"{where} must be a non-empty string");
        return "";
    }

    private static int Int(JsonElement e, string name, string where, int min, int max, List<string> p)
    {
        if (e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.Number && v.TryGetInt32(out int n) && n >= min && n <= max) return n;
        p.Add($"{where} must be a whole number from {min} to {max}");
        return min;
    }

    /// <summary>The entries of an array field, each with its path for messages; a wrong shape or count is a problem.</summary>
    private static List<(JsonElement Item, string At)> Items(JsonElement e, string name, int min, int max, List<string> p, string prefix = "")
    {
        var list = new List<(JsonElement, string)>();
        if (e.ValueKind != JsonValueKind.Object || !e.TryGetProperty(name, out var arr) || arr.ValueKind != JsonValueKind.Array)
        {
            p.Add($"{prefix}{name} must be an array");
            return list;
        }
        int n = 0;
        foreach (var item in arr.EnumerateArray()) list.Add((item, $"{prefix}{name}[{n++}]"));
        if (n < min || n > max)
            p.Add($"{prefix}{name} holds {n} entries; it needs {(min == max ? min.ToString(CultureInfo.InvariantCulture) : $"{min} to {max}")}");
        return list;
    }
}
