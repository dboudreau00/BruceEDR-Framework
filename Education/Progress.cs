using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace BruceEDR.Education;

/// <summary>What the progress file keeps about one lesson.</summary>
/// <param name="LessonId">The lesson's id.</param>
/// <param name="Answers">The answers last given, 0-based, -1 for a question left unanswered. Empty when the lesson was only read.</param>
/// <param name="Right">How many of them were right the last time (0 when only read).</param>
/// <param name="BestRight">The most questions ever right.</param>
/// <param name="Passed">True once the lesson has been passed. It stays true: a worse try later does not take a pass away.</param>
/// <param name="At">When the lesson was last read or answered (UTC).</param>
public sealed record LessonRecord(string LessonId, IReadOnlyList<int> Answers, int Right, int BestRight, bool Passed, DateTime At);

/// <summary>The best result of one incident: the percent and letter of the grade, and when it was earned (UTC).</summary>
public sealed record IncidentRecord(int Number, int Percent, string Grade, DateTime At);

/// <summary>The best result of a whole module exercise. A finished module exercise is what earns the module certificate.</summary>
public sealed record ModuleRecord(string ModuleId, int Percent, string Grade, DateTime At);

/// <summary>The best result of one rule-writing challenge (Mastery): its percent, whether it passed, and when (UTC).</summary>
public sealed record ChallengeRecord(string ChallengeId, int Percent, bool Passed, DateTime At);

/// <summary>Where a lesson stands for the learner.</summary>
public enum LessonState { NotStarted, Read, Passed }

/// <summary>Where a module stands for the learner.</summary>
public enum ModuleState
{
    /// <summary>Nothing in the module has been done.</summary>
    NotStarted,
    /// <summary>Something is done and something is left.</summary>
    InProgress,
    /// <summary>Every lesson is passed and every incident has a result.</summary>
    Completed
}

/// <summary>One lesson of a module, with where the learner stands on it.</summary>
public sealed record ModuleLesson(Lesson Lesson, LessonState State, int? LastRight, int? BestRight);

/// <summary>One incident of a module, with the learner's best result on it (null when never played).</summary>
public sealed record ModuleIncident(ExerciseIncident Incident, IncidentRecord? Best)
{
    public bool Done => Best is not null;
}

/// <summary>Everything the Learn page shows about one module.</summary>
public sealed record ModuleStatus(
    EducationModule Module,
    ModuleState State,
    IReadOnlyList<ModuleLesson> Lessons,
    IReadOnlyList<ModuleIncident> Incidents,
    ModuleRecord? Result)
{
    public int LessonsTotal => Lessons.Count;
    public int LessonsPassed => Lessons.Count(l => l.State == LessonState.Passed);
    public int IncidentsTotal => Incidents.Count;
    public int IncidentsDone => Incidents.Count(i => i.Done);
    /// <summary>The module exercise has been played to its end, which earns the module certificate.</summary>
    public bool CertificateIssued => Result is not null;
    /// <summary>The best grade letter over the module's incidents, or null when none was played.</summary>
    public string? BestIncidentGrade => Incidents.Where(i => i.Best is not null).OrderByDescending(i => i.Best!.Percent).FirstOrDefault()?.Best!.Grade;
}

/// <summary>What <see cref="EducationProgress.WhatNext"/> suggests.</summary>
public enum NextKind { Lesson, Incident, ModuleExercise, AllDone, Nothing }

/// <summary>One suggestion for the learner: what to do next, in plain words, and what it points at.</summary>
public sealed record NextStep(NextKind Kind, EducationModule? Module, string? LessonId, int? IncidentNumber, string Text);

/// <summary>
/// A snapshot of the progress file. Immutable: ask <see cref="ProgressStore.Load"/> again after something is recorded.
/// </summary>
public sealed class EducationProgress
{
    public static readonly EducationProgress Empty = new(new Dictionary<string, LessonRecord>(), new Dictionary<int, IncidentRecord>(), new Dictionary<string, ModuleRecord>());

    internal EducationProgress(IReadOnlyDictionary<string, LessonRecord> lessons, IReadOnlyDictionary<int, IncidentRecord> incidents, IReadOnlyDictionary<string, ModuleRecord> modules,
        IReadOnlyDictionary<string, ChallengeRecord>? challenges = null)
    {
        Lessons = lessons;
        Incidents = incidents;
        Modules = modules;
        Challenges = challenges ?? new Dictionary<string, ChallengeRecord>();
    }

    /// <summary>By lesson id.</summary>
    public IReadOnlyDictionary<string, LessonRecord> Lessons { get; }
    /// <summary>By incident number.</summary>
    public IReadOnlyDictionary<int, IncidentRecord> Incidents { get; }
    /// <summary>By module id (beginner, intermediate, advanced, mastery).</summary>
    public IReadOnlyDictionary<string, ModuleRecord> Modules { get; }

    /// <summary>By rule-writing challenge id (rc-01 and so on): the best result of each.</summary>
    public IReadOnlyDictionary<string, ChallengeRecord> Challenges { get; }

    public bool IsEmpty => Lessons.Count == 0 && Incidents.Count == 0 && Modules.Count == 0 && Challenges.Count == 0;

    /// <summary>How many of the installed rule challenges are passed.</summary>
    public int ChallengesPassed(IEnumerable<string> installedIds) => installedIds.Count(id => Challenges.TryGetValue(id, out var r) && r.Passed);

    /// <summary>
    /// Where the learner stands on <paramref name="module"/>, given the lessons and incidents that are installed.
    /// Progress for a lesson or an incident that is no longer installed is kept in the file but not counted.
    /// </summary>
    public ModuleStatus Status(EducationModule module, IReadOnlyList<Lesson> lessons, IReadOnlyList<ExerciseIncident> incidents)
    {
        var ls = LessonCatalog.In(module, lessons).Select(l =>
        {
            Lessons.TryGetValue(l.Id, out var r);
            var state = r is null ? LessonState.NotStarted : r.Passed ? LessonState.Passed : LessonState.Read;
            return new ModuleLesson(l, state, r is { Answers.Count: > 0 } ? r.Right : null, r is { Answers.Count: > 0 } ? r.BestRight : null);
        }).ToList();
        var inc = Education.Modules.IncidentsOf(module, incidents).Select(i => new ModuleIncident(i, Incidents.GetValueOrDefault(i.Number))).ToList();
        Modules.TryGetValue(module.Id, out var result);
        bool any = ls.Any(l => l.State != LessonState.NotStarted) || inc.Any(i => i.Done) || result is not null;
        bool complete = (ls.Count > 0 || inc.Count > 0) && ls.All(l => l.State == LessonState.Passed) && inc.All(i => i.Done);
        return new ModuleStatus(module, complete ? ModuleState.Completed : any ? ModuleState.InProgress : ModuleState.NotStarted, ls, inc, result);
    }

    /// <summary>The status of all four modules, in order.</summary>
    public IReadOnlyList<ModuleStatus> Statuses(IReadOnlyList<Lesson> lessons, IReadOnlyList<ExerciseIncident> incidents)
        => Education.Modules.All.Select(m => Status(m, lessons, incidents)).ToList();

    /// <summary>
    /// The one thing to do next: walking the modules in order, the first lesson not passed, then the first incident
    /// not played, then the module exercise if it has not been finished. Modules are all open; this only recommends an order.
    /// </summary>
    public NextStep WhatNext(IReadOnlyList<Lesson> lessons, IReadOnlyList<ExerciseIncident> incidents)
    {
        bool anything = false;
        foreach (var s in Statuses(lessons, incidents))
        {
            if (s.LessonsTotal == 0 && s.IncidentsTotal == 0) continue;
            anything = true;
            if (s.Lessons.FirstOrDefault(l => l.State != LessonState.Passed) is { } lesson)
                return new NextStep(NextKind.Lesson, s.Module, lesson.Lesson.Id, null,
                    $"Read the lesson \"{lesson.Lesson.Title}\" in the {s.Module.Name} module" + (lesson.State == LessonState.Read ? " and pass its questions." : "."));
            if (s.Incidents.FirstOrDefault(i => !i.Done) is { } incident)
                return new NextStep(NextKind.Incident, s.Module, null, incident.Incident.Number,
                    $"Play incident {incident.Incident.Number} in the {s.Module.Name} module.");
            if (s.IncidentsTotal > 0 && !s.CertificateIssued)
                return new NextStep(NextKind.ModuleExercise, s.Module, null, null,
                    $"Play the whole {s.Module.Name} module as one exercise to earn its certificate.");
        }
        return anything
            ? new NextStep(NextKind.AllDone, null, null, null, "You have finished every module. Play an incident again to beat your best grade.")
            : new NextStep(NextKind.Nothing, null, null, null, "No lessons or incidents are installed, so there is nothing to do yet.");
    }
}

/// <summary>
/// The learner's progress, kept in <c>education-progress.json</c> in the app's local data folder: lessons read and passed with
/// the answers last given, the best result of each incident, and the module exercises finished.
/// </summary>
/// <remarks>
/// <para>The file holds no name, account, host name or path; only ids, numbers, grades and UTC times. It is data: it is read
/// with a JSON reader and every field is checked, nothing in it is ever executed, opened or followed.</para>
/// <para>It is written whole and atomically (a temporary file in the same folder, then a move over the old one), so a crash
/// leaves the old file or the new one, never half of one. A file that cannot be read as version 1 (corrupt, or a different
/// version) is kept aside under another name, and the progress starts empty: nothing is lost silently, and a learner is
/// never blocked by a bad file. Every recording reads the file again first, so the app and the command line can both write.</para>
/// <para>No method here throws for a file problem: a recording returns false and <see cref="LastError"/> says why.</para>
/// </remarks>
public sealed class ProgressStore : IChallengeProgress
{
    /// <summary>The file's name.</summary>
    public const string FileName = "education-progress.json";

    /// <summary>The only file version this build reads and writes.</summary>
    public const int FileVersion = 1;

    private const int MaxFileBytes = 1024 * 1024;
    private static readonly object Gate = new();
    private static readonly Regex GradeShape = new("^[A-F]$", RegexOptions.CultureInvariant);

    private readonly Func<DateTime> _utcNow;
    private readonly Action<string> _log;

    /// <summary>
    /// The folder the desktop app keeps its own files in: <c>%LOCALAPPDATA%\BruceEDR</c>. The one place the path is decided;
    /// the app's <c>AppPaths.DataRoot</c> is the same folder, and tests pass a temporary folder to the constructor instead.
    /// </summary>
    public static string DefaultFolder() => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "BruceEDR");

    /// <summary>The store in <see cref="DefaultFolder"/>.</summary>
    public static ProgressStore OpenDefault(Action<string>? log = null) => new(DefaultFolder(), null, log);

    /// <param name="folder">Where <see cref="FileName"/> lives; created when the first result is recorded.</param>
    /// <param name="utcNow">The clock; the system clock when null.</param>
    /// <param name="log">Told, in plain words, when a file is set aside or cannot be written (the app log); nothing when null.</param>
    public ProgressStore(string folder, Func<DateTime>? utcNow = null, Action<string>? log = null)
    {
        if (string.IsNullOrWhiteSpace(folder)) throw new ArgumentException("a folder is needed", nameof(folder));
        Folder = folder;
        _utcNow = utcNow ?? (() => DateTime.UtcNow);
        _log = log ?? (_ => { });
    }

    public string Folder { get; }
    public string FilePath => Path.Combine(Folder, FileName);

    /// <summary>Why the last recording or reset failed; empty after one that worked.</summary>
    public string LastError { get; private set; } = "";

    // ------------------------------------------------------------------ reading

    /// <summary>The progress as it stands on disk. Never throws: a missing, unreadable or unusable file reads as empty.</summary>
    public EducationProgress Load()
    {
        lock (Gate) return Read(out _);
    }

    // ------------------------------------------------------------------ recording

    /// <summary>Marks a lesson as read (opened). Does not change a lesson that has answers or a pass.</summary>
    public bool RecordLessonRead(string lessonId)
    {
        if (!LessonCatalog.IsValidId(lessonId)) return Fail($"'{lessonId}' is not a lesson id");
        return Update(p =>
        {
            if (p.Lessons.ContainsKey(lessonId)) return false;   // nothing to say: it is already read, tried or passed
            p.Lessons[lessonId] = new LessonRecord(lessonId, Array.Empty<int>(), 0, 0, false, Now());
            return true;
        });
    }

    /// <summary>Records the answers to a lesson's check questions as graded by <see cref="LessonCatalog.Grade(Lesson, IReadOnlyList{int?})"/>.</summary>
    public bool RecordLesson(LessonResult result)
    {
        ArgumentNullException.ThrowIfNull(result);
        if (!LessonCatalog.IsValidId(result.LessonId)) return Fail($"'{result.LessonId}' is not a lesson id");
        return Update(p =>
        {
            p.Lessons.TryGetValue(result.LessonId, out var old);
            p.Lessons[result.LessonId] = new LessonRecord(result.LessonId, result.Given, result.Right,
                Math.Max(old?.BestRight ?? 0, result.Right), (old?.Passed ?? false) || result.Passed, Now());
            return true;
        });
    }

    /// <summary>Records an incident's result; it replaces the stored one only when the percent is higher (the best is kept).</summary>
    public bool RecordIncident(int number, int percent, string grade)
    {
        if (number < 1 || number > 99) return Fail($"incident {number} is not a number from 1 to 99");
        if (percent < 0 || percent > 100) return Fail($"{percent}% is not a percent");
        if (!GradeShape.IsMatch(grade ?? "")) return Fail($"'{grade}' is not a grade letter from A to F");
        return Update(p =>
        {
            if (p.Incidents.TryGetValue(number, out var old) && old.Percent >= percent) return false;
            p.Incidents[number] = new IncidentRecord(number, percent, grade!, Now());
            return true;
        });
    }

    /// <summary>Records a graded rule challenge attempt. The best percent is kept, and a pass is never taken back.</summary>
    public bool RecordChallenge(ChallengeResult result)
    {
        ArgumentNullException.ThrowIfNull(result);
        if (!System.Text.RegularExpressions.Regex.IsMatch(result.Id ?? "", "^rc-[0-9]{2}$")) return Fail($"'{result.Id}' is not a challenge id");
        if (result.Percent < 0 || result.Percent > 100) return Fail($"{result.Percent}% is not a percent");
        return Update(p =>
        {
            p.Challenges.TryGetValue(result.Id!, out var old);
            bool passed = (old?.Passed ?? false) || result.Passed;
            if (old is not null && old.Percent >= result.Percent && old.Passed == passed) return false;
            p.Challenges[result.Id!] = new ChallengeRecord(result.Id!, Math.Max(old?.Percent ?? 0, result.Percent), passed, Now());
            return true;
        });
    }

    /// <inheritdoc cref="RecordChallenge"/>
    void IChallengeProgress.Record(ChallengeResult result) => RecordChallenge(result);

    /// <summary>Records a finished module exercise (which earns the module certificate); the best percent is kept.</summary>
    public bool RecordModuleRun(EducationModule module, int percent, string grade)
    {
        ArgumentNullException.ThrowIfNull(module);
        if (percent < 0 || percent > 100) return Fail($"{percent}% is not a percent");
        if (!GradeShape.IsMatch(grade ?? "")) return Fail($"'{grade}' is not a grade letter from A to F");
        return Update(p =>
        {
            if (p.Modules.TryGetValue(module.Id, out var old) && old.Percent >= percent) return false;
            p.Modules[module.Id] = new ModuleRecord(module.Id, percent, grade!, Now());
            return true;
        });
    }

    /// <summary>
    /// Records a finished exercise: each incident in it with the grade that incident alone earns, and, when
    /// <paramref name="module"/> is given and the exercise was the whole module, the module result.
    /// </summary>
    public bool RecordReport(ExerciseReport report, EducationModule? module)
    {
        ArgumentNullException.ThrowIfNull(report);
        bool ok = true;
        foreach (var i in report.Incidents)
        {
            var g = GradeRubric.Score(new[] { i });
            ok &= RecordIncident(i.Number, g.Percent, g.Letter);
        }
        if (module is not null && report.FullSet) ok &= RecordModuleRun(module, report.Grade.Percent, report.Grade.Letter);
        return ok;
    }

    /// <summary>Forgets everything: deletes the progress file. True when no file is left.</summary>
    public bool Reset()
    {
        lock (Gate)
        {
            LastError = "";
            try
            {
                if (File.Exists(FilePath)) File.Delete(FilePath);
                return true;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                return Fail($"the progress file could not be deleted: {ex.Message}");
            }
        }
    }

    // ------------------------------------------------------------------ the file

    private sealed class Working
    {
        public Dictionary<string, LessonRecord> Lessons { get; } = new(StringComparer.Ordinal);
        public Dictionary<int, IncidentRecord> Incidents { get; } = new();
        public Dictionary<string, ModuleRecord> Modules { get; } = new(StringComparer.Ordinal);
        public Dictionary<string, ChallengeRecord> Challenges { get; } = new(StringComparer.Ordinal);
    }

    private DateTime Now()
    {
        var t = _utcNow().ToUniversalTime();
        return new DateTime(t.Year, t.Month, t.Day, t.Hour, t.Minute, t.Second, DateTimeKind.Utc);
    }

    private bool Fail(string why)
    {
        LastError = why;
        _log("Education progress: " + why);
        return false;
    }

    /// <summary>Reads, changes and writes under the process-wide lock. <paramref name="change"/> returns false when nothing needs saving.</summary>
    private bool Update(Func<Working, bool> change)
    {
        lock (Gate)
        {
            LastError = "";
            var current = Read(out bool readable);
            if (!readable) return Fail("the progress file could not be read just now, so nothing was saved over it");
            var w = new Working();
            foreach (var l in current.Lessons.Values) w.Lessons[l.LessonId] = l;
            foreach (var i in current.Incidents.Values) w.Incidents[i.Number] = i;
            foreach (var m in current.Modules.Values) w.Modules[m.ModuleId] = m;
            foreach (var c in current.Challenges.Values) w.Challenges[c.ChallengeId] = c;
            if (!change(w)) return true;
            return Write(w);
        }
    }

    private EducationProgress Read(out bool readable)
    {
        readable = true;
        string path = FilePath;
        byte[] bytes;
        try
        {
            if (!File.Exists(path)) return EducationProgress.Empty;
            if (new FileInfo(path).Length > MaxFileBytes) return SetAside(path, "it is larger than 1 MB");
            bytes = File.ReadAllBytes(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            readable = false;
            LastError = ex.Message;
            return EducationProgress.Empty;
        }
        var parsed = Parse(bytes, out string problem);
        return parsed ?? SetAside(path, problem);
    }

    private EducationProgress SetAside(string path, string why)
    {
        string aside = Path.Combine(Folder, $"education-progress.unreadable-{_utcNow().ToUniversalTime():yyyyMMdd-HHmmss}-{Guid.NewGuid().ToString("N")[..6]}.json");
        try
        {
            File.Move(path, aside);
            _log($"Education progress: {FileName} could not be used ({why}). It was kept as {Path.GetFileName(aside)} and your progress starts empty.");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            _log($"Education progress: {FileName} could not be used ({why}) and could not be moved aside ({ex.Message}); your progress starts empty and the file is left as it is.");
        }
        return EducationProgress.Empty;
    }

    /// <summary>Reads version 1, or null with the reason. Every field is checked; anything else is a problem, not a guess.</summary>
    internal static EducationProgress? Parse(byte[] bytes, out string problem)
    {
        problem = "";
        try
        {
            using var doc = JsonDocument.Parse(bytes, new JsonDocumentOptions { CommentHandling = JsonCommentHandling.Disallow, AllowTrailingCommas = false });
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object) { problem = "it is not a JSON object"; return null; }
            if (!root.TryGetProperty("version", out var v) || v.ValueKind != JsonValueKind.Number || !v.TryGetInt32(out int version)) { problem = "it has no version number"; return null; }
            if (version != FileVersion) { problem = $"it is version {version} and this program reads version {FileVersion}"; return null; }

            var lessons = new Dictionary<string, LessonRecord>(StringComparer.Ordinal);
            foreach (var e in ListOf(root, "lessons", ref problem))
            {
                string id = Str(e, "id");
                var answers = new List<int>();
                bool answersOk = e.TryGetProperty("answers", out var a) && a.ValueKind == JsonValueKind.Array && a.GetArrayLength() <= 10;
                if (answersOk)
                    foreach (var x in a.EnumerateArray())
                    {
                        if (x.ValueKind == JsonValueKind.Number && x.TryGetInt32(out int n) && n >= -1 && n <= 9) answers.Add(n);
                        else answersOk = false;
                    }
                if (!LessonCatalog.IsValidId(id) || !answersOk || !Int(e, "right", 0, 10, out int right) || !Int(e, "best", 0, 10, out int best) ||
                    !Bool(e, "passed", out bool passed) || !Time(e, out var at) || best < right || lessons.ContainsKey(id))
                {
                    problem = $"a lesson entry ('{id}') is not valid";
                    return null;
                }
                lessons[id] = new LessonRecord(id, answers, right, best, passed, at);
            }

            var incidents = new Dictionary<int, IncidentRecord>();
            foreach (var e in ListOf(root, "incidents", ref problem))
            {
                string grade = Str(e, "grade");
                if (!Int(e, "number", 1, 99, out int number) || !Int(e, "percent", 0, 100, out int percent) || !GradeShape.IsMatch(grade) || !Time(e, out var at) || incidents.ContainsKey(number))
                {
                    problem = "an incident entry is not valid";
                    return null;
                }
                incidents[number] = new IncidentRecord(number, percent, grade, at);
            }

            var modules = new Dictionary<string, ModuleRecord>(StringComparer.Ordinal);
            foreach (var e in ListOf(root, "modules", ref problem))
            {
                string id = Str(e, "module"), grade = Str(e, "grade");
                if (!Education.Modules.All.Any(m => m.Id == id) || !Int(e, "percent", 0, 100, out int percent) || !GradeShape.IsMatch(grade) || !Time(e, out var at) || modules.ContainsKey(id))
                {
                    problem = "a module entry is not valid";
                    return null;
                }
                modules[id] = new ModuleRecord(id, percent, grade, at);
            }
            // Optional, so a file written before the rule challenges existed still reads.
            var challenges = new Dictionary<string, ChallengeRecord>(StringComparer.Ordinal);
            if (root.TryGetProperty("challenges", out _))
                foreach (var e in ListOf(root, "challenges", ref problem))
                {
                    string id = Str(e, "id");
                    if (!System.Text.RegularExpressions.Regex.IsMatch(id, "^rc-[0-9]{2}$") || !Int(e, "percent", 0, 100, out int percent) || !Bool(e, "passed", out bool passed) || !Time(e, out var at) || challenges.ContainsKey(id))
                    {
                        problem = "a challenge entry is not valid";
                        return null;
                    }
                    challenges[id] = new ChallengeRecord(id, percent, passed, at);
                }
            if (problem.Length > 0) return null;
            return new EducationProgress(lessons, incidents, modules, challenges);
        }
        // A damaged byte or half an emoji in a text value parses, and throws when the value is read.
        catch (Exception ex) when (ex is JsonException or InvalidOperationException)
        {
            problem = "it is not valid JSON (" + ex.Message + ")";
            return null;
        }
    }

    private static List<JsonElement> ListOf(JsonElement root, string name, ref string problem)
    {
        var list = new List<JsonElement>();
        if (!root.TryGetProperty(name, out var arr) || arr.ValueKind != JsonValueKind.Array)
        {
            problem = $"'{name}' is missing or is not a list";
            return list;
        }
        foreach (var e in arr.EnumerateArray())
        {
            if (e.ValueKind != JsonValueKind.Object) { problem = $"'{name}' holds something that is not an entry"; return new List<JsonElement>(); }
            list.Add(e);
        }
        return list;
    }

    private static string Str(JsonElement e, string name) => e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() ?? "" : "";

    private static bool Int(JsonElement e, string name, int min, int max, out int value)
    {
        value = 0;
        return e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.Number && v.TryGetInt32(out value) && value >= min && value <= max;
    }

    private static bool Bool(JsonElement e, string name, out bool value)
    {
        value = false;
        if (!e.TryGetProperty(name, out var v) || v.ValueKind is not (JsonValueKind.True or JsonValueKind.False)) return false;
        value = v.GetBoolean();
        return true;
    }

    private static bool Time(JsonElement e, out DateTime at)
    {
        at = default;
        return e.TryGetProperty("at", out var v) && v.ValueKind == JsonValueKind.String &&
               DateTime.TryParseExact(v.GetString(), "yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out at);
    }

    private bool Write(Working w)
    {
        string tmp = Path.Combine(Folder, FileName + "." + Guid.NewGuid().ToString("N")[..8] + ".tmp");
        try
        {
            Directory.CreateDirectory(Folder);
            using (var fs = new FileStream(tmp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                var bytes = Serialize(w);
                fs.Write(bytes, 0, bytes.Length);
                fs.Flush(flushToDisk: true);
            }
            File.Move(tmp, FilePath, overwrite: true);
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            try { if (File.Exists(tmp)) File.Delete(tmp); } catch { /* nothing more to do for a temporary file */ }
            return Fail($"the progress could not be saved: {ex.Message}");
        }
    }

    private static string Stamp(DateTime t) => t.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);

    private static byte[] Serialize(Working w)
    {
        using var ms = new MemoryStream();
        using (var j = new Utf8JsonWriter(ms, new JsonWriterOptions { Indented = true }))
        {
            j.WriteStartObject();
            j.WriteNumber("version", FileVersion);
            j.WriteStartArray("lessons");
            foreach (var l in w.Lessons.Values.OrderBy(x => x.LessonId, StringComparer.Ordinal))
            {
                j.WriteStartObject();
                j.WriteString("id", l.LessonId);
                j.WriteStartArray("answers");
                foreach (int a in l.Answers) j.WriteNumberValue(a);
                j.WriteEndArray();
                j.WriteNumber("right", l.Right);
                j.WriteNumber("best", l.BestRight);
                j.WriteBoolean("passed", l.Passed);
                j.WriteString("at", Stamp(l.At));
                j.WriteEndObject();
            }
            j.WriteEndArray();
            j.WriteStartArray("incidents");
            foreach (var i in w.Incidents.Values.OrderBy(x => x.Number))
            {
                j.WriteStartObject();
                j.WriteNumber("number", i.Number);
                j.WriteNumber("percent", i.Percent);
                j.WriteString("grade", i.Grade);
                j.WriteString("at", Stamp(i.At));
                j.WriteEndObject();
            }
            j.WriteEndArray();
            j.WriteStartArray("modules");
            foreach (var m in w.Modules.Values.OrderBy(x => x.ModuleId, StringComparer.Ordinal))
            {
                j.WriteStartObject();
                j.WriteString("module", m.ModuleId);
                j.WriteNumber("percent", m.Percent);
                j.WriteString("grade", m.Grade);
                j.WriteString("at", Stamp(m.At));
                j.WriteEndObject();
            }
            j.WriteEndArray();
            j.WriteStartArray("challenges");
            foreach (var c in w.Challenges.Values.OrderBy(x => x.ChallengeId, StringComparer.Ordinal))
            {
                j.WriteStartObject();
                j.WriteString("id", c.ChallengeId);
                j.WriteNumber("percent", c.Percent);
                j.WriteBoolean("passed", c.Passed);
                j.WriteString("at", Stamp(c.At));
                j.WriteEndObject();
            }
            j.WriteEndArray();
            j.WriteEndObject();
        }
        return ms.ToArray();
    }

    /// <summary>The progress as plain words, for the command line: modules, lessons, incidents, and what to do next.</summary>
    public static string Describe(EducationProgress progress, IReadOnlyList<Lesson> lessons, IReadOnlyList<ExerciseIncident> incidents)
    {
        var sb = new StringBuilder();
        foreach (var s in progress.Statuses(lessons, incidents))
        {
            sb.Append(s.Module.Name).Append(" module: ").Append(s.State switch
            {
                ModuleState.Completed => "finished",
                ModuleState.InProgress => "in progress",
                _ => "not started"
            }).Append('\n');
            sb.Append("  Lessons passed: ").Append(s.LessonsPassed).Append(" of ").Append(s.LessonsTotal).Append('\n');
            sb.Append("  Incidents played: ").Append(s.IncidentsDone).Append(" of ").Append(s.IncidentsTotal);
            if (s.BestIncidentGrade is { } g) sb.Append(" (best grade ").Append(g).Append(')');
            sb.Append('\n');
            sb.Append("  Module exercise: ").Append(s.Result is { } r ? $"played, best grade {r.Grade} ({r.Percent}%), certificate earned" : "not played").Append('\n');
            foreach (var l in s.Lessons)
                sb.Append("    lesson ").Append(l.Lesson.Id).Append(": ").Append(l.State switch
                {
                    LessonState.Passed => "passed",
                    LessonState.Read => l.LastRight is { } lr ? $"tried, {lr} of {l.Lesson.Check.Count} right last time" : "read",
                    _ => "not started"
                }).Append('\n');
            foreach (var i in s.Incidents)
                sb.Append("    incident ").Append(i.Incident.Number).Append(": ").Append(i.Best is { } b ? $"best grade {b.Grade} ({b.Percent}%)" : "not played").Append('\n');
        }
        if (progress.Challenges.Count > 0)
        {
            sb.Append("Rule-writing challenges (Mastery):\n");
            foreach (var c in progress.Challenges.Values.OrderBy(x => x.ChallengeId, StringComparer.Ordinal))
                sb.Append("    ").Append(c.ChallengeId).Append(": ").Append(c.Passed ? "passed" : "not passed yet").Append(", best ").Append(c.Percent).Append("%\n");
        }
        sb.Append("Next: ").Append(progress.WhatNext(lessons, incidents).Text).Append('\n');
        return sb.ToString();
    }
}
