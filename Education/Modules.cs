namespace BruceEDR.Education;

/// <summary>
/// One of the four learning modules. A module is a difficulty: an incident belongs to the module named by its
/// <see cref="IncidentInfo.Difficulty"/>, and a lesson names its module in its file.
/// </summary>
/// <param name="Level">The difficulty this module is.</param>
/// <param name="Id">The lower-case word used in files and on the command line: beginner, intermediate, advanced, mastery.</param>
/// <param name="Name">The name shown to the learner: Beginner, Intermediate, Advanced, Mastery.</param>
/// <param name="Audience">One sentence: who the module is for.</param>
public sealed record EducationModule(Difficulty Level, string Id, string Name, string Audience)
{
    /// <summary>The name a module exercise goes by in its report and on its certificate, for example "BruceEDR Beginner module".</summary>
    public string SetName => $"BruceEDR {Name} module";
}

/// <summary>The four modules, in the order a learner meets them, and the helpers that list a module's incidents.</summary>
public static class Modules
{
    /// <summary>Beginner, Intermediate, Advanced, Mastery, in that order.</summary>
    public static readonly IReadOnlyList<EducationModule> All = new[]
    {
        new EducationModule(Difficulty.Beginner, "beginner", "Beginner",
            "For someone who has never worked in a security operations center and wants to learn to read an alert and decide what to do."),
        new EducationModule(Difficulty.Intermediate, "intermediate", "Intermediate",
            "For someone who can read an alert and wants to recognise how real attackers hide in tools Windows already has."),
        new EducationModule(Difficulty.Advanced, "advanced", "Advanced",
            "For someone who is comfortable with the basics and wants to follow an attacker who is already moving through the network."),
        new EducationModule(Difficulty.Mastery, "mastery", "Mastery",
            "For someone who has finished the earlier modules and wants to run a whole incident, noise and false alarms included."),
    };

    /// <summary>The module of a difficulty.</summary>
    public static EducationModule Of(Difficulty level) => All.First(m => m.Level == level);

    /// <summary>
    /// A module by its id or its display name, case-insensitively. Numbers, empty text and unknown names give false.
    /// </summary>
    public static bool TryParse(string? text, out EducationModule module)
    {
        string t = (text ?? "").Trim();
        module = All[0];
        if (t.Length == 0) return false;
        var found = All.FirstOrDefault(m => string.Equals(m.Id, t, StringComparison.OrdinalIgnoreCase) ||
                                            string.Equals(m.Name, t, StringComparison.OrdinalIgnoreCase));
        if (found is null) return false;
        module = found;
        return true;
    }

    /// <summary>The module ids joined for a message: "beginner, intermediate, advanced or mastery".</summary>
    public static string IdList => string.Join(", ", All.Take(All.Count - 1).Select(m => m.Id)) + " or " + All[^1].Id;

    /// <summary>The incidents of a module from a loaded catalog, in their stated order (the incident number).</summary>
    public static IReadOnlyList<ExerciseIncident> IncidentsOf(EducationModule module, IReadOnlyList<ExerciseIncident> catalog)
        => catalog.Where(i => i.Info.Difficulty == module.Level).OrderBy(i => i.Number).ToList();

    /// <summary>The incident numbers of a module, in order.</summary>
    public static IReadOnlyList<int> NumbersOf(EducationModule module, IReadOnlyList<ExerciseIncident> catalog)
        => IncidentsOf(module, catalog).Select(i => i.Number).ToList();
}
