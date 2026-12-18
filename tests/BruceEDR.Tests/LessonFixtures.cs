using BruceEDR.Education;

namespace BruceEDR.Tests;

/// <summary>Two small sample lessons for the tests. The real lessons live in Education/lessons and are not used here.</summary>
internal static class LessonFixtures
{
    public const string BeginnerId = "t-reading-an-alert";
    public const string IntermediateId = "t-spotting-a-proxy";

    public static string Beginner(string id = BeginnerId, int order = 1, string module = "beginner", string tryIncidents = "[1, 2]") => $$"""
        {
          "id": "{{id}}",
          "module": "{{module}}",
          "order": {{order}},
          "title": "Reading an alert",
          "minutes": 6,
          "summary": "You can say what an alert tells you and what it does not.",
          "sections": [
            { "heading": "What an alert is", "text": "An alert is a question, not an answer.\n\nSomeone has to look." },
            { "heading": "What to read first", "text": "Read who started the program." },
            { "heading": "What to do next", "text": "Decide, then act." }
          ],
          "keyPoints": ["An alert is a question.", "Read the parent first.", "Decide before you act."],
          "check": [
            { "question": "What is an alert?", "options": ["A verdict", "A question to answer", "A virus"], "answer": 1, "why": "It asks for a decision; it is not proof." },
            { "question": "What do you read first?", "options": ["The parent program", "The colour", "The clock", "The title"], "answer": 0, "why": "The parent tells you how it started." },
            { "question": "When do you act?", "options": ["Before looking", "After deciding", "Never"], "answer": 1, "why": "Act on a decision, not a guess." }
          ],
          "tryIncidents": {{tryIncidents}},
          "terms": [ { "term": "Alert", "meaning": "A message that something may be wrong." } ]
        }
        """;

    public static string Intermediate(string id = IntermediateId, int order = 1) => $$"""
        {
          "id": "{{id}}",
          "module": "intermediate",
          "order": {{order}},
          "title": "Spotting a proxy",
          "minutes": 7,
          "summary": "You can tell a signed Windows tool being misused from the tool doing its job.",
          "sections": [
            { "heading": "Signed is not safe", "text": "Windows ships tools attackers borrow." },
            { "heading": "Read the command line", "text": "The arguments are the evidence." },
            { "heading": "Find the parent", "text": "Kill the parent, not the tool." }
          ],
          "keyPoints": ["Signed is not safe.", "The command line is the evidence.", "Target the parent."],
          "check": [
            { "question": "Is a signed tool safe?", "options": ["Always", "Not by itself", "Only on Tuesdays"], "answer": 1, "why": "Attackers borrow signed tools." },
            { "question": "What is the evidence?", "options": ["The icon", "The command line", "The size"], "answer": 1, "why": "Arguments show intent." },
            { "question": "What do you contain?", "options": ["The parent", "The tool", "Nothing"], "answer": 0, "why": "The parent keeps starting the tool." }
          ],
          "tryIncidents": [3],
          "terms": []
        }
        """;

    /// <summary>Writes the lessons into a folder as <c>&lt;module&gt;/NN-slug.json</c>, as the shipped layout has them.</summary>
    public static string Folder(string root, params (string Module, string File, string Json)[] files)
    {
        Directory.CreateDirectory(root);
        foreach (var (module, file, json) in files)
        {
            string dir = Path.Combine(root, module);
            Directory.CreateDirectory(dir);
            File.WriteAllText(Path.Combine(dir, file), json);
        }
        return root;
    }

    /// <summary>The shipped incidents, which the lessons' <c>tryIncidents</c> are checked against.</summary>
    public static IReadOnlyList<ExerciseIncident> Incidents()
        => ExerciseCatalog.LoadDirectory(TeachingFixtures.RepoFile("Replay", "scenarios", "education"), out _);
}
