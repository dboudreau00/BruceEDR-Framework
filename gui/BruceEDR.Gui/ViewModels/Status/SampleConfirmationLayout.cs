namespace BruceEDR.Gui.ViewModels;

// Plain C#, no WPF types: compiled into the test project and run there.

/// <summary>What the dialog draws from the confirmation: the question, the facts about the file, and the two paragraphs about sharing.</summary>
public sealed record SampleConfirmationParts(string Question, IReadOnlyList<(string Label, string Value)> Facts, string Sharing, string Never);

/// <summary>
/// Cuts the text of <c>BruceEDR.Security.Samples.SampleConfirmation.Text</c> into parts the "Submit sample" dialog can lay out as
/// a warning, a card of facts and a note, instead of one block of monospaced text. Nothing is added and nothing is left out:
/// every word of the text is in one part. A text that does not have the expected shape (a question, one block of "Label: value"
/// lines, two paragraphs) is not cut at all, and the dialog then shows it whole, as it always did.
/// </summary>
public static class SampleConfirmationLayout
{
    public static SampleConfirmationParts? Parse(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return null;
        string[] blocks = text.Replace("\r\n", "\n").Split("\n\n");
        if (blocks.Length != 4 || blocks[0].Contains('\n')) return null;

        var facts = new List<(string Label, string Value)>();
        foreach (string line in blocks[1].Split('\n'))
        {
            int colon = line.IndexOf(':');
            if (colon <= 0) return null;
            string label = line[..colon].Trim();
            string value = line[(colon + 1)..].Trim();
            if (label.Length == 0 || value.Length == 0) return null;
            facts.Add((label, value));
        }
        if (facts.Count == 0) return null;

        string question = blocks[0].Trim(), sharing = blocks[2].Trim(), never = blocks[3].Trim();
        if (question.Length == 0 || sharing.Length == 0 || never.Length == 0) return null;
        return new SampleConfirmationParts(question, facts, sharing, never);
    }
}
