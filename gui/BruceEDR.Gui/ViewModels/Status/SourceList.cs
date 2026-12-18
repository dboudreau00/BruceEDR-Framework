using System.Text;

namespace BruceEDR.Gui.ViewModels;

/// <summary>
/// "ETW(process,image,file,network), FileStaging, Registry" as one telemetry source per line. Right-aligned and left to wrap by itself,
/// the list broke before a comma and a line began with ", FileStaging": the commas between sources become line breaks, the commas inside
/// a source's own brackets stay. Plain C# so a test runs it.
/// </summary>
public static class SourceList
{
    public static string Lines(string? text)
    {
        var parts = new List<string>();
        var current = new StringBuilder();
        int depth = 0;
        foreach (char c in text ?? "")
        {
            if (c == '(' || c == '[') depth++;
            else if ((c == ')' || c == ']') && depth > 0) depth--;
            if (c == ',' && depth == 0)
            {
                parts.Add(current.ToString().Trim());
                current.Clear();
            }
            else current.Append(c);
        }
        parts.Add(current.ToString().Trim());
        return string.Join("\n", parts.Where(p => p.Length > 0));
    }
}
