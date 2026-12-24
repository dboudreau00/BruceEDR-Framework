using System.Globalization;

namespace BruceEDR.Gui.ViewModels;

// Plain C#, no WPF types (see the note at the top of ServiceWatch.cs).

/// <summary>
/// What a number box was given. A box bound straight to an int keeps the old number when the text is not one, so Save wrote the old
/// value and said "Saved". Bound through this, the view model knows what was typed and Save can refuse it.
/// </summary>
public sealed class TypedNumber
{
    private string? _refused;

    /// <summary>The box's text: what was typed while it is not a number, else the number.</summary>
    public string Text(int value) => _refused ?? value.ToString(CultureInfo.InvariantCulture);

    /// <summary>True, with the number, when the text is a whole number; otherwise it is kept for <see cref="Problem"/>.</summary>
    public bool Take(string? text, out int value)
    {
        bool number = int.TryParse((text ?? "").Trim(), NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out value);
        _refused = number ? null : text ?? "";
        return number;
    }

    /// <summary>The number was set by the program (a load): what was typed before no longer stands.</summary>
    public void Forget() => _refused = null;

    /// <summary>Why the box cannot be saved, naming it, or null.</summary>
    public string? Problem(string what) => _refused is null ? null : $"{what}: \"{_refused}\" is not a whole number.";
}
