using System.Globalization;
using System.Windows.Data;

namespace BruceEDR.Gui.Views;

/// <summary>
/// A level word ("safe", "watch", "threat", "info", the words the Integrations rows already carry) becomes the icon that says it
/// in a Segoe Fluent Icons code: a tick, a warning triangle, a cross, an "i". An icon row pairs this glyph with a colour from
/// <c>LevelBrush</c>, so a state is never told by colour alone and a sentence no longer has to be painted to carry it.
/// </summary>
public sealed class StateGlyphConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
        => (value as string) switch
        {
            "safe" => "",
            "watch" => "",
            "threat" => "",
            _ => "",
        };

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
        => throw new NotSupportedException();
}
