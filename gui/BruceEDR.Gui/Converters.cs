using System.Globalization;
using System.Windows.Data;
using BruceEDR.Gui.ViewModels;

namespace BruceEDR.Gui;

/// <summary>True becomes Collapsed and False becomes Visible: the empty-state twin of BooleanToVisibilityConverter.</summary>
public sealed class NotToVisibilityConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
        => value is true ? System.Windows.Visibility.Collapsed : System.Windows.Visibility.Visible;

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
        => throw new NotSupportedException();
}

/// <summary>An empty or missing text becomes Collapsed and any text Visible: shows an error line only when there is an error.</summary>
public sealed class NonEmptyToVisibilityConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
        => value is string { Length: > 0 } ? System.Windows.Visibility.Visible : System.Windows.Visibility.Collapsed;

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
        => throw new NotSupportedException();
}

/// <summary>A level name (threat, watch, safe, ember, drop, deleted, renamed, created, accent) as a brush; <see cref="Dim"/> gives the translucent fill that sits behind text of that colour.</summary>
public sealed class LevelBrushConverter : IValueConverter
{
    public bool Dim { get; set; }

    public object Convert(object? value, Type targetType, object? parameter, System.Globalization.CultureInfo culture)
    {
        var c = Views.LevelColors.Of(value as string ?? "info");
        var brush = new System.Windows.Media.SolidColorBrush(Dim ? System.Windows.Media.Color.FromArgb(0x2E, c.R, c.G, c.B) : c);
        brush.Freeze();
        return brush;
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, System.Globalization.CultureInfo culture)
        => throw new NotSupportedException();
}

/// <summary>
/// "Is this value equal to the parameter" — drives the selected state of filter chips
/// (EventFilter == "WARN" etc.) without a dedicated bool per chip.
/// </summary>
public sealed class EqualsConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
        => string.Equals(value?.ToString(), parameter?.ToString(), StringComparison.Ordinal);

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
        => throw new NotSupportedException();
}

/// <summary>
/// Multi-value form of <see cref="EqualsConverter"/> for chips whose key comes from
/// their own Tag (so it cannot be a ConverterParameter): [activeFilter, chipKey] → bool.
/// </summary>
public sealed class ChipSelectedConverter : IMultiValueConverter
{
    public object Convert(object[] values, Type targetType, object? parameter, CultureInfo culture)
        => values.Length == 2 && string.Equals(values[0]?.ToString(), values[1]?.ToString(), StringComparison.Ordinal);

    public object[] ConvertBack(object value, Type[] targetTypes, object? parameter, CultureInfo culture)
        => throw new NotSupportedException();
}

/// <summary>
/// Group-header summary for the tactic-grouped coverage list:
/// "6 of 8 covered · 2 active on this host".
/// </summary>
public sealed class TacticSummaryConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        var rows = Rows(value);
        if (rows.Count == 0) return "";
        int covered = rows.Count(t => t.Rules > 0);
        int observed = rows.Count(t => t.Observed > 0);
        var s = $"{covered} of {rows.Count} covered";
        if (observed > 0) s += observed == 1 ? " · 1 active on this host" : $" · {observed} active on this host";
        return s;
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
        => throw new NotSupportedException();

    internal static List<TechniqueRow> Rows(object? value)
        => value is System.Collections.IEnumerable e
            ? e.OfType<TechniqueRow>().ToList()
            : new List<TechniqueRow>();
}

/// <summary>Coverage fraction (0..100) of a tactic group, for the header progress bar.</summary>
public sealed class TacticProgressConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        var rows = TacticSummaryConverter.Rows(value);
        if (rows.Count == 0) return 0d;
        return 100d * rows.Count(t => t.Rules > 0) / rows.Count;
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
        => throw new NotSupportedException();
}

/// <summary>True when a number is below the parameter; drives compact layouts on short windows.</summary>
public sealed class LessThanConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
        => value is double d && double.TryParse(parameter?.ToString(), NumberStyles.Float, CultureInfo.InvariantCulture, out var limit)
           && d > 0 && d < limit;

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
        => throw new NotSupportedException();
}
