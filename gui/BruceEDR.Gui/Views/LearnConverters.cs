using System.Globalization;
using System.Windows.Data;
using BruceEDR.Gui.ViewModels;

namespace BruceEDR.Gui.Views;

/// <summary>A grade letter ("B") as the level word a tag is drawn in (safe, watch, threat, plain). The words are <see cref="LearnLevels"/>'s.</summary>
public sealed class GradeLevelConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) => LearnLevels.ForGrade(value as string);

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) => throw new NotSupportedException();
}

/// <summary>True (certificate earned) as the level word safe, False as plain.</summary>
public sealed class EarnedLevelConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) => LearnLevels.ForEarned(value is true);

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) => throw new NotSupportedException();
}

/// <summary>[page, the page's own sentence] as the sentence under the heading (<see cref="LearnLevels.Sentence"/>).</summary>
public sealed class HomeSentenceConverter : IMultiValueConverter
{
    public object Convert(object[] values, Type targetType, object? parameter, CultureInfo culture)
    {
        var page = values.Length > 0 && values[0] is LearnPage p ? p : LearnPage.Home;
        string? summary = values.Length > 1 && values[1] is string s ? s : null;
        return LearnLevels.Sentence(page, summary);
    }

    public object[] ConvertBack(object value, Type[] targetTypes, object? parameter, CultureInfo culture) => throw new NotSupportedException();
}
