using System.Globalization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Input;
using System.Windows.Media;

namespace BruceEDR.Gui.Views;

/// <summary>
/// A list or a text panel that scrolls inside a page that scrolls. WPF gives the mouse wheel to the inner scroller even when it
/// has nothing left to scroll, so the page stood still under the pointer. This hands the wheel to the page when the inner
/// scroller is at its end in the direction of the wheel (or has no overflow at all).
/// </summary>
internal static class WheelForward
{
    /// <param name="sender">The inner element: a ScrollViewer, or a control (a DataGrid) that holds one.</param>
    /// <param name="page">The page's own scroller.</param>
    public static void Handle(object sender, MouseWheelEventArgs e, ScrollViewer page)
    {
        if (e.Handled || e.Delta == 0) return;
        var inner = sender as ScrollViewer ?? (sender is DependencyObject d ? FindScroller(d) : null);
        if (inner is null || ReferenceEquals(inner, page)) return;

        bool up = e.Delta > 0;
        bool innerCanMove = up ? inner.VerticalOffset > 0 : inner.VerticalOffset < inner.ScrollableHeight;
        if (innerCanMove) return;

        e.Handled = true;
        int lines = SystemParameters.WheelScrollLines <= 0 ? 3 : SystemParameters.WheelScrollLines;
        page.ScrollToVerticalOffset(page.VerticalOffset - e.Delta / 120.0 * lines * 16);
    }

    private static ScrollViewer? FindScroller(DependencyObject root)
    {
        int count = VisualTreeHelper.GetChildrenCount(root);
        for (int i = 0; i < count; i++)
        {
            var child = VisualTreeHelper.GetChild(root, i);
            if (child is ScrollViewer sv) return sv;
            if (FindScroller(child) is { } found) return found;
        }
        return null;
    }
}

/// <summary>"WOULD CONTAIN" as "Would contain": the view model writes some labels in capitals, and a card label is a sentence.</summary>
public sealed class SentenceCaseConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        string text = value as string ?? "";
        if (text.Length == 0) return text;
        string lower = text.ToLower(culture);
        return char.ToUpper(lower[0], culture) + lower[1..];
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
        => throw new NotSupportedException();
}

/// <summary>The telemetry sources one per line (<see cref="BruceEDR.Gui.ViewModels.SourceList"/>).</summary>
public sealed class SourceLinesConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
        => BruceEDR.Gui.ViewModels.SourceList.Lines(value as string);

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
        => throw new NotSupportedException();
}
