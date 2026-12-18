using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using BruceEDR.Gui.Services;
using BruceEDR.Gui.ViewModels;

namespace BruceEDR.Gui.Views;

/// <summary>
/// The answer of "Check this PC" in the window's dialog layer: the verdict, a note when some checks needed administrator rights, then
/// each check's findings with a squared tag (OK, Note, Warning, Problem) and the fix or tip under it. "Copy the findings" puts the same
/// text <c>BruceEDR.exe --doctor</c> prints on the clipboard.
/// </summary>
public static class PcCheckCard
{
    public const string Title = "Check this PC";
    private static readonly string[] Labels = { "Close", "Copy the findings" };

    public static async Task ShowAsync(Window? owner, PcCheckReport report)
    {
        var list = new StackPanel();
        AutomationProperties.SetName(list, "Findings");
        if (report.AdminNote.Length > 0)
        {
            var note = new Border { Margin = new Thickness(0, 0, 0, 12) };
            if (Application.Current?.TryFindResource("Notice.Watch") is Style watch) note.Style = watch;
            note.Child = ChoiceCard.Words(report.AdminNote, "Notice.Text");
            list.Children.Add(note);
        }
        foreach (var section in report.Sections)
        {
            var heading = ChoiceCard.Words(section.Title, "Text.Body");
            heading.FontWeight = FontWeights.SemiBold;
            heading.Margin = new Thickness(0, 10, 0, 6);
            AutomationProperties.SetHeadingLevel(heading, AutomationHeadingLevel.Level2);
            list.Children.Add(heading);
            foreach (var finding in section.Findings) list.Children.Add(Row(finding));
        }

        string message = report.Summary + " Read-only: nothing was started, stopped or changed.";
        int? pressed = await ChoiceCard.AskAsync(owner, Title, message, Labels, defaultIndex: 0, cancelIndex: 0, extra: list);
        if (pressed != 1) return;
        try { Clipboard.SetText(report.ToText()); }
        catch (Exception ex) { AppLog.Error("copy the findings", ex); }
    }

    private static UIElement Row(PcCheckFinding finding)
    {
        var row = new Grid { Margin = new Thickness(0, 0, 0, 10) };
        row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(84) });
        row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

        var tag = new Border { HorizontalAlignment = HorizontalAlignment.Left, VerticalAlignment = VerticalAlignment.Top, Margin = new Thickness(0, 1, 10, 0) };
        string style = finding.Tone switch { "safe" => "Tag.Safe", "watch" => "Tag.Watch", "threat" => "Tag.Threat", _ => "Tag.Info" };
        if (Application.Current?.TryFindResource(style) is Style tagStyle) tag.Style = tagStyle;
        tag.Child = ChoiceCard.Words(finding.Word, "Tag.Text");
        row.Children.Add(tag);

        var words = new StackPanel();
        var text = ChoiceCard.Words(finding.Text, "Text.Body");
        text.FontSize = 13;
        words.Children.Add(text);
        if (finding.FixLine.Length > 0)
        {
            var fix = ChoiceCard.Words(finding.FixLine, "Text.Caption");
            fix.Margin = new Thickness(0, 3, 0, 0);
            words.Children.Add(fix);
        }
        AutomationProperties.SetName(words, finding.Word + ": " + finding.Text + (finding.FixLine.Length > 0 ? " " + finding.FixLine : ""));
        Grid.SetColumn(words, 1);
        row.Children.Add(words);
        return row;
    }
}
