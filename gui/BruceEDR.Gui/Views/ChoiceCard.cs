using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;

namespace BruceEDR.Gui.Views;

/// <summary>
/// A question with a few answers, in the window's own dialog layer (<see cref="DialogHost"/>): a title, the sentence, optional extra
/// content under it, and one button per answer, each saying what it does. The default answer is the primary button and takes the
/// focus, so Enter picks it; Escape and a click beside the card answer nothing. With no window to ask in, or while another dialog is
/// open, the answer is nothing: whoever asked does nothing (fail closed).
/// </summary>
public static class ChoiceCard
{
    /// <summary>The index of the button pressed, or null for Escape, a click beside the card, or no place to ask.</summary>
    public static async Task<int?> AskAsync(Window? owner, string title, string message, IReadOnlyList<string> labels,
        int defaultIndex, int cancelIndex = -1, FrameworkElement? extra = null)
    {
        var host = (owner as MainWindow ?? Application.Current?.MainWindow as MainWindow)?.Dialogs;
        if (host is null || host.IsOpen || labels.Count == 0) return null;
        int? pressed = null;

        var buttons = new WrapPanel { HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(26, 14, 26, 14) };
        Button? focus = null;
        for (int i = 0; i < labels.Count; i++)
        {
            int index = i;
            var button = new Button
            {
                Content = labels[i],
                MinWidth = 96,
                Margin = new Thickness(10, 0, 0, 8),
                Padding = new Thickness(14, 8, 14, 8),
                IsDefault = i == defaultIndex,
                IsCancel = i == cancelIndex,
            };
            if (Application.Current?.TryFindResource(i == defaultIndex ? "Btn.Primary" : "Btn.Secondary") is Style style) button.Style = style;
            AutomationProperties.SetName(button, labels[i]);
            button.Click += (_, _) => { pressed = index; host.Close(true); };
            buttons.Children.Add(button);
            if (i == defaultIndex) focus = button;
        }

        var body = new StackPanel { Margin = new Thickness(26, 22, 26, 0) };
        var heading = Words(title, "Text.Title");
        AutomationProperties.SetHeadingLevel(heading, AutomationHeadingLevel.Level1);
        body.Children.Add(heading);
        var sentence = Words(message, "Text.Body");
        sentence.Margin = new Thickness(0, 12, 0, 0);
        body.Children.Add(sentence);
        if (extra is not null)
        {
            extra.Margin = new Thickness(0, 14, 0, 0);
            body.Children.Add(extra);
        }

        var scroller = new ScrollViewer
        {
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
            Content = body,
        };
        var page = new DockPanel { Width = 580 };
        AutomationProperties.SetName(page, title);
        DockPanel.SetDock(buttons, Dock.Bottom);
        page.Children.Add(buttons);
        page.Children.Add(scroller);
        await host.ShowAsync(page, focus);
        return pressed;
    }

    /// <summary>A wrapping text block in one of the shared text styles.</summary>
    internal static TextBlock Words(string text, string style)
    {
        var block = new TextBlock { Text = text, TextWrapping = TextWrapping.Wrap };
        if (Application.Current?.TryFindResource(style) is Style s) block.Style = s;
        return block;
    }
}
