using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Media;
using BruceEDR.Gui.Services;
using BruceEDR.Gui.ViewModels;

namespace BruceEDR.Gui.Views;

/// <summary>
/// The confirmation before a file leaves the PC: the text from <see cref="BruceEDR.Security.Samples.SampleConfirmation"/>
/// (the file, its size and SHA-256, the service, what will be shared) and two buttons, Submit and Cancel. Cancel is the
/// default and Escape cancels, so a stray Enter or a closed window never uploads anything.
/// The words are the ones the command line shows; this window only lays them out: a warning, a card of facts about the
/// file, and a note. A text of an unexpected shape is shown whole.
/// </summary>
public static class SubmitSampleDialog
{
    /// <summary>True only when the person pressed Submit.</summary>
    public static bool Confirm(Window? owner, string title, string text)
    {
        bool submitted = false;
        var window = new Window
        {
            Title = title,
            Width = 580,
            SizeToContent = SizeToContent.Height,
            MaxHeight = Math.Max(360, SystemParameters.WorkArea.Height - 40),
            ResizeMode = ResizeMode.NoResize,
            WindowStartupLocation = owner is null ? WindowStartupLocation.CenterScreen : WindowStartupLocation.CenterOwner,
            ShowInTaskbar = false,
        };
        if (owner is not null && owner.IsVisible) window.Owner = owner;
        var ground = Paint("Brush.Panel") ?? Paint("Brush.Ink");
        if (ground is not null) window.Background = ground;
        if (Application.Current?.TryFindResource("Font.Ui") is FontFamily ui) window.FontFamily = ui;
        TitleBar.UseAppColours(window);

        var submit = new Button { Content = "Submit", MinWidth = 96, Padding = new Thickness(14, 8, 14, 8) };
        var cancel = new Button { Content = "Cancel", MinWidth = 96, IsDefault = true, IsCancel = true, Padding = new Thickness(14, 8, 14, 8) };
        // Cancel has the weight of a primary action because it is the safe one; Submit is the one that sends the file away.
        if (Application.Current?.TryFindResource("Btn.Danger") is Style danger) submit.Style = danger;
        if (Application.Current?.TryFindResource("Btn.Primary") is Style primary) cancel.Style = primary;
        AutomationProperties.SetName(submit, "Submit: upload this file");
        AutomationProperties.SetName(cancel, "Cancel: send nothing");
        submit.Click += (_, _) => { submitted = true; window.Close(); };
        cancel.Click += (_, _) => window.Close();

        // Cancel at the left, Submit at the right, apart: a slip of the mouse does not swap them.
        var buttons = new Grid { Margin = new Thickness(26, 16, 26, 22) };
        buttons.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        buttons.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        buttons.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        Grid.SetColumn(cancel, 0);
        Grid.SetColumn(submit, 2);
        buttons.Children.Add(cancel);
        buttons.Children.Add(submit);

        var body = new StackPanel { Margin = new Thickness(26, 22, 26, 0) };
        var parts = SampleConfirmationLayout.Parse(text);
        if (parts is null) body.Children.Add(Plain(text));
        else Lay(body, parts);

        var scroller = new ScrollViewer
        {
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
            Content = body,
        };
        var page = new DockPanel();
        DockPanel.SetDock(buttons, Dock.Bottom);
        page.Children.Add(buttons);
        page.Children.Add(scroller);
        window.Content = page;
        window.Loaded += (_, _) => cancel.Focus();
        window.ShowDialog();
        return submitted;
    }

    // ------------------------------------------------------------------ the laid-out text

    private static void Lay(StackPanel body, SampleConfirmationParts parts)
    {
        var heading = Words(parts.Question, "Text.Title", 0);
        AutomationProperties.SetHeadingLevel(heading, AutomationHeadingLevel.Level1);
        body.Children.Add(heading);

        // The warning: what sharing means at this service, in the words the command line shows.
        var warning = new Border { Margin = new Thickness(0, 16, 0, 0) };
        if (Application.Current?.TryFindResource("Notice.Watch") is Style watch) warning.Style = watch;
        var warningGrid = new Grid();
        warningGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        warningGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        var warningIcon = Glyph("\uE7BA", 16);
        warningIcon.Margin = new Thickness(0, 2, 12, 0);
        warningIcon.VerticalAlignment = VerticalAlignment.Top;
        var warningText = new StackPanel();
        warningText.Children.Add(Words("The whole file would leave this PC", "Notice.Title", 0));
        warningText.Children.Add(Words(parts.Sharing, "Notice.Text", 3));
        Grid.SetColumn(warningText, 1);
        warningGrid.Children.Add(warningIcon);
        warningGrid.Children.Add(warningText);
        warning.Child = warningGrid;
        body.Children.Add(warning);

        // The file: its name is the card's title, the rest are rows.
        var card = new Border { Margin = new Thickness(0, 14, 0, 0), Padding = new Thickness(18, 16, 18, 6) };
        if (Application.Current?.TryFindResource("Card") is Style cardStyle) card.Style = cardStyle;
        var rows = new StackPanel();
        int fileAt = parts.Facts.ToList().FindIndex(f => f.Label.Equals("File", StringComparison.OrdinalIgnoreCase));
        if (fileAt >= 0) rows.Children.Add(FileTitle(parts.Facts[fileAt].Value));
        for (int i = 0; i < parts.Facts.Count; i++)
        {
            if (i == fileAt) continue;
            var (label, value) = parts.Facts[i];
            rows.Children.Add(Row(label, value, label.StartsWith("SHA", StringComparison.OrdinalIgnoreCase)));
        }
        card.Child = rows;
        body.Children.Add(card);

        // What never to upload, and how this differs from a hash lookup (another menu item, which sends no file).
        body.Children.Add(Words(parts.Never, "Text.Caption", 14));
        body.Children.Add(Words("Looking up a hash sends only the file's SHA-256 and is a separate action (Look up hash). This window is only for uploading the file.", "Text.Caption", 6));
    }

    private static UIElement FileTitle(string name)
    {
        var head = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 0, 0, 12) };
        var tile = new Border { Width = 36, Height = 36, Margin = new Thickness(0, 0, 14, 0), BorderThickness = new Thickness(1), VerticalAlignment = VerticalAlignment.Center };
        if (Application.Current?.TryFindResource("Radius.Control") is CornerRadius radius) tile.CornerRadius = radius;
        var tileGround = Paint("Brush.InkRaised");
        if (tileGround is not null) tile.Background = tileGround;
        var tileLine = Paint("Brush.Line");
        if (tileLine is not null) tile.BorderBrush = tileLine;
        var glyph = Glyph("\uE7BA", 15);
        glyph.HorizontalAlignment = HorizontalAlignment.Center;
        var amber = Paint("Brush.Watch");
        if (amber is not null) glyph.Foreground = amber;
        tile.Child = glyph;
        head.Children.Add(tile);
        var title = Words(name, "Text.Title", 0);
        title.VerticalAlignment = VerticalAlignment.Center;
        title.MaxWidth = 430;
        head.Children.Add(title);
        return head;
    }

    private static UIElement Row(string label, string value, bool mono)
    {
        var line = new Grid { Margin = new Thickness(0, 0, 0, 10) };
        line.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(92) });
        line.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        var key = Words(label, "Text.Caption", 0);
        key.VerticalAlignment = VerticalAlignment.Top;
        var val = Words(value, "Text.Body", 0);
        val.FontSize = 13;
        if (mono && Application.Current?.TryFindResource("Font.Data") is FontFamily data) { val.FontFamily = data; val.FontSize = 12; }
        Grid.SetColumn(val, 1);
        line.Children.Add(key);
        line.Children.Add(val);
        return line;
    }

    /// <summary>The text as it always was, for a confirmation that is not cut into parts.</summary>
    private static TextBlock Plain(string text)
    {
        var block = new TextBlock
        {
            Text = text,
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 0, 0, 18),
            FontFamily = new FontFamily("Consolas, Segoe UI"),
        };
        var paper = Paint("Brush.Paper");
        if (paper is not null) block.Foreground = paper;
        return block;
    }

    private static TextBlock Words(string text, string style, double top)
    {
        var block = new TextBlock { Text = text, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, top, 0, 0) };
        if (Application.Current?.TryFindResource(style) is Style s) block.Style = s;
        return block;
    }

    private static TextBlock Glyph(string glyph, double size)
    {
        var block = new TextBlock { Text = glyph };
        if (Application.Current?.TryFindResource("Icon") is Style s) block.Style = s;
        block.FontSize = size;
        return block;
    }

    private static Brush? Paint(string key) => Application.Current?.TryFindResource(key) as Brush;
}
