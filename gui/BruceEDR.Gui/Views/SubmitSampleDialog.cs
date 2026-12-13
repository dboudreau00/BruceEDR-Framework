using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;

namespace BruceEDR.Gui.Views;

/// <summary>
/// The confirmation before a file leaves the PC: the text from <see cref="BruceEDR.Security.Samples.SampleConfirmation"/>
/// (the file, its size and SHA-256, the service, what will be shared) and two buttons, Submit and Cancel. Cancel is the
/// default and Escape cancels, so a stray Enter or a closed window never uploads anything.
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
            Width = 620,
            SizeToContent = SizeToContent.Height,
            ResizeMode = ResizeMode.NoResize,
            WindowStartupLocation = owner is null ? WindowStartupLocation.CenterScreen : WindowStartupLocation.CenterOwner,
            ShowInTaskbar = false,
        };
        if (owner is not null && owner.IsVisible) window.Owner = owner;
        if (Application.Current?.TryFindResource("Brush.Ink") is Brush ink) window.Background = ink;

        var body = new TextBlock
        {
            Text = text,
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 0, 0, 18),
            FontFamily = new FontFamily("Consolas, Segoe UI"),
        };
        if (Application.Current?.TryFindResource("Brush.Paper") is Brush paper) body.Foreground = paper;

        var submit = new Button { Content = "Submit", MinWidth = 96, Margin = new Thickness(0, 0, 10, 0), Padding = new Thickness(12, 6, 12, 6) };
        var cancel = new Button { Content = "Cancel", MinWidth = 96, IsDefault = true, IsCancel = true, Padding = new Thickness(12, 6, 12, 6) };
        if (Application.Current?.TryFindResource("Btn.Danger") is Style danger) submit.Style = danger;
        if (Application.Current?.TryFindResource("Btn.Subtle") is Style subtle) cancel.Style = subtle;
        System.Windows.Automation.AutomationProperties.SetName(submit, "Submit: upload this file");
        System.Windows.Automation.AutomationProperties.SetName(cancel, "Cancel: send nothing");
        submit.Click += (_, _) => { submitted = true; window.Close(); };
        cancel.Click += (_, _) => window.Close();

        var buttons = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right };
        buttons.Children.Add(submit);
        buttons.Children.Add(cancel);

        var panel = new StackPanel { Margin = new Thickness(22, 18, 22, 18) };
        panel.Children.Add(body);
        panel.Children.Add(buttons);
        window.Content = panel;
        window.Loaded += (_, _) => cancel.Focus();
        window.ShowDialog();
        return submitted;
    }
}
