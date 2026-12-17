using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using BruceEDR.Gui.Services;
using BruceEDR.Gui.ViewModels;

namespace BruceEDR.Gui.Views;

/// <summary>
/// The two dialogs the Learn pages ask the window for: a yes or no (reset the progress, show the reference rule) and a rule file to
/// choose. Both open over the main window. The view models hold only the questions; they never open a dialog themselves.
/// </summary>
public static class LearnDialogs
{
    /// <summary>
    /// The question with two buttons that say what they do (<see cref="LearnConfirmation.ConfirmLabel"/> and
    /// <see cref="LearnConfirmation.CancelLabel"/>). The safe answer is the default button, and Escape or closing the window keeps things as they were.
    /// </summary>
    public static bool Ask(Window? owner, LearnConfirmation question)
    {
        bool yes = false;
        var window = new Window
        {
            Title = question.Title,
            Width = 520,
            SizeToContent = SizeToContent.Height,
            ResizeMode = ResizeMode.NoResize,
            WindowStartupLocation = owner is null ? WindowStartupLocation.CenterScreen : WindowStartupLocation.CenterOwner,
            ShowInTaskbar = false,
        };
        if (owner is not null && owner.IsVisible) window.Owner = owner;
        if (Application.Current?.TryFindResource("Brush.Ink") is Brush ink) window.Background = ink;
        if (Application.Current?.TryFindResource("Font.Ui") is FontFamily ui) window.FontFamily = ui;
        TitleBar.UseAppColours(window);

        var heading = new TextBlock { Text = question.Title, FontSize = 16, FontWeight = FontWeights.SemiBold, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 10) };
        var body = new TextBlock { Text = question.Message, FontSize = 14, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 22) };
        if (Application.Current?.TryFindResource("Brush.Paper") is Brush paper) { heading.Foreground = paper; body.Foreground = paper; }

        var confirm = new Button { Content = question.ConfirmLabel, MinWidth = 120, Margin = new Thickness(0, 0, 10, 0) };
        var keep = new Button { Content = question.CancelLabel, MinWidth = 120, IsDefault = true, IsCancel = true };
        if (Application.Current?.TryFindResource("Btn.Secondary") is Style secondary) confirm.Style = secondary;
        if (Application.Current?.TryFindResource("Btn.Primary") is Style primary) keep.Style = primary;
        System.Windows.Automation.AutomationProperties.SetName(confirm, question.ConfirmLabel);
        System.Windows.Automation.AutomationProperties.SetName(keep, question.CancelLabel);
        confirm.Click += (_, _) => { yes = true; window.Close(); };
        keep.Click += (_, _) => window.Close();

        var buttons = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right };
        buttons.Children.Add(confirm);
        buttons.Children.Add(keep);

        var panel = new StackPanel { Margin = new Thickness(24, 20, 24, 20) };
        panel.Children.Add(heading);
        panel.Children.Add(body);
        panel.Children.Add(buttons);
        window.Content = panel;
        window.Loaded += (_, _) => keep.Focus();
        window.ShowDialog();
        return yes;
    }

    /// <summary>A Windows "open file" dialog for one rule file (.json), over the owner window. Null when the learner cancels.</summary>
    public static string? PickRuleFile(Window? owner)
    {
        var dialog = new Microsoft.Win32.OpenFileDialog
        {
            Title = "Choose a rule file",
            Filter = "Rule files (*.json)|*.json",
            CheckFileExists = true,
            CheckPathExists = true,
            Multiselect = false,
            RestoreDirectory = true,
        };
        bool? chosen = owner is { IsVisible: true } ? dialog.ShowDialog(owner) : dialog.ShowDialog();
        return chosen == true ? dialog.FileName : null;
    }
}
