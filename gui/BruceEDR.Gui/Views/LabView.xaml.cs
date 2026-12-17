using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using BruceEDR.Gui.Services;
using BruceEDR.Gui.ViewModels;

namespace BruceEDR.Gui.Views;

/// <summary>
/// The Lab page. Its behaviour is in <see cref="LabViewModel"/> (plain C#, tested); here is only what needs a window: the
/// file and folder pickers, the save dialog, the console window and showing the guide in File Explorer.
/// </summary>
public partial class LabView : UserControl
{
    public LabView() => InitializeComponent();

    private LabViewModel? Vm => DataContext as LabViewModel;

    /// <summary>The user picks the recording or scenario; the view model reads it off the UI thread.</summary>
    private void PickFile_Click(object sender, RoutedEventArgs e)
    {
        if (Vm is not { CanPickFile: true } vm) return;
        var dialog = new Microsoft.Win32.OpenFileDialog
        {
            Title = "Choose a recording or a scenario to replay",
            Filter = LabViewModel.FileFilter,
            CheckFileExists = true,
            Multiselect = false,
        };
        if (dialog.ShowDialog(Window.GetWindow(this)) != true) return;
        _ = vm.LoadFileAsync(dialog.FileName);
    }

    /// <summary>A folder of Sigma rules to try in this replay only.</summary>
    private void PickSigma_Click(object sender, RoutedEventArgs e)
    {
        if (Vm is not { CanPickFile: true } vm) return;
        var dialog = new Microsoft.Win32.OpenFolderDialog { Title = "Choose a folder of Sigma rules (.yml) to try in this replay" };
        if (dialog.ShowDialog(Window.GetWindow(this)) != true) return;
        _ = vm.LoadRulesAsync(dialog.FolderName);
    }

    /// <summary>The user names the new scenario file; the view model writes it, and never over an existing one.</summary>
    private void Export_Click(object sender, RoutedEventArgs e)
    {
        if (Vm is not { CanExport: true } vm) return;
        var dialog = new Microsoft.Win32.SaveFileDialog
        {
            Title = "Save the run as a regression scenario",
            Filter = "BruceEDR scenario (*.jsonl)|*.jsonl",
            DefaultExt = ".jsonl",
            FileName = vm.SuggestedExportName,
            // The scenario is written as a new file only; an existing one is refused with a message, not replaced.
            OverwritePrompt = false,
        };
        if (dialog.ShowDialog(Window.GetWindow(this)) != true) return;
        _ = vm.ExportAsync(dialog.FileName);
    }

    private void OpenConsole_Click(object sender, RoutedEventArgs e)
    {
        if (Vm is { } vm) ConsoleWindow.ShowFor(vm.Feed, Window.GetWindow(this));
    }

    /// <summary>Shows a guide that ships beside the app (the button's Tag) in File Explorer.</summary>
    private void OpenGuide_Click(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.Tag is not string guide || guide.Length == 0) return;
        string path = Path.Combine(AppContext.BaseDirectory, guide.Replace('/', Path.DirectorySeparatorChar));
        try
        {
            if (File.Exists(path))
            {
                Process.Start(new ProcessStartInfo("explorer.exe", $"/select,\"{path}\"") { UseShellExecute = true });
                return;
            }
        }
        catch (Exception ex) { AppLog.Error("open guide", ex); }
        MessageBox.Show(Window.GetWindow(this)!,
            $"The guide was not found beside this copy of the app.\n\nIt is {guide} in the BruceEDR folder you downloaded, and in the project's repository.",
            "BruceEDR guide", MessageBoxButton.OK, MessageBoxImage.Information);
    }

    /// <summary>
    /// A result list that cannot move any further the way the wheel turns, and a table well that scrolls only sideways, hand the wheel on to the
    /// page. Without this the pointer over a table would stop the page: a scroll viewer takes the wheel whether it can use it or not.
    /// </summary>
    private void Wheel_Preview(object sender, MouseWheelEventArgs e)
    {
        if (e.Handled || sender is not FrameworkElement owner) return;
        // The list under the pointer scrolls first, while it still can.
        var list = Ancestor<ListBox>(e.OriginalSource as DependencyObject) ?? sender as ListBox;
        var scroller = list is null ? null : Descendant<ScrollViewer>(list);
        if (scroller is { ScrollableHeight: > 0 } && (e.Delta > 0 ? scroller.VerticalOffset > 0 : scroller.VerticalOffset < scroller.ScrollableHeight)) return;

        e.Handled = true;
        var forward = new MouseWheelEventArgs(e.MouseDevice, e.Timestamp, e.Delta) { RoutedEvent = UIElement.MouseWheelEvent, Source = owner };
        (VisualTreeHelper.GetParent(owner) as UIElement)?.RaiseEvent(forward);
    }

    private static T? Ancestor<T>(DependencyObject? from) where T : DependencyObject
    {
        for (var d = from; d is not null; d = d is Visual or System.Windows.Media.Media3D.Visual3D ? VisualTreeHelper.GetParent(d) : LogicalTreeHelper.GetParent(d))
            if (d is T found) return found;
        return null;
    }

    private static T? Descendant<T>(DependencyObject from) where T : DependencyObject
    {
        for (int i = 0, n = VisualTreeHelper.GetChildrenCount(from); i < n; i++)
        {
            var child = VisualTreeHelper.GetChild(from, i);
            if (child is T found) return found;
            if (Descendant<T>(child) is { } deeper) return deeper;
        }
        return null;
    }
}
