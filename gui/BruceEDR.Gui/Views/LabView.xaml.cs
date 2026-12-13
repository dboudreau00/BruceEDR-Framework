using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Controls;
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
}
