using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using BruceEDR.Gui.Services;
using BruceEDR.Gui.ViewModels;

namespace BruceEDR.Gui.Views;

/// <summary>
/// The Integrations page. Its behaviour is in <see cref="IntegrationsViewModel"/> (plain C#, tested); the two things here
/// need a window: the file picker for "Scan a file", and showing a guide in File Explorer.
/// </summary>
public partial class IntegrationsView : UserControl
{
    public IntegrationsView() => InitializeComponent();

    /// <summary>The user picks one file; the view model asks the scanners about it off the UI thread. Nothing runs without the pick.</summary>
    private void ScanFile_Click(object sender, RoutedEventArgs e)
    {
        if (DataContext is not IntegrationsViewModel vm || !vm.CanScanFile) return;
        var dialog = new Microsoft.Win32.OpenFileDialog
        {
            Title = "Pick a file to ask the antivirus about",
            CheckFileExists = true,
            Multiselect = false,
        };
        if (dialog.ShowDialog(Window.GetWindow(this)) != true) return;
        _ = vm.ScanFileAsync(dialog.FileName);
    }

    /// <summary>
    /// "Set key" on a sample service row. The PasswordBox beside the button is read here so the key never sits in a
    /// bindable string; it goes straight to the view model's writer and the box is cleared at once.
    /// </summary>
    private async void SetSampleKey_Click(object sender, RoutedEventArgs e)
    {
        if (DataContext is not IntegrationsViewModel vm) return;
        if (sender is not FrameworkElement { DataContext: SampleServiceRow row, Parent: Panel panel }) return;
        if (panel.Children.OfType<PasswordBox>().FirstOrDefault() is not { } box) return;
        string key = box.Password;
        box.Clear();
        try
        {
            if (await vm.SetSampleKeyAsync(row.Service, key)) AppLog.Info($"sample service key: {row.Name} key written to the protected file");
        }
        catch (Exception ex) { AppLog.Error("set sample key", ex); }
    }

    /// <summary>Shows a guide that ships beside the app (the button's Tag, for example docs/SIEM.md) in File Explorer.</summary>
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
