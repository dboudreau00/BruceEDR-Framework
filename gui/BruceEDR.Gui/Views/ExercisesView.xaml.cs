using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using BruceEDR.Gui.Services;
using BruceEDR.Gui.ViewModels;

namespace BruceEDR.Gui.Views;

/// <summary>
/// The Exercises page. Its behaviour is in <see cref="ExercisesViewModel"/> (plain C#, tested); here is only what needs a
/// window: the save dialogs for the report and the certificate, the console window and showing the guide.
/// </summary>
public partial class ExercisesView : UserControl
{
    public ExercisesView() => InitializeComponent();

    private ExercisesViewModel? Vm => DataContext as ExercisesViewModel;

    /// <summary>Opens the live console; Start also opens it, because the stream is half of the exercise.</summary>
    private void OpenConsole_Click(object sender, RoutedEventArgs e)
    {
        if (Vm is { } vm) ConsoleWindow.ShowFor(vm.Feed, Window.GetWindow(this));
    }

    private void SaveReport_Click(object sender, RoutedEventArgs e)
    {
        if (Vm is not { IsReport: true } vm) return;
        var dialog = SaveDialog(vm, "Save the exercise report", "Markdown report (*.md)|*.md", ".md", vm.SuggestedReportName);
        if (dialog.ShowDialog(Window.GetWindow(this)) != true) return;
        _ = vm.SaveReportAsync(dialog.FileName);
    }

    private void SaveCertificate_Click(object sender, RoutedEventArgs e)
    {
        if (Vm is not { CanSaveCertificate: true } vm) return;
        var dialog = SaveDialog(vm, "Save the certificate", "PDF certificate (*.pdf)|*.pdf", ".pdf", vm.SuggestedCertificateName);
        if (dialog.ShowDialog(Window.GetWindow(this)) != true) return;
        _ = vm.SaveCertificateAsync(dialog.FileName);
    }

    private static Microsoft.Win32.SaveFileDialog SaveDialog(ExercisesViewModel vm, string title, string filter, string ext, string name)
    {
        var dialog = new Microsoft.Win32.SaveFileDialog { Title = title, Filter = filter, DefaultExt = ext, FileName = name, OverwritePrompt = true };
        try { if (Directory.Exists(vm.ReportFolder)) dialog.InitialDirectory = vm.ReportFolder; }
        catch (Exception ex) { AppLog.Error("exercise report folder", ex); }
        return dialog;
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
