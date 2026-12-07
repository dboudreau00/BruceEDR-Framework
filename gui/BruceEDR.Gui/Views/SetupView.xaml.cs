using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Threading;
using BruceEDR.Gui.Services;
using BruceEDR.Gui.ViewModels;

namespace BruceEDR.Gui.Views;

public partial class SetupView : UserControl
{
    public SetupView()
    {
        InitializeComponent();
        // Keyboard users land on Start, not somewhere in the disabled tabs underneath.
        IsVisibleChanged += (_, e) =>
        {
            if (e.NewValue is true)
                Dispatcher.BeginInvoke(() => StartButton.Focus(), DispatcherPriority.Input);
        };
    }

    private void Scenarios_MouseDoubleClick(object sender, MouseButtonEventArgs e)
    {
        if (DataContext is MainViewModel vm && vm.StartReplayCommand.CanExecute(null))
            vm.StartReplayCommand.Execute(null);
    }

    /// <summary>The guides on GitHub, for a build run from a source tree, which has no docs folder beside it.</summary>
    internal const string GuidesUrl = "https://github.com/dboudreau00/BruceEDR-Framework/tree/main/docs";

    /// <summary>Opens the docs folder shipped beside the app: the guided first hour, writing a first rule, the glossary.</summary>
    private void OpenGuides_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            string docs = Path.Combine(AppContext.BaseDirectory, "docs");
            if (Directory.Exists(docs))
                Process.Start(new ProcessStartInfo("explorer.exe", $"\"{docs}\"") { UseShellExecute = true });
            else if (DataContext is MainViewModel vm && vm.OpenUrlCommand.CanExecute(GuidesUrl))
                vm.OpenUrlCommand.Execute(GuidesUrl);
        }
        catch (Exception ex) { AppLog.Error("open guides", ex); }
    }
}
