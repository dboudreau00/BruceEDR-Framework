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
    /// <summary>
    /// Which of the stage's two pages shows: false is the set-up, true is the trusted publishers (the signing authorities and the
    /// programs found on this PC). Only a view of the same view model: switching pages saves nothing and starts nothing.
    /// </summary>
    public static readonly DependencyProperty PublishersOpenProperty = DependencyProperty.Register(
        nameof(PublishersOpen), typeof(bool), typeof(SetupView), new PropertyMetadata(false));

    public bool PublishersOpen
    {
        get => (bool)GetValue(PublishersOpenProperty);
        set => SetValue(PublishersOpenProperty, value);
    }

    public SetupView()
    {
        InitializeComponent();
        // Keyboard users land on Start, not somewhere in the disabled tabs underneath. The stage always opens on the set-up page.
        IsVisibleChanged += (_, e) =>
        {
            if (e.NewValue is not true) return;
            PublishersOpen = false;
            Dispatcher.BeginInvoke(() => StartButton.Focus(), DispatcherPriority.Input);
        };
    }

    /// <summary>
    /// "Review publishers": the second page. Focus goes to its first control and comes back to this button. Opening it is seeing the
    /// publishers the first-start scan found, so Start saves them from now on (SetupViewModel.MarkPublishersSeen).
    /// </summary>
    private void ReviewPublishers_Click(object sender, RoutedEventArgs e)
    {
        if (DataContext is MainViewModel vm) vm.Setup.MarkPublishersSeen();
        PublishersOpen = true;
        Dispatcher.BeginInvoke(() => BackButton.Focus(), DispatcherPriority.Input);
    }

    private void BackToSetup_Click(object sender, RoutedEventArgs e)
    {
        PublishersOpen = false;
        Dispatcher.BeginInvoke(() => ReviewPublishersButton.Focus(), DispatcherPriority.Input);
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
