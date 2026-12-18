using System.Windows;
using System.Windows.Controls;
using BruceEDR.Gui.ViewModels;

namespace BruceEDR.Gui.Views;

/// <summary>
/// "When BruceEDR monitors": what the app's own monitoring lasts for, the way to install the service, and Check this PC. See
/// RunModeViewModel. It is placed with one line on the set-up page and in Settings, and takes the window's view model itself, so the
/// page around it keeps its own.
/// </summary>
public partial class RunModeCard : UserControl
{
    public RunModeCard()
    {
        InitializeComponent();
        Loaded += (_, _) =>
        {
            if (Window.GetWindow(this)?.DataContext is MainViewModel vm) DataContext = vm.RunMode;
        };
    }
}
