using System.Windows;
using System.Windows.Controls;
using BruceEDR.Gui.ViewModels;

namespace BruceEDR.Gui.Views;

/// <summary>
/// The Forwarder companion's state above the syslog and webhook settings. See CompanionStatesViewModel. It takes the window's view
/// model itself, so Settings keeps its own.
/// </summary>
public partial class ForwarderStateNotice : UserControl
{
    public ForwarderStateNotice()
    {
        InitializeComponent();
        Loaded += (_, _) =>
        {
            if (Window.GetWindow(this)?.DataContext is MainViewModel vm) DataContext = vm.Companions;
        };
    }
}
