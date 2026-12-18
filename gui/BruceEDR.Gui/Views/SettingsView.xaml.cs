using System.Windows;
using System.Windows.Controls;

namespace BruceEDR.Gui.Views;

/// <summary>
/// Settings. The page shows one settings group at a time; the secondary menu at its left chooses it (<see cref="Group"/>).
/// Every group is always in the page, only hidden, so nothing typed in one group is lost by looking at another and a save
/// still checks every field.
/// </summary>
public partial class SettingsView : UserControl
{
    /// <summary>The groups in menu order. The numbers are the menu's rows and each group host's Tag.</summary>
    public const int Response = 0, Detection = 1, TrustedPublishers = 2, AlertForwarding = 3, KernelEnforcement = 4, Interface = 5, Assistant = 6;

    public static readonly DependencyProperty GroupProperty = DependencyProperty.Register(
        nameof(Group), typeof(int), typeof(SettingsView),
        new FrameworkPropertyMetadata(Response, FrameworkPropertyMetadataOptions.BindsTwoWayByDefault));

    /// <summary>The settings group that is showing (0 to 6).</summary>
    public int Group
    {
        get => (int)GetValue(GroupProperty);
        set => SetValue(GroupProperty, value);
    }

    public SettingsView() => InitializeComponent();
}
