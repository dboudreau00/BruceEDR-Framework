using System.Windows;
using System.Windows.Controls;
using BruceEDR.Gui.ViewModels;

namespace BruceEDR.Gui.Views;

public partial class ReasonList : UserControl
{
    public static readonly DependencyProperty ItemsProperty = DependencyProperty.Register(
        nameof(Items), typeof(IEnumerable<ReasonRow>), typeof(ReasonList), new PropertyMetadata(null));

    public ReasonList() => InitializeComponent();

    public IEnumerable<ReasonRow>? Items
    {
        get => (IEnumerable<ReasonRow>?)GetValue(ItemsProperty);
        set => SetValue(ItemsProperty, value);
    }
}
