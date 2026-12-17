using System.Windows;
using System.Windows.Controls;

namespace BruceEDR.Gui.Views;

public partial class MapKey : UserControl
{
    public static readonly DependencyProperty ItemsProperty = DependencyProperty.Register(
        nameof(Items), typeof(IReadOnlyList<LegendItem>), typeof(MapKey), new PropertyMetadata(null));

    public static readonly DependencyProperty ZoomProperty = DependencyProperty.Register(
        nameof(Zoom), typeof(string), typeof(MapKey), new PropertyMetadata(null));

    public MapKey() => InitializeComponent();

    /// <summary>The zoom to show at the right of the key ("100%"); empty shows nothing.</summary>
    public string? Zoom
    {
        get => (string?)GetValue(ZoomProperty);
        set => SetValue(ZoomProperty, value);
    }

    public IReadOnlyList<LegendItem>? Items
    {
        get => (IReadOnlyList<LegendItem>?)GetValue(ItemsProperty);
        set => SetValue(ItemsProperty, value);
    }
}
