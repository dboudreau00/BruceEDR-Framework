using System.Windows;
using System.Windows.Controls;

namespace BruceEDR.Gui.Views;

public partial class MapKey : UserControl
{
    public static readonly DependencyProperty ItemsProperty = DependencyProperty.Register(
        nameof(Items), typeof(IReadOnlyList<LegendItem>), typeof(MapKey), new PropertyMetadata(null));

    public static readonly DependencyProperty ZoomProperty = DependencyProperty.Register(
        nameof(Zoom), typeof(string), typeof(MapKey), new PropertyMetadata(null));

    public static readonly DependencyProperty CompactProperty = DependencyProperty.Register(
        nameof(Compact), typeof(bool), typeof(MapKey), new PropertyMetadata(false));

    public MapKey() => InitializeComponent();

    /// <summary>True on a short page: the strip is thinner and drops its hint line, so the map keeps the height.</summary>
    public bool Compact
    {
        get => (bool)GetValue(CompactProperty);
        set => SetValue(CompactProperty, value);
    }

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
