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

    public static readonly DependencyProperty HintProperty = DependencyProperty.Register(
        nameof(Hint), typeof(string), typeof(MapKey), new PropertyMetadata(null, (d, e) => d.SetValue(HasHintProperty, !string.IsNullOrEmpty((string?)e.NewValue))));

    public static readonly DependencyProperty HasHintProperty = DependencyProperty.Register(
        nameof(HasHint), typeof(bool), typeof(MapKey), new PropertyMetadata(false));

    public MapKey() => InitializeComponent();

    /// <summary>A one-line note that takes the place of the usage text, for example "Zoom in to read the names"; empty shows the usage text.</summary>
    public string? Hint
    {
        get => (string?)GetValue(HintProperty);
        set => SetValue(HintProperty, value);
    }

    public bool HasHint => (bool)GetValue(HasHintProperty);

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
