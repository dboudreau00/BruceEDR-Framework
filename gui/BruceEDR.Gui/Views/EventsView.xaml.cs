using System.Windows.Controls;

namespace BruceEDR.Gui.Views;

public partial class EventsView : UserControl
{
    /// <summary>Under this height the page gives up the sentence under its title, so the list keeps the room (980 x 560 left one row).</summary>
    private const double ShortWindow = 560;

    private string? _sentence;

    public EventsView()
    {
        InitializeComponent();
        _sentence = PageTitle.Tag as string;
        SizeChanged += (_, _) => PageTitle.Tag = ActualHeight > 0 && ActualHeight < ShortWindow ? null : _sentence;
    }
}
