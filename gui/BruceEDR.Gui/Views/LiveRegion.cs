using System.Windows;
using System.Windows.Automation.Peers;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Threading;

namespace BruceEDR.Gui.Views;

/// <summary>
/// Speaks a status text. AutomationProperties.LiveSetting only says how urgent a text is: WPF raises nothing when the text changes, so a
/// screen reader stays silent unless the app raises LiveRegionChanged itself. <c>v:LiveRegion.Announce="True"</c> beside a LiveSetting
/// does that, once here for every view. A text that changes many times a second is held back with <c>v:LiveRegion.Quiet</c>.
/// </summary>
public static class LiveRegion
{
    public static readonly DependencyProperty AnnounceProperty =
        DependencyProperty.RegisterAttached("Announce", typeof(bool), typeof(LiveRegion), new PropertyMetadata(false, OnAnnounce));

    /// <summary>While true nothing is said; when it turns false the text as it then stands is said.</summary>
    public static readonly DependencyProperty QuietProperty =
        DependencyProperty.RegisterAttached("Quiet", typeof(bool), typeof(LiveRegion), new PropertyMetadata(false, OnChanged));

    /// <summary>For a text that never changes and appears when there is something to say: it is said each time it appears.</summary>
    public static readonly DependencyProperty OnShowProperty =
        DependencyProperty.RegisterAttached("OnShow", typeof(bool), typeof(LiveRegion), new PropertyMetadata(false));

    /// <summary>A copy of the element's own Text, bound to it, so that a change can be heard without keeping the element alive.</summary>
    private static readonly DependencyProperty HeardProperty =
        DependencyProperty.RegisterAttached("Heard", typeof(string), typeof(LiveRegion), new PropertyMetadata(null, OnChanged));

    private static readonly DependencyProperty PendingProperty =
        DependencyProperty.RegisterAttached("Pending", typeof(bool), typeof(LiveRegion), new PropertyMetadata(false));

    public static bool GetAnnounce(DependencyObject element) => (bool)element.GetValue(AnnounceProperty);
    public static void SetAnnounce(DependencyObject element, bool value) => element.SetValue(AnnounceProperty, value);
    public static bool GetQuiet(DependencyObject element) => (bool)element.GetValue(QuietProperty);
    public static void SetQuiet(DependencyObject element, bool value) => element.SetValue(QuietProperty, value);
    public static bool GetOnShow(DependencyObject element) => (bool)element.GetValue(OnShowProperty);
    public static void SetOnShow(DependencyObject element, bool value) => element.SetValue(OnShowProperty, value);

    private static void OnAnnounce(DependencyObject element, DependencyPropertyChangedEventArgs e)
    {
        if (element is not TextBlock text) return;
        text.IsVisibleChanged -= OnShown;
        if (!(bool)e.NewValue) { BindingOperations.ClearBinding(text, HeardProperty); return; }
        BindingOperations.SetBinding(text, HeardProperty, new Binding(nameof(TextBlock.Text)) { Source = text, Mode = BindingMode.OneWay });
        text.IsVisibleChanged += OnShown;
    }

    private static void OnShown(object sender, DependencyPropertyChangedEventArgs e)
    {
        // Not for other texts: opening a page would read out every status line on it.
        if (sender is TextBlock text && text.IsVisible && GetOnShow(text)) Later(text);
    }

    private static void OnChanged(DependencyObject element, DependencyPropertyChangedEventArgs e)
    {
        if (element is TextBlock text && GetAnnounce(text)) Later(text);
    }

    /// <summary>
    /// Says the text after the bindings and the layout of this turn have run: a notice often gets its words before it is made visible,
    /// and several changes in one turn are one announcement.
    /// </summary>
    private static void Later(TextBlock text)
    {
        if ((bool)text.GetValue(PendingProperty)) return;
        text.SetValue(PendingProperty, true);
        text.Dispatcher.BeginInvoke(DispatcherPriority.Background, new Action(() =>
        {
            text.SetValue(PendingProperty, false);
            if (!text.IsVisible || GetQuiet(text) || string.IsNullOrWhiteSpace(text.Text)) return;
            UIElementAutomationPeer.CreatePeerForElement(text)?.RaiseAutomationEvent(AutomationEvents.LiveRegionChanged);
        }));
    }
}
