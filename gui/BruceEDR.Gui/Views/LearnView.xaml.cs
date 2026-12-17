using System.ComponentModel;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Threading;
using BruceEDR.Gui.ViewModels;

namespace BruceEDR.Gui.Views;

/// <summary>
/// The Learn pages: the four modules, one module, one lesson, one rule challenge. The view model (<see cref="LearnViewModel"/>) says
/// which level shows and does all the work, off the UI thread; this control draws it (LearnView.xaml), keeps the page in step with
/// the window's width, and puts the scroll position and the keyboard focus where a learner expects them when the level changes.
/// The two dialogs the pages ask for (a yes or no, a rule file) are wired by MainWindow.
/// </summary>
public partial class LearnView : UserControl
{
    /// <summary>Under this page width (DIP) the module cards are one column and the aside goes under the main column.</summary>
    public const double StackBelow = 820;

    public static readonly DependencyProperty IsStackedProperty = DependencyProperty.Register(
        nameof(IsStacked), typeof(bool), typeof(LearnView), new PropertyMetadata(false));

    public static readonly DependencyProperty CardColumnsProperty = DependencyProperty.Register(
        nameof(CardColumns), typeof(int), typeof(LearnView), new PropertyMetadata(2));

    /// <summary>The page is narrow: two columns become one and the hero picture fades. Set from the page's width.</summary>
    public bool IsStacked { get => (bool)GetValue(IsStackedProperty); private set => SetValue(IsStackedProperty, value); }

    /// <summary>How many module cards sit in a row: two, or one when the page is narrow.</summary>
    public int CardColumns { get => (int)GetValue(CardColumnsProperty); private set => SetValue(CardColumnsProperty, value); }

    private bool _arrivalQueued;

    public LearnView()
    {
        InitializeComponent();
        DataContextChanged += OnDataContextChanged;
        PageContent.SizeChanged += (_, e) =>
        {
            bool narrow = e.NewSize.Width < StackBelow;
            IsStacked = narrow;
            CardColumns = narrow ? 1 : 2;
        };
    }

    private void OnDataContextChanged(object sender, DependencyPropertyChangedEventArgs e)
    {
        if (e.OldValue is LearnViewModel old) old.PropertyChanged -= OnLearnChanged;
        if (e.NewValue is LearnViewModel now) now.PropertyChanged += OnLearnChanged;
    }

    /// <summary>A new level (or the next lesson) opened: back to the top of the page, and focus where it makes sense.</summary>
    private void OnLearnChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName is not (nameof(LearnViewModel.Page) or nameof(LearnViewModel.Module) or nameof(LearnViewModel.Lesson) or nameof(LearnViewModel.Challenge)))
            return;
        // Several of those change together (the module, then the page): arrive once, after the new level has been laid out.
        if (_arrivalQueued) return;
        _arrivalQueued = true;
        Dispatcher.BeginInvoke(DispatcherPriority.Loaded, new Action(Arrive));
    }

    private void Arrive()
    {
        _arrivalQueued = false;
        PageScroller.ScrollToTop();
        if (!IsVisible || DataContext is not LearnViewModel vm) return;
        if (!vm.IsHome)
        {
            BackButton.Focus();
            return;
        }
        // Back on the four modules: the card of the module just left takes the focus, so the keyboard does not start over.
        string? id = vm.Module?.Id;
        var card = id is null ? null : FindButton(this, b => b.IsVisible && b.Tag is string tag && tag == id && b.Command is not null);
        card?.Focus();
    }

    private static Button? FindButton(DependencyObject root, Func<Button, bool> match)
    {
        for (int i = 0; i < VisualTreeHelper.GetChildrenCount(root); i++)
        {
            var child = VisualTreeHelper.GetChild(root, i);
            if (child is Button button && match(button)) return button;
            if (FindButton(child, match) is { } deeper) return deeper;
        }
        return null;
    }

    private static T? Descendant<T>(DependencyObject root) where T : DependencyObject
    {
        for (int i = 0; i < VisualTreeHelper.GetChildrenCount(root); i++)
        {
            var child = VisualTreeHelper.GetChild(root, i);
            if (child is T hit) return hit;
            if (Descendant<T>(child) is { } deeper) return deeper;
        }
        return null;
    }

    /// <summary>
    /// The rule box, the events list and the reference rule scroll inside the page. A wheel turn over one of them scrolls it while it
    /// has room, and goes on to the page when it is at its end (or has nothing to scroll), so the page never gets stuck under the mouse.
    /// </summary>
    private void PassWheelOn(object sender, MouseWheelEventArgs e)
    {
        if (e.Handled || sender is not DependencyObject box) return;
        var inner = Descendant<ScrollViewer>(box);
        if (inner is { ScrollableHeight: > 0 })
        {
            bool room = e.Delta > 0 ? inner.VerticalOffset > 0 : inner.VerticalOffset < inner.ScrollableHeight;
            if (room) return;
        }
        e.Handled = true;
        PageScroller.RaiseEvent(new MouseWheelEventArgs(e.MouseDevice, e.Timestamp, e.Delta)
        {
            RoutedEvent = MouseWheelEvent,
            Source = sender,
        });
    }
}
