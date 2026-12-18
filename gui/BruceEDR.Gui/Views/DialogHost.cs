using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;

namespace BruceEDR.Gui.Views;

/// <summary>
/// The window's own dialog layer: a scrim over the whole window (the rail and the header too) and one centred rounded card. The page
/// finder and the Submit sample confirmation show in it instead of in a window of their own, so they have no system title bar and
/// they dim everything, as in the reference. It is modal in the way a window was:
///  - one dialog at a time (a second request is refused and answers "no": fail closed);
///  - Esc answers "no" and gives the focus back to what had it; a click on the scrim answers "no" too;
///  - Tab stays inside the card, and the window's shortcuts (Ctrl+number, Ctrl+K, F5 ...) do nothing while it is open;
///  - the answer is a <see cref="Task"/>, so what asked carries on after the answer, as it did after ShowDialog.
/// </summary>
public sealed class DialogHost : Grid
{
    private readonly Border _card = new();
    private TaskCompletionSource<bool>? _answer;
    private IInputElement? _returnFocusTo;

    static DialogHost()
    {
        // Shortcuts are bound on the window (InputBindings). A class handler on MainWindow runs before them, so while a dialog is
        // open the keys that would change the page behind it are swallowed here. Esc, Enter and Tab are not touched.
        EventManager.RegisterClassHandler(typeof(MainWindow), Keyboard.PreviewKeyDownEvent, new KeyEventHandler(OnWindowPreviewKey));
    }

    public DialogHost()
    {
        Visibility = Visibility.Collapsed;
        Panel.SetZIndex(this, 100);
        SetResourceReference(BackgroundProperty, "Brush.Scrim");
        _card.SetResourceReference(StyleProperty, "Dialog.Card");
        Children.Add(_card);
        KeyboardNavigation.SetTabNavigation(this, KeyboardNavigationMode.Cycle);
        KeyboardNavigation.SetControlTabNavigation(this, KeyboardNavigationMode.Cycle);
        KeyboardNavigation.SetDirectionalNavigation(this, KeyboardNavigationMode.Contained);
        PreviewKeyDown += OnPreviewKeyDown;
        MouseLeftButtonDown += OnScrimClick;
        SizeChanged += (_, _) => _card.MaxHeight = Math.Max(240, ActualHeight - 48);
    }

    public bool IsOpen => _answer is not null;

    /// <summary>
    /// Shows <paramref name="content"/> in the card and waits for the answer: true when the content (or a button in it) called
    /// <see cref="Close(DependencyObject, bool)"/> with true, false for Esc, the scrim and the close box. <paramref name="focus"/> takes
    /// the keyboard focus at once, so keys typed straight after the shortcut that opened the dialog reach it.
    /// </summary>
    public Task<bool> ShowAsync(FrameworkElement content, FrameworkElement? focus = null)
    {
        if (_answer is not null) return Task.FromResult(false);
        _answer = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        _returnFocusTo = Keyboard.FocusedElement;
        _card.Child = content;
        Visibility = Visibility.Visible;
        UpdateLayout();
        var target = focus ?? content;
        target.Focus();
        // Belt and braces: if the card was not ready for the focus yet (at 200% the lab saw Enter go to the control behind it), take it as
        // soon as it is, and try again a few times until the keyboard really is inside the card.
        void Take()
        {
            if (!IsOpen || target.IsKeyboardFocusWithin) return;
            target.Focus();
            Keyboard.Focus(target);
        }
        Dispatcher.BeginInvoke(Take, System.Windows.Threading.DispatcherPriority.Loaded);
        var retry = new System.Windows.Threading.DispatcherTimer { Interval = TimeSpan.FromMilliseconds(60) };
        int tries = 0;
        retry.Tick += (_, _) =>
        {
            if (!IsOpen || target.IsKeyboardFocusWithin || ++tries > 12) { retry.Stop(); return; }
            Take();
        };
        retry.Start();
        return _answer.Task;
    }

    /// <summary>Ends the dialog with <paramref name="result"/>. Harmless when none is open.</summary>
    public void Close(bool result)
    {
        if (_answer is not { } answer) return;
        _answer = null;
        Visibility = Visibility.Collapsed;
        _card.Child = null;
        var back = _returnFocusTo;
        _returnFocusTo = null;
        // Esc (and the scrim) give the focus back to where it was, so a keyboard user is not dropped at the top of the window. A dialog that
        // was ANSWERED does not: the caller acts on the answer and places the focus itself, and a late "back to where it was" would undo it
        // (focusing a tab item selects it, so the finder's chosen page was swapped back for the page that had the focus before).
        if (!result && back is UIElement { IsVisible: true } element)
            element.Dispatcher.BeginInvoke(() => element.Focus(), System.Windows.Threading.DispatcherPriority.Input);
        answer.TrySetResult(result);
    }

    /// <summary>Ends the dialog that <paramref name="inside"/> is shown in (the content calls this from its own buttons and keys).</summary>
    public static void Close(DependencyObject inside, bool result)
    {
        for (DependencyObject? at = inside; at is not null; at = (at as FrameworkElement)?.Parent ?? VisualTreeHelper.GetParent(at))
            if (at is DialogHost host) { host.Close(result); return; }
    }

    private void OnPreviewKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key != Key.Escape) return;
        Close(false);
        e.Handled = true;
    }

    private void OnScrimClick(object sender, MouseButtonEventArgs e)
    {
        if (!ReferenceEquals(e.OriginalSource, this)) return;   // a click on the card is not a click on the scrim
        Close(false);
        e.Handled = true;
    }

    private static void OnWindowPreviewKey(object sender, KeyEventArgs e)
    {
        if (sender is not MainWindow { Dialogs.IsOpen: true }) return;
        var ctrl = (Keyboard.Modifiers & ModifierKeys.Control) != 0;
        bool shortcut = e.Key == Key.F5
            || (ctrl && (e.Key is Key.K or Key.OemComma || (e.Key >= Key.D0 && e.Key <= Key.D9) || e.Key is Key.L or Key.E or Key.S or Key.I or Key.H)
                && (Keyboard.Modifiers & ModifierKeys.Shift) != 0 == (e.Key is Key.L or Key.E or Key.S or Key.I or Key.H));
        if (shortcut) e.Handled = true;
    }
}
