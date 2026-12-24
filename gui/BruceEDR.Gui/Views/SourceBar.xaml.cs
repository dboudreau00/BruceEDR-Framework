using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Threading;

namespace BruceEDR.Gui.Views;

public partial class SourceBar : UserControl
{
    public SourceBar()
    {
        InitializeComponent();
        // Choosing anything in the menu closes it.
        MenuBody.AddHandler(ButtonBase.ClickEvent, new RoutedEventHandler((_, _) => CloseMenu()));
        // A popup is a window of its own, so Tab from the button goes to the page behind it: the focus is put into the menu when it
        // opens (once its rows are there), and Esc and the arrow keys are answered here.
        Menu.Opened += (_, _) => Dispatcher.BeginInvoke(DispatcherPriority.Input,
            new Action(() => MenuBody.MoveFocus(new TraversalRequest(FocusNavigationDirection.First))));
        MenuBody.PreviewKeyDown += OnMenuKey;
        // However it closed, the focus is not left on a row that is gone.
        Menu.Closed += (_, _) => { if (MenuBody.IsKeyboardFocusWithin) Picker.Focus(); };
    }

    private void OnMenuKey(object sender, KeyEventArgs e)
    {
        switch (e.Key)
        {
            case Key.Escape: CloseMenu(); break;
            case Key.Down: Step(FocusNavigationDirection.Next); break;
            case Key.Up: Step(FocusNavigationDirection.Previous); break;
            default: return;
        }
        e.Handled = true;
    }

    private static void Step(FocusNavigationDirection way) => (Keyboard.FocusedElement as UIElement)?.MoveFocus(new TraversalRequest(way));

    /// <summary>Closing by a choice or Esc gives the focus back to the button; a click elsewhere keeps the focus where it went.</summary>
    private void CloseMenu()
    {
        if (MenuBody.IsKeyboardFocusWithin) Picker.Focus();
        Picker.IsChecked = false;
    }
}
