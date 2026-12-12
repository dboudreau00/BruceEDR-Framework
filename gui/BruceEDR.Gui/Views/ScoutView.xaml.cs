using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Threading;
using BruceEDR.Gui.Services;
using BruceEDR.Gui.ViewModels;

namespace BruceEDR.Gui.Views;

/// <summary>
/// The Scout tab. What it does is decided in <see cref="ScoutViewModel"/>; this file only carries what WPF cannot bind: the drag
/// of a block, the Alt+Up and Alt+Down keys, putting the keyboard focus back on a block that moved, the password boxes (a
/// PasswordBox cannot be bound), Esc on the modals, and resyncing a switch that the view model refused to turn on.
/// </summary>
public partial class ScoutView : UserControl
{
    private Point _dragStart;
    private ScoutStepRow? _dragRow;
    private ScoutStepRow? _keepOffsetFocus;
    private ScoutViewModel? _vm;

    public ScoutView()
    {
        InitializeComponent();
        DataContextChanged += OnDataContextChanged;
        foreach (var overlay in new[] { AddStepOverlay, ArmOverlay, CustomOverlay, PowerOffOverlay, PasswordOverlay })
            overlay.IsVisibleChanged += OnOverlayVisibleChanged;
    }

    private void OnDataContextChanged(object sender, DependencyPropertyChangedEventArgs e)
    {
        if (_vm is not null) _vm.StepFocusRequested -= OnStepFocusRequested;
        _vm = (e.NewValue as MainViewModel)?.Scout ?? e.NewValue as ScoutViewModel;
        if (_vm is not null) _vm.StepFocusRequested += OnStepFocusRequested;
    }

    // -------------------------------------------------------------- keyboard
    /// <summary>Esc closes whichever modal is open and leaves everything as it was.</summary>
    private void OnPreviewKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key != Key.Escape || _vm is null) return;
        if (_vm.IsPowerOffModalOpen) _vm.CancelPowerOff();
        else if (_vm.IsCustomModalOpen) _vm.CancelCustomCommands();
        else if (_vm.IsArmConfirmOpen) _vm.CancelArm();
        else if (_vm.IsSetPasswordOpen) _vm.IsSetPasswordOpen = false;
        else if (_vm.IsAddStepOpen) _vm.IsAddStepOpen = false;
        else return;
        e.Handled = true;
    }

    /// <summary>Alt+Up and Alt+Down on a block are the same two moves as its Up and Down buttons.</summary>
    private void OnBlockKeyDown(object sender, KeyEventArgs e)
    {
        if (_vm is null || sender is not FrameworkElement { DataContext: ScoutStepRow row }) return;
        if (Keyboard.Modifiers != ModifierKeys.Alt) return;
        var key = e.Key == Key.System ? e.SystemKey : e.Key;
        if (key == Key.Up) _vm.MoveUpCommand.Execute(row);
        else if (key == Key.Down) _vm.MoveDownCommand.Execute(row);
        else return;
        e.Handled = true;
    }

    /// <summary>
    /// A click on a block gives it the keyboard focus, so Alt+Up and Alt+Down work on the block that was just clicked. A Border
    /// that is Focusable still takes no focus from the mouse by itself: only a Tab reached it. The event is the bubbling one, so a
    /// click on a box or a button inside the block (which handle their own mouse down and keep their own focus) never comes here.
    /// </summary>
    private void OnBlockMouseDown(object sender, MouseButtonEventArgs e)
    {
        if (sender is not Border { Focusable: true } block) return;
        if (!block.IsKeyboardFocused) block.Focus();
        // Handled, or the click bubbles on to the page's ScrollViewer, which takes the focus for itself when a mouse
        // down reaches it unhandled, and the block loses it again in the same click (seen in the 3.7.0 VM test).
        e.Handled = block.IsKeyboardFocused;
    }

    /// <summary>Enter in the offset box applies the time now and keeps the focus on the block, wherever it moves to.</summary>
    private void OnOffsetKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key != Key.Enter || sender is not TextBox box || box.DataContext is not ScoutStepRow row) return;
        _keepOffsetFocus = row;
        box.GetBindingExpression(TextBox.TextProperty)?.UpdateSource();
        e.Handled = true;
        // The text was unreadable: nothing moved, nothing will ask for the focus, so forget the request.
        Dispatcher.BeginInvoke(DispatcherPriority.Background, new Action(() => _keepOffsetFocus = null));
    }

    // -------------------------------------------------------------- focus after a move
    private void OnStepFocusRequested(ScoutStepRow row, string target)
    {
        // A time that was committed by tabbing away must not pull the focus back; only Enter in the offset box does.
        if (target == "offset" && !ReferenceEquals(_keepOffsetFocus, row)) return;
        _keepOffsetFocus = null;
        Dispatcher.BeginInvoke(DispatcherPriority.Loaded, new Action(() => FocusBlock(row, target)));
    }

    private void FocusBlock(ScoutStepRow row, string target)
    {
        StepsList.UpdateLayout();
        if (StepsList.ItemContainerGenerator.ContainerFromItem(row) is not ContentPresenter presenter) return;
        presenter.ApplyTemplate();
        var template = presenter.ContentTemplate;
        if (template is null) return;
        var block = template.FindName("Block", presenter) as Border;
        var offset = template.FindName("OffsetBox", presenter) as TextBox;
        if (target == "offset" && offset is not null)
        {
            offset.Focus();
            offset.SelectAll();
        }
        else block?.Focus();
        block?.BringIntoView();
    }

    // -------------------------------------------------------------- drag and drop of a block
    private void OnHandleMouseDown(object sender, MouseButtonEventArgs e)
    {
        _dragStart = e.GetPosition(null);
        _dragRow = (sender as FrameworkElement)?.DataContext as ScoutStepRow;
    }

    private void OnHandleMouseMove(object sender, MouseEventArgs e)
    {
        if (e.LeftButton != MouseButtonState.Pressed || _dragRow is null || _vm is null || !_vm.Editable) return;
        var now = e.GetPosition(null);
        if (Math.Abs(now.Y - _dragStart.Y) < SystemParameters.MinimumVerticalDragDistance
            && Math.Abs(now.X - _dragStart.X) < SystemParameters.MinimumHorizontalDragDistance) return;

        var row = _dragRow;
        _dragRow = null;
        try { DragDrop.DoDragDrop((DependencyObject)sender, new DataObject(typeof(ScoutStepRow), row), DragDropEffects.Move); }
        finally { ClearDropTargets(); }
    }

    private void OnBlockDragOver(object sender, DragEventArgs e)
    {
        if (!e.Data.GetDataPresent(typeof(ScoutStepRow)) || (sender as FrameworkElement)?.DataContext is not ScoutStepRow target)
        {
            e.Effects = DragDropEffects.None;
            return;
        }
        var dragged = (ScoutStepRow)e.Data.GetData(typeof(ScoutStepRow))!;
        bool sameRule = _vm?.SelectedRule?.Steps.Contains(dragged) == true && _vm.SelectedRule.Steps.Contains(target);
        e.Effects = sameRule && !ReferenceEquals(dragged, target) ? DragDropEffects.Move : DragDropEffects.None;
        target.IsDropTarget = e.Effects == DragDropEffects.Move;
        e.Handled = true;
        ScrollWhileDragging(e);
    }

    private void OnBlockDragLeave(object sender, DragEventArgs e)
    {
        if ((sender as FrameworkElement)?.DataContext is ScoutStepRow target) target.IsDropTarget = false;
    }

    private void OnBlockDrop(object sender, DragEventArgs e)
    {
        ClearDropTargets();
        if (_vm is null || !e.Data.GetDataPresent(typeof(ScoutStepRow))
            || (sender as FrameworkElement)?.DataContext is not ScoutStepRow target) return;
        var dragged = (ScoutStepRow)e.Data.GetData(typeof(ScoutStepRow))!;
        _vm.DropStep(dragged, target);
        e.Handled = true;
    }

    private void ClearDropTargets()
    {
        if (_vm?.Steps is { } steps)
            foreach (var s in steps) s.IsDropTarget = false;
    }

    /// <summary>A long schedule does not fit on screen: dragging near the top or bottom edge scrolls the page.</summary>
    private void ScrollWhileDragging(DragEventArgs e)
    {
        var viewer = FindAncestor<ScrollViewer>(StepsList);
        if (viewer is null) return;
        double y = e.GetPosition(viewer).Y;
        if (y < 36) viewer.ScrollToVerticalOffset(viewer.VerticalOffset - 18);
        else if (y > viewer.ActualHeight - 36) viewer.ScrollToVerticalOffset(viewer.VerticalOffset + 18);
    }

    // -------------------------------------------------------------- switches that ask first
    private static void Resync(object sender)
        => (sender as ToggleButton)?.GetBindingExpression(ToggleButton.IsCheckedProperty)?.UpdateTarget();

    private void OnCustomCommandsClick(object sender, RoutedEventArgs e)
    {
        _vm?.RequestCustomCommands(!_vm.AllowCustomCommands);
        Resync(sender);   // the modal decides; until it does the switch shows what the file says
    }

    private void OnPowerOffRuleSwitchClick(object sender, RoutedEventArgs e)
    {
        if (_vm?.SelectedRule is { } rule) _vm.RequestPowerOffOnRunningMatch(rule, !rule.PowerOffOnRunningMatch);
        Resync(sender);
    }

    private void OnImmediateClick(object sender, RoutedEventArgs e)
    {
        if (_vm is not null && (sender as FrameworkElement)?.DataContext is ScoutStepRow row) _vm.RequestImmediate(row, !row.Immediate);
        Resync(sender);
    }

    private void OnPickCommandFile(object sender, RoutedEventArgs e)
    {
        if (sender is not FrameworkElement { Tag: ScoutCommandFile file }) return;
        var row = FindDataContext<ScoutStepRow>(sender as DependencyObject);
        if (row is not null) row.CommandText = file.Name;
    }

    // -------------------------------------------------------------- the password boxes
    private void OnSetPasswordClick(object sender, RoutedEventArgs e)
    {
        if (_vm is null) return;
        var result = _vm.SetPassword(_vm.PasswordNeedsCurrent ? CurrentPassword.Password : null, NewPassword.Password, ConfirmPassword.Password);
        if (result.Ok)
        {
            CurrentPassword.Clear();
            NewPassword.Clear();
            ConfirmPassword.Clear();
        }
    }

    // -------------------------------------------------------------- the modals
    private void OnScrimClick(object sender, MouseButtonEventArgs e)
    {
        if (ReferenceEquals(e.OriginalSource, sender) && _vm is not null) _vm.IsAddStepOpen = false;
    }

    private void OnModalCardClick(object sender, MouseButtonEventArgs e) => e.Handled = true;

    /// <summary>A modal opens with the focus on Cancel, so Enter never turns anything on and Esc and Enter both leave it off.</summary>
    private void OnOverlayVisibleChanged(object sender, DependencyPropertyChangedEventArgs e)
    {
        if (e.NewValue is not true || sender is not Grid overlay) return;
        Dispatcher.BeginInvoke(DispatcherPriority.Loaded, new Action(() =>
        {
            var cancel = FindDescendant<Button>(overlay, b => AutomationProperties.GetAutomationId(b) == "ModalCancel");
            if (cancel is not null) { cancel.Focus(); Keyboard.Focus(cancel); }
        }));
    }

    // -------------------------------------------------------------- tree helpers
    private static T? FindAncestor<T>(DependencyObject? from) where T : DependencyObject
    {
        for (var d = from; d is not null; d = VisualTreeHelper.GetParent(d) ?? LogicalTreeHelper.GetParent(d))
            if (d is T found) return found;
        return null;
    }

    private static T? FindDataContext<T>(DependencyObject? from) where T : class
    {
        for (var d = from; d is not null; d = VisualTreeHelper.GetParent(d) ?? LogicalTreeHelper.GetParent(d))
            if (d is FrameworkElement { DataContext: T found }) return found;
        return null;
    }

    private static T? FindDescendant<T>(DependencyObject root, Func<T, bool> match) where T : DependencyObject
    {
        int n = VisualTreeHelper.GetChildrenCount(root);
        for (int i = 0; i < n; i++)
        {
            var child = VisualTreeHelper.GetChild(root, i);
            if (child is T t && match(t)) return t;
            if (FindDescendant(child, match) is { } deeper) return deeper;
        }
        return null;
    }
}
