using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Media;
using BruceEDR.Gui.ViewModels;

namespace BruceEDR.Gui.Views;

/// <summary>
/// The rail's item host: stacks its children top to bottom in <see cref="Nav.OrderProperty"/> order. The TabItems keep their
/// positions in the window (a saved tab, a shortcut and a badge name a tab by that number), so the rail cannot take the order of
/// the TabControl's items; this panel shows them in the order of <c>RailLayout</c> instead, and the headings go with them.
/// Arrow keys follow what is drawn (directional navigation), so the keyboard and the eyes agree.
/// It also scrolls itself (IScrollInfo) in whole rows: the offset is always the top of a row (<see cref="RailSnap"/>), so a short window
/// never rests on a half-cut row or a sliced group heading.
/// </summary>
public sealed class RailPanel : Panel, IScrollInfo
{
    private double[] _tops = Array.Empty<double>();
    private double _heightTotal, _offset, _viewport, _extent;

    private IEnumerable<UIElement> Ordered()
        => InternalChildren.Cast<UIElement>().Select((child, index) => (child, index))
            .OrderBy(p => Nav.GetOrder(p.child)).ThenBy(p => p.index).Select(p => p.child);

    private double Max => RailSnap.MaxOffset(_tops, _heightTotal, _viewport);

    protected override Size MeasureOverride(Size availableSize)
    {
        double width = 0;
        var heights = new List<double>();
        var slot = new Size(availableSize.Width, double.PositiveInfinity);
        foreach (var child in Ordered())
        {
            child.Measure(slot);
            width = Math.Max(width, child.DesiredSize.Width);
            heights.Add(child.DesiredSize.Height);
        }
        _tops = RailSnap.Tops(heights);
        _heightTotal = heights.Sum();
        double viewport = double.IsInfinity(availableSize.Height) ? _heightTotal : availableSize.Height;
        Update(viewport);
        return new Size(double.IsInfinity(availableSize.Width) ? width : availableSize.Width, Math.Min(_heightTotal, viewport));
    }

    protected override Size ArrangeOverride(Size finalSize)
    {
        Update(finalSize.Height);
        int i = 0;
        foreach (var child in Ordered())
        {
            double top = i < _tops.Length ? _tops[i] : 0;
            child.Arrange(new Rect(0, top - _offset, finalSize.Width, child.DesiredSize.Height));
            i++;
        }
        return finalSize;
    }

    /// <summary>Takes the viewport, keeps the offset on a row top, and tells the scroll viewer when anything changed.</summary>
    private void Update(double viewport)
    {
        double max = RailSnap.MaxOffset(_tops, _heightTotal, viewport);
        double offset = RailSnap.Snap(_offset, _tops, max);
        double extent = Math.Max(_heightTotal, max + viewport);
        bool changed = viewport != _viewport || extent != _extent || offset != _offset;
        _viewport = viewport; _extent = extent; _offset = offset;
        if (changed) ScrollOwner?.InvalidateScrollInfo();
    }

    // ------------------------------------------------------------------ IScrollInfo: one row at a time

    public bool CanVerticallyScroll { get; set; } = true;
    public bool CanHorizontallyScroll { get; set; }
    public double ExtentWidth => 0;
    public double ExtentHeight => _extent;
    public double ViewportWidth => ActualWidth;
    public double ViewportHeight => _viewport;
    public double HorizontalOffset => 0;
    public double VerticalOffset => _offset;
    public ScrollViewer? ScrollOwner { get; set; }

    public void SetHorizontalOffset(double offset) { }

    public void SetVerticalOffset(double offset)
    {
        double snapped = RailSnap.Snap(offset, _tops, Max);
        if (snapped == _offset) return;
        _offset = snapped;
        InvalidateArrange();
        ScrollOwner?.InvalidateScrollInfo();
    }

    public void LineUp() => SetVerticalOffset(RailSnap.Previous(_offset, _tops));
    public void LineDown() => SetVerticalOffset(RailSnap.Next(_offset, _tops, Max));
    public void PageUp() => SetVerticalOffset(_offset - _viewport);
    public void PageDown() => SetVerticalOffset(_offset + _viewport);
    public void MouseWheelUp() => LineUp();
    public void MouseWheelDown() => LineDown();
    public void LineLeft() { }
    public void LineRight() { }
    public void PageLeft() { }
    public void PageRight() { }
    public void MouseWheelLeft() { }
    public void MouseWheelRight() { }

    /// <summary>Brings the row that holds <paramref name="visual"/> fully into view, by whole rows.</summary>
    public Rect MakeVisible(Visual visual, Rect rectangle)
    {
        if (visual is not UIElement) return rectangle;
        DependencyObject? at = visual;
        while (at is not null && !ReferenceEquals(VisualTreeHelper.GetParent(at), this)) at = VisualTreeHelper.GetParent(at);
        if (at is not UIElement row) return rectangle;
        int index = Ordered().ToList().IndexOf(row);
        if (index < 0 || index >= _tops.Length) return rectangle;
        double top = _tops[index], bottom = top + row.DesiredSize.Height;
        SetVerticalOffset(RailSnap.Reveal(top, bottom, _offset, _viewport, _tops, Max));
        return new Rect(0, top - _offset, row.RenderSize.Width, row.DesiredSize.Height);
    }
}
