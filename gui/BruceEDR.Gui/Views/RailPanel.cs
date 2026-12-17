using System.Windows;
using System.Windows.Controls;

namespace BruceEDR.Gui.Views;

/// <summary>
/// The rail's item host: stacks its children top to bottom in <see cref="Nav.OrderProperty"/> order. The TabItems keep their
/// positions in the window (a saved tab, a shortcut and a badge name a tab by that number), so the rail cannot take the order of
/// the TabControl's items; this panel shows them in the order of <c>RailLayout</c> instead, and the headings go with them.
/// Arrow keys follow what is drawn (directional navigation), so the keyboard and the eyes agree.
/// </summary>
public sealed class RailPanel : Panel
{
    private IEnumerable<UIElement> Ordered()
        => InternalChildren.Cast<UIElement>().Select((child, index) => (child, index))
            .OrderBy(p => Nav.GetOrder(p.child)).ThenBy(p => p.index).Select(p => p.child);

    protected override Size MeasureOverride(Size availableSize)
    {
        double width = 0, height = 0;
        var slot = new Size(availableSize.Width, double.PositiveInfinity);
        foreach (var child in Ordered())
        {
            child.Measure(slot);
            width = Math.Max(width, child.DesiredSize.Width);
            height += child.DesiredSize.Height;
        }
        return new Size(double.IsInfinity(availableSize.Width) ? width : availableSize.Width, height);
    }

    protected override Size ArrangeOverride(Size finalSize)
    {
        double top = 0;
        foreach (var child in Ordered())
        {
            double height = child.DesiredSize.Height;
            child.Arrange(new Rect(0, top, finalSize.Width, height));
            top += height;
        }
        return new Size(finalSize.Width, Math.Max(top, 0));
    }
}
