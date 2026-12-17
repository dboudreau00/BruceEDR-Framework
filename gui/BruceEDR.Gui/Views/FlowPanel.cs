using System.Windows;
using System.Windows.Controls;
using BruceEDR.Gui.ViewModels;

namespace BruceEDR.Gui.Views;

/// <summary>
/// A row of cards, fields or columns that wraps instead of overflowing: children sit left to right at their basis width, a
/// child that would pass the right edge starts the next line, and the space left on a line is shared between the children that
/// grow. A child alone on its line fills it. It is the "minmax(0, 1fr) columns that stack when the window narrows" of the
/// reference, without a width state for every page: three cards in a row at 1440 wide, two at 700, one at 400; the rule list
/// beside the rule editor, and below it when the window is narrow; a table row of fields that keeps its columns when there is
/// room and wraps into a form when there is not. The arithmetic is <see cref="FlowLayout"/> (tested); this class measures and
/// arranges.
///
///   Gap            space between children, across and down (18 DIP, the page gap)
///   RowGap         space between lines when it differs from Gap
///   DefaultBasis   width a child asks for when it sets no FlowPanel.Basis (a Width, then a MinWidth, then its own size)
///   DefaultGrow    share of the leftover space a child takes when it sets no FlowPanel.Grow (0 keeps its basis)
///
/// Children that are Collapsed take no place; Hidden ones keep theirs, so a column can stay aligned with its header.
/// </summary>
public sealed class FlowPanel : Panel
{
    public static readonly DependencyProperty GapProperty = DependencyProperty.Register(
        nameof(Gap), typeof(double), typeof(FlowPanel),
        new FrameworkPropertyMetadata(18.0, FrameworkPropertyMetadataOptions.AffectsMeasure));

    public static readonly DependencyProperty RowGapProperty = DependencyProperty.Register(
        nameof(RowGap), typeof(double), typeof(FlowPanel),
        new FrameworkPropertyMetadata(double.NaN, FrameworkPropertyMetadataOptions.AffectsMeasure));

    public static readonly DependencyProperty DefaultBasisProperty = DependencyProperty.Register(
        nameof(DefaultBasis), typeof(double), typeof(FlowPanel),
        new FrameworkPropertyMetadata(double.NaN, FrameworkPropertyMetadataOptions.AffectsMeasure));

    public static readonly DependencyProperty DefaultGrowProperty = DependencyProperty.Register(
        nameof(DefaultGrow), typeof(double), typeof(FlowPanel),
        new FrameworkPropertyMetadata(0.0, FrameworkPropertyMetadataOptions.AffectsMeasure));

    public static readonly DependencyProperty BasisProperty = DependencyProperty.RegisterAttached(
        "Basis", typeof(double), typeof(FlowPanel),
        new FrameworkPropertyMetadata(double.NaN, FrameworkPropertyMetadataOptions.AffectsParentMeasure));

    public static readonly DependencyProperty GrowProperty = DependencyProperty.RegisterAttached(
        "Grow", typeof(double), typeof(FlowPanel),
        new FrameworkPropertyMetadata(double.NaN, FrameworkPropertyMetadataOptions.AffectsParentMeasure));

    public double Gap { get => (double)GetValue(GapProperty); set => SetValue(GapProperty, value); }
    public double RowGap { get => (double)GetValue(RowGapProperty); set => SetValue(RowGapProperty, value); }
    public double DefaultBasis { get => (double)GetValue(DefaultBasisProperty); set => SetValue(DefaultBasisProperty, value); }
    public double DefaultGrow { get => (double)GetValue(DefaultGrowProperty); set => SetValue(DefaultGrowProperty, value); }

    public static double GetBasis(DependencyObject element) => (double)element.GetValue(BasisProperty);
    public static void SetBasis(DependencyObject element, double value) => element.SetValue(BasisProperty, value);
    public static double GetGrow(DependencyObject element) => (double)element.GetValue(GrowProperty);
    public static void SetGrow(DependencyObject element, double value) => element.SetValue(GrowProperty, value);

    private double LineGap => double.IsNaN(RowGap) ? Gap : RowGap;

    private List<UIElement> Visible()
        => InternalChildren.Cast<UIElement>().Where(c => c.Visibility != Visibility.Collapsed).ToList();

    private double BasisOf(UIElement child, double available)
    {
        double basis = GetBasis(child);
        if (double.IsNaN(basis)) basis = DefaultBasis;
        if (double.IsNaN(basis) && child is FrameworkElement fe)
            basis = !double.IsNaN(fe.Width) ? fe.Width : fe.MinWidth;
        if (double.IsNaN(basis) || basis <= 0)
        {
            child.Measure(new Size(available, double.PositiveInfinity));
            basis = child.DesiredSize.Width;
        }
        return basis;
    }

    private double GrowOf(UIElement child)
    {
        double grow = GetGrow(child);
        return double.IsNaN(grow) ? DefaultGrow : grow;
    }

    private (List<UIElement> Children, IReadOnlyList<IReadOnlyList<FlowSlot>> Plan) Place(double width)
    {
        var children = Visible();
        var items = children.Select(c => new FlowItem(BasisOf(c, width), GrowOf(c))).ToList();
        return (children, FlowLayout.Plan(items, width, Gap));
    }

    protected override Size MeasureOverride(Size availableSize)
    {
        double width = availableSize.Width;
        var (children, plan) = Place(width);
        double height = 0, widest = 0;
        for (int i = 0; i < plan.Count; i++)
        {
            double lineHeight = 0, lineWidth = Gap * Math.Max(0, plan[i].Count - 1);
            foreach (var slot in plan[i])
            {
                var child = children[slot.Index];
                child.Measure(new Size(slot.Width, double.PositiveInfinity));
                lineHeight = Math.Max(lineHeight, child.DesiredSize.Height);
                lineWidth += slot.Width;
            }
            widest = Math.Max(widest, lineWidth);
            height += lineHeight + (i > 0 ? LineGap : 0);
        }
        return new Size(double.IsInfinity(width) ? widest : width, height);
    }

    protected override Size ArrangeOverride(Size finalSize)
    {
        var (children, plan) = Place(finalSize.Width);
        double top = 0;
        for (int i = 0; i < plan.Count; i++)
        {
            double lineHeight = 0;
            foreach (var slot in plan[i])
            {
                var child = children[slot.Index];
                child.Measure(new Size(slot.Width, double.PositiveInfinity));
                lineHeight = Math.Max(lineHeight, child.DesiredSize.Height);
            }
            double left = 0;
            foreach (var slot in plan[i])
            {
                children[slot.Index].Arrange(new Rect(left, top, slot.Width, lineHeight));
                left += slot.Width + Gap;
            }
            top += lineHeight + (i < plan.Count - 1 ? LineGap : 0);
        }
        return new Size(finalSize.Width, top);
    }
}
