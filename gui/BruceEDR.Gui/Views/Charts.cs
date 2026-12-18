using System.Globalization;
using System.Windows;
using System.Windows.Input;
using System.Windows.Media;
using BruceEDR.Gui.ViewModels;

namespace BruceEDR.Gui.Views;

/// <summary>Brushes and text helpers shared by the drawn charts, read from the theme.</summary>
internal static class ChartInk
{
    public static Brush Get(FrameworkElement e, string key, Color fallback)
        => e.TryFindResource(key) as Brush ?? Frozen(new SolidColorBrush(fallback));

    public static Brush Frozen(Brush b) { b.Freeze(); return b; }

    public static Brush WithAlpha(Brush b, byte alpha)
    {
        if (b is not SolidColorBrush s) return b;
        return Frozen(new SolidColorBrush(Color.FromArgb(alpha, s.Color.R, s.Color.G, s.Color.B)));
    }

    public static FormattedText Text(FrameworkElement e, string s, double size, Brush brush, bool mono = false, FontWeight? weight = null)
    {
        var family = (e.TryFindResource(mono ? "Font.Data" : "Font.Ui") as FontFamily) ?? new FontFamily("Segoe UI");
        return new FormattedText(s, CultureInfo.CurrentCulture, FlowDirection.LeftToRight,
            new Typeface(family, FontStyles.Normal, weight ?? FontWeights.Normal, FontStretches.Normal),
            size, brush, VisualTreeHelper.GetDpi(e).PixelsPerDip);
    }
}

/// <summary>A small filled line of recent samples, newest on the right.</summary>
public sealed class Sparkline : FrameworkElement
{
    public static readonly DependencyProperty ValuesProperty = DependencyProperty.Register(
        nameof(Values), typeof(IReadOnlyList<double>), typeof(Sparkline),
        new FrameworkPropertyMetadata(null, FrameworkPropertyMetadataOptions.AffectsRender));

    public IReadOnlyList<double>? Values
    {
        get => (IReadOnlyList<double>?)GetValue(ValuesProperty);
        set => SetValue(ValuesProperty, value);
    }

    public static readonly DependencyProperty StrokeProperty = DependencyProperty.Register(
        nameof(Stroke), typeof(Brush), typeof(Sparkline),
        new FrameworkPropertyMetadata(null, FrameworkPropertyMetadataOptions.AffectsRender));

    public Brush? Stroke
    {
        get => (Brush?)GetValue(StrokeProperty);
        set => SetValue(StrokeProperty, value);
    }

    protected override void OnRender(DrawingContext dc)
    {
        double w = ActualWidth, h = ActualHeight;
        var values = Values;
        if (w <= 2 || h <= 2 || values is null || values.Count < 2) return;

        var stroke = (Stroke as SolidColorBrush)
                  ?? (ChartInk.Get(this, "Brush.Accent", Color.FromRgb(0x7C, 0x6C, 0xFF)) as SolidColorBrush)
                  ?? new SolidColorBrush(Color.FromRgb(0x7C, 0x6C, 0xFF));
        double max = Math.Max(values.Max(), 1e-9);
        double step = w / (values.Count - 1);
        Point P(int i) => new(i * step, h - 1.5 - (values[i] / max) * (h - 3));

        var line = new StreamGeometry();
        using (var ctx = line.Open())
        {
            ctx.BeginFigure(P(0), false, false);
            for (int i = 1; i < values.Count; i++) ctx.LineTo(P(i), true, true);
        }
        line.Freeze();

        var area = new StreamGeometry();
        using (var ctx = area.Open())
        {
            ctx.BeginFigure(new Point(0, h), true, true);
            for (int i = 0; i < values.Count; i++) ctx.LineTo(P(i), false, true);
            ctx.LineTo(new Point(w, h), false, true);
        }
        area.Freeze();

        var c = stroke.Color;
        var fill = new LinearGradientBrush(Color.FromArgb(0x55, c.R, c.G, c.B), Color.FromArgb(0x00, c.R, c.G, c.B), 90);
        fill.Freeze();
        dc.DrawGeometry(fill, null, area);
        var pen = new Pen(stroke, 1.5) { LineJoin = PenLineJoin.Round };
        pen.Freeze();
        dc.DrawGeometry(null, pen, line);
        dc.DrawEllipse(stroke, null, P(values.Count - 1), 2.5, 2.5);
    }
}

/// <summary>
/// Activity per time slice as two lines with an area under the first: every event, and the contain verdicts and warnings among them.
/// The four levels of a slice stay in the hover readout. Drawn in one pass rather than templated, because it repaints on every refresh tick.
/// </summary>
public sealed class TimelineChart : FrameworkElement
{
    public static readonly DependencyProperty BucketsProperty = DependencyProperty.Register(
        nameof(Buckets), typeof(IReadOnlyList<ActivityBucket>), typeof(TimelineChart),
        new FrameworkPropertyMetadata(null, FrameworkPropertyMetadataOptions.AffectsRender));

    public IReadOnlyList<ActivityBucket>? Buckets
    {
        get => (IReadOnlyList<ActivityBucket>?)GetValue(BucketsProperty);
        set => SetValue(BucketsProperty, value);
    }

    public static readonly DependencyProperty ShowAxisProperty = DependencyProperty.Register(
        nameof(ShowAxis), typeof(bool), typeof(TimelineChart),
        new FrameworkPropertyMetadata(true, FrameworkPropertyMetadataOptions.AffectsRender));

    public bool ShowAxis
    {
        get => (bool)GetValue(ShowAxisProperty);
        set => SetValue(ShowAxisProperty, value);
    }

    private int _hover = -1;
    private const double AxisHeight = 18;
    private const double LabelWidth = 30;

    public TimelineChart() => ClipToBounds = true;

    protected override void OnRender(DrawingContext dc)
    {
        double w = ActualWidth, h = ActualHeight;
        if (w <= 10 || h <= 10) return;
        dc.DrawRectangle(Brushes.Transparent, null, new Rect(0, 0, w, h));

        var buckets = Buckets;
        double left = ShowAxis ? LabelWidth : 0;
        double top0 = ShowAxis ? 9 : 3;
        double plotH = h - (ShowAxis ? AxisHeight : 0) - top0 - 3;
        double plotW = w - left - 6;
        if (plotW <= 2 || plotH <= 2) return;
        var grid = ChartInk.Get(this, "Brush.LineSoft", Color.FromRgb(0x22, 0x26, 0x32));
        var faint = ChartInk.Get(this, "Brush.Faint", Color.FromRgb(0x91, 0x9B, 0xB4));
        var gridPen = new Pen(grid, 1) { DashStyle = new DashStyle(new double[] { 3, 4 }, 0) };
        gridPen.Freeze();

        int max = buckets is null || buckets.Count == 0 ? 0 : buckets.Max(b => b.Total);
        int top = NiceCeiling(Math.Max(max, 4));

        for (int i = 0; i <= 2; i++)
        {
            double y = Math.Round(top0 + plotH - plotH * i / 2.0) + 0.5;
            dc.DrawLine(gridPen, new Point(left, y), new Point(w, y));
            if (ShowAxis)
            {
                var label = ChartInk.Text(this, (top * i / 2).ToString(CultureInfo.CurrentCulture), 9.5, faint, mono: true);
                dc.DrawText(label, new Point(left - label.Width - 6, y - label.Height / 2));
            }
        }

        if (buckets is null || buckets.Count == 0) return;

        var events = ChartInk.Get(this, "Brush.Accent", Color.FromRgb(0x90, 0x78, 0xFA));
        var flagged = ChartInk.Get(this, "Brush.Watch", Color.FromRgb(0xF5, 0xBD, 0x6A));
        double step = buckets.Count > 1 ? plotW / (buckets.Count - 1) : plotW;
        double baseline = top0 + plotH;
        Point P(int i, int v) => new(left + i * step, baseline - plotH * Math.Min(v, top) / top);

        // The area under the events line first, then the two lines over it.
        var area = new StreamGeometry();
        using (var ctx = area.Open())
        {
            ctx.BeginFigure(new Point(left, baseline), true, true);
            for (int i = 0; i < buckets.Count; i++) ctx.LineTo(P(i, buckets[i].Total), false, false);
            ctx.LineTo(new Point(left + (buckets.Count - 1) * step, baseline), false, false);
        }
        area.Freeze();
        var tint = (events as SolidColorBrush)?.Color ?? Color.FromRgb(0x90, 0x78, 0xFA);
        var wash = new LinearGradientBrush(Color.FromArgb(0x58, tint.R, tint.G, tint.B), Color.FromArgb(0x00, tint.R, tint.G, tint.B), 90);
        wash.Freeze();
        dc.DrawGeometry(wash, null, area);

        StreamGeometry Line(Func<ActivityBucket, int> value)
        {
            var g = new StreamGeometry();
            using (var ctx = g.Open())
            {
                ctx.BeginFigure(P(0, value(buckets[0])), false, false);
                for (int i = 1; i < buckets.Count; i++) ctx.LineTo(P(i, value(buckets[i])), true, true);
            }
            g.Freeze();
            return g;
        }
        var flagPen = new Pen(flagged, 1.5) { LineJoin = PenLineJoin.Round };
        flagPen.Freeze();
        var eventPen = new Pen(events, 1.75) { LineJoin = PenLineJoin.Round };
        eventPen.Freeze();
        dc.DrawGeometry(null, flagPen, Line(b => b.Threat + b.Warn));
        dc.DrawGeometry(null, eventPen, Line(b => b.Total));

        if (_hover >= 0 && _hover < buckets.Count)
        {
            var b = buckets[_hover];
            double x = left + _hover * step;
            var rule = new Pen(ChartInk.WithAlpha(faint, 0x90), 1) { DashStyle = new DashStyle(new double[] { 2, 3 }, 0) };
            rule.Freeze();
            dc.DrawLine(rule, new Point(x, top0), new Point(x, baseline));
            dc.DrawEllipse(flagged, null, P(_hover, b.Threat + b.Warn), 3.5, 3.5);
            dc.DrawEllipse(events, null, P(_hover, b.Total), 3.5, 3.5);
        }

        if (!ShowAxis) return;
        int every = Math.Max(1, buckets.Count / 4);
        for (int i = 0; i < buckets.Count; i += every)
        {
            var label = ChartInk.Text(this, buckets[i].StartLocal.ToString("HH:mm:ss", CultureInfo.CurrentCulture), 9.5, faint, mono: true);
            double lx = Math.Clamp(left + i * step - label.Width / 2, left, Math.Max(left, w - label.Width));
            dc.DrawText(label, new Point(lx, baseline + 4));
        }
    }

    private static int NiceCeiling(int v)
    {
        foreach (int n in new[] { 4, 6, 8, 10, 20, 40, 60, 100, 200, 400, 1000 })
            if (v <= n) return n;
        return (int)Math.Ceiling(v / 1000.0) * 1000;
    }

    protected override void OnMouseMove(MouseEventArgs e)
    {
        base.OnMouseMove(e);
        var buckets = Buckets;
        if (buckets is null || buckets.Count == 0) return;
        double left = ShowAxis ? LabelWidth : 0;
        double plotW = ActualWidth - left - 6;
        if (plotW <= 0) return;
        double step = buckets.Count > 1 ? plotW / (buckets.Count - 1) : plotW;
        int ix = (int)Math.Round((e.GetPosition(this).X - left) / step);
        ix = ix < 0 || ix >= buckets.Count ? -1 : ix;
        if (ix == _hover) return;
        _hover = ix;
        if (ix >= 0)
        {
            var b = buckets[ix];
            ToolTip = $"{b.StartLocal:HH:mm:ss}  ·  {b.Total} event{(b.Total == 1 ? "" : "s")}\n" +
                      $"contain verdict {b.Threat}   warn {b.Warn}   action {b.Action}   info {b.Info}";
        }
        else ToolTip = null;
        InvalidateVisual();
    }

    protected override void OnMouseLeave(MouseEventArgs e)
    {
        base.OnMouseLeave(e);
        _hover = -1;
        ToolTip = null;
        InvalidateVisual();
    }
}

/// <summary>
/// Radial score gauge with ticks at the warn and contain thresholds. Scores are not capped,
/// so the arc fills at 100 and the number carries the rest.
/// </summary>
public sealed class ScoreRing : FrameworkElement
{
    public static readonly DependencyProperty ValueProperty = DependencyProperty.Register(
        nameof(Value), typeof(int), typeof(ScoreRing),
        new FrameworkPropertyMetadata(0, FrameworkPropertyMetadataOptions.AffectsRender));
    public int Value { get => (int)GetValue(ValueProperty); set => SetValue(ValueProperty, value); }

    public static readonly DependencyProperty WarnAtProperty = DependencyProperty.Register(
        nameof(WarnAt), typeof(int), typeof(ScoreRing),
        new FrameworkPropertyMetadata(40, FrameworkPropertyMetadataOptions.AffectsRender));
    public int WarnAt { get => (int)GetValue(WarnAtProperty); set => SetValue(WarnAtProperty, value); }

    public static readonly DependencyProperty ContainAtProperty = DependencyProperty.Register(
        nameof(ContainAt), typeof(int), typeof(ScoreRing),
        new FrameworkPropertyMetadata(70, FrameworkPropertyMetadataOptions.AffectsRender));
    public int ContainAt { get => (int)GetValue(ContainAtProperty); set => SetValue(ContainAtProperty, value); }

    public static readonly DependencyProperty SeverityProperty = DependencyProperty.Register(
        nameof(Severity), typeof(string), typeof(ScoreRing),
        new FrameworkPropertyMetadata("watch", FrameworkPropertyMetadataOptions.AffectsRender));
    public string Severity { get => (string)GetValue(SeverityProperty); set => SetValue(SeverityProperty, value); }

    public static readonly DependencyProperty CaptionProperty = DependencyProperty.Register(
        nameof(Caption), typeof(string), typeof(ScoreRing),
        new FrameworkPropertyMetadata("score", FrameworkPropertyMetadataOptions.AffectsRender));
    public string Caption { get => (string)GetValue(CaptionProperty); set => SetValue(CaptionProperty, value); }

    public static readonly DependencyProperty ShowTicksProperty = DependencyProperty.Register(
        nameof(ShowTicks), typeof(bool), typeof(ScoreRing),
        new FrameworkPropertyMetadata(true, FrameworkPropertyMetadataOptions.AffectsRender));
    public bool ShowTicks { get => (bool)GetValue(ShowTicksProperty); set => SetValue(ShowTicksProperty, value); }

    private const double Sweep = 270;
    private const double StartAngle = 135;

    protected override void OnRender(DrawingContext dc)
    {
        double size = Math.Min(ActualWidth, ActualHeight);
        if (size <= 14) return;
        var c = new Point(ActualWidth / 2, ActualHeight / 2);
        double thickness = Math.Max(4, size * 0.09);
        double r = size / 2 - thickness / 2 - 1;
        if (r <= 1) return;

        var track = ChartInk.Get(this, "Brush.InkRaised", Color.FromRgb(0x0B, 0x0E, 0x18));
        var line = ChartInk.Get(this, "Brush.Line", Color.FromRgb(0x23, 0x29, 0x38));
        var fill = Severity switch
        {
            "threat" => ChartInk.Get(this, "Brush.Threat", Color.FromRgb(0xF2, 0x55, 0x5A)),
            "safe" => ChartInk.Get(this, "Brush.Safe", Color.FromRgb(0x34, 0xD3, 0x99)),
            "accent" => ChartInk.Get(this, "Brush.Accent", Color.FromRgb(0x7C, 0x6C, 0xFF)),
            "ended" => ChartInk.Get(this, "Brush.Mist", Color.FromRgb(0xA4, 0xAC, 0xC2)),
            // A program a trusted publisher signed is neither a threat nor healthy news: grey, never the green of "all clear".
            "neutral" => ChartInk.Get(this, "Brush.Mist", Color.FromRgb(0xA4, 0xAC, 0xC2)),
            _ => ChartInk.Get(this, "Brush.Watch", Color.FromRgb(0xF2, 0xB3, 0x3D)),
        };

        var trackPen = new Pen(track, thickness) { StartLineCap = PenLineCap.Round, EndLineCap = PenLineCap.Round };
        trackPen.Freeze();
        dc.DrawGeometry(null, trackPen, Arc(c, r, 0, 1));

        double frac = Math.Clamp(Value / 100.0, 0, 1);
        if (frac > 0)
        {
            var glow = new Pen(ChartInk.WithAlpha(fill, 0x30), thickness + 6) { StartLineCap = PenLineCap.Round, EndLineCap = PenLineCap.Round };
            glow.Freeze();
            dc.DrawGeometry(null, glow, Arc(c, r, 0, frac));
            var pen = new Pen(fill, thickness) { StartLineCap = PenLineCap.Round, EndLineCap = PenLineCap.Round };
            pen.Freeze();
            dc.DrawGeometry(null, pen, Arc(c, r, 0, frac));
        }

        var tickPen = new Pen(line, 1.5);
        tickPen.Freeze();
        foreach (int t in ShowTicks ? new[] { WarnAt, ContainAt } : Array.Empty<int>())
        {
            double a = (StartAngle + Sweep * Math.Clamp(t / 100.0, 0, 1)) * Math.PI / 180;
            var inner = new Point(c.X + Math.Cos(a) * (r - thickness * 0.9), c.Y + Math.Sin(a) * (r - thickness * 0.9));
            var outer = new Point(c.X + Math.Cos(a) * (r + thickness * 0.9), c.Y + Math.Sin(a) * (r + thickness * 0.9));
            dc.DrawLine(tickPen, inner, outer);
        }

        var paper = ChartInk.Get(this, "Brush.Paper", Color.FromRgb(0xE8, 0xEC, 0xF5));
        var faint = ChartInk.Get(this, "Brush.Faint", Color.FromRgb(0x5C, 0x64, 0x79));
        var value = ChartInk.Text(this, Value.ToString(CultureInfo.CurrentCulture), size * 0.27, paper, mono: true, FontWeights.SemiBold);
        var caption = ChartInk.Text(this, Caption, size * 0.1, faint, mono: true);
        double block = value.Height + caption.Height * 0.8;
        dc.DrawText(value, new Point(c.X - value.Width / 2, c.Y - block / 2));
        dc.DrawText(caption, new Point(c.X - caption.Width / 2, c.Y - block / 2 + value.Height * 0.92));
    }

    private static Geometry Arc(Point c, double r, double from, double to)
    {
        double a0 = (StartAngle + Sweep * from) * Math.PI / 180;
        double a1 = (StartAngle + Sweep * to) * Math.PI / 180;
        var p0 = new Point(c.X + Math.Cos(a0) * r, c.Y + Math.Sin(a0) * r);
        var p1 = new Point(c.X + Math.Cos(a1) * r, c.Y + Math.Sin(a1) * r);
        var g = new StreamGeometry();
        using (var ctx = g.Open())
        {
            ctx.BeginFigure(p0, false, false);
            ctx.ArcTo(p1, new Size(r, r), 0, Sweep * (to - from) > 180, SweepDirection.Clockwise, true, false);
        }
        g.Freeze();
        return g;
    }
}
