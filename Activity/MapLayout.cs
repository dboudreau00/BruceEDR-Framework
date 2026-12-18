namespace BruceEDR.Activity;

public enum MapKind { Root, Process, Group, File, More }

/// <summary>One node of a mind map, with no WPF in it so the builders and the layouts can be tested.
/// The canvas draws these; <see cref="X"/> and <see cref="Y"/> are the centre, set by <see cref="MapLayout"/>.</summary>
public sealed class MapNode
{
    public string Key { get; init; } = "";
    public MapKind Kind { get; init; }
    public string Label { get; set; } = "";
    public string Sub { get; set; } = "";
    /// <summary>One to three characters drawn in the node's disc: a process's initial, a file's extension.</summary>
    public string Mark { get; set; } = "";
    /// <summary>
    /// The colour: processes use threat | watch | safe | info; files use ember (melted) | watch (ran then
    /// deleted) | drop | deleted | renamed | created; groups take the strongest of their children.
    /// </summary>
    public string Level { get; set; } = "info";
    /// <summary>Exited, or deleted: drawn faded.</summary>
    public bool Ghost { get; set; }
    /// <summary>A melted file: drawn dripping.</summary>
    public bool Melt { get; set; }
    public bool Strike { get; set; }
    /// <summary>Small text on the right of the node: a score, or the count a collapsed branch is hiding.</summary>
    public string Badge { get; set; } = "";
    public object? Tag { get; set; }
    public MapNode? Parent { get; private set; }
    public List<MapNode> Children { get; } = new();
    public bool Collapsed { get; set; }

    /// <summary>Descendants left out of the drawing because this node is collapsed.</summary>
    public int Hidden { get; internal set; }
    public int Depth { get; internal set; }
    /// <summary>Radial layout: where on the circle, in radians.</summary>
    public double Angle { get; internal set; }

    // layout output
    public double X { get; internal set; }
    public double Y { get; internal set; }
    public double Width { get; internal set; }
    public double Height { get; internal set; }

    public MapNode Add(MapNode child)
    {
        child.Parent = this;
        Children.Add(child);
        return child;
    }

    /// <summary>Visible children: none while collapsed.</summary>
    public IReadOnlyList<MapNode> Shown => Collapsed ? Array.Empty<MapNode>() : Children;

    public int Count()
    {
        int n = 1;
        foreach (var c in Children) n += c.Count();
        return n;
    }

    public IEnumerable<MapNode> Walk(bool includeHidden = false)
    {
        yield return this;
        foreach (var c in includeHidden ? Children : Shown)
            foreach (var d in c.Walk(includeHidden)) yield return d;
    }
}

public readonly record struct MapBounds(double Left, double Top, double Right, double Bottom)
{
    public double Width => Right - Left;
    public double Height => Bottom - Top;
    public static MapBounds Empty => new(0, 0, 0, 0);
}

/// <summary>Flow runs left to right like an org chart, Outline is one row per node with each level
/// indented (a chain of eight processes stays as narrow as one), Radial is the mind map.</summary>
public enum MapShape { Flow, Outline, Radial }

/// <summary>
/// Places the nodes of a map. Three shapes (see <see cref="MapShape"/>). All lay out only the
/// visible nodes (a collapsed node's children are left out) and all are deterministic.
/// </summary>
public static class MapLayout
{
    /// <summary>
    /// A compact Flow: a node is at most <see cref="NodeMaxWidth"/> wide (its text is cut with an ellipsis, never widened for), the gap between
    /// two columns shows a connector, and the rows touch closely, so a typical map fits the card at a scale the names can be read at
    /// (six processes in a chain: 6 x 140 + 5 x 20 = 940 DIP, which a 790 DIP card fits at 0.75, so a 15 DIP name lands on screen at 11 px).
    /// </summary>
    public const double ColumnGap = 20;
    public const double RowGap = 8;
    public const double NodeMinWidth = 100;
    public const double NodeMaxWidth = 140;
    /// <summary>Every node is this tall (the reference's rows), whatever its kind.</summary>
    public const double NodeHeight = 52;
    /// <summary>Space right of a node's text.</summary>
    public const double NodeTrail = 8;

    /// <summary>Space left of a node's text: the padding, the squared avatar (or a file's extension tag) and the gap after it.</summary>
    public static double NodeLead(MapKind kind) => kind switch { MapKind.Root => 45, MapKind.File => 45, _ => 41 };

    /// <summary>The widest a node's text can be: what is left of <see cref="NodeMaxWidth"/> after the lead and the trail.</summary>
    public static double TextCap(MapKind kind) => NodeMaxWidth - NodeLead(kind) - NodeTrail;

    /// <summary>A node's width for the text it holds (the wider of its two lines), kept between the least and the most.</summary>
    public static double NodeWidth(MapKind kind, double textWidth)
        => Math.Clamp(NodeLead(kind) + Math.Min(textWidth, TextCap(kind)) + NodeTrail, NodeMinWidth, NodeMaxWidth);
    /// <summary>How far each level of an outline steps in, and how far a child's disc sits from its parent's.</summary>
    public const double Indent = 40;
    public const double OutlineRowGap = 10;
    /// <summary>Where a parent's connector leaves an outline row: the centre of its disc.</summary>
    public const double OutlineTrunk = 22;

    /// <summary>
    /// Radial puts every leaf on one ring, so its world grows with the leaves: 3,000 files make a picture 183,000 px
    /// across, which nothing can fit on a screen or draw quickly. Above this many nodes a radial map is laid out as an outline.
    /// </summary>
    public const int RadialMaxNodes = 300;

    /// <summary>The shape a map of <paramref name="nodeCount"/> nodes is really laid out in.</summary>
    public static MapShape EffectiveShape(MapShape shape, int nodeCount)
        => shape == MapShape.Radial && nodeCount > RadialMaxNodes ? MapShape.Outline : shape;

    public static MapBounds Arrange(MapShape shape, MapNode root, Func<MapNode, (double Width, double Height)> measure) => EffectiveShape(shape, root.Walk().Count()) switch
    {
        MapShape.Outline => Outline(root, measure),
        MapShape.Radial => Radial(root, measure),
        _ => Tree(root, measure)
    };

    public static MapBounds Outline(MapNode root, Func<MapNode, (double Width, double Height)> measure)
    {
        Prepare(root, 0, measure, new List<double>());
        double cursor = 0;
        Place(root);
        return Bounds(root);

        void Place(MapNode n)
        {
            n.X = n.Depth * Indent + n.Width / 2;
            n.Y = cursor + n.Height / 2;
            cursor += n.Height + OutlineRowGap;
            foreach (var c in n.Shown) Place(c);
        }
    }

    public static MapBounds Tree(MapNode root, Func<MapNode, (double Width, double Height)> measure)
    {
        var levels = new List<double>();
        Prepare(root, 0, measure, levels);

        var x = new double[levels.Count];
        double at = 0;
        for (int d = 0; d < levels.Count; d++) { x[d] = at; at += levels[d] + ColumnGap; }

        double cursor = 0;
        Place(root);
        return Bounds(root);

        void Place(MapNode n)
        {
            n.X = x[n.Depth] + levels[n.Depth] / 2;
            if (n.Shown.Count == 0)
            {
                n.Y = cursor + n.Height / 2;
                cursor += n.Height + RowGap;
                return;
            }
            foreach (var c in n.Shown) Place(c);
            n.Y = (n.Shown[0].Y + n.Shown[^1].Y) / 2;
        }
    }

    public static MapBounds Radial(MapNode root, Func<MapNode, (double Width, double Height)> measure)
    {
        var widths = new List<double>();
        Prepare(root, 0, measure, widths);
        var nodes = root.Walk().ToList();
        var rings = Enumerable.Range(0, widths.Count).Select(d => nodes.Where(n => n.Depth == d).ToList()).ToList();
        var maxW = rings.Select(r => r.Max(n => n.Width)).ToArray();
        var maxH = rings.Select(r => r.Max(n => n.Height)).ToArray();

        // A subtree gets a slice of the circle in proportion to its leaves. How far out each ring then sits comes
        // from the boxes themselves: two nodes clear each other when they are far enough apart across OR down,
        // so a ring needs a wide circle only where its neighbours run side by side (near the top and bottom) and
        // a small one where they stack (near the left and right). Which way the map is turned decides how much
        // of the ring is which, so it is tried at several angles and the tightest one is kept.
        var leaves = new Dictionary<MapNode, int>();
        Count(root);

        double[] best = Array.Empty<double>();
        double bestPhase = 0;
        for (double phase = 0; phase <= Math.PI + 1e-9; phase += Math.PI / 16)
        {
            var radii = Radii(phase);
            if (best.Length == 0 || radii[^1] < best[^1] - 1e-6) { best = radii; bestPhase = phase; }
        }
        Assign(root, bestPhase, bestPhase + 2 * Math.PI);
        var radius = best;

        // The ring maths looks at neighbours on a ring and at the ray out to the ring before; a node on another
        // ring at a slant can still clip, so any overlap left is cured by opening the circle a little at a time.
        for (int tries = 0; tries < 16; tries++)
        {
            foreach (var n in nodes)
            {
                n.X = radius[n.Depth] * Math.Cos(n.Angle);
                n.Y = radius[n.Depth] * Math.Sin(n.Angle);
            }
            if (nodes.Count > 1500 || !Overlaps(nodes)) break;
            for (int d = 1; d < radius.Length; d++) radius[d] *= 1.12;
        }
        return Bounds(root);

        double[] Radii(double phase)
        {
            Assign(root, phase, phase + 2 * Math.PI);
            var r = new double[rings.Count];
            for (int d = 1; d < rings.Count; d++)
            {
                var ring = rings[d];   // already in walk order, which is angle order: no sorting per try
                double sw = (maxW[d - 1] + maxW[d]) / 2 + 28, sh = (maxH[d - 1] + maxH[d]) / 2 + 22;
                double step = 0;
                foreach (var n in ring)
                {
                    double c = Math.Abs(Math.Cos(n.Angle)), s = Math.Abs(Math.Sin(n.Angle));
                    step = Math.Max(step, Math.Min(c > 1e-6 ? sw / c : double.MaxValue, s > 1e-6 ? sh / s : double.MaxValue));
                }
                double need = 0;
                for (int i = 0; i < ring.Count; i++)
                    for (int k = 1; k <= 2 && k < ring.Count; k++)
                    {
                        var a = ring[i]; var b = ring[(i + k) % ring.Count];
                        double ax = Math.Abs(Math.Cos(a.Angle) - Math.Cos(b.Angle)), ay = Math.Abs(Math.Sin(a.Angle) - Math.Sin(b.Angle));
                        if (ax < 1e-9 && ay < 1e-9) continue;
                        double w = (a.Width + b.Width) / 2 + 14, h = (a.Height + b.Height) / 2 + 10;
                        need = Math.Max(need, Math.Min(ax > 1e-9 ? w / ax : double.MaxValue, ay > 1e-9 ? h / ay : double.MaxValue));
                    }
                r[d] = Math.Max(r[d - 1] + step, need);
            }
            return r;
        }

        int Count(MapNode n)
        {
            int l = n.Shown.Count == 0 ? 1 : n.Shown.Sum(Count);
            leaves[n] = l;
            return l;
        }

        void Assign(MapNode n, double from, double to)
        {
            n.Angle = (from + to) / 2;
            if (n.Shown.Count == 0) return;
            double span = to - from, total = leaves[n], a = from;
            foreach (var c in n.Shown)
            {
                double part = span * leaves[c] / total;
                Assign(c, a, a + part);
                a += part;
            }
        }
    }

    /// <summary>Sweep over the nodes sorted by left edge: a node only needs checking against those that start before its right edge.</summary>
    private static bool Overlaps(IReadOnlyList<MapNode> nodes)
    {
        var sorted = nodes.OrderBy(n => n.X - n.Width / 2).ToArray();
        for (int i = 0; i < sorted.Length; i++)
        {
            var a = sorted[i];
            double aRight = a.X + a.Width / 2;
            for (int j = i + 1; j < sorted.Length; j++)
            {
                var b = sorted[j];
                if (b.X - b.Width / 2 >= aRight + 2) break;
                if (Math.Abs(a.X - b.X) < (a.Width + b.Width) / 2 + 2 &&
                    Math.Abs(a.Y - b.Y) < (a.Height + b.Height) / 2 + 2)
                    return true;
            }
        }
        return false;
    }

    private static void Prepare(MapNode n, int depth, Func<MapNode, (double Width, double Height)> measure, List<double> widths)
    {
        n.Depth = depth;
        n.Hidden = n.Collapsed ? n.Children.Sum(c => c.Count()) : 0;   // before measuring: the badge shows it
        var (w, h) = measure(n);
        n.Width = w;
        n.Height = h;
        while (widths.Count <= depth) widths.Add(0);
        if (w > widths[depth]) widths[depth] = w;
        foreach (var c in n.Shown) Prepare(c, depth + 1, measure, widths);
    }

    public static MapBounds Bounds(MapNode root)
    {
        double l = double.MaxValue, t = double.MaxValue, r = double.MinValue, b = double.MinValue;
        foreach (var n in root.Walk())
        {
            l = Math.Min(l, n.X - n.Width / 2); r = Math.Max(r, n.X + n.Width / 2);
            t = Math.Min(t, n.Y - n.Height / 2); b = Math.Max(b, n.Y + n.Height / 2);
        }
        return l > r ? MapBounds.Empty : new MapBounds(l, t, r, b);
    }
}

/// <summary>The sentences a map's banner adds on top of what its builder says.</summary>
public static class MapNotes
{
    /// <summary>
    /// The sentence for a map that is empty only because every file in the run was created and nothing else happened to it
    /// (the Created chip is off by default), or "" when that is not why it is empty. A replay's files are usually all
    /// "created", so the file map opened on "0 files shown" with the answer one click away and unmentioned.
    /// </summary>
    public static string CreatedOnly(int shown, bool runHasFiles, bool searching, bool focused, bool createdChipOn, int createdCount)
        => shown == 0 && runHasFiles && !searching && !focused && !createdChipOn && createdCount > 0
            ? $"No melted, deleted or renamed files here. {createdCount:N0} file{(createdCount == 1 ? " was" : "s were")} only created."
            : "";

    /// <summary>Says so when a Radial map was drawn as an outline for being too big for one (see <see cref="MapLayout.RadialMaxNodes"/>).</summary>
    public static string WithRadialLimit(string note, MapShape shape, MapNode root)
    {
        int nodes = root.Walk().Count();
        if (MapLayout.EffectiveShape(shape, nodes) == shape) return note;
        string said = $"Radial is off above {MapLayout.RadialMaxNodes:N0} nodes (this map has {nodes:N0}), so it is drawn as an outline.";
        return note.Length == 0 ? said : note + " " + said;
    }
}

/// <summary>Where the map is drawn: world point x lands on screen at x * Scale + Tx (the same for y).</summary>
public readonly record struct MapCamera(double Scale, double Tx, double Ty);

/// <summary>
/// The fitting arithmetic of a map's camera, apart from any window: the scale and offset that put the whole
/// content in a viewport with a margin all round, and keep the root in view when the scale had to stop short.
/// </summary>
public static class MapFit
{
    /// <summary>
    /// Fits <paramref name="content"/> into a viewport of <paramref name="viewW"/> by <paramref name="viewH"/>, centred, with
    /// <paramref name="margin"/> free on each side. The scale is the largest that fits, kept between the two limits. When the
    /// lower limit stops the whole map fitting, the camera is moved the least that brings <paramref name="root"/> (its box in
    /// world space) inside the margins, so the start of the map is never the part that is off screen.
    /// </summary>
    public static MapCamera Fit(MapBounds content, double viewW, double viewH, double margin,
                                double minScale, double maxScale, MapBounds? root = null)
    {
        double availW = Math.Max(1, viewW - 2 * margin), availH = Math.Max(1, viewH - 2 * margin);
        double scale = Math.Min(availW / Math.Max(1, content.Width), availH / Math.Max(1, content.Height));
        scale = Math.Clamp(scale, minScale, maxScale);

        double tx = viewW / 2 - (content.Left + content.Right) / 2 * scale;
        double ty = viewH / 2 - (content.Top + content.Bottom) / 2 * scale;
        if (root is { } r)
        {
            tx = Nudge(tx, r.Left * scale, r.Right * scale, viewW, margin);
            ty = Nudge(ty, r.Top * scale, r.Bottom * scale, viewH, margin);
        }
        return new MapCamera(scale, tx, ty);
    }

    /// <summary>The smallest scale a map opens at on its own. Below it a name is under 9 px on screen (15 DIP x 0.6).</summary>
    public const double ReadableScale = 0.6;
    /// <summary>The least size, in screen pixels, a node's name is drawn at; smaller than that the map says "zoom in" instead of drawing blocks.</summary>
    public const double NameMinPx = 9;
    /// <summary>The least size a node's second line is drawn at.</summary>
    public const double SubMinPx = 7.5;
    public const string ZoomInHint = "Zoom in to read the names";

    public static bool NamesReadable(double scale, double fontSize) => scale * fontSize >= NameMinPx - 1e-9;
    public static bool SubReadable(double scale, double fontSize) => scale * fontSize >= SubMinPx - 1e-9;

    /// <summary>
    /// The opening camera of a map. When the whole of it fits at <paramref name="readable"/> or more, it is fitted and centred as
    /// <see cref="Fit"/> does. When it would have to shrink below that, the map opens at <paramref name="readable"/> and
    /// the rest is left to pan to: the camera is put on the left of the content and centred on the root (never emptier than the
    /// content needs), moved the least that also brings <paramref name="flagged"/> (the first flagged branch, when there is one)
    /// into view, and then, whatever else, the root inside the margins.
    /// </summary>
    public static MapCamera Open(MapBounds content, double viewW, double viewH, double margin, MapBounds? root, MapBounds? flagged = null,
                                 double readable = ReadableScale, double maxScale = 1.0)
    {
        var whole = Fit(content, viewW, viewH, margin, 0.12, maxScale, root);
        if (whole.Scale >= readable - 1e-9) return whole;

        double s = readable;
        var rx = root is { } r ? (r.Left * s, r.Right * s) : (content.Left * s, content.Left * s);
        var ry = root is { } r2 ? (r2.Top * s, r2.Bottom * s) : ((content.Top + content.Bottom) / 2 * s, (content.Top + content.Bottom) / 2 * s);
        double tx = Axis(margin - content.Left * s, content.Left * s, content.Right * s, rx, flagged is { } f ? (f.Left * s, f.Right * s) : null, viewW, margin);
        double ty = Axis(viewH / 2 - (ry.Item1 + ry.Item2) / 2, content.Top * s, content.Bottom * s, ry, flagged is { } g ? (g.Top * s, g.Bottom * s) : null, viewH, margin);
        return new MapCamera(s, tx, ty);
    }

    private static double Axis(double start, double cLo, double cHi, (double Lo, double Hi) root, (double Lo, double Hi)? flag, double view, double margin)
    {
        double t = start;
        if (flag is { } fl)
        {
            double lo = margin - fl.Lo, hi = view - margin - fl.Hi;   // the offsets that keep the flagged branch inside the margins
            t = lo <= hi ? Math.Clamp(t, lo, hi) : lo;
        }
        // The content never leaves an empty strip at one end while the other end is cut off.
        double most = margin - cLo, least = view - margin - cHi;
        t = least <= most ? Math.Clamp(t, least, most) : view / 2 - (cLo + cHi) / 2;   // narrower than the card on this axis: centred
        // The root wins over everything else.
        return Nudge(t, root.Lo, root.Hi, view, margin);
    }

    /// <summary>The offset moved the least so that [lo, hi] (already scaled) sits inside the margins; the start wins when it cannot all fit.</summary>
    private static double Nudge(double t, double lo, double hi, double view, double margin)
    {
        if (hi + t > view - margin) t = view - margin - hi;
        if (lo + t < margin) t = margin - lo;
        return t;
    }

    /// <summary>True when the box, drawn with this camera, lies wholly inside the viewport.</summary>
    public static bool IsInside(MapBounds box, MapCamera cam, double viewW, double viewH)
        => box.Left * cam.Scale + cam.Tx >= 0 && box.Right * cam.Scale + cam.Tx <= viewW
        && box.Top * cam.Scale + cam.Ty >= 0 && box.Bottom * cam.Scale + cam.Ty <= viewH;
}
