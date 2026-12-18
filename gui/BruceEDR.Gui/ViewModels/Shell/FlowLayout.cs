namespace BruceEDR.Gui.ViewModels;

// Free of WPF types, like the rest of ViewModels/Shell, so the test project compiles it and a test can run the arithmetic of
// the wrapping row that every configuration page is laid out with (Views/FlowPanel.cs only measures and arranges).

/// <summary>What one child asks for: the width it wants (<see cref="Basis"/>) and its share of the space that is left (<see cref="Grow"/>).</summary>
public readonly record struct FlowItem(double Basis, double Grow);

/// <summary>Where one child goes: its place in the list it came from, and the width it gets on its line.</summary>
public readonly record struct FlowSlot(int Index, double Width);

/// <summary>
/// The rule of <c>FlowPanel</c>: children sit left to right at their basis width; one that would pass the right edge starts the
/// next line; the space left on a line goes to the children that grow, in proportion to how much they grow; a child alone on its
/// line fills it. With an unbounded width everything stays on one line at its basis.
/// </summary>
public static class FlowLayout
{
    public static IReadOnlyList<IReadOnlyList<FlowSlot>> Plan(IReadOnlyList<FlowItem> items, double width, double gap)
    {
        bool bounded = !double.IsInfinity(width) && !double.IsNaN(width);
        var lines = new List<List<(int Index, double Basis, double Grow)>>();
        var used = new List<double>();

        for (int i = 0; i < items.Count; i++)
        {
            double basis = Math.Max(0, items[i].Basis);
            if (bounded) basis = Math.Min(basis, Math.Max(0, width));
            double grow = double.IsNaN(items[i].Grow) ? 0 : Math.Max(0, items[i].Grow);

            int last = lines.Count - 1;
            double needed = last < 0 || lines[last].Count == 0 ? basis : gap + basis;
            if (last < 0 || (bounded && used[last] + needed > width + 0.01))
            {
                lines.Add(new List<(int, double, double)>());
                used.Add(0);
                last++;
                needed = basis;
            }
            lines[last].Add((i, basis, grow));
            used[last] += needed;
        }

        var plan = new List<IReadOnlyList<FlowSlot>>(lines.Count);
        for (int l = 0; l < lines.Count; l++)
        {
            var line = lines[l];
            double leftover = bounded ? width - used[l] : 0;
            double grows = line.Sum(c => c.Grow);
            var slots = new List<FlowSlot>(line.Count);
            foreach (var (index, basis, grow) in line)
            {
                double w = basis;
                if (line.Count == 1 && bounded) w = width;
                else if (leftover > 0 && grows > 0) w += leftover * grow / grows;
                slots.Add(new FlowSlot(index, w));
            }
            plan.Add(slots);
        }
        return plan;
    }
}
