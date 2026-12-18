namespace BruceEDR.Gui.ViewModels;

// WPF-free, like the rest of ViewModels/Shell, so the test project compiles and runs it.

/// <summary>When the Dashboard's inspector goes under the verdict table instead of beside it.</summary>
public static class DashboardSplit
{
    /// <summary>
    /// The verdict table needs about this much width to show all five columns whole (process, score, state, first seen, trust).
    /// </summary>
    public const double TableNeeds = 600;

    /// <summary>True when the split row is too narrow for the table and the inspector side by side.</summary>
    public static bool ShouldStack(double rowWidth, double inspectorWidth, double gap) => rowWidth < TableNeeds + gap + inspectorWidth;
}
