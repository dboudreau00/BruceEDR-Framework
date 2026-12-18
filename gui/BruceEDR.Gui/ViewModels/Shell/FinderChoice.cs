namespace BruceEDR.Gui.ViewModels;

/// <summary>
/// Which line of the page finder Enter opens. One rule, for the list and for Enter: a line matches when its title contains the words
/// in the box. Enter reads the box as it is at that moment, never the list as it was drawn: a list that has not caught up with the
/// box (the filter has not re-run yet, or keys are still arriving) must not decide what opens. The line the person chose with the
/// arrow keys is kept only while it still matches; otherwise Enter opens the first line that matches the words in the box.
/// </summary>
public static class FinderChoice
{
    public static bool Matches(string title, string query) => title.Contains((query ?? "").Trim(), StringComparison.OrdinalIgnoreCase);

    /// <summary>The indexes of the lines the words in the box select, in list order.</summary>
    public static IReadOnlyList<int> Filter(IReadOnlyList<string> titles, string query)
        => Enumerable.Range(0, titles.Count).Where(i => Matches(titles[i], query)).ToArray();

    /// <summary>
    /// The index (in <paramref name="titles"/>) Enter opens, or -1 when nothing matches. <paramref name="highlighted"/> is the line
    /// that is highlighted now (-1 for none) and <paramref name="chosenByHand"/> says whether the person moved to it with the arrow
    /// keys; a highlight the filter put there is not a choice.
    /// </summary>
    public static int Pick(IReadOnlyList<string> titles, string query, int highlighted, bool chosenByHand)
    {
        var matching = Filter(titles, query);
        if (matching.Count == 0) return -1;
        if (chosenByHand && highlighted >= 0 && matching.Contains(highlighted)) return highlighted;
        return matching[0];
    }
}
