using BruceEDR.Detection.Sigma;

namespace BruceEDR.Gui.ViewModels;

/// <summary>The Sigma part of the set-up page's rule summary, in words a learner reads beside Start.</summary>
public static class RuleSummary
{
    /// <summary>
    /// One sentence, starting with a space so it follows the rule packs' sentence. <c>Caution</c> is true when a Sigma file
    /// the operator put there is not running (refused or unreadable), which the page shows as a caution, not as good news.
    /// </summary>
    /// <param name="sigma">What loading the folder gave; null when it was not loaded.</param>
    /// <param name="folder">The folder, as the config names it, resolved.</param>
    /// <param name="turnedOff">detection.sigmaRulesPath is empty.</param>
    public static (string Text, bool Caution) Sigma(SigmaLoadResult? sigma, string folder, bool turnedOff)
    {
        if (turnedOff) return (" Sigma rules are turned off (detection.sigmaRulesPath is empty).", false);
        if (sigma is null) return ($" No Sigma rules folder at {folder}, so no Sigma rule runs.", false);
        if (sigma.Outcomes.Count == 0 && sigma.Untrusted.Count == 0 && sigma.Unreadable.Count == 0)
            return (" The Sigma rules folder holds no rule.", false);

        string text = $" Sigma rules: {sigma.LoadedCount} loaded, {sigma.LeftOutCount} left out because BruceEDR cannot match them exactly";
        if (sigma.Untrusted.Count > 0)
            text += $", {sigma.Untrusted.Count} file{(sigma.Untrusted.Count == 1 ? "" : "s")} refused because a standard user can change {(sigma.Untrusted.Count == 1 ? "it" : "them")}";
        if (sigma.Unreadable.Count > 0)
            text += $", {sigma.Unreadable.Count} file{(sigma.Unreadable.Count == 1 ? "" : "s")} that could not be read";
        text += sigma.LeftOutCount > 0 || sigma.Untrusted.Count > 0 || sigma.Unreadable.Count > 0
            ? ". The Detection lab page lists each one and why."
            : ".";
        return (text, sigma.Untrusted.Count > 0 || sigma.Unreadable.Count > 0);
    }
}
