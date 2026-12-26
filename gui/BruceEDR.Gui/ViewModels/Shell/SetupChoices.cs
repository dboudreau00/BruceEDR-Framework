namespace BruceEDR.Gui.ViewModels;

// Plain C#, no WPF types: compiled into the test project (see BruceEDR.Tests.csproj).

/// <summary>Small rules of the set-up and Settings pages: when the window opens on set-up, and what becomes of a choice that is not saved yet.</summary>
public static class SetupChoices
{
    /// <summary>
    /// Whether the window opens on set-up. That page is for a PC nothing monitors yet. While the service monitors it, as in the recommended
    /// installation, everything else was greyed out behind a Start button that is refused, so the window then opens on the Dashboard,
    /// which shows what the service finds. A config that cannot be read is always shown first.
    /// </summary>
    public static bool OpensOnSetup(bool serviceRuns, bool configUnreadable) => configUnreadable || !serviceRuns;

    /// <summary>
    /// What a field shows after the config was read again: the file's value, unless the person changed the field since the last read
    /// (<paramref name="lastRead"/>) and has not saved it. A replay, Stop and reopening set-up read the file again, and threw
    /// away everything chosen by then.
    /// </summary>
    public static T AfterRead<T>(T shown, T lastRead, T file) => EqualityComparer<T>.Default.Equals(shown, lastRead) ? file : shown;

    /// <summary>What a page says that read a file with a mistake in it, once the file is corrected.</summary>
    public const string Corrected = "bruce.config.json had a mistake in it when this page read it, and was corrected since. " +
                                    "Press Reload, then make your change again.";

    /// <summary>The same on the set-up page, which has read the file again by then.</summary>
    public const string CorrectedHere = "bruce.config.json had a mistake in it when this page read it, and was corrected since. " +
                                        "The page shows it as it is now. Check your choices, the trusted publishers too, then try again.";

    /// <summary>
    /// Whether a setting name that was mistyped when a page read the file is gone from it. The page shows the default for that setting
    /// (an empty watchlist for "entris"), so saving it would write over the correction. While the typo is still there nothing is lost.
    /// </summary>
    public static bool NameCorrected(IReadOnlyList<string> whenRead, IReadOnlyList<string> inFile)
    {
        var now = inFile.GroupBy(n => n, StringComparer.Ordinal).ToDictionary(n => n.Key, n => n.Count(), StringComparer.Ordinal);
        return whenRead.GroupBy(n => n, StringComparer.Ordinal).Any(n => now.GetValueOrDefault(n.Key) < n.Count());
    }

    /// <summary>
    /// Why the Settings page must not write what it shows, or null. A page that read a mistyped value shows what replaced it
    /// (<paramref name="readWithMistake"/>), and one that read "monitor" would turn enforcement off again on a PC where the file was
    /// changed to enforce since. Turning it off is only written when it was on when the page read it.
    /// </summary>
    public static string? Stale(bool readWithMistake, bool enforceShown, bool enforceRead, bool enforceInFile)
        => readWithMistake ? Corrected
         : enforceInFile && !enforceRead && !enforceShown
            ? "Enforce mode was turned on in bruce.config.json after this page read it. Press Reload, then make your change again."
         : null;
}
