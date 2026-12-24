namespace BruceEDR.Gui.ViewModels;

// Plain C#, no WPF types: compiled into the test project (see BruceEDR.Tests.csproj).

/// <summary>Two small rules of the set-up page: when the window opens on it, and what becomes of a choice that is not saved yet.</summary>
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
}
