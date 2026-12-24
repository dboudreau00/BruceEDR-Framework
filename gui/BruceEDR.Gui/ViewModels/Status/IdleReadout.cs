namespace BruceEDR.Gui.ViewModels;

// Plain C#, no WPF types (see the note at the top of ServiceWatch.cs).

/// <summary>
/// What the status bar and the Dashboard say in the places where this window's own engine would give a number. While nothing monitors
/// the PC a zero is right ("0/s", "not started"). While the BruceEDR service, another window or the console agent does, those zeros stood
/// beside "Service is monitoring" and read as a product that does not work: the numbers are that engine's and are not here, so
/// this says that instead.
/// </summary>
public sealed record IdleReadout
{
    /// <summary>A number this window does not have.</summary>
    public const string NotHere = "n/a";

    /// <summary>The button that opens set-up: it offers no start while another engine would refuse one.</summary>
    public string SetUpLabel { get; init; } = "Set up and start";
    public string Rate { get; init; } = "0/s";
    public string Processed { get; init; } = "0";
    public string Latency { get; init; } = NotHere;
    public string Uptime { get; init; } = "0s";
    public string Indicators { get; init; } = "0";
    /// <summary>Where the telemetry sources of this window's engine are listed.</summary>
    public string Sources { get; init; } = "not started";
    /// <summary>The line under the signals card.</summary>
    public string RateCaption { get; init; } = "Current rate";
    /// <summary>What the count of events counts, after the number.</summary>
    public string EventsCounted { get; init; } = "since monitoring started";

    /// <summary>No engine monitors this PC, or this window's own does (the numbers then come from it).</summary>
    public static readonly IdleReadout Own = new();

    public static IdleReadout For(ServiceWatchState state) => !state.EngineElsewhere ? Own : new IdleReadout
    {
        SetUpLabel = "Set up",
        Rate = NotHere, Processed = NotHere, Uptime = NotHere, Indicators = NotHere,
        Sources = state.Engine,
        RateCaption = "Counted by " + state.Engine,
        EventsCounted = "seen by this window",
    };
}
