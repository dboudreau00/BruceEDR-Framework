namespace BruceEDR.Configuration;

/// <summary>Ranges for the <c>companions</c> settings.</summary>
public static class CompanionLimits
{
    /// <summary><c>companions.eventBuffer</c>: how many recent events the hub keeps for a companion that was down. 1,000 to 200,000.</summary>
    public static readonly (int Min, int Max) EventBuffer = (1000, 200000);

    public const int DefaultEventBuffer = 20000;
}

/// <summary>
/// The <c>companions</c> section: the door between the core and the optional companion programs (Scout, the forwarder, the
/// antivirus bridge). The hub is a local pipe that only SYSTEM and Administrators can open (docs/COMPANIONS.md). With no
/// companion installed, nothing connects to it and nothing changes.
/// </summary>
public sealed class CompanionsConfig
{
    public CompanionHubConfig Hub { get; set; } = new();

    /// <summary>
    /// How many recent events the hub keeps, so a companion that was stopped can ask for what it missed. Read when the engine
    /// starts. A larger buffer uses more memory (about a kilobyte an event).
    /// </summary>
    public int EventBuffer { get; set; } = CompanionLimits.DefaultEventBuffer;

    /// <summary>Makes the section safe to use and says what it changed.</summary>
    internal void Settle(ICollection<ConfigIssue>? issues)
    {
        if (Hub is null)
        {
            issues?.Add(new ConfigIssue(ConfigSeverity.Warning, "'companions.hub' is null in the config; using the defaults (the hub is on)"));
            Hub = new CompanionHubConfig();
        }
        var range = CompanionLimits.EventBuffer;
        if (EventBuffer < range.Min || EventBuffer > range.Max)
        {
            int used = Math.Clamp(EventBuffer, range.Min, range.Max);
            issues?.Add(new ConfigIssue(ConfigSeverity.Error,
                $"'companions.eventBuffer' is {EventBuffer}, outside the supported range {range.Min} to {range.Max}; using {used}"));
            EventBuffer = used;
        }
    }
}

public sealed class CompanionHubConfig
{
    /// <summary>
    /// True (the default) opens the local pipe a companion connects to, once the engine runs. False closes the door: no
    /// companion can connect, and Scout, the forwarder and the antivirus bridge then have no core to talk to. Read when the engine starts.
    /// </summary>
    public bool Enabled { get; set; } = true;
}
