namespace BruceEDR.Configuration;

/// <summary>How serious a <see cref="ConfigIssue"/> is.</summary>
public enum ConfigSeverity
{
    /// <summary>Something in the file is ignored or looks wrong, but every setting that was understood is applied as written.</summary>
    Warning,

    /// <summary>A value could not be used and was replaced by a safe one. What runs is not what the file says.</summary>
    Error
}

/// <summary>
/// One thing the config loader found wrong with a file it could still load. The loader never
/// changes a setting without producing one of these, so an operator is told when what is running
/// differs from what they wrote. <see cref="BruceConfig.Issues"/> carries them to every caller.
/// </summary>
public sealed record ConfigIssue(ConfigSeverity Severity, string Message)
{
    public bool IsError => Severity == ConfigSeverity.Error;

    public override string ToString() => Message;
}
