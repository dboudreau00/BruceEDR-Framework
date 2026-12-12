namespace BruceEDR.Configuration;

/// <summary>
/// How BruceEDR works beside other security products (docs/AV_COEXISTENCE.md). The class is partial:
/// each integration keeps its own settings in its own file, and all of them sit under
/// <c>integrations</c> in bruce.config.json.
/// </summary>
public sealed partial class IntegrationsConfig
{
    /// <summary>Finding the installed antivirus and EDR products, and keeping containment off them.</summary>
    public SecurityProductsConfig SecurityProducts { get; set; } = new();

    /// <summary>Reading Microsoft Defender's own detections from its event log.</summary>
    public DefenderEventsConfig DefenderEvents { get; set; } = new();

    /// <summary>
    /// The security-product part of <see cref="BruceConfig.ClampAndValidate"/>: a section written as null is the
    /// defaults, and the score is held to the range every other score has. Each change is said.
    /// </summary>
    internal void SettleSecurityProducts(Action<string> warn, Action<string> error)
    {
        if (SecurityProducts is null)
        {
            warn("'integrations.securityProducts' is null in the config; using the defaults for the whole section");
            SecurityProducts = new SecurityProductsConfig();
        }
        if (DefenderEvents is null)
        {
            warn("'integrations.defenderEvents' is null in the config; using the defaults for the whole section");
            DefenderEvents = new DefenderEventsConfig();
        }
        SecurityProducts.VendorsPath = (SecurityProducts.VendorsPath ?? "").Trim();
        if (SecurityProducts.ProtectFromContainment && SecurityProducts.VendorsPath.Length == 0)
            warn("'integrations.securityProducts.vendorsPath' is empty, so no security vendor list is loaded and only " +
                 "protected processes and the safe-process lists keep containment off other security products");

        int score = DefenderEvents.Score;
        if (score < ConfigLimits.Score.Min || score > ConfigLimits.Score.Max)
        {
            DefenderEvents.Score = Math.Clamp(score, ConfigLimits.Score.Min, ConfigLimits.Score.Max);
            error($"'integrations.defenderEvents.score' is {score}, outside the supported range {ConfigLimits.Score.Min} to " +
                  $"{ConfigLimits.Score.Max}; using {DefenderEvents.Score}");
        }
    }
}

/// <summary><c>integrations.securityProducts</c>.</summary>
public sealed class SecurityProductsConfig
{
    /// <summary>
    /// Ask Windows which antivirus products are installed and what state they are in. Read only: nothing about
    /// any product is ever changed. Shown in the start-up log, the status and <c>--security-products</c>.
    /// </summary>
    public bool Detect { get; set; } = true;

    /// <summary>
    /// Never suspend, kill, firewall-block or quarantine a process whose program carries a valid signature from a
    /// publisher on the vendor list and sits where only administrators can write. The verdict is still recorded.
    /// </summary>
    public bool ProtectFromContainment { get; set; } = true;

    /// <summary>
    /// The vendor list, relative to the agent's folder unless it is a full path. Files named
    /// <c>security-vendors.*.json</c> beside it are read too; those are yours and an upgrade leaves them alone.
    /// </summary>
    public string VendorsPath { get; set; } = "integrations/security-vendors.json";
}

/// <summary><c>integrations.defenderEvents</c>.</summary>
public sealed class DefenderEventsConfig
{
    /// <summary>
    /// Read malware detections from the <c>Microsoft-Windows-Windows Defender/Operational</c> event log and send
    /// each one to every sink. Read only. Where the log does not exist nothing happens.
    /// </summary>
    public bool Enabled { get; set; } = true;

    /// <summary>
    /// Points added to a process BruceEDR follows when a Defender detection names it, or names the program it runs.
    /// 0 reports the detection without scoring anything.
    /// </summary>
    public int Score { get; set; } = 40;
}
