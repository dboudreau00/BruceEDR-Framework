using System.Text;
using BruceEDR.Configuration;

namespace BruceEDR.Scout;

/// <summary>Scout's status in plain lines, for the console and the logs.</summary>
public static class ScoutText
{
    /// <summary>The status line the dashboard shows: "SCOUT: off", "SCOUT: dry run (2 rules)", "SCOUT: ARMED (1 rule)", "SCOUT: NOT WATCHING".</summary>
    public static string Headline(ScoutStatus s)
    {
        if (!s.Watching && s.NotWatchingReason == ScoutStatus.OffReason) return "SCOUT: off";
        if (!s.Watching) return "SCOUT: NOT WATCHING" + (s.NotWatchingReason is { Length: > 0 } why ? $" ({why})" : "");
        string invalid = s.InvalidRules > 0 ? $", {s.InvalidRules} invalid" : "";
        if (s.ArmedRules > 0) return $"SCOUT: ARMED ({s.ArmedRules} rule{(s.ArmedRules == 1 ? "" : "s")}{invalid})";
        if (s.DryRunRules > 0) return $"SCOUT: dry run ({s.DryRunRules} rule{(s.DryRunRules == 1 ? "" : "s")}{invalid})";
        return "SCOUT: off" + invalid;
    }

    /// <summary>
    /// The account a RunCommand step runs as in <paramref name="engineHost"/> (one of <see cref="ScoutEngineHosts"/>), for the
    /// dry run, the audit events and the status. An unknown or empty host names both, rather than guess.
    /// </summary>
    public static string Account(string? engineHost) => engineHost switch
    {
        ScoutEngineHosts.Service => "SYSTEM",
        ScoutEngineHosts.App => "the signed-in administrator",
        ScoutEngineHosts.Console => "the administrator who started the console",
        _ => "SYSTEM (under the service) or the signed-in administrator (under the app)"
    };

    public static string Status(ScoutStatus s)
    {
        var sb = new StringBuilder();
        sb.Append("  ").AppendLine(Headline(s));
        if (s.EngineHost.Length > 0) sb.Append("  runs in ").AppendLine(s.EngineHost);
        sb.Append("  mode ").Append(s.Mode).Append(", host actions ").Append(s.AllowHostActions ? "allowed" : "not allowed")
          .Append(", ").Append(s.Names).AppendLine(" name(s) watched");
        if (s.CustomCommandsSwitch)
        {
            sb.Append("  CUSTOM COMMANDS: ").Append(s.EngineHost switch
              {
                  ScoutEngineHosts.Service => "SYSTEM",
                  ScoutEngineHosts.App or ScoutEngineHosts.Console => "ADMINISTRATOR",
                  _ => "SYSTEM OR ADMINISTRATOR"
              })
              .AppendLine(s.CustomCommandsAcknowledged ? "" : " (not acknowledged, commands are skipped)");
            sb.Append("  ").AppendLine(ScoutWarnings.CustomCommands);
        }
        if (s.PowerOffOverrideRules.Count > 0)
            sb.Append("  ").Append(ScoutWarnings.PowerOffOverride).Append(' ').AppendLine(string.Join(", ", s.PowerOffOverrideRules));
        foreach (var held in s.PowerOffHeldBack) sb.Append("  ").AppendLine(held);
        if (s.ArmedRules > 0 || s.HostActionRunsLastHour > 0)
            sb.Append("  host actions this hour: ").Append(s.HostActionRunsLastHour).Append(" of ").Append(s.MaxHostActionRunsPerHour).AppendLine();
        if (s.Lockdown is { } l)
        {
            sb.Append("  LOCKDOWN since ").Append(l.SinceUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm")).Append(" by rule '").Append(l.RuleId).AppendLine("':");
            foreach (var c in l.Changes) sb.Append("    - ").AppendLine(c);
            foreach (var d in l.Drift) sb.Append("    drift: ").AppendLine(d);
            sb.AppendLine("  Unlock with 'scout unlock', the Scout tab, or BruceEDR.exe --scout-unlock.");
        }
        foreach (var p in s.Problems) sb.Append("  problem: ").AppendLine(p);
        if (s.LastRun is { } r)
            sb.Append("  last trigger: ").Append(r.TriggeredUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss")).Append(' ').Append(r.RuleId)
              .Append(' ').Append(r.ProcessName).AppendLine(r.DryRun ? " (dry run)" : "");
        return sb.ToString().TrimEnd();
    }
}
