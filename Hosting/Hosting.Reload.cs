using System.Reflection;
using System.Text.Json;
using System.Text.Json.Serialization;
using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Intel;
using BruceEDR.Telemetry;

namespace BruceEDR.Hosting;

public sealed partial class Composition
{
    /// <summary>
    /// The thresholds, correlation window, trust discount and auto-kill last handed to the engine, or null before the first reload
    /// (then they are the ones the composition was built with). Kept apart from <see cref="Config"/>, which a reload replaces only at
    /// its very end.
    /// </summary>
    private (int Warn, int Quarantine, int Window, int Discount, bool AutoKill)? _appliedPosture;

    /// <summary>How many reloads handed the engine its thresholds. Read by tests.</summary>
    internal int DetectionPosturePosts { get; private set; }

    /// <summary>
    /// Hands the engine its thresholds when one of them changed. A routine save (the desktop app's Allow writes the config) used to
    /// hand them over every time, and the host wrote "config applied" each time (U14). A hand-over the host refused (its queue full,
    /// or stopping) is tried again at the next reload.
    /// </summary>
    private void ApplyDetectionPosture(BruceConfig next)
    {
        _appliedPosture ??= Posture(Config);
        var posture = Posture(next);
        if (posture == _appliedPosture) return;
        DetectionPosturePosts++;
        if (Host.ApplyDetectionConfig(posture.Warn, posture.Quarantine, posture.Window, posture.Discount, posture.AutoKill))
            _appliedPosture = posture;
    }

    private static (int Warn, int Quarantine, int Window, int Discount, bool AutoKill) Posture(BruceConfig c)
        => (c.Detection.WarnThreshold, c.Detection.QuarantineThreshold, c.Detection.CorrelationWindowSeconds, c.Detection.TrustDiscount,
            c.Detection.AutoKill);
}

/// <summary>
/// The loaders' lines during a config reload. Their Info lines are not written: a reload wrote about eight of them, and the desktop
/// app reloads the config for every Allow (U14); <see cref="ConfigReloadSummary"/> says what changed in one line instead. Their warnings
/// and errors still go to the real log at once, because each is a protection the operator thinks they have.
/// </summary>
internal sealed class ReloadLog : IEventSink
{
    private readonly Logger _real;

    public ReloadLog(Logger real)
    {
        _real = real;
        // No console echo either: what these lines said is in the summary the real log writes.
        Logger = new Logger(this, TextWriter.Null, null);
    }

    /// <summary>The logger to hand the loaders.</summary>
    public Logger Logger { get; }

    public void Emit(BruceEvent e)
    {
        switch (e.Level)
        {
            case "INFO": break;
            case "ERROR": _real.Error(e.Message); break;
            default: _real.Warn(e); break;
        }
    }

    public void Dispose() { }
}

/// <summary>The one line a config reload writes: which settings changed, and the state of what they change.</summary>
internal static class ConfigReloadSummary
{
    /// <summary>How many setting names a line lists before it says how many more there are.</summary>
    private const int Listed = 6;

    /// <summary>
    /// The settings that differ between two configs, spelled as the file spells them ("watchlist.entries", "response.mode"), in the
    /// order the config declares them. A nested section ("telemetry.webhook") counts as one setting. Names only, never a value: a
    /// value can be a path or a secret.
    /// </summary>
    public static IReadOnlyList<string> Changed(BruceConfig old, BruceConfig next)
    {
        var names = new List<string>();
        foreach (var section in Settings(typeof(BruceConfig)))
        {
            object? a = section.GetValue(old), b = section.GetValue(next);
            if (a is null || b is null)
            {
                if (!ReferenceEquals(a, b)) names.Add(Name(section));
                continue;
            }
            foreach (var setting in Settings(section.PropertyType))
                if (!Same(setting.GetValue(a), setting.GetValue(b))) names.Add(Name(section) + "." + Name(setting));
        }
        return names;
    }

    /// <summary>
    /// "config reloaded: watchlist.entries changed; watchlist: 1 entry armed". The state of the rule packs is added when their settings
    /// changed or the number of rules did (a pack file edited by hand), of the watchlist and the indicator feeds when theirs changed,
    /// and the settings that only take effect after a restart are named.
    /// </summary>
    public static string Describe(IReadOnlyList<string> changed, IReadOnlyList<string> restartOnly, BruceConfig next,
        RuleSet packs, int rulesBefore, int rulesNow, Watchlist watch, IocFeed feed)
    {
        bool Any(string section) => changed.Any(n => n == section || n.StartsWith(section + ".", StringComparison.Ordinal));
        var parts = new List<string> { changed.Count == 0 ? "no setting changed" : List(changed) + " changed" };

        bool ruleSettings = changed.Any(n => n is "detection.enableRuleEngine" or "detection.rulesPath" or "detection.sigmaRulesPath");
        if (ruleSettings || rulesNow != rulesBefore)
            parts.Add(next.Detection.EnableRuleEngine ? "detection rules: " + Composition.DescribeRules(packs) : "detection rules: off, built-in checks only");
        if (Any("watchlist"))
            parts.Add(watch.Count > 0 ? $"watchlist: {watch.Count} entr{(watch.Count == 1 ? "y" : "ies")} armed"
                : next.Watchlist.Enabled ? "watchlist: empty" : "watchlist: off");
        if (Any("intel"))
            parts.Add(next.Intel.Enabled ? $"indicator feeds: {feed.Count} indicator(s)" : "indicator feeds: off");
        if (restartOnly.Count > 0)
            parts.Add("takes effect after restart: " + List(restartOnly));
        return "config reloaded: " + string.Join("; ", parts);
    }

    private static string List(IReadOnlyList<string> names)
        => names.Count <= Listed ? string.Join(", ", names) : string.Join(", ", names.Take(Listed)) + $" and {names.Count - Listed} more";

    /// <summary>The properties a config file can set: public, readable and writable, not left out of the JSON.</summary>
    private static IEnumerable<PropertyInfo> Settings(Type type)
        => type.GetProperties(BindingFlags.Public | BindingFlags.Instance)
            .Where(p => p.CanRead && p.SetMethod is { IsPublic: true } && p.GetIndexParameters().Length == 0 &&
                        p.GetCustomAttribute<JsonIgnoreAttribute>() is null);

    private static string Name(PropertyInfo p)
        => p.GetCustomAttribute<JsonPropertyNameAttribute>()?.Name ?? char.ToLowerInvariant(p.Name[0]) + p.Name[1..];

    private static bool Same(object? a, object? b)
    {
        if (ReferenceEquals(a, b)) return true;
        if (a is null || b is null) return false;
        try { return JsonSerializer.Serialize(a, a.GetType()) == JsonSerializer.Serialize(b, b.GetType()); }
        catch { return Equals(a, b); }
    }
}
