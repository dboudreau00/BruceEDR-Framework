using BruceEDR.Companions;

namespace BruceEDR.Scout;

/// <summary>
/// The Scout steps that only the core engine can do consistently: they keep the engine's records (the recovery ledger, the
/// encrypted vault, the firewall rules <c>--cleanup</c> removes) and re-check the identity of the process and the containment
/// guard. The Scout companion asks for them through the hub; with the core out of reach each answers "needs the core engine"
/// and the rest of the schedule goes on.
/// </summary>
public interface IScoutCoreActions
{
    ScoutActResult Suspend(ScoutMatch m);
    ScoutActResult Kill(ScoutMatch m);
    ScoutActResult CollectTriage(ScoutMatch m);
    ScoutActResult MemoryDump(ScoutMatch m, int maxMegabytes);
    ScoutActResult FirewallBlock(ScoutMatch m);
    ScoutActResult QuarantineImage(ScoutMatch m);
    /// <summary>Host isolation with the core's own <c>response.isolationAllowlist</c>; the list given is never sent.</summary>
    ScoutActResult Isolate(IReadOnlyList<string> allowlist);
    ScoutActResult ReleaseIsolation();
}

/// <summary>What stands in for the core when none is there (an unlock from the command line with the core stopped): every step says so.</summary>
public sealed class NoCoreActions : IScoutCoreActions
{
    public const string Needs = "needs the core engine: it is not reachable";
    private static ScoutActResult No() => ScoutActResult.Failed(Needs);
    public ScoutActResult Suspend(ScoutMatch m) => No();
    public ScoutActResult Kill(ScoutMatch m) => No();
    public ScoutActResult CollectTriage(ScoutMatch m) => No();
    public ScoutActResult MemoryDump(ScoutMatch m, int maxMegabytes) => No();
    public ScoutActResult FirewallBlock(ScoutMatch m) => No();
    public ScoutActResult QuarantineImage(ScoutMatch m) => No();
    public ScoutActResult Isolate(IReadOnlyList<string> allowlist) => No();
    public ScoutActResult ReleaseIsolation() => No();
}

/// <summary>
/// <see cref="IScoutCoreActions"/> through the hub's <c>act</c> message. Each call blocks the Scout run thread that makes it (a run is
/// its own thread and its steps never overlap) until the core answers, fails, or the time for that action runs out.
/// </summary>
public sealed class HubScoutCoreActions : IScoutCoreActions
{
    private readonly Func<ActMessage, TimeSpan, ActResultMessage> _send;

    /// <summary>Sends through the hub client of the companion.</summary>
    public HubScoutCoreActions(CompanionClient hub)
        : this((message, timeout) => hub.ActAsync(message, timeout).GetAwaiter().GetResult()) { }

    /// <summary>A test supplies the transport.</summary>
    public HubScoutCoreActions(Func<ActMessage, TimeSpan, ActResultMessage> send) => _send = send;

    private ScoutActResult Ask(string action, ScoutMatch? m, TimeSpan timeout, Dictionary<string, string>? extra = null)
    {
        // Scout never acts on itself. The core refuses its own pid; this program's pid is not the core's, so it is refused here too.
        if (m is not null && m.Pid == Environment.ProcessId) return ScoutActResult.Failed("refused: that is this agent");
        var args = new Dictionary<string, string>();
        if (m is not null)
        {
            args["ruleId"] = m.RuleId;
            args["configuredName"] = m.ConfiguredName;
            args["processName"] = m.ProcessName;
            args["imagePath"] = m.ImagePath;
        }
        if (extra is not null) foreach (var kv in extra) args[kv.Key] = kv.Value;
        try
        {
            var r = _send(new ActMessage
            {
                Action = action, Pid = m?.Pid ?? 0, ProcessStartUtc = m?.ProcessStartUtc, RunId = m?.RunId ?? "", Args = args
            }, timeout);
            return r.Ok ? ScoutActResult.Done(r.Message) : ScoutActResult.Failed(r.Message) with { MayStillRun = r.Unanswered };
        }
        catch (Exception ex) { return ScoutActResult.Failed($"needs the core engine: the request failed ({ex.GetType().Name})"); }
    }

    public ScoutActResult Suspend(ScoutMatch m) => Ask(CompanionActions.Suspend, m, TimeSpan.FromSeconds(30));
    public ScoutActResult Kill(ScoutMatch m) => Ask(CompanionActions.Kill, m, TimeSpan.FromSeconds(30));
    public ScoutActResult CollectTriage(ScoutMatch m) => Ask(CompanionActions.Triage, m, TimeSpan.FromMinutes(5));
    public ScoutActResult MemoryDump(ScoutMatch m, int maxMegabytes)
        => Ask(CompanionActions.MemoryDump, m, TimeSpan.FromMinutes(10), new() { ["maxMegabytes"] = maxMegabytes.ToString(System.Globalization.CultureInfo.InvariantCulture) });
    public ScoutActResult FirewallBlock(ScoutMatch m) => Ask(CompanionActions.FirewallBlock, m, TimeSpan.FromSeconds(60));
    public ScoutActResult QuarantineImage(ScoutMatch m) => Ask(CompanionActions.QuarantineImage, m, TimeSpan.FromSeconds(120));
    public ScoutActResult Isolate(IReadOnlyList<string> allowlist) => Ask(CompanionActions.Isolate, null, TimeSpan.FromSeconds(60));
    public ScoutActResult ReleaseIsolation() => Ask(CompanionActions.ReleaseIsolation, null, TimeSpan.FromSeconds(60));
}
