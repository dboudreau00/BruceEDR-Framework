using System.Globalization;
using System.Text.RegularExpressions;
using BruceEDR.Activity;
using BruceEDR.Core;
using BruceEDR.Response;
using BruceEDR.Telemetry;

namespace BruceEDR.Gui.ViewModels;

// Plain C#, no WPF types: compiled into the test project (see BruceEDR.Tests.csproj).

/// <summary>
/// The Dashboard's rows while the BruceEDR service is the engine: one per incident, from the latest verdict line the service wrote
/// for it (pid, process, image, score, reasons, rule ids, techniques, lineage). The rows are the engine's own row type
/// (<see cref="ProfileSnapshot"/>), so the Dashboard builds them with the code it uses for this app's engine, and whatever acts on a
/// row there (Allow, the reasons, the score note) works the same. What became of a contain verdict comes from the lines the service
/// writes after it: the monitor-mode line ("would run ... -> Log") and, in enforce mode, the line that closes the containment.
/// Safe from any thread.
/// </summary>
public sealed class ServiceIncidentBook
{
    /// <summary>Most incidents kept; the one updated longest ago goes first.</summary>
    public const int MaxIncidents = 200;

    /// <summary>The rule id the engine gives the trusted-publisher discount (Detection/DetectionEngine.cs).</summary>
    public const string TrustDiscountRuleId = "builtin-trust-discount";

    /// <summary>
    /// Where the rows' generations start. The Dashboard matches a row by generation; an engine of this app's numbers its processes
    /// from 1, so a service row can never be taken for one of them while the list changes hands.
    /// </summary>
    public const long GenerationBase = 1L << 62;

    private readonly object _gate = new();
    private readonly Dictionary<string, Incident> _byId = new(StringComparer.OrdinalIgnoreCase);
    private long _nextGeneration;

    private sealed class Incident
    {
        public required long Generation { get; init; }
        public required BruceEvent Latest { get; set; }
        public DateTime FirstSeenUtc { get; init; }
        public DateTime LastUtc { get; set; }
        public int Peak { get; set; }
        public bool Contained { get; set; }
        public bool Skipped { get; set; }
        public string WouldNotContain { get; set; } = "";
        public bool Suspended { get; set; }
        public bool Terminated { get; set; }
        public bool Exited { get; set; }
    }

    public int Count { get { lock (_gate) return _byId.Count; } }

    /// <summary>Takes one line of the service's log. True when a row changed.</summary>
    public bool Observe(BruceEvent? e)
    {
        // A companion's own events (Scout, the bridge) are not the engine's verdicts.
        if (e is null || e.Source is not null) return false;
        lock (_gate)
        {
            if (IsVerdict(e))
            {
                Record(e);
                return true;
            }
            return e.Level == "ACTION" && Settle(e);
        }
    }

    /// <summary>A verdict the engine wrote: a detection line at warn or contain level about a process, with its incident.</summary>
    private static bool IsVerdict(BruceEvent e)
        => string.Equals(e.Category, "detection", StringComparison.Ordinal) && e.Level is "WARN" or "QUARANTINE"
           && e.Pid > 0 && !string.IsNullOrWhiteSpace(e.IncidentId);

    private void Record(BruceEvent e)
    {
        if (!_byId.TryGetValue(e.IncidentId, out var incident))
        {
            incident = new Incident { Generation = GenerationBase + ++_nextGeneration, Latest = e, FirstSeenUtc = e.TimeUtc, LastUtc = e.TimeUtc };
            _byId[e.IncidentId] = incident;
            while (_byId.Count > MaxIncidents)
                _byId.Remove(_byId.MinBy(kv => (kv.Value.LastUtc, kv.Value.Generation)).Key);
        }
        incident.Latest = e;
        incident.LastUtc = e.TimeUtc;
        incident.Peak = Math.Max(incident.Peak, e.Score);
        // A later warning about the same incident is more evidence, not a new decision: the contain verdict stands.
        if (e.Level == "QUARANTINE") incident.Contained = true;
    }

    /// <summary>What the response line says became of the verdict, on the incident it is about. True when it was about one.</summary>
    private bool Settle(BruceEvent e)
    {
        var incident = Find(e);
        if (incident is null) return false;
        string m = e.Message ?? "";
        if (e.Trigger == ResponseManager.ContainedTrigger)
        {
            incident.Skipped = false;
            if (m.Contains(": terminated", StringComparison.Ordinal)) incident.Terminated = true;
            else if (m.Contains("frozen (suspended)", StringComparison.Ordinal)) incident.Suspended = true;
            return true;
        }
        if (e.Trigger == ResponseManager.NotContainedTrigger) { incident.Skipped = true; return true; }
        if (m.Contains(": monitor mode, ", StringComparison.Ordinal))
        {
            incident.Skipped = true;
            incident.WouldNotContain = WouldNotContain(m);
            return true;
        }
        if (m.Contains(" had already exited; verdict recorded", StringComparison.Ordinal)) { incident.Exited = true; return true; }
        if (m.Contains("' selected no containment action", StringComparison.Ordinal) || m.Contains("' refused because ", StringComparison.Ordinal))
        {
            incident.Skipped = true;
            return true;
        }
        if (m.EndsWith(" terminated (auto-kill)", StringComparison.Ordinal)) { incident.Terminated = true; return true; }
        return false;
    }

    /// <summary>The incident a response line is about: its own incident id, else the newest incident of the pid it starts with.</summary>
    private Incident? Find(BruceEvent e)
    {
        if (!string.IsNullOrWhiteSpace(e.IncidentId) && _byId.TryGetValue(e.IncidentId, out var byId)) return byId;
        int pid = EventReason.PidOf(e.Pid, e.Message);
        if (pid <= 0) return null;
        return _byId.Values.Where(i => i.Latest.Pid == pid).OrderByDescending(i => i.LastUtc).ThenByDescending(i => i.Generation).FirstOrDefault();
    }

    /// <summary>
    /// Why enforce mode would not have frozen the process either, in the engine's own words for it (Core/BruceHost.cs), from its
    /// monitor-mode line. "" when enforce mode would suspend it.
    /// </summary>
    internal static string WouldNotContain(string message)
    {
        if (VerdictDisplay.MonitorActionWord(message) != ContainmentWord.WouldNotContain) return "";
        if (message.Contains(VerdictDisplay.MonitorNoAction, StringComparison.Ordinal)) return "the playbook selects no action for it";
        int because = message.IndexOf("' because ", StringComparison.Ordinal);
        if (message.Contains(VerdictDisplay.MonitorWouldRefuse, StringComparison.Ordinal) && because >= 0)
            return "the containment guard would refuse: " + message[(because + "' because ".Length)..].Trim();
        int arrow = message.IndexOf("' -> ", StringComparison.Ordinal);
        string actions = arrow >= 0 ? message[(arrow + 5)..].Trim() : "";
        return actions.Length > 0 ? "the playbook would only run " + actions + ", which does not suspend it" : "enforce mode would not suspend it";
    }

    /// <summary>
    /// Takes every incident about this program off the rows (it was allowed). Returns how many went. A frozen process stays, as the
    /// engine's own list keeps it: its row is where Release is, and the service writes no further line that would bring it back.
    /// </summary>
    public int Forget(string imagePath)
    {
        if (string.IsNullOrWhiteSpace(imagePath)) return 0;
        lock (_gate)
        {
            var gone = _byId.Where(kv => !(kv.Value.Suspended && !kv.Value.Terminated && !kv.Value.Exited)
                                         && string.Equals(kv.Value.Latest.Image, imagePath, StringComparison.OrdinalIgnoreCase))
                            .Select(kv => kv.Key).ToList();
            foreach (var key in gone) _byId.Remove(key);
            return gone.Count;
        }
    }

    public void Clear()
    {
        lock (_gate) _byId.Clear();
    }

    /// <summary>
    /// The rows, oldest incident first. <paramref name="titleOf"/> gives a rule's title by id (the rule packs this app loads): a
    /// reason the engine wrote from a rule starts with that rule's title, so each reason names the rule that wrote it when exactly
    /// one of the line's rules could have. Without it a reason keeps its words and names no rule.
    /// </summary>
    public IReadOnlyList<ProfileSnapshot> Snapshots(Func<string, string?>? titleOf = null)
    {
        lock (_gate)
            return _byId.Values.OrderBy(i => i.FirstSeenUtc).ThenBy(i => i.Generation).Select(i => Snapshot(i, titleOf)).ToList();
    }

    private static ProfileSnapshot Snapshot(Incident i, Func<string, string?>? titleOf)
    {
        var e = i.Latest;
        // What the verdict really took off is on the line; a line written before it was recorded has only the reason's points.
        int discount = VerdictDisplay.EventDiscount(e.TrustDiscount, e.Reasons);
        return new ProfileSnapshot
        {
            Pid = e.Pid,
            ProcessName = e.Process,
            ImagePath = e.Image,
            Score = e.Score,
            Trusted = e.TrustDiscount.HasValue || discount > 0,
            TrustDiscount = discount,
            Contained = i.Contained,
            SuspendedByAnalyst = i.Suspended,
            Terminated = i.Terminated,
            Exited = i.Exited,
            ContainmentSkipped = i.Contained && i.Skipped,
            WouldNotContain = i.Contained && i.Skipped ? i.WouldNotContain : "",
            Reasons = e.Reasons,
            ReasonLog = Log(e, titleOf),
            StagedArchives = e.StagedArchives,
            FirstSeenUtc = i.FirstSeenUtc,
            LastUpdatedUtc = i.LastUtc,
            ParentPid = e.ParentPid,
            CommandLine = e.CommandLine,
            Ancestry = e.Ancestry,
            IncidentId = e.IncidentId,
            Techniques = e.Techniques,
            RemoteEndpoints = e.RemoteEndpoints,
            Domains = e.Domains,
            PeakScore = Math.Max(i.Peak, e.Score),
            Sha256 = e.Sha256,
            Generation = i.Generation,
            StartedUtc = e.ProcessStartUtc ?? i.FirstSeenUtc,
            StartSeen = e.ProcessStartUtc is not null,
        };
    }

    // "[+60] Read a browser credential store [path=...] {T1555.003,T1003}" as ReasonEntry.ToString writes it (Core/Models.cs).
    private static readonly Regex Rendered = new(
        @"^\[(?<pts>[+-]?\d+)\]\s*(?<text>.*?)(?:\s*\{(?<tech>T\d{4}(?:\.\d{3})?(?:,T\d{4}(?:\.\d{3})?)*)\})?\s*$",
        RegexOptions.CultureInvariant | RegexOptions.Singleline);

    /// <summary>The line's reasons as the engine's structured entries, each with its rule where the line says which one it is.</summary>
    private static IReadOnlyList<ReasonEntry> Log(BruceEvent e, Func<string, string?>? titleOf)
    {
        var log = new List<ReasonEntry>(e.Reasons.Count);
        foreach (var line in e.Reasons)
        {
            var m = Rendered.Match(line ?? "");
            if (!m.Success || !int.TryParse(m.Groups["pts"].Value, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out int points))
                return Array.Empty<ReasonEntry>();   // not the engine's shape: the row shows the lines as they are
            string text = m.Groups["text"].Value;
            var techniques = m.Groups["tech"].Success ? m.Groups["tech"].Value.Split(',') : Array.Empty<string>();
            log.Add(new ReasonEntry { Points = points, Text = text, RuleId = RuleOf(text, e.RuleIds, titleOf), Techniques = techniques, TimeUtc = e.TimeUtc });
        }
        return NameTheRest(log, e.RuleIds);
    }

    /// <summary>
    /// The built-in checks have no title in a rule pack. When the line names exactly one rule that no reason has been given to, the
    /// unnamed reasons with points are that rule's. With more than one left nothing says which wrote which, and they stay unnamed.
    /// </summary>
    private static IReadOnlyList<ReasonEntry> NameTheRest(List<ReasonEntry> log, IReadOnlyList<string> ruleIds)
    {
        var left = ruleIds.Where(id => !string.IsNullOrWhiteSpace(id) && !string.Equals(id, TrustDiscountRuleId, StringComparison.Ordinal)
                                       && !log.Any(r => string.Equals(r.RuleId, id, StringComparison.OrdinalIgnoreCase)))
                          .Distinct(StringComparer.OrdinalIgnoreCase).Take(2).ToList();
        if (left.Count != 1) return log;
        return log.Select(r => r.RuleId.Length > 0 || r.Points <= 0 || r.Text.StartsWith(VerdictDisplay.TrustReason, StringComparison.Ordinal)
                ? r
                : new ReasonEntry { Points = r.Points, Text = r.Text, RuleId = left[0], Techniques = r.Techniques, TimeUtc = r.TimeUtc })
            .ToList();
    }

    private const string TakenBack = "Taken back: your exception for ";

    private static string RuleOf(string text, IReadOnlyList<string> ruleIds, Func<string, string?>? titleOf)
    {
        if (text.StartsWith(VerdictDisplay.TrustReason, StringComparison.Ordinal) && ruleIds.Contains(TrustDiscountRuleId, StringComparer.Ordinal)) return TrustDiscountRuleId;
        // The line of an exception names its rule in words; without the id the dialog offered a rule that is already stopped.
        if (text.StartsWith(TakenBack, StringComparison.Ordinal) && text.IndexOf(" on this program", StringComparison.Ordinal) is var at
            && at > TakenBack.Length)
            return text[TakenBack.Length..at];
        if (titleOf is null) return "";
        string? found = null;
        foreach (var id in ruleIds)
        {
            string? title = titleOf(id);
            if (string.IsNullOrWhiteSpace(title) || !Wrote(title, text)) continue;
            if (found is not null) return "";   // two rules could have written it: say none rather than guess
            found = id;
        }
        return found ?? "";
    }

    // Detection/RuleEngine.cs writes a rule's reason as its title, then "[field=value; ...]", cut to 200 characters ending in "...".
    private const int CutReasonLength = 200;

    private static bool Wrote(string title, string text)
        => text == title || text.StartsWith(title + " [", StringComparison.Ordinal)
           || (text.Length == CutReasonLength && text.EndsWith("...", StringComparison.Ordinal)
               && (title + " [").StartsWith(text[..^3], StringComparison.Ordinal));
}
