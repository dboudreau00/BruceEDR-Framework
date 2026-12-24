using BruceEDR.Assistant;
using BruceEDR.Detection;
using BruceEDR.Telemetry;

namespace BruceEDR.Core;

/// <summary>
/// Thread-safe console writer plus a fan-out to a structured event sink (JSONL,
/// syslog, webhook, audit). Console writes are serialised; colour is skipped when
/// output is redirected. The sink is swappable for hot-reload.
///
/// Every level except <see cref="Raw"/> reaches the sink. That matters because under the
/// Windows Service host there is no console at all: if <see cref="Info"/> and
/// <see cref="Error"/> only wrote to stdout, startup failures, monitors that refused to
/// start, and the generated control-plane bearer token would be lost with no trace.
/// <see cref="Raw"/> stays console-only on purpose -- it echoes interactive analyst-console
/// output that is already derived from events the sink has seen.
///
/// Sink failures never reach the caller. Each sink reports them through its SinkHealth, and
/// the composition turns a change of state into one ERROR line and a line in the host's stats.
/// Anything that must not be lost also needs an off-box sink (syslog/webhook).
///
/// The console echo is rate limited (<see cref="ConsoleLinesPerSecond"/>); the sink never
/// is. A flood of lines is unreadable, and every console write happens under the lock
/// that the detection thread also takes, so a slow or blocked console stalls the agent.
/// </summary>
public sealed class Logger
{
    /// <summary>Console lines shown per second before the rest are counted and summarised.</summary>
    internal const int ConsoleLinesPerSecond = 40;

    private readonly object _gate = new();
    private readonly TextWriter? _console;     // null: Console.Out, resolved at write time
    private readonly Func<long> _millis;
    private volatile IEventSink? _sink;

    // Echo budget, guarded by _gate.
    private bool _windowOpen;
    private long _windowStart;
    private int _shownInWindow;
    private int _suppressedInWindow;

    public Logger(IEventSink? sink = null) : this(sink, null, null) { }

    /// <summary>Test seam: a captured console and a fake millisecond clock.</summary>
    internal Logger(IEventSink? sink, TextWriter? console, Func<long>? millis)
    {
        _sink = sink;
        _console = console;
        _millis = millis ?? (() => Environment.TickCount64);
    }

    public void SetSink(IEventSink? sink) => _sink = sink;

    public void Info(string message)
    {
        WriteLine(ConsoleColor.Gray, "[*] " + message);
        Emit(new BruceEvent { Level = "INFO", Category = "system", Message = message });
    }

    /// <summary>Console-only echo for interactive analyst-console output. Not forwarded.</summary>
    public void Raw(string text)
    {
        lock (_gate)
        {
            // The analyst is reading now: report anything the budget held back first, rather
            // than waiting for the next log line to roll the window over.
            FlushSuppressed();
            SafeWrite(text);
        }
    }

    public void Action(string message)
    {
        WriteLine(ConsoleColor.Cyan, "    -> " + message);
        Emit(new BruceEvent { Level = "ACTION", Category = "response", Message = message });
    }

    /// <summary>An action with its subject attached, such as a refusal the kernel driver made.</summary>
    public void Action(BruceEvent detail)
    {
        WriteLine(ConsoleColor.Cyan, "    -> " + detail.Message);
        Emit(detail with { Level = "ACTION", Category = "response" });
    }

    /// <summary>
    /// What another security product reported (a Microsoft Defender detection), with its subject attached. It goes to
    /// every sink as a detection event, so a SIEM reads one stream; <paramref name="warning"/> is false for a
    /// follow-up that needs no one's attention (the product removed the threat).
    /// </summary>
    public void Finding(BruceEvent detail, bool warning = true)
    {
        if (warning) WriteLine(ConsoleColor.Yellow, "[WARN] " + detail.Message, always: true);
        else WriteLine(ConsoleColor.Gray, "[*] " + detail.Message);
        Emit(detail with { Level = warning ? "WARN" : "INFO", Category = "detection" });
    }

    /// <summary>
    /// An event a companion program sent through the hub (docs/COMPANIONS.md), written to every sink exactly as it is, with its
    /// own level and category. The console echo is one budgeted line naming the companion.
    /// </summary>
    internal void Forward(BruceEvent e)
    {
        WriteLine(ConsoleColor.DarkGray, $"[{e.Source}] {e.Message}");
        Emit(e);
    }

    /// <summary>A system warning: something the agent relies on has stopped working and an operator should look.</summary>
    public void Warn(string message)
    {
        WriteLine(ConsoleColor.Yellow, "[WARN] " + message, always: true);
        Emit(new BruceEvent { Level = "WARN", Category = "system", Message = message });
    }

    /// <summary>A warning with its subject attached and its own category, such as work BruceEDR stopped before it finished.</summary>
    public void Warn(BruceEvent detail)
    {
        WriteLine(ConsoleColor.Yellow, "[WARN] " + detail.Message, always: true);
        Emit(detail with { Level = "WARN" });
    }

    /// <summary>An error with no exception behind it, such as a setting the agent could not use or a telemetry source that stopped on its own.</summary>
    public void Error(string message)
    {
        WriteLine(ConsoleColor.Magenta, "[ERR] " + message, always: true);
        Emit(new BruceEvent { Level = "ERROR", Category = "system", Message = message });
    }

    public void Error(string context, Exception ex)
    {
        string message = $"{context}: {ex.GetType().Name}: {ex.Message}";
        WriteLine(ConsoleColor.Magenta, "[ERR] " + message, always: true);
        Emit(new BruceEvent { Level = "ERROR", Category = "system", Message = message });
    }

    public void Warn(DetectionResult d)
    {
        var s = d.Snapshot;
        WriteLine(ConsoleColor.Yellow, $"[WARN] pid {s.Pid} {s.ProcessName} score={ScoreText(s)} :: {d.Trigger}");
        Emit(EventOf("WARN", d));
    }

    public void Quarantine(DetectionResult d)
    {
        var s = d.Snapshot;
        lock (_gate)
        {
            if (AdmitConsoleLine(always: true))
            {
                SetColor(ConsoleColor.Red);
                SafeWrite($"[QUARANTINE] pid {s.Pid} {s.ProcessName} score={ScoreText(s)} :: {d.Trigger}");
                foreach (var r in s.Reasons) SafeWrite("    " + r);
                ResetColor();
            }
        }
        Emit(EventOf("QUARANTINE", d));
    }

    /// <summary>Longest command line an event carries, after redaction. A script host's can run to megabytes.</summary>
    internal const int MaxEventCommandLine = 4096;
    /// <summary>Most rule ids, remote addresses and domains an event lists (of each).</summary>
    internal const int MaxEventRuleIds = 32;
    /// <summary>
    /// Most staged archives an event lists. A program that made thousands of empty archives first used to make its own verdict too large
    /// for syslog, the companions and the desktop app, and pushed older incidents out of both logs. Containment works from the full list.
    /// </summary>
    internal const int MaxEventArchives = 50;

    /// <summary>
    /// What a detection tells every sink (the event log, syslog, webhook, audit, the GUI feed): enough for a SOC to pivot
    /// to the incident, the parent, the command line, the lineage, the techniques and rules, and the file, and to tell
    /// this process from a later one with the same pid (its start time). Only pid, name and image used to be sent.
    /// The command line goes through the same redaction as the incident digest: it can carry passwords and tokens.
    /// </summary>
    /// <summary>The counted score, and the score the verdict used when a trusted-signer discount made them differ.</summary>
    internal static string ScoreText(ProfileSnapshot s)
        => s.TrustDiscount > 0 ? $"{s.Score} (verdict {s.VerdictScore}, after the trusted-signer discount of {s.TrustDiscount})" : s.Score.ToString();

    /// <summary>
    /// <see cref="ToEvent"/>, and when that fails, the verdict with what needs no reading of the program's own text. A verdict is
    /// always written: what a program puts on its command line must not decide whether it is reported.
    /// </summary>
    private static BruceEvent EventOf(string level, DetectionResult d)
    {
        try { return ToEvent(level, d); }
        catch (Exception ex)
        {
            var s = d.Snapshot;
            return new BruceEvent
            {
                Level = level, Category = "detection", Pid = s.Pid, Process = s.ProcessName, Image = s.ImagePath, Score = s.Score,
                Trigger = d.Trigger, Reasons = EventReasons(s), IncidentId = s.IncidentId, ParentPid = s.ParentPid,
                Message = $"the rest of this event could not be prepared ({ex.GetType().Name})"
            };
        }
    }

    /// <summary>The reasons as they leave this PC: with the secrets a reason quotes removed, and file paths whole (the app reads them back).</summary>
    private static string[] EventReasons(ProfileSnapshot s) => s.Reasons.Select(r => EventReason(r, s.CommandLine)).ToArray();

    private static string EventReason(string reason, string commandLine)
    {
        try { return IncidentDigest.Reason(reason, commandLine); }
        // Never in clear when it could not be checked: the points and the rule's title stay, what it quoted does not.
        catch (Exception) { return reason.IndexOf(" [", StringComparison.Ordinal) is var at and >= 0 ? reason[..at] : reason; }
    }

    /// <summary>
    /// The profile as it may leave this process: its command line and its reasons as an event carries them, everything else as it is. A
    /// reader that needs the process itself has its pid and generation.
    /// </summary>
    internal static ProfileSnapshot WithoutSecrets(ProfileSnapshot s) => s with
    {
        CommandLine = EventCommandLine(s.CommandLine),
        Reasons = EventReasons(s),
        ReasonLog = s.ReasonLog.Select(r => r with { Text = EventReason(r.Text, s.CommandLine) }).ToArray()
    };

    internal static BruceEvent ToEvent(string level, DetectionResult d)
    {
        var s = d.Snapshot;
        return new BruceEvent
        {
            Level = level,
            Category = "detection",
            Pid = s.Pid,
            Process = s.ProcessName,
            Image = s.ImagePath,
            Score = s.Score,
            Trigger = d.Trigger,
            Reasons = EventReasons(s),
            StagedArchives = EventArchives(s.StagedArchives),
            Message = s.StagedArchives.Count <= MaxEventArchives ? "" : FormattableString.Invariant(
                $"{s.StagedArchives.Count:N0} staged archives; the first {MaxEventArchives / 2} and the last {MaxEventArchives / 2} are listed"),
            IncidentId = s.IncidentId,
            ParentPid = s.ParentPid,
            CommandLine = EventCommandLine(s.CommandLine),
            Ancestry = s.Ancestry,
            Techniques = s.Techniques,
            RuleIds = s.ReasonLog.Select(r => r.RuleId).Where(id => !string.IsNullOrEmpty(id))
                                 .Distinct(StringComparer.OrdinalIgnoreCase).Take(MaxEventRuleIds).ToArray(),
            RemoteEndpoints = s.RemoteEndpoints.Take(MaxEventRuleIds).ToArray(),
            Domains = s.Domains.Take(MaxEventRuleIds).ToArray(),
            Sha256 = s.Sha256,
            ProcessStartUtc = s.StartSeen ? s.StartedUtc : null,
            TrustDiscount = s.Trusted ? s.TrustDiscount : null,
        };
    }

    /// <summary>Both ends of a long list, so archives made only to fill it do not hide the one that came after them.</summary>
    private static IReadOnlyList<string> EventArchives(IReadOnlyList<string> all)
        => all.Count <= MaxEventArchives ? all : all.Take(MaxEventArchives / 2).Concat(all.TakeLast(MaxEventArchives / 2)).ToArray();

    /// <summary>The command line with secrets, user names, the machine name and long encoded runs removed, and capped.</summary>
    internal static string EventCommandLine(string? commandLine)
    {
        string redacted;
        try { redacted = IncidentDigest.Redact(commandLine, redact: true); }
        // Never in clear when it could not be checked, and never a reason to lose the event.
        catch (Exception ex) { return $"[not shown: it could not be checked for secrets ({ex.GetType().Name}); {commandLine?.Length ?? 0} characters]"; }
        return redacted.Length <= MaxEventCommandLine
            ? redacted
            : redacted[..MaxEventCommandLine] + $"...[cut, {redacted.Length} chars]";
    }

    // Deliberately swallows everything and never calls back into Info/Error: a sink that
    // throws on every event would otherwise recurse forever now that errors are forwarded.
    private void Emit(BruceEvent e)
    {
        var sink = _sink;
        if (sink is null) return;
        try { sink.Emit(e); } catch { /* never let telemetry break the agent */ }
    }

    private void WriteLine(ConsoleColor color, string message, bool always = false)
    {
        lock (_gate)
        {
            if (!AdmitConsoleLine(always)) return;
            SetColor(color);
            SafeWrite(message);
            ResetColor();
        }
    }

    // Caller holds _gate. One-second windows: the first ConsoleLinesPerSecond entries print,
    // the rest are counted and reported when the next window opens. Raw is never limited,
    // and neither are QUARANTINE and ERROR lines (always), which an operator must see.
    // Redirected output is a file or a pipe being read by a program, so it gets everything.
    private bool AdmitConsoleLine(bool always = false)
    {
        if (_console is null && Console.IsOutputRedirected) return true;
        long now = _millis();
        if (!_windowOpen || now - _windowStart >= 1000)
        {
            FlushSuppressed();
            _windowOpen = true;
            _windowStart = now;
            _shownInWindow = 0;
        }
        if (always) return true;
        if (_shownInWindow < ConsoleLinesPerSecond)
        {
            _shownInWindow++;
            return true;
        }
        _suppressedInWindow++;
        return false;
    }

    // Caller holds _gate.
    private void FlushSuppressed()
    {
        if (_suppressedInWindow == 0) return;
        SafeWrite($"[*] console: {_suppressedInWindow} line(s) not shown to keep up; every event still reached the log sinks");
        _suppressedInWindow = 0;
    }

    private void SafeWrite(string text)
    {
        try { (_console ?? Console.Out).WriteLine(text); } catch { }
    }

    private void SetColor(ConsoleColor c)
    {
        if (_console is not null || Console.IsOutputRedirected) return;
        try { Console.ForegroundColor = c; } catch { }
    }

    private void ResetColor()
    {
        if (_console is not null || Console.IsOutputRedirected) return;
        try { Console.ResetColor(); } catch { }
    }
}
