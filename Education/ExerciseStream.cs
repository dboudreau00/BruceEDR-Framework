using System.Globalization;
using System.Text;
using BruceEDR.Core;

namespace BruceEDR.Education;

/// <summary>What one line of the live stream is about.</summary>
public enum StreamLineKind
{
    /// <summary>The exercise started or ended.</summary>
    Exercise,
    /// <summary>An incident began, or its attack steps ran out.</summary>
    Incident,
    /// <summary>One signal fed to the engine, with the reasons it added, the score change and any verdict.</summary>
    Signal,
    /// <summary>A verdict on a process other than the signal's own.</summary>
    Verdict,
    /// <summary>Something the learner did, and what the exercise made of it.</summary>
    Learner,
    /// <summary>Attack steps that did not happen because the attack was contained first.</summary>
    Prevented
}

/// <summary>
/// One line of the real-time feed the console window shows: when, which incident, which process, what happened,
/// which rules scored, how the score moved and the verdict. The fields are for a GUI to lay out in columns;
/// <see cref="Text"/> is the same line as the console prints it.
/// </summary>
public sealed record ExerciseStreamLine
{
    /// <summary>Exercise clock: time since the exercise started.</summary>
    public required TimeSpan At { get; init; }
    public required StreamLineKind Kind { get; init; }
    /// <summary>Incident number, or 0 for a line about the whole exercise.</summary>
    public int Incident { get; init; }
    public int Pid { get; init; }
    public string Process { get; init; } = "";
    /// <summary>The signal kind (ProcessStart, FileCreate...) for a signal line; empty otherwise.</summary>
    public string SignalKind { get; init; } = "";
    /// <summary>What happened, in one line.</summary>
    public string Event { get; init; } = "";
    /// <summary>Rules and heuristics that added points on this line, as <c>id +points</c>.</summary>
    public IReadOnlyList<string> Rules { get; init; } = Array.Empty<string>();
    /// <summary>Change in the process's score on this line.</summary>
    public int ScoreDelta { get; init; }
    /// <summary>The process's score after this line.</summary>
    public int Score { get; init; }
    /// <summary>WARN, QUARANTINE, or empty when this line raised no verdict.</summary>
    public string Verdict { get; init; } = "";

    /// <summary>The line as the console prints it.</summary>
    public string Text => ExerciseStreamFormat.Format(this);
}

/// <summary>The console layout of a stream line, and plain-words descriptions of signals.</summary>
public static class ExerciseStreamFormat
{
    private const int MaxEvent = 110;

    /// <summary>The exercise clock as the stream and the report print it: <c>+hh:mm:ss.f</c>. A recording can be longer than a day,
    /// so the hours are all of them, not the hours of the last day.</summary>
    public static string Clock(TimeSpan t)
        => (t < TimeSpan.Zero ? "-" : "+") + ((int)t.Duration().TotalHours).ToString("00", CultureInfo.InvariantCulture) +
           t.Duration().ToString(@"\:mm\:ss\.f", CultureInfo.InvariantCulture);

    /// <summary>A duration in words a learner reads quickly: <c>45 s</c>, <c>3 min 05 s</c>, <c>2 h 10 min</c>.</summary>
    public static string Duration(TimeSpan t)
    {
        if (t < TimeSpan.Zero) t = TimeSpan.Zero;
        if (t.TotalSeconds < 60) return t.TotalSeconds.ToString(t.TotalSeconds < 10 ? "0.0" : "0", CultureInfo.InvariantCulture) + " s";
        if (t.TotalMinutes < 60) return $"{(int)t.TotalMinutes} min {t.Seconds:00} s";
        if (t.TotalHours < 48) return $"{(int)t.TotalHours} h {t.Minutes:00} min";
        return $"{(int)t.TotalDays} d {t.Hours:00} h";
    }

    public static string Format(ExerciseStreamLine l)
    {
        var sb = new StringBuilder();
        sb.Append(Clock(l.At)).Append("  ");
        sb.Append(l.Incident > 0 ? "#" + l.Incident.ToString("00", CultureInfo.InvariantCulture) : "   ").Append("  ");
        switch (l.Kind)
        {
            case StreamLineKind.Signal:
            case StreamLineKind.Verdict:
                sb.Append((l.Process.Length > 0 ? l.Process : "pid") + "[" + l.Pid.ToString(CultureInfo.InvariantCulture) + "]");
                sb.Append("  ").Append(l.Kind == StreamLineKind.Verdict ? "verdict" : l.SignalKind);
                if (l.Event.Length > 0) sb.Append("  ").Append(l.Event);
                if (l.Rules.Count > 0) sb.Append("  | rules: ").Append(string.Join(", ", l.Rules));
                if (l.ScoreDelta != 0 || l.Verdict.Length > 0)
                    sb.Append("  | score ").Append(l.ScoreDelta.ToString("+0;-0;0", CultureInfo.InvariantCulture))
                      .Append(" = ").Append(l.Score.ToString(CultureInfo.InvariantCulture));
                if (l.Verdict.Length > 0) sb.Append("  | ").Append(l.Verdict);
                break;
            case StreamLineKind.Learner:
                sb.Append("you: ").Append(l.Event);
                break;
            default:
                sb.Append(l.Event);
                break;
        }
        return sb.ToString();
    }

    /// <summary>One signal in plain words, on one line.</summary>
    public static string Describe(Signal s)
    {
        string text = s.Kind switch
        {
            Core.SignalKind.ProcessStart when ProcessRundown.Is(s) => "was already running: " + (s.CommandLine.Length > 0 ? s.CommandLine : s.ImagePath),
            Core.SignalKind.ProcessStart => (s.ParentPid > 0 ? $"started by pid {s.ParentPid}: " : "started: ") +
                                            (s.CommandLine.Length > 0 ? s.CommandLine : s.ImagePath),
            Core.SignalKind.ProcessStop => "exited",
            Core.SignalKind.ImageLoad => "loaded " + s.FilePath,
            Core.SignalKind.FileCreate => (s.Detail == "open" ? "opened " : "wrote ") + s.FilePath,
            Core.SignalKind.FileDelete => "deleted " + s.FilePath,
            Core.SignalKind.FileRename => "renamed " + s.FilePath + (string.IsNullOrEmpty(s.Detail) ? "" : " -> " + s.Detail),
            Core.SignalKind.NetworkConnect => $"connected to {s.RemoteAddress}:{s.RemotePort}",
            Core.SignalKind.RegistryWrite => "wrote registry " + s.RegistryKey + (string.IsNullOrEmpty(s.RegistryValue) ? "" : " value " + s.RegistryValue),
            Core.SignalKind.DnsQuery => "resolved " + s.Domain,
            Core.SignalKind.ProcessAccess => $"opened pid {s.TargetPid}{(string.IsNullOrEmpty(s.Detail) ? "" : " (" + s.Detail + ")")} with access 0x{s.DesiredAccess:X}",
            Core.SignalKind.ScriptContent => "script seen by AMSI: " + s.ScriptText,
            Core.SignalKind.NamedPipe => "pipe " + s.PipeName,
            Core.SignalKind.MemoryMatch => "memory match " + s.Detail,
            Core.SignalKind.KernelRefusal => "kernel refused " + s.Detail,
            _ => s.Kind.ToString()
        };
        return OneLine(text, MaxEvent);
    }

    internal static string OneLine(string text, int max)
    {
        var sb = new StringBuilder(text.Length);
        bool space = false;
        foreach (char c in text)
        {
            if (char.IsWhiteSpace(c)) { if (!space && sb.Length > 0) sb.Append(' '); space = true; continue; }
            sb.Append(c);
            space = false;
        }
        string s = sb.ToString().TrimEnd();
        return s.Length <= max ? s : s[..(max - 3)] + "...";
    }
}
