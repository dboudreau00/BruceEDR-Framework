using BruceEDR.Detection;

namespace BruceEDR.AvBridgeExe;

/// <summary>
/// Ties a Microsoft Defender detection to the running processes it is about, the way the engine did before 3.9 with the processes it
/// followed: a process the detection names by pid, when that pid still belongs to the process that had it then; every running process
/// whose program is a file it detected; and the program that was handling the file, but only when exactly one running process runs
/// that program (twenty browser processes share one program, and the report does not say which of them it was, so none is charged).
/// What it returns is only a candidate: the core checks pid and start time again and scores the ones it follows.
/// </summary>
public static class DefenderScoring
{
    /// <summary>How far a start time may differ and still be the same process (Windows rounds, and Defender writes its own clock).</summary>
    internal static readonly TimeSpan StartSlack = TimeSpan.FromSeconds(2);

    /// <returns>Each process with whether it only opened or fetched the file: such a program is scored once, however many files that is.</returns>
    public static IReadOnlyList<(RunningProcess Process, bool Opened)> Resolve(ExternalDetection d, IProcessProbe probe, int ownPid)
    {
        var hits = new List<(RunningProcess Process, bool Opened)>();
        bool Detected(RunningProcess p) => d.Files.Any(f => string.Equals(f, p.ImagePath, StringComparison.OrdinalIgnoreCase));
        void Add(RunningProcess p, bool opened)
        {
            if (p.Pid <= 4 || p.Pid == ownPid || hits.Any(h => h.Process.Pid == p.Pid)) return;
            hits.Add((p, opened));
        }

        foreach (var (pid, started) in d.Processes)
        {
            if (pid <= 4) continue;
            var p = probe.Find(pid);
            if (p is null) continue;
            if (started is { } s ? (p.CreatedUtc - s.ToUniversalTime()).Duration() <= StartSlack : p.CreatedUtc <= d.TimeUtc.ToUniversalTime() + StartSlack)
                Add(p, opened: d.Openers.Contains(pid) && !Detected(p));
        }

        bool actingKnown = IsFullPath(d.ActingImage);
        bool needsList = d.Files.Any(IsFullPath) || actingKnown;
        if (!needsList) return hits;
        var running = probe.Running();
        foreach (var p in running)
            if (Detected(p)) Add(p, opened: false);
        if (actingKnown)
        {
            var acting = running.Where(p => string.Equals(p.ImagePath, d.ActingImage, StringComparison.OrdinalIgnoreCase)).ToList();
            if (acting.Count == 1) Add(acting[0], opened: true);
        }
        return hits;
    }

    private static bool IsFullPath(string? path)
        => !string.IsNullOrEmpty(path) && path.IndexOfAny(new[] { '\\', '/' }) >= 0 && Path.IsPathFullyQualified(path);
}
