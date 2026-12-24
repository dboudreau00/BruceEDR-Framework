using System.Diagnostics;
using System.Security.Cryptography;
using System.Security.Principal;
using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Response;
using BruceEDR.Security;
using Microsoft.Win32.SafeHandles;
using static BruceEDR.Native.ScoutNative;

namespace BruceEDR.Scout;

// What the core keeps of Scout after the engine moved into BruceEDR.Scout.exe (docs/COMPANIONS.md): the files and checks that the
// desktop app, the console and the doctor read with no companion installed, and the process helpers the hub's actions and the
// antivirus scanner share. Nothing in this file acts on the machine beyond reading it, except the shared launcher plumbing.

/// <summary>Reads running processes for the reload scan and the truncated-name check. Off the owner thread only.</summary>
public interface IScoutProcessReader
{
    IReadOnlyList<ScoutRunningProcess> Running();
    /// <summary>The full image file name of <paramref name="pid"/>, when the process behind it started at <paramref name="expectedStart"/>.</summary>
    string? FullImageName(int pid, DateTime? expectedStart);
    /// <summary>The session <paramref name="pid"/> runs in, -1 when unknown.</summary>
    int SessionOf(int pid);
}

public sealed record ScoutRunningProcess(int Pid, string Name, string? ImagePath, DateTime? CreatedUtc, int ParentPid = 0);

/// <summary>Opens a RunCommand file so it cannot change until the command ends, and reports what was opened.</summary>
public interface IScoutCommandFiles
{
    /// <summary>Null with the reason when the file fails a check; otherwise a lease held until the command ends.</summary>
    ScoutCommandLease? Open(string fullPath, out string? problem);
}

public sealed record ScoutCommandLease(IDisposable Handle, string Sha256, string Owner, long Size, DateTime LastWriteUtc) : IDisposable
{
    public void Dispose() => Handle.Dispose();
}

/// <summary>What the Scout companion leaves in <c>status.json</c> for the desktop app's and the core's view.</summary>
public sealed record ScoutStatusFile
{
    public DateTime WrittenUtc { get; init; }
    public ScoutStatus? Status { get; init; }
}

/// <summary>Pieces of the old engine class that the core still needs and that read files only.</summary>
public static class ScoutShared
{
    /// <summary>
    /// The folder of BruceEDR.exe, where <c>scout\starter-rules.json</c> and <c>scout\commands</c> live. A companion's program sits in
    /// <c>companions\</c> beside it (or beside it in a zip layout), so from there it is the parent folder. Anything else is the
    /// program's own folder.
    /// </summary>
    public static string InstallDirectory(string? baseDirectory = null)
    {
        string baseDir = (baseDirectory ?? AppContext.BaseDirectory).TrimEnd('\\', '/');
        try
        {
            if (string.Equals(Path.GetFileName(baseDir), "companions", StringComparison.OrdinalIgnoreCase) &&
                Path.GetDirectoryName(baseDir) is { Length: > 0 } parent && File.Exists(Path.Combine(parent, "BruceEDR.exe")))
                return parent + Path.DirectorySeparatorChar;
        }
        catch { /* the program's own folder is the safe answer */ }
        return baseDirectory ?? AppContext.BaseDirectory;
    }

    /// <summary>The shipped starter rules (scout\starter-rules.json beside the agent), every one a dry run.</summary>
    public static IReadOnlyList<ScoutRuleConfig> LoadStarterRules(string path, out string? problem)
    {
        problem = null;
        try
        {
            if (!File.Exists(path)) { problem = $"{path} not found"; return Array.Empty<ScoutRuleConfig>(); }
            var cfg = System.Text.Json.JsonSerializer.Deserialize<ScoutConfig>(File.ReadAllText(path), new System.Text.Json.JsonSerializerOptions
            {
                PropertyNameCaseInsensitive = true, ReadCommentHandling = System.Text.Json.JsonCommentHandling.Skip, AllowTrailingCommas = true
            });
            var rules = (cfg?.Rules ?? Array.Empty<ScoutRuleConfig>()).Where(r => r is not null).ToArray();
            // Starter rules are examples: never armed, never with RunCommand or PowerOff, whatever the file says.
            foreach (var r in rules) if (!string.Equals(r.Mode, ScoutModes.Off, StringComparison.OrdinalIgnoreCase)) r.Mode = ScoutModes.DryRun;
            return rules.Where(r => !(r.Steps ?? Array.Empty<ScoutStepConfig>()).Any(s => s is not null &&
                       ScoutValidation.CanonicalAction(s.Action) is ScoutActions.RunCommand or ScoutActions.PowerOff)).ToArray();
        }
        catch (Exception ex) { problem = $"{path}: {ex.GetType().Name}: {ex.Message}"; return Array.Empty<ScoutRuleConfig>(); }
    }

    /// <summary>
    /// What the running Scout says keeps it from watching (a config it cannot read, a watcher that stopped, another Scout), in its own words
    /// from its status file; null when it reports nothing of the kind.
    /// </summary>
    public static string? CompanionProblem(Companions.CompanionStatusReading reading)
        => reading is { Running: true, Status: { State: Companions.CompanionStates.Degraded, LastProblem: { } problem } } &&
           (problem.StartsWith("Scout ", StringComparison.Ordinal) || problem.StartsWith("another BruceEDR Scout", StringComparison.Ordinal)) ? problem : null;

    /// <summary>
    /// The rules Scout runs for a config: its own, and the starter rules when <c>loadStarterRules</c> is on. A rule in the config wins over a
    /// starter rule with the same id, as in the engine. Every program that counts or tests the rules asks here, so none leaves the starters out.
    /// </summary>
    public static ScoutConfig WithStarterRules(ScoutConfig scout, string installDirectory)
    {
        if (!scout.LoadStarterRules) return scout;
        var rules = scout.Rules.ToList();
        foreach (var s in LoadStarterRules(Path.Combine(installDirectory, "scout", "starter-rules.json"), out _))
            if (!rules.Any(r => string.Equals(r.Id?.Trim(), s.Id?.Trim(), StringComparison.OrdinalIgnoreCase))) rules.Add(s);
        return new ScoutConfig
        {
            Mode = scout.Mode, AllowHostActions = scout.AllowHostActions, AllowCustomCommands = scout.AllowCustomCommands,
            CooldownSeconds = scout.CooldownSeconds, MaxHostActionRunsPerHour = scout.MaxHostActionRunsPerHour,
            LoadStarterRules = true, Rules = rules.ToArray()
        };
    }

    /// <summary>The lockdown as the screens show it, from the state file; null when none is recorded.</summary>
    public static ScoutLockdown? LockdownOf(ScoutLockdownStore store, IReadOnlyList<string> drift)
    {
        var state = store.TryRead(out var problem);
        if (problem is not null)
            return new ScoutLockdown { Changes = new[] { problem + "; follow the manual recovery in docs/SCOUT.md" }, Drift = drift };
        if (state is null) return null;
        return new ScoutLockdown
        {
            SinceUtc = state.SinceUtc, RuleId = state.RuleId, Changes = state.Entries.OrderBy(e => e.Seq).Select(ScoutLockdownStore.Describe).ToArray(), Drift = drift
        };
    }

    /// <summary>What a RunCommand step would start, in words, for a dry run. Reads the file to hash it; starts nothing.</summary>
    public static string DescribeCommand(ScoutStepConfig s, ScoutRuleConfig rule, string processName, string account, string installDir,
        ScoutPaths paths, Func<string, string?> fileProblem)
    {
        var hypothetical = new ScoutMatch
        {
            RunId = "(dry run)", RuleId = rule.Id, ConfiguredName = processName, Pid = 0, ProcessName = processName,
            ImagePath = @"<the matched program's path>", ProcessStartUtc = null
        };
        var plan = ScoutCommands.BuildPlan(s, hypothetical, installDir, Path.Combine(paths.Runs, "<run id>"), false, out string error);
        if (plan is null) return "refuse to start the command: " + error;
        string? problem = fileProblem(plan.Script);
        string? sha = null;
        if (problem is null)
        {
            try { using var fs = File.Open(plan.Script, FileMode.Open, FileAccess.Read, FileShare.Read); sha = Convert.ToHexString(SHA256.HashData(fs)); }
            catch (Exception ex) { problem = $"it could not be read ({ex.GetType().Name})"; }
        }
        return ScoutCommands.Describe(plan, s.Arguments ?? Array.Empty<string>(), account, problem, sha);
    }
}

/// <summary>Kinds of process action Scout asks the host for.</summary>
public enum ScoutProcessAction { Suspend, Kill }

/// <summary>Running processes, read off the owner thread for the reload scan and the truncated-name check.</summary>
public sealed class WindowsProcessReader : IScoutProcessReader
{
    public IReadOnlyList<ScoutRunningProcess> Running()
    {
        var list = new List<ScoutRunningProcess>();
        foreach (var p in Process.GetProcesses())
        {
            using (p)
            {
                if (p.Id <= 4) continue;
                var live = ContainmentGuard.Describe(p.Id);
                if (live is null) continue;
                list.Add(new ScoutRunningProcess(p.Id, Path.GetFileName(live.ImagePath ?? live.Name + ".exe"), live.ImagePath, live.CreatedUtc));
            }
        }
        return list;
    }

    public string? FullImageName(int pid, DateTime? expectedStart)
    {
        var live = ContainmentGuard.Describe(pid);
        if (live?.ImagePath is null) return null;
        if (expectedStart is { } s && live.CreatedUtc is { } c && (c - s).Duration() > TimeSpan.FromSeconds(2)) return null;
        return live.ImagePath;
    }

    public int SessionOf(int pid) => ProcessIdToSessionId(pid, out int s) ? s : -1;
}

/// <summary>
/// Opens a RunCommand file with FileShare.Read only, so it cannot be written, replaced or deleted until the command
/// ends, proves the handle is the path (no link on the way), hashes it through the handle and checks its ACL again.
/// Shared with the antivirus scanner's launcher.
/// </summary>
public sealed class WindowsCommandFiles : IScoutCommandFiles
{
    public ScoutCommandLease? Open(string fullPath, out string? problem)
    {
        problem = null;
        SafeFileHandle? handle = null;
        try
        {
            handle = File.OpenHandle(fullPath, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (!SafePaths.HandleIs(handle, fullPath, out string? actual)) { problem = $"it resolves to {actual}"; handle.Dispose(); return null; }
            // Hashed through the handle with RandomAccess, which leaves the handle open for the lease.
            using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            var buffer = new byte[81920];
            long offset = 0;
            int read;
            while ((read = RandomAccess.Read(handle, buffer, offset)) > 0) { hash.AppendData(buffer, 0, read); offset += read; }
            string sha = Convert.ToHexString(hash.GetHashAndReset());
            if (ScoutCommandPath.MachineProblem(fullPath) is { } risk) { problem = risk; handle.Dispose(); return null; }
            var info = new FileInfo(fullPath);
            string owner;
            try { owner = info.GetAccessControl().GetOwner(typeof(NTAccount))?.Value ?? "unknown"; } catch { owner = "unknown"; }
            var lease = new ScoutCommandLease(new HandleHolder(handle), sha, owner, info.Length, info.LastWriteTimeUtc);
            handle = null;
            return lease;
        }
        catch (Exception ex)
        {
            handle?.Dispose();
            problem = $"it could not be opened ({ex.GetType().Name})";
            return null;
        }
    }

    private sealed class HandleHolder : IDisposable
    {
        private readonly SafeFileHandle _h;
        public HandleHolder(SafeFileHandle h) => _h = h;
        public void Dispose() => _h.Dispose();
    }
}
