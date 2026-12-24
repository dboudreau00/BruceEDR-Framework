using BruceEDR.Configuration;
using BruceEDR.Security;

namespace BruceEDR.Hosting;

/// <summary>
/// What the composition does about a rule pack, a list or a playbook it could not READ because another program holds the file open: what
/// is running stays, every status says so, and it tries again until it works. A file that is not valid is another matter and is
/// refused for good, as before.
/// </summary>
public sealed partial class Composition
{
    /// <summary>How long a start waits for held files, in all; a reload, which has something to keep, waits less.</summary>
    internal static readonly TimeSpan HeldAtStart = ConfigLoader.StartPatience;
    private static readonly TimeSpan HeldAtReload = TimeSpan.FromSeconds(1);

    /// <summary>How often held files are tried again. Tests shorten it.</summary>
    internal static TimeSpan HeldRetry { get; set; } = TimeSpan.FromSeconds(10);

    private sealed record HeldContent(string What, string Instead, IReadOnlyList<string> Files, Action<HeldFiles> Load);

    private readonly object _heldGate = new();
    private readonly List<HeldContent> _held = new();
    private Timer? _heldTimer;

    private IReadOnlyList<string> MissingContent()
    {
        lock (_heldGate) return _held.Select(h => $"{h.What} could not be read because another program holds {Path.GetFileName(h.Files[0])} open; {h.Instead}").ToArray();
    }

    /// <summary>
    /// Notes what <paramref name="files"/> could not read under <paramref name="what"/>, warns and tries again later; or, when nothing was
    /// held, forgets an earlier note.
    /// </summary>
    private void NoteHeld(string what, string instead, HeldFiles files, Action<HeldFiles> load)
    {
        lock (_heldGate)
        {
            _held.RemoveAll(h => h.What == what);
            if (files.Held.Count == 0) return;
            _held.Add(new HeldContent(what, instead, files.Held.ToArray(), load));
            if (!_closing) (_heldTimer ??= new Timer(_ => RetryHeld())).Change(HeldRetry, Timeout.InfiniteTimeSpan);
        }
        Log.Warn($"{what} could not be read: another program holds {string.Join(", ", files.Held)} open. {char.ToUpperInvariant(instead[0])}{instead[1..]}. " +
                 $"BruceEDR tries again every {HeldRetry.TotalSeconds:0} seconds");
    }

    private void RetryHeld()
    {
        // The same lock as a reload, so the two never replace each other's work.
        lock (_applyGate)
        {
            if (_closing) return;
            HeldContent[] held;
            lock (_heldGate) held = _held.ToArray();
            foreach (var h in held)
            {
                if (!HeldFiles.AreFree(h.Files)) continue;
                try
                {
                    var files = new HeldFiles(TimeSpan.Zero);
                    h.Load(files);
                    NoteHeld(h.What, h.Instead, files, h.Load);
                    if (files.Held.Count == 0) Log.Info($"{h.What}: read now and in force");
                }
                catch (Exception ex) { Log.Error($"{h.What}: reading again failed", ex); }
            }
            lock (_heldGate)
                if (_held.Count > 0 && !_closing) _heldTimer?.Change(HeldRetry, Timeout.InfiniteTimeSpan);
        }
    }

    /// <summary>
    /// Loads the rules of <paramref name="d"/> and puts them in force. When a pack could not be read and rules are running, those stay:
    /// a set with a hole in it, or none, must not replace a whole one because some program had a file open.
    /// </summary>
    private void PutRulesInForce(DetectionConfig d, Core.Logger log, HeldFiles files, out Detection.RuleSet packs)
    {
        var rules = LoadRules(d, log, out packs, packWriteRisk: PackWriteRisk, held: files);
        _ruleHolder.BudgetExhaustedAlert = msg => Log.Info("WARNING: " + msg);
        if (files.Held.Count > 0 && Rules.Rules.Count > 0) return;
        _ruleHolder.Set(rules);
        Rules = rules;
    }

    private void PutIntelInForce(IntelConfig i, Core.Logger log, HeldFiles files)
    {
        var feed = LoadIntel(i, log, PackWriteRisk, files);
        if (files.Held.Count > 0 && Intel.Count > 0) return;
        _intelHolder.Set(feed);
        Intel = feed;
    }

    private void NoteHeldRules(HeldFiles files, bool atStart) => NoteHeld("a rule pack",
        atStart ? "the rules that could be read are running" : $"the {Rules.Rules.Count} rule(s) that were running stay in force", files,
        f => PutRulesInForce(Config.Detection, Log, f, out _));

    private void NoteHeldIntel(HeldFiles files) => NoteHeld("an indicator feed", "the indicators read before stay in force", files,
        f => PutIntelInForce(Config.Intel, Log, f));
}
