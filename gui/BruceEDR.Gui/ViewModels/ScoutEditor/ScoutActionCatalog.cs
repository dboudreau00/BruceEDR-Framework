using System.Globalization;
using System.Text.RegularExpressions;
using BruceEDR.Configuration;

namespace BruceEDR.Gui.ViewModels;

/// <summary>The optional arguments a step can carry. An action reads some of them; the rest stay hidden but are never dropped.</summary>
[Flags]
public enum ScoutArg
{
    None = 0,
    Message = 1,
    Sessions = 2,
    Adapters = 4,
    DenyRemovableStorage = 8,
    IncludeConnected = 16,
    AllowOnPhysicalHost = 32,
    RecordCache = 64,
    MaxMegabytes = 128,
    Command = 256,
    Arguments = 512,
    TimeoutSeconds = 1024,
    Immediate = 2048,
}

/// <summary>
/// What the screen says about one action: its name, one sentence on what it does and whether unlock reverses it, and which
/// argument fields it reads. The host-level and unlock facts come from <see cref="ScoutActions"/>, the contract, so the screen
/// cannot disagree with the engine about which actions are dangerous.
/// </summary>
public sealed record ScoutActionInfo(string Action, string Glyph, string Sentence, string? HostEffect, ScoutArg Reads)
{
    public bool IsHostLevel => ScoutActions.IsHostLevel(Action);
    public bool NeedsUnlock => ScoutActions.IsNeedsUnlock(Action);
    public bool IsRunCommand => Action == ScoutActions.RunCommand;
    public bool ReadsArg(ScoutArg a) => (Reads & a) == a;
}

public static class ScoutActionCatalog
{
    private static readonly ScoutActionInfo[] All =
    {
        new(ScoutActions.Log, "", "Writes a line to the event log and the audit trail; nothing to undo.", null, ScoutArg.Message),
        new(ScoutActions.Notify, "", "Sends an alert that every configured sink and the tray icon pick up; nothing to undo.", null, ScoutArg.None),
        new(ScoutActions.MessageUser, "", "Shows a message box on the desktop of the signed-in users; nothing to undo.", null, ScoutArg.Message | ScoutArg.Sessions),
        new(ScoutActions.FlushDns, "", "Empties the Windows DNS cache, which destroys evidence unless you record the names first; nothing to undo.", null, ScoutArg.RecordCache),
        new(ScoutActions.Suspend, "", "Freezes the matched process; unlock does not reverse it, use Release on the Dashboard.", null, ScoutArg.None),
        new(ScoutActions.CollectTriage, "", "Saves a forensic package (command line, modules, connections) of the matched process; nothing to undo.", null, ScoutArg.None),
        new(ScoutActions.MemoryDump, "", "Writes the matched process's memory into the encrypted vault, secrets included; nothing to undo.", null, ScoutArg.MaxMegabytes),
        new(ScoutActions.FirewallBlock, "", "Blocks the matched program from sending network traffic; unlock does not reverse it, use Release on the Dashboard.", null, ScoutArg.None),
        new(ScoutActions.Kill, "", "Ends the matched process and the programs it started; it cannot be undone and loses what was in its memory.", null, ScoutArg.None),
        new(ScoutActions.QuarantineImage, "", "Moves the matched program's file into the encrypted vault once it has exited; unlock does not reverse it, restore it from the vault.", null, ScoutArg.None),
        new(ScoutActions.LockSession, "", "Sends the chosen session back to the sign-in screen while its programs keep running; unlock does not reverse it, the user signs in again.", null, ScoutArg.Sessions),
        new(ScoutActions.LogOffUser, "", "Logs the chosen session off, so its programs end and unsaved work is lost; unlock does not reverse it.", "Logs people off. Their unsaved work is lost.", ScoutArg.Sessions),
        new(ScoutActions.BlockImage, "", "Stops every future start of the rule's names on this PC; unlock reverses it.", "Blocks every future start of the watched names, on the whole PC.", ScoutArg.None),
        new(ScoutActions.IsolateHost, "", "Cuts this PC off from the network except your allowlist; unlock reverses it.", "Cuts the whole PC off the network.", ScoutArg.None),
        new(ScoutActions.NetworkCut, "", "Disables the hardware network adapters; unlock reverses it.", "Turns off the network adapters.", ScoutArg.Adapters),
        new(ScoutActions.UsbLock, "", "Blocks USB storage devices, never keyboards or mice; unlock reverses it.", "Blocks USB storage on the whole PC.", ScoutArg.DenyRemovableStorage | ScoutArg.IncludeConnected),
        new(ScoutActions.RunCommand, "", "Runs a program or script you choose with this agent's full rights; unlock does not reverse it.", "Runs your program or script with this agent's full rights.", ScoutArg.Command | ScoutArg.Arguments | ScoutArg.TimeoutSeconds),
        new(ScoutActions.PowerOff, "", "Forces this PC to shut down, on a virtual machine unless you allow a physical one; unlock does not reverse it.", "Shuts the PC down by force.", ScoutArg.AllowOnPhysicalHost | ScoutArg.Immediate),
        new(ScoutActions.RequireUnlock, "", "Puts this PC into LOCKDOWN until the unlock password is entered, even if no other step changed anything; unlock reverses it.", null, ScoutArg.None),
    };

    private static readonly Dictionary<string, ScoutActionInfo> ByAction = All.ToDictionary(a => a.Action, StringComparer.Ordinal);

    /// <summary>Every action in the contract's order, so a new action in <see cref="ScoutActions.All"/> without text here is caught by a test.</summary>
    public static IReadOnlyList<ScoutActionInfo> Actions => All;

    /// <summary>The text for an action. A word the contract does not know gets a plain, non-reassuring entry instead of an exception.</summary>
    public static ScoutActionInfo Get(string? action)
        => action is not null && ByAction.TryGetValue(action, out var info)
            ? info
            : new ScoutActionInfo(action ?? "", "", "This action is not one Scout knows. The engine will refuse the rule.", null, ScoutArg.None);

    public static bool Known(string? action) => action is not null && ByAction.ContainsKey(action);
}

/// <summary>Offsets are whole seconds from 0 to an hour. They are typed and shown as "30 s", "2 min", "1 h".</summary>
public static class ScoutTime
{
    private static readonly Regex Whole = new(@"^\s*(?:(?<n>\d+)\s*(?<u>[a-z]*)\s*)+$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    public static string Format(int seconds)
    {
        if (seconds < 0) seconds = 0;
        if (seconds < 60) return seconds.ToString(CultureInfo.InvariantCulture) + " s";
        int h = seconds / 3600, m = seconds % 3600 / 60, s = seconds % 60;
        var parts = new List<string>(3);
        if (h > 0) parts.Add(h.ToString(CultureInfo.InvariantCulture) + " h");
        if (m > 0) parts.Add(m.ToString(CultureInfo.InvariantCulture) + " min");
        if (s > 0) parts.Add(s.ToString(CultureInfo.InvariantCulture) + " s");
        return string.Join(" ", parts);
    }

    /// <summary>"+25 s": how long after the block above this one starts. "" when both start at the same moment.</summary>
    public static string Gap(int previous, int current) => current > previous ? "+" + Format(current - previous) : "";

    public static string RangeText => $"{ScoutLimits.AfterSeconds.Min} s to 1 h ({ScoutLimits.AfterSeconds.Max} s)";

    /// <summary>Reads "30", "30 s", "2 min", "1 h" or "1 min 30 s". Null seconds and a reason when it cannot be used.</summary>
    public static (int? Seconds, string Error) TryParse(string? text)
    {
        string t = (text ?? "").Trim();
        if (t.Length == 0) return (null, "Type when this step may start, like 30 or 2 min.");
        if (t.StartsWith('-')) return (null, "A step cannot start before the match. " + $"Offsets run from {RangeText}.");
        var whole = Whole.Match(t);
        if (!whole.Success)
        {
            if (t.Contains('.') || t.Contains(',')) return (null, "Use whole seconds, like 30, or 2 min.");
            return (null, "Type a number of seconds, like 30, or a time like 2 min.");
        }

        var numbers = whole.Groups["n"].Captures;
        var units = whole.Groups["u"].Captures;
        long total = 0;
        for (int i = 0; i < numbers.Count; i++)
        {
            string unit = units[i].Value.ToLowerInvariant();
            if (!long.TryParse(numbers[i].Value, NumberStyles.None, CultureInfo.InvariantCulture, out long n) || n > 100_000_000)
                return (null, $"Offsets run from {RangeText}.");
            if (unit.Length == 0 && numbers.Count > 1) return (null, "Give every part a unit, like 1 min 30 s.");
            long mult = unit switch
            {
                "" or "s" or "sec" or "secs" or "second" or "seconds" => 1,
                "m" or "min" or "mins" or "minute" or "minutes" => 60,
                "h" or "hr" or "hrs" or "hour" or "hours" => 3600,
                _ => -1,
            };
            if (mult < 0) return (null, $"'{units[i].Value}' is not a unit. Use s, min or h.");
            total += n * mult;
        }
        if (total < ScoutLimits.AfterSeconds.Min || total > ScoutLimits.AfterSeconds.Max)
            return (null, $"Offsets run from {RangeText}.");
        return ((int)total, "");
    }
}
