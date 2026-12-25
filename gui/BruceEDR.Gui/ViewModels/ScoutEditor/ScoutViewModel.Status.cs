using System.Collections.ObjectModel;
using System.Globalization;
using BruceEDR.Configuration;
using BruceEDR.Scout;

namespace BruceEDR.Gui.ViewModels;

/// <summary>
/// A rule whose PowerOff Scout is holding back, as a line of the red banner with its Re-arm button. The text is the engine's
/// line from <see cref="ScoutStatus.PowerOffHeldBack"/>, shown as it is; the rule id for the Re-arm button is read back out of it
/// with the contract's own format (<see cref="ScoutWarnings.PowerOffHeldBack"/>), and a line that does not fit the format gets no
/// rule id, so its Re-arm button stays off rather than re-arming a guess.
/// </summary>
public sealed class ScoutHoldRow
{
    public ScoutHoldRow(string line)
    {
        Text = line ?? "";
        (RuleId, Boots) = Parse(Text);
    }

    public string RuleId { get; }
    public int Boots { get; }
    public string Text { get; }
    public bool CanRearm => RuleId.Length > 0;
    public string AutomationName => CanRearm ? $"Re-arm power-off for rule {RuleId}" : "Re-arm power-off";

    /// <summary>The rule id and boot count in a line written with <see cref="ScoutWarnings.PowerOffHeldBack"/>, or ("", 0).</summary>
    public static (string RuleId, int Boots) Parse(string line)
    {
        string format = ScoutWarnings.PowerOffHeldBack;
        int a = format.IndexOf("{0}", StringComparison.Ordinal), b = format.IndexOf("{1}", StringComparison.Ordinal);
        if (a < 0 || b < a) return ("", 0);
        string prefix = format[..a], middle = format[(a + 3)..b];
        if (!line.StartsWith(prefix, StringComparison.Ordinal)) return ("", 0);
        int end = line.IndexOf(middle, prefix.Length, StringComparison.Ordinal);
        if (end <= prefix.Length) return ("", 0);
        string id = line[prefix.Length..end];
        int start = end + middle.Length, stop = start;
        while (stop < line.Length && char.IsAsciiDigit(line[stop])) stop++;
        if (!int.TryParse(line[start..stop], NumberStyles.None, CultureInfo.InvariantCulture, out int boots)) return ("", 0);
        // Only a line the format produces exactly counts, so a reworded or truncated line never re-arms a guessed rule.
        return string.Equals(string.Format(CultureInfo.InvariantCulture, format, id, boots), line, StringComparison.Ordinal) ? (id, boots) : ("", 0);
    }
}

/// <summary>One line of the lockdown banner's drift list.</summary>
public sealed record ScoutDriftLine(string Text, bool Stopped);

// The honest-status half of the Scout screen: what Scout is doing now (from IScoutService.Status), the lockdown banner and its
// unlock box, the custom commands modal, the PowerOff acknowledgement and the held-back banner. Everything that is shown on
// every screen (the status bar chips, the banners) is a property here, so MainWindow only binds to it.
public sealed partial class ScoutViewModel
{
    private ScoutStatus _status = new();
    private readonly ObservableCollection<ScoutRunRow> _history = new();
    private readonly ObservableCollection<ScoutHoldRow> _held = new();
    private string _lastRunKey = "";      // the last run and how far its steps are, as last read
    private string _historyKey = "";
    private bool _historyLoaded;
    private int _statusRefreshing;
    private bool _diskArmedHost;
    private IReadOnlyList<string> _diskPowerOffRules = Array.Empty<string>();

    // -------------------------------------------------------------- reading the engine's state
    public ScoutStatus Status => _status;
    public ObservableCollection<ScoutRunRow> History => _history;
    public bool HasHistory => _history.Count > 0;
    public ObservableCollection<ScoutHoldRow> HeldBack => _held;
    public bool HasHeldBack => _held.Count > 0;

    private sealed record Snapshot(ScoutStatus Status, IReadOnlyList<ScoutRun>? History, IReadOnlyList<string> Held);

    private Snapshot Read(IScoutService svc, string lastRunKey, bool historyLoaded)
    {
        ScoutStatus st;
        try { st = svc.Status(); }
        catch (Exception ex)
        {
            Fail("scout status", ex);
            // An engine that cannot say what it is doing is not shown as watching.
            st = new ScoutStatus { Watching = false, NotWatchingReason = "Scout's state could not be read: " + ex.Message };
        }

        IReadOnlyList<ScoutRun>? runs = null;
        if (!historyLoaded || Key(st.LastRun) != lastRunKey)
        {
            try { runs = svc.History(50); }
            catch (Exception ex) { Fail("scout history", ex); }
        }

        return new Snapshot(st, runs, st.PowerOffHeldBack ?? Array.Empty<string>());
    }

    /// <summary>
    /// A run and the outcome of each of its steps. The engine writes the same run again after every step, so the run's id alone does not
    /// say whether the list is up to date.
    /// </summary>
    private static string Key(ScoutRun? run) => run is null ? "" : run.RunId + "|" + string.Join(",", (run.Steps ?? Array.Empty<ScoutStepResult>()).Select(s => s.Outcome));

    /// <summary>True while a run in the list still has a step to come: an older one goes on behind a newer one, so the list is read again.</summary>
    private bool RunsUnfinished
        => _history.Any(h => (h.Run.Steps ?? Array.Empty<ScoutStepResult>()).Any(s => s.Outcome is ScoutStepOutcome.Pending or ScoutStepOutcome.Running));

    /// <summary>Asks the engine what it is doing now and shows it. Cheap enough to call every couple of seconds.</summary>
    public void RefreshStatus()
    {
        FollowFile();
        var svc = _service;
        if (svc is null) return;
        ApplySnapshot(Read(svc, _lastRunKey, _historyLoaded && !RunsUnfinished));
    }

    /// <summary>The same, with the reads off the UI thread. The result is shown where the call was awaited, and dropped if the service was swapped meanwhile.</summary>
    public async Task RefreshStatusAsync()
    {
        if (Interlocked.Exchange(ref _statusRefreshing, 1) != 0) return;
        try
        {
            FollowFile();
            var svc = _service;
            if (svc is null) return;
            string last = _lastRunKey;
            bool loaded = _historyLoaded && !RunsUnfinished;
            var snap = await Task.Run(() => Read(svc, last, loaded));
            if (!ReferenceEquals(svc, _service)) return;
            ApplySnapshot(snap);
        }
        finally
        {
            Interlocked.Exchange(ref _statusRefreshing, 0);
        }
    }

    private void ApplySnapshot(Snapshot snap)
    {
        _status = snap.Status;
        ForgetOldUnlock();
        string key = snap.History is null ? _historyKey : string.Join("\n", snap.History.Select(Key));
        if (snap.History is not null) { _lastRunKey = Key(snap.Status.LastRun); }
        if (snap.History is not null && (!_historyLoaded || key != _historyKey))
        {
            _historyKey = key;
            var open = new HashSet<string>(_history.Where(h => h.IsExpanded).Select(h => h.Run.RunId));
            _history.Clear();
            foreach (var run in snap.History) _history.Add(new ScoutRunRow(run) { IsExpanded = open.Contains(run.RunId) });
            _historyLoaded = true;
            OnPropertyChanged(nameof(HasHistory));
        }
        _held.Clear();
        foreach (var line in snap.Held) _held.Add(new ScoutHoldRow(line));
        OnPropertyChanged(nameof(HasHeldBack));
        RaiseStatus();
        RefreshRuleStates();
        RebuildChoices();
        RaiseCommands();
    }

    private void CaptureDiskFlags()
    {
        var rules = (_disk.Rules ?? Array.Empty<ScoutRuleConfig>()).Where(r => r is not null).ToList();
        _diskArmedHost = rules.Any(r => ScoutValidation.CanonicalMode(r.Mode, "") == ScoutModes.Armed
                                        && (r.Steps ?? Array.Empty<ScoutStepConfig>()).Any(s => s is not null && ScoutActions.IsHostLevel(ScoutValidation.CanonicalAction(s.Action))));
        // The saved rules the engine's own check counts as a power-off override: powerOffOnRunningMatch or an immediate PowerOff step.
        _diskPowerOffRules = ScoutValidation.OverrideRules(_disk);
    }

    /// <summary>
    /// The rules that can power this PC off for a program already running: those saved so in the file, and those the running
    /// engine reports (it may still run a rule the file no longer has, until its next reload).
    /// </summary>
    private IReadOnlyList<string> PowerOffOverrideRules
        => _diskPowerOffRules.Concat(_status.PowerOffOverrideRules ?? Array.Empty<string>()).Distinct(StringComparer.OrdinalIgnoreCase).ToList();

    private void RaiseStatus()
    {
        foreach (var n in new[]
        {
            nameof(Status), nameof(HeaderText), nameof(HeaderIsAlert), nameof(HonestyText), nameof(HonestyMore), nameof(StatusBarText), nameof(StatusLevel), nameof(StatusTooltip),
            nameof(HostActionsText), nameof(HostActionsAtCap), nameof(ShowHostActions), nameof(ShowCustomChip), nameof(CustomChipText),
            nameof(ShowPowerOffChip), nameof(PowerOffChipText), nameof(PowerOffChipTooltip), nameof(TrayLine), nameof(SetupLine), nameof(ArmedBadge), nameof(ShowAlertStrip),
            nameof(ShowLockdown), nameof(LockdownTitle), nameof(LockdownChanges), nameof(HasDrift), nameof(DriftTitle),
            nameof(DriftLines), nameof(DriftStopped), nameof(UnlockRetryText), nameof(NoPassword), nameof(PasswordBannerText),
            nameof(NeedsAcknowledgement), nameof(AccountShort), nameof(AccountPhrase), nameof(AccountLong),
            nameof(CustomAccountLine), nameof(CustomCommandsReady), nameof(CustomSwitchSentence), nameof(HasProblems), nameof(ProblemLines),
        })
            OnPropertyChanged(n);
    }

    // -------------------------------------------------------------- where Scout runs, and as whom
    private enum HostKind { Unknown, Service, App, Console }

    /// <summary>
    /// Where the engine runs, from the exact value the engine writes (<see cref="ScoutEngineHosts"/>). Anything else, an empty value
    /// included, is Unknown, and every sentence about the account then names both possibilities rather than guess.
    /// </summary>
    private HostKind Host => (_status.EngineHost ?? "") switch
    {
        ScoutEngineHosts.Service => HostKind.Service,
        ScoutEngineHosts.App => HostKind.App,
        ScoutEngineHosts.Console => HostKind.Console,
        _ => HostKind.Unknown,
    };

    /// <summary>The account a RunCommand step runs as in the host that runs Scout now: SYSTEM, ADMINISTRATOR, or both when no engine runs yet.</summary>
    public string AccountShort => Host switch
    {
        HostKind.Service => "SYSTEM",
        HostKind.App or HostKind.Console => "ADMINISTRATOR",
        _ => "SYSTEM OR ADMINISTRATOR",
    };

    public string AccountPhrase => Host switch
    {
        HostKind.Service => "SYSTEM",
        HostKind.App => "the signed-in administrator",
        HostKind.Console => "the administrator who started the console",
        _ => "SYSTEM or the signed-in administrator",
    };

    /// <summary>The account named in full, for the custom commands modal.</summary>
    public string AccountLong => Host switch
    {
        HostKind.Service => @"NT AUTHORITY\SYSTEM, because the BruceEDRScout service runs Scout",
        HostKind.App => $"{CurrentAccountName}, the signed-in administrator, because this app runs Scout",
        HostKind.Console => "the administrator who started BruceEDR.exe --console, because that console runs Scout",
        _ => $@"NT AUTHORITY\SYSTEM if the BruceEDRScout service runs Scout, or {CurrentAccountName}, the signed-in administrator, if this app runs it. "
             + (string.IsNullOrEmpty(_status.EngineHost) ? "No engine is running yet" : $"The engine reports itself as '{_status.EngineHost}', which this app does not know"),
    };

    // -------------------------------------------------------------- the header of the tab
    public string HeaderText
    {
        get
        {
            if (_service is null) return NotAvailableText;
            if (_status.NotWatchingReason == ScoutStatus.OffReason) return "Scout is off. Choose Dry run or Armed and save to start watching.";
            if (!_status.Watching)
            {
                string reason = string.IsNullOrWhiteSpace(_status.NotWatchingReason) ? "no engine is running" : _status.NotWatchingReason.TrimEnd('.');
                return $"NOT watching: {reason}." + (reason.Equals("no engine is running", StringComparison.OrdinalIgnoreCase) ? " Start the Scout companion or add Scout in the installer." : "");
            }
            return Host switch
            {
                HostKind.Service => "Scout runs in the BruceEDRScout service.",
                HostKind.App => "Scout runs in this app.",
                HostKind.Console => "Scout runs in a companion console (BruceEDR.Scout.exe --console).",
                _ => "Scout runs in " + (_status.EngineHost.Length > 0 ? _status.EngineHost : "an engine on this PC") + ".",
            };
        }
    }

    public bool HeaderIsAlert => _service is null || (!_status.Watching && _status.NotWatchingReason != ScoutStatus.OffReason);

    /// <summary>What Scout does not do, said where the rules are, so a first-time reader does not think a rule is a guarantee.</summary>
    public string HonestyText
        => "Scout responds after a process starts. It is not prevention. To watch independently of the core, install the service for the Scout companion. Some actions need the core engine.";

    /// <summary>The rest of what Scout does not catch, one click away under <see cref="HonestyText"/>.</summary>
    public string HonestyMore
        => "A tool that finishes in about a second can be done before Scout sees it: a name seen late is answered late, and BlockImage is what stops the next start. " +
           "It matches exact file names only, so a renamed copy, fileless code or a program run inside another (a script host, rundll32) is not caught.";

    // -------------------------------------------------------------- the status bar, the set-up screen and the tray
    private static string Plural(int n, string one, string many) => n.ToString(CultureInfo.InvariantCulture) + " " + (n == 1 ? one : many);

    /// <summary>"SCOUT: off", "SCOUT: dry run (2 rules)", "SCOUT: ARMED (1 rule)" or "SCOUT: NOT WATCHING", with how many rules did not load.</summary>
    public string StatusBarText
    {
        get
        {
            if (_service is null) return "SCOUT: not in this build";
            if (HeaderIsAlert) return "SCOUT: NOT WATCHING" + Invalid;
            string core = _status.Mode switch
            {
                ScoutModes.Off => "SCOUT: off",
                ScoutModes.DryRun => $"SCOUT: dry run ({Plural(_status.DryRunRules + _status.ArmedRules, "rule", "rules")})",
                ScoutModes.Armed => _status.ArmedRules > 0
                    ? $"SCOUT: ARMED ({Plural(_status.ArmedRules, "rule", "rules")})"
                    : _status.DryRunRules > 0 ? $"SCOUT: on, dry run only ({Plural(_status.DryRunRules, "rule", "rules")})" : "SCOUT: on, no rule armed",
                _ => "SCOUT: unknown mode, treated as off",
            };
            return core + Invalid;
        }
    }

    private string Invalid => _status.InvalidRules > 0 ? $", {_status.InvalidRules} invalid" : "";

    /// <summary>plain, info, ember (armed: an alert colour, never the all-clear green) or watch (not watching).</summary>
    public string StatusLevel
    {
        get
        {
            if (_service is null) return "plain";
            if (HeaderIsAlert) return "watch";
            return _status.Mode switch
            {
                ScoutModes.Armed when _status.ArmedRules > 0 => "ember",
                ScoutModes.Armed or ScoutModes.DryRun => "info",
                _ => "plain",
            };
        }
    }

    public string StatusTooltip
    {
        get
        {
            if (_service is null) return NotAvailableText;
            string t = HeaderText;
            if (_status.Problems.Count > 0) t += " " + string.Join(" ", _status.Problems);
            return t;
        }
    }

    /// <summary>"Host actions this hour: 1 of 3", shown while a rule that holds a host-level step is armed.</summary>
    public string HostActionsText => $"Host actions this hour: {_status.HostActionRunsLastHour} of {_status.MaxHostActionRunsPerHour}";
    public bool HostActionsAtCap => _status.MaxHostActionRunsPerHour > 0 && _status.HostActionRunsLastHour >= _status.MaxHostActionRunsPerHour;
    public bool ShowHostActions => _service is not null && _status.MaxHostActionRunsPerHour > 0 && (_diskArmedHost || _status.HostActionRunsLastHour > 0);

    /// <summary>The red chip on every screen while custom commands are on, acknowledged or not.</summary>
    public bool ShowCustomChip => _status.CustomCommandsSwitch || _allowCustom;

    public string CustomChipText
        => "CUSTOM COMMANDS: " + AccountShort + (_status.CustomCommandsAcknowledged ? "" : " (not acknowledged, commands are skipped)");

    /// <summary>The strip above the status bar holds the chips that must not be missed. It takes no room while none of them is showing.</summary>
    public bool ShowAlertStrip => ShowCustomChip || ShowPowerOffChip || ShowHostActions;

    /// <summary>The chip on every screen while any saved rule, or any rule the engine runs, can power the PC off for a program that is already running.</summary>
    public bool ShowPowerOffChip => PowerOffOverrideRules.Count > 0;

    public string PowerOffChipText
        => "POWER-OFF ON RUNNING MATCH" + (PowerOffOverrideRules.Count > 1 ? $" ({PowerOffOverrideRules.Count} rules)" : "");

    /// <summary>The engine's one-line warning (<see cref="ScoutWarnings.PowerOffOverride"/>) and the rules it is about, for the chip's tooltip.</summary>
    public string PowerOffChipTooltip
        => ShowPowerOffChip ? ScoutWarnings.PowerOffOverride + " " + string.Join(", ", PowerOffOverrideRules) : "";

    /// <summary>The count on the sidebar entry: rules that are armed now. Zero hides it.</summary>
    public int ArmedBadge => _service is not null && _status.Watching ? _status.ArmedRules : 0;

    /// <summary>The second line of the tray tooltip.</summary>
    public string TrayLine
    {
        get
        {
            if (_service is null) return "";
            if (!_status.Watching) return "Scout is NOT watching";
            return _status.Mode switch
            {
                ScoutModes.Armed when _status.ArmedRules > 0 => $"Scout ARMED ({_status.ArmedRules})",
                ScoutModes.Armed or ScoutModes.DryRun => "Scout dry run",
                _ => "Scout off",
            };
        }
    }

    /// <summary>
    /// The line on the set-up screen beside the response mode. Scout has its own switch, so it is said apart from the choice above it.
    /// </summary>
    public string SetupLine
        => _service is null
            ? "Scout (a separate switch, set on the Scout tab) is not in this build."
            : "Scout is a separate switch, set on the Scout tab. Right now: " + StatusBarText["SCOUT: ".Length..] + ".";

    // -------------------------------------------------------------- problems, in one place
    /// <summary>Everything wrong that keeps a rule from arming or a step from running, from the engine's own words.</summary>
    public bool HasProblems => _status.Problems.Count > 0;
    public IReadOnlyList<string> ProblemLines => _status.Problems;

    // -------------------------------------------------------------- the lockdown banner
    public bool ShowLockdown => _status.Lockdown is not null;

    /// <summary>
    /// The banner's sentence says only what is known. A lockdown whose state file could not be read has no rule name and no time
    /// (the date is the default 0001-01-01), and then the sentence leaves both out instead of printing an empty name and a year 1.
    /// </summary>
    public string LockdownTitle
    {
        get
        {
            if (_status.Lockdown is not { } l) return "";
            string who = string.IsNullOrWhiteSpace(l.RuleId) ? "Scout" : $"Scout rule {l.RuleId}";
            string when = l.SinceUtc.Year < 2000 ? "" : $" at {l.SinceUtc.ToLocalTime():yyyy-MM-dd HH:mm}";
            string tail = l.Changes.Count > 0
                ? $"{Plural(l.Changes.Count, "change is", "changes are")} in force until the unlock password is entered."
                : "No changes are listed; the unlock password still clears the lockdown.";
            return $"LOCKDOWN: {who} locked this PC down{when}. {tail}";
        }
    }

    public IReadOnlyList<string> LockdownChanges => _status.Lockdown?.Changes ?? Array.Empty<string>();

    public bool HasDrift => _status.Lockdown?.Drift.Count > 0;

    public string DriftTitle
        => HasDrift
            ? $"Partly undone: {Plural(_status.Lockdown!.Drift.Count, "change was", "changes were")} undone on this PC. Scout re-applies each one, at most 5 times an hour, and then stops and says so."
            : "";

    /// <summary>The start of the engine's line for a change it stopped re-applying (<see cref="ScoutWarnings.LockdownStoppedReapplying"/>).</summary>
    private static readonly string StoppedPrefix
        = ScoutWarnings.LockdownStoppedReapplying[..ScoutWarnings.LockdownStoppedReapplying.IndexOf("{0}", StringComparison.Ordinal)];

    /// <summary>
    /// The engine's own lines about what was undone, how many times Scout re-applied it, and which item it stopped re-applying.
    /// A line that says Scout stopped is marked so the banner can show it in the strongest colour.
    /// </summary>
    public IReadOnlyList<ScoutDriftLine> DriftLines
        => (_status.Lockdown?.Drift ?? Array.Empty<string>())
            .Select(d => new ScoutDriftLine(d, d.StartsWith(StoppedPrefix, StringComparison.Ordinal))).ToList();

    public bool DriftStopped => DriftLines.Any(d => d.Stopped);

    public string UnlockNote => ScoutWarnings.UnlockIsNotABoundary;

    public string UnlockRetryText
        => _status.UnlockRetryAfterSeconds > 0 ? $"Wait {_status.UnlockRetryAfterSeconds} s before the next try." : "";

    private string _unlockMessage = "";
    private bool _unlockIsError;
    public string UnlockMessage { get => _unlockMessage; private set => Set(ref _unlockMessage, value); }
    public bool UnlockMessageIsError { get => _unlockIsError; private set => Set(ref _unlockIsError, value); }

    /// <summary>
    /// Checks the password and undoes the lockdown. It goes straight to the service: unlock needs no engine and no network, and the
    /// password is passed on and never kept, logged or shown.
    /// </summary>
    public ScoutResult Unlock(string password)
    {
        if (_service is null) return Unlocked(ScoutResult.Fail(NotAvailableText));
        if (string.IsNullOrEmpty(password)) return Unlocked(ScoutResult.Fail("Type the unlock password."));
        ScoutResult r;
        try { r = _service.Unlock(password); }
        catch (Exception ex)
        {
            Fail("scout unlock", ex);
            r = ScoutResult.Fail("Unlock failed: " + ex.Message);
        }
        Unlocked(r);
        RefreshStatus();
        return r;
    }

    // When the lockdown on the banner began. A failed or partial unlock leaves the same one in force.
    private DateTime? _lockdownSince;

    /// <summary>The answer to an earlier unlock is about that lockdown: beside the next one, "Unlocked" would be untrue.</summary>
    private void ForgetOldUnlock()
    {
        if (_status.Lockdown is not { } now || now.SinceUtc == _lockdownSince) return;
        _lockdownSince = now.SinceUtc;
        UnlockMessage = "";
        UnlockMessageIsError = false;
    }

    private ScoutResult Unlocked(ScoutResult r)
    {
        UnlockMessage = r.Message;
        UnlockMessageIsError = !r.Ok;
        return r;
    }

    // -------------------------------------------------------------- the unlock password
    public bool HasUnlockPassword => _service?.HasUnlockPassword ?? false;
    public bool NoPassword => _service is not null && !HasUnlockPassword;

    public string PasswordBannerText
        => NoPassword ? "No unlock password is set. A rule that cuts the network, blocks programs or locks USB storage cannot be armed until you set one." : "";

    private bool _setPasswordOpen;
    private string _passwordMessage = "";

    public bool IsSetPasswordOpen
    {
        get => _setPasswordOpen;
        set
        {
            if (!Set(ref _setPasswordOpen, value)) return;
            OnPropertyChanged(nameof(PasswordNeedsCurrent));
            OnModalChanged();
        }
    }

    public bool PasswordNeedsCurrent => HasUnlockPassword;
    public string PasswordMessage { get => _passwordMessage; private set => Set(ref _passwordMessage, value); }
    public string PasswordRule => $"At least {MinPasswordLength} characters. It is never shown, logged or put in the config file. Password now, passkey next.";

    /// <summary>Sets or replaces the unlock password. The current one is required to replace it.</summary>
    public ScoutResult SetPassword(string? current, string newPassword, string confirm)
    {
        ScoutResult Done(ScoutResult r)
        {
            PasswordMessage = r.Message;
            return r;
        }

        if (_service is null) return Done(ScoutResult.Fail(NotAvailableText));
        if (newPassword != confirm) return Done(ScoutResult.Fail("The two new passwords are not the same."));
        if (newPassword.Length < MinPasswordLength) return Done(ScoutResult.Fail($"Use at least {MinPasswordLength} characters."));
        bool had = HasUnlockPassword;
        if (had && string.IsNullOrEmpty(current)) return Done(ScoutResult.Fail("Type the current password to replace it."));
        ScoutResult r;
        try { r = _service.SetUnlockPassword(had ? current : null, newPassword); }
        catch (Exception ex)
        {
            Fail("scout set password", ex);
            r = ScoutResult.Fail("The password could not be set: " + ex.Message);
        }
        Done(r);
        if (r.Ok)
        {
            IsSetPasswordOpen = false;
            Say("Unlock password set.", good: true);
            RaiseStatus();
            RefreshRuleStates();
        }
        return r;
    }

    // -------------------------------------------------------------- custom commands (RunCommand)
    private bool _customOpen;
    private string _typedPhrase = "";
    private string _customModalError = "";

    public bool IsCustomModalOpen
    {
        get => _customOpen;
        private set { if (Set(ref _customOpen, value)) OnModalChanged(); }
    }

    /// <summary>What the operator has typed into the box. The "Turn on" button works only when it is exactly the phrase.</summary>
    public string TypedPhrase
    {
        get => _typedPhrase;
        set
        {
            if (!Set(ref _typedPhrase, value ?? "")) return;
            OnPropertyChanged(nameof(CanTurnOnCustomCommands));
            CustomModalError = "";
            RaiseCommands();
        }
    }

    public bool CanTurnOnCustomCommands => string.Equals(_typedPhrase, ScoutWarnings.CustomCommandsPhrase, StringComparison.Ordinal);
    public string CustomModalError { get => _customModalError; private set => Set(ref _customModalError, value); }

    public string CustomTitle => "Turn on custom commands?";
    public string CustomWarning => ScoutWarnings.CustomCommands;
    public string CustomPhraseLabel => $"Type {ScoutWarnings.CustomCommandsPhrase} to continue";
    public string CustomAccountLine => "In this host the command will run as: " + AccountLong + ".";

    public string CustomDetails
        => "Under the BruceEDR service: SYSTEM in session 0, with every privilege SYSTEM holds (debug any process, act as the operating system, back up and restore any file, load drivers, take ownership). " +
           "It has no desktop and no user profile, and on a domain it uses the network as the computer account." + Environment.NewLine + Environment.NewLine +
           "Under the desktop app: the signed-in administrator's elevated token at high integrity, with that person's profile, registry hive and network credentials " +
           "(single sign-on to file shares and servers), in their session." + Environment.NewLine + Environment.NewLine +
           "There is no impersonation and no reduced token in this version.";

    /// <summary>The words beside the switch: what it does, and what it does to the rest.</summary>
    public string CustomSwitchSentence
        => _allowCustom
            ? (_status.CustomCommandsAcknowledged
                ? $"On and acknowledged: RunCommand steps run as {AccountShort}."
                : "On, but not acknowledged: RunCommand steps are skipped until you acknowledge it.")
            : "Off: RunCommand steps cannot be added and are skipped.";

    public bool NeedsAcknowledgement => IsReady && _allowCustom && !_status.CustomCommandsAcknowledged;

    /// <summary>RunCommand steps will really run: the switch is on, the acknowledgement for the current words is recorded, and host-level steps are allowed.</summary>
    public bool CustomCommandsReady => IsReady && _allowCustom && _allowHost && _status.CustomCommandsAcknowledged;

    private string CustomCommandsNotReadyReason
        => !_allowCustom ? "Turn on custom commands first (the switch near the top of this tab)."
         : !_status.CustomCommandsAcknowledged ? "Custom commands are on but not acknowledged yet. Use \"Read and acknowledge\" near the top."
         : "RunCommand is a host-level step. Allow host-level steps first (the switch near the top).";

    /// <summary>
    /// The custom commands switch. Turning it on opens the modal and leaves the switch off until the exact phrase is typed; turning it off
    /// needs no modal and is saved at once.
    /// </summary>
    public void RequestCustomCommands(bool on)
    {
        if (_service is null || IsModalOpen) return;
        if (!on)
        {
            try
            {
                string note = WriteOne(c => c.AllowCustomCommands = false);
                _allowCustom = false;
                _disk.AllowCustomCommands = false;
                Say("Custom commands are off. RunCommand steps are skipped." + note, good: true);
            }
            catch (Exception ex)
            {
                Fail("scout custom commands off", ex);
                SyncCustomSwitchFromDisk();
                Say("Custom commands could not be turned off: " + ex.Message, error: true);
            }
            AfterCustomChange();
            return;
        }
        TypedPhrase = "";
        CustomModalError = "";
        IsCustomModalOpen = true;
    }

    public void CancelCustomCommands()
    {
        if (!_customOpen) return;
        IsCustomModalOpen = false;
        TypedPhrase = "";
        Say("Custom commands stay as they were.");
    }

    /// <summary>
    /// "Turn on": saves the switch, then records the acknowledgement. If either fails it says so, puts the switch back as the file
    /// really has it (the acknowledgement failing takes the switch off again), and never leaves it on without a record.
    /// </summary>
    public bool ConfirmCustomCommands()
    {
        if (!_customOpen) return false;
        if (!CanTurnOnCustomCommands)
        {
            CustomModalError = $"Type {ScoutWarnings.CustomCommandsPhrase} exactly to continue.";
            return false;
        }
        string typed = _typedPhrase;

        string saveNote;
        try { saveNote = WriteOne(c => c.AllowCustomCommands = true); }
        catch (Exception ex)
        {
            Fail("scout custom commands on", ex);
            IsCustomModalOpen = false;
            SyncCustomSwitchFromDisk();
            Say("Custom commands were not turned on: the configuration file could not be written (" + ex.Message + "). The switch stays as it is in the file.", error: true);
            AfterCustomChange();
            return false;
        }

        ScoutResult ack;
        try { ack = _service!.AcknowledgeCustomCommands(typed); }
        catch (Exception ex)
        {
            Fail("scout custom commands ack", ex);
            ack = ScoutResult.Fail(ex.Message);
        }

        IsCustomModalOpen = false;
        TypedPhrase = "";
        if (!ack.Ok)
        {
            // The switch is on in the file but nothing records that the words were read: take it off again, then show what the file says.
            try { WriteOne(c => c.AllowCustomCommands = false); }
            catch (Exception ex) { Fail("scout custom commands rollback", ex); }
            SyncCustomSwitchFromDisk();
            Say("Custom commands were not turned on: the acknowledgement could not be recorded (" + ack.Message + ")."
                + (_allowCustom ? " The switch is still on in the file, so the red chip stays and commands are skipped." : " The switch is off."), error: true);
            AfterCustomChange();
            return false;
        }

        _allowCustom = true;
        _disk.AllowCustomCommands = true;
        Say($"Custom commands are on and acknowledged. RunCommand steps will run as {AccountShort}." + saveNote, good: true);
        AfterCustomChange();
        return true;
    }

    private void SyncCustomSwitchFromDisk()
    {
        try { _allowCustom = ConfigLoader.Load(_configPath).Scout?.AllowCustomCommands ?? false; }
        catch (Exception ex) { Fail("scout custom commands reread", ex); }
        _disk.AllowCustomCommands = _allowCustom;
    }

    private void AfterCustomChange()
    {
        OnPropertyChanged(nameof(AllowCustomCommands));
        RefreshStatus();
        RaiseStatus();
        RefreshRuleStates();
        RebuildChoices();
        Revalidate();
        RaiseCommands();
    }

    // -------------------------------------------------------------- PowerOff: running match, Immediate, boot limit
    private ScoutPowerOffModal? _powerOff;

    public ScoutPowerOffModal? PowerOffModal
    {
        get => _powerOff;
        private set
        {
            if (!Set(ref _powerOff, value)) return;
            OnPropertyChanged(nameof(IsPowerOffModalOpen));
            OnModalChanged();
        }
    }

    public bool IsPowerOffModalOpen => _powerOff is not null;

    /// <summary>True when this screen can record the acknowledgement. Without it the switches stay off.</summary>
    public bool CanAcknowledgePowerOff => _service is not null;

    /// <summary>
    /// The rule's "power off for a matching process that is already running" switch. Off needs no question. On opens the four-step
    /// acknowledgement and stays off until every box is ticked and it is confirmed.
    /// </summary>
    public void RequestPowerOffOnRunningMatch(ScoutRuleRow rule, bool on)
    {
        if (IsModalOpen) return;
        if (!on)
        {
            rule.PowerOffOnRunningMatch = false;
            return;
        }
        if (rule.PowerOffOnRunningMatch) return;
        PowerOffModal = new ScoutPowerOffModal($"Rule {rule.Id}: {ScoutPowerOffText.RuleSwitchLabel.ToLowerInvariant()}", false, rule, null, rule.BootLoopLimit);
    }

    /// <summary>The PowerOff step's "Immediate" option, with the same acknowledgement.</summary>
    public void RequestImmediate(ScoutStepRow step, bool on)
    {
        if (IsModalOpen) return;
        if (!on)
        {
            step.Immediate = false;
            return;
        }
        if (step.Immediate) return;
        var rule = RuleOf(step);
        PowerOffModal = new ScoutPowerOffModal($"Step {step.Position} ({step.Id}) of rule {rule?.Id}: PowerOff, Immediate", true, null, step,
            rule?.BootLoopLimit ?? ScoutRuleRow.DefaultBootLoopLimit);
    }

    /// <summary>
    /// Records the acknowledgement and turns the option on, but only when all four boxes are ticked and the acknowledgement was
    /// recorded. Anything else leaves the option off and says why.
    /// </summary>
    public bool ConfirmPowerOff()
    {
        var m = _powerOff;
        if (m is null) return false;
        if (!m.AllTicked)
        {
            Say("Tick all four boxes to continue. Nothing was turned on.", error: true);
            return false;
        }
        var svc = _service;
        if (svc is null)
        {
            PowerOffModal = null;
            Say("This build cannot record the acknowledgement, so the option stays off.", error: true);
            return false;
        }
        ScoutResult r;
        // One tick per stage, in order, exactly as the operator left them: the engine refuses anything but all of them.
        try { r = svc.AcknowledgePowerOff(m.Consequences.Select(c => c.IsTicked).ToArray()); }
        catch (Exception ex)
        {
            Fail("scout power-off ack", ex);
            r = ScoutResult.Fail(ex.Message);
        }
        PowerOffModal = null;
        if (!r.Ok)
        {
            Say("The option stays off: the acknowledgement could not be recorded (" + r.Message + ").", error: true);
            return false;
        }
        if (m.Rule is { } rule) rule.PowerOffOnRunningMatch = true;
        if (m.Step is { } step) step.Immediate = true;
        Say("Turned on in the editor. It applies when you save, and saving asks you to confirm arming.");
        return true;
    }

    /// <summary>Cancel, Esc or closing: the option stays off and nothing is recorded.</summary>
    public void CancelPowerOff()
    {
        if (_powerOff is null) return;
        PowerOffModal = null;
        Say("Nothing was turned on.");
    }

    /// <summary>The red banner's Re-arm button: lets the rule's PowerOff act again.</summary>
    public bool Rearm(ScoutHoldRow row)
    {
        var svc = _service;
        if (svc is null) { Say("This build cannot re-arm power-off.", error: true); return false; }
        if (!row.CanRearm) { Say("This line does not name a rule Scout can re-arm. Use BruceEDR.exe --scout-rearm <rule> in an elevated console.", error: true); return false; }
        ScoutResult r;
        try { r = svc.RearmPowerOff(row.RuleId); }
        catch (Exception ex)
        {
            Fail("scout rearm", ex);
            r = ScoutResult.Fail(ex.Message);
        }
        Say(r.Ok ? $"Power-off is re-armed for rule {row.RuleId}." : $"Power-off was not re-armed for rule {row.RuleId}: {r.Message}", error: !r.Ok, good: r.Ok);
        RefreshStatus();
        return r.Ok;
    }
}
