namespace BruceEDR.Gui.ViewModels;

// Plain C#, no WPF types (see the note at the top of ProgramAllow.cs). The message box that shows these words is
// SetupViewModel.ConfirmEnforceMode; this only says them and reads the answer.

/// <summary>A message box answer, without the WPF type.</summary>
public enum PromptAnswer { Yes, No, Cancel }

/// <summary>What the person chose when asked to turn on enforce mode.</summary>
public enum EnforceChoice
{
    /// <summary>No: stay in monitor mode (the plain question, with nothing listed as "Would contain").</summary>
    Declined,
    /// <summary>Yes: turn it on (the plain question).</summary>
    Confirmed,
    /// <summary>Turn it on; the processes listed as "Would contain" are contained the next time they act (the behaviour before 3.11).</summary>
    ContainIfTheyAct,
    /// <summary>Turn it on for new detections only; the processes listed as "Would contain" stay reported.</summary>
    LeaveReported,
    /// <summary>Save nothing: allow or except the listed processes first.</summary>
    AllowFirst,
}

/// <summary>Whom switching to enforce mode would act on: the running processes listed as "Would contain", and whether they are the service's.</summary>
/// <param name="WouldContain">"name (pid N)" for each.</param>
/// <param name="ByService">The BruceEDR service is the engine that reads the saved config, not one of this window's.</param>
public sealed record EnforceTargets(IReadOnlyList<string> WouldContain, bool ByService)
{
    public static readonly EnforceTargets None = new(Array.Empty<string>(), false);
}

/// <summary>
/// The words of the enforce-mode confirmation. Turning enforce on while monitoring used to re-arm every process monitor mode had
/// marked "Would contain", false positives included, without a word; and the dialog said processes are ended only "if auto-kill is
/// on", while the default playbook ends a credential-theft process at 90 or more with auto-kill off.
/// </summary>
public static class EnforcePrompt
{
    public const int Listed = 12;

    /// <summary>What enforce mode can do, said the same way everywhere it is confirmed.</summary>
    public const string WhatItDoes =
        "Enforce mode lets BruceEDR act without asking. It can suspend processes, block their network access with firewall rules and " +
        "move files into the encrypted vault. It ends a process when the playbook orders it, as the default playbook does for " +
        "credential theft at a score of 90 or more, even with auto-kill off; with auto-kill on it ends every contained process.";

    /// <summary>The question when nothing is listed as "Would contain" (not monitoring, or nothing flagged). Yes or No.</summary>
    public static string Plain() =>
        WhatItDoes + "\n\nUse it in a virtual machine with a snapshot, and run monitor mode there first: false positives are likely on " +
        "developer and gaming PCs.\n\nTurn on enforce mode?";

    /// <summary>The question while processes are listed as "Would contain": what switching does to them, and three answers.</summary>
    public static string WithRunning(IReadOnlyList<string> wouldContain)
        => WhatItDoes + "\n\n" + ListedNow(wouldContain) + "\n\n" +
               "Turning on enforce mode contains each of them the next time it acts, false positives included.\n\n" +
               "Yes: contain them if they act again.\n" +
               "No: leave them as reported. Enforce mode applies to new detections only.\n" +
               "Cancel: allow them, or stop one rule for them, on the Dashboard first. Nothing is saved.";

    private static string ListedNow(IReadOnlyList<string> wouldContain)
    {
        int n = wouldContain.Count;
        string listing = string.Join("\n", wouldContain.Take(Listed).Select(p => "    " + p));
        if (n > Listed) listing += $"\n    and {n - Listed} more";
        return (n == 1 ? "1 running process is listed as \"Would contain\" now:" : $"{n} running processes are listed as \"Would contain\" now:") +
               "\n" + listing;
    }

    /// <summary>
    /// The question while the BruceEDR service is the engine. It reads the saved config within seconds and re-arms everything it has
    /// reported, also what it reported before this window was opened, which this window cannot name. It cannot be told to leave them
    /// alone either, so there are two answers: turn it on, or save nothing and deal with them first.
    /// </summary>
    public static string ByService(IReadOnlyList<string> wouldContain)
        => WhatItDoes + "\n\n" + (wouldContain.Count == 0 ? "" : ListedNow(wouldContain) + "\n\n") +
               "The BruceEDR service monitors this PC and uses the new mode within seconds. It then contains every process it has reported as " +
               "\"Would contain\" the next time that process acts, false positives included, also one it reported before this window was opened.\n\n" +
               "Yes: turn on enforce mode.\n" +
               "No: save nothing. Allow those programs, or stop one rule for them, on the Dashboard first.";

    /// <summary>The choice an answer to <see cref="ByService"/> means. Only a yes turns enforce mode on.</summary>
    public static EnforceChoice MapByService(PromptAnswer answer)
        => answer == PromptAnswer.Yes ? EnforceChoice.ContainIfTheyAct : EnforceChoice.AllowFirst;

    /// <summary>The choice an answer to <see cref="Plain"/> (<paramref name="withRunning"/> false) or <see cref="WithRunning"/> means.</summary>
    public static EnforceChoice Map(bool withRunning, PromptAnswer answer) => withRunning
        ? answer switch { PromptAnswer.Yes => EnforceChoice.ContainIfTheyAct, PromptAnswer.No => EnforceChoice.LeaveReported, _ => EnforceChoice.AllowFirst }
        : answer == PromptAnswer.Yes ? EnforceChoice.Confirmed : EnforceChoice.Declined;

    /// <summary>What Settings says after the person chose to allow or except the listed processes first.</summary>
    public const string NothingSaved =
        "Nothing was saved, and enforce mode is still off. Allow the programs you trust, or stop one rule for them, on the Dashboard; " +
        "then turn enforce mode on again.";

    /// <summary>What Settings says after enforce mode was turned on for new detections only.</summary>
    public static string LeftReported(int count) =>
        $"Saved. Enforce mode is on for new detections; the {count} process{(count == 1 ? "" : "es")} listed as \"Would contain\" stay reported " +
        "and are not contained. Allow them or stop one rule for them when you have looked at them.";
}
