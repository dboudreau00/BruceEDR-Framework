using System.Diagnostics;
using System.Globalization;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32;
using BruceEDR.Configuration;
using BruceEDR.Hosting;
using BruceEDR.Security;

namespace BruceEDR.Companions;

/// <summary>Everything that names one companion: its short name, its Windows service, its program.</summary>
public sealed record CompanionDescriptor(string Name, string ServiceName, string DisplayName, string Description, string ExeName)
{
    /// <summary>True when the companion follows the core's event stream (Scout does not need to).</summary>
    public bool Subscribes { get; init; } = true;

    /// <summary>The installer feature that carries this companion, for the sentence that says what to add when it is missing.</summary>
    public string Feature { get; init; } = "";
}

/// <summary>
/// What a companion's service was doing before a repair or an upgrade took it away, kept until the step that puts it back has read it.
/// A test passes its own; the real one is <see cref="RegistryServiceMemory"/>.
/// </summary>
public interface ICompanionServiceMemory
{
    /// <summary>The value named <paramref name="name"/>, or null when there is none. Throws when it cannot be read or cannot be trusted.</summary>
    object? Read(string name);
    /// <summary>An int is written as a DWORD, a string as text.</summary>
    void Write(string name, object value);
    /// <summary>Deletes the value. The registry's memory also removes its key when that was the last value (#109).</summary>
    void Delete(string name);
}

/// <summary>
/// The memory of <see cref="CompanionServiceInstaller.Repair"/> and of an upgrade: values under <c>HKLM\SOFTWARE\BruceEDR\Repair</c>.
/// HKLM\SOFTWARE gives standard users read access only, so only SYSTEM and Administrators can write there; a read checks that the key's
/// owner and access list still say so, and refuses to answer (throws) when they do not.
/// </summary>
public sealed class RegistryServiceMemory : ICompanionServiceMemory
{
    public const string KeyPath = @"SOFTWARE\BruceEDR\Repair";

    private const RegistryRights Changes = RegistryRights.SetValue | RegistryRights.CreateSubKey | RegistryRights.CreateLink |
                                           RegistryRights.Delete | RegistryRights.ChangePermissions | RegistryRights.TakeOwnership;
    private static readonly SecurityIdentifier CreatorOwner = new(WellKnownSidType.CreatorOwnerSid, null);

    private readonly RegistryKey _root;
    private readonly string _keyPath;
    private readonly Func<RegistrySecurity, string?> _trust;
    private readonly MachineRepairKey _tidy;

    public RegistryServiceMemory() : this(Registry.LocalMachine, KeyPath, WriteProblem) { }

    /// <summary>The same memory on a scratch key, and what it trusts: a test passes one under HKCU in place of the machine's.</summary>
    internal RegistryServiceMemory(RegistryKey root, string keyPath, Func<RegistrySecurity, string?> trust)
    {
        _root = root;
        _keyPath = keyPath;
        _trust = trust;
        _tidy = new MachineRepairKey(root, keyPath, keyPath[..keyPath.LastIndexOf('\\')]);
    }

    public object? Read(string name)
    {
        using var key = _root.OpenSubKey(_keyPath);
        if (key is null) return null;
        if (_trust(key.GetAccessControl()) is { } problem) throw new UnauthorizedAccessException($@"HKLM\{_keyPath} {problem}");
        return key.GetValue(name);
    }

    public void Write(string name, object value)
    {
        using var key = _root.CreateSubKey(_keyPath);
        key.SetValue(name, value);
    }

    public void Delete(string name)
    {
        using (var key = _root.OpenSubKey(_keyPath, writable: true))
            key?.DeleteValue(name, false);
        // The key goes with its last value, and HKLM\SOFTWARE\BruceEDR with it when nothing else is in it, so an upgrade, a repair or an
        // uninstall leaves no BruceEDR key behind (#109). Best effort and never a failure of the step that forgot the value: an empty key
        // left behind is harmless, a repair that fails over it is not. Whoever writes next creates the key again.
        _ = _tidy.Delete();
    }

    /// <summary>Null when only SYSTEM, Administrators or TrustedInstaller own the key and can change it; otherwise who else can.</summary>
    internal static string? WriteProblem(RegistrySecurity security)
    {
        var owner = security.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
        if (!SafePaths.IsAdministrative(owner)) return $"is owned by {owner?.Value ?? "an unknown account"}, not SYSTEM or Administrators";
        foreach (RegistryAccessRule rule in security.GetAccessRules(true, true, typeof(SecurityIdentifier)))
        {
            if (rule.AccessControlType != AccessControlType.Allow || (rule.RegistryRights & Changes) == 0) continue;
            if ((rule.PropagationFlags & PropagationFlags.InheritOnly) != 0) continue;     // applies to keys below, not to this one
            var sid = rule.IdentityReference as SecurityIdentifier;
            if (SafePaths.IsAdministrative(sid) || (sid is not null && CreatorOwner.Equals(sid))) continue;
            return $"can be changed by {sid?.Value ?? rule.IdentityReference.Value}, not only by SYSTEM and Administrators";
        }
        return null;
    }
}

/// <summary>
/// Installs and removes a companion's Windows service through sc.exe, the way the core does it (<see cref="ServiceControl"/>): the
/// program must live where a standard user cannot write, the service runs as LocalSystem and starts automatically a little after
/// the core (delayed), and the service manager restarts it after 5 seconds, then 30 seconds, then 5 minutes, counting failures
/// from the last day. There is no scheduled task: the recovery actions are the watchdog. A hard dependency on the core service is
/// left out on purpose: a companion must keep working when the core is stopped (Scout's tripwires do not need it).
/// <para>
/// A repair and an upgrade take the service away and put it back. Both remember, in <see cref="ICompanionServiceMemory"/>, whether it was
/// running, so a service an administrator stopped stays stopped: a repair through <c>--pause-for-repair</c> and
/// <c>--resume-after-repair</c>, an upgrade through <c>--uninstall --remember-for-upgrade</c> in the version being replaced and
/// <c>--install --after-upgrade</c> in the new one. Anything less certain than "it was stopped" starts it. A repair that is cancelled
/// after its services were started again is undone with <c>--stop-for-rollback</c> before the old files come back (#108).
/// </para>
/// <para>
/// An uninstall that Windows Installer can still undo (<c>--remember-for-undo</c>) and the take-over of a service that runs from another
/// folder (<c>--take-over</c>) note how the service was registered (<see cref="ServiceUndo"/>); the rollback puts it back that way.
/// </para>
/// </summary>
public sealed class CompanionServiceInstaller
{
    /// <summary>Runs a tool and returns its exit code and what it printed. Tests pass a recorder.</summary>
    public delegate (int Code, string Output) ToolRunner(string tool, string[] arguments);

    /// <summary>
    /// How long a record made for an upgrade is believed. The old version is removed and the new one installed within minutes; an older
    /// record is left from an upgrade that did not install this companion, and must not keep a later one stopped.
    /// </summary>
    public static readonly TimeSpan UpgradeRecordLifetime = TimeSpan.FromHours(1);

    private const int ErrorServiceExists = 1073;
    private const int ErrorServiceDoesNotExist = 1060;
    private const int ErrorServiceMarkedForDelete = 1072;
    private static readonly TimeSpan DeleteWait = TimeSpan.FromSeconds(60);
    private const int ErrorServiceAlreadyRunning = 1056;
    private const int StateStopped = 1;
    private const int StateRunning = 4;
    private const string WasRunning = "running";
    private const string WasStopped = "stopped";

    private readonly ToolRunner _run;
    private readonly TextWriter _out;
    private readonly TextWriter _err;
    private readonly Func<TimeSpan, bool> _waitCheck;
    private readonly ICompanionServiceMemory _memory;
    private readonly Func<DateTime> _utcNow;

    /// <summary>What is read of a service's registration. With a stand-in for sc.exe (a test) nothing is, unless the test says what is there.</summary>
    internal ServiceMachine Machine { get; init; }

    public CompanionServiceInstaller(TextWriter output, TextWriter error, ToolRunner? runner = null, Func<TimeSpan, bool>? waitCheck = null,
        ICompanionServiceMemory? memory = null, Func<DateTime>? utcNow = null)
    {
        _out = output;
        _err = error;
        _run = runner ?? RunTool;
        _waitCheck = waitCheck ?? (_ => true);
        _memory = memory ?? new RegistryServiceMemory();
        _utcNow = utcNow ?? (() => DateTime.UtcNow);
        Machine = runner is null ? new ServiceMachine() : new ServiceMachine { CommandLine = _ => null, Deleted = _ => false };
    }

    /// <summary>The name of the record an upgrade leaves for one service, beside the repair's own (which is the service name).</summary>
    public static string UpgradeRecordName(CompanionDescriptor d) => d.ServiceName + ".BeforeUpgrade";

    /// <summary>The sc.exe calls that create (or, when the service exists, update) the service, in order. Public so the test can read them.</summary>
    public static IReadOnlyList<string[]> CreateCommands(CompanionDescriptor d, string exe, string configPath, bool alreadyExists)
        => CreateCommands(d, $"\"{exe}\" --config \"{configPath}\"", alreadyExists, "delayed-auto");

    private static IReadOnlyList<string[]> CreateCommands(CompanionDescriptor d, string binPath, bool alreadyExists, string startType)
    {
        var commands = new List<string[]>
        {
            new[] { alreadyExists ? "config" : "create", d.ServiceName, "binPath=", binPath, "start=", startType, "DisplayName=", d.DisplayName },
            new[] { "description", d.ServiceName, d.Description },
            // Restart after 5 s, then 30 s, then 5 min, and forget the count after a day.
            new[] { "failure", d.ServiceName, "reset=", "86400", "actions=", "restart/5000/restart/30000/restart/300000" },
            // Also when the program ends with a failing exit code and not only when it crashes.
            new[] { "failureflag", d.ServiceName, "1" }
        };
        return commands;
    }

    /// <summary>
    /// Creates (or updates) the service and starts it. With <paramref name="afterUpgrade"/> (the MSI passes it on an upgrade) the record the
    /// replaced version left is read once: a service that was stopped is set up and left stopped. Without it any such record is dropped, so
    /// a fresh install and a first enable of the feature always start the service. <paramref name="firstInstall"/> is called before the service
    /// is made when there was none and this is no upgrade: whatever the companion left on this PC is from an install that was removed.
    /// <paramref name="takeOver"/> is the package's word for an install of its own: a service that runs from another folder is noted first.
    /// </summary>
    public int Install(CompanionDescriptor d, string exe, string configPath, bool afterUpgrade = false, Action? firstInstall = null, bool takeOver = false,
        bool noUndo = false)
    {
        string fileName = Path.GetFileName(exe).ToLowerInvariant();
        if (string.IsNullOrEmpty(exe) || fileName is "dotnet.exe" or "dotnet")
        {
            _err.WriteLine($"Install needs the published {d.ExeName}, not 'dotnet {d.ExeName}'. Run it from the BruceEDR folder.");
            return 1;
        }
        // A service runs as LocalSystem from wherever its path points: a program in a folder a standard user can write is a SYSTEM shell for them.
        if (!ServiceControl.IsProtectedInstallLocation(exe, out string why))
        {
            _err.WriteLine($"Refusing to install a SYSTEM service from '{Path.GetDirectoryName(exe)}': {why}");
            _err.WriteLine(@"Install the BruceEDR package (it puts the companions under Program Files) and run --install from there.");
            return 1;
        }
        string fullConfig = Path.GetFullPath(configPath);
        if (ConfigLoader.TrustProblem(fullConfig) is { } configProblem)
        {
            _err.WriteLine($"Refusing to install: {configProblem}");
            _err.WriteLine("A standard user who can change that file controls what the SYSTEM service does. Use the config beside the BruceEDR exe under Program Files, and pass --config again.");
            return 1;
        }

        // One that is only waiting to disappear answers "stopped" and has no owner's wish left to keep: what its removal noted counts.
        int? before = Machine.Deleted(d.ServiceName) ? null : QueryState(d.ServiceName);
        if (firstInstall is not null && !afterUpgrade && before is null) firstInstall();
        // With no service, a note stays in an upgrade: it is of the removal before this install, which was the installer's too.
        string? commandLine = Machine.CommandLine(d.ServiceName);
        bool elsewhere = before is not null && ServiceUndo.Elsewhere(commandLine, Path.GetDirectoryName(exe) ?? "");
        if (elsewhere)
        {
            _out.WriteLine($"Service '{d.ServiceName}' ran from {ServiceUndo.ProgramOf(commandLine)}. From now on it runs from this folder.");
            if (takeOver) RememberForUndo(d, before!.Value, commandLine!);
            StopIfActive(d, before);                // it goes on with the other folder's program until it is started again
        }
        if (!takeOver || noUndo || (!elsewhere && (before is not null || !afterUpgrade))) ServiceUndo.Forget(_memory, ServiceUndo.NoteOf(d), _out);
        int rc = SetUpAndWait(d, $"\"{exe}\" --config \"{fullConfig}\"", "delayed-auto", exe, out bool existed);
        if (rc != 0) return rc;

        bool keepStopped = (afterUpgrade ? WasStoppedBeforeUpgrade(d, untouchedAndStopped: existed && before == StateStopped) : ForgetQuietly(UpgradeRecordName(d))) ||
                           (elsewhere && takeOver && before == StateStopped);
        if (keepStopped)
        {
            _out.WriteLine($"Service '{d.ServiceName}' installed and left stopped, as it was before the upgrade. It starts again at the next boot " +
                           $"(it starts automatically); to start it now, run: sc start {d.ServiceName}");
            return 0;
        }

        int start = StartService(d.ServiceName);
        bool running = start == 0 && WaitForState(d.ServiceName, StateRunning, TimeSpan.FromSeconds(30));
        _out.WriteLine(running
            ? $"Service '{d.ServiceName}' installed and running. It starts a little after the core at every boot, and Windows restarts it if it stops."
            : $"Service '{d.ServiceName}' installed but NOT running (sc start exit {start}). The reason is in {d.Name}'s log and in Event Viewer > Windows Logs > Application. Fix it, then run: sc start {d.ServiceName}");
        return running ? 0 : start != 0 ? start : 1;
    }

    /// <summary>
    /// The installer's <c>--install --after-upgrade</c> when it undoes something: registers the service as it was noted, running or stopped,
    /// and leaves one that runs from another folder alone. Null when there is neither, or when the noted program may not run as SYSTEM.
    /// </summary>
    /// <param name="next">For the message in that case: what comes after it (<see cref="ServiceUndo.RefusedMessage"/>).</param>
    internal int? PutBack(CompanionDescriptor d, string next = ServiceUndo.OwnServiceNext)
    {
        if (ServiceUndo.Take(_memory, ServiceUndo.NoteOf(d), _utcNow(), _out) is not { } before)
        {
            string? now = Machine.CommandLine(d.ServiceName);
            if (!ServiceUndo.Elsewhere(now, Machine.ProgramFolder)) return null;
            _out.WriteLine($"Service '{d.ServiceName}' runs from {ServiceUndo.ProgramOf(now)} and is left as it is.");
            return 0;
        }
        if (ServiceUndo.Refusal(before, Machine.WriteRisk) is { } why)
        {
            _err.WriteLine(ServiceUndo.RefusedMessage(before, why, next));
            return null;
        }
        ForgetQuietly(UpgradeRecordName(d));
        ServiceConfigRecord.Forget(_memory, d.ServiceName, _out);
        bool disableAgain = before.Running && before.Start == "disabled";       // it ran although it was disabled
        int rc = SetUpAndWait(d, before.CommandLine, disableAgain ? "demand" : before.Start, before.Program, out _);
        if (rc != 0) return rc;
        int start = before.Running ? StartService(d.ServiceName) : 0;
        bool asBefore = start == 0 && (!before.Running || WaitForState(d.ServiceName, StateRunning, TimeSpan.FromSeconds(30)));
        if (disableAgain) _run("sc", new[] { "config", d.ServiceName, "start=", "disabled" });
        _out.WriteLine(asBefore
            ? $"Service '{d.ServiceName}' is back as it was: {before.CommandLine}, {(before.Running ? "running" : "stopped")}."
            : $"Service '{d.ServiceName}' is back as it was registered ({before.CommandLine}) but NOT running (sc start exit {start}).");
        return asBefore ? 0 : start != 0 ? start : 1;
    }

    private bool RememberForUndo(CompanionDescriptor d, int state, string commandLine)
        => ServiceUndo.Remember(_memory, ServiceUndo.NoteOf(d),
            new ServiceBefore(d.ServiceName, commandLine, Machine.StartType(d.ServiceName), Running: state != StateStopped), _utcNow(), _out);

    /// <summary>
    /// The config for an <c>--install</c> that names none, or null for the one the program finds by itself (<paramref name="beside"/>): the
    /// service keeps the one it is registered with, or was until the installer took it away, as the core does.
    /// </summary>
    public string? ConfigToKeep(CompanionDescriptor d, string beside, bool afterUpgrade)
        => ServiceConfigRecord.Choose(_memory, d.ServiceName, Machine.CommandLine(d.ServiceName), afterUpgrade, beside, _utcNow(), p => ConfigLoader.TrustProblem(p), _out, d.ExeName);

    /// <summary>
    /// Creates the service or changes the one that is there. An upgrade deletes the old service just before this, and Windows removes it only
    /// once every program that has it open (the Services window, a monitoring tool) lets go. Until then it can be neither changed nor created.
    /// </summary>
    private int SetUpAndWait(CompanionDescriptor d, string binPath, string startType, string exe, out bool existed)
    {
        int rc = SetUp(d, binPath, startType, out existed);
        var waited = Stopwatch.StartNew();
        if (rc == ErrorServiceMarkedForDelete)
            _out.WriteLine($"Service '{d.ServiceName}' is still being removed because another program has it open. Waiting up to {DeleteWait.TotalSeconds:0} seconds...");
        while (rc == ErrorServiceMarkedForDelete && waited.Elapsed < DeleteWait && _waitCheck(waited.Elapsed))
        {
            Thread.Sleep(500);
            rc = SetUp(d, binPath, startType, out existed);
        }
        if (rc == ErrorServiceMarkedForDelete)
            _err.WriteLine($"Service '{d.ServiceName}' could not be installed: another program keeps the old one open. Close the Services window and any tool that " +
                           $"watches services, then run from an administrator prompt: \"{exe}\" --install");
        else if (rc != 0)
            _out.WriteLine($"Service '{d.ServiceName}' could not be set up (sc exit {rc}); see the sc output above.");
        return rc;
    }

    private int SetUp(CompanionDescriptor d, string binPath, string startType, out bool exists)
    {
        exists = QueryState(d.ServiceName) is not null;
        int rc = 0;
        foreach (var args in CreateCommands(d, binPath, exists, startType))
        {
            var (code, output) = _run("sc", args);
            if (!string.IsNullOrWhiteSpace(output) && code != ErrorServiceMarkedForDelete) _out.WriteLine(output.Trim());
            if (code != 0 && args[0] is "create" or "config") return code;
            if (code != 0) rc |= code;
        }
        return rc;
    }

    // Repair replaces the binaries, but the existing service registration stays.
    // Remember only a running service so a deliberately stopped one stays stopped.
    public int Repair(CompanionDescriptor d, bool resume)
    {
        if (resume)
        {
            object? value;
            try { value = _memory.Read(d.ServiceName); }
            catch (Exception ex)
            {
                // Fail toward protection: a record that cannot be read or trusted does not keep a security service stopped.
                _out.WriteLine($"Whether '{d.ServiceName}' was running before the repair could not be read ({ex.Message}), so it is started.");
                value = 1;
            }
            if (value is not 1) return 0;
            int result = StartService(d.ServiceName);
            if (result == 0) ForgetQuietly(d.ServiceName);
            return result;
        }
        _memory.Delete(d.ServiceName);
        int? state = QueryState(d.ServiceName);
        if (state is not int s || s == StateStopped) return 0;
        _memory.Write(d.ServiceName, 1);
        _run("sc", new[] { "stop", d.ServiceName });
        return WaitForState(d.ServiceName, StateStopped, TimeSpan.FromSeconds(20)) ? 0 : 1;
    }

    /// <summary>
    /// What a rolled-back repair does to a service the repair had already started again (<c>--stop-for-rollback</c>). The repair resumes a
    /// service right after its files are written, from the NEW files. When the repair is then cancelled, Windows Installer has to put the
    /// old files back, and a file the running service holds cannot be replaced: it is moved aside to a TBD*.tmp file that only a reboot
    /// deletes (75 of them, and a pending restart, in the 3.9.3 lab). The rollback script runs this first, then restores the files, and
    /// only then the repair's own rollback resume (<c>--resume-after-repair</c>) starts the service again, from the old files.
    /// <para>
    /// A running service is recorded as running and stopped, so that resume starts it again: the resume that just ran deleted the record
    /// when it started the service. A service that is not running is left alone, and so is any record there is: a record without a
    /// running service means the repair's resume could not start it, and the rollback's resume must still act on that. This never deletes
    /// a record, which is why it is not <see cref="Repair"/>'s pause. If the record cannot be written the service is NOT stopped:
    /// a security service that is not started again afterwards is worse than files left for the next restart.
    /// </para>
    /// </summary>
    public int StopForRollback(CompanionDescriptor d)
    {
        int? state = QueryState(d.ServiceName);
        if (state is not int s || s == StateStopped)
        {
            _out.WriteLine($"Service '{d.ServiceName}' is not running; nothing to stop before the files are put back.");
            return 0;
        }
        try { _memory.Write(d.ServiceName, 1); }
        catch (Exception ex)
        {
            _out.WriteLine($"Service '{d.ServiceName}' is left running: that it was running could not be recorded ({ex.Message}), so a stopped service might not be started again.");
            return 1;
        }
        _run("sc", new[] { "stop", d.ServiceName });
        bool stopped = WaitForState(d.ServiceName, StateStopped, TimeSpan.FromSeconds(20));
        _out.WriteLine(stopped
            ? $"Service '{d.ServiceName}' stopped so the old files can be put back; it is started again after they are."
            : $"Service '{d.ServiceName}' did not stop in 20 seconds; Windows may keep files it holds until the next restart.");
        return stopped ? 0 : 1;
    }

    /// <summary>
    /// Stops and deletes the service. With <paramref name="rememberForUpgrade"/> (the MSI passes it when an upgrade removes this version) it
    /// first records whether the service was stopped or running, for the new version's <c>--install --after-upgrade</c>.
    /// </summary>
    /// <param name="beside">The config a plain install would use. A service on another one has it noted for the upgrade too.</param>
    /// <param name="rememberForUndo">The MSI passes it on a removal that can still be undone: how the service is registered is noted, and the
    /// package deletes the note when the removal has succeeded.</param>
    /// <param name="undo">The MSI undoes an install: a service that install took over from another folder is put back there.</param>
    public int Uninstall(CompanionDescriptor d, bool rememberForUpgrade = false, string? beside = null, bool rememberForUndo = false, bool undo = false)
    {
        int? before = QueryState(d.ServiceName);
        // Removed already, and only waiting to disappear: the notes of that removal are the ones that count.
        bool deleted = Machine.Deleted(d.ServiceName);
        string? commandLine = Machine.CommandLine(d.ServiceName);
        bool elsewhere = ServiceUndo.Elsewhere(commandLine, Machine.ProgramFolder);
        if (undo && elsewhere)
        {
            // Cancelled before the install had taken it over.
            ServiceUndo.Forget(_memory, ServiceUndo.NoteOf(d), _out);
            _out.WriteLine($"Service '{d.ServiceName}' runs from {ServiceUndo.ProgramOf(commandLine)} and is left as it is.");
            return 0;
        }
        if (rememberForUpgrade)
        {
            if (!deleted) RememberForUpgrade(d, before);
            if (beside is not null) ServiceConfigRecord.Remember(_memory, d.ServiceName, commandLine, beside, _utcNow(), _out, d.ExeName);
        }
        else ForgetRecords(d);       // a removal that is not an upgrade leaves nothing recorded for this service, and no key behind (#109)
        bool noted = !deleted && before is int state && commandLine is not null && (rememberForUndo || (rememberForUpgrade && elsewhere)) && RememberForUndo(d, state, commandLine);
        if (!noted && !undo && !(deleted && (rememberForUndo || rememberForUpgrade))) ServiceUndo.Forget(_memory, ServiceUndo.NoteOf(d), _out);
        if (rememberForUndo && !noted && !deleted) RememberForUpgrade(d, before);       // at least whether it ran
        StopIfActive(d, before);
        int rc = Delete(d);
        // Only an upgrade has an old version that comes back after this (the package passes the word for one).
        string next = rememberForUpgrade ? ServiceUndo.OwnServiceNext
            : $"Install the BruceEDR package again with {d.Name} selected: it sets up its service.";
        return undo && PutBack(d, next) is { } back ? back : rc;
    }

    private void StopIfActive(CompanionDescriptor d, int? state)
    {
        if (state is null or StateStopped) return;
        _run("sc", new[] { "stop", d.ServiceName });
        if (!WaitForState(d.ServiceName, StateStopped, TimeSpan.FromSeconds(20)))
            ForceKill(d.ServiceName);
    }

    private int Delete(CompanionDescriptor d)
    {
        var (rc, output) = _run("sc", new[] { "delete", d.ServiceName });
        if (!string.IsNullOrWhiteSpace(output)) _out.WriteLine(output.Trim());
        if (rc == ErrorServiceDoesNotExist)
        {
            _out.WriteLine($"Service '{d.ServiceName}' is not installed; nothing to remove.");
            return 0;
        }
        if (rc == ErrorServiceMarkedForDelete)
        {
            _out.WriteLine($"Service '{d.ServiceName}' is removed already; it disappears when the program that still has it open (the Services window, for example) is closed.");
            return 0;
        }
        _out.WriteLine(rc == 0 ? $"Service '{d.ServiceName}' removed." : $"Service '{d.ServiceName}' could not be removed (sc exit {rc}).");
        return rc;
    }

    /// <summary>Drops both records of this service: the repair's and the upgrade's. A failure is said, never thrown.</summary>
    private void ForgetRecords(CompanionDescriptor d)
    {
        ForgetQuietly(d.ServiceName);
        ForgetQuietly(UpgradeRecordName(d));
        ServiceConfigRecord.Forget(_memory, d.ServiceName, _out);
    }

    /// <summary>Records "stopped" only for a service that is stopped; any other state is "running", so a doubt starts it again.</summary>
    private void RememberForUpgrade(CompanionDescriptor d, int? state)
    {
        string name = UpgradeRecordName(d);
        try
        {
            if (state is null) { _memory.Delete(name); return; }          // no service: nothing to keep, the new version starts it
            string was = state == StateStopped ? WasStopped : WasRunning;
            _memory.Write(name, was + " " + _utcNow().ToString("O", CultureInfo.InvariantCulture));
            _out.WriteLine($"Recorded for the upgrade: service '{d.ServiceName}' was {was}.");
        }
        catch (Exception ex)
        {
            _out.WriteLine($"Whether '{d.ServiceName}' was running could not be recorded for the upgrade ({ex.Message}); the new version starts it.");
        }
    }

    /// <summary>
    /// After an upgrade: true only when the replaced version recorded, within the last hour, that the service was stopped. The record is
    /// read once and deleted. No record (a version before 3.9.3 keeps none), one that cannot be read or trusted, one that is not
    /// understood, or one too old to be from this upgrade, all start the service, and the output (the installer's log) says which.
    /// The one exception is <paramref name="untouchedAndStopped"/>: an upgrade cancelled before it removed anything is undone too, and the
    /// service that is still there, stopped, is as its owner left it. One that only waits to be deleted cannot be set up, so it is not that.
    /// </summary>
    private bool WasStoppedBeforeUpgrade(CompanionDescriptor d, bool untouchedAndStopped)
    {
        string name = UpgradeRecordName(d);
        object? value;
        try { value = _memory.Read(name); }
        catch (Exception ex)
        {
            ForgetQuietly(name);
            _out.WriteLine($"Whether '{d.ServiceName}' was running before the upgrade could not be read ({ex.Message}), so it is started.");
            return false;
        }
        ForgetQuietly(name);
        if (value is null && untouchedAndStopped) return true;
        if (value is null)
        {
            _out.WriteLine($"No record says whether '{d.ServiceName}' was running before the upgrade (the version replaced may keep none), so it is started.");
            return false;
        }
        string text = value as string ?? "";
        string[] parts = text.Split(' ', 2);
        if (parts.Length != 2 || parts[0] is not (WasStopped or WasRunning) ||
            !DateTime.TryParse(parts[1], CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out DateTime when) || when.Kind != DateTimeKind.Utc)
        {
            _out.WriteLine($"The record of whether '{d.ServiceName}' was running before the upgrade is not understood, so it is started.");
            return false;
        }
        TimeSpan age = _utcNow() - when;
        if (age > UpgradeRecordLifetime || age < -TimeSpan.FromMinutes(5))
        {
            _out.WriteLine($"The record of whether '{d.ServiceName}' was running is from {when:yyyy-MM-dd HH:mm} UTC, not from this upgrade, so it is ignored and the service is started.");
            return false;
        }
        return parts[0] == WasStopped;
    }

    /// <summary>Deletes a record; false always, so a caller can use it as "do not keep the service stopped". A failure is said, never thrown.</summary>
    private bool ForgetQuietly(string name)
    {
        try { _memory.Delete(name); }
        catch (Exception ex) { _out.WriteLine($"The record '{name}' could not be deleted ({ex.Message})."); }
        return false;
    }

    private int StartService(string service)
    {
        var (rc, output) = _run("sc", new[] { "start", service });
        if (!string.IsNullOrWhiteSpace(output)) _out.WriteLine(output.Trim());
        return rc == ErrorServiceAlreadyRunning ? 0 : rc;
    }

    private int? QueryState(string service)
    {
        var (rc, output) = _run("sc", new[] { "query", service });
        return rc != 0 || string.IsNullOrEmpty(output) ? null : ServiceControl.ParseServiceState(output);
    }

    private bool WaitForState(string service, int target, TimeSpan timeout)
    {
        var sw = Stopwatch.StartNew();
        while (sw.Elapsed < timeout)
        {
            if (QueryState(service) == target) return true;
            if (!_waitCheck(sw.Elapsed)) break;
            Thread.Sleep(500);
        }
        return QueryState(service) == target;
    }

    private void ForceKill(string service)
    {
        var (rc, output) = _run("sc", new[] { "queryex", service });
        if (rc != 0 || string.IsNullOrEmpty(output)) return;
        foreach (var line in output.Split('\n'))
        {
            int idx = line.IndexOf("PID", StringComparison.OrdinalIgnoreCase);
            if (idx < 0) continue;
            int colon = line.IndexOf(':', idx);
            if (colon >= 0 && int.TryParse(line[(colon + 1)..].Trim(), out int pid) && pid > 0)
                _run("taskkill", new[] { "/F", "/PID", pid.ToString() });
            return;
        }
    }

    private static (int Code, string Output) RunTool(string tool, string[] args)
    {
        try
        {
            string exe = Path.IsPathRooted(tool)
                ? tool
                : Path.Combine(Environment.SystemDirectory, tool.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? tool : tool + ".exe");
            var psi = new ProcessStartInfo(exe)
            {
                CreateNoWindow = true, UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true
            };
            foreach (var a in args) psi.ArgumentList.Add(a);
            using var p = Process.Start(psi);
            if (p is null) return (-1, "");
            var errorTask = Task.Run(() => p.StandardError.ReadToEnd());
            string output = p.StandardOutput.ReadToEnd();
            p.WaitForExit(15000);
            string error = errorTask.Wait(2000) ? errorTask.Result : "";
            return (p.HasExited ? p.ExitCode : -1, output + error);
        }
        catch (Exception ex) { return (-1, $"{tool} failed: {ex.Message}"); }
    }
}
