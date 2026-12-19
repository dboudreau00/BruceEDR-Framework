using System.Security.AccessControl;
using System.Security.Principal;
using BruceEDR.Configuration;
using BruceEDR.Scout;
using BruceEDR.Security;
using BruceEDR.Telemetry;
using Xunit;
using static BruceEDR.Tests.ScoutConfigTests;

namespace BruceEDR.Tests;

/// <summary>
/// #102: a note that any account may read says "a Scout lockdown is in force", so the installer can refuse to remove Scout, and say why,
/// even from a window that is not elevated (which cannot see the private Scout folder). These run the real store on a temp folder; the
/// installer's own search for the note is read from installer/Package.wxs in <c>InstallerUpgradeTests</c>, and the lab shows the dialog.
/// </summary>
public sealed class ScoutLockdownMarkerTests : IDisposable
{
    private readonly string _dir = Links.NewDir();
    public void Dispose() => Links.Clean(_dir);

    /// <summary>
    /// Paths on a temp folder. The private folder's check is the tests' plain one (the real one wants a SYSTEM-owned parent); the public
    /// folder gets the REAL check unless a test passes its own, so the access list these tests read back is the one production applies.
    /// </summary>
    private ScoutPaths Paths(Func<string, string?>? publicCheck = null) => new(Path.Combine(_dir, "scout"),
        "Local\\BruceEDR-Scout-Marker-" + Guid.NewGuid().ToString("N"), p => { Directory.CreateDirectory(p); return null; },
        publicCheck ?? (p => SafePaths.EnsurePrivateDirectory(p, requireAdministrativeOwner: false, usersMayRead: true)));

    private static long Lock(ScoutLockdownStore store, string rule = "r1", DateTime? at = null)
        => store.AddIntent(rule, "run", LockdownKinds.Marker, "lockdown", "", "lockdown required (no change to the machine)", at ?? DateTime.UtcNow);

    // ------------------------------------------------------------------ written, kept while it lasts, removed with the record

    [Fact]
    public void The_marker_appears_with_the_first_recorded_change_stays_while_one_remains_and_goes_with_the_record()
    {
        var paths = Paths();
        var store = new ScoutLockdownStore(paths);
        Assert.False(File.Exists(paths.LockdownMarker));

        long first = Lock(store);
        long second = store.AddIntent("r1", "run", LockdownKinds.UsbService, "USBSTOR", "3", "USB storage driver USBSTOR set not to load", DateTime.UtcNow);
        Assert.True(File.Exists(paths.State));
        Assert.True(File.Exists(paths.LockdownMarker));
        Assert.Null(store.MarkerProblem);
        Assert.Equal(ScoutPaths.MarkerFileName, Path.GetFileName(paths.LockdownMarker));

        store.Remove(first);                                    // a change is still recorded: the lockdown goes on
        Assert.True(File.Exists(paths.LockdownMarker));
        store.Remove(second);                                   // the last one: the record goes, and the note with it
        Assert.False(File.Exists(paths.State));
        Assert.False(File.Exists(paths.LockdownMarker));
        Assert.Null(store.MarkerProblem);
    }

    [Fact]
    public void An_empty_record_that_is_cleared_takes_the_marker_with_it_and_a_record_with_changes_keeps_it()
    {
        var paths = Paths();
        var store = new ScoutLockdownStore(paths);
        Lock(store);
        store.DeleteIfEmpty();                                  // never deletes a record that still lists a change
        Assert.True(File.Exists(paths.State));
        Assert.True(File.Exists(paths.LockdownMarker));
    }

    [Fact]
    public void The_marker_says_only_that_a_lockdown_is_in_force_and_since_when_and_never_holds_secret_material()
    {
        var paths = Paths();
        Assert.True(new PasswordUnlockFactor(paths, 1000).Set(null, ScoutRigSecrets.Password, DateTime.UtcNow).Ok);
        var since = new DateTime(2026, 12, 18, 20, 1, 2, DateTimeKind.Utc);
        new ScoutLockdownStore(paths).AddIntent("secret-rule-name", "run-42", LockdownKinds.UsbService, "USBSTOR", "3",
            "USB storage driver USBSTOR set not to load | present=USB\\VID_1234", since);

        string text = File.ReadAllText(paths.LockdownMarker);
        Assert.Contains("since 2026-12-18T20:01:02Z", text);
        Assert.Contains("--scout-unlock", text);
        Assert.Equal(2, text.Split('\n', StringSplitOptions.RemoveEmptyEntries).Length);

        // None of what the private folder keeps: not the password, not the key file in any form, not the rule, the run or the changes.
        Assert.DoesNotContain(ScoutRigSecrets.Password, text);
        byte[] key = File.ReadAllBytes(paths.Key);
        Assert.NotEmpty(key);
        Assert.DoesNotContain(Convert.ToBase64String(key), text);
        Assert.DoesNotContain(Convert.ToHexString(key), text, StringComparison.OrdinalIgnoreCase);
        foreach (string word in new[] { "secret-rule-name", "run-42", "USBSTOR", "VID_1234", "unlock.key" }) Assert.DoesNotContain(word, text);
        // And the marker's folder holds the marker alone: the record and the key stay in the private folder above it.
        Assert.Equal(new[] { paths.LockdownMarker }, Directory.GetFileSystemEntries(paths.PublicFolder));
    }

    // ------------------------------------------------------------------ who may read it, who may change it

    [Fact]
    public void The_marker_and_its_folder_are_readable_by_Users_and_changeable_by_SYSTEM_and_Administrators_alone()
    {
        if (!OperatingSystem.IsWindows()) return;
        var paths = Paths();
        Lock(new ScoutLockdownStore(paths));

        var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        var users = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
        // A run that is not elevated is granted as the creator, as for every private file here; an elevated one (and the service) is not.
        var me = WindowsIdentity.GetCurrent().User;
        const FileSystemRights Changes = FileSystemRights.WriteData | FileSystemRights.AppendData | FileSystemRights.WriteExtendedAttributes |
            FileSystemRights.WriteAttributes | FileSystemRights.Delete | FileSystemRights.DeleteSubdirectoriesAndFiles |
            FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership | FileSystemRights.CreateFiles | FileSystemRights.CreateDirectories;

        void Check(FileSystemSecurity security, FileSystemRights usersGet, string what)
        {
            Assert.True(security.AreAccessRulesProtected, what + " must not inherit what its parent allows");
            var rules = security.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>()
                .Where(r => r.AccessControlType == AccessControlType.Allow).ToList();
            Assert.Contains(rules, r => r.IdentityReference.Equals(system) && r.FileSystemRights.HasFlag(FileSystemRights.FullControl));
            Assert.Contains(rules, r => r.IdentityReference.Equals(admins) && r.FileSystemRights.HasFlag(FileSystemRights.FullControl));
            var forUsers = Assert.Single(rules, r => r.IdentityReference.Equals(users));
            Assert.Equal(usersGet, forUsers.FileSystemRights);                      // read, and exactly that
            Assert.Equal((FileSystemRights)0, forUsers.FileSystemRights & Changes);
            foreach (var other in rules.Where(r => !r.IdentityReference.Equals(system) && !r.IdentityReference.Equals(admins) && !r.IdentityReference.Equals(users)))
                Assert.True(other.IdentityReference.Equals(me), $"{what}: an unexpected rule for {other.IdentityReference}");
            Assert.DoesNotContain(security.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>(),
                r => r.AccessControlType == AccessControlType.Allow && r.IdentityReference.Value is "S-1-1-0" or "S-1-5-11");   // Everyone, Authenticated Users
        }

        Check(new FileInfo(paths.LockdownMarker).GetAccessControl(), FileSystemRights.Read | FileSystemRights.Synchronize, "the marker");
        // (Windows adds Synchronize to every allow rule .NET writes, which is why it shows in both.)
        Check(new DirectoryInfo(paths.PublicFolder).GetAccessControl(), FileSystemRights.ReadAndExecute | FileSystemRights.Synchronize, "the marker's folder");
    }

    // ------------------------------------------------------------------ links, and a note that cannot be written

    [Fact]
    public void A_junction_where_the_marker_folder_belongs_is_not_written_through_and_the_lockdown_is_still_recorded()
    {
        var paths = Paths();
        Directory.CreateDirectory(paths.Root);
        string elsewhere = Path.Combine(_dir, "elsewhere");
        Directory.CreateDirectory(elsewhere);
        if (Links.Junction(paths.PublicFolder, elsewhere) is null) return;       // no junction here: nothing to prove

        var store = new ScoutLockdownStore(paths);
        Assert.True(Lock(store) > 0);                                            // never refused for the sake of the note
        Assert.True(File.Exists(paths.State));
        Assert.Empty(Directory.GetFileSystemEntries(elsewhere));                 // nothing went through the junction
        Assert.Contains("link", store.MarkerProblem, StringComparison.OrdinalIgnoreCase);

        // ...and removing it never reaches through the junction either: a file of the same name over there stays.
        File.WriteAllText(Path.Combine(elsewhere, ScoutPaths.MarkerFileName), "someone else's file");
        store.Remove(1);
        Assert.False(File.Exists(paths.State));                                  // the record goes all the same
        Assert.Equal("someone else's file", File.ReadAllText(Path.Combine(elsewhere, ScoutPaths.MarkerFileName)));
        Assert.Contains("refusing to delete", store.MarkerProblem);
    }

    [Fact]
    public void A_symbolic_link_in_the_marker_s_place_is_replaced_not_followed()
    {
        var paths = Paths();
        var store = new ScoutLockdownStore(paths);
        long seq = Lock(store);
        string victim = Path.Combine(_dir, "victim.txt");
        File.WriteAllText(victim, "keep me");
        File.Delete(paths.LockdownMarker);
        if (Links.FileLink(paths.LockdownMarker, victim) is null) return;        // no privilege for a symbolic link here

        Assert.True(store.MarkApplied(seq));                                     // the next write of the record writes the note again

        Assert.Equal("keep me", File.ReadAllText(victim));
        Assert.Null(new FileInfo(paths.LockdownMarker).LinkTarget);              // now a plain file again
        Assert.Contains("since", File.ReadAllText(paths.LockdownMarker));
    }

    [Fact]
    public void A_folder_that_cannot_be_trusted_stops_the_marker_but_never_the_lockdown_and_the_manager_says_so_once()
    {
        var paths = Paths(_ => "planted by a standard user");
        var events = new List<BruceEvent>();
        var manager = new ScoutLockdownManager(new ScoutLockdownStore(paths), new FakeScoutActuators(), events.Add);

        var r = manager.RequireUnlock(new ScoutMatch { RuleId = "r1", RunId = "x" });

        Assert.True(r.Ok, r.Message);
        Assert.True(File.Exists(paths.State));                                   // the record is the truth and it is written
        Assert.False(File.Exists(paths.LockdownMarker));
        Assert.Contains("planted by a standard user", manager.Store.MarkerProblem);
        var warn = Assert.Single(events, e => e.Trigger == "Scout lockdown marker");
        Assert.Equal("WARN", warn.Level);
        Assert.Contains("still refused", warn.Message);
        Assert.DoesNotContain(ScoutRigSecrets.Password, warn.Message);

        Assert.True(manager.RequireUnlock(new ScoutMatch { RuleId = "r2", RunId = "y" }).Ok);
        Assert.Single(events, e => e.Trigger == "Scout lockdown marker");        // said once, not on every change
    }

    // ------------------------------------------------------------------ kept right: an upgrade, a record deleted by hand

    [Fact]
    public void SyncMarker_puts_a_missing_marker_back_and_removes_one_left_without_a_record()
    {
        var paths = Paths();
        var store = new ScoutLockdownStore(paths);
        store.SyncMarker();                                                      // nothing recorded, nothing there: nothing happens
        Assert.False(File.Exists(paths.LockdownMarker));
        Assert.False(Directory.Exists(paths.PublicFolder));

        Lock(store, at: new DateTime(2026, 12, 1, 8, 0, 0, DateTimeKind.Utc));
        File.Delete(paths.LockdownMarker);                                       // a record a version that kept no marker wrote
        store.SyncMarker();
        Assert.Contains("since 2026-12-01T08:00:00Z", File.ReadAllText(paths.LockdownMarker));   // the lockdown's own time, not now

        File.Delete(paths.State);                                                // the record deleted by hand, as docs/SCOUT.md allows
        store.SyncMarker();
        Assert.False(File.Exists(paths.LockdownMarker));
    }

    [Fact]
    public void Unlock_takes_the_marker_and_also_clears_one_left_behind_when_there_is_no_lockdown_to_undo()
    {
        var paths = Paths();
        var act = new FakeScoutActuators();
        var factor = new PasswordUnlockFactor(paths, 1000);
        Assert.True(factor.Set(null, ScoutRigSecrets.Password, DateTime.UtcNow).Ok);
        var store = new ScoutLockdownStore(paths);
        store.AddIntent("r1", "run", LockdownKinds.UsbService, "USBSTOR", "3", "USB storage driver USBSTOR set not to load", DateTime.UtcNow);
        act.Services["USBSTOR"] = 4;
        var svc = ScoutService.Offline(Path.Combine(_dir, "missing.json"), paths, ScoutUnlockCommand.Handler(act), factor, "BruceEDR.exe --scout-unlock");
        Assert.True(File.Exists(paths.LockdownMarker));

        Assert.True(svc.Unlock(ScoutRigSecrets.Password).Ok);
        Assert.False(File.Exists(paths.State));
        Assert.False(File.Exists(paths.LockdownMarker));

        // A note left behind with no record (deleted by hand, or a removal that failed): the unlock the installer's text names clears it.
        Directory.CreateDirectory(paths.PublicFolder);
        File.WriteAllBytes(paths.LockdownMarker, ScoutLockdownStore.MarkerBytes(DateTime.UtcNow));
        var again = svc.Unlock(ScoutRigSecrets.Password);
        Assert.True(again.Ok, again.Message);
        Assert.Contains("no lockdown to undo", again.Message);
        Assert.False(File.Exists(paths.LockdownMarker));
    }

    // ------------------------------------------------------------------ the engine

    private static ScoutConfig Armed(params ScoutRuleConfig[] rules)
    {
        foreach (var r in rules) r.Mode = ScoutModes.Armed;
        return new ScoutConfig { Mode = ScoutModes.Armed, AllowHostActions = true, CooldownSeconds = 0, MaxHostActionRunsPerHour = 20, Rules = rules };
    }

    [Fact]
    public void An_armed_rule_that_requires_an_unlock_leaves_the_marker_until_the_unlock_and_the_status_says_when_it_cannot_be_kept()
    {
        using (var rig = new ScoutRig(Armed(Rule("r1", new[] { "a.exe" }, Step("s1", "RequireUnlock")))))
        {
            rig.Start(1, "a.exe", DateTime.UtcNow.AddSeconds(-1));
            rig.WaitRuns(1);
            Assert.True(File.Exists(rig.Paths.State));
            Assert.True(File.Exists(rig.Paths.LockdownMarker));
            Assert.DoesNotContain(rig.Engine.Status().Problems, p => p.Contains("note the installer reads"));

            Assert.True(ScoutEngineService.For(rig.Engine, "test").Unlock(ScoutRigSecrets.Password).Ok);
            Assert.False(File.Exists(rig.Paths.State));
            Assert.False(File.Exists(rig.Paths.LockdownMarker));
        }

        using var broken = new ScoutRig(Armed(Rule("r1", new[] { "a.exe" }, Step("s1", "RequireUnlock"))));
        broken.FolderCheck = p => p.EndsWith("public", StringComparison.OrdinalIgnoreCase) ? "a standard user owns it" : null;
        broken.Start(1, "a.exe", DateTime.UtcNow.AddSeconds(-1));
        broken.WaitRuns(1);
        Assert.True(File.Exists(broken.Paths.State));                            // the lockdown happened and is recorded
        Assert.False(File.Exists(broken.Paths.LockdownMarker));
        Assert.Contains(broken.Engine.Status().Problems, p => p.Contains("note the installer reads") && p.Contains("a standard user owns it"));
    }
}
