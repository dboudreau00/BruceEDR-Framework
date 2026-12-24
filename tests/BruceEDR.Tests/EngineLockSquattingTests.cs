using System.Security.Principal;
using BruceEDR.Core;
using BruceEDR.Hosting;
using BruceEDR.Security;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// Any program may create a mutex in "Global\", so one run by a standard user could take the one-engine lock's name first, with a
/// "the desktop app is monitoring" marker beside it: the service, the app, the watchdog and the clean-up all stood down, on a PC
/// nothing was monitoring. The lock now sits in a namespace only administrators can enter. These tests run without elevation, so
/// they use a namespace for their own account and say themselves whose object is an engine's.
/// </summary>
public sealed class EngineLockSquattingTests : IDisposable
{
    private readonly string _name = @"Global\BruceEDR-Test-" + Guid.NewGuid().ToString("N");
    private readonly List<IDisposable> _owned = new();
    private readonly EngineGuard.Scope _planted;
    private readonly EngineGuard.Scope _olderEngine;

    public EngineLockSquattingTests()
    {
        using var id = WindowsIdentity.GetCurrent();
        string ns = "BruceEDR-Test-" + Guid.NewGuid().ToString("N");
        _planted = new EngineGuard.Scope(ns, id.User, _ => false);
        _olderEngine = new EngineGuard.Scope(ns, id.User, _ => true);
    }

    public void Dispose()
    {
        _owned.Reverse();
        foreach (var d in _owned) { try { d.Dispose(); } catch { } }
    }

    private void Plant(string marker)
    {
        _owned.Add(new Mutex(false, _name));
        _owned.Add(new Mutex(false, _name + marker));
    }

    private EngineGuard? Take(EngineHolder holder, EngineGuard.Scope scope, out string refusal)
    {
        var guard = EngineGuard.TryAcquire(holder, out refusal, _name, scope);
        if (guard is not null) _owned.Add(guard);
        return guard;
    }

    [Fact]
    public void A_planted_lock_neither_stops_the_service_nor_silences_the_watchdog()
    {
        Plant(".DesktopApp");

        Assert.False(EngineGuard.IsHeld(_name, _planted));
        Assert.Null(EngineGuard.CurrentHolder(_name, _planted));
        Assert.Equal(Watchdog.WatchdogStep.Restart,
            Watchdog.Decide(TimeSpan.FromHours(1), TimeSpan.FromSeconds(30), EngineGuard.CurrentHolder(_name, _planted)));

        var service = Take(EngineHolder.Service, _planted, out string refusal);
        Assert.True(service is not null, refusal);
        Assert.Contains("may be trying to keep BruceEDR from starting", service!.Notice);
        Assert.Equal(EngineHolder.Service, EngineGuard.CurrentHolder(_name, _planted));

        // Still one engine at a time, and the loser is told who holds it, not what the planted marker says.
        Assert.Null(Take(EngineHolder.Console, _planted, out refusal));
        Assert.Contains("The BruceEDR service is already monitoring this PC", refusal);

        service.Dispose();
        Assert.False(EngineGuard.IsHeld(_name, _planted));
        Assert.NotNull(Take(EngineHolder.DesktopApp, _planted, out _));
    }

    [Fact]
    public void An_engine_of_an_older_version_and_this_one_still_see_each_other()
    {
        // The older one holds the plain name.
        Plant(".Console");
        Assert.True(EngineGuard.IsHeld(_name, _olderEngine));
        Assert.Equal(EngineHolder.Console, EngineGuard.CurrentHolder(_name, _olderEngine));
        Assert.Null(Take(EngineHolder.Service, _olderEngine, out string refusal));
        Assert.Contains("console agent", refusal);
        Assert.False(EngineGuard.IsHeld(_name, _planted));   // the refused start left nothing behind in the namespace
        foreach (var d in _owned) d.Dispose();
        _owned.Clear();

        // This one holds both: an older engine that starts now finds the plain name and its marker taken.
        Assert.NotNull(Take(EngineHolder.Service, _olderEngine, out refusal));
        Assert.True(Taken(_name));
        Assert.True(Taken(_name + ".Service"));
    }

    /// <summary>Whether the name is in use. Without administrator rights an engine's object refuses to be opened, which says so too.</summary>
    private static bool Taken(string name)
    {
        try { using var m = new Mutex(false, name, out bool created); return !created; }
        catch (UnauthorizedAccessException) { return true; }
    }

    [Fact]
    public void A_process_that_is_not_an_administrator_cannot_make_or_enter_the_namespace()
    {
        bool entered = PrivateNames.TryEnter("BruceEDR-Test-" + Guid.NewGuid().ToString("N"), create: true, out int error);
        if (SafePaths.ProcessIsAdministrative) Assert.True(entered, $"error {error}");
        else { Assert.False(entered); Assert.Equal(5, error); }

        Assert.False(PrivateNames.TryEnter("BruceEDR-Test-" + Guid.NewGuid().ToString("N"), create: false, out error));
        Assert.True(error is PrivateNames.ErrorPathNotFound or 5, $"error {error}");
    }

    [Fact]
    public void Without_administrator_rights_a_machine_wide_lock_is_refused_with_what_to_do()
    {
        if (SafePaths.ProcessIsAdministrative) return;
        Assert.Null(EngineGuard.TryAcquire(EngineHolder.DesktopApp, out string refusal, _name));
        Assert.Contains("start BruceEDR as Administrator", refusal);
    }
}
