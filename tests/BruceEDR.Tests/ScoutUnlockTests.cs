using System.Diagnostics;
using System.Security.Principal;
using System.Text;
using BruceEDR.Companions;
using BruceEDR.Scout;
using BruceEDR.ScoutExe;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// The owner can always get out of a lockdown: the password arrives as it was typed, whatever its letters, and no program without
/// administrator rights can take the lock an unlock needs.
/// </summary>
public sealed class ScoutUnlockTests : IDisposable
{
    private readonly string _dir = Links.NewDir();
    public void Dispose() => Links.Clean(_dir);

    [Theory]
    [InlineData("\u00e9t\u00e9 \u00e0 No\u00ebl")]                    // French
    [InlineData("Stra\u00dfe \u00fcber \u0141\u00f3d\u017a")]        // German and Polish
    [InlineData("\u03ba\u03bb\u03b5\u03b9\u03b4\u03af \u043a\u043b\u044e\u0447 \u20ac")]   // Greek, Cyrillic, euro sign
    public void A_password_with_any_letter_reaches_the_unlock_program_as_it_was_typed(string typed)
    {
        // The way the desktop app starts the unlock, with a program of Windows that hands its input back byte for byte.
        var psi = CompanionPassThrough.StartInfo(Path.Combine(Environment.SystemDirectory, "findstr.exe"), new[] { "^" }, shareConsole: false);
        using var p = Process.Start(psi)!;
        _ = p.StandardError.ReadToEndAsync();
        p.StandardInput.Write(typed + "\n");
        p.StandardInput.Close();
        using var got = new MemoryStream();
        p.StandardOutput.BaseStream.CopyTo(got);
        Assert.True(p.WaitForExit(60_000));

        got.Position = 0;
        Assert.Equal(typed, ScoutUnlockCommand.ReadPasswordLine(got, Encoding.Latin1));
    }

    [Fact]
    public void A_line_piped_in_by_hand_in_the_code_page_of_the_prompt_is_still_read()
    {
        static string Read(byte[] bytes) => ScoutUnlockCommand.ReadPasswordLine(new MemoryStream(bytes), Encoding.Latin1);
        Assert.Equal("caf\u00e9", Read(new byte[] { (byte)'c', (byte)'a', (byte)'f', 0xE9, (byte)'\r', (byte)'\n' }));
        Assert.Equal("plain", Read(Encoding.ASCII.GetBytes("plain\r\nsecond line")));
        Assert.Equal("\u00e9", Read(new byte[] { 0xEF, 0xBB, 0xBF, 0xC3, 0xA9 }));
        Assert.Equal("", Read(Array.Empty<byte>()));
    }

    [Fact]
    public void A_program_that_takes_the_name_of_the_state_lock_first_stops_neither_a_lockdown_nor_the_unlock_nor_the_removal()
    {
        string name = @"Global\BruceEDR-Test-" + Guid.NewGuid().ToString("N");
        using var planted = new Mutex(false, name);
        using var held = new ManualResetEventSlim();
        using var end = new ManualResetEventSlim();
        // It even holds it, on a thread of its own.
        var holder = new Thread(() => { planted.WaitOne(); held.Set(); end.Wait(); planted.ReleaseMutex(); }) { IsBackground = true };
        holder.Start();
        held.Wait();
        try
        {
            using var id = WindowsIdentity.GetCurrent();
            var paths = new ScoutPaths(Path.Combine(_dir, "scout"), name, p => { Directory.CreateDirectory(p); return null; })
            {
                LockScope = new ScoutStateLock.Scope("BruceEDR-Test-" + Guid.NewGuid().ToString("N"), id.User)
            };
            Assert.Null(paths.LockProblem());
            Assert.Equal(0, ScoutCompanion.CheckRemoval(paths, new StringWriter()));

            var act = new FakeScoutActuators();
            var manager = new ScoutLockdownManager(new ScoutLockdownStore(paths), act, _ => { });
            var cut = manager.NetworkCut(new ScoutMatch { RuleId = "r1", RunId = "x" }, null);
            Assert.True(cut.Ok, cut.Message);
            Assert.NotEmpty(act.DisabledAdapters);

            var factor = new PasswordUnlockFactor(paths, 1000);
            Assert.True(factor.Set(null, ScoutRigSecrets.Password, DateTime.UtcNow).Ok);
            var unlocked = manager.Unlock(factor, ScoutRigSecrets.Password, "test");
            Assert.True(unlocked.Ok, unlocked.Message);
            Assert.Empty(act.DisabledAdapters);
            Assert.Null(paths.LockProblem());
        }
        finally { end.Set(); holder.Join(); }
    }
}
