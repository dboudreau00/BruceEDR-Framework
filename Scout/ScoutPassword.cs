using System.Security.Cryptography;
using System.Text;
using BruceEDR.Security;

namespace BruceEDR.Scout;

/// <summary>
/// One way to prove the person unlocking may do so. v1 has the password; a passkey (WebAuthn) is the planned second
/// factor and plugs in here without touching the lockdown store or the restore logic.
/// </summary>
public interface IUnlockFactor
{
    /// <summary>A short name for events ("password").</summary>
    string Name { get; }
    bool IsConfigured { get; }
    /// <summary>Checks the secret. Never puts the secret, or anything derived from it, in the result.</summary>
    UnlockCheck Check(string secret, DateTime nowUtc);
    /// <summary>Seconds before the next attempt is accepted, 0 when none.</summary>
    int RetryAfterSeconds(DateTime nowUtc);
}

public enum UnlockVerdict { Accepted, Wrong, TooSoon, NotSet, Error }

public readonly record struct UnlockCheck(UnlockVerdict Verdict, string Message, int Failures = 0, int RetryAfterSeconds = 0);

/// <summary>
/// The unlock password: PBKDF2-HMAC-SHA256, 600,000 iterations, a 16-byte random salt and a 32-byte hash in
/// <c>unlock.key</c>, compared in constant time. Wrong attempts back off (1 s, 2 s, 4 s ... up to 5 minutes), and the
/// count and time of the last failure live beside the key, so a new console does not reset them. The password, its
/// bytes and the derived hash never reach a log, an event or an exception message.
/// </summary>
public sealed class PasswordUnlockFactor : IUnlockFactor
{
    public const int Iterations = 600_000;
    public const int SaltBytes = 16;
    public const int HashBytes = 32;
    public const int MinimumLength = 12;
    public const string Algorithm = "PBKDF2-HMAC-SHA256";
    internal const int MaxBackoffSeconds = 300;

    private readonly ScoutPaths _paths;
    private readonly int _iterations;

    public PasswordUnlockFactor(ScoutPaths paths) : this(paths, Iterations) { }

    /// <summary>Test seam: fewer iterations so a suite of password tests stays fast. A key file below this count is refused.</summary>
    internal PasswordUnlockFactor(ScoutPaths paths, int iterations)
    {
        _paths = paths;
        _iterations = iterations;
    }

    public string Name => "password";

    public bool IsConfigured => File.Exists(_paths.Key);

    internal sealed record KeyFile
    {
        public int V { get; init; } = 1;
        public string Alg { get; init; } = Algorithm;
        public int Iterations { get; init; }
        public string Salt { get; init; } = "";
        public string Hash { get; init; } = "";
    }

    internal sealed record AttemptFile
    {
        public int Failures { get; init; }
        public DateTime LastFailureUtc { get; init; }
    }

    /// <summary>
    /// Sets or replaces the password. Replacing needs the current one (checked with the same back-off). It holds the state lock from the
    /// look at the old key to the write of the new one: two programs that set a first password at once would otherwise both say it is
    /// set, and only the second one would ever unlock.
    /// </summary>
    public ScoutResult Set(string? current, string next, DateTime nowUtc)
    {
        if (next is null || next.Length < MinimumLength)
            return ScoutResult.Fail($"The unlock password must be at least {MinimumLength} characters long.");
        if (_paths.FolderProblem() is { } problem)
            return ScoutResult.Fail("The password was not set: the Scout folder cannot be trusted (" + problem + ").");
        try { return new ScoutLockdownStore(_paths).WithLock(() => SetLocked(current, next, nowUtc)); }
        catch (Exception ex) when (ex is IOException or TimeoutException or UnauthorizedAccessException)
        {
            return ScoutResult.Fail("The password was not set: " + ex.Message);
        }
    }

    private ScoutResult SetLocked(string? current, string next, DateTime nowUtc)
    {
        if (IsConfigured)
        {
            if (string.IsNullOrEmpty(current))
                return ScoutResult.Fail("A password is already set. Enter the current one to replace it.");
            var check = Check(current, nowUtc);
            if (check.Verdict != UnlockVerdict.Accepted)
                return ScoutResult.Fail("The password was not changed: " + check.Message);
        }
        byte[] salt = RandomNumberGenerator.GetBytes(SaltBytes);
        byte[] hash = Derive(next, salt, _iterations);
        try
        {
            var file = new KeyFile { Iterations = _iterations, Salt = Convert.ToBase64String(salt), Hash = Convert.ToBase64String(hash) };
            SafePaths.ReplacePrivateFile(_paths.Key, ScoutJson.Bytes(file));
        }
        catch (Exception ex)
        {
            return ScoutResult.Fail($"The password was not saved ({ex.GetType().Name}).");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(hash);
        }
        return ScoutResult.Success("The unlock password is set. Keep it somewhere safe: without it, a lockdown is undone by hand (docs/SCOUT.md).");
    }

    public int RetryAfterSeconds(DateTime nowUtc)
    {
        var a = ReadAttempts(nowUtc);
        if (a.Failures <= 0) return 0;
        double wait = Backoff(a.Failures) - Math.Max(0, (nowUtc - a.LastFailureUtc).TotalSeconds);
        return wait <= 0 ? 0 : (int)Math.Ceiling(wait);
    }

    /// <summary>Seconds to wait after <paramref name="failures"/> wrong attempts: 1, 2, 4 ... capped at 300.</summary>
    internal static int Backoff(int failures)
        => failures <= 0 ? 0 : (int)Math.Min(MaxBackoffSeconds, Math.Pow(2, Math.Min(failures - 1, 16)));

    public UnlockCheck Check(string secret, DateTime nowUtc)
    {
        if (!IsConfigured) return new(UnlockVerdict.NotSet, "No unlock password is set.");
        int wait = RetryAfterSeconds(nowUtc);
        var attempts = ReadAttempts(nowUtc);
        if (wait > 0)
            return new(UnlockVerdict.TooSoon, $"Too many wrong passwords. Wait {wait} s and try again.", attempts.Failures, wait);

        KeyFile? key;
        try { key = ScoutJson.Read<KeyFile>(File.ReadAllBytes(_paths.Key)); }
        catch (Exception ex) { return new(UnlockVerdict.Error, $"The unlock key file could not be read ({ex.GetType().Name})."); }
        byte[]? salt = null, expected = null, actual = null;
        try
        {
            if (key is null || key.Alg != Algorithm || key.Iterations < _iterations)
                return new(UnlockVerdict.Error, "The unlock key file is not one BruceEDR wrote (wrong algorithm or too few iterations).");
            salt = Convert.FromBase64String(key.Salt);
            expected = Convert.FromBase64String(key.Hash);
            if (salt.Length != SaltBytes || expected.Length != HashBytes)
                return new(UnlockVerdict.Error, "The unlock key file is damaged.");
            actual = Derive(secret ?? "", salt, key.Iterations);
            if (CryptographicOperations.FixedTimeEquals(actual, expected))
            {
                WriteAttempts(new AttemptFile());
                return new(UnlockVerdict.Accepted, "Password accepted.");
            }
        }
        catch (FormatException) { return new(UnlockVerdict.Error, "The unlock key file is damaged."); }
        finally
        {
            if (expected is not null) CryptographicOperations.ZeroMemory(expected);
            if (actual is not null) CryptographicOperations.ZeroMemory(actual);
        }

        var next = new AttemptFile { Failures = attempts.Failures + 1, LastFailureUtc = nowUtc };
        WriteAttempts(next);
        return new(UnlockVerdict.Wrong, $"Wrong password. Wait {Backoff(next.Failures)} s before the next try.", next.Failures, Backoff(next.Failures));
    }

    private static byte[] Derive(string secret, byte[] salt, int iterations)
    {
        byte[] bytes = Encoding.UTF8.GetBytes(secret);
        try { return Rfc2898DeriveBytes.Pbkdf2(bytes, salt, iterations, HashAlgorithmName.SHA256, HashBytes); }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    /// <summary>
    /// The counter of wrong passwords. A damaged one counts as the worst case, so damaging it does not lift the back-off, and a last
    /// failure in the future (the PC's clock was ahead then) counts as one now. Both are written back once with the time now: the wait
    /// then runs down in five minutes at most, instead of locking the right password out until that date, or for good.
    /// </summary>
    private AttemptFile ReadAttempts(DateTime nowUtc)
    {
        for (int attempt = 1; ; attempt++)
        {
            try
            {
                if (!File.Exists(_paths.Attempts)) return new AttemptFile();
                var a = ScoutJson.Read<AttemptFile>(File.ReadAllBytes(_paths.Attempts)) ?? throw new System.Text.Json.JsonException("empty");
                return a.Failures > 0 && a.LastFailureUtc > nowUtc ? Restarted(a.Failures) : a;
            }
            catch (System.Text.Json.JsonException) { return Restarted(9); }
            catch (Exception) when (attempt < 5) { Thread.Sleep(20); }   // another BruceEDR program is replacing it
            catch { return new AttemptFile { Failures = 9, LastFailureUtc = nowUtc }; }
        }

        AttemptFile Restarted(int failures)
        {
            var a = new AttemptFile { Failures = failures, LastFailureUtc = nowUtc };
            WriteAttempts(a);
            return a;
        }
    }

    private void WriteAttempts(AttemptFile a)
    {
        try
        {
            if (a.Failures == 0 && !File.Exists(_paths.Attempts)) return;
            SafePaths.ReplacePrivateFile(_paths.Attempts, ScoutJson.Bytes(a));
        }
        catch { /* the check result stands; a counter that could not be saved is not a reason to accept a wrong password */ }
    }
}
