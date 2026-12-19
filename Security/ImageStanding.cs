using System.Collections.Concurrent;
using BruceEDR.Driver;

namespace BruceEDR.Security;

/// <summary>
/// What can be said about a process's image without taking its name on trust: whether a valid
/// Authenticode signature covers the file and who it names (any publisher, unlike the allowlist),
/// whether only SYSTEM, Administrators or TrustedInstaller could have put the file where it is, and
/// whether Windows runs the process protected (PPL), which only Windows and signed security software
/// can be.
///
/// It is not a discount. A handful of rules ask it one question, <see cref="Installed"/>: is this
/// software an administrator installed and a publisher signed? That is what antivirus, network
/// monitors, overlays and accessibility tools are, and opening every other process with full rights
/// is their job. Malware can be signed too, with a stolen certificate, but it then also needs an
/// administrator to have put it in Program Files, by which point it has the machine anyway.
/// </summary>
public sealed record ImageStanding(bool Signed, string Publisher, bool AdminOnly, bool Protected, string ImagePath = "",
                                   bool SignatureUnverified = false)
{
    public static readonly ImageStanding Unknown = new(false, "", false, false);

    /// <summary>
    /// When the process this was read from was created, for a live lookup by pid; null for a judgement by path alone.
    /// The caller compares it with the start of the process it asked about: a later creation means the pid had passed
    /// to another process, and the answer is that one's.
    /// </summary>
    public DateTime? ProcessCreatedUtc { get; init; }

    /// <summary>Signed by a publisher and installed where only administrators can write, or run protected.</summary>
    public bool Installed => Protected || (Signed && AdminOnly);

    /// <summary>One line for the analyst: who signed the image, that its signature could not be verified, or that nobody signed it.</summary>
    public string Describe() => Protected && !Signed ? "protected process"
        : Signed ? "signed by " + Publisher
        : SignatureUnverified ? "signature could not be verified"
        : "unsigned";

    /// <summary>
    /// What identifies the file's contents without reading them: its size and its write and creation times. The cache below
    /// is keyed by path, and a path can be given another file (a standard user can write a per-user program's folder), so an
    /// answer is reused only while the file is the one it was read from. Overwriting a file changes its write time; setting
    /// the time back by hand is the one thing this does not see, which is why an allow entry that names a signer reads the
    /// signature itself and never asks this cache.
    /// </summary>
    private readonly record struct FileStamp(long Length, long LastWriteTicks, long CreatedTicks);

    private static FileStamp StampOf(string path)
    {
        try
        {
            var info = new FileInfo(path);
            return info.Exists ? new FileStamp(info.Length, info.LastWriteTimeUtc.Ticks, info.CreationTimeUtc.Ticks) : new FileStamp(-1, 0, 0);
        }
        catch { return new FileStamp(-2, 0, 0); }
    }

    private static readonly ConcurrentDictionary<string, (string? Publisher, bool AdminOnly, bool Unverified, long Tick, FileStamp Stamp)> Cache =
        new(StringComparer.OrdinalIgnoreCase);
    private static readonly long CacheTtlMs = (long)TimeSpan.FromMinutes(10).TotalMilliseconds;
    private const int CacheLimit = 1024;

    /// <summary>
    /// The standing of the process running as <paramref name="pid"/>. Pass pid 0 for a process that has
    /// exited: its pid may belong to something else by now, so only <paramref name="knownImagePath"/>
    /// (the path its own start and image-load events gave) is judged, and it cannot count as protected.
    /// </summary>
    public static ImageStanding Of(int pid, string? knownImagePath)
    {
        try
        {
            string? path = null;
            bool isProtected = false;
            DateTime? created = null;
            if (pid > 4)
            {
                var live = Response.ContainmentGuard.Describe(pid);
                path = live?.ImagePath;
                isProtected = live?.Protected == true;
                created = live?.CreatedUtc;
                // The live process runs another program than the one this process's own events named: the pid has
                // passed to something else. Judge the known file, as for an exited process.
                if (!string.IsNullOrEmpty(path) && !string.IsNullOrEmpty(knownImagePath) && Path.IsPathFullyQualified(knownImagePath) &&
                    !string.Equals(SafePaths.Normalize(path), SafePaths.Normalize(knownImagePath), StringComparison.OrdinalIgnoreCase))
                {
                    path = null;
                    isProtected = false;
                    created = null;
                }
            }
            if (string.IsNullOrEmpty(path) && !string.IsNullOrEmpty(knownImagePath) && Path.IsPathFullyQualified(knownImagePath))
                path = knownImagePath;
            if (string.IsNullOrEmpty(path)) return isProtected ? new ImageStanding(false, "", false, true) { ProcessCreatedUtc = created } : Unknown;

            var (publisher, adminOnly, unverified) = FileStanding(path);
            return new ImageStanding(publisher is not null, publisher ?? "", adminOnly, isProtected, path, unverified) { ProcessCreatedUtc = created };
        }
        catch { return Unknown; }
    }

    private static (string? Publisher, bool AdminOnly, bool Unverified) FileStanding(string path)
    {
        long now = Environment.TickCount64;
        // Taken before the file is read, so a file swapped while it is verified does not match the stamp at the next look.
        var stamp = StampOf(path);
        if (Cache.TryGetValue(path, out var hit) && now - hit.Tick < CacheTtlMs && hit.Stamp == stamp)
            return (hit.Publisher, hit.AdminOnly, hit.Unverified);
        var (state, publisher) = AuthenticodeVerifier.Inspect(path);
        bool unverified = state == SignatureState.Unverified;
        bool adminOnly = KernelPolicy.WriteRisk(path) is null;
        if (Cache.Count >= CacheLimit) Cache.Clear();
        Cache[path] = (publisher, adminOnly, unverified, now, stamp);
        return (publisher, adminOnly, unverified);
    }
}
