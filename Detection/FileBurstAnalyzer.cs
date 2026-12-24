namespace BruceEDR.Detection;

/// <summary>
/// What a burst of the user's documents being renamed looked like when it crossed the line, for the reason the engine
/// writes. <see cref="Extension"/> is set when the documents went to a new extension, <see cref="NoteName"/> when the
/// same note was left in several folders (either is enough, both can be set).
/// </summary>
public sealed record FileBurstFinding
{
    /// <summary>Distinct documents renamed or replaced inside the window.</summary>
    public required int Documents { get; init; }
    /// <summary>From the first to the last of them.</summary>
    public required TimeSpan Span { get; init; }
    /// <summary>The new extension most of them got (".locked"), or "" when none was seen.</summary>
    public string Extension { get; init; } = "";
    /// <summary>How many documents were seen under <see cref="Extension"/>.</summary>
    public int NewExtensionCount { get; init; }
    /// <summary>One document as it was renamed: "Q3.xlsx to Q3.xlsx.locked", or the old name alone when the new one is not known.</summary>
    public string Example { get; init; } = "";
    /// <summary>The file name of a note left in many folders ("how_to_recover.txt"), or "".</summary>
    public string NoteName { get; init; } = "";
    /// <summary>How many folders <see cref="NoteName"/> was left in.</summary>
    public int NoteFolders { get; init; }
}

/// <summary>
/// Counts, per process, the user's documents it renames or replaces, so that the engine can see ransomware encrypting
/// them: many documents in a short time, and either a new extension on them or the same note (the ransom note) left in
/// many folders. One rename is never interesting; a backup tool, an installer, git or a build touch many files but do
/// not give the user's documents an extension no document type has, and do not leave one note in every folder.
///
/// WHAT COUNTS AS A DOCUMENT. A file with a document, picture, media, archive or database extension under a user folder
/// (<c>\Users\&lt;name&gt;\</c>), outside AppData. Program folders, AppData caches and other drives are not counted.
///
/// WHAT COUNTS AS RENAMED OR REPLACED. A rename of the document (the kernel's rename event names only the old file), or
/// a copy written beside it under an appended extension (<c>Q3.xlsx.locked</c>) followed or preceded by the document's
/// delete: encrypt-to-a-new-file is a rename done by hand. A document the same process then writes again under its own
/// name is taken back out: that is a save (Office and editors set the old file aside first) or a backup rotating last
/// night's copy, and encryption leaves nothing under the old name.
///
/// WHAT COUNTS AS A RANSOM NOTE. The same file name (.txt, .htm, .html, .hta, .rtf, .url) created in several of the
/// folders whose documents the process renamed or replaced.
///
/// WHAT COUNTS AS A NEW EXTENSION. An extension of letters and digits that no document type uses and that is not a
/// temporary or backup suffix (<c>.tmp</c>, <c>.bak</c>, <c>.old</c>, <c>.part</c>, <c>.crdownload</c>, an editor's
/// <c>~</c> or <c>___jb_old___</c>). It is known from a rename that names the new file (a replay, the folder watcher),
/// from the process opening <c>&lt;renamed document&gt;.&lt;extension&gt;</c> afterwards, or from a replacing copy. Whatever stands
/// between the document's name and that extension is part of the new name: several families put an id and a mail address there
/// (<c>report.docx.id[1E857D00].[help@example.com].phobos</c>). A side file kept beside a photo (<c>IMG_1.CR2.xmp</c>) that the
/// program then moves as well is taken back out: it is going along with the photo. Any other file renamed a second time stays
/// counted, because an encryptor may use a working extension first and its own one at the end.
///
/// HONEST LIMITS. A program that encrypts a document in place and keeps its name, opening it the ordinary way, renames
/// nothing and writes no copy: the file monitor does not report writes, so that is not seen. A live rename event does
/// not carry the new name, so an encryptor that renames after encrypting is only caught by its notes. Documents outside
/// user folders (other drives, shares) are not counted, and encryption of this PC's shares by another machine is done by
/// the System process, which is not scored.
///
/// MEMORY. State is kept only for processes that touched a user's document, wrote a note-like file into a user's folder
/// or were marked as having switched off recovery: at most <see cref="MaxProcesses"/> of them (the least recently active is dropped), each holding at most
/// <see cref="MaxEntries"/> documents, copies and deletes and <see cref="MaxNotes"/> note names, and nothing older than
/// the window survives a prune. Owner-thread only, like the engine.
///
/// Every call names the process by its pid and a <c>generation</c>: any number that tells this process from another
/// one that holds the same pid later (the engine passes its start time). A different number starts the count again.
/// </summary>
public sealed class FileBurstAnalyzer
{
    /// <summary>Processes tracked at once.</summary>
    public const int MaxProcesses = 1024;
    /// <summary>Documents, pending copies and pending deletes kept per process, each.</summary>
    public const int MaxEntries = 512;
    /// <summary>Note names kept per process.</summary>
    public const int MaxNotes = 32;
    /// <summary>How many documents must show the same new extension (or fewer when the burst itself is smaller).</summary>
    public const int MinNewExtension = 3;

    private readonly int _minFiles;
    private readonly TimeSpan _window;
    private readonly int _minNoteFolders;
    private readonly TimeSpan _recoveryWindow;
    private readonly Dictionary<int, Track> _tracks = new();

    /// <param name="minFiles">Documents renamed or replaced inside the window before anything is decided.</param>
    /// <param name="window">How close together they must be.</param>
    /// <param name="minNoteFolders">Folders the same note must appear in to count as ransom notes.</param>
    /// <param name="recoveryWindow">How long a mark that recovery was switched off is kept for the engine to join.</param>
    public FileBurstAnalyzer(int minFiles, TimeSpan window, int minNoteFolders, TimeSpan recoveryWindow)
    {
        _minFiles = Math.Clamp(minFiles, 2, MaxEntries);
        _window = window > TimeSpan.Zero ? window : TimeSpan.FromSeconds(60);
        _minNoteFolders = Math.Clamp(minNoteFolders, 2, 64);
        _recoveryWindow = recoveryWindow > TimeSpan.Zero ? recoveryWindow : TimeSpan.FromHours(1);
    }

    /// <summary>Processes with state, for tests and metrics.</summary>
    public int Tracked => _tracks.Count;

    /// <summary>
    /// A rename by <paramref name="pid"/>. <paramref name="newPath"/> is null when the monitor does not know the new
    /// name. Returns the finding the first time the burst crosses the line for this process, else null.
    /// </summary>
    public FileBurstFinding? OnRename(int pid, long generation, string? oldPath, string? newPath, DateTime at)
    {
        // A temporary file renamed onto a document it set aside a moment ago: a safe save, as a write under the old
        // name is (see OnCreate). Only a rename that names the new file can show it.
        if (!string.IsNullOrEmpty(newPath) && _tracks.TryGetValue(pid, out var own) && own.Generation == generation &&
            own.Touched.Contains(newPath))
            Untouch(own, newPath);
        if (!IsUserDocument(oldPath))
        {
            if (!_tracks.TryGetValue(pid, out var known) || known.Generation != generation || string.IsNullOrEmpty(oldPath) ||
                OriginalOf(oldPath) is not { } beside || !known.Touched.Contains(beside)) return null;
            if (IsPhotoSideFile(beside, oldPath)) known.NewExt.Remove(beside);
            // The document's second rename, with its new name known: that name is the one it ends up with.
            string final = NewExtension(beside, newPath);
            if (final.Length == 0 || !string.Equals(OriginalOf(newPath!), beside, StringComparison.OrdinalIgnoreCase)) return null;
            Evidence(known, beside, final, at, Path.GetFileName(beside) + " to " + Path.GetFileName(newPath!));
            return Check(known, at);
        }
        var t = TrackFor(pid, generation, at, create: true)!;
        // A text document rewritten and then renamed away was no note.
        if (t.Notes.TryGetValue(Path.GetFileName(oldPath!), out var left)) left.Remove(Path.GetDirectoryName(oldPath!) ?? "");
        Touch(t, oldPath!, at);
        string ext = NewExtension(oldPath!, newPath);
        if (ext.Length > 0) Evidence(t, oldPath!, ext, at, Path.GetFileName(oldPath!) + " to " + Path.GetFileName(newPath!));
        return Check(t, at);
    }

    /// <summary>
    /// A file opened or created by <paramref name="pid"/>; <paramref name="created"/> when the open made the file or
    /// replaced its content. Most opens on the machine come through here, so anything that is not a document under an
    /// appended extension, or a note from a process already tracked, returns at once without allocating.
    /// </summary>
    public FileBurstFinding? OnCreate(int pid, long generation, string? path, bool created, DateTime at)
    {
        if (string.IsNullOrEmpty(path)) return null;
        // The document is written again under its own name: it was set aside and saved (Office, an editor's safe save,
        // a backup rotating last night's copy to .bak), not encrypted, which leaves no file under the old name.
        if (created && _tracks.TryGetValue(pid, out var own) && own.Generation == generation && own.Touched.Contains(path))
        {
            Untouch(own, path);
            return null;
        }
        string ext = Path.GetExtension(path);
        if (IsNewExtension(ext))
        {
            if (OriginalOf(path) is not { } original) return null;
            string e = ext.ToLowerInvariant();
            string example = Path.GetFileName(original) + " to " + Path.GetFileName(path);
            var existing = TrackFor(pid, generation, at, create: false);
            // Renamed a moment ago and now opened under its new name: the rename's missing half.
            if (existing is not null && existing.Touched.Contains(original))
            {
                Evidence(existing, original, e, at, example);
                return Check(existing, at);
            }
            if (!created) return null;
            var t = existing ?? TrackFor(pid, generation, at, create: true)!;
            Purge(t, at);
            // A copy under a new extension: once the original goes, the document was replaced.
            if (t.Deleted.Remove(original))
            {
                Touch(t, original, at);
                Evidence(t, original, e, at, example);
                return Check(t, at);
            }
            if (t.Copies.Count < MaxEntries) t.Copies[original] = (at, e, example);
            return null;
        }
        // A note: only in a user's folder, where the documents are (it can come before the first document of its folder is
        // renamed). Program folders, AppData and Temp take notes of their own all day.
        if (created && NoteExtensions.Contains(ext) && IsUnderUserFolder(path) &&
            TrackFor(pid, generation, at, create: true) is { } tracked)
        {
            Note(tracked, path, at);
            return Check(tracked, at);
        }
        return null;
    }

    /// <summary>A file deleted by <paramref name="pid"/>.</summary>
    public FileBurstFinding? OnDelete(int pid, long generation, string? path, DateTime at)
    {
        if (!IsUserDocument(path)) return null;
        var t = TrackFor(pid, generation, at, create: true);
        if (t is null) return null;
        Purge(t, at);
        if (t.Copies.Remove(path!, out var copy))
        {
            Touch(t, path!, at);
            Evidence(t, path!, copy.Ext, at, copy.Example);
            return Check(t, at);
        }
        if (t.Deleted.Count < MaxEntries) t.Deleted[path!] = at;
        return null;
    }

    /// <summary>Records that <paramref name="pid"/>, or a program it started, switched off Windows recovery.</summary>
    public void MarkRecoveryInhibited(int pid, long generation, DateTime at, string by)
    {
        var t = TrackFor(pid, generation, at, create: true)!;
        t.RecoveryAt = at;
        t.RecoveryBy = by;
    }

    /// <summary>
    /// True when <paramref name="pid"/>, or a program it started, switched off Windows recovery no longer than the
    /// recovery window before <paramref name="at"/> (or after it: the order the two arrive in does not matter).
    /// </summary>
    public bool RecoveryInhibited(int pid, long generation, DateTime at, out string by, out TimeSpan apart)
    {
        by = "";
        apart = TimeSpan.Zero;
        if (!_tracks.TryGetValue(pid, out var t) || t.Generation != generation || t.RecoveryAt is not { } when) return false;
        apart = (at - when).Duration();
        if (apart > _recoveryWindow) return false;
        by = t.RecoveryBy;
        return true;
    }

    /// <summary>True once the burst of <paramref name="pid"/> has crossed the line (and was handed out).</summary>
    public bool Fired(int pid, long generation)
        => _tracks.TryGetValue(pid, out var t) && t.Generation == generation && t.Fired;

    /// <summary>The pid has a new process (or its process is gone for good): its state goes.</summary>
    public void Forget(int pid) => _tracks.Remove(pid);

    /// <summary>Drops processes with nothing inside the window and no recovery mark still in force.</summary>
    public void Prune(DateTime now)
    {
        List<int>? stale = null;
        foreach (var (pid, t) in _tracks)
        {
            bool recent = now - t.LastSeen <= _window + _window;
            bool marked = t.RecoveryAt is { } r && now - r <= _recoveryWindow;
            bool firedRecent = t.Fired && now - t.LastSeen <= _recoveryWindow;
            if (!recent && !marked && !firedRecent) (stale ??= new List<int>()).Add(pid);
        }
        if (stale is null) return;
        foreach (var pid in stale) _tracks.Remove(pid);
    }

    // ------------------------------------------------------------------ state

    private sealed class Track
    {
        public long Generation;
        public DateTime LastSeen;
        public bool Fired;
        public DateTime? RecoveryAt;
        public string RecoveryBy = "";
        /// <summary>Documents renamed or replaced, oldest first, with a set beside it for the distinct test.</summary>
        public readonly Queue<(DateTime At, string Path)> Order = new();
        public readonly HashSet<string> Touched = new(StringComparer.OrdinalIgnoreCase);
        /// <summary>For a touched document, the new extension it was seen under.</summary>
        public readonly Dictionary<string, (DateTime At, string Ext, string Example)> NewExt = new(StringComparer.OrdinalIgnoreCase);
        /// <summary>Copies under a new extension whose original has not been deleted yet, by the original's path.</summary>
        public readonly Dictionary<string, (DateTime At, string Ext, string Example)> Copies = new(StringComparer.OrdinalIgnoreCase);
        /// <summary>Documents deleted before a copy under a new extension appeared.</summary>
        public readonly Dictionary<string, DateTime> Deleted = new(StringComparer.OrdinalIgnoreCase);
        /// <summary>Note file name to the folders it was left in, each with when.</summary>
        public readonly Dictionary<string, Dictionary<string, DateTime>> Notes = new(StringComparer.OrdinalIgnoreCase);
    }

    private Track? TrackFor(int pid, long generation, DateTime at, bool create)
    {
        if (_tracks.TryGetValue(pid, out var t))
        {
            if (t.Generation != generation)
            {
                // Another process holds the pid now: nothing of the previous one carries over.
                _tracks.Remove(pid);
                t = null;
            }
        }
        if (t is null)
        {
            if (!create) return null;
            if (_tracks.Count >= MaxProcesses) EvictOne();
            t = new Track { Generation = generation, LastSeen = at };
            _tracks[pid] = t;
        }
        if (at > t.LastSeen) t.LastSeen = at;
        return t;
    }

    private void EvictOne()
    {
        int victim = 0;
        DateTime oldest = DateTime.MaxValue;
        foreach (var (pid, t) in _tracks)
            if (t.LastSeen < oldest) { oldest = t.LastSeen; victim = pid; }
        _tracks.Remove(victim);
    }

    private void Touch(Track t, string path, DateTime at)
    {
        Purge(t, at);
        if (!t.Touched.Add(path)) return;
        t.Order.Enqueue((at, path));
        while (t.Order.Count > MaxEntries) Drop(t, t.Order.Dequeue().Path);
    }

    private static void Drop(Track t, string path)
    {
        t.Touched.Remove(path);
        t.NewExt.Remove(path);
    }

    /// <summary>Takes a document out of the burst before its time is up (it was written again under its own name).</summary>
    private static void Untouch(Track t, string path)
    {
        Drop(t, path);
        int n = t.Order.Count;
        for (int i = 0; i < n; i++)
        {
            var item = t.Order.Dequeue();
            if (!string.Equals(item.Path, path, StringComparison.OrdinalIgnoreCase)) t.Order.Enqueue(item);
        }
    }

    private static void Evidence(Track t, string document, string ext, DateTime at, string example)
    {
        if (t.Touched.Contains(document)) t.NewExt[document] = (at, ext, example);
    }

    private void Note(Track t, string path, DateTime at)
    {
        Purge(t, at);
        string name = Path.GetFileName(path);
        string folder = Path.GetDirectoryName(path) ?? "";
        if (name.Length == 0 || folder.Length == 0) return;
        if (!t.Notes.TryGetValue(name, out var folders))
        {
            if (t.Notes.Count >= MaxNotes && !DropOldestSingle(t)) return;
            t.Notes[name] = folders = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        }
        if (folders.Count >= _minNoteFolders * 2 && !folders.ContainsKey(folder) && !DropOldestUntouched(t, folders)) return;
        folders[folder] = at;
    }

    /// <summary>Makes room for a note name: the oldest one seen in a single folder goes. A ransom note is in many.</summary>
    private static bool DropOldestSingle(Track t)
    {
        string? oldest = null;
        var when = DateTime.MaxValue;
        foreach (var (name, folders) in t.Notes)
        {
            if (folders.Count > 1) continue;
            var at = folders.Count == 0 ? DateTime.MinValue : folders.Values.First();
            if (oldest is null || at < when) { oldest = name; when = at; }
        }
        return oldest is not null && t.Notes.Remove(oldest);
    }

    /// <summary>
    /// Makes room for a folder: the oldest one in which no document was renamed goes. An encryptor walks the whole profile and
    /// leaves its note in the empty folders too, and those used to fill the list before it reached the pictures.
    /// </summary>
    private static bool DropOldestUntouched(Track t, Dictionary<string, DateTime> folders)
    {
        var touched = TouchedFolders(t);
        string? oldest = null;
        foreach (var (folder, at) in folders)
            if (!touched.Contains(folder) && (oldest is null || at < folders[oldest])) oldest = folder;
        return oldest is not null && folders.Remove(oldest);
    }

    private static HashSet<string> TouchedFolders(Track t)
        => new(t.Touched.Select(p => Path.GetDirectoryName(p) ?? ""), StringComparer.OrdinalIgnoreCase);

    /// <summary>Forgets everything older than the window before <paramref name="at"/>.</summary>
    private void Purge(Track t, DateTime at)
    {
        var cutoff = at - _window;
        while (t.Order.Count > 0 && t.Order.Peek().At < cutoff) Drop(t, t.Order.Dequeue().Path);
        RemoveOlder(t.Copies, c => c.At, cutoff);
        RemoveOlder(t.Deleted, d => d, cutoff);
        foreach (var folders in t.Notes.Values) RemoveOlder(folders, d => d, cutoff);
        List<string>? empty = null;
        foreach (var (name, folders) in t.Notes) if (folders.Count == 0) (empty ??= new()).Add(name);
        if (empty is not null) foreach (var n in empty) t.Notes.Remove(n);
    }

    private static void RemoveOlder<T>(Dictionary<string, T> map, Func<T, DateTime> when, DateTime cutoff)
    {
        if (map.Count == 0) return;
        List<string>? old = null;
        foreach (var (k, v) in map) if (when(v) < cutoff) (old ??= new()).Add(k);
        if (old is not null) foreach (var k in old) map.Remove(k);
    }

    private FileBurstFinding? Check(Track t, DateTime at)
    {
        if (t.Fired) return null;
        Purge(t, at);
        if (t.Touched.Count < _minFiles) return null;

        string ext = "", example = "";
        int extCount = 0;
        foreach (var group in t.NewExt.Values.GroupBy(v => v.Ext))
        {
            int n = group.Count();
            if (n <= extCount) continue;
            extCount = n;
            ext = group.Key;
            example = group.OrderBy(v => v.At).First().Example;
        }
        // A ransom note goes into the folders whose documents were encrypted. The same file in other folders (a backup
        // job's info file in each backup folder, a readme in each folder an installer writes) is not one.
        string note = "";
        int noteFolders = 0;
        if (t.Notes.Count > 0)
        {
            var touchedFolders = TouchedFolders(t);
            foreach (var (name, folders) in t.Notes)
            {
                int n = folders.Keys.Count(touchedFolders.Contains);
                if (n > noteFolders) { noteFolders = n; note = name; }
            }
        }

        bool newExtension = extCount >= Math.Min(MinNewExtension, _minFiles);
        bool notes = noteFolders >= _minNoteFolders;
        if (!newExtension && !notes) return null;

        t.Fired = true;
        var first = t.Order.Peek().At;
        return new FileBurstFinding
        {
            Documents = t.Touched.Count,
            Span = at - first,
            Extension = newExtension ? ext : "",
            NewExtensionCount = newExtension ? extCount : 0,
            Example = newExtension ? example : Path.GetFileName(t.Order.Peek().Path),
            NoteName = notes ? note : "",
            NoteFolders = notes ? noteFolders : 0,
        };
    }

    // ------------------------------------------------------------------ what is a document, an extension, a note

    private static readonly HashSet<string> DocumentExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        // office and text
        ".doc", ".docx", ".docm", ".dot", ".dotx", ".xls", ".xlsx", ".xlsm", ".xlsb", ".ppt", ".pptx", ".pptm", ".pps", ".ppsx",
        ".odt", ".ods", ".odp", ".odg", ".rtf", ".txt", ".csv", ".md", ".pdf", ".epub", ".vsd", ".vsdx", ".one", ".pub", ".mpp",
        // pictures and design
        ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".tif", ".tiff", ".heic", ".webp", ".raw", ".cr2", ".nef", ".arw", ".dng",
        ".psd", ".ai", ".svg", ".eps", ".indd", ".dwg", ".dxf", ".skp",
        // audio and video
        ".mp3", ".wav", ".flac", ".m4a", ".aac", ".ogg", ".wma", ".mp4", ".mov", ".avi", ".mkv", ".wmv", ".m4v",
        // archives, mail, databases, password safes
        ".zip", ".7z", ".rar", ".tar", ".gz", ".tgz", ".xz", ".bz2", ".zst", ".lz4", ".lzma", ".lz", ".br", ".z", ".pst", ".ost", ".eml", ".msg",
        ".sql", ".mdb", ".accdb", ".sqlite", ".db", ".dbf", ".qbw", ".qbb", ".kdbx",
    };

    /// <summary>What photo programs, cameras and photo exports keep beside a picture, under the picture's own name.</summary>
    private static readonly HashSet<string> SideFileExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".xmp", ".aae", ".thm", ".pp3", ".dop", ".nksc", ".json",
    };

    /// <summary>The pictures and videos such a side file belongs to.</summary>
    private static readonly HashSet<string> PhotoExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".tif", ".tiff", ".heic", ".webp", ".raw", ".cr2", ".nef", ".arw", ".dng", ".psd",
        ".mp4", ".mov", ".avi", ".mkv", ".m4v",
    };

    /// <summary>
    /// True for a side file of the picture <paramref name="original"/>. Only beside a picture: a Word file that becomes
    /// <c>report.docx.xmp</c> has no such side file, so an encryptor does not get out of the count by using that extension.
    /// </summary>
    private static bool IsPhotoSideFile(string original, string path)
        => SideFileExtensions.Contains(Path.GetExtension(path)) && PhotoExtensions.Contains(Path.GetExtension(original));

    /// <summary>Suffixes programs add for a moment or for a backup: a download in progress, a save in progress, an older version.</summary>
    private static readonly HashSet<string> TemporaryExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".tmp", ".temp", ".bak", ".backup", ".old", ".orig", ".part", ".partial", ".crdownload", ".download",
        ".opdownload", ".swp", ".swo", ".lnk", ".url",
    };

    /// <summary>Extensions a ransom note comes as.</summary>
    private static readonly HashSet<string> NoteExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".txt", ".htm", ".html", ".hta", ".rtf", ".url",
    };

    /// <summary>
    /// The user's document a path with a new extension was made from, or null: the path without that extension, or, when a name is
    /// longer than that, the part up to the first document extension in it (<c>budget.xlsx</c> in
    /// <c>budget.xlsx.id[9ECFA84E].[help@example.com].8base</c>).
    /// </summary>
    private static string? OriginalOf(string path)
    {
        int last = path.Length - Path.GetExtension(path).Length;
        if (IsUserDocument(path[..last])) return path[..last];
        int name = path.LastIndexOfAny(Separators) + 1;
        int dot = path.IndexOf('.', name);
        if (dot < 0 || dot >= last || !IsUnderUserFolder(path)) return null;
        for (; dot >= 0 && dot < last; dot = path.IndexOf('.', dot + 1))
            if (dot > name && DocumentExtensions.Contains(Path.GetExtension(path[..dot]))) return path[..dot];
        return null;
    }

    /// <summary>A document, picture, media, archive or database file under a user folder, outside AppData.</summary>
    public static bool IsUserDocument(string? path)
        => !string.IsNullOrEmpty(path) && DocumentExtensions.Contains(Path.GetExtension(path)) && IsUnderUserFolder(path);

    /// <summary>A path inside a user's folder (<c>\Users\&lt;name&gt;\...</c>), outside AppData.</summary>
    public static bool IsUnderUserFolder(string? path)
    {
        if (string.IsNullOrEmpty(path)) return false;
        int u = path.IndexOf(@"\users\", StringComparison.OrdinalIgnoreCase);
        if (u < 0) u = path.IndexOf("/users/", StringComparison.OrdinalIgnoreCase);
        if (u < 0) return false;
        int nameStart = u + 7;
        int nameEnd = path.IndexOfAny(Separators, nameStart);
        if (nameEnd <= nameStart) return false;   // C:\Users\file.txt is not inside anyone's folder
        string rest = path[(nameEnd + 1)..];
        return rest.Length > 0 && !rest.StartsWith(@"appdata\", StringComparison.OrdinalIgnoreCase) &&
               !rest.StartsWith("appdata/", StringComparison.OrdinalIgnoreCase);
    }

    private static readonly char[] Separators = { '\\', '/' };

    /// <summary>
    /// An extension a document was given that no document type has and that is not a temporary or backup suffix: one to
    /// sixteen letters and digits, not starting with tmp, temp or bak.
    /// </summary>
    public static bool IsNewExtension(string? ext)
    {
        if (string.IsNullOrEmpty(ext) || ext.Length < 2 || ext.Length > 17 || ext[0] != '.') return false;
        for (int i = 1; i < ext.Length; i++)
            if (!char.IsAsciiLetterOrDigit(ext[i])) return false;
        if (DocumentExtensions.Contains(ext) || TemporaryExtensions.Contains(ext)) return false;
        return !(ext.StartsWith(".tmp", StringComparison.OrdinalIgnoreCase) || ext.StartsWith(".temp", StringComparison.OrdinalIgnoreCase) ||
                 ext.StartsWith(".bak", StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>The new extension a rename gave a document (lower case), or "" when it kept its type or the new name is not known.</summary>
    public static string NewExtension(string oldPath, string? newPath)
    {
        if (string.IsNullOrEmpty(newPath)) return "";
        string before = Path.GetExtension(oldPath), after = Path.GetExtension(newPath);
        if (string.Equals(before, after, StringComparison.OrdinalIgnoreCase) || !IsNewExtension(after)) return "";
        return after.ToLowerInvariant();
    }
}
