namespace BruceEDR.Detection;

/// <summary>
/// Decides whether a file sits in a folder that belongs to the process touching it: an Electron or
/// WebView program keeps its cookies, logins and local state in <c>AppData\Roaming\&lt;its name&gt;</c>, and
/// only it reads them. The store rules cannot tell that from an infostealer reading someone else's
/// browser, so they ask here.
///
/// Two answers. <see cref="IsImageOwn"/>, used under both profiles, starts from the program's verified,
/// signed image and where it is installed. <see cref="IsOwn"/>, used only under the neutral profile, is by
/// name: a folder under AppData or ProgramData whose name is the program's own name (or the name of the
/// folder it is installed in). A program that reads a folder named after a different program, or a browser's store
/// (<see cref="BrowserStores"/>), is not exempt. A stealer named after the folder it reads is, but only for a folder that
/// belongs to none of those.
///
/// A third, weaker answer, <see cref="OwnProfileTree"/>, is for a browser nobody signed: it never makes the program the owner, it
/// limits what reading that one profile adds.
/// </summary>
public static class OwnStores
{
    // Folder names that say nothing about who owns them, and the ones a browser or Windows uses.
    private static readonly HashSet<string> Generic = new(StringComparer.Ordinal)
    {
        "users", "user", "appdata", "local", "locallow", "roaming", "programdata", "temp", "tmp", "windows", "microsoft", "google",
        "mozilla", "chrome", "chromium", "edge", "brave", "opera", "firefox", "default", "profile", "profiles", "network", "cache",
        "data", "userdata", "cookies", "storage", "program", "programs", "files", "application", "applications", "bin", "app",
        "system32", "syswow64", "public", "packages", "crashpad", "logs", "config", "settings",
        "discord", "discordptb", "discordcanary", "exodus", "thunderbird",
        "vivaldi", "yandex", "bravesoftware", "operasoftware",
    };

    private static readonly string[] Roots = { "appdata", "programdata" };

    // Folders many programs share: a program sitting directly in one owns nothing else that is there.
    private static readonly HashSet<string> SharedFolders = new(StringComparer.Ordinal)
    {
        "programfiles", "programfilesx86", "desktop", "downloads", "documents", "onedrive",
    };

    /// <summary>
    /// True when <paramref name="filePath"/> lies under an AppData or ProgramData folder named after this process, and that folder
    /// is not a browser's: a name proves nothing, and the genuine browsers are recognised by their signature (<see cref="IsImageOwn"/>).
    /// </summary>
    public static bool IsOwn(string? processName, string? imagePath, string? filePath)
        => IsNamedLike(processName, imagePath, filePath, browsersToo: false);

    private static bool IsNamedLike(string? processName, string? imagePath, string? filePath, bool browsersToo)
    {
        if (string.IsNullOrEmpty(filePath)) return false;
        var keys = OwnerKeys(processName, imagePath);
        if (keys.Count == 0) return false;

        var segments = filePath.Split(new[] { '\\', '/' }, StringSplitOptions.RemoveEmptyEntries);
        int root = -1;
        for (int i = 0; i < segments.Length; i++)
            if (Array.IndexOf(Roots, segments[i].ToLowerInvariant()) >= 0) { root = i; break; }
        if (root < 0) return false;

        if (!browsersToo)
        {
            // Asked below the root only, so a user who is called "discord" is not taken for the program.
            string below = "\\" + string.Join('\\', segments, root + 1, segments.Length - root - 1).ToLowerInvariant();
            foreach (string store in BrowserStores)
                if (below.Contains(store, StringComparison.Ordinal)) return false;
        }

        // The folder is named by what follows the root, past "Roaming" or "Local" (AppData\Roaming\Example Bot).
        // The last segment is the file; a program is not "owner" of a file only because it is named like it.
        for (int i = root + 1; i < segments.Length - 1; i++)
        {
            string key = Key(segments[i]);
            if (key.Length < 4 || Generic.Contains(key)) continue;
            if (keys.Contains(key)) return true;
        }
        return false;
    }

    /// <summary>The process's own name, and the folder it is installed in, normalised.</summary>
    private static HashSet<string> OwnerKeys(string? processName, string? imagePath)
    {
        var keys = new HashSet<string>(StringComparer.Ordinal);
        Add(Path.GetFileNameWithoutExtension(processName ?? ""));
        if (!string.IsNullOrEmpty(imagePath))
        {
            Add(Path.GetFileNameWithoutExtension(imagePath));
            // The install folder, unless it is a generic one such as "bin" or "Application".
            Add(Path.GetFileName(Path.GetDirectoryName(imagePath.TrimEnd('\\', '/')) ?? ""));
        }
        return keys;

        void Add(string name)
        {
            string key = Key(name);
            if (key.Length >= 4 && !Generic.Contains(key)) keys.Add(key);
        }
    }

    private const string Google = "Google LLC", Microsoft = "Microsoft Corporation", Mozilla = "Mozilla Corporation";

    /// <summary>
    /// Stores a browser or chat vendor's own programs keep, and the publisher whose signature alone may claim them. A
    /// program signed by anyone else, wherever it is installed, is never the owner of these.
    /// </summary>
    private static readonly (string Fragment, string Publisher)[] PinnedStores =
    {
        (@"\google\chrome\", Google),
        (@"\microsoft\edge\", Microsoft),
        (@"\mozilla\", Mozilla),
        (@"\thunderbird\", Mozilla),
        (@"\discord\", "Discord Inc."),
        (@"\discordptb\", "Discord Inc."),
        (@"\discordcanary\", "Discord Inc."),
        (@"\bravesoftware\", "Brave Software, Inc."),
        (@"\opera software\", "Opera Norway AS"),
        (@"\vivaldi\", "Vivaldi Technologies AS"),
        (@"\exodus\", "Exodus Movement, Inc."),
    };

    /// <summary>
    /// The stores no program owns by its name: the pinned ones, and the browsers that are not pinned. A folder inside a browser's
    /// store has a name of its own ("Brave-Browser", "Opera Stable", "Profile 1"), and a stealer can be called that. Of Mozilla's
    /// folder only Firefox's part: SeaMonkey keeps its own profile there and is not signed.
    /// </summary>
    private static readonly string[] BrowserStores = PinnedStores.Select(p => p.Fragment).Where(f => f != @"\mozilla\")
        .Concat(new[] { @"\mozilla\firefox\", @"\yandex\yandexbrowser\", @"\chromium\" }).ToArray();

    /// <summary>
    /// The browsers that install per user as well as for the machine, and the publisher whose valid signature makes a
    /// program of that name the browser wherever it sits. Installed where only administrators write, any of the browser
    /// names counts without this table.
    /// </summary>
    private static readonly Dictionary<string, string> BrowserVendors = new(StringComparer.OrdinalIgnoreCase)
    {
        ["chrome.exe"] = Google,
        ["msedge.exe"] = Microsoft,
        ["msedgewebview2.exe"] = Microsoft,
        ["firefox.exe"] = Mozilla,
        ["brave.exe"] = "Brave Software, Inc.",
        ["opera.exe"] = "Opera Norway AS",
        ["vivaldi.exe"] = "Vivaldi Technologies AS",
    };

    /// <summary>True when <paramref name="publisher"/>, the name a valid signature carries, is the vendor of the browser <paramref name="exeName"/>.</summary>
    public static bool IsBrowserVendor(string? exeName, string? publisher)
        => !string.IsNullOrEmpty(exeName) && BrowserVendors.TryGetValue(exeName, out var vendor) &&
           string.Equals(vendor, (publisher ?? "").Trim(), StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// True when <paramref name="filePath"/> is the own store of the program whose verified image is
    /// <paramref name="imagePath"/>. The caller has already checked that a valid Authenticode signature covers that image
    /// and passes the publisher it names. Used by both profiles, because it rests on the file that is running rather than
    /// on a name: Chrome's updater under Program Files\Google\Chrome reading Chrome's Local State, Steam's web helper under
    /// Steam reading AppData\Local\Steam, Discord under AppData\Local\Discord reading AppData\Roaming\discord.
    ///
    /// The image owns the store when the store is under the image's own install folder, under an AppData or ProgramData
    /// folder with the vendor and product folder names the image is installed under, under a folder named after the image
    /// file itself, or in the browser owner table for the image's file name. A store in <see cref="PinnedStores"/> is owned
    /// only by an image its vendor signed.
    ///
    /// What an attacker can still do: a program with any valid code-signing certificate, installed in a folder named like
    /// another program's data folder (AppData\Local\Slack\x.exe reading Slack's cookies), or inside that data folder, is not
    /// flagged by the store rules for that store. Chrome, Edge, Firefox, Thunderbird and Discord stores also need that
    /// vendor's signature. Code loaded into the genuine program (a DLL planted beside a per-user app) reads as the program.
    /// </summary>
    public static bool IsImageOwn(string? imagePath, string? publisher, string? filePath)
    {
        if (string.IsNullOrEmpty(imagePath) || string.IsNullOrEmpty(filePath) || !Path.IsPathFullyQualified(imagePath)) return false;
        string file = filePath.ToLowerInvariant();
        string store = BelowTheProfile(file);
        string trimmedPublisher = (publisher ?? "").Trim();
        foreach (var (fragment, pinned) in PinnedStores)
            if (store.Contains(fragment, StringComparison.Ordinal) && !string.Equals(trimmedPublisher, pinned, StringComparison.OrdinalIgnoreCase))
                return false;

        string exe = Path.GetFileName(imagePath);
        foreach (var (proc, fragment) in Core.IocDatabase.CredentialStoreOwners)
            if (string.Equals(exe, proc, StringComparison.OrdinalIgnoreCase) && store.Contains(fragment, StringComparison.Ordinal))
                return true;

        // Data kept beside the program (portable installs, Tor Browser's profile), unless the program sits loose in a folder
        // everyone shares, such as AppData\Local itself, Program Files or Temp.
        string dir = Path.GetDirectoryName(imagePath) ?? "";
        string folder = Key(Path.GetFileName(dir.TrimEnd('\\', '/')));
        if (folder.Length >= 4 && !Generic.Contains(folder) && !SharedFolders.Contains(folder)
            && file.StartsWith(dir.ToLowerInvariant().TrimEnd('\\') + "\\", StringComparison.Ordinal))
            return true;

        var mine = ProductKeys(imagePath);
        foreach (var key in ProductKeys(filePath))
            if (mine.Contains(key)) return true;

        return IsNamedLike(exe, imagePath, filePath, browsersToo: true);   // a pinned store has met its vendor's signature above
    }

    /// <summary>
    /// True when <see cref="IsImageOwn"/> would say yes if a valid signature of the right publisher turned up: only where the program is
    /// installed is judged. It excuses nothing. It says whether the answer is worth waiting for while the signature is still being read.
    /// </summary>
    public static bool WouldBeImageOwn(string? imagePath, string? filePath)
    {
        if (string.IsNullOrEmpty(filePath)) return false;
        string store = BelowTheProfile(filePath.ToLowerInvariant());
        return IsImageOwn(imagePath, PinnedStores.FirstOrDefault(p => store.Contains(p.Fragment, StringComparison.Ordinal)).Publisher, filePath);
    }

    /// <summary>Folders of the vendors that sign their browsers: a store there is never the own profile of a program without that signature.</summary>
    private static readonly string[] SignedVendorFolders = PinnedStores.Select(p => p.Fragment)
        .Concat(new[] { @"\google\", @"\microsoft\", @"\yandex\" }).ToArray();

    // What Chromium's own snapshot archives unpack to. They keep their profile in the same place as an installed Chromium.
    private static readonly HashSet<string> ChromiumArchiveFolders = new(StringComparer.OrdinalIgnoreCase) { "chrome-win", "chrome-win32", "chrome-win64" };

    // The parts of a profile a store rule reads, below the folder of one profile ("Default", "Profile 1").
    private static readonly string[] ProfileParts =
        { "login data", "cookies", "network", "local extension settings", "local storage", "web data" };

    private const string UserData = @"\user data\";

    /// <summary>
    /// The profile tree (lower case, with a separator at the end) that <paramref name="filePath"/> lies in, when that tree looks like the
    /// own profile of the program at <paramref name="imagePath"/>; else null. For a browser nobody signed, such as Chromium itself, no
    /// signature can say so. Two things about where the files are can:
    /// the program is in a folder of the product the profile is named after (<c>Chromium\Application\chrome.exe</c> or
    /// <c>D:\Tools\ungoogled-chromium_131\chrome.exe</c> for <c>Chromium\User Data</c>), or its command line names the folder
    /// (<c>--user-data-dir</c>) and the folder is below the program's own or in the user's Temp. Whoever starts a program writes its command
    /// line, so it may not point at a profile that was there before, wherever that is.
    ///
    /// This never makes a program the owner of a store. Anybody can put a file in a folder called Chromium, so it only limits what reading
    /// that one tree adds to the score (<see cref="DetectionEngine"/>): it still warns, and everything else the program does counts in
    /// full. A store of a vendor that signs its browser is never in such a tree.
    /// </summary>
    public static string? OwnProfileTree(string? imagePath, string? commandLine, string? filePath)
    {
        if (string.IsNullOrEmpty(imagePath) || string.IsNullOrEmpty(filePath) || !Path.IsPathFullyQualified(imagePath) ||
            !Path.IsPathFullyQualified(filePath) || Security.SafePaths.OpensAnotherFile(imagePath) || Security.SafePaths.OpensAnotherFile(filePath))
            return null;
        string file = filePath.Replace('/', '\\').ToLowerInvariant();
        if (file.Contains(@"\..\", StringComparison.Ordinal)) return null;
        string store = BelowTheProfile(file);
        if (SignedVendorFolders.Any(v => store.Contains(v, StringComparison.Ordinal))) return null;

        int at = file.IndexOf(UserData, StringComparison.Ordinal);
        if (at > 0 && file.IndexOf(UserData, at + 1, StringComparison.Ordinal) < 0 && InstalledInFolderOf(imagePath, Path.GetFileName(file[..at])))
            return file[..(at + UserData.Length)];

        string? given = ProfileFolderOn(commandLine, imagePath);
        return given is not null && file.StartsWith(given, StringComparison.Ordinal) && IsPartOfAProfile(file[given.Length..]) ? given : null;
    }

    /// <summary>True when a folder above the program carries the name of the product, "Chromium" in "ungoogled-chromium_131" too.</summary>
    private static bool InstalledInFolderOf(string imagePath, string product)
    {
        string key = Key(product);
        bool chromium = key == "chromium";
        if (!chromium && (key.Length < 4 || Generic.Contains(key) || SharedFolders.Contains(key))) return false;
        string folder = Path.GetDirectoryName(BelowTheProfile(imagePath.ToLowerInvariant())) ?? "";
        return folder.Split('\\', StringSplitOptions.RemoveEmptyEntries)
            .Any(f => Key(f).Contains(key, StringComparison.Ordinal) || (chromium && ChromiumArchiveFolders.Contains(f)));
    }

    /// <summary>
    /// The one folder <c>--user-data-dir</c> names, lower case with a separator at the end; null when it names none that can be used. Temp
    /// is where test tools make their profiles. A junction there does not help to reach a real one: the event of a read through it carries
    /// the real path (seen on Windows 11 with a junction in Temp to Chrome's User Data).
    /// </summary>
    private static string? ProfileFolderOn(string? commandLine, string imagePath)
    {
        const string name = "--user-data-dir=";
        string line = commandLine ?? "";
        int at = line.IndexOf(name, StringComparison.OrdinalIgnoreCase);
        // Given twice, one of them is what the browser uses and the other what the reader was meant to see.
        if (at < 0 || line.IndexOf(name, at + 1, StringComparison.OrdinalIgnoreCase) >= 0) return null;
        // "--user-data-dir=C:\a b", --user-data-dir="C:\a b" and --user-data-dir=C:\a.
        bool whole = at > 0 && line[at - 1] == '"';
        string rest = line[(at + name.Length)..];
        bool quoted = !whole && rest.StartsWith('"');
        if (quoted) rest = rest[1..];
        int end = whole || quoted ? rest.IndexOf('"') : rest.IndexOfAny(new[] { ' ', '\t' });
        string folder = (end < 0 ? rest : rest[..end]).Trim().Replace('/', '\\');
        if (folder.Length < 4 || folder[1] != ':' || folder[2] != '\\' || Security.SafePaths.OpensAnotherFile(folder.TrimEnd('\\'))) return null;
        try { folder = Security.SafePaths.SpelledFullPath(folder); } catch { return null; }
        folder = folder.TrimEnd('\\').ToLowerInvariant() + "\\";
        if (folder.Length < 4) return null;   // a whole drive
        return BelowTheProfile(folder).StartsWith(@"\appdata\local\temp\", StringComparison.Ordinal) || IsBelowOwnFolder(folder, imagePath) ? folder : null;
    }

    /// <summary>True for a folder below the one the program is in, unless that is a drive, a user's folder or one that everybody shares.</summary>
    private static bool IsBelowOwnFolder(string folder, string imagePath)
    {
        string own = (Path.GetDirectoryName(imagePath.Replace('/', '\\')) ?? "").TrimEnd('\\').ToLowerInvariant();
        string name = Key(Path.GetFileName(own));
        return own.Length > 3 && name.Length > 0 && !Generic.Contains(name) && !SharedFolders.Contains(name) &&
               !Path.GetFileName(Path.GetDirectoryName(own) ?? "").Equals("users", StringComparison.Ordinal) &&
               folder.StartsWith(own + "\\", StringComparison.Ordinal);
    }

    /// <summary>"Local State", or a part of one profile below its folder: a tree that holds other programs' folders has neither.</summary>
    private static bool IsPartOfAProfile(string below)
    {
        if (below.StartsWith("local state", StringComparison.Ordinal)) return !below.Contains('\\');
        int profile = below.IndexOf('\\');
        return profile > 0 && ProfileParts.Any(part => below.AsSpan(profile + 1).StartsWith(part, StringComparison.Ordinal));
    }

    /// <summary>
    /// The part of <paramref name="lowerPath"/> below the user's profile, with a separator in front; the whole path when it is in none. A
    /// user can be called "discord" or "vivaldi", and then every file of theirs looked like that program's store.
    /// </summary>
    private static string BelowTheProfile(string lowerPath)
    {
        string path = lowerPath.Replace('/', '\\');
        // The profile can be anywhere (a second drive, a server); its AppData folder says where it ends.
        int at = path.IndexOf(@"\appdata\", StringComparison.Ordinal);
        if (at >= 0) return path[at..];
        const string users = @"\users\";
        if (path.IndexOf(users, StringComparison.Ordinal) is not 2) return path;
        int name = path.IndexOf('\\', users.Length + 2);
        return name < 0 ? "" : path[name..];
    }

    /// <summary>
    /// The vendor and vendor-plus-product names of the folder a path sits in under Program Files, ProgramData or AppData
    /// (Local\Programs, Local, Roaming, LocalLow): "Google\Chrome\Application\chrome.exe" gives "googlechrome", and
    /// "Steam\htmlcache\Local State" gives "steam" and "steamhtmlcache". A single folder name that says nothing about who
    /// owns it ("Google", "Microsoft", "Programs") is left out; two together ("Google\Chrome") are specific.
    /// </summary>
    private static HashSet<string> ProductKeys(string path)
    {
        var keys = new HashSet<string>(StringComparer.Ordinal);
        var segments = path.Split(new[] { '\\', '/' }, StringSplitOptions.RemoveEmptyEntries);
        int start = -1;
        for (int i = 0; i < segments.Length && start < 0; i++)
        {
            string s = segments[i].ToLowerInvariant();
            if (s is "program files" or "program files (x86)" or "programdata") start = i + 1;
            else if (s == "appdata" && i + 1 < segments.Length &&
                     segments[i + 1].ToLowerInvariant() is "local" or "roaming" or "locallow")
            {
                start = i + 2;
                if (start < segments.Length && segments[start].Equals("programs", StringComparison.OrdinalIgnoreCase)) start++;
            }
        }
        int last = segments.Length - 1;   // the file itself names nothing
        if (start < 0 || start >= last) return keys;

        string first = Key(segments[start]);
        if (first.Length >= 4 && !Generic.Contains(first)) keys.Add(first);
        if (start + 1 < last)
        {
            string both = first + Key(segments[start + 1]);
            if (both.Length >= 4) keys.Add(both);
        }
        return keys;
    }

    /// <summary>Lower case letters and digits only, so "Example Bot", "example-bot" and "ExampleBot" are one name.</summary>
    internal static string Key(string name)
    {
        var sb = new System.Text.StringBuilder(name.Length);
        foreach (char c in name)
            if (char.IsLetterOrDigit(c)) sb.Append(char.ToLowerInvariant(c));
        return sb.ToString();
    }
}
