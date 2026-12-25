using BruceEDR.Core;
using BruceEDR.Native;
using BruceEDR.Security;

namespace BruceEDR.Monitoring;

/// <summary>
/// Windows keeps a short 8.3 name for many files (<c>USERDA~1\Default\LOGIND~1</c> is Chrome's Login Data), an open by it works, and the
/// event carries the path as the program wrote it. No rule knows those names, so a credential store opened that way scored nothing.
/// File events with such a name wait here for the long one. Asking for it reads the disk, so it is done on a thread of its own, never on
/// the one that reads events or the one that detects; what it brought is remembered for a few seconds, by folder. When the file or
/// folder is gone by then, the rules see the long names as far as they could be read and the short ones after that.
/// </summary>
/// <remarks>
/// There is room for so many lookups and no more, so a program can fill it with made-up names and open the real one then. Its share is
/// counted in names to look up, because a thousand files in one folder need one lookup. When all places are taken, by several programs
/// that each stay below their share, the program that holds the most gives up the name that has waited longest and that no other program
/// waits for, so that one that asks for its first gets a place; and the programs take turns, so it does not stand behind all the others
/// either. The log names the programs that had the places, never the one that found none. The engine hears only of a program that goes past
/// its own share (<see cref="FloodDetail"/>): holding the most at a busy moment proves nothing. A name that got none and fits a known store is put in without asking.
/// </remarks>
internal sealed class ShortNames : IDisposable
{
    /// <summary>Names that wait to be looked up, and events that wait for one of them.</summary>
    internal const int MaxWaiting = 512, MaxWaitingEvents = 1024;
    /// <summary>One program that opens thousands of short names must not take the places of the others.</summary>
    internal const int MaxLookupsPerProcess = 64;
    internal const int MaxWaitingPerProcess = 448;
    internal const int MaxKnown = 512;
    /// <summary>The detail of the one file event, without a path, that says a process asked for more lookups than its share.</summary>
    internal const string FloodDetail = "short-name-flood";
    private const long KnownForMs = 10_000, FailedForMs = 2_000, UsableForMs = 300_000, SaidEveryMs = 60_000;
    private const int MaxNamed = 256;

    /// <summary>A path that is being asked about, the process whose share it counts in, and the events that wait for the answer.</summary>
    private sealed class Lookup(string path, int pid)
    {
        public string Path => path;
        public int Pid => pid;
        public readonly List<Signal> Waiting = new();
    }

    /// <summary>What one process has here: its names and events, the one being looked up included, and the names whose turn is to come.</summary>
    private sealed class Share
    {
        public int Lookups, Events;
        public readonly LinkedList<Lookup> Names = new();
        public bool HasTurn;
    }

    private readonly Action<Signal> _emit;
    private readonly Logger _log;
    private readonly Func<string, string?> _longName;
    private readonly Func<int, string?> _programOf;
    private readonly Func<long> _now;
    private readonly int _selfPid;
    private readonly object _gate = new();
    private readonly Queue<int> _turns = new();    // the processes with a name to look up, each once, in the order their turn comes
    private readonly Dictionary<string, Lookup> _asked = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<int, Share> _shares = new();
    private readonly Dictionary<string, (string Long, bool Found, long At)> _known = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<int, long> _missed = new();    // by the process that had the places: events handed on under the short name since the last warning
    private readonly Dictionary<int, long> _told = new();      // when the engine heard of a process that went past its share
    private Thread? _worker;
    private bool _disposed;
    private int _waiting;
    private long _missedOthers;
    private long? _said;

    /// <param name="emit">Where the signals go, with the long name where there is one.</param>
    /// <param name="log">Diagnostics.</param>
    /// <param name="longName">The long form of a path, or null when there is none. Null asks Windows; a test stands in for it.</param>
    /// <param name="selfPid">The agent. Its own opens are never looked up: a lookup opens folders, which would bring the next one.</param>
    /// <param name="programOf">The program file of a pid, for the warning. Null asks Windows.</param>
    /// <param name="now">Milliseconds that only go up. Null is the system's.</param>
    public ShortNames(Action<Signal> emit, Logger log, Func<string, string?>? longName = null, int? selfPid = null,
                      Func<int, string?>? programOf = null, Func<long>? now = null)
    {
        _emit = emit;
        _log = log;
        _longName = longName ?? AskWindows;
        _selfPid = selfPid ?? Environment.ProcessId;
        _programOf = programOf ?? (static pid => Response.ContainmentGuard.RunningImage(pid)?.ImagePath);
        _now = now ?? (static () => Environment.TickCount64);
    }

    /// <summary>
    /// Takes a file event whose path has a short name in it and hands it on with the long one, now or in a moment. False for every other
    /// event, and when too many wait: then the caller hands it on as it is. Costs a look for a tilde for an ordinary path.
    /// </summary>
    public bool Take(Signal s)
    {
        string path = s.FilePath ?? "";
        if (path.IndexOf('~') < 0 || s.Pid <= 4 || s.Pid == _selfPid || s.Detail == "dir") return false;
        // A drive of this PC. A lookup on another computer could hang, and would sign this service in to it.
        if (path.Length < 4 || path[1] != ':' || path[2] != '\\') return false;
        int end = LastShortName(path, path.Length);
        if (end < 0) return false;

        string name = path[..end];
        string? file = null;
        bool flood = false;
        Lookup? pushedOut = null;
        lock (_gate)
        {
            if (_disposed) return false;
            long now = _now();
            if (_known.TryGetValue(name, out var hit) && now - hit.At < (hit.Found ? UsableForMs : FailedForMs))
            {
                file = hit.Long + path[end..];
                // An answer that has got old is still used while a new one is fetched: a busy folder does not have to wait again.
                if (now - hit.At >= KnownForMs && !_asked.ContainsKey(name) && _asked.Count < MaxWaiting &&
                    (_shares.GetValueOrDefault(s.Pid)?.Lookups ?? 0) < MaxLookupsPerProcess)
                    Ask(name, s.Pid);
            }
            else
            {
                var share = ShareOf(s.Pid);
                Lookup? lookup = _asked.GetValueOrDefault(name);
                bool asked = lookup is not null;
                bool own = share.Events < MaxWaitingPerProcess && (asked || share.Lookups < MaxLookupsPerProcess);
                bool full = _waiting >= MaxWaitingEvents || (!asked && _asked.Count >= MaxWaiting);
                int holder = s.Pid;
                if (own && full) (holder, pushedOut) = PushOut(s.Pid, events: _waiting >= MaxWaitingEvents, keep: lookup);
                if (own && (!full || pushedOut is not null))
                {
                    lookup ??= Ask(name, s.Pid);
                    lookup.Waiting.Add(s);
                    _waiting++;
                    share.Events++;
                    if (pushedOut is not null) Miss(holder, pushedOut.Waiting.Count);
                    file = "";   // it waits
                }
                else
                {
                    Miss(holder, 1);
                    // Many files in one folder are ordinary. Another name, from a program that has used up its own share, is what hiding one
                    // among made-up ones looks like. When other programs filled the queue, this one has done nothing.
                    flood = !own && !asked && TellNow(s.Pid, now);
                    file = StoreName(path);
                }
                DropIfEmpty(s.Pid, share);
            }
        }
        if (flood) _emit(new Signal { Kind = SignalKind.FileCreate, Pid = s.Pid, Detail = FloodDetail, TimestampUtc = s.TimestampUtc });
        if (pushedOut is not null)
            foreach (var other in pushedOut.Waiting) _emit(StoreName(other.FilePath!) is { } known ? other with { FilePath = known } : other);
        if (file is null) return false;
        if (file.Length > 0) _emit(s with { FilePath = file });
        return true;
    }

    private Share ShareOf(int pid)
    {
        if (!_shares.TryGetValue(pid, out var share)) _shares[pid] = share = new Share();
        return share;
    }

    private void DropIfEmpty(int pid, Share share)
    {
        if (share is { Lookups: <= 0, Events: <= 0, HasTurn: false }) _shares.Remove(pid);
    }

    private void Miss(int pid, int events)
    {
        if (events <= 0) return;
        if (_missed.Count < MaxNamed || _missed.ContainsKey(pid)) _missed[pid] = _missed.GetValueOrDefault(pid) + events;
        else _missedOthers += events;
    }

    /// <summary>Queues a lookup in the share of <paramref name="pid"/>. The caller has seen that there is room. Under the gate.</summary>
    private Lookup Ask(string name, int pid)
    {
        var share = ShareOf(pid);
        var lookup = new Lookup(name, pid);
        share.Lookups++;
        share.Names.AddLast(lookup);
        if (!share.HasTurn) { share.HasTurn = true; _turns.Enqueue(pid); }
        _asked[name] = lookup;
        if (_worker is null) (_worker = new Thread(Work) { IsBackground = true, Name = "BruceEDR-ShortNames" }).Start();
        else Monitor.Pulse(_gate);
        return lookup;
    }

    /// <summary>
    /// All places are taken: the process that holds the most gives up the name that has waited longest, when it holds more than
    /// <paramref name="pid"/> will have then. Returns that process, and the name with the events that waited for it, or null when nobody has
    /// more. One pass over the names that wait, at most as many as there are places, and only while everything is full. Under the gate.
    /// </summary>
    private (int Holder, Lookup? Given) PushOut(int pid, bool events, Lookup? keep)
    {
        int holder = pid, most = 0, giver = pid, gives = 0;
        Lookup? given = null;
        foreach (var (other, share) in _shares)
        {
            int has = events ? share.Events : share.Names.Count;
            if (other == pid || has <= gives) continue;
            if (has > most) (holder, most) = (other, has);
            // Another program's event may wait for a name of this one: it keeps its place, or one program could give up the other's.
            // A name with no events frees no place for an event, and the one this event is for (keep) stays.
            var spare = share.Names.FirstOrDefault(n => n != keep && (!events || n.Waiting.Count > 0) && n.Waiting.TrueForAll(s => s.Pid == other));
            if (spare is not null) (giver, gives, given) = (other, has, spare);
        }
        var mine = ShareOf(pid);
        // Someone filled the places, whoever it was: with nobody left to push out, it is still not the one that asks.
        if (given is null || gives <= (events ? mine.Events : mine.Names.Count) + 1) return (holder, null);
        var full = _shares[giver];
        full.Names.Remove(given);
        full.Lookups--;
        _asked.Remove(given.Path);
        _waiting -= given.Waiting.Count;
        full.Events -= given.Waiting.Count;
        DropIfEmpty(giver, full);
        return (giver, given);
    }

    /// <summary>The next name to look up: one of each process in turn. Null when none waits. Under the gate.</summary>
    private Lookup? Next()
    {
        while (_turns.TryDequeue(out int pid))
        {
            if (!_shares.TryGetValue(pid, out var share)) continue;
            Lookup? next = share.Names.First?.Value;
            if (next is not null) share.Names.RemoveFirst();
            share.HasTurn = share.Names.Count > 0;
            if (share.HasTurn) _turns.Enqueue(pid);
            if (next is not null) return next;
            DropIfEmpty(pid, share);
        }
        return null;
    }

    /// <summary>The engine counts it once for a process; a pid is told again after a minute, because it can be another process by then.</summary>
    private bool TellNow(int pid, long now)
    {
        if (_told.TryGetValue(pid, out long before) && now - before < SaidEveryMs) return false;
        if (_told.Count >= MaxNamed) _told.Clear();
        _told[pid] = now;
        return true;
    }

    private void Work()
    {
        while (true)
        {
            Lookup? next;
            List<KeyValuePair<int, long>>? missed = null;
            long others = 0;
            lock (_gate)
            {
                while ((next = Next()) is null && !_disposed) Monitor.Wait(_gate);
                if (next is null || _disposed) return;
                if (_missed.Count > 0 && (_said is not { } said || _now() - said >= SaidEveryMs))
                {
                    missed = _missed.OrderByDescending(m => m.Value).ToList();
                    others = _missedOthers;
                    _said = _now();
                    _missed.Clear();
                    _missedOthers = 0;
                }
            }
            if (missed is not null)
                try { Warn(missed, others); }
                catch (Exception ex) { _log.Error("short file name", ex); }

            string found = next.Path;
            bool whole = false;
            try { (found, whole) = Lengthen(next.Path); }
            catch (Exception ex) { _log.Error("short file name", ex); }
            lock (_gate)
            {
                if (_disposed) return;
                Remember(next.Path, found, whole);
                _asked.Remove(next.Path);
                _waiting -= next.Waiting.Count;
                Give(next.Pid, lookups: 1, events: 0);
                foreach (var s in next.Waiting) Give(s.Pid, lookups: 0, events: 1);
            }
            // Nobody adds to the list any more: it is out of the table.
            foreach (var s in next.Waiting)
                try { _emit(s with { FilePath = found + s.FilePath![next.Path.Length..] }); }
                catch (Exception ex) { _log.Error("short file name", ex); }
        }
    }

    private void Give(int pid, int lookups, int events)
    {
        var share = ShareOf(pid);
        share.Lookups -= lookups;
        share.Events -= events;
        DropIfEmpty(pid, share);
    }

    private void Remember(string name, string found, bool whole)
    {
        long now = _now();
        if (_known.Count >= MaxKnown && !_known.ContainsKey(name))
        {
            // Made-up names go first, so they cannot push out the folders that are in use.
            foreach (var old in _known.Where(k => !k.Value.Found || now - k.Value.At >= KnownForMs).Select(k => k.Key).ToList()) _known.Remove(old);
            if (_known.Count >= MaxKnown) _known.Clear();
        }
        _known[name] = (found, whole, now);
    }

    private void Warn(List<KeyValuePair<int, long>> missed, long others)
    {
        long all = missed.Sum(m => m.Value) + others;
        var who = missed.Take(3).Select(m =>
        {
            string? program = null;
            try { program = _programOf(m.Key); } catch { }
            return $"{(string.IsNullOrEmpty(program) ? "a program that has ended or cannot be read" : program)} (pid {m.Key}): {m.Value}";
        });
        _log.Warn($"{all} file event(s) with a short (8.3) name came faster than the long names could be looked up: the rules saw them under " +
                  $"the short name, which they do not know. The places were taken by {string.Join("; ", who)}");
    }

    private (string Path, bool Whole) Lengthen(string path)
    {
        for (int at = path.Length; at > 0; at = LastShortName(path, path.LastIndexOf('\\', at - 1)))
            if (_longName(path[..at]) is { Length: > 0 } found) return (found + path[at..], at == path.Length);   // not there: its folder still can be
        return (path, false);
    }

    // The long names of the stores the rules watch, by what Windows makes of them: six letters, and three of an extension.
    private static readonly Dictionary<string, string> StoreNames = new(StringComparer.OrdinalIgnoreCase)
    {
        ["USERDA"] = "User Data", ["LOGIND"] = "Login Data", ["LOCALE"] = "Local Extension Settings", ["LOGINS.JSO"] = "logins.json",
        ["COOKIE.SQL"] = "cookies.sqlite", ["FORMHI.SQL"] = "formhistory.sqlite", ["SIGNON.SQL"] = "signons.sqlite",
        // PTB, Canary and the development build have the same short name. The rules treat them alike.
        ["DISCOR"] = "discordcanary", ["STARTM"] = "Start Menu", ["TELEGR"] = "Telegram Desktop",
        ["OPERAG"] = "Opera GX Stable",
        ["COMLIB.JAX"] = "com.liberty.jaxx", ["KEYSTO.JSO"] = "keystore.json", ["CREDEN.JSO"] = "credentials.json",
    };

    // Browser wallets, each in a folder named by the id of its extension.
    private static readonly string[] WalletExtensions =
        { "nkbihfbeogaeaoehlefnkodbefgpgknn", "ejbalbakoplchlghecdalmeeeajnimhm", "fhbohimaelbohpjbbldcngcnapndodjp" };

    private static readonly string[] StoreFolders =
    {
        @"\user data\", @"\firefox\profiles\", @"\thunderbird\profiles\", @"\local storage\leveldb\", @"\start menu\programs\startup\",
        @"\telegram desktop\tdata", @"\opera software\opera ", @"\com.liberty.jaxx\"
    };

    /// <summary>
    /// When four files of a folder already share the first six letters, Windows keeps two letters and four hexadecimal digits of a hash:
    /// Login Data becomes <c>LO1A2B~1</c>. Two letters say little, so such a name counts only at the exact place of the store:
    /// <paramref name="names"/> up to <paramref name="at"/> have been filled in already.
    /// </summary>
    private static string? HashedStore(string[] names, int at, string stem)
    {
        int dot = stem.IndexOf('.');
        string name = dot < 0 ? stem : stem[..dot], extension = dot < 0 ? "" : stem[(dot + 1)..].ToUpperInvariant();
        if (name.Length != 6 || !name.Skip(2).All(char.IsAsciiHexDigit)) return null;
        string start = name[..2].ToUpperInvariant();
        bool last = at == names.Length - 1;
        bool Above(int up, string folder) => at >= up && names[at - up].Equals(folder, StringComparison.OrdinalIgnoreCase);

        if (Above(1, "User Data")) return last && start == "LO" && extension.Length == 0 ? "Local State" : null;
        if (Above(2, "User Data") && start == "LO" && extension.Length == 0)
            return last ? "Login Data" : names[at + 1].Equals("leveldb", StringComparison.OrdinalIgnoreCase) ? "Local Storage" : "Local Extension Settings";
        if (Above(2, "Profiles") && last)
            return (start, extension) switch
            {
                ("LO", "JSO") => "logins.json", ("CO", "SQL") => "cookies.sqlite", ("FO", "SQL") => "formhistory.sqlite", ("SI", "SQL") => "signons.sqlite",
                _ => null
            };
        // AppData\Local\<vendor>\<product>\User Data, or without a vendor.
        bool holdsProfile = names.Length - at > 2 || (!last && names[at + 1].StartsWith("LO", StringComparison.OrdinalIgnoreCase));
        return holdsProfile && start == "US" && extension.Length == 0 && (Above(2, "Local") || Above(3, "Local")) ? "User Data" : null;
    }

    /// <summary>
    /// The path of a watched store that <paramref name="path"/> fits, name by name and folder by folder, or null. A guess, made only when
    /// the name cannot be looked up any more: whoever filled the queue must not have hidden just this one.
    /// </summary>
    internal static string? StoreName(string path)
    {
        var names = path.Split('\\');
        bool changed = false;
        for (int i = 1; i < names.Length; i++)
        {
            int stream = names[i].IndexOf(':');
            string name = stream < 0 ? names[i] : names[i][..stream];
            if (!IsShort(name)) continue;
            int dot = name.IndexOf('.');
            string stem = name[..name.IndexOf('~')] + (dot < 0 ? "" : name[dot..]);
            string? store = stem.Equals("LOCALS", StringComparison.OrdinalIgnoreCase) ? (i == names.Length - 1 ? "Local State" : "Local Storage")
                : stem.Equals("OPERAS", StringComparison.OrdinalIgnoreCase)   // Opera Software\Opera Stable
                    ? (names[i - 1].Equals("Opera Software", StringComparison.OrdinalIgnoreCase) ? "Opera Stable" : "Opera Software")
                : StoreNames.GetValueOrDefault(stem) ?? HashedStore(names, i, stem) ??
                  (names[i - 1].Equals("Local Extension Settings", StringComparison.OrdinalIgnoreCase)
                      ? WalletExtensions.FirstOrDefault(id => stem.Length == 6 && id.StartsWith(stem, StringComparison.OrdinalIgnoreCase)) : null);
            if (store is null) continue;
            names[i] = store + names[i][name.Length..];
            changed = true;
        }
        if (!changed) return null;
        string whole = string.Join('\\', names);
        bool Has(string part) => whole.Contains(part, StringComparison.OrdinalIgnoreCase);
        // Two files say enough by themselves: a wallet's key store and a file of credentials, whatever program keeps them.
        string leaf = names[^1];
        bool named = leaf.StartsWith("keystore.json", StringComparison.Ordinal) || leaf.StartsWith("credentials.json", StringComparison.Ordinal);
        return (Has(@"\appdata\") || Has(@"\programdata\")) && (named || StoreFolders.Any(Has)) ? whole : null;
    }

    /// <summary>Where the last short name in the first <paramref name="limit"/> characters ends, or -1 when there is none.</summary>
    internal static int LastShortName(string path, int limit)
    {
        while (limit > 3)
        {
            int start = path.LastIndexOf('\\', limit - 1) + 1;
            var name = path.AsSpan(start, limit - start);
            int stream = name.IndexOf(':');   // LOGIND~1::$DATA is the same file
            if (stream >= 0) name = name[..stream];
            if (start > 0 && IsShort(name)) return start + name.Length;
            limit = start - 1;
        }
        return -1;
    }

    /// <summary>
    /// The shape Windows gives a short name: up to eight characters that end in a tilde and a number, and an extension of up to three. Not
    /// <c>Package~31bf3856ad364e35~amd64~~10.0.cat</c>, a long name: asking for those kept the idle agent busy once.
    /// </summary>
    internal static bool IsShort(ReadOnlySpan<char> name)
    {
        int dot = name.IndexOf('.');
        var stem = dot < 0 ? name : name[..dot];
        var extension = dot < 0 ? default : name[(dot + 1)..];
        int tilde = stem.IndexOf('~');
        return tilde is >= 1 and <= 6 && stem.Length <= 8 && stem.Length > tilde + 1 && extension.Length <= 3 && extension.IndexOf('.') < 0 &&
               stem[(tilde + 1)..].IndexOfAnyExceptInRange('0', '9') < 0;
    }

    private static string? AskWindows(string path)
        => BoundedRead.IsLocal(path) && BoundedRead.Try("long name|" + path, () => LongName(path), out string? found) ? found : null;

    internal static string? LongName(string path)
    {
        var buffer = new char[1024];
        uint length = NativeMethods.GetLongPathNameW(path, buffer, (uint)buffer.Length);
        if (length > buffer.Length)
        {
            buffer = new char[length];
            length = NativeMethods.GetLongPathNameW(path, buffer, (uint)buffer.Length);
        }
        return length > 0 && length <= buffer.Length ? new string(buffer, 0, (int)length) : null;
    }

    public void Dispose()
    {
        lock (_gate)
        {
            _disposed = true;
            _turns.Clear();
            _shares.Clear();
            _asked.Clear();
            Monitor.PulseAll(_gate);
        }
    }
}
