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
/// counted in names to look up, because a thousand files in one folder need one lookup. A program that goes past its share is named in the
/// log and to the engine (<see cref="FloodDetail"/>), and a name that fits a known store is put in without asking.
/// </remarks>
internal sealed class ShortNames : IDisposable
{
    internal const int MaxWaiting = 512;
    /// <summary>One program that opens thousands of short names must not take the places of the others.</summary>
    internal const int MaxLookupsPerProcess = 64;
    internal const int MaxWaitingPerProcess = 448;
    internal const int MaxKnown = 512;
    /// <summary>The detail of the one file event, without a path, that says a process asked for more lookups than its share.</summary>
    internal const string FloodDetail = "short-name-flood";
    private const long KnownForMs = 10_000, FailedForMs = 2_000, UsableForMs = 300_000, SaidEveryMs = 60_000;
    private const int MaxNamed = 256;

    /// <summary>A path that is being asked about, the process whose share it counts in, and the events that wait for the answer.</summary>
    private sealed record Lookup(string Path, int Pid)
    {
        public readonly List<Signal> Waiting = new();
    }

    private readonly Action<Signal> _emit;
    private readonly Logger _log;
    private readonly Func<string, string?> _longName;
    private readonly Func<int, string?> _programOf;
    private readonly Func<long> _now;
    private readonly int _selfPid;
    private readonly object _gate = new();
    private readonly Queue<Lookup> _queue = new();
    private readonly Dictionary<string, Lookup> _asked = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<int, (int Lookups, int Events)> _shares = new();
    private readonly Dictionary<string, (string Long, bool Found, long At)> _known = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<int, long> _missed = new();    // by process: events handed on under the short name since the last warning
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
        lock (_gate)
        {
            if (_disposed) return false;
            long now = _now();
            if (_known.TryGetValue(name, out var hit) && now - hit.At < (hit.Found ? UsableForMs : FailedForMs))
            {
                file = hit.Long + path[end..];
                // An answer that has got old is still used while a new one is fetched: a busy folder does not have to wait again.
                if (now - hit.At >= KnownForMs && !_asked.ContainsKey(name)) Ask(name, s.Pid);
            }
            else
            {
                var share = _shares.GetValueOrDefault(s.Pid);
                Lookup? lookup = _asked.GetValueOrDefault(name);
                bool asked = lookup is not null;
                bool room = share.Events < MaxWaitingPerProcess && _waiting < MaxWaiting;
                if (room && lookup is null) lookup = Ask(name, s.Pid);
                if (room && lookup is not null)
                {
                    lookup.Waiting.Add(s);
                    _waiting++;
                    share = _shares.GetValueOrDefault(s.Pid);
                    _shares[s.Pid] = share with { Events = share.Events + 1 };
                    return true;
                }
                if (_missed.Count < MaxNamed || _missed.ContainsKey(s.Pid)) _missed[s.Pid] = _missed.GetValueOrDefault(s.Pid) + 1;
                else _missedOthers++;
                // Many files in one folder are ordinary. Another name, from a program that has used up its own share, is what hiding one
                // among made-up ones looks like. When other programs filled the queue, this one has done nothing.
                flood = !asked && (share.Lookups >= MaxLookupsPerProcess || share.Events >= MaxWaitingPerProcess) && TellNow(s.Pid, now);
                file = StoreName(path);
            }
        }
        if (flood) _emit(new Signal { Kind = SignalKind.FileCreate, Pid = s.Pid, Detail = FloodDetail, TimestampUtc = s.TimestampUtc });
        if (file is null) return false;
        _emit(s with { FilePath = file });
        return true;
    }

    /// <summary>Queues a lookup in the share of <paramref name="pid"/>; null when there is no room. Under the gate.</summary>
    private Lookup? Ask(string name, int pid)
    {
        var share = _shares.GetValueOrDefault(pid);
        if (share.Lookups >= MaxLookupsPerProcess || _asked.Count >= MaxWaiting) return null;
        var lookup = new Lookup(name, pid);
        _shares[pid] = share with { Lookups = share.Lookups + 1 };
        _asked[name] = lookup;
        _queue.Enqueue(lookup);
        if (_worker is null) (_worker = new Thread(Work) { IsBackground = true, Name = "BruceEDR-ShortNames" }).Start();
        else Monitor.Pulse(_gate);
        return lookup;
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
            Lookup next;
            List<KeyValuePair<int, long>>? missed = null;
            long others = 0;
            lock (_gate)
            {
                while (_queue.Count == 0 && !_disposed) Monitor.Wait(_gate);
                if (_disposed) return;
                next = _queue.Dequeue();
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
        var share = _shares.GetValueOrDefault(pid);
        share = (share.Lookups - lookups, share.Events - events);
        if (share is { Lookups: <= 0, Events: <= 0 }) _shares.Remove(pid); else _shares[pid] = share;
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
                  $"the short name, which they do not know. Most came from {string.Join("; ", who)}");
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
        ["DISCOR"] = "discordcanary", ["STARTM"] = "Start Menu",
    };

    private static readonly string[] StoreFolders =
    {
        @"\user data\", @"\firefox\profiles\", @"\thunderbird\profiles\", @"\local storage\leveldb\", @"\start menu\programs\startup\"
    };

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
                : StoreNames.GetValueOrDefault(stem);
            if (store is null) continue;
            names[i] = store + names[i][name.Length..];
            changed = true;
        }
        if (!changed) return null;
        string whole = string.Join('\\', names);
        bool Has(string part) => whole.Contains(part, StringComparison.OrdinalIgnoreCase);
        return (Has(@"\appdata\") || Has(@"\programdata\")) && StoreFolders.Any(Has) ? whole : null;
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
            _queue.Clear();
            _asked.Clear();
            Monitor.PulseAll(_gate);
        }
    }
}
