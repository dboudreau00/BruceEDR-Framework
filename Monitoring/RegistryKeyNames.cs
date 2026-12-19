namespace BruceEDR.Monitoring;

/// <summary>
/// The names Windows gave the registry keys that are open or cached, by the handle of each key's control block
/// (what a registry event calls its <c>KeyHandle</c>). A value write names no key: it carries the key's handle and the
/// value's name. The key can only be told from what the session was told about that handle, which is two things: at
/// the start of a session the kernel lists the keys already open, and from then on it announces each key it creates.
///
/// TraceEvent keeps such a table itself, but only for log files: its real-time parser switches the table off (its own
/// source calls it too expensive and unbounded for a live session). A live <c>RegistryTraceData.KeyName</c> is therefore
/// empty for every value event, and a Run value written by a program was reduced to its bare value name and dropped.
///
/// The table is bounded with two generations. A new name goes into the current one; when that fills, it becomes the
/// previous one and the older previous one is dropped. A name read from the previous generation moves back into the
/// current one, so what is still being written to stays and what is not ages out. Losing a name costs coverage only:
/// the write is not placed, and it is not guessed.
///
/// A name longer than <see cref="MaxNameLength"/> is not kept (a process can create keys with paths as long as it likes, and every
/// watched key's path is far shorter), and the handle it was given forgets what it was called before.
///
/// Not thread safe: the one pump thread of the monitor owns it.
/// </summary>
internal sealed class RegistryKeyNames
{
    /// <summary>
    /// Names per generation. The system lists every key open when a session begins, tens of thousands on a busy machine, and a
    /// listing larger than the table would push the first names out before anything read them.
    /// </summary>
    internal const int DefaultGenerationSize = 65536;

    /// <summary>The longest name kept, in characters. The paths this monitor watches are a few hundred at most.</summary>
    internal const int MaxNameLength = 512;

    private readonly int _generation;
    private Dictionary<ulong, string> _current = new();
    private Dictionary<ulong, string> _previous = new();

    public RegistryKeyNames(int generationSize = DefaultGenerationSize)
    {
        if (generationSize <= 0) throw new ArgumentOutOfRangeException(nameof(generationSize), generationSize, "must be positive");
        _generation = generationSize;
    }

    /// <summary>Names held now, both generations.</summary>
    public int Count => _current.Count + _previous.Count;

    /// <summary>Remembers the name for the handle, replacing an earlier one. Nothing is kept without a handle or a name, or for a name too long to be a watched key.</summary>
    public void Learn(ulong handle, string? name)
    {
        if (handle == 0 || name is null || name.AsSpan().Trim().Trim('\0').IsEmpty) return;
        if (name.Length > MaxNameLength)
        {
            Forget(handle);   // it is called something else now, and nobody can say what
            return;
        }
        _previous.Remove(handle);
        if (!_current.ContainsKey(handle) && _current.Count >= _generation)
        {
            _previous = _current;
            _current = new Dictionary<ulong, string>();
        }
        _current[handle] = name;
    }

    /// <summary>The name last learned for the handle, when it is still held.</summary>
    public bool TryGet(ulong handle, out string name)
    {
        if (_current.TryGetValue(handle, out string? found)) { name = found; return true; }
        if (_previous.Remove(handle, out found))
        {
            Learn(handle, found);   // used: it moves to the current generation
            name = found;
            return true;
        }
        name = "";
        return false;
    }

    /// <summary>The key control block is gone: its handle may name another key from now on.</summary>
    public void Forget(ulong handle)
    {
        _current.Remove(handle);
        _previous.Remove(handle);
    }

    public void Clear()
    {
        _current.Clear();
        _previous.Clear();
    }
}
