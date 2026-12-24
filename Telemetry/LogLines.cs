namespace BruceEDR.Telemetry;

/// <summary>
/// The lines of a log as bytes, each with the offset after it, read piece by piece: a log of any size costs one line of memory. The audit
/// log used to be read whole into one array and one string at every start, which failed for good once the file had passed about 1 GB.
/// </summary>
internal sealed class LogLines
{
    /// <summary>A longer line is no record of ours (an event's own text is capped far below this).</summary>
    internal const int MaxLine = 64 * 1024 * 1024;

    private readonly Stream _stream;
    private byte[] _buffer = new byte[256 * 1024];
    private int _from, _to, _length;
    private long _left;
    private bool _ended;

    /// <param name="limit">Bytes to read at most: the length the file had when it was opened, so what is written meanwhile is not met half-way.</param>
    public LogLines(Stream stream, long limit = long.MaxValue)
    {
        _stream = stream;
        _left = limit;
    }

    /// <summary>The line without its line feed.</summary>
    public ReadOnlySpan<byte> Line => _buffer.AsSpan(_from, _length);

    /// <summary>Offset of the first byte after the line and its line feed.</summary>
    public long End { get; private set; }

    /// <summary>False for a last line that has no line feed.</summary>
    public bool Terminated { get; private set; }

    /// <summary>The line passed <see cref="MaxLine"/>; what follows comes as further pieces of it.</summary>
    public bool TooLong { get; private set; }

    private int _next;

    /// <summary>Moves to the next line. False at the end.</summary>
    public bool Next()
    {
        _from = _next;
        int searched = _from;
        while (true)
        {
            int feed = _buffer.AsSpan(searched, _to - searched).IndexOf((byte)'\n');
            if (feed >= 0) return Give(searched + feed - _from, terminated: true, tooLong: false);
            searched = _to;
            if (_ended) return _to > _from && Give(_to - _from, terminated: false, tooLong: false);
            if (_to == _buffer.Length)
            {
                if (_from > 0)
                {
                    Buffer.BlockCopy(_buffer, _from, _buffer, 0, _to - _from);
                    (_to, searched, _from) = (_to - _from, searched - _from, 0);
                }
                else if (_buffer.Length < MaxLine) Array.Resize(ref _buffer, Math.Min(MaxLine, _buffer.Length * 2));
                else return Give(_to - _from, terminated: false, tooLong: true);
            }
            int read = _left <= 0 ? 0 : _stream.Read(_buffer, _to, (int)Math.Min(_left, _buffer.Length - _to));
            if (read <= 0) _ended = true;
            _to += read;
            _left -= read;
        }
    }

    private bool Give(int length, bool terminated, bool tooLong)
    {
        (_length, Terminated, TooLong) = (length, terminated, tooLong);
        int taken = length + (terminated ? 1 : 0);
        _next = _from + taken;
        End += taken;
        return true;
    }
}
