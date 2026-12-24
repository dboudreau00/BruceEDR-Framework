namespace BruceEDR.Gui.ViewModels;

// Plain C#, no WPF types (see the note at the top of ServiceWatch.cs).

/// <summary>
/// Says when a map is shown another run. What a map has focused, folded and selected are node numbers that start at 1 in every run,
/// so kept across a change of run they put one program's name over another program's files.
/// </summary>
public sealed class SourceWatch
{
    private int _seen;

    public SourceWatch(int source) => _seen = source;

    /// <summary>True once for each change of source; a refresh of the same run is not one.</summary>
    public bool Changed(int source)
    {
        if (source == _seen) return false;
        _seen = source;
        return true;
    }
}
