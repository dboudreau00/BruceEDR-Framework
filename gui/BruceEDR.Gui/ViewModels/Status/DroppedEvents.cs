using System.Globalization;

namespace BruceEDR.Gui.ViewModels;

/// <summary>The words of the status bar's DROPPED number: events that were never scored, and whole buffers of them.</summary>
public static class DroppedEvents
{
    /// <summary>"1,204", "3 buffers" or "1,204 + 3 buffers". The two are never added up: how many events a lost buffer held is not known.</summary>
    public static string Text(long events, long buffers)
    {
        string whole = buffers == 1 ? "1 buffer" : buffers.ToString("N0", CultureInfo.CurrentCulture) + " buffers";
        string single = events.ToString("N0", CultureInfo.CurrentCulture);
        return buffers <= 0 ? single : events <= 0 ? whole : $"{single} + {whole}";
    }

    public static string Hint(long buffers)
        => "Events that were lost before BruceEDR could score them. What happened in that time may be missing." +
           (buffers > 0 ? " Windows also threw away whole buffers, because they were not read in time. Each held many events, and Windows does not say how many." : "");
}
