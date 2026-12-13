using System.Windows;
using System.Windows.Threading;
using BruceEDR.Gui.Services;
using BruceEDR.Gui.ViewModels;

namespace BruceEDR.Gui.Views;

/// <summary>
/// The live console: a dark, monospaced window over a <see cref="ConsoleFeed"/>. Its buffer and its words are plain C#
/// (tested); here is only what needs a window: the timer that moves waiting lines in, a few times a second and in one
/// batch, so a fast replay never floods the UI thread; scrolling to the newest line while Follow is on; the clipboard.
/// One window per feed: opening it again brings the open one forward.
/// </summary>
public partial class ConsoleWindow : Window
{
    /// <summary>How often waiting lines are moved into the window.</summary>
    private static readonly TimeSpan FlushEvery = TimeSpan.FromMilliseconds(150);

    private static readonly Dictionary<ConsoleFeed, ConsoleWindow> OpenWindows = new();

    private readonly ConsoleFeed _feed;
    private readonly DispatcherTimer _timer;

    /// <summary>Opens the console window for <paramref name="feed"/>, or brings the open one forward.</summary>
    public static void ShowFor(ConsoleFeed feed, Window? owner)
    {
        if (OpenWindows.TryGetValue(feed, out var open))
        {
            if (open.WindowState == WindowState.Minimized) open.WindowState = WindowState.Normal;
            open.Activate();
            return;
        }
        var window = new ConsoleWindow(feed);
        // Owned by the main window, so it closes with the app and never keeps it running on its own.
        if (owner is not null && owner.IsLoaded) window.Owner = owner;
        OpenWindows[feed] = window;
        window.Show();
    }

    private ConsoleWindow(ConsoleFeed feed)
    {
        InitializeComponent();
        TitleBar.UseAppColours(this);
        _feed = feed;
        DataContext = feed;
        Title = "BruceEDR live console: " + feed.Title;

        // Background priority: input and rendering go first, so the window stays responsive whatever the replay's pace.
        _timer = new DispatcherTimer(DispatcherPriority.Background) { Interval = FlushEvery };
        _timer.Tick += (_, _) => Flush();
        _feed.LinesAdded += OnLinesAdded;
        Loaded += (_, _) => { Flush(); _timer.Start(); };
        Closed += (_, _) =>
        {
            _timer.Stop();
            _feed.LinesAdded -= OnLinesAdded;
            OpenWindows.Remove(_feed);
        };
    }

    private void Flush()
    {
        try { _feed.Flush(); }
        catch (Exception ex) { AppLog.Error("console flush", ex); }
    }

    private void OnLinesAdded(object? sender, EventArgs e)
    {
        if (!_feed.Follow || _feed.Lines.Count == 0) return;
        LineList.ScrollIntoView(_feed.Lines[^1]);
    }

    private void Copy_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            string text = _feed.CopyText();
            if (text.Length > 0) Clipboard.SetText(text);
        }
        catch (Exception ex)
        {
            // Another program can hold the clipboard for a moment; say so instead of failing silently.
            AppLog.Error("console copy", ex);
            MessageBox.Show(this, "The clipboard is busy. Try Copy again in a moment.", "BruceEDR live console",
                MessageBoxButton.OK, MessageBoxImage.Information);
        }
    }
}
