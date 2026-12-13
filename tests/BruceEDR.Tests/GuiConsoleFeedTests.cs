using System.Collections.Specialized;
using BruceEDR.Education;
using BruceEDR.Gui.ViewModels;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// The console window's buffer (gui/.../ViewModels/Learn/ConsoleFeed.cs), run without WPF: lines posted from any thread wait in
/// a bounded queue and reach the window in one batch per flush, so a fast replay can neither grow memory nor flood the UI
/// thread; pause, follow, copy and clear do what their buttons say.
/// </summary>
public sealed class GuiConsoleFeedTests
{
    private static ExerciseStreamLine Line(int n, string verdict = "", params string[] rules) => new()
    {
        At = TimeSpan.FromMilliseconds(n * 100), Kind = StreamLineKind.Signal, Incident = 3, Pid = 1000 + n, Process = "cmd.exe",
        SignalKind = "ProcessStart", Event = $"started: cmd /c step {n}", Rules = rules, ScoreDelta = rules.Length > 0 ? 30 : 0,
        Score = rules.Length > 0 ? 75 : 0, Verdict = verdict,
    };

    [Fact]
    public void A_stream_line_is_laid_out_in_columns_and_coloured_by_what_it_says()
    {
        var hit = ConsoleLine.From(Line(1, "QUARANTINE", "lolbin-office-parent +30"));
        Assert.Equal("+00:00:00.1", hit.Time);
        Assert.Equal("#03", hit.Incident);
        Assert.Equal("cmd.exe[1001]", hit.Process);
        Assert.Equal("ProcessStart", hit.Kind);
        Assert.Equal("lolbin-office-parent +30", hit.Rules);
        Assert.Equal("+30 = 75", hit.Score);
        Assert.Equal("QUARANTINE", hit.Verdict);
        Assert.Equal("threat", hit.Tone);
        Assert.Equal(Line(1, "QUARANTINE", "lolbin-office-parent +30").Text, hit.Text);   // Copy gives the console's own line

        Assert.Equal("warn", ConsoleLine.From(Line(2, "WARN", "x +10")).Tone);
        Assert.Equal("rule", ConsoleLine.From(Line(3, "", "x +10")).Tone);
        var quiet = ConsoleLine.From(Line(4));
        Assert.Equal("plain", quiet.Tone);
        Assert.Equal("", quiet.Score);

        var you = ConsoleLine.From(new ExerciseStreamLine { At = TimeSpan.Zero, Kind = StreamLineKind.Learner, Incident = 3, Event = "incident 3 acknowledged" });
        Assert.Equal(("you", "learner", ""), (you.Kind, you.Tone, you.Process));
        Assert.Equal("safe", ConsoleLine.From(new ExerciseStreamLine { At = TimeSpan.Zero, Kind = StreamLineKind.Prevented, Incident = 3 }).Tone);
        Assert.Equal("", ConsoleLine.From(new ExerciseStreamLine { At = TimeSpan.Zero, Kind = StreamLineKind.Signal, Pid = 5 }).Incident);   // a Lab line has no incident
    }

    [Fact]
    public void Lines_wait_until_a_flush_and_then_arrive_in_one_batch_with_one_reset()
    {
        var feed = new ConsoleFeed("Exercise");
        int changes = 0;
        ((INotifyCollectionChanged)feed.Lines).CollectionChanged += (_, e) => { changes++; Assert.Equal(NotifyCollectionChangedAction.Reset, e.Action); };
        int added = 0;
        feed.LinesAdded += (_, _) => added++;

        for (int i = 0; i < 300; i++) feed.Post(Line(i));
        Assert.Empty(feed.Lines);
        Assert.Equal(300, feed.Waiting);

        Assert.Equal(300, feed.Flush());
        Assert.Equal(300, feed.Lines.Count);
        Assert.Equal(1, changes);
        Assert.Equal(1, added);
        Assert.Equal(0, feed.Flush());   // nothing new: no redraw
        Assert.Equal(1, changes);
        Assert.Equal("300 line(s).", feed.Status);
    }

    [Fact]
    public void A_replay_far_faster_than_the_window_never_grows_past_the_capacity_and_says_what_it_skipped()
    {
        var feed = new ConsoleFeed("Detection lab", capacity: 1000);
        Parallel.For(0, 8, t => { for (int i = 0; i < 5000; i++) feed.Post(Line(i)); });   // 40,000 lines from 8 threads
        Assert.Equal(999, feed.Waiting);                            // one place is kept for the line that says what was skipped

        feed.Flush();
        Assert.Equal(1000, feed.Lines.Count);
        Assert.Contains("39,001 line(s) were skipped here to keep up", feed.Lines[0].Event);
        Assert.Contains("the results on the page count every event", feed.CopyText());

        for (int i = 0; i < 400; i++) feed.Post(Line(i));
        feed.Flush();
        Assert.Equal(1000, feed.Lines.Count);                       // the oldest scrolled out
        Assert.Contains("scrolled out (the window keeps 1,000)", feed.Status);
    }

    [Fact]
    public void Pause_holds_the_window_still_while_lines_wait_and_resume_shows_them()
    {
        var feed = new ConsoleFeed("Exercise");
        feed.Post(Line(1));
        feed.Flush();
        feed.PauseCommand.Execute(null);
        Assert.True(feed.Paused);
        Assert.Equal("Resume", feed.PauseLabel);

        feed.Post(Line(2));
        feed.Post(Line(3));
        Assert.Equal(0, feed.Flush());
        Assert.Single(feed.Lines);
        Assert.Equal("Paused: 1 line(s) shown, 2 new line(s) waiting. Press Resume to see them.", feed.Status);

        feed.PauseCommand.Execute(null);
        Assert.Equal(2, feed.Flush());
        Assert.Equal(3, feed.Lines.Count);
    }

    [Fact]
    public void Follow_is_on_by_default_copy_gives_the_console_text_and_clear_empties_the_window_and_the_queue()
    {
        var feed = new ConsoleFeed("Exercise");
        Assert.True(feed.Follow);
        feed.FollowCommand.Execute(null);
        Assert.False(feed.Follow);

        feed.Post(Line(1, "WARN", "r +45"));
        feed.Post(Line(2));
        feed.Flush();
        string copy = feed.CopyText();
        Assert.Equal(Line(1, "WARN", "r +45").Text + Environment.NewLine + Line(2).Text + Environment.NewLine, copy);

        feed.Post(Line(3));
        feed.ClearCommand.Execute(null);
        Assert.Empty(feed.Lines);
        Assert.Equal(0, feed.Waiting);
        Assert.Equal("", feed.CopyText());

        feed.Restart("A new run.");
        feed.Flush();
        Assert.Equal("-- A new run.", Assert.Single(feed.Lines).Text);
    }
}
