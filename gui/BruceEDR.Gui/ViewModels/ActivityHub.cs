using System.Collections.ObjectModel;
using System.IO;
using System.Windows.Input;
using BruceEDR.Activity;
using BruceEDR.Gui.Services;
using Microsoft.Win32;

namespace BruceEDR.Gui.ViewModels;

/// <summary>
/// Where the process map, the file map and Insights get their data, and which data that is: this
/// session as it happens, a session saved by an earlier run, or a trace file. They all draw
/// <see cref="Snapshot"/> and rebuild when <see cref="Changed"/> fires, so none of them knows or cares
/// which one it is showing; the source bar at the top of each is the only part that does.
/// </summary>
public sealed class ActivityHub : ViewModelBase
{
    private ActivityModel? _live;
    private ActivitySnapshot _liveLast = ActivitySnapshot.Empty;
    private ActivitySnapshot? _viewed;
    private long _lastVersion = -1;
    private int _busy;

    public ActivityHub()
    {
        UseLiveCommand = new RelayCommand(UseLive);
        OpenSessionCommand = new RelayCommandP(p => { if (p is SessionEntry e) OpenSession(e); });
        DeleteSessionCommand = new RelayCommandP(p => { if (p is SessionEntry e) DeleteSession(e); });
        OpenFileCommand = new RelayCommand(OpenFile);
        SaveNowCommand = new RelayCommand(() => SaveNow(), () => IsLive && !Snapshot.IsEmpty);
        RefreshSessions();
    }

    /// <summary>What the views draw.</summary>
    public ActivitySnapshot Snapshot => _viewed ?? _liveLast;

    /// <summary>
    /// detection.trustDiscount, which the engine takes off a trusted program's score each time it decides. The process map
    /// shows the score the verdict used, as the Dashboard does, from the discount each verdict took (ProcessInfo.TrustDiscount).
    /// This is only the stand-in for a program whose verdict recorded none: a session saved before 3.11.1 does not, and is shown with
    /// today's value. Set by the window from the config, then from the running engine.
    /// </summary>
    public int TrustDiscount { get; set; }
    /// <summary>How many saved runs are kept (telemetry.sessionsKept): "Save this session" deleted all beyond 30 whatever it said.</summary>
    public int SessionsKept { get; set; } = 30;

    /// <summary>Counts up each time another run is shown: a new one attached, a saved one opened, or back to this session.</summary>
    public int SourceId { get; private set; }

    public bool IsLive => _viewed is null;
    public bool IsViewing => _viewed is not null;
    public bool HasLiveModel => _live is not null;

    public string SourceTitle => _viewed is null
        ? (_live is not null ? (_liveLast.Name.Length > 0 && _liveLast.Name != "Live session" ? _liveLast.Name : "This session") : "This session")
        : _viewed.Name;

    public string SourceDetail
    {
        get
        {
            var s = Snapshot;
            if (s.IsEmpty) return _viewed is null ? (_live is null ? "this app is not monitoring" : "nothing seen yet") : "empty";
            string when = s.StartedUtc == default ? "" : s.StartedUtc.ToLocalTime().ToString("d MMM HH:mm") + " · ";
            string span = s.Span.TotalSeconds >= 1 ? ProcessMapBuilder.Duration(s.Span) + " · " : "";
            return $"{when}{span}{s.Processes.Count:N0} processes · {s.Files.Count:N0} files";
        }
    }

    public string SourceKind => _viewed switch { null => "live", { Source: "trace" } => "trace", _ => "session" };

    private string _message = "";
    /// <summary>The last thing that went wrong opening or saving, shown in the source bar.</summary>
    public string Message { get => _message; private set { if (Set(ref _message, value)) OnPropertyChanged(nameof(HasMessage)); } }
    public bool HasMessage => _message.Length > 0;

    public ObservableCollection<SessionEntry> Sessions { get; } = new();
    public bool HasSessions => Sessions.Count > 0;

    /// <summary>Raised on the UI thread when <see cref="Snapshot"/> is a different snapshot.</summary>
    public event Action? Changed;

    /// <summary>Asks the main view model to show the process map with this process selected (node id).</summary>
    public Action<int>? ShowProcess { get; set; }
    /// <summary>Asks the main view model to show the file map filtered to what this process did (node id).</summary>
    public Action<int>? ShowFilesOf { get; set; }
    /// <summary>Asks the main view model to show this process (an OS pid) on the Dashboard, where its actions are.</summary>
    public Action<int>? ShowOnDashboard { get; set; }
    /// <summary>True when the Dashboard has a row for this pid in the run on screen (a saved run's pids belong to processes that are gone).</summary>
    public Func<int, bool>? CanShowOnDashboard { get; set; }

    public ICommand UseLiveCommand { get; }
    public ICommand OpenSessionCommand { get; }
    public ICommand DeleteSessionCommand { get; }
    public ICommand OpenFileCommand { get; }
    public ICommand SaveNowCommand { get; }

    // ------------------------------------------------------------------ live

    /// <summary>Starts following a model (a new run or a replay). The previous run's last picture goes.</summary>
    public void AttachLive(ActivityModel? model)
    {
        _opening++;   // a file still being read is not shown over the run that starts now
        _live = model;
        _lastVersion = -1;
        _liveLast = ActivitySnapshot.Empty;
        if (_viewed is null) { SourceId++; Raise(); }
        OnPropertyChanged(nameof(HasLiveModel));
    }

    /// <summary>The run ended. Keeps its final picture on screen until the next one starts.</summary>
    public void Freeze()
    {
        if (_live is not null)
        {
            try { _liveLast = _live.Snapshot(); } catch (Exception ex) { AppLog.Error("activity freeze", ex); }
        }
        _live = null;
        if (_viewed is null) Raise();
        OnPropertyChanged(nameof(HasLiveModel));
    }

    /// <summary>Pulls a fresh snapshot of the live model when it changed and someone is looking. Cheap otherwise.</summary>
    public async Task RefreshAsync(bool wanted)
    {
        var model = _live;
        if (model is null || !wanted) return;
        long version = model.Version;
        if (version == _lastVersion) return;
        if (Interlocked.Exchange(ref _busy, 1) == 1) return;
        try
        {
            var snap = await Task.Run(() => model.Snapshot());
            if (!ReferenceEquals(model, _live)) return;
            _lastVersion = version;
            _liveLast = snap;
            if (_viewed is null) Raise();
        }
        catch (Exception ex) { AppLog.Error("activity refresh", ex); }
        finally { Interlocked.Exchange(ref _busy, 0); }
    }

    // ------------------------------------------------------------------ history

    public void UseLive()
    {
        _opening++;   // going back to the live picture also drops a file still being read
        if (_viewed is null) return;
        _viewed = null;
        SourceId++;
        Message = "";
        Raise();
    }

    public void View(ActivitySnapshot snapshot)
    {
        _viewed = snapshot;
        SourceId++;
        Message = "";
        Raise();
    }

    public void OpenSession(SessionEntry entry)
        => _ = ReadAndViewAsync(() => SessionStore.Load(entry.Path), "open session", "Could not open that session: ");

    private int _opening;

    /// <summary>
    /// Reads off the window's thread: a large recording takes seconds, in which nothing could be pressed, Suspend and Release
    /// included. Only the file asked for last is shown.
    /// </summary>
    private async Task ReadAndViewAsync(Func<ActivitySnapshot> read, string what, string failed)
    {
        int request = ++_opening;
        Message = "Opening...";
        try
        {
            var snapshot = await Task.Run(read);
            if (request == _opening) View(snapshot);
        }
        catch (Exception ex)
        {
            AppLog.Error(what, ex);
            if (request == _opening) Message = failed + ex.Message;
        }
    }

    public void DeleteSession(SessionEntry entry)
    {
        try { SessionStore.Delete(entry.Path); }
        catch (Exception ex) { AppLog.Error("delete session", ex); Message = "Could not delete it: " + ex.Message; }
        RefreshSessions();
    }

    private void OpenFile()
    {
        var dialog = new OpenFileDialog
        {
            Title = "Open a saved session, a trace or a Windows event recording",
            Filter = "Sessions, traces and recordings (*.gz;*.jsonl;*.evtx;*.xml;*.json;*.zip)|*.gz;*.jsonl;*.evtx;*.xml;*.json;*.zip|" +
                     "Saved sessions (*.gz)|*.gz|Traces (*.jsonl)|*.jsonl|" +
                     "Windows event recordings (*.evtx;*.xml;*.json;*.zip)|*.evtx;*.xml;*.json;*.zip|All files|*.*",
            InitialDirectory = Directory.Exists(AppPaths.SessionRoot) ? AppPaths.SessionRoot : null
        };
        if (dialog.ShowDialog() != true) return;
        OpenPath(dialog.FileName);
    }

    public void OpenPath(string path)
        // A trace or a Windows event recording is replayed into the maps; anything else is a saved session.
        => _ = ReadAndViewAsync(() => BruceEDR.Replay.ReplayLoader.IsReplayFile(path) ? SessionStore.FromTrace(path) : SessionStore.Load(path),
            "open activity file", "Could not open that file: ");

    /// <summary>Saves the live picture now, as a session, so it can be looked at after the run. Null when there is nothing to save.</summary>
    public string? SaveNow()
    {
        var snap = Snapshot;
        if (!IsLive || snap.IsEmpty) return null;
        try
        {
            var path = SessionStore.Save(AppPaths.SessionRoot, snap, label: "Saved " + DateTime.Now.ToString("d MMM HH:mm"),
                                         requireAdministrativeOwner: BruceEDR.Security.SafePaths.ProcessIsAdministrative,
                                         allowCurrentUserOwner: true, keep: Math.Max(1, SessionsKept));
            RefreshSessions();
            Message = "";
            return path;
        }
        catch (Exception ex)
        {
            AppLog.Error("save session", ex);
            Message = "Could not save the session: " + ex.Message;
            return null;
        }
    }

    public void RefreshSessions()
    {
        try
        {
            var list = SessionStore.List(AppPaths.SessionRoot);
            Sessions.Clear();
            foreach (var e in list.Take(40)) Sessions.Add(e);
        }
        catch (Exception ex) { AppLog.Error("list sessions", ex); }
        OnPropertyChanged(nameof(HasSessions));
    }

    private void Raise()
    {
        OnPropertyChanged(nameof(Snapshot));
        OnPropertyChanged(nameof(IsLive));
        OnPropertyChanged(nameof(IsViewing));
        OnPropertyChanged(nameof(SourceTitle));
        OnPropertyChanged(nameof(SourceDetail));
        OnPropertyChanged(nameof(SourceKind));
        Changed?.Invoke();
        CommandManager.InvalidateRequerySuggested();
    }
}
