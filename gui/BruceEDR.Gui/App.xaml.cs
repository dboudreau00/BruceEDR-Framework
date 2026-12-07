using System.IO;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Threading;
using BruceEDR.Gui.Services;
using BruceEDR.Gui.ViewModels;

namespace BruceEDR.Gui;

public partial class App : Application
{
    /// <summary>
    /// The same window failure this many times in a row stops monitoring and closes the app.
    /// A live run once swallowed the same UI-thread exception 597 times and then died of a stack
    /// overflow, with monitoring stopped and nobody told.
    /// </summary>
    internal const int RepeatedFailureLimit = 5;

    private DateTime _lastDialogUtc = DateTime.MinValue;
    private string _lastFailureKey = "";
    private int _sameFailures;
    private DateTime _firstFailureUtc;
    private bool _stoppingAfterFailure;
    private bool _inDialog;

    /// <summary>Written when the app stops because of a failure, and shown once at the next start.</summary>
    internal static string LastCrashPath
    {
        get
        {
            try { return Path.Combine(Path.GetDirectoryName(AppLog.LogPath) ?? AppContext.BaseDirectory, "last-crash.txt"); }
            catch { return "last-crash.txt"; }
        }
    }

    protected override void OnStartup(StartupEventArgs e)
    {
        // Register catch-alls BEFORE the window is built, so even a XAML parse error
        // during MainWindow construction is reported cleanly instead of crashing raw.
        DispatcherUnhandledException += OnUiThreadException;
        AppDomain.CurrentDomain.UnhandledException += OnDomainException;
        TaskScheduler.UnobservedTaskException += OnTaskException;

        base.OnStartup(e);
        ShowLastCrashOnce();

        try
        {
            AppLog.Info("GUI starting.");
            new MainWindow().Show();
        }
        catch (Exception ex)
        {
            AppLog.Error("startup", ex);
            MessageBox.Show(
                "BruceEDR could not start.\n\n" + ex.Message +
                "\n\nA detailed log was written to:\n" + AppLog.LogPath,
                "BruceEDR", MessageBoxButton.OK, MessageBoxImage.Error);
            Shutdown(1);
        }
    }

    private void OnUiThreadException(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        AppLog.Error("ui-thread", e.Exception);
        e.Handled = true;                    // keep the monitoring session alive
        if (_stoppingAfterFailure) return;   // already stopping; a dialog is up and must not stack

        string key = FailureKey(e.Exception);
        var now = DateTime.UtcNow;
        if (key == _lastFailureKey && now - _firstFailureUtc < TimeSpan.FromMinutes(2)) _sameFailures++;
        else { _lastFailureKey = key; _sameFailures = 1; _firstFailureUtc = now; }

        if (_sameFailures >= RepeatedFailureLimit)
        {
            StopAfterRepeatedFailure(e.Exception);
            return;
        }
        // A message box pumps messages, and the failing code can run again inside it: never
        // open a second one from there.
        if (_inDialog) return;
        NotifyThrottled();
    }

    /// <summary>Two failures are "the same" when type, message and the method that threw match.</summary>
    private static string FailureKey(Exception ex)
        => ex.GetType().FullName + "|" + ex.Message + "|" + ex.TargetSite;

    /// <summary>
    /// The window keeps failing the same way: stop monitoring cleanly instead of swallowing the
    /// error forever, say that monitoring has stopped and what stays suspended, and leave the
    /// reason where the next start shows it.
    /// </summary>
    private void StopAfterRepeatedFailure(Exception ex)
    {
        _stoppingAfterFailure = true;
        IReadOnlyList<string> frozen = Array.Empty<string>();
        try
        {
            if (MainWindow?.DataContext is MainViewModel vm) frozen = vm.StopAfterFailure();
        }
        catch (Exception stopEx) { AppLog.Error("stop after failure", stopEx); }

        string text =
            $"BruceEDR stopped monitoring at {DateTime.Now:HH:mm} because part of its window failed {_sameFailures} times " +
            $"in a row ({ex.GetType().Name}: {ex.Message}).\n\n" +
            (frozen.Count == 0
                ? "No process was shown as suspended by BruceEDR. "
                : "These processes it suspended stay suspended: " + string.Join(", ", frozen) + ". To resume one, open " +
                  "Resource Monitor (resmon), CPU tab, right-click it and choose Resume Process, or restart that program. ") +
            "Outbound blocks it added stay in place until released (BruceEDR.exe --cleanup removes them all).\n\n" +
            "Start BruceEDR again to keep monitoring. Details: " + AppLog.LogPath;
        AppLog.Info("Stopping after repeated window failure: " + text.Replace('\n', ' '));
        WriteLastCrash(text);
        try
        {
            _inDialog = true;
            MessageBox.Show(text, "BruceEDR stopped monitoring", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        catch { }
        finally { _inDialog = false; }
        try { Shutdown(2); } catch { }
    }

    private void OnDomainException(object sender, UnhandledExceptionEventArgs e)
    {
        var ex = e.ExceptionObject as Exception ?? new Exception(e.ExceptionObject?.ToString() ?? "unknown");
        AppLog.Error(e.IsTerminating ? "domain-fatal" : "domain", ex);
        if (!e.IsTerminating) return;
        // The window is about to disappear: say so, and leave it for the next start too.
        string text =
            $"BruceEDR stopped unexpectedly at {DateTime.Now:HH:mm} ({ex.GetType().Name}: {ex.Message}). Monitoring has " +
            "stopped. Any process it suspended is still suspended: resume it in Resource Monitor (resmon), CPU tab, " +
            "right-click, Resume Process, or restart that program. Outbound blocks it added stay until released " +
            "(BruceEDR.exe --cleanup).\n\nDetails: " + AppLog.LogPath;
        WriteLastCrash(text);
        try { MessageBox.Show(text, "BruceEDR stopped unexpectedly", MessageBoxButton.OK, MessageBoxImage.Error); }
        catch { }
    }

    private void OnTaskException(object? sender, UnobservedTaskExceptionEventArgs e)
    {
        AppLog.Error("task", e.Exception);
        e.SetObserved();
    }

    private static void WriteLastCrash(string text)
    {
        try { File.WriteAllText(LastCrashPath, $"{DateTime.Now:yyyy-MM-dd HH:mm:ss}{Environment.NewLine}{text}"); }
        catch (Exception ex) { AppLog.Error("last-crash write", ex); }
    }

    /// <summary>The reason the last run stopped, shown once and then removed.</summary>
    private static void ShowLastCrashOnce()
    {
        try
        {
            string path = LastCrashPath;
            if (!File.Exists(path)) return;
            string text = File.ReadAllText(path);
            File.Delete(path);
            MessageBox.Show("The last time it ran, BruceEDR stopped early:\n\n" + text,
                "BruceEDR", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
        catch (Exception ex) { AppLog.Error("last-crash read", ex); }
    }

    // Log every error, but surface a dialog at most once per 10s to avoid spam.
    private void NotifyThrottled()
    {
        var now = DateTime.UtcNow;
        if (now - _lastDialogUtc < TimeSpan.FromSeconds(10)) return;
        _lastDialogUtc = now;
        try
        {
            _inDialog = true;
            MessageBox.Show(
                "Part of the BruceEDR window failed (the details are in gui.log). Monitoring continues; if a view " +
                "looks wrong, switch tabs or restart the app.\n\nLog: " + AppLog.LogPath,
                "BruceEDR", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
        catch { }
        finally { _inDialog = false; }
    }
}
