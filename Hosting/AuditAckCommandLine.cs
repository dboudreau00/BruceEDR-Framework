using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Telemetry;

namespace BruceEDR.Hosting;

/// <summary>
/// <c>BruceEDR.exe --audit-ack</c>: accepts a lost or damaged head anchor of the audit log. Until then every check says that the chain is
/// broken, also after a restart, because deleting the anchor is how records cut from the end are hidden. The console agent's
/// <c>audit ack</c> was the only way, and it cannot run beside the service. With no engine running this opens the chain itself, under the
/// one-engine lock; with one running it leaves a request that only an administrator can write, and the engine takes it. It accepts the
/// anchor and nothing else: a changed or missing record stays reported.
/// </summary>
public static class AuditAckCommandLine
{
    public static int Run(string configPath, IReadOnlyList<string> args, TextReader input, TextWriter output)
        => Run(configPath, args, input, output, EngineGuard.MachineWideName, TimeSpan.FromSeconds(30));

    /// <summary>Test seam: the lock's name is the test's own, and so is the wait for a running engine. 0 anchored again or nothing to do, 1 not done.</summary>
    internal static int Run(string configPath, IReadOnlyList<string> args, TextReader input, TextWriter output, string guardName, TimeSpan patience)
    {
        BruceConfig config;
        // Strict: a config that does not parse must not send this to another audit log than the configured one.
        try { config = ConfigLoader.Load(configPath); }
        catch (Exception ex)
        {
            output.WriteLine(ConfigPreflight.Describe(configPath, ex));
            return 1;
        }
        string path = Path.GetFullPath(Composition.ResolvePath(config.Telemetry.AuditPath));
        var state = AuditLogSink.Check(path, out string found);
        output.WriteLine($"Audit log: {path}");
        output.WriteLine("Check:     " + Said(state, found));

        if (AuditLogSink.AnchorInOrder(path) is not { } inOrder)
        {
            output.WriteLine("The audit key or the head anchor could not be read, so there is nothing that can be acknowledged. Nothing was changed.");
            return 1;
        }
        if (inOrder)
        {
            output.WriteLine(state == AuditState.Intact
                ? "The head anchor is in order. There is nothing to acknowledge."
                : "The head anchor is in order, so there is nothing to acknowledge. This command does not repair a changed or missing record, and nothing does.");
            return state == AuditState.Intact ? 0 : 1;
        }

        output.WriteLine();
        output.WriteLine("The head anchor says how far the log had come. It is missing or damaged: a power cut can do that, and so can somebody who removed");
        output.WriteLine("records from the end and hides it. Compare the last records with a copy kept elsewhere (your SIEM) if you are not sure.");
        output.WriteLine("Acknowledging anchors the log again at its last record and writes that into the log. Records that are gone do not come back.");
        if (!args.Any(a => string.Equals(a, "--yes", StringComparison.OrdinalIgnoreCase)))
        {
            output.Write("Type yes to acknowledge it: ");
            if (!string.Equals(input.ReadLine()?.Trim(), "yes", StringComparison.OrdinalIgnoreCase))
            {
                output.WriteLine("Nothing was changed.");
                return 1;
            }
        }

        string done = "Acknowledged: the log is anchored again, and it says so itself.";
        try
        {
            using var guard = EngineGuard.TryAcquire(EngineHolder.Cleanup, out _, guardName);
            if (guard is not null)
            {
                using var chain = new AuditLogSink(path);
                chain.AcknowledgeIntegrityWarning();
            }
            else if (AskTheEngine(path, patience) is not { } acknowledged)
            {
                output.WriteLine("The engine that is running did not take the request within " + (int)patience.TotalSeconds + " seconds. It may write another audit log (telemetry.auditPath " +
                                 "was changed since it started), or be an older version. Stop it and run this again. Nothing was changed.");
                return 1;
            }
            else if (!acknowledged)
                done = "The running engine had already anchored the log again by itself, with its own next record. Nothing was left to acknowledge, so no acknowledgement was written into the log.";
        }
        catch (Exception ex)
        {
            output.WriteLine($"Not acknowledged: {ex.Message}");
            return 1;
        }

        state = AuditLogSink.Check(path, out found);
        output.WriteLine(AuditLogSink.AnchorInOrder(path) == true ? done : "The anchor could not be written again. Run this once more.");
        output.WriteLine("Check:     " + Said(state, found));
        return state == AuditState.Intact ? 0 : 1;
    }

    /// <summary>
    /// Leaves the request and waits. True when the engine took it and wrote its acknowledgement, false when the log was anchored again
    /// without one (the anchor was lost while the engine ran, and its next record wrote a new one), null when nothing happened in time.
    /// The request never outlives this: left behind, it would accept a loss that nobody has seen yet.
    /// </summary>
    private static bool? AskTheEngine(string path, TimeSpan patience)
    {
        long before = AuditLogSink.LastAcknowledgement(path);
        string request = AuditLogSink.RequestPath(path);
        bool anchored = false;
        try
        {
            AuditLogSink.RequestAcknowledgement(path);
            var waited = System.Diagnostics.Stopwatch.StartNew();
            while (waited.Elapsed < patience)
            {
                Thread.Sleep(200);
                anchored = AuditLogSink.AnchorInOrder(path) == true;
                if (!anchored) continue;
                if (AuditLogSink.LastAcknowledgement(path) > before) return true;
                // An engine that takes the request takes the file away first; its record follows in a moment.
                if (File.Exists(request)) return false;
            }
            return anchored ? false : null;
        }
        finally
        {
            for (int attempt = 0; attempt < 10 && File.Exists(request); attempt++)
            {
                try { File.Delete(request); }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { Thread.Sleep(100); }
            }
        }
    }

    private static string Said(AuditState state, string note) => state switch
    {
        AuditState.Intact => "intact" + (note.Length > 0 ? ". Note: " + note : ""),
        AuditState.NotChecked => "could not be checked: " + note,
        _ => "NOT INTACT: " + note
    };
}
