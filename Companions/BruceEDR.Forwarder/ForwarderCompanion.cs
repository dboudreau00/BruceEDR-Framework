using System.Text.Json;
using BruceEDR.Companions;
using BruceEDR.Configuration;
using BruceEDR.Telemetry;

namespace BruceEDR.ForwarderExe;

/// <summary>Seams of <see cref="ForwarderCompanion"/>: the defaults are the real machine, a test passes its own.</summary>
public sealed class ForwarderOptions
{
    /// <summary>The agent's folder, which a relative path in the config is resolved against. Null finds it from where this program runs.</summary>
    public string? InstallDirectory { get; init; }
    /// <summary>How often the Forwarder looks at the config, the sinks' health and its counters.</summary>
    public TimeSpan Tick { get; init; } = TimeSpan.FromSeconds(2);
    /// <summary>Test seam for <see cref="WebhookSecret.Read"/>: why a secret file is not private, or null.</summary>
    public Func<string, string?>? SecretFileRisk { get; init; }
    /// <summary>Test seam for <see cref="WebhookSecret.Read"/>: an environment variable's value.</summary>
    public Func<string, string?>? Environment { get; init; }
    /// <summary>Test seam: stands in for DNS when the webhook sink checks its one allowed host.</summary>
    public Func<string, System.Net.IPAddress[]>? Resolve { get; init; }
    /// <summary>Test seam for the check that only administrators can change the config (<see cref="ConfigLoader.TrustProblem"/>); null is the real one.</summary>
    public Func<string, string?>? ConfigWriteRisk { get; init; }
    /// <summary>
    /// While an output keeps failing, the log line about it comes at once, again after this long, and then after twice the last wait each
    /// time, up to <see cref="ProblemLogMax"/>. The status file and the once-only events say every change at once.
    /// </summary>
    public TimeSpan ProblemLogFirst { get; init; } = TimeSpan.FromMinutes(1);
    public TimeSpan ProblemLogMax { get; init; } = TimeSpan.FromHours(1);
    /// <summary>The first wait before an output that was not reached is tried again; it doubles up to a minute.</summary>
    public TimeSpan RetryFirst { get; init; } = TimeSpan.FromSeconds(1);
    /// <summary>Test seam: the clock of that wait, in milliseconds. Null is the real one.</summary>
    public Func<long>? Millis { get; init; }
}

/// <summary>
/// BruceEDR Forwarder: the syslog and webhook outputs that used to run inside the core. It follows the core's event stream through the
/// hub (<see cref="CompanionContext.Hub"/>), formats each event with the format in <c>telemetry.format</c> and hands it to the same two
/// sinks the core built before 3.9: <see cref="SyslogSink"/> and <see cref="WebhookSink"/>, with the same bounded queue, the same TLS
/// and host rules and the same secret handling. It reads <c>telemetry.syslog</c>, <c>telemetry.webhook</c> and <c>telemetry.format</c> from the
/// shared <c>bruce.config.json</c> and applies a change to them without a restart. It keeps working while the core is down, and
/// asks for the events it missed when the core is back.
/// </summary>
public sealed class ForwarderCompanion : ICompanion
{
    /// <summary>
    /// The outputs in use. The two marks hold every setting an output was made from (and the time and size of the webhook's secret file), so a
    /// save of the config leaves an output alone unless something of its own changed. They are compared in memory only and never written.
    /// </summary>
    private sealed record Outputs(string SyslogMark, string WebhookMark, TelemetryConfig Config, string Format, SyslogSink? Syslog, WebhookSink? Webhook,
        string? SyslogNote, string? WebhookNote)
    {
        public string? Note => SyslogNote is null ? WebhookNote : WebhookNote is null ? SyslogNote : SyslogNote + "; " + WebhookNote;
    }

    private readonly ForwarderOptions _o;
    private readonly object _gate = new();
    private readonly Dictionary<string, long> _carry = new();
    private CompanionContext? _ctx;
    private string _installDir = "";
    private volatile Outputs? _current;
    private CancellationTokenSource? _stop;
    private Task? _loop;
    private string? _configProblem;
    private string? _lastDegraded;
    private bool _lastLoadFailed;
    private string _lastStamp = "";

    private readonly LogBackoff _problemLog;

    public ForwarderCompanion() : this(new ForwarderOptions()) { }
    public ForwarderCompanion(ForwarderOptions options)
    {
        _o = options;
        _problemLog = new LogBackoff(options.ProblemLogFirst, options.ProblemLogMax, options.Millis);
    }

    public CompanionDescriptor Descriptor { get; } = new(
        Name: CompanionNames.Forwarder,
        ServiceName: "BruceEDRForwarder",
        DisplayName: "BruceEDR Forwarder",
        Description: "Sends BruceEDR events to a SIEM over syslog and webhook, kept apart from the core.",
        ExeName: "BruceEDR.Forwarder.exe")
    {
        Subscribes = true,
        Feature = "Forwarder"
    };

    // ------------------------------------------------------------------ run

    public Task StartAsync(CompanionContext context)
    {
        _ctx = context;
        _installDir = _o.InstallDirectory ?? ForwarderPaths.InstallDirectory();
        context.Hub.OnEvent = (_, e) => Handle(e);
        context.Hub.OnGap = OnGap;
        context.Hub.OnCoreRestarted = (from, to) =>
        {
            string message = $"The core was restarted. The Forwarder had been handed every event of the run it followed last, up to number {from - 1}, and none of " +
                             $"those is missing: the core's numbers start again at {to + 1}.";
            context.Log(message);
            context.Hub.SendEvent(new BruceEvent { Level = "INFO", Category = "system", Process = "BruceEDR.Forwarder.exe", Trigger = "core restarted", Message = message });
        };
        context.Hub.OnRefused = r => context.Log($"the core did not take something this program sent ({r.For}): {r.Reason}");

        Reload(first: true);
        UpdateHealth();

        _stop = new CancellationTokenSource();
        var token = _stop.Token;
        _loop = Task.Run(async () =>
        {
            using var timer = new PeriodicTimer(_o.Tick);
            try
            {
                while (await timer.WaitForNextTickAsync(token).ConfigureAwait(false))
                {
                    try { Tick(); }
                    catch (Exception ex) { context.Warn($"a check failed: {ex.GetType().Name}: {ex.Message}"); }
                }
            }
            catch (OperationCanceledException) { }
        });
        return Task.CompletedTask;
    }

    public async Task StopAsync()
    {
        try { _stop?.Cancel(); } catch { }
        if (_loop is not null) { try { await _loop.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false); } catch { } }
        var last = _current;
        _current = null;
        if (last is not null) Retire(last);
        if (_ctx is not null) PublishCounters(null);
        if (_ctx is not null) { try { await _ctx.Hub.FlushAsync(TimeSpan.FromSeconds(1)).ConfigureAwait(false); } catch { } }
    }

    private void Handle(BruceEvent e)
    {
        var ctx = _ctx;
        var outputs = _current;
        ctx?.Count("received");
        if (outputs is null) { ctx?.Count("notSent"); return; }
        // After a time away thousands of events come at once, faster than any server takes them. The core keeps the rest meanwhile, and
        // disconnects a reader only after 10 seconds, so waiting for room here loses nothing.
        outputs.Syslog?.Emit(e, WaitForRoom);
        outputs.Webhook?.Emit(e, WaitForRoom);
    }

    private static readonly TimeSpan WaitForRoom = TimeSpan.FromSeconds(4);

    private void OnGap(long from, long to)
    {
        var ctx = _ctx;
        ctx?.Count("gaps");
        string message = $"The Forwarder missed core events {CompanionClient.DescribeMissed(from, to)}: it was stopped or could not keep up for longer than the core " +
                         "keeps them, so they were not sent to the SIEM. They are still in the core's incident log.";
        ctx?.Warn(message);
        ctx?.Hub.SendEvent(new BruceEvent { Level = "WARN", Category = "system", Process = "BruceEDR.Forwarder.exe", Trigger = "forwarder gap", Message = message });
    }

    // ------------------------------------------------------------------ config

    private string ConfigStamp(TelemetryConfig? t)
    {
        var ctx = _ctx!;
        string stamp;
        try { var f = new FileInfo(ctx.ConfigPath); stamp = f.Exists ? $"{f.LastWriteTimeUtc.Ticks}:{f.Length}" : "missing"; } catch { stamp = "?"; }
        // A change of the secret file (made by --set-webhook-secret) is picked up like a change of the config.
        return stamp + "|" + SecretStamp(t);
    }

    private string SecretStamp(TelemetryConfig? t)
    {
        if (t is null || string.IsNullOrWhiteSpace(t.Webhook.SecretFile)) return "";
        try
        {
            var s = new FileInfo(WebhookSecret.ResolveFile(t.Webhook.SecretFile.Trim(), _installDir));
            return s.Exists ? $"{s.LastWriteTimeUtc.Ticks}:{s.Length}" : "nosecret";
        }
        catch { return "?"; }
    }

    /// <summary>The config the way the core loads it, refused when a standard user could have changed it (the service runs as SYSTEM).</summary>
    private BruceConfig? LoadConfig(out string? problem) => _ctx!.LoadConfig(out problem, reload: _current is not null, _o.ConfigWriteRisk);

    private void Tick()
    {
        string stamp = ConfigStamp(_current?.Config);
        if (stamp != _lastStamp || _lastLoadFailed) Reload(first: false);
        UpdateHealth();
    }

    /// <summary>Loads the config and makes an output again when its own settings or its secret changed; the other one keeps its connection and its queue.</summary>
    private void Reload(bool first)
    {
        var ctx = _ctx!;
        var cfg = LoadConfig(out string? problem);
        if (cfg is null)
        {
            bool newProblem = problem != _configProblem;
            _configProblem = problem;
            _lastLoadFailed = true;
            _lastStamp = ConfigStamp(_current?.Config);
            // A config that cannot be used on a reload keeps what is running; at start there is nothing to keep, so nothing is sent.
            if (newProblem)
            {
                ctx.Warn($"the config cannot be used: {problem}" + (_current is null ? "; nothing is sent until it can" : "; keeping the outputs as they are"));
                if (_current is not null) ctx.Hub.SendEvent(Own("WARN", $"The Forwarder kept its old settings: the config cannot be used ({problem})."));
            }
            return;
        }
        _lastLoadFailed = false;
        _configProblem = null;
        var t = cfg.Telemetry;
        _lastStamp = ConfigStamp(t);

        string syslogMark = JsonSerializer.Serialize(new { t.Format, t.Syslog });
        string webhookMark = JsonSerializer.Serialize(new { t.Format, t.Webhook }) + "|" + SecretStamp(t);
        var old = _current;
        if (old is not null && old.SyslogMark == syslogMark && WebhookStands(old, webhookMark)) return;

        var built = Build(t, syslogMark, webhookMark, old);
        _current = built;
        string what = built.Note ?? Describe(built);
        if (old is null) ctx.Log(first ? $"outputs: {what}" : $"outputs now: {what}");
        else
        {
            var changed = OutputSinks.RestartRequiredChanges(old.Config, t);
            ctx.Log($"the config changed; outputs rebuilt: {what}" + (changed.Count > 0 ? $" (changed: {string.Join(", ", changed)})" : ""));
            Retire(old, built);
        }
    }

    /// <summary>True when the webhook can go on as it is. One whose secret could not be read is made again: the file may be readable now without a new time or size.</summary>
    private static bool WebhookStands(Outputs old, string mark) => old.WebhookMark == mark && old.Webhook is not { LacksSecret: true };

    private Outputs Build(TelemetryConfig t, string syslogMark, string webhookMark, Outputs? old)
    {
        var ctx = _ctx!;
        var formatter = EventFormatters.Resolve(t.Format);
        SyslogSink? syslog = null;
        WebhookSink? webhook = null;
        string? syslogNote = null, webhookNote = null;
        if (old is not null && old.SyslogMark == syslogMark) { syslog = old.Syslog; syslogNote = old.SyslogNote; }
        else try
        {
            // An empty name means this PC to Windows: the events went to nobody and were counted as sent.
            if (t.Syslog.Enabled && string.IsNullOrWhiteSpace(t.Syslog.Host)) syslogNote = "telemetry.syslog.host is empty, so nothing is sent to syslog";
            else if (t.Syslog.Enabled) { syslog = OutputSinks.Syslog(t.Syslog, formatter); Watch(syslog); }
        }
        catch (Exception ex) { syslogNote = "syslog could not be set up: " + ex.Message; ctx.Warn(syslogNote); }
        if (old is not null && WebhookStands(old, webhookMark)) { webhook = old.Webhook; webhookNote = old.WebhookNote; }
        else try
        {
            if (t.Webhook.Enabled && !string.IsNullOrWhiteSpace(t.Webhook.Url))
            {
                webhook = _o.Resolve is null && _o.SecretFileRisk is null && _o.Environment is null
                    ? OutputSinks.Webhook(t.Webhook, formatter, _installDir)
                    : OutputSinks.Webhook(t.Webhook, formatter, System.Environment.MachineName, _o.SecretFileRisk, _o.Environment, _o.Resolve, _installDir);
                Watch(webhook);
            }
            else if (t.Webhook.Enabled) webhookNote = "telemetry.webhook.url is empty, so nothing is sent to a webhook";
        }
        catch (Exception ex) { webhookNote = "the webhook could not be set up: " + ex.Message; ctx.Warn(webhookNote); }
        return new Outputs(syslogMark, webhookMark, t, formatter.Name, syslog, webhook, syslogNote, webhookNote);
    }

    private static string Describe(Outputs o)
    {
        var parts = new List<string>();
        if (o.Syslog is not null) parts.Add(o.Syslog.Health.Name);
        if (o.Webhook is not null) parts.Add(o.Webhook.Health.Name);
        return parts.Count == 0
            ? "no output is switched on (telemetry.syslog.enabled and telemetry.webhook.enabled are both false)"
            : string.Join(", ", parts) + $"; format {o.Format}";
    }

    /// <summary>
    /// Drains the sinks (the same three seconds as before) and keeps their counts in the totals that survive a rebuild. What waits goes to
    /// the output that takes over: a wrong server name is put right while its events wait.
    /// </summary>
    private void Retire(Outputs o, Outputs? next = null)
    {
        foreach (var (kind, sink) in Sinks(o))
        {
            if (Sinks(next).Any(n => ReferenceEquals(n.Sink, sink))) continue;      // nothing of its own changed: it goes on
            foreach (var (nextKind, successor) in Sinks(next))
                if (nextKind == kind) sink.HandOver(successor);
            try { sink.Dispose(); } catch { }
            if (sink.ShutdownWarning is { } warning)
            {
                _ctx?.Warn(warning);
                // Also to the core, so the incident file says what this output left unconfirmed (it is lost when the core is away).
                _ctx?.Hub.SendEvent(new BruceEvent { Level = "WARN", Category = "system", Process = "BruceEDR.Forwarder.exe", Trigger = BruceEDR.Core.BruceHost.UnconfirmedAtShutdownTrigger, Message = warning });
            }
            lock (_gate) AddTo(_carry, kind, sink);
        }
    }

    private static IEnumerable<(string Kind, AsyncSinkBase Sink)> Sinks(Outputs? o)
    {
        if (o?.Syslog is { } s) yield return ("syslog", s);
        if (o?.Webhook is { } w) yield return ("webhook", w);
    }

    private static void AddTo(Dictionary<string, long> into, string kind, AsyncSinkBase sink)
    {
        void Add(string key, long by) => into[key] = (into.TryGetValue(key, out long v) ? v : 0) + by;
        Add(kind + "Sent", sink.Sent);
        Add(kind + "Failed", sink.Errors - sink.Dropped);
        Add(kind + "Dropped", sink.Dropped);
    }

    // ------------------------------------------------------------------ health and counters

    private void Watch(AsyncSinkBase sink)
    {
        var ctx = _ctx!;
        sink.RetryFirst = _o.RetryFirst;
        sink.Health.Changed = (h, error) => ThreadPool.QueueUserWorkItem(_ =>
        {
            if (error is null)
            {
                ctx.Log($"{h.Name} is working again");
                ctx.Hub.SendEvent(Own("INFO", $"{h.Name} is working again"));
            }
            else
            {
                string message = $"{h.Name} is failing, so events are NOT reaching it: {error}";
                ctx.Warn(message);
                ctx.Hub.SendEvent(Own("ERROR", message));
            }
        });
    }

    private static BruceEvent Own(string level, string message)
        => new() { Level = level, Category = "system", Process = "BruceEDR.Forwarder.exe", Trigger = "forwarder", Message = message };

    private void UpdateHealth()
    {
        var ctx = _ctx!;
        var outputs = _current;
        PublishCounters(outputs);

        var problems = new List<string>();
        if (_configProblem is { } config) problems.Add("the config cannot be used: " + config);
        if (outputs?.Note is { } note) problems.Add(note);
        foreach (var (_, sink) in Sinks(outputs))
            if (sink.Health.Problem is { } p) problems.Add(p);

        string? reason = problems.Count == 0 ? null : string.Join("; ", problems);
        if (reason == _lastDegraded) return;
        _lastDegraded = reason;
        if (reason is null)
        {
            ctx.Recover();
            _problemLog.Reset();
            return;
        }
        // The words change with every lost event ("... (13 event(s) lost)"), and this runs every 2 seconds: the status file takes each
        // change, the log backs off (the once-only "is failing" and "is working again" lines and events are not affected).
        bool log = _problemLog.ShouldLog(out _);
        ctx.Degrade(reason, log: false);
        if (log) ctx.Warn($"{reason} (while it goes on, this line is repeated after {LogBackoff.Describe(_problemLog.NextWait)} at the earliest)");
    }

    private void PublishCounters(Outputs? outputs)
    {
        var ctx = _ctx!;
        var total = new Dictionary<string, long>();
        lock (_gate) foreach (var kv in _carry) total[kv.Key] = kv.Value;
        long queue = 0;
        foreach (var (kind, sink) in Sinks(outputs))
        {
            AddTo(total, kind, sink);
            queue += sink.Pending;
        }
        foreach (var kv in total) ctx.Set(kv.Key, kv.Value);
        ctx.Set("queueDepth", queue);
    }

    public string? StatusDetail()
    {
        var o = _current;
        if (o is null) return _configProblem is null ? "starting" : "no output: the config cannot be used";
        return o.Note ?? Describe(o);
    }

    // ------------------------------------------------------------------ the commands

    public Task<int?> RunCommandAsync(string[] args, TextWriter output, TextReader input, CompanionContext context)
    {
        bool Has(string flag) => args.Any(a => string.Equals(a, flag, StringComparison.OrdinalIgnoreCase));
        string installDir = _o.InstallDirectory ?? ForwarderPaths.InstallDirectory();
        if (Has("--test-outputs"))
            return Task.FromResult<int?>(BruceEDR.Hosting.OutputsCommandLine.Test(context.ConfigPath, output, null, Has("--json"), installDir));
        if (Has("--set-webhook-secret"))
        {
            var error = ReferenceEquals(output, Console.Out) ? Console.Error : output;
            return Task.FromResult<int?>(BruceEDR.Hosting.OutputsCommandLine.SetWebhookSecret(output, error, input));
        }
        return Task.FromResult<int?>(null);
    }

    public string CommandHelp() =>
        "  BruceEDR.Forwarder.exe --test-outputs [--json]  send one marked test event to each output the config switches on (BruceEDR.exe --test-outputs does the same)\r\n" +
        "  BruceEDR.Forwarder.exe --set-webhook-secret     store the webhook's token where only SYSTEM and administrators can read it (administrator)";

    // ------------------------------------------------------------------ --doctor

    public Task<int> DoctorAsync(TextWriter output, CompanionContext context)
        => Task.FromResult(ForwarderDoctor.Run(output, context.ConfigPath, _o.InstallDirectory ?? ForwarderPaths.InstallDirectory(), _o.SecretFileRisk, _o.Environment, null, _o.ConfigWriteRisk));
}
