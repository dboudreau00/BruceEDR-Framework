using System.Text.Json;
using System.Text.Json.Serialization;
using BruceEDR.Companions;

namespace BruceEDR.Telemetry;

/// <summary>What <see cref="OutputTest"/> found for one output.</summary>
public enum OutputTestStatus
{
    /// <summary>The output took the test event (as far as the protocol can tell).</summary>
    Ok,
    /// <summary>The output is on and the test event could not be delivered.</summary>
    Failed,
    /// <summary>The output is off in the config; nothing was sent to it.</summary>
    Off,
    /// <summary>The output is on but is deliberately not written to by a test.</summary>
    NotTested
}

/// <summary>One line of the <c>--test-outputs</c> report: which output, where it points, what happened and what to fix.</summary>
/// <param name="Output">"event log", "audit log", "syslog" or "webhook".</param>
/// <param name="Destination">Where it points, without secrets (a webhook shows its origin only).</param>
/// <param name="Detail">What was sent and what came back, or why nothing was sent.</param>
/// <param name="Advice">What to check when it failed; empty otherwise.</param>
public sealed record OutputTestResult(string Output, string Destination, OutputTestStatus Status, string Detail, string Advice = "");

/// <summary>What the Forwarder's <c>--test-outputs --json</c> said: the marker of the test event and one result per output, or why nothing was sent.</summary>
public sealed record OutputTestReport(string Marker, IReadOnlyList<OutputTestResult> Results, string Refusal = "");

/// <summary>
/// The test event of <c>--test-outputs</c> and the way the core asks the Forwarder to send it. The test itself (it builds the syslog
/// and webhook sinks, which the core no longer does) is <c>OutputTester</c> in <c>BruceEDR.Forwarder.exe</c>; the core, the
/// desktop app and the doctor reach it through <see cref="RunViaForwarder"/>, which says "needs the Forwarder" when it is not installed.
/// </summary>
public static class OutputTest
{
    /// <summary>The trigger every test event carries, so a SIEM rule can drop or route them.</summary>
    public const string Trigger = "BruceEDR output test";

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter(JsonNamingPolicy.CamelCase) }
    };

    /// <summary>
    /// A test event. <paramref name="marker"/> is in the incident id and the message, to search the SIEM for.
    /// <paramref name="host"/> and <paramref name="pid"/> default to this machine and this process; the shipped
    /// SIEM samples pass fixed ones.
    /// </summary>
    public static BruceEvent NewEvent(string marker, DateTime utcNow, string? host = null, int? pid = null) => new()
    {
        Level = "INFO",
        Category = "system",
        TimeUtc = utcNow,
        Pid = pid ?? Environment.ProcessId,
        Process = "BruceEDR.exe",
        Trigger = Trigger,
        IncidentId = marker,
        Reasons = new[] { "test event sent by BruceEDR.exe --test-outputs; not a detection" },
        Message = $"TEST EVENT {marker}: BruceEDR output test from {host ?? Environment.MachineName}. This is not a detection. " +
                  "If you can read this in your SIEM, the output works.",
    };

    public static string NewMarker() => "bruce-output-test-" + Guid.NewGuid().ToString("N")[..8];

    /// <summary>The report as the Forwarder prints it with <c>--json</c> (one line, no secrets: the results carry origins only).</summary>
    public static string ToJson(OutputTestReport report) => JsonSerializer.Serialize(report, Json);

    /// <summary>Reads what <see cref="ToJson"/> wrote; null when <paramref name="text"/> is anything else (a sentence from the pass-through, say).</summary>
    public static OutputTestReport? FromJson(string text)
    {
        try
        {
            string trimmed = text.Trim();
            if (!trimmed.StartsWith('{')) return null;
            var report = JsonSerializer.Deserialize<OutputTestReport>(trimmed, Json);
            return report is { Results: not null, Marker: not null } ? report : null;
        }
        catch (JsonException) { return null; }
    }

    /// <summary>
    /// Asks <c>BruceEDR.Forwarder.exe</c> to send the test event (what <c>BruceEDR.exe --test-outputs</c> does) and returns what it found. With
    /// the Forwarder missing, or in a folder a standard user can write, nothing is sent and <see cref="OutputTestReport.Refusal"/> says why
    /// and what to install. The config trust check is the Forwarder's own.
    /// </summary>
    public static OutputTestReport RunViaForwarder(string configPath, CompanionPassThroughOptions? options = null)
    {
        var text = new StringWriter();
        int code = CompanionPassThrough.Run(CompanionNames.Forwarder, new[] { "--test-outputs", "--json", "--config", configPath },
            text, TextReader.Null, options);
        string said = text.ToString();
        if (FromJson(said) is { } report) return report;
        string refusal = said.Trim().Length > 0 ? said.Trim() : $"The Forwarder gave no answer (exit code {code}).";
        return new OutputTestReport("", Array.Empty<OutputTestResult>(), "Needs the Forwarder: " + refusal);
    }
}
