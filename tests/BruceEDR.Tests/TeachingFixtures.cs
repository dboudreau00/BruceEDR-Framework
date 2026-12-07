using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Replay;

namespace BruceEDR.Tests;

/// <summary>
/// Shared plumbing for the tests that guard what the product teaches: the shipped scenarios and the shipped
/// rule packs are replayed through the real engine, and the documents are read as text. Files are source
/// data, so they are found by walking up from the test binary, and not finding them is a failure.
/// </summary>
internal static class TeachingFixtures
{
    public static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        for (int i = 0; i < 12 && dir is not null; i++, dir = dir.Parent)
            if (File.Exists(Path.Combine(dir.FullName, "BruceEDR.sln"))) return dir.FullName;
        throw new DirectoryNotFoundException("BruceEDR.sln was not found within 12 directories above " + AppContext.BaseDirectory);
    }

    public static string RepoFile(params string[] parts) => Path.Combine(new[] { RepoRoot() }.Concat(parts).ToArray());

    public static RuleSet ShippedRules() => RuleEngine.LoadDirectory(RepoFile("rules", "detection"));

    /// <summary>The engine after a scenario has been replayed through it, with the shipped rule pack unless told otherwise.</summary>
    public sealed record Replayed(DetectionEngine Engine, TraceScenario Scenario, IReadOnlyList<DetectionResult> Verdicts);

    public static Replayed Replay(string scenarioPath, RuleSet? rules, int warn = 40, int contain = 70)
    {
        var scenario = TraceFormat.Load(scenarioPath, out _);
        return Replay(scenario, rules, warn, contain);
    }

    public static Replayed Replay(TraceScenario scenario, RuleSet? rules, int warn = 40, int contain = 70)
    {
        var clock = new ManualClock(scenario.StartUtc);
        var engine = new DetectionEngine(
            new EngineOptions
            {
                WarnThreshold = warn,
                QuarantineThreshold = contain,
                CorrelationWindow = TimeSpan.FromSeconds(30),
                TrustDiscount = 30
            },
            _ => false,
            new EngineDependencies
            {
                Clock = clock,
                Tree = new ProcessTree(clock),
                Beacons = new BeaconAnalyzer(clock),
                Rules = rules is null ? null : new RuleEngine(rules)
            });

        var verdicts = new List<DetectionResult>();
        var cursor = TimeSpan.Zero;
        foreach (var step in scenario.Events)
        {
            if (step.At > cursor) { clock.Advance(step.At - cursor); cursor = step.At; }
            verdicts.AddRange(engine.Ingest(step.Signal));
        }
        return new Replayed(engine, scenario, verdicts);
    }
}
