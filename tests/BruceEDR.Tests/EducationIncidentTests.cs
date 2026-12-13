using System.Net;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using BruceEDR.Education;
using BruceEDR.Hosting;
using BruceEDR.Replay;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// The ten shipped education incidents as replay scenarios: they load, they detect what they say through the real engine
/// and the shipped rule packs, and they carry nothing real. In the replay-alone collection because <c>rule:</c>
/// expectations need the regex budget a busy parallel run cannot promise.
/// </summary>
[Collection(ReplayAloneCollection.Name)]
public sealed class EducationIncidentTests
{
    private static string Dir() => TeachingFixtures.RepoFile("Replay", "scenarios", "education");

    private static IReadOnlyList<ExerciseIncident> Shipped()
    {
        var list = ExerciseCatalog.LoadDirectory(Dir(), out var problems);
        Assert.True(problems.Count == 0, string.Join("\n", problems));
        return list;
    }

    [Fact]
    public void Ten_incidents_load_numbered_one_to_ten_with_one_false_positive_control()
    {
        var list = Shipped();
        Assert.Equal(Enumerable.Range(1, 10), list.Select(i => i.Number));
        Assert.Single(list, i => i.Info.FalsePositive);
        Assert.Equal(10, list.Select(i => i.Id).Distinct().Count());
        Assert.All(list, i => Assert.StartsWith("edu-" + i.Number.ToString("00"), i.Id));
        Assert.Contains(list, i => i.Info.Recovery.DamageAt is not null);   // at least one puts data at risk, so RPO is scored
    }

    [Fact]
    public void Every_incident_passes_the_self_test_with_the_shipped_rules()
    {
        var w = new StringWriter();
        int exit = SelfTest.Run(TeachingFixtures.RepoFile("rules", "detection"), Dir(), w, allowEmpty: true);
        string output = w.ToString();
        Assert.True(exit == 0, output);
        Assert.Equal(10, Regex.Matches(output, @"\.jsonl\s+PASS").Count);
        Assert.DoesNotContain("warning:", output);
    }

    [Fact]
    public void Every_attack_states_its_verdicts_and_names_shipped_rules_on_the_process_they_score()
    {
        var shipped = TeachingFixtures.ShippedRules().Rules.Select(r => r.Id).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var i in Shipped())
        {
            var expect = i.Scenario.Expect;
            Assert.All(expect, e => Assert.True(Expectation.IsWellFormed(e, out var err), $"{i.Id}: {e}: {err}"));
            if (i.Info.FalsePositive)
            {
                Assert.Contains(expect, e => e.StartsWith("warn:", StringComparison.Ordinal));
                // Every process in the control is asserted never to reach a contain verdict.
                foreach (int pid in i.Scenario.Events.Select(s => s.Signal.Pid).Distinct())
                    Assert.Contains($"no-quarantine:pid={pid}", expect);
                continue;
            }
            Assert.Contains(expect, e => e.StartsWith("quarantine:", StringComparison.Ordinal));
            var packRules = expect.Where(e => e.StartsWith("rule:", StringComparison.Ordinal) && !e.StartsWith("rule:builtin-", StringComparison.Ordinal)).ToList();
            Assert.True(packRules.Count >= 1, i.Id + " names no rule from the shipped packs");
            Assert.All(packRules, e =>
            {
                Assert.Contains(":pid=", e);
                Assert.Contains(e["rule:".Length..e.IndexOf(":pid=", StringComparison.Ordinal)], shipped);
            });
        }
    }

    [Fact]
    public void The_incidents_use_only_documentation_addresses_and_example_names_and_no_dashes()
    {
        var docNets = new[] { "192.0.2.", "198.51.100.", "203.0.113." };
        foreach (var f in Directory.GetFiles(Dir(), "*.jsonl"))
        {
            string text = File.ReadAllText(f);
            Assert.DoesNotContain('\u2014', text);
            Assert.DoesNotContain('\u2013', text);
            var scenario = TraceFormat.Load(f);
            foreach (var sig in scenario.Events.Select(e => e.Signal))
            {
                if (sig.RemoteAddress is { } ip)
                    Assert.True(IPAddress.TryParse(ip, out _) && docNets.Any(n => ip.StartsWith(n, StringComparison.Ordinal)), $"{Path.GetFileName(f)}: {ip}");
                if (sig.Domain is { } d)
                    Assert.Matches(@"(^|\.)example\.(org|net|com)$", d);
            }
            foreach (Match m in Regex.Matches(text, @"https?://([^/\s""']+)"))
            {
                string host = m.Groups[1].Value;
                Assert.True(docNets.Any(n => host.StartsWith(n, StringComparison.Ordinal)) || Regex.IsMatch(host, @"(^|\.)example\.(org|net|com)$"), $"{Path.GetFileName(f)}: {host}");
            }
        }
    }

    [Fact]
    public void The_installer_removes_each_shipped_incident_by_name_before_writing_it()
    {
        XNamespace wix = "http://wixtoolset.org/schemas/v4/wxs";
        var doc = XDocument.Load(TeachingFixtures.RepoFile("installer", "Package.wxs"));
        var dir = doc.Descendants(wix + "Directory").Single(d => (string?)d.Attribute("Id") == "ShippedEducationDir");
        Assert.Equal("education", (string?)dir.Attribute("Name"));
        Assert.Equal("ShippedScenariosDir", (string?)dir.Parent!.Attribute("Id"));
        var removed = doc.Descendants(wix + "RemoveFile").Where(r => (string?)r.Attribute("Directory") == "ShippedEducationDir")
            .Select(r => (string)r.Attribute("Name")!).OrderBy(n => n, StringComparer.Ordinal);
        var files = Directory.GetFiles(Dir(), "*.jsonl").Select(Path.GetFileName).Select(n => n!).OrderBy(n => n, StringComparer.Ordinal);
        Assert.Equal(files, removed);
    }

}
