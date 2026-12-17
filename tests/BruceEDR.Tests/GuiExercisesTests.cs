using BruceEDR.Core;
using BruceEDR.Education;
using BruceEDR.Gui.ViewModels;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// The Exercises page (gui/.../ViewModels/Learn/ExercisesViewModel.cs), run without WPF: the shipped incidents and rule packs
/// through a fake source, a manual clock whose wait is the moment a test acts, and the page's own row buttons. In the
/// replay-alone collection with the other tests that play the shipped incidents through the shipped rules.
/// </summary>
[Collection(ReplayAloneCollection.Name)]
public sealed class GuiExercisesTests
{
    private const string MachineGuid = "6f1c2a7e-0d4b-4e1f-9a3c-55c0e1d2b3a4";

    private sealed class FakeSource : IExerciseSource
    {
        public Dictionary<string, string> Texts { get; } = new();
        public Dictionary<string, byte[]> Bytes { get; } = new();
        public int MachineReads { get; private set; }

        public ExerciseLibrary Load()
        {
            var incidents = ExerciseCatalog.LoadDirectory(TeachingFixtures.RepoFile("Replay", "scenarios", "education"), out var problems);
            return new ExerciseLibrary(incidents, problems, TeachingFixtures.ShippedRules(), "");
        }
        public MachineIdentity Machine() { MachineReads++; return new MachineIdentity(MachineIdentifier.Derive(MachineGuid), false); }
        public string Version => "3.8.0";
        public string ReportFolder => @"C:\Users\lab\Documents\BruceEDR exercises";
        public string? WriteText(string path, string text) { Texts[path] = text; return null; }
        public string? WriteBytes(string path, byte[] bytes) { Bytes[path] = bytes; return null; }
    }

    /// <summary>A page whose clock moves only when the player waits, and whose wait first lets <paramref name="act"/> do something.</summary>
    private static (ExercisesViewModel Vm, ManualClock Clock, FakeSource Source) Page(Action<ExercisesViewModel>? act)
    {
        var clock = new ManualClock(new DateTime(2026, 12, 13, 9, 0, 0, DateTimeKind.Utc));
        var source = new FakeSource();
        ExercisesViewModel? vm = null;
        vm = new ExercisesViewModel(source, post: a => a(), clock: clock, delay: (t, ct) =>
        {
            clock.Advance(t);
            act?.Invoke(vm!);
            return Task.CompletedTask;
        });
        return (vm, clock, source);
    }

    [Fact]
    public async Task Changing_mode_remembers_the_incident_and_speed_without_starting_the_clock()
    {
        var (vm, _, _) = Page(null);
        await vm.EnsureLoadedAsync();
        Assert.True(vm.FullSession);
        Assert.Contains("1 false alarm.", vm.ChoiceDetail);
        vm.SingleSession = true;
        Assert.Equal("Start incident 1", vm.StartLabel);
        vm.SelectedChoice = vm.Choices[3];
        vm.SelectedSpeed = vm.Speeds[2];
        vm.FullSession = true;
        Assert.Null(vm.SelectedChoice!.Incident);
        vm.SingleSession = true;
        Assert.Equal(3, vm.SelectedChoice!.Incident);
        Assert.Contains("5 seconds", vm.SpeedHint);
        Assert.True(vm.IsChoosing);
    }

    [Fact]
    public async Task The_page_offers_the_whole_set_and_each_incident_and_starts_with_the_whole_set()
    {
        var (vm, _, _) = Page(null);
        Assert.False(vm.CanStart);
        await vm.EnsureLoadedAsync();

        Assert.True(vm.IsChoosing);
        var catalog = ExerciseCatalog.LoadDirectory(TeachingFixtures.RepoFile("Replay", "scenarios", "education"), out _);
        int starter = ExerciseCatalog.StarterSet(catalog).Count;   // "the whole set" is the starter set; the rest are offered one by one
        Assert.Equal(10, starter);
        Assert.Equal($"{catalog.Count} incidents are ready.", vm.LoadLine);
        Assert.Equal(catalog.Count + 1, vm.Choices.Count);
        Assert.Null(vm.Choices[0].Incident);
        Assert.Equal($"The whole set: {starter} incidents", vm.Choices[0].Label);
        Assert.Same(vm.Choices[0], vm.SelectedChoice);
        Assert.Contains("earns the PDF certificate", vm.ChoiceDetail);
        Assert.StartsWith("Incident 1: ", vm.Choices[1].Label);
        Assert.Equal(new[] { 1, 2, 5, 10, 20, 50, 100 }, vm.Speeds.Select(s => s.Value));
        Assert.True(vm.CanStart);
    }

    [Fact]
    public async Task One_incident_worked_from_the_page_is_contained_and_reported_with_its_walkthrough_but_earns_no_certificate()
    {
        var seenBlind = new List<string>();
        int step = 0;
        var (vm, _, source) = Page(page =>
        {
            var row = page.Incidents[0];
            if (!row.Closed) seenBlind.Add(row.Heading);
            if (!row.CanAct || !row.AlertLine.StartsWith("First alert", StringComparison.Ordinal)) return;
            // One action a tick, like a person reading the console between clicks.
            switch (step++)
            {
                case 0: row.AcknowledgeCommand.Execute(null); break;
                case 1: row.TriageCommand.Execute(null); break;
                case 2:
                    var right = page.IncidentRightAnswer(1);
                    row.SelectedContain = ExercisesViewModel.ContainOptions.Single(o => o.Action == right.Action);
                    if (right.Pid is { } pid) row.SelectedProcess = row.Processes.Single(p => p.Pid == pid);
                    row.ContainCommand.Execute(null);
                    break;
                case 3: row.RecoverCommand.Execute(null); break;
            }
        });
        await vm.EnsureLoadedAsync();
        vm.SelectedChoice = vm.Choices.Single(c => c.Incident == 1);
        vm.SelectedSpeed = vm.Speeds.Single(s => s.Value == 10);
        await vm.StartAsync();

        Assert.True(vm.IsReport);
        Assert.NotEmpty(seenBlind);
        Assert.All(seenBlind, h => Assert.Equal("Incident 1", h));                 // the title names the attack: hidden while it plays
        Assert.StartsWith("Incident 1: ", vm.Incidents[0].Heading);                 // and shown once it is over
        var report = Assert.Single(vm.IncidentReports);
        Assert.Equal("contained with the right action", report.Outcome);
        Assert.Equal("safe", report.Level);
        Assert.Contains(report.Walkthrough, w => w.Who == "you" && w.Text.Contains("acknowledged", StringComparison.Ordinal));
        Assert.Contains(report.Walkthrough, w => w.Text.StartsWith("Did not happen, you contained it first", StringComparison.Ordinal) || w.Text.Contains("Attack starts.", StringComparison.Ordinal));
        Assert.Contains(report.Facts, f => f.Name == "Time to contain" && f.Value != "none");
        Assert.Equal(7, vm.GradeParts.Count);
        Assert.Contains(vm.GradeParts, p => p.Name == "Right containment" && p.Score == "20.0 / 20");
        Assert.Equal(5, vm.Bands.Count);
        Assert.Contains(vm.SetMetrics, m => m.Name == "Attacks you contained" && m.Value == "1 of 1");
        Assert.Equal(ExerciseReportBuilder.Glossary.Count, vm.Explanations.Count);
        Assert.Equal(ExerciseReportBuilder.HonestyNote, vm.Honesty);

        Assert.False(vm.CanSaveCertificate);
        Assert.Contains("A certificate is for the whole set", vm.CertificateLine);
        await vm.SaveCertificateAsync(@"C:\out\c.pdf");
        Assert.Empty(source.Bytes);
        await vm.SaveReportAsync(@"C:\out\r.md");
        Assert.StartsWith("# BruceEDR exercise report", source.Texts[@"C:\out\r.md"]);
        Assert.Equal(@"Report saved: C:\out\r.md", vm.SaveLine);

        // The console window's buffer got the whole stream, the learner's actions included.
        vm.Feed.Flush();
        Assert.Contains(vm.Feed.Lines, l => l.Kind == "you" && l.Event.Contains("contained with", StringComparison.Ordinal));
        Assert.Contains(vm.Feed.Lines, l => l.Verdict.Length > 0);
    }

    [Fact]
    public async Task The_whole_set_ended_early_is_graded_honestly_and_its_certificate_carries_the_machine_id_and_verifies()
    {
        int ticks = 0;
        var (vm, _, source) = Page(page => { if (++ticks == 3) page.FinishCommand.Execute(null); });
        await vm.EnsureLoadedAsync();
        Assert.Null(vm.SelectedChoice!.Incident);
        await vm.StartAsync();

        Assert.True(vm.IsReport);
        Assert.Equal("F", vm.Grade);
        Assert.Equal("threat", vm.GradeLevel);
        Assert.Contains(vm.SetMetrics, m => m.Name == "Missed attacks" && m.Value == "9");
        Assert.Equal(10, vm.IncidentReports.Count);   // the whole set is the starter set of ten, however many incidents ship
        Assert.All(vm.Incidents, r => Assert.StartsWith($"Incident {r.Number}: ", r.Heading));

        string id = MachineIdentifier.Derive(MachineGuid);
        Assert.StartsWith($"Machine ID {id}: a salted hash of this PC's Windows ID", vm.MachineLine);
        Assert.Contains("No name, user name, computer name or hardware detail", vm.MachineLine);
        Assert.True(vm.CanSaveCertificate);
        Assert.Contains("--verify-certificate", vm.CertificateLine);

        await vm.SaveCertificateAsync(@"C:\out\cert.pdf");
        var (check, _, cert) = CertificatePdf.Verify(source.Bytes[@"C:\out\cert.pdf"]);
        Assert.Equal(CertificateCheck.Valid, check);
        Assert.Equal(id, cert!.MachineId);
        Assert.Equal("F", cert.Letter);
        Assert.Equal("Certificate saved: C:\\out\\cert.pdf.", vm.SaveLine);
        Assert.Equal(1, source.MachineReads);
        Assert.Equal("exercise-certificate-20261213-090000.pdf".Length, vm.SuggestedCertificateName.Length);

        vm.NewExerciseCommand.Execute(null);
        Assert.True(vm.IsChoosing);
        Assert.Empty(vm.Incidents);
    }

    [Fact]
    public async Task A_containment_on_one_process_needs_the_process_picked_and_pause_stops_the_exercise_clock()
    {
        int ticks = 0;
        string? pausedAt = null, laterWhilePaused = null;
        var (vm, _, _) = Page(page =>
        {
            ticks++;
            var row = page.Incidents[0];
            if (ticks == 2)
            {
                row.SelectedContain = ExercisesViewModel.ContainOptions.Single(o => o.Action == ContainmentAction.KillProcess);
                row.SelectedProcess = null;
                row.ContainCommand.Execute(null);
            }
            if (ticks == 3) { page.PauseCommand.Execute(null); pausedAt = page.SetClock; }
            if (ticks == 8) laterWhilePaused = page.SetClock;
            if (ticks == 9) page.FinishCommand.Execute(null);
        });
        await vm.EnsureLoadedAsync();
        vm.SelectedChoice = vm.Choices.Single(c => c.Incident == 1);
        await vm.StartAsync();

        Assert.NotNull(pausedAt);
        Assert.Equal(pausedAt, laterWhilePaused);
        Assert.True(vm.IsReport);
        // The page refused the containment itself and said what to do; the session recorded no action for it.
        Assert.DoesNotContain(vm.IncidentReports[0].Walkthrough, w => w.Who == "you");
    }

    [Fact]
    public async Task An_exercise_that_fails_returns_to_the_choice_and_says_it_was_not_graded()
    {
        var (vm, _, _) = Page(_ => throw new InvalidOperationException("the clock broke"));
        await vm.EnsureLoadedAsync();
        vm.SelectedChoice = vm.Choices.Single(c => c.Incident == 2);
        await vm.StartAsync();

        Assert.True(vm.IsChoosing);
        Assert.Empty(vm.Incidents);
        Assert.Equal("The exercise stopped with an error, so it was not graded: the clock broke", vm.LoadLine);
        Assert.Equal("threat", vm.LoadLevel);
        Assert.True(vm.CanStart);
    }

    [Fact]
    public void The_six_containments_are_in_plain_words_and_the_three_that_act_on_one_process_say_so()
    {
        Assert.Equal(Enum.GetValues<ContainmentAction>(), ExercisesViewModel.ContainOptions.Select(o => o.Action));
        foreach (var o in ExercisesViewModel.ContainOptions)
        {
            Assert.Equal(ExerciseCatalog.NeedsPid(o.Action), o.NeedsProcess);
            Assert.False(o.Label.Contains(o.Action.ToString(), StringComparison.Ordinal), "the label is words, not the enum name");
        }
    }
}

internal static class ExercisesTestExtensions
{
    /// <summary>The first containment the scenario accepts, read from the shipped incident.</summary>
    public static AcceptedContainment IncidentRightAnswer(this ExercisesViewModel page, int number)
    {
        var all = ExerciseCatalog.LoadDirectory(TeachingFixtures.RepoFile("Replay", "scenarios", "education"), out var problems);
        Assert.Empty(problems);
        return all.Single(i => i.Number == number).Info.Accept[0];
    }
}
