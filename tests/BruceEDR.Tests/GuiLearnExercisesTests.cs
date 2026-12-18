using BruceEDR.Core;
using BruceEDR.Education;
using BruceEDR.Gui.ViewModels;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// The Exercises page in module mode (gui/.../ViewModels/Learn/ExercisesViewModel.cs): the starter set and the four modules
/// beside the single incident, a whole module played through ExerciseSession.ForModule that earns the module certificate, a single
/// incident that is practice and never does, and the result remembered once through the progress file the command line writes.
/// The existing behaviour is in GuiExercisesTests. In the replay-alone collection with the other tests that play shipped incidents.
/// </summary>
[Collection(ReplayAloneCollection.Name)]
public sealed class GuiLearnExercisesTests : IDisposable
{
    private const string MachineGuid = "6f1c2a7e-0d4b-4e1f-9a3c-55c0e1d2b3a4";
    private readonly FakeProgress _store = new();

    public void Dispose() => _store.Dispose();

    private sealed class FakeSource : IExerciseSource
    {
        private readonly FakeProgress _progress;
        public FakeSource(FakeProgress progress) => _progress = progress;
        /// <summary>When set, only incidents with these numbers are installed.</summary>
        public Func<int, bool>? Installed { get; init; }
        public Dictionary<string, byte[]> Bytes { get; } = new();

        public ExerciseLibrary Load()
        {
            var all = ExerciseCatalog.LoadDirectory(TeachingFixtures.RepoFile("Replay", "scenarios", "education"), out var problems);
            var incidents = Installed is null ? all : all.Where(i => Installed(i.Number)).ToList();
            return new ExerciseLibrary(incidents, problems, TeachingFixtures.ShippedRules(), "");
        }
        public MachineIdentity Machine() => new(MachineIdentifier.Derive(MachineGuid), false);
        public string Version => "3.10.0";
        public string ReportFolder => @"C:\Users\lab\Documents\BruceEDR exercises";
        public string? WriteText(string path, string text) => null;
        public string? WriteBytes(string path, byte[] bytes) { Bytes[path] = bytes; return null; }
        public IEducationProgress? Progress => _progress;
    }

    /// <summary>A source that keeps no progress: it does not implement the member at all.</summary>
    private sealed class SourceWithoutProgress : IExerciseSource
    {
        public ExerciseLibrary Load() => new(ExerciseCatalog.LoadDirectory(TeachingFixtures.RepoFile("Replay", "scenarios", "education"), out var p), p, TeachingFixtures.ShippedRules(), "");
        public MachineIdentity Machine() => new(MachineIdentifier.Derive(MachineGuid), false);
        public string Version => "3.10.0";
        public string ReportFolder => "";
        public string? WriteText(string path, string text) => null;
        public string? WriteBytes(string path, byte[] bytes) => null;
    }

    private (ExercisesViewModel Vm, FakeSource Source) Page(Action<ExercisesViewModel>? act = null, Func<int, bool>? installed = null)
    {
        var clock = new ManualClock(new DateTime(2026, 12, 17, 9, 0, 0, DateTimeKind.Utc));
        var source = new FakeSource(_store) { Installed = installed };
        ExercisesViewModel? vm = null;
        vm = new ExercisesViewModel(source, post: a => a(), clock: clock, delay: (t, ct) =>
        {
            clock.Advance(t);
            act?.Invoke(vm!);
            return Task.CompletedTask;
        });
        return (vm, source);
    }

    private static Action<ExercisesViewModel> Finishing(int atTick)
    {
        int ticks = 0;
        return page => { if (++ticks == atTick) page.FinishCommand.Execute(null); };
    }

    private static IReadOnlyList<ExerciseIncident> Catalog()
        => ExerciseCatalog.LoadDirectory(TeachingFixtures.RepoFile("Replay", "scenarios", "education"), out _);

    // -------------------------------------------------------------- choosing

    [Fact]
    public async Task The_page_offers_the_starter_set_and_the_four_modules_with_the_incident_count_from_the_catalog()
    {
        var (vm, _) = Page();
        Assert.Empty(vm.ModuleChoices);
        await vm.EnsureLoadedAsync();

        var catalog = Catalog();
        Assert.Equal(new[] { "Starter set", "Beginner", "Intermediate", "Advanced", "Mastery" }, vm.ModuleChoices.Select(c => c.Label));
        Assert.Equal($"{ExerciseCatalog.StarterSet(catalog).Count} incidents", vm.ModuleChoices[0].CardText);
        foreach (var m in Modules.All)
        {
            var choice = vm.ModuleChoices.Single(c => c.Id == m.Id);
            int n = Modules.IncidentsOf(m, catalog).Count;
            Assert.Equal(n == 1 ? "1 incident" : $"{n} incidents", choice.CardText);
            Assert.Equal(n, choice.IncidentCount);
            Assert.True(choice.Available);
            Assert.Contains($"{m.Name} module certificate", choice.Detail);
        }
        Assert.Same(vm.ModuleChoices[0], vm.SelectedModuleChoice);
        Assert.True(vm.FullSession);
        // The starter set reads as it always did.
        Assert.Equal("Start full exercise", vm.StartLabel);
        Assert.Contains("earns the PDF certificate", vm.ChoiceDetail);
        Assert.Equal(catalog.Count + 1, vm.Choices.Count);
    }

    [Fact]
    public async Task Choosing_a_module_changes_the_start_button_and_the_detail_and_a_single_incident_still_works_beside_it()
    {
        var (vm, _) = Page();
        await vm.EnsureLoadedAsync();

        vm.SelectedModuleChoice = vm.ModuleChoices.Single(c => c.Id == "advanced");
        Assert.Equal("Start the Advanced module", vm.StartLabel);
        Assert.Contains("Advanced module certificate", vm.ChoiceDetail);
        Assert.True(vm.CanStart);

        vm.SingleSession = true;
        Assert.Equal("Start incident 1", vm.StartLabel);
        Assert.Contains("difficulty", vm.ChoiceDetail);
        vm.FullSession = true;
        Assert.Equal("Start the Advanced module", vm.StartLabel);          // the module choice is remembered
        Assert.True(vm.IsChoosing);
    }

    [Fact]
    public async Task A_module_with_no_incident_installed_says_so_and_cannot_start()
    {
        var (vm, _) = Page(installed: n => n < 18);          // no Mastery incident
        await vm.EnsureLoadedAsync();

        var mastery = vm.ModuleChoices.Single(c => c.Id == "mastery");
        Assert.Equal("0 incidents", mastery.CardText);
        Assert.False(mastery.Available);
        vm.SelectedModuleChoice = mastery;
        Assert.False(vm.CanStart);
        Assert.Equal("No incident of the Mastery module is installed, so it cannot be played.", vm.ChoiceDetail);
        vm.SelectedModuleChoice = vm.ModuleChoices.Single(c => c.Id == "beginner");
        Assert.True(vm.CanStart);
    }

    // -------------------------------------------------------------- a whole module

    [Fact]
    public async Task A_whole_module_is_played_as_that_module_remembered_once_and_its_certificate_carries_the_module_name()
    {
        var (vm, source) = Page(Finishing(3));
        int recorded = 0;
        vm.ProgressRecorded += (_, _) => recorded++;
        await vm.EnsureLoadedAsync();
        vm.SelectedModuleChoice = vm.ModuleChoices.Single(c => c.Id == "beginner");
        await vm.StartAsync();

        var beginner = Modules.IncidentsOf(Modules.Of(Difficulty.Beginner), Catalog());
        Assert.True(vm.IsReport);
        Assert.StartsWith("BruceEDR Beginner module: ", vm.ReportHeadline);
        Assert.DoesNotContain("(part of the set)", vm.ReportHeadline);
        Assert.Equal(beginner.Count, vm.IncidentReports.Count);
        Assert.Equal(beginner.Select(i => i.Number), vm.Incidents.Select(r => r.Number));
        vm.Feed.Flush();
        Assert.Contains(vm.Feed.Lines, l => l.Event.Contains("the Beginner module", StringComparison.Ordinal));

        // The certificate: this is a whole module, so there is one, and it names the module.
        Assert.True(vm.CanSaveCertificate);
        Assert.Contains("You played the whole Beginner module", vm.CertificateLine);
        Assert.Contains("--verify-certificate", vm.CertificateLine);
        await vm.SaveCertificateAsync(@"C:\out\beginner.pdf");
        var (check, _, cert) = CertificatePdf.Verify(source.Bytes[@"C:\out\beginner.pdf"]);
        Assert.Equal(CertificateCheck.Valid, check);
        Assert.Equal("BruceEDR Beginner module", cert!.SetName);
        Assert.Equal(beginner.Count, cert.Incidents);
        Assert.Equal(MachineIdentifier.Derive(MachineGuid), cert.MachineId);

        // Remembered once: each incident's grade, and the module result.
        Assert.Equal(1, recorded);
        var (report, module) = Assert.Single(_store.Reports);
        Assert.Equal("beginner", module!.Id);
        Assert.Equal("beginner", report.ModuleId);
        Assert.True(report.FullSet);
        var progress = _store.Load();
        Assert.True(progress.Modules.ContainsKey("beginner"));
        Assert.Equal(beginner.Select(i => i.Number).OrderBy(n => n), progress.Incidents.Keys.OrderBy(n => n));
        Assert.Equal("Your Beginner module result is saved on this PC.", vm.ProgressLine);
        Assert.Equal("safe", vm.ProgressLevel);
        Assert.True(progress.Status(Modules.Of(Difficulty.Beginner), LearnTestKit.Library.Lessons, Catalog()).CertificateIssued);

        // Starting over clears the line and does not record anything again.
        vm.NewExerciseCommand.Execute(null);
        Assert.Equal("", vm.ProgressLine);
        Assert.Single(_store.Reports);
    }

    [Fact]
    public async Task One_incident_is_practice_it_is_remembered_as_that_incident_and_never_earns_a_module_certificate()
    {
        var (vm, source) = Page(Finishing(3));
        await vm.EnsureLoadedAsync();
        vm.SelectedChoice = vm.Choices.Single(c => c.Incident == 13);      // an incident outside the starter set
        await vm.StartAsync();

        Assert.True(vm.IsReport);
        Assert.False(vm.CanSaveCertificate);
        Assert.Contains("A certificate is for the whole set or a whole module", vm.CertificateLine);
        await vm.SaveCertificateAsync(@"C:\out\none.pdf");
        Assert.Empty(source.Bytes);

        var (report, module) = Assert.Single(_store.Reports);
        Assert.Null(module);
        Assert.False(report.FullSet);
        Assert.Null(report.ModuleId);
        var progress = _store.Load();
        Assert.Empty(progress.Modules);
        Assert.Equal(new[] { 13 }, progress.Incidents.Keys);
        Assert.Equal("Your result is saved on this PC.", vm.ProgressLine);
    }

    [Fact]
    public async Task The_starter_set_is_played_as_before_with_its_own_certificate_and_no_module_result()
    {
        var (vm, source) = Page(Finishing(3));
        await vm.EnsureLoadedAsync();
        Assert.Null(vm.SelectedChoice!.Incident);
        await vm.StartAsync();

        Assert.True(vm.IsReport);
        Assert.StartsWith(ExerciseCatalog.StarterSetName + ": ", vm.ReportHeadline);
        Assert.Equal(ExerciseCatalog.StarterSetLastNumber, vm.IncidentReports.Count);
        Assert.True(vm.CanSaveCertificate);
        Assert.Contains("You played the whole set", vm.CertificateLine);
        await vm.SaveCertificateAsync(@"C:\out\set.pdf");
        Assert.Equal("BruceEDR starter set", CertificatePdf.Verify(source.Bytes[@"C:\out\set.pdf"]).Certificate!.SetName);

        var (_, module) = Assert.Single(_store.Reports);
        Assert.Null(module);                                                      // the starter set is no module
        var progress = _store.Load();
        Assert.Empty(progress.Modules);
        Assert.Equal(ExerciseCatalog.StarterSetLastNumber, progress.Incidents.Count);
    }

    [Fact]
    public async Task A_result_that_cannot_be_saved_is_said_in_a_sentence_and_the_report_is_still_there()
    {
        _store.FailWith = "the disk is full";
        var (vm, _) = Page(Finishing(3));
        int recorded = 0;
        vm.ProgressRecorded += (_, _) => recorded++;
        await vm.EnsureLoadedAsync();
        vm.SelectedChoice = vm.Choices.Single(c => c.Incident == 2);
        await vm.StartAsync();

        Assert.True(vm.IsReport);
        Assert.Single(vm.IncidentReports);
        Assert.Equal("Your progress could not be saved: the disk is full", vm.ProgressLine);
        Assert.Equal("watch", vm.ProgressLevel);
        Assert.Equal(1, recorded);
        Assert.True(_store.Load().IsEmpty);
    }

    [Fact]
    public async Task A_source_that_keeps_no_progress_remembers_nothing_and_says_nothing()
    {
        var clock = new ManualClock(new DateTime(2026, 12, 17, 9, 0, 0, DateTimeKind.Utc));
        int ticks = 0;
        ExercisesViewModel? vm = null;
        vm = new ExercisesViewModel(new SourceWithoutProgress(), post: a => a(), clock: clock, delay: (t, ct) =>
        {
            clock.Advance(t);
            if (++ticks == 3) vm!.FinishCommand.Execute(null);
            return Task.CompletedTask;
        });
        await vm.EnsureLoadedAsync();
        vm.SelectedChoice = vm.Choices.Single(c => c.Incident == 1);
        await vm.StartAsync();

        Assert.True(vm.IsReport);
        Assert.Equal("", vm.ProgressLine);
    }

    [Fact]
    public async Task Remembering_the_result_runs_off_the_ui_thread()
    {
        using var ui = new UiThread();
        var (vm, _) = Page(Finishing(3));
        await ui.Run(async () =>
        {
            await vm.EnsureLoadedAsync();
            vm.SelectedChoice = vm.Choices.Single(c => c.Incident == 1);
            await vm.StartAsync();
        });

        Assert.True(vm.IsReport);
        Assert.NotEmpty(_store.Threads);
        Assert.DoesNotContain(ui.Id, _store.Threads);               // the progress file is written on a background task
        Assert.Contains("saved on this PC", vm.ProgressLine);
    }

    // -------------------------------------------------------------- what the Learn page hands over

    [Fact]
    public async Task An_incident_handed_over_before_the_page_has_loaded_is_chosen_when_it_has_and_nothing_starts()
    {
        var (vm, _) = Page();
        Assert.True(vm.ChooseIncident(13));
        Assert.Null(vm.SelectedChoice);                       // not loaded yet: it waits
        await vm.EnsureLoadedAsync();

        Assert.True(vm.SingleSession);
        Assert.Equal(13, vm.SelectedChoice!.Incident);
        Assert.Equal("Start incident 13", vm.StartLabel);
        Assert.Equal("Incident 13 is chosen. Press Start when you are ready.", vm.ChoiceNote);
        Assert.Equal("safe", vm.ChoiceNoteLevel);
        Assert.True(vm.IsChoosing);
        Assert.Empty(vm.Incidents);                           // chosen, not started
        Assert.Empty(_store.Reports);
    }

    [Fact]
    public async Task A_module_handed_over_is_chosen_whole_and_an_unknown_or_empty_one_says_so()
    {
        var (vm, _) = Page(installed: n => n < 18);
        await vm.EnsureLoadedAsync();
        vm.SingleSession = true;

        Assert.True(vm.ChooseModule("intermediate"));
        Assert.True(vm.FullSession);
        Assert.Equal("intermediate", vm.SelectedModuleChoice!.Id);
        Assert.StartsWith("The Intermediate module is chosen: ", vm.ChoiceNote);
        Assert.Equal("Start the Intermediate module", vm.StartLabel);

        Assert.True(vm.ChooseModule("mastery"));
        Assert.Equal("intermediate", vm.SelectedModuleChoice!.Id);   // the empty module was not chosen
        Assert.Equal("The Mastery module has no incident installed, so it cannot be played.", vm.ChoiceNote);
        Assert.Equal("watch", vm.ChoiceNoteLevel);

        Assert.True(vm.ChooseModule("elementary"));
        Assert.Equal("There is no module 'elementary' to choose.", vm.ChoiceNote);
        Assert.True(vm.ChooseIncident(99));
        Assert.Equal("There is no incident 99 to choose.", vm.ChoiceNote);
    }

    [Fact]
    public async Task A_choice_made_while_an_exercise_runs_is_refused_and_one_made_over_an_open_report_waits_for_a_new_exercise()
    {
        bool? refused = null;
        int ticks = 0;
        var (vm, _) = Page(page =>
        {
            ticks++;
            if (ticks == 2) refused = !page.ChooseIncident(3);
            if (ticks == 3) page.FinishCommand.Execute(null);
        });
        await vm.EnsureLoadedAsync();
        vm.SelectedChoice = vm.Choices.Single(c => c.Incident == 1);
        await vm.StartAsync();

        Assert.True(refused);
        Assert.Contains("An exercise is running", vm.ChoiceNote);
        Assert.Equal(1, vm.SelectedChoice!.Incident);

        // The report is open: the choice waits, so a report that was not saved is not thrown away.
        Assert.True(vm.IsReport);
        Assert.True(vm.ChooseModule("advanced"));
        Assert.True(vm.SelectedModuleChoice!.IsStarterSet);      // still what it was
        Assert.Contains("choose New exercise", vm.ActionLine);
        vm.NewExerciseCommand.Execute(null);
        Assert.True(vm.IsChoosing);
        Assert.Equal("advanced", vm.SelectedModuleChoice!.Id);
        Assert.True(vm.FullSession);
    }

    // -------------------------------------------------------------- the file

    [Fact]
    public void The_page_stays_free_of_the_machine_and_of_dashes_and_the_real_source_writes_progress_through_the_store()
    {
        string vm = File.ReadAllText(TeachingFixtures.RepoFile("gui", "BruceEDR.Gui", "ViewModels", "Learn", "ExercisesViewModel.cs"));
        foreach (var forbidden in new[] { "File.", "Directory.", "Process.Start", "HttpClient", "Registry", "Dispatcher", "MessageBox" })
            Assert.False(vm.Contains(forbidden, StringComparison.Ordinal), $"ExercisesViewModel.cs contains '{forbidden}'");
        Assert.Contains("ExerciseSession.ForModule(module, lib.Incidents, lib.Rules)", vm);
        Assert.Contains("ExerciseSession.ForStarterSet(lib.Incidents, lib.Rules)", vm);
        Assert.Contains("store.RecordReport(report, module)", vm);
        Assert.Contains("var module = report.FullSet ? session.Module : null;", vm);

        string source = File.ReadAllText(TeachingFixtures.RepoFile("gui", "BruceEDR.Gui", "Services", "ExerciseSource.cs"));
        Assert.Contains("new StoreProgress(AppPaths.DataRoot, AppLog.Info)", source);
        Assert.DoesNotContain(((char)0x2014).ToString(), vm);
        Assert.DoesNotContain(((char)0x2013).ToString(), vm);
    }
}
