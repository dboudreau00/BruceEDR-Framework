using System.Collections;
using System.Collections.Concurrent;
using System.Reflection;
using System.Windows.Input;
using BruceEDR.Education;
using BruceEDR.Gui.Services;
using BruceEDR.Gui.ViewModels;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// The Learn page (gui/.../ViewModels/Learn/LearnViewModel.cs and its children), run without WPF against a fake source: the four
/// module cards in each state, a module page, a lesson that is read and graded, a rule challenge that is written and checked,
/// the commands that move between them and hand an incident to the Exercises page, a source that fails, a folder that is broken,
/// and a UI thread that is never kept waiting. The real rule checker is in GuiLearnCheckerTests, which runs alone.
/// </summary>
public sealed class GuiLearnTests : IDisposable
{
    private readonly FakeProgress _store = new();
    private readonly List<IDisposable> _disposables = new();

    public void Dispose()
    {
        foreach (var d in _disposables) d.Dispose();
        _store.Dispose();
    }

    private sealed class FakeLearn : ILearnSource
    {
        private readonly LearnSource _real;
        private readonly ConcurrentQueue<int> _threads = new();
        private int _loads;

        public FakeLearn(FakeProgress store)
        {
            Store = store;
            _real = new LearnSource(store, GuiLearnSourceTests.Shipped());
            Library = LearnTestKit.Library;
            Grader = (c, _, _) => LearnTestKit.Grade(c, 85, true);
        }

        public FakeProgress Store { get; }
        public IEducationProgress Progress => Store;
        public LearnLibrary Library { get; set; }
        public Exception? LoadThrows { get; set; }
        /// <summary>When set, Load waits for it: a read that takes as long as a slow disk does.</summary>
        public ManualResetEventSlim? LoadGate { get; set; }
        public Func<RuleChallenge, string, CancellationToken, ChallengeGrade> Grader { get; set; }
        public string CertificateFolder => @"C:\Users\lab\Documents\BruceEDR exercises";
        public int Loads => Volatile.Read(ref _loads);
        public IReadOnlyCollection<int> Threads => _threads.ToArray();
        public ConcurrentQueue<string> Checked { get; } = new();

        public LearnLibrary Load()
        {
            _threads.Enqueue(Environment.CurrentManagedThreadId);
            Interlocked.Increment(ref _loads);
            LoadGate?.Wait();
            if (LoadThrows is not null) throw LoadThrows;
            return Library;
        }

        public ChallengeGrade Check(RuleChallenge challenge, string ruleText, CancellationToken cancel)
        {
            _threads.Enqueue(Environment.CurrentManagedThreadId);
            Checked.Enqueue(ruleText);
            return Grader(challenge, ruleText, cancel);
        }

        public IReadOnlyList<ChallengeEvent> Events(RuleChallenge challenge)
        {
            _threads.Enqueue(Environment.CurrentManagedThreadId);
            return _real.Events(challenge);
        }

        public RuleFileRead ReadRuleFile(string path)
        {
            _threads.Enqueue(Environment.CurrentManagedThreadId);
            return _real.ReadRuleFile(path);
        }
    }

    private (LearnViewModel Vm, FakeLearn Source) Page(Func<LearnConfirmation, Task<bool>>? confirmer = null, Func<string?>? picker = null,
        TimeSpan? checkLimit = null, Action<FakeLearn>? arrange = null)
    {
        var source = new FakeLearn(_store);
        arrange?.Invoke(source);
        var vm = new LearnViewModel(source, confirmer, picker, checkLimit);
        _disposables.Add(vm);
        return (vm, source);
    }

    private async Task<(LearnViewModel Vm, FakeLearn Source)> Loaded(Func<LearnConfirmation, Task<bool>>? confirmer = null, Func<string?>? picker = null,
        TimeSpan? checkLimit = null, Action<FakeLearn>? arrange = null)
    {
        var page = Page(confirmer, picker, checkLimit, arrange);
        await page.Vm.EnsureLoadedAsync();
        return page;
    }

    private static EducationModule Beginner => Modules.Of(Difficulty.Beginner);
    private static EducationModule Mastery => Modules.Of(Difficulty.Mastery);
    private static IReadOnlyList<ExerciseIncident> Incidents => LearnTestKit.Library.Incidents;
    private static IReadOnlyList<Lesson> LessonsOf(EducationModule m) => LessonCatalog.In(m, LearnTestKit.Library.Lessons);

    private void PassLesson(Lesson l) => _store.Direct.RecordLesson(LessonCatalog.Grade(l, LearnTestKit.RightAnswers(l)));
    private void Play(int number, int percent = 80, string grade = "B") => _store.Direct.RecordIncident(number, percent, grade);

    private void FinishModuleExceptTheExercise(EducationModule m)
    {
        foreach (var l in LessonsOf(m)) PassLesson(l);
        foreach (var i in Modules.IncidentsOf(m, Incidents)) Play(i.Number);
    }

    private static LearnLibrary Without(LearnLibrary l, EducationModule m) => l with
    {
        Lessons = l.Lessons.Where(x => x.Module.Level != m.Level).ToList(),
        Incidents = l.Incidents.Where(x => x.Module.Level != m.Level).ToList(),
    };

    private static async Task Eventually(Func<bool> condition)
    {
        for (int i = 0; i < 200 && !condition(); i++) await Task.Delay(25);
        Assert.True(condition(), "the page did not get there in five seconds");
    }

    // ================================================================== the home page

    [Fact]
    public async Task The_home_page_has_four_module_cards_in_order_with_counts_from_the_catalog()
    {
        var (vm, _) = await Loaded();
        var cards = vm.Home.Cards;

        Assert.True(vm.IsHome);
        Assert.Equal("Learn", vm.PageTitle);
        Assert.Equal(new[] { "Beginner", "Intermediate", "Advanced", "Mastery" }, cards.Select(c => c.Name));
        Assert.Equal(new[] { "beginner", "intermediate", "advanced", "mastery" }, cards.Select(c => c.Id));
        Assert.Equal(new[] { 1, 2, 3, 4 }, cards.Select(c => c.Number));
        foreach (var card in cards)
        {
            var m = Modules.All.Single(x => x.Id == card.Id);
            Assert.Equal(m.Audience, card.Audience);
            Assert.EndsWith(".", card.Audience);
            Assert.Equal(LessonsOf(m).Count, card.LessonCount);
            Assert.Equal(Modules.IncidentsOf(m, Incidents).Count, card.IncidentCount);
            Assert.Equal(m.Level == Difficulty.Mastery ? LearnTestKit.Library.Challenges.Count : 0, card.ChallengeCount);
            Assert.Contains($"{card.LessonCount} lesson", card.CountsLine);
            Assert.Contains($"{card.IncidentCount} incident", card.CountsLine);
            Assert.Equal(card.ChallengeCount > 0, card.CountsLine.Contains("rule challenge", StringComparison.Ordinal));
            Assert.Equal("Start", card.PrimaryLabel);
            Assert.Equal("Not started", card.StateText);
            Assert.Equal(0, card.ProgressFraction);
            Assert.Equal("No grade yet", card.BestGradeLine);
            Assert.False(card.CertificateEarned);
            Assert.StartsWith("Start the ", card.AutomationName);
        }
        Assert.Equal("Mastery", cards[3].Name);
        Assert.Contains("5 rule challenges", cards[3].CountsLine);
        Assert.Equal(cards.Select(c => c.Id == "beginner"), cards.Select(c => c.IsRecommended));   // the first step is in the first module
        Assert.Equal(EducationProgress.Empty.WhatNext(LearnTestKit.Library.Lessons, Incidents).Text, vm.Home.NextLine);
        Assert.Equal("Open the lesson", vm.Home.NextLabel);
        Assert.False(vm.Home.HasProgress);
        Assert.False(vm.HasProblems);
        Assert.Equal("safe", vm.LoadLevel);
        Assert.Equal(vm.LoadLine, vm.ReadyLine);                                           // the sentence under the hero
        Assert.EndsWith(" are ready.", vm.ReadyLine);
        Assert.Contains("rule challenges", vm.ReadyLine);
    }

    [Fact]
    public async Task A_card_says_Start_Continue_or_Review_by_where_the_learner_really_is()
    {
        var (vm, _) = await Loaded();
        var beginner = vm.Home.Cards[0];
        var lessons = LessonsOf(Beginner);
        var incidents = Modules.IncidentsOf(Beginner, Incidents);
        int total = lessons.Count + incidents.Count;

        // Opened a lesson, passed nothing: Continue.
        _store.Direct.RecordLessonRead(lessons[0].Id);
        await vm.RefreshProgressAsync();
        Assert.Equal(LearnModuleState.InProgress, beginner.State);
        Assert.Equal("Continue", beginner.PrimaryLabel);
        Assert.Equal("In progress", beginner.StateText);
        Assert.Equal("watch", beginner.StateLevel);
        Assert.Equal(0, beginner.LessonsPassed);

        // One lesson passed and one incident played: partway, with the best grade of what was played.
        PassLesson(lessons[0]);
        Play(incidents[0].Number, 91, "A");
        await vm.RefreshProgressAsync();
        Assert.Equal("Continue", beginner.PrimaryLabel);
        Assert.Equal(1, beginner.LessonsPassed);
        Assert.Equal(1, beginner.IncidentsDone);
        Assert.Equal($"2 of {total} done", beginner.ProgressLine);
        Assert.Equal(Math.Round(100.0 * 2 / total), beginner.ProgressPercent);
        Assert.Equal("A", beginner.BestGrade);
        Assert.Equal("Best grade: A (91%)", beginner.BestGradeLine);
        Assert.True(vm.Home.HasProgress);

        // Everything read and played, but the module exercise not yet: still Continue, and it says what is left.
        FinishModuleExceptTheExercise(Beginner);
        await vm.RefreshProgressAsync();
        Assert.Equal(1.0, beginner.ProgressFraction);
        Assert.Equal("Continue", beginner.PrimaryLabel);
        Assert.Equal(LearnModuleState.InProgress, beginner.State);
        Assert.False(beginner.CertificateEarned);
        Assert.Equal("Certificate not earned yet: play the whole module as one exercise", beginner.CertificateLine);
        Assert.Equal("Play the whole Beginner module as one exercise to earn its certificate.", vm.Home.NextLine);
        Assert.Equal("Play the Beginner module", vm.Home.NextLabel);

        // The module exercise finished: Review, with its certificate.
        _store.Direct.RecordModuleRun(Beginner, 96, "A");
        await vm.RefreshProgressAsync();
        Assert.Equal(LearnModuleState.Completed, beginner.State);
        Assert.Equal("Review", beginner.PrimaryLabel);
        Assert.Equal("Completed", beginner.StateText);
        Assert.Equal("safe", beginner.StateLevel);
        Assert.True(beginner.CertificateEarned);
        Assert.Equal("Certificate earned: grade A (96%)", beginner.CertificateLine);
        Assert.Equal("Best grade: A (96%)", beginner.BestGradeLine);
        Assert.StartsWith("Review the Beginner module.", beginner.AutomationName);
        Assert.Equal("Not started", vm.Home.Cards[1].StateText);                 // the other modules stay open and untouched
        Assert.True(vm.Home.Cards[1].IsRecommended);                              // and the next step moved on
    }

    [Fact]
    public async Task Mastery_is_not_finished_until_its_rule_challenges_are_passed()
    {
        var (vm, _) = await Loaded();
        var card = vm.Home.Cards[3];
        FinishModuleExceptTheExercise(Mastery);
        _store.Direct.RecordModuleRun(Mastery, 88, "B");
        await vm.RefreshProgressAsync();
        int challenges = LearnTestKit.Library.Challenges.Count;

        Assert.Equal(challenges, card.ChallengeCount);
        Assert.Equal(0, card.ChallengesPassed);
        Assert.Equal("Continue", card.PrimaryLabel);                              // lessons, incidents and exercise are done; the challenges are not
        Assert.Equal("In progress", card.StateText);

        foreach (var c in LearnTestKit.Library.Challenges.Take(challenges - 1))
            _store.Direct.RecordChallenge(new ChallengeResult(c.Id, 90, true, DateTime.UtcNow));
        await vm.RefreshProgressAsync();
        Assert.Equal("Continue", card.PrimaryLabel);
        Assert.Equal(challenges - 1, card.ChallengesPassed);

        _store.Direct.RecordChallenge(new ChallengeResult(LearnTestKit.Library.Challenges[^1].Id, 75, true, DateTime.UtcNow));
        await vm.RefreshProgressAsync();
        Assert.Equal("Review", card.PrimaryLabel);
        Assert.Equal(LearnModuleState.Completed, card.State);
        Assert.Equal(1.0, card.ProgressFraction);
    }

    [Fact]
    public async Task A_module_with_nothing_installed_is_not_offered_to_open()
    {
        var (vm, _) = await Loaded(arrange: s => s.Library = Without(LearnTestKit.Library, Beginner));
        var card = vm.Home.Cards[0];

        Assert.Equal(LearnModuleState.Unavailable, card.State);
        Assert.Equal("Not installed", card.StateText);
        Assert.Equal("Nothing is installed for this module yet.", card.CountsLine);
        Assert.False(card.OpenCommand.CanExecute(null));
        Assert.False(card.PlayCommand.CanExecute(null));
        Assert.Equal("The Beginner module is not installed", card.AutomationName);
        Assert.Equal("", card.ProgressLine);
        // The recommended step skips it.
        Assert.False(card.IsRecommended);
        Assert.True(vm.Home.Cards[1].IsRecommended);
        Assert.False(await vm.OpenModuleAsync("beginner"));                      // a link cannot open what is not there either
        Assert.Equal("The Beginner module has nothing installed yet.", vm.NoticeLine);
        Assert.True(vm.IsHome);
    }

    [Fact]
    public async Task The_what_next_button_does_what_the_line_says()
    {
        var (vm, _) = await Loaded();
        var lessons = LessonsOf(Beginner);
        var incidents = Modules.IncidentsOf(Beginner, Incidents);
        var asked = new List<int>();
        var modules = new List<string>();
        vm.PlayIncidentRequested += asked.Add;
        vm.PlayModuleRequested += modules.Add;

        // The first lesson.
        Assert.Equal($"Read the lesson \"{lessons[0].Title}\" in the Beginner module.", vm.Home.NextLine);
        Assert.True(vm.Home.NextCommand.CanExecute(null));
        vm.Home.NextCommand.Execute(null);
        Assert.True(vm.IsLesson);
        Assert.Equal(lessons[0].Id, vm.Lesson!.Id);

        // Every lesson passed: the first incident is played on the Exercises page.
        foreach (var l in lessons) PassLesson(l);
        await vm.RefreshProgressAsync();
        Assert.Equal($"Play incident {incidents[0].Number} in the Beginner module.", vm.Home.NextLine);
        Assert.Equal($"Play incident {incidents[0].Number}", vm.Home.NextLabel);
        vm.Home.NextCommand.Execute(null);
        await Eventually(() => asked.Count == 1);
        Assert.Equal(incidents[0].Number, asked[0]);
        Assert.True(vm.IsLesson);                                                  // handed over: this page did not start anything

        // Every incident played: the module exercise.
        foreach (var i in incidents) Play(i.Number);
        await vm.RefreshProgressAsync();
        vm.Home.NextCommand.Execute(null);
        await Eventually(() => modules.Count == 1);
        Assert.Equal("beginner", modules[0]);
    }

    [Fact]
    public async Task When_everything_else_is_done_the_next_step_is_the_first_rule_challenge_not_passed()
    {
        var (vm, _) = await Loaded();
        foreach (var m in Modules.All)
        {
            FinishModuleExceptTheExercise(m);
            _store.Direct.RecordModuleRun(m, 90, "A");
        }
        await vm.RefreshProgressAsync();
        var first = LearnTestKit.Library.Challenges[0];

        Assert.Equal($"You have finished every lesson and incident. Next, try the rule challenge \"{first.Title}\" in the Mastery module.", vm.Home.NextLine);
        Assert.Equal("Open the challenge", vm.Home.NextLabel);
        vm.Home.NextCommand.Execute(null);
        Assert.True(vm.IsChallenge);
        Assert.Equal(first.Id, vm.Challenge!.Id);

        foreach (var c in LearnTestKit.Library.Challenges) _store.Direct.RecordChallenge(new ChallengeResult(c.Id, 95, true, DateTime.UtcNow));
        await vm.RefreshProgressAsync();
        Assert.Equal("You have finished every module. Play an incident again to beat your best grade.", vm.Home.NextLine);
        Assert.Equal("", vm.Home.NextLabel);
        Assert.False(vm.Home.NextCommand.CanExecute(null));
    }

    [Fact]
    public async Task Reset_asks_first_and_forgets_only_when_the_learner_says_yes()
    {
        LearnConfirmation? asked = null;
        bool answer = false;
        var (vm, source) = await Loaded(confirmer: q => { asked = q; return Task.FromResult(answer); });
        PassLesson(LessonsOf(Beginner)[0]);
        Play(1);
        await vm.RefreshProgressAsync();
        Assert.True(vm.Home.HasProgress);
        Assert.True(vm.Home.ResetProgressCommand.CanExecute(null));

        // No: nothing is deleted.
        await vm.Home.ResetProgressAsync();
        Assert.NotNull(asked);
        Assert.Equal("Reset your progress?", asked!.Title);
        Assert.Contains("cannot be undone", asked.Message);
        Assert.Contains("certificate files you already saved stay", asked.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Equal("Reset my progress", asked.ConfirmLabel);
        Assert.Equal("Keep my progress", asked.CancelLabel);
        Assert.Equal(0, _store.Resets);
        Assert.Equal("Nothing was changed. Your progress is still here.", vm.Home.ResetLine);
        Assert.True(vm.Home.HasProgress);

        // Yes: the file is deleted and every card starts again.
        answer = true;
        await vm.Home.ResetProgressAsync();
        Assert.Equal(1, _store.Resets);
        Assert.True(_store.Load().IsEmpty);
        Assert.Equal("Your progress was cleared. Everything starts again from the beginning.", vm.Home.ResetLine);
        Assert.Equal("safe", vm.Home.ResetLevel);
        Assert.False(vm.Home.HasProgress);
        Assert.All(vm.Home.Cards, c => Assert.Equal("Start", c.PrimaryLabel));
        Assert.False(vm.Home.ResetProgressCommand.CanExecute(null));
        Assert.NotNull(source);
    }

    [Fact]
    public async Task Reset_with_no_confirmer_wired_changes_nothing_and_a_reset_that_fails_says_why()
    {
        var (vm, _) = await Loaded();                                  // no confirmer: every question is answered no
        Play(1);
        await vm.RefreshProgressAsync();
        await vm.Home.ResetProgressAsync();
        Assert.Equal(0, _store.Resets);
        Assert.Equal("Nothing was changed. Your progress is still here.", vm.Home.ResetLine);

        vm.Confirmer = _ => Task.FromResult(true);
        _store.FailWith = "the file is in use";
        await vm.Home.ResetProgressAsync();
        Assert.Equal("Your progress could not be cleared: the file is in use", vm.Home.ResetLine);
        Assert.Equal("threat", vm.Home.ResetLevel);
        Assert.True(vm.Home.HasProgress);

        vm.Confirmer = _ => throw new InvalidOperationException("the dialog failed");
        _store.FailWith = null;
        await vm.Home.ResetProgressAsync();
        Assert.Equal(0, _store.Resets);                                // a dialog that fails is a no
    }

    // ================================================================== a module page

    [Fact]
    public async Task A_module_page_lists_its_lessons_and_incidents_with_state_and_best_grade_and_hands_an_incident_over()
    {
        var (vm, _) = await Loaded();
        var lessons = LessonsOf(Beginner);
        var incidents = Modules.IncidentsOf(Beginner, Incidents);
        PassLesson(lessons[0]);
        _store.Direct.RecordLessonRead(lessons[1].Id);
        Play(incidents[0].Number, 72, "C");
        await vm.RefreshProgressAsync();
        var shown = new List<string>();
        vm.ShowRequested += () => shown.Add("shown");
        var asked = new List<int>();
        vm.PlayIncidentRequested += asked.Add;

        Assert.True(await vm.OpenModuleAsync("Beginner"));               // an id or a name, any case
        var page = vm.Module!;
        Assert.True(vm.IsModule);
        Assert.Single(shown);
        Assert.Equal("Beginner module", vm.PageTitle);
        Assert.Equal(Beginner.Audience, vm.PageSummary);
        Assert.Equal("Back to Learn", vm.BackLabel);
        Assert.Same(vm.Home.Cards[0], page.Card);

        Assert.Equal(lessons.Select(l => l.Id), page.Lessons.Select(l => l.Id));
        Assert.Equal(new[] { "Passed", "Read" }, page.Lessons.Take(2).Select(l => l.StateText));
        Assert.All(page.Lessons.Skip(2), l => Assert.Equal("Not started", l.StateText));
        Assert.Equal(new[] { "Read again", "Continue", "Read" }, page.Lessons.Take(3).Select(l => l.ActionLabel));
        Assert.Equal("3 of 3 right", page.Lessons[0].ScoreLine.Replace("Last try ", "").TrimEnd('.'));
        Assert.Equal("", page.Lessons[1].ScoreLine);
        Assert.All(page.Lessons, l => Assert.Matches(@"^\d+ minutes?$", l.MinutesLine));
        Assert.Equal($"Lessons: 1 of {lessons.Count} passed", page.LessonsHeading);

        Assert.Equal(incidents.Select(i => i.Number), page.Incidents.Select(i => i.Number));
        var played = page.Incidents[0];
        Assert.True(played.Played);
        Assert.Equal("Best grade C (72%)", played.BestLine);
        Assert.Equal("C", played.BestGrade);
        Assert.Equal("Play again", played.PlayLabel);
        Assert.Equal("watch", played.StateLevel);
        Assert.Equal("Not played", page.Incidents[1].StateText);
        Assert.Equal("No grade yet", page.Incidents[1].BestLine);
        Assert.Equal($"Incidents: 1 of {incidents.Count} played", page.IncidentsHeading);
        Assert.StartsWith($"Incident {incidents[0].Number}: ", played.Heading);

        // Play hands the incident over; the Exercises page starts nothing by itself.
        page.Incidents[1].PlayCommand.Execute(null);
        await Eventually(() => asked.Count == 1);
        Assert.Equal(incidents[1].Number, asked[0]);
        Assert.True(vm.IsModule);

        // The module has no rule challenges.
        Assert.False(page.HasChallenges);
        Assert.Empty(page.Challenges);

        // Back goes up one level.
        vm.BackCommand.Execute(null);
        Assert.True(vm.IsHome);
        Assert.False(vm.BackCommand.CanExecute(null));
    }

    [Fact]
    public async Task The_module_exercise_button_carries_its_certificate_rule_and_the_state_of_the_certificate()
    {
        var (vm, _) = await Loaded();
        var modules = new List<string>();
        vm.PlayModuleRequested += modules.Add;
        await vm.OpenModuleAsync("intermediate");
        var page = vm.Module!;
        var incidents = Modules.IncidentsOf(Modules.Of(Difficulty.Intermediate), Incidents);

        Assert.True(page.CanPlayExercise);
        Assert.Equal("Play the whole Intermediate module", page.ExerciseLabel);
        Assert.Equal($"{incidents.Count} incidents, one after the other, graded as one exercise.", page.ExerciseLine);
        Assert.Equal("Playing the whole Intermediate module to its end earns the module certificate, whatever the grade. Playing one incident on its own never does.", page.CertificateRule);
        Assert.Equal("Certificate not earned yet.", page.CertificateLine);
        Assert.False(page.CertificateEarned);
        Assert.Equal(@"C:\Users\lab\Documents\BruceEDR exercises", page.CertificateFolder);

        // One incident is practice: it does not earn the module certificate.
        Play(incidents[0].Number, 99, "A");
        await vm.RefreshProgressAsync();
        Assert.False(page.CertificateEarned);
        Assert.Equal("Certificate not earned yet.", page.CertificateLine);

        _store.Direct.RecordModuleRun(Modules.Of(Difficulty.Intermediate), 83, "B");
        await vm.RefreshProgressAsync();
        Assert.True(page.CertificateEarned);
        Assert.Equal("Certificate earned: grade B (83%). Play the module again to beat it.", page.CertificateLine);
        Assert.Equal("Play the whole Intermediate module again", page.ExerciseLabel);

        page.PlayExerciseCommand.Execute(null);
        await Eventually(() => modules.Count == 1);
        Assert.Equal("intermediate", modules[0]);
    }

    [Fact]
    public async Task The_Mastery_page_lists_its_rule_challenges_easiest_first_with_their_state()
    {
        var (vm, _) = await Loaded();
        var all = LearnTestKit.Library.Challenges;
        _store.Direct.RecordChallenge(new ChallengeResult(all[0].Id, 92, true, DateTime.UtcNow));
        _store.Direct.RecordChallenge(new ChallengeResult(all[1].Id, 55, false, DateTime.UtcNow));
        await vm.RefreshProgressAsync();
        await vm.OpenModuleAsync("mastery");
        var page = vm.Module!;

        Assert.True(page.HasChallenges);
        Assert.Equal(all.Select(c => c.Id), page.Challenges.Select(c => c.Id));
        Assert.Equal(all.Select(c => c.Order), page.Challenges.Select(c => c.Number));
        Assert.Equal("Passed, best 92 of 100", page.Challenges[0].StateText);
        Assert.Equal("safe", page.Challenges[0].StateLevel);
        Assert.Equal("Open", page.Challenges[0].ActionLabel);
        Assert.Equal("Not passed yet, best 55 of 100", page.Challenges[1].StateText);
        Assert.Equal("Try again", page.Challenges[1].ActionLabel);
        Assert.Equal("Not tried yet", page.Challenges[2].StateText);
        Assert.Equal("Start", page.Challenges[2].ActionLabel);
        Assert.Equal($"Rule challenges: 1 of {all.Count} passed", page.ChallengesHeading);
        Assert.Equal(all[0].Techniques[0], page.Challenges[0].Techniques.Split(',')[0]);

        page.Challenges[2].OpenCommand.Execute(null);
        Assert.True(vm.IsChallenge);
        Assert.Equal(all[2].Id, vm.Challenge!.Id);
        Assert.Equal("Back to the Mastery module", vm.BackLabel);
        vm.BackCommand.Execute(null);
        Assert.True(vm.IsModule);
        Assert.Equal("mastery", vm.Module!.Id);
    }

    [Fact]
    public async Task Playing_an_incident_or_a_module_that_is_not_there_or_with_nobody_listening_says_so_in_a_sentence()
    {
        var (vm, _) = await Loaded(arrange: s => s.Library = Without(LearnTestKit.Library, Mastery));

        Assert.False(await vm.PlayIncidentAsync(13));                   // nobody is listening
        Assert.Equal("The Exercises page is not available here.", vm.NoticeLine);
        vm.PlayIncidentRequested += _ => { };
        vm.PlayModuleRequested += _ => { };
        Assert.False(await vm.PlayIncidentAsync(88));
        Assert.Equal("There is no incident 88.", vm.NoticeLine);
        Assert.Equal("watch", vm.NoticeLevel);
        Assert.False(await vm.PlayModuleAsync("mastery"));
        Assert.Equal("The Mastery module has no incident installed, so there is nothing to play.", vm.NoticeLine);
        Assert.False(await vm.PlayModuleAsync("elementary"));
        Assert.Equal("There is no module 'elementary'. The modules are beginner, intermediate, advanced or mastery.", vm.NoticeLine);
        Assert.True(await vm.PlayIncidentAsync(1));
        Assert.Equal("", vm.NoticeLine);
        Assert.False(vm.HasNotice);
    }

    // ================================================================== a lesson

    [Fact]
    public async Task Opening_a_lesson_shows_it_remembers_that_it_was_read_once_and_names_its_incidents_and_next_lesson()
    {
        var (vm, _) = await Loaded();
        var lessons = LessonsOf(Beginner);
        var lesson = lessons[0];
        var asked = new List<int>();
        vm.PlayIncidentRequested += asked.Add;

        Assert.True(await vm.OpenLessonAsync(lesson.Id.ToUpperInvariant()));       // the id is matched in any case
        var reader = vm.Lesson!;
        Assert.True(vm.IsLesson);
        Assert.Equal(lesson.Title, vm.PageTitle);
        Assert.Equal(lesson.Summary, vm.PageSummary);
        Assert.Equal("Back to the Beginner module", vm.BackLabel);
        Assert.Equal(lesson.Id, reader.Id);
        Assert.Equal(lesson.Sections.Select(s => s.Heading), reader.Sections.Select(s => s.Heading));
        Assert.Equal(lesson.Sections[0].Paragraphs, reader.Sections[0].Paragraphs);
        Assert.Equal(lesson.KeyPoints, reader.KeyPoints);
        Assert.Equal(lesson.Terms.Count > 0, reader.HasTerms);
        Assert.Equal(lesson.Terms.Select(t => t.Term), reader.Terms.Select(t => t.Term));
        Assert.Matches(@"^\d+ minutes? to read$", reader.MinutesLine);
        Assert.Equal("Pass mark: 2 of 3 right.", reader.PassMarkLine);

        // Read once: remembered once, and the lesson page shows as read in its module.
        Assert.Equal(1, _store.LessonReads);
        Assert.True(_store.Load().Lessons.ContainsKey(lesson.Id));
        Assert.False(_store.Load().Lessons[lesson.Id].Passed);
        Assert.Equal($"Next lesson: {lessons[1].Title}", reader.NextLessonLabel);
        Assert.True(reader.HasNextLesson);
        var titleChanged = new List<string>();
        vm.PropertyChanged += (_, e) => titleChanged.Add(e.PropertyName ?? "");
        reader.NextLessonCommand.Execute(null);
        Assert.Equal(lessons[1].Id, vm.Lesson!.Id);
        Assert.Equal(lessons[1].Title, vm.PageTitle);
        Assert.Contains("PageTitle", titleChanged);                                  // the heading follows although the page is still a lesson
        Assert.Contains("PageSummary", titleChanged);
        await Eventually(() => _store.LessonReads == 2);

        // "Try incident N" for each incident the lesson names, handed to the Exercises page.
        Assert.Equal(lesson.TryIncidents.Select(n => $"Try incident {n}"), reader.TryIncidents.Select(t => t.Label));
        var withTry = lessons.First(l => l.TryIncidents.Count > 0);
        await vm.OpenLessonAsync(withTry.Id);
        var row = vm.Lesson!.TryIncidents[0];
        Assert.True(vm.Lesson.HasTryIncidents);
        Assert.Equal(Incidents.Single(i => i.Number == withTry.TryIncidents[0]).Info.Title, row.Title);
        row.Command.Execute(null);
        await Eventually(() => asked.Count == 1);
        Assert.Equal(withTry.TryIncidents[0], asked[0]);

        // The last lesson of a module has no next one.
        await vm.OpenLessonAsync(lessons[^1].Id);
        Assert.False(vm.Lesson!.HasNextLesson);
        Assert.Equal("", vm.Lesson.NextLessonLabel);
        Assert.False(vm.Lesson.NextLessonCommand.CanExecute(null));
    }

    [Fact]
    public async Task The_three_questions_are_radio_style_and_Submit_waits_until_all_are_answered()
    {
        var (vm, _) = await Loaded();
        var lesson = LessonsOf(Beginner)[0];
        await vm.OpenLessonAsync(lesson.Id);
        var reader = vm.Lesson!;

        Assert.Equal(3, reader.Questions.Count);
        Assert.Equal(new[] { "Question 1 of 3", "Question 2 of 3", "Question 3 of 3" }, reader.Questions.Select(q => q.Heading));
        for (int i = 0; i < 3; i++)
        {
            Assert.Equal(lesson.Check[i].Question, reader.Questions[i].Text);
            Assert.Equal(lesson.Check[i].Options, reader.Questions[i].Choices.Select(c => c.Text));
            Assert.Equal(new[] { "A", "B", "C", "D" }.Take(lesson.Check[i].Options.Count), reader.Questions[i].Choices.Select(c => c.Letter));
            Assert.All(reader.Questions[i].Choices, c => Assert.Equal($"question-{i + 1}", c.GroupName));
            Assert.All(reader.Questions[i].Choices, c => Assert.Equal("", c.Mark));
            Assert.Equal("", reader.Questions[i].Why);                          // nothing of the answer is shown before grading
            Assert.False(reader.Questions[i].IsGraded);
        }
        Assert.False(reader.CanSubmit);
        Assert.False(reader.SubmitCommand.CanExecute(null));
        Assert.Equal("Answer all 3 questions to check them (0 answered).", reader.SubmitHint);

        // Choosing one choice unchooses the others of its question, as a radio group does.
        var q1 = reader.Questions[0];
        q1.Choices[0].IsSelected = true;
        q1.Choices[1].IsSelected = true;
        Assert.False(q1.Choices[0].IsSelected);
        Assert.True(q1.Choices[1].IsSelected);
        Assert.Equal(1, q1.SelectedIndex);
        q1.Choices[1].IsSelected = false;                                        // the group unchecking its old button does not clear the answer
        Assert.Equal(1, q1.SelectedIndex);
        Assert.Equal(1, reader.AnsweredCount);
        Assert.Equal("Answer all 3 questions to check them (1 answered).", reader.SubmitHint);

        reader.Questions[1].Select(0);
        Assert.False(reader.CanSubmit);
        reader.Questions[2].Select(0);
        Assert.True(reader.AllAnswered);
        Assert.True(reader.CanSubmit);
        Assert.True(reader.SubmitCommand.CanExecute(null));
        Assert.Equal("", reader.SubmitHint);
    }

    [Fact]
    public async Task Submit_grades_each_question_with_its_why_remembers_the_result_once_and_the_lesson_shows_as_passed()
    {
        var (vm, _) = await Loaded();
        var lesson = LessonsOf(Beginner)[0];
        await vm.OpenLessonAsync(lesson.Id);
        var reader = vm.Lesson!;
        for (int i = 0; i < 3; i++) reader.Questions[i].Choices[lesson.Check[i].Answer].IsSelected = true;

        await reader.SubmitAsync();
        await reader.SubmitAsync();                                               // pressing it again changes nothing

        Assert.True(reader.IsGraded);
        Assert.True(reader.Passed);
        Assert.Equal(3, reader.Right);
        Assert.Equal("You passed: 3 of 3 right.", reader.ResultHeadline);
        Assert.Equal("safe", reader.ResultLevel);
        for (int i = 0; i < 3; i++)
        {
            var q = reader.Questions[i];
            Assert.True(q.IsGraded);
            Assert.True(q.IsRight);
            Assert.Equal("Right", q.ResultText);
            Assert.Equal(lesson.Check[i].Why, q.Why);
            Assert.Equal("Your answer, right", q.Choices[lesson.Check[i].Answer].Mark);
            Assert.False(q.CanChange);
        }
        Assert.False(reader.CanSubmit);

        // Recorded once, through the progress file, and the module page now says Passed.
        var result = Assert.Single(_store.LessonResults);
        Assert.Equal(lesson.Id, result.LessonId);
        Assert.True(result.Passed);
        Assert.Equal("Your result is saved on this PC.", reader.SaveLine);
        Assert.Equal("safe", reader.SaveLevel);
        Assert.Equal("Last try 3 of 3 right. You have passed this lesson.", reader.PreviousLine);
        await vm.OpenModuleAsync("beginner");
        Assert.Equal("Passed", vm.Module!.Lessons[0].StateText);
        Assert.Equal(1, vm.Home.Cards[0].LessonsPassed);
    }

    [Fact]
    public async Task A_try_that_is_not_passed_shows_what_was_wrong_and_why_and_a_retry_can_pass_without_losing_anything()
    {
        var (vm, _) = await Loaded();
        var lesson = LessonsOf(Beginner)[0];
        await vm.OpenLessonAsync(lesson.Id);
        var reader = vm.Lesson!;
        int Wrong(int i) => (lesson.Check[i].Answer + 1) % lesson.Check[i].Options.Count;
        reader.Questions[0].Choices[lesson.Check[0].Answer].IsSelected = true;
        reader.Questions[1].Choices[Wrong(1)].IsSelected = true;
        reader.Questions[2].Choices[Wrong(2)].IsSelected = true;

        await reader.SubmitAsync();

        Assert.False(reader.Passed);
        Assert.Equal("Not passed yet: 1 of 3 right. You need 2 of 3.", reader.ResultHeadline);
        Assert.Equal("watch", reader.ResultLevel);
        Assert.True(reader.Questions[0].IsRight);
        Assert.False(reader.Questions[1].IsRight);
        Assert.Equal("Not quite", reader.Questions[1].ResultText);
        Assert.Equal("threat", reader.Questions[1].ResultLevel);
        Assert.Equal(lesson.Check[1].Why, reader.Questions[1].Why);                // the why is shown for a wrong answer too
        Assert.Equal("Your answer, not right", reader.Questions[1].Choices[Wrong(1)].Mark);
        Assert.Equal("Right answer", reader.Questions[1].Choices[lesson.Check[1].Answer].Mark);
        Assert.Equal("safe", reader.Questions[1].Choices[lesson.Check[1].Answer].Level);
        Assert.Single(_store.LessonResults);
        Assert.False(_store.Load().Lessons[lesson.Id].Passed);

        // Answers are locked after grading: a click on a choice changes nothing.
        reader.Questions[1].Choices[lesson.Check[1].Answer].IsSelected = true;
        Assert.Equal(Wrong(1), reader.Questions[1].SelectedIndex);

        // Try again: everything is clear, Submit waits for all three answers.
        Assert.True(reader.RetryCommand.CanExecute(null));
        reader.RetryCommand.Execute(null);
        Assert.False(reader.IsGraded);
        Assert.All(reader.Questions, q => { Assert.Equal(-1, q.SelectedIndex); Assert.Equal("", q.Why); Assert.True(q.CanChange); });
        Assert.All(reader.Questions.SelectMany(q => q.Choices), c => { Assert.False(c.IsSelected); Assert.Equal("", c.Mark); });
        Assert.Equal("", reader.ResultHeadline);
        Assert.False(reader.CanSubmit);
        Assert.False(reader.RetryCommand.CanExecute(null));
        for (int i = 0; i < 3; i++) reader.Questions[i].Choices[lesson.Check[i].Answer].IsSelected = true;
        await reader.SubmitAsync();

        Assert.True(reader.Passed);
        Assert.Equal(2, _store.LessonResults.Count);                               // one record per result, not per press
        Assert.True(_store.Load().Lessons[lesson.Id].Passed);
        Assert.Equal(3, _store.Load().Lessons[lesson.Id].BestRight);

        // A worse try later does not take the pass away.
        reader.RetryCommand.Execute(null);
        for (int i = 0; i < 3; i++) reader.Questions[i].Choices[Wrong(i)].IsSelected = true;
        await reader.SubmitAsync();
        Assert.False(reader.Passed);
        Assert.True(_store.Load().Lessons[lesson.Id].Passed);
        await vm.OpenModuleAsync("beginner");
        Assert.Equal("Passed", vm.Module!.Lessons[0].StateText);
    }

    [Fact]
    public async Task A_result_that_cannot_be_saved_is_shown_anyway_with_a_sentence_about_the_save()
    {
        var (vm, _) = await Loaded();
        var lesson = LessonsOf(Beginner)[0];
        await vm.OpenLessonAsync(lesson.Id);
        var reader = vm.Lesson!;
        _store.FailWith = "the disk is full";
        for (int i = 0; i < 3; i++) reader.Questions[i].Choices[lesson.Check[i].Answer].IsSelected = true;

        await reader.SubmitAsync();

        Assert.True(reader.Passed);
        Assert.Equal("You passed: 3 of 3 right.", reader.ResultHeadline);
        Assert.Equal("Your result could not be saved: the disk is full", reader.SaveLine);
        Assert.Equal("watch", reader.SaveLevel);
        Assert.False(_store.Load().Lessons.ContainsKey(lesson.Id) && _store.Load().Lessons[lesson.Id].Passed);
    }

    // ================================================================== a rule challenge

    [Fact]
    public async Task A_challenge_shows_its_brief_and_techniques_and_the_hints_one_at_a_time_only_when_asked()
    {
        var (vm, _) = await Loaded();
        var challenge = LearnTestKit.Library.Challenges[0];
        Assert.True(await vm.OpenChallengeAsync(challenge.Id.ToUpperInvariant()));
        var page = vm.Challenge!;

        Assert.True(vm.IsChallenge);
        Assert.Equal(challenge.Title, vm.PageTitle);
        Assert.Equal(challenge.Brief, page.Brief);
        Assert.Equal(string.Join(", ", challenge.Techniques), page.Techniques);
        Assert.StartsWith(challenge.Techniques[0], page.TechniqueNames[0]);
        Assert.Contains("The pass mark is 70 of 100", page.HowItIsChecked);
        Assert.Equal("Not tried yet.", page.StateLine);

        // No hint is exposed until the learner asks, and each help comes in its own order.
        Assert.Empty(page.Hints);
        Assert.Equal(3, page.HintCount);
        Assert.True(page.CanRevealHint);
        Assert.Equal("Show hint 1 of 3", page.RevealHintLabel);
        Assert.StartsWith("No hint used.", page.HintsLine);
        for (int n = 1; n <= 3; n++)
        {
            page.RevealHintCommand.Execute(null);
            Assert.Equal(n, page.HintsRevealed);
            Assert.Equal(challenge.Hints[n - 1], page.Hints[n - 1].Text);
            Assert.Equal($"Hint {n}", page.Hints[n - 1].Label);
            Assert.Equal($"Hints used: {n} of 3.", page.HintsLine);
        }
        Assert.False(page.CanRevealHint);
        Assert.False(page.RevealHintCommand.CanExecute(null));
        Assert.Equal("", page.RevealHintLabel);
        page.RevealHintCommand.Execute(null);
        Assert.Equal(3, page.Hints.Count);

        // The answer key is not on the page.
        var names = typeof(RuleChallengePageViewModel).GetProperties().Select(p => p.Name).ToList();
        Assert.DoesNotContain("AttackPids", names);
        Assert.DoesNotContain("BenignPids", names);
        Assert.Equal("", page.SolutionRule);
    }

    [Fact]
    public async Task A_rule_file_is_chosen_with_the_picker_a_network_path_and_a_big_file_are_refused_and_the_box_keeps_its_text()
    {
        string dir = Path.Combine(Path.GetTempPath(), "bruce-learn-pick-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        _disposables.Add(new Cleanup(dir));
        string good = Path.Combine(dir, "my-rule.json");
        string big = Path.Combine(dir, "big.json");
        File.WriteAllText(good, "{ \"id\": \"mine\" }");
        File.WriteAllBytes(big, new byte[RuleChallengeChecker.MaxBytes + 10]);
        string? picked = null;
        var (vm, source) = await Loaded(picker: () => picked);
        await vm.OpenChallengeAsync(LearnTestKit.Library.Challenges[0].Id);
        var page = vm.Challenge!;
        page.RuleText = "typed by hand";

        picked = null;                                                             // the learner cancelled the dialog
        page.ChooseFileCommand.Execute(null);
        Assert.Equal("typed by hand", page.RuleText);
        Assert.Equal("", page.FileLine);

        picked = @"\\server\share\rule.json";
        page.ChooseFileCommand.Execute(null);
        await Eventually(() => page.FileLine.Length > 0 && page.FileLevel == "threat");   // the level is set after the line
        Assert.Equal("A rule file on a network path is not read. Copy it to this PC and choose that copy.", page.FileLine);
        Assert.Equal("threat", page.FileLevel);
        Assert.Equal("typed by hand", page.RuleText);

        picked = big;
        page.ChooseFileCommand.Execute(null);
        await Eventually(() => page.FileLine.StartsWith("The rule file is more than 64 KB", StringComparison.Ordinal));
        Assert.Equal("typed by hand", page.RuleText);

        picked = good;
        page.ChooseFileCommand.Execute(null);
        await Eventually(() => page.RuleText != "typed by hand");
        Assert.Equal("{ \"id\": \"mine\" }", page.RuleText);
        Assert.Equal("Loaded my-rule.json.", page.FileLine);
        Assert.Equal("safe", page.FileLevel);
        Assert.NotEmpty(source.Threads);
    }

    [Fact]
    public async Task Without_a_picker_choosing_a_file_says_so_and_a_picker_that_fails_is_a_sentence()
    {
        var (vm, _) = await Loaded();
        await vm.OpenChallengeAsync(LearnTestKit.Library.Challenges[0].Id);
        var page = vm.Challenge!;

        page.ChooseFileCommand.Execute(null);
        await Eventually(() => page.FileLine.Length > 0);
        Assert.Equal("Choosing a file is not available here. Paste your rule into the box instead.", page.FileLine);

        vm.RuleFilePicker = () => throw new InvalidOperationException("the dialog could not open");
        page.ChooseFileCommand.Execute(null);
        await Eventually(() => page.FileLine.StartsWith("The file could not be chosen", StringComparison.Ordinal));
        Assert.Equal("The file could not be chosen: the dialog could not open.", page.FileLine);
    }

    [Fact]
    public async Task Check_grades_in_parts_with_points_and_a_sentence_each_and_remembers_the_attempt_once()
    {
        var (vm, source) = await Loaded();
        var challenge = LearnTestKit.Library.Challenges[1];
        await vm.OpenChallengeAsync(challenge.Id);
        var page = vm.Challenge!;
        source.Grader = (c, _, _) => LearnTestKit.Grade(c, 85, true);
        page.RuleText = "{ \"id\": \"my-rule\" }";

        await page.CheckAsync();

        Assert.True(page.HasResult);
        Assert.True(page.Passed);
        Assert.Equal(85, page.Total);
        Assert.Equal("Passed", page.Verdict);
        Assert.Equal("safe", page.VerdictLevel);
        Assert.Equal("85 of 100. The pass mark is 70.", page.TotalLine);
        Assert.Equal(new[] { "loads", "fires", "quiet-look-alikes", "quiet-day", "specific", "documented", "score" }, page.Parts.Select(p => p.Key));
        Assert.Equal(100, page.Parts.Sum(p => p.Points));
        var fires = page.Parts.Single(p => p.Key == "fires");
        Assert.Equal("30 / 30", fires.ScoreText);
        Assert.Equal("Passed", fires.Mark);
        Assert.Equal("It flagged the attack.", fires.Message);
        Assert.Equal($"Processes: attack flagged {string.Join(", ", challenge.AttackPids)}.", page.ProcessesLine);
        Assert.Equal("Rules loaded: my-rule.", page.RulesLine);
        Assert.Equal("Your result is saved on this PC.", page.SaveLine);
        Assert.Single(source.Checked);
        Assert.Equal("{ \"id\": \"my-rule\" }", source.Checked.Single());

        // One attempt, one record, kept as the best.
        var result = Assert.Single(_store.ChallengeResults);
        Assert.Equal(challenge.Id, result.Id);
        Assert.Equal(85, result.Percent);
        Assert.True(result.Passed);
        Assert.Equal("Passed. Best: 85 of 100.", page.StateLine);
        Assert.True(page.EverPassed);
        await vm.OpenModuleAsync("mastery");
        Assert.Equal("Passed, best 85 of 100", vm.Module!.Challenges[1].StateText);
    }

    [Fact]
    public async Task A_half_written_rule_is_still_there_after_going_back_to_a_lesson()
    {
        var (vm, _) = await Loaded();
        var challenges = LearnTestKit.Library.Challenges;
        await vm.OpenChallengeAsync(challenges[0].Id);
        vm.Challenge!.RuleText = "{ half a rule";

        await vm.OpenChallengeAsync(challenges[0].Id);
        Assert.Equal("{ half a rule", vm.Challenge!.RuleText);
        if (challenges.Count > 1)
        {
            await vm.OpenChallengeAsync(challenges[1].Id);
            Assert.Equal("", vm.Challenge!.RuleText);
        }
    }

    [Fact]
    public async Task A_rule_edited_while_it_is_checked_marks_the_result_as_old()
    {
        var (vm, source) = await Loaded();
        await vm.OpenChallengeAsync(LearnTestKit.Library.Challenges[0].Id);
        var page = vm.Challenge!;
        source.Grader = (c, _, _) => { page.RuleText = "something else"; return LearnTestKit.Grade(c, 90, true); };
        page.RuleText = "{ }";

        await page.CheckAsync();

        Assert.True(page.ResultIsStale);
    }

    [Fact]
    public async Task A_check_that_does_not_pass_names_what_failed_and_a_later_better_attempt_replaces_the_best()
    {
        var (vm, source) = await Loaded();
        var challenge = LearnTestKit.Library.Challenges[0];
        await vm.OpenChallengeAsync(challenge.Id);
        var page = vm.Challenge!;
        source.Grader = (c, _, _) => LearnTestKit.Grade(c, 55, false);
        page.RuleText = "{ }";

        await page.CheckAsync();

        Assert.False(page.Passed);
        Assert.Equal("Not yet", page.Verdict);
        Assert.Equal("watch", page.VerdictLevel);
        var fires = page.Parts.Single(p => p.Key == "fires");
        Assert.Equal("0 / 30", fires.ScoreText);
        Assert.Equal("Not yet", fires.Mark);
        Assert.Equal("watch", fires.Level);
        Assert.Equal("No rule of yours flagged the attack process.", fires.Message);
        Assert.Contains("missed", page.ProcessesLine);
        Assert.Equal("Change the rule and check again. A hint can help, and the reference rule is there when you want it.", page.NextStepLine);
        Assert.Equal("Not passed yet. Best so far: 55 of 100.", page.StateLine);

        source.Grader = (c, _, _) => LearnTestKit.Grade(c, 40, false);
        await page.CheckAsync();
        Assert.Equal("Not passed yet. Best so far: 55 of 100.", page.StateLine);       // a worse attempt does not lower the best
        source.Grader = (c, _, _) => LearnTestKit.Grade(c, 90, true);
        await page.CheckAsync();
        Assert.Equal("Passed. Best: 90 of 100.", page.StateLine);
        Assert.Equal(3, _store.ChallengeResults.Count);                                  // each graded attempt is recorded once
    }

    [Fact]
    public async Task An_empty_rule_or_one_over_64_KB_is_refused_without_being_graded_or_remembered()
    {
        var (vm, source) = await Loaded();
        await vm.OpenChallengeAsync(LearnTestKit.Library.Challenges[0].Id);
        var page = vm.Challenge!;

        await page.CheckAsync();
        Assert.Equal("Write a rule in the box, or choose a rule file, then check it.", page.CheckLine);
        page.RuleText = "   \n  ";
        await page.CheckAsync();
        Assert.Equal("Write a rule in the box, or choose a rule file, then check it.", page.CheckLine);

        page.RuleText = new string('x', RuleChallengeChecker.MaxBytes);
        Assert.False(page.RuleTooBig);
        Assert.Equal("64.0 KB of 64 KB", page.RuleSizeLine);
        page.RuleText = new string('x', RuleChallengeChecker.MaxBytes + 1);
        Assert.True(page.RuleTooBig);
        await page.CheckAsync();
        Assert.Equal("Your rule is 65 KB; a challenge reads at most 64 KB. A detection rule is a few lines.", page.CheckLine);
        Assert.Equal("watch", page.CheckLevel);

        Assert.Empty(source.Checked);
        Assert.Empty(_store.ChallengeResults);
        Assert.False(page.HasResult);
    }

    [Fact]
    public async Task A_check_that_runs_past_its_time_limit_says_so_and_records_nothing_and_a_late_result_is_dropped()
    {
        using var release = new ManualResetEventSlim();
        var (vm, source) = await Loaded(checkLimit: TimeSpan.FromMilliseconds(150));
        await vm.OpenChallengeAsync(LearnTestKit.Library.Challenges[0].Id);
        var page = vm.Challenge!;
        source.Grader = (c, _, _) => { release.Wait(TimeSpan.FromSeconds(20)); return LearnTestKit.Grade(c, 100, true); };
        page.RuleText = "{ }";

        await page.CheckAsync();

        Assert.False(page.IsChecking);
        Assert.StartsWith("Checking took longer than 0.15 seconds, so it was stopped and nothing was recorded.", page.CheckLine);
        Assert.Equal("watch", page.CheckLevel);
        Assert.False(page.HasResult);
        release.Set();
        await Task.Delay(100);
        Assert.Empty(_store.ChallengeResults);
        Assert.False(page.HasResult);
        Assert.True(page.CheckCommand.CanExecute(null));                                 // and it can be tried again
    }

    [Fact]
    public async Task A_check_can_be_stopped_and_leaving_the_page_stops_it_and_nothing_is_recorded()
    {
        using var started = new ManualResetEventSlim();
        using var release = new ManualResetEventSlim();
        var (vm, source) = await Loaded();
        await vm.OpenChallengeAsync(LearnTestKit.Library.Challenges[0].Id);
        var page = vm.Challenge!;
        source.Grader = (c, _, _) => { started.Set(); release.Wait(TimeSpan.FromSeconds(20)); return LearnTestKit.Grade(c, 100, true); };
        page.RuleText = "{ }";

        var running = page.CheckAsync();
        Assert.True(started.Wait(TimeSpan.FromSeconds(10)));
        Assert.True(page.IsChecking);
        Assert.True(page.CancelCheckCommand.CanExecute(null));
        Assert.False(page.CheckCommand.CanExecute(null));
        page.CancelCheckCommand.Execute(null);
        await running;
        Assert.False(page.IsChecking);
        Assert.Equal("The check was stopped. Nothing was recorded.", page.CheckLine);

        // Leaving the page while a check runs stops it the same way.
        started.Reset();
        var again = page.CheckAsync();
        Assert.True(started.Wait(TimeSpan.FromSeconds(10)));
        vm.HomeCommand.Execute(null);
        await again;
        Assert.Equal("The check was stopped. Nothing was recorded.", page.CheckLine);
        release.Set();
        await Task.Delay(100);
        Assert.Empty(_store.ChallengeResults);
    }

    [Fact]
    public async Task A_checker_that_fails_is_a_sentence_and_a_result_that_cannot_be_saved_still_shows()
    {
        var (vm, source) = await Loaded();
        await vm.OpenChallengeAsync(LearnTestKit.Library.Challenges[0].Id);
        var page = vm.Challenge!;
        page.RuleText = "{ }";

        source.Grader = (_, _, _) => throw new InvalidOperationException("the checker broke");
        await page.CheckAsync();
        Assert.Equal("Your rule could not be checked: the checker broke.", page.CheckLine);
        Assert.Equal("threat", page.CheckLevel);
        Assert.False(page.IsChecking);
        Assert.Empty(_store.ChallengeResults);

        source.Grader = (c, _, _) => LearnTestKit.Grade(c, 85, true);
        _store.FailWith = "the file is in use";
        await page.CheckAsync();
        Assert.True(page.HasResult);
        Assert.Equal("Your result could not be saved: the file is in use", page.SaveLine);
        Assert.Equal("watch", page.SaveLevel);
        Assert.False(page.EverPassed);
    }

    [Fact]
    public async Task Changing_the_rule_after_a_result_marks_the_result_as_old()
    {
        var (vm, _) = await Loaded();
        await vm.OpenChallengeAsync(LearnTestKit.Library.Challenges[0].Id);
        var page = vm.Challenge!;
        page.RuleText = "{ }";
        Assert.Equal("", page.StaleLine);
        await page.CheckAsync();
        Assert.False(page.ResultIsStale);

        page.RuleText = "{ \"id\": \"changed\" }";
        Assert.True(page.ResultIsStale);
        Assert.Equal("You changed the rule since this result. Check again to grade the change.", page.StaleLine);
        await page.CheckAsync();
        Assert.False(page.ResultIsStale);
    }

    [Fact]
    public async Task The_reference_rule_is_shown_only_after_an_explicit_yes()
    {
        LearnConfirmation? asked = null;
        bool answer = false;
        var (vm, _) = await Loaded(confirmer: q => { asked = q; return Task.FromResult(answer); });
        var challenge = LearnTestKit.Library.Challenges[0];
        await vm.OpenChallengeAsync(challenge.Id);
        var page = vm.Challenge!;

        Assert.True(page.RevealSolutionCommand.CanExecute(null));
        await page.RevealSolutionAsync();
        Assert.Equal("Show the reference rule?", asked!.Title);
        Assert.Equal("Show the rule", asked.ConfirmLabel);
        Assert.Equal("Keep trying", asked.CancelLabel);
        Assert.False(page.SolutionRevealed);
        Assert.Equal("", page.SolutionRule);
        Assert.Equal("The reference rule stays hidden.", page.RevealLine);

        answer = true;
        await page.RevealSolutionAsync();
        var expected = RuleChallengeChecker.Reveal(challenge);
        Assert.True(page.SolutionRevealed);
        Assert.Equal(expected.RuleJson, page.SolutionRule);
        Assert.Equal(expected.Note, page.SolutionNote);
        Assert.False(page.RevealSolutionCommand.CanExecute(null));
    }

    [Fact]
    public async Task Reading_the_replay_events_lists_what_a_rule_can_match_on_with_the_names_a_rule_uses()
    {
        var (vm, source) = await Loaded();
        var challenge = LearnTestKit.Library.Challenges[0];
        await vm.OpenChallengeAsync(challenge.Id);
        var page = vm.Challenge!;
        Assert.Empty(page.Events);

        await page.ReadEventsAsync();

        Assert.True(page.HasEvents);
        Assert.Equal(RuleChallengeCatalog.Events(challenge).Count, page.Events.Count);
        Assert.StartsWith("The events of the replay, in time order.", page.EventsLine);
        Assert.Contains("Which of these is the attack is for you to say", page.EventsLine);
        var start = page.Events.First(e => e.Kind == "ProcessStart");
        Assert.Equal(new[] { "imagePath", "commandLine" }, start.Fields.Select(f => f.Name));
        Assert.StartsWith("+00:00:", start.Time);
        Assert.Contains($"pid {start.Pid}", start.Who);
        Assert.NotEmpty(start.Fields[1].Value);
        Assert.NotEmpty(source.Threads);
    }

    // ================================================================== moving about and deep links

    [Fact]
    public async Task Open_commands_open_lessons_modules_and_challenges_and_unknown_ones_say_so_without_moving()
    {
        var (vm, _) = await Loaded();
        int shown = 0;
        vm.ShowRequested += () => shown++;
        var lesson = LessonsOf(Mastery)[0];

        vm.OpenModuleCommand.Execute("mastery");
        Assert.True(vm.IsModule);
        vm.OpenLessonCommand.Execute(lesson.Id);
        Assert.True(vm.IsLesson);
        vm.OpenChallengeCommand.Execute("rc-02");
        Assert.True(vm.IsChallenge);
        Assert.Equal(3, shown);

        Assert.False(await vm.OpenLessonAsync("no-such-lesson"));
        Assert.Equal("There is no lesson 'no-such-lesson'.", vm.NoticeLine);
        Assert.True(vm.IsChallenge);                                                    // it stayed where it was
        Assert.False(await vm.OpenChallengeAsync("rc-99"));
        Assert.Equal("There is no rule challenge 'rc-99'.", vm.NoticeLine);
        Assert.False(await vm.OpenModuleAsync("elementary"));
        Assert.Equal("There is no module 'elementary'. The modules are beginner, intermediate, advanced or mastery.", vm.NoticeLine);
        Assert.Equal(3, shown);

        // Home from anywhere, and the notice clears when a page opens.
        vm.HomeCommand.Execute(null);
        Assert.True(vm.IsHome);
        Assert.Equal("", vm.NoticeLine);
        Assert.False(vm.HomeCommand.CanExecute(null));
    }

    [Fact]
    public async Task A_lesson_opened_by_a_link_before_the_page_was_ever_shown_loads_first_and_every_finder_line_opens_its_page()
    {
        var (vm, source) = Page();
        var lesson = LessonsOf(Beginner)[1];
        Assert.False(vm.IsLoaded);
        Assert.Empty(vm.FinderEntries);

        Assert.True(await vm.OpenTargetAsync(LearnLinks.Lesson(lesson.Id)));
        Assert.True(vm.IsLoaded);
        Assert.Equal(1, source.Loads);
        Assert.True(vm.IsLesson);
        Assert.Equal(lesson.Id, vm.Lesson!.Id);

        var entries = vm.FinderEntries;
        Assert.Equal("Learn", entries[0].Title);
        Assert.Contains(entries, e => e.Title == "Beginner module" && e.Target == "learn:module/beginner");
        Assert.Contains(entries, e => e.Title == $"Beginner lesson: {LessonsOf(Beginner)[0].Title}" && e.Kind == "Lesson");
        Assert.Equal(LearnTestKit.Library.Lessons.Count, entries.Count(e => e.Kind == "Lesson"));
        Assert.Equal(LearnTestKit.Library.Challenges.Count, entries.Count(e => e.Kind == "Rule challenge"));
        Assert.Equal(Incidents.Count, entries.Count(e => e.Kind == "Incident"));
        Assert.Equal(4, entries.Count(e => e.Kind == "Module"));
        Assert.All(entries, e => Assert.True(LearnLinks.TryParse(e.Target, out _, out _), e.Target));

        var asked = new List<int>();
        vm.PlayIncidentRequested += asked.Add;
        foreach (var e in entries)
        {
            Assert.True(await vm.OpenTargetAsync(e.Target), e.Target);
            if (e.Kind == "Page") Assert.True(vm.IsHome);
            if (e.Kind == "Module") Assert.True(vm.IsModule);
            if (e.Kind == "Lesson") Assert.True(vm.IsLesson);
            if (e.Kind == "Rule challenge") Assert.True(vm.IsChallenge);
        }
        Assert.Equal(Incidents.Select(i => i.Number), asked);
        Assert.Equal(1, source.Loads);                                                    // the folders were read once
    }

    [Theory]
    [InlineData("learn:home", "home", "")]
    [InlineData("LEARN:Module/Beginner", "module", "Beginner")]
    [InlineData("learn:lesson/b1-reading-an-alert", "lesson", "b1-reading-an-alert")]
    [InlineData("  learn:challenge/rc-01 ", "challenge", "rc-01")]
    [InlineData("learn:incident/13", "incident", "13")]
    [InlineData("learn:play/mastery", "play", "mastery")]
    public void Learn_addresses_are_read(string target, string kind, string key)
    {
        Assert.True(LearnLinks.TryParse(target, out string k, out string v));
        Assert.Equal(kind, k);
        Assert.Equal(key, v);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("home")]
    [InlineData("learn:")]
    [InlineData("learn:home/extra")]
    [InlineData("learn:lesson")]
    [InlineData("learn:lesson/")]
    [InlineData("learn:lesson/a/b")]
    [InlineData("learn:sandwich/1")]
    [InlineData("https://example.org/learn:home")]
    public void Anything_else_is_not_a_Learn_address(string? target)
    {
        Assert.False(LearnLinks.TryParse(target, out _, out _));
    }

    [Fact]
    public async Task A_link_that_is_not_a_learn_page_or_names_nothing_says_so()
    {
        var (vm, _) = await Loaded();
        Assert.False(await vm.OpenTargetAsync("https://example.org"));
        Assert.Equal("That link does not point at a Learn page.", vm.NoticeLine);
        Assert.False(await vm.OpenTargetAsync("learn:incident/abc"));
        Assert.Equal("'abc' is not an incident number.", vm.NoticeLine);
        Assert.False(await vm.OpenTargetAsync("learn:lesson/missing"));
        Assert.Equal("There is no lesson 'missing'.", vm.NoticeLine);
        Assert.True(vm.IsHome);
    }

    // ================================================================== a source that fails, a folder that is broken

    [Fact]
    public async Task A_source_that_throws_is_a_plain_message_the_page_survives_and_the_next_visit_tries_again()
    {
        var (vm, source) = Page(arrange: s => s.LoadThrows = new IOException("the disk could not be read"));

        await vm.EnsureLoadedAsync();

        Assert.False(vm.IsLoaded);
        Assert.Equal("The lessons and incidents could not be read: the disk could not be read", vm.LoadLine);
        Assert.Equal("threat", vm.LoadLevel);
        Assert.False(vm.IsLoading);
        Assert.False(await vm.OpenLessonAsync("anything"));                               // does not throw, and tried to read again
        Assert.Equal(2, source.Loads);
        Assert.True(vm.IsHome);
        Assert.All(vm.Home.Cards, c => Assert.Equal(0, c.LessonCount));

        source.LoadThrows = null;
        await vm.EnsureLoadedAsync();
        Assert.True(vm.IsLoaded);
        Assert.Equal("safe", vm.LoadLevel);
        Assert.NotEqual(0, vm.Home.Cards[0].LessonCount);
    }

    [Fact]
    public async Task A_progress_file_that_cannot_be_read_is_a_plain_message_too()
    {
        _store.LoadThrows = new UnauthorizedAccessException("access to the progress file was refused");
        var (vm, _) = Page();
        await vm.EnsureLoadedAsync();
        Assert.False(vm.IsLoaded);
        Assert.Equal("The lessons and incidents could not be read: access to the progress file was refused", vm.LoadLine);

        _store.LoadThrows = null;
        await vm.EnsureLoadedAsync();
        Assert.True(vm.IsLoaded);
        _store.LoadThrows = new IOException("the file is in use");
        await vm.RefreshProgressAsync();
        Assert.Equal("Your progress could not be read just now: the file is in use", vm.NoticeLine);
        Assert.Equal("watch", vm.NoticeLevel);
    }

    [Fact]
    public async Task A_broken_folder_is_listed_the_way_the_command_line_lists_it_and_none_of_its_content_is_shown()
    {
        var lib = LearnTestKit.Library with
        {
            LessonProblems = Enumerable.Range(1, 25).Select(i => $"beginner/{i:00}-x.json: title is empty").ToList(),
            IncidentProblems = new[] { "The education incidents were not found (Replay/scenarios/education beside BruceEDR). Reinstall BruceEDR to bring them back." },
            ChallengeProblems = new[] { "rc-03-copied-shell.json: solution: missing" },
        };
        var (vm, _) = await Loaded(arrange: s => s.Library = lib);

        Assert.True(vm.IsLoaded);
        Assert.True(vm.HasProblems);
        Assert.Equal(3, vm.ProblemGroups.Count);
        var lessons = vm.ProblemGroups[0];
        Assert.Equal("The lessons did not load, so none is shown:", lessons.Heading);
        Assert.Equal(20, lessons.Lines.Count);                                          // the command line shows twenty
        Assert.Equal("beginner/01-x.json: title is empty", lessons.Lines[0]);
        Assert.Equal("and 5 more", lessons.More);
        Assert.True(lessons.HasMore);
        var incidents = vm.ProblemGroups[1];
        Assert.StartsWith("The education incidents were not found", incidents.Heading);       // one sentence that says what to do
        Assert.Empty(incidents.Lines);
        Assert.False(incidents.HasLines);
        var challenges = vm.ProblemGroups[2];
        Assert.Equal("The rule challenges did not load, so none is shown:", challenges.Heading);
        Assert.Equal(new[] { "rc-03-copied-shell.json: solution: missing" }, challenges.Lines);
        Assert.False(challenges.HasMore);

        Assert.Equal("Nothing to learn from could be loaded. The problems are listed below.", vm.LoadLine);
        Assert.Equal("threat", vm.LoadLevel);
        Assert.All(vm.Home.Cards, c => { Assert.Equal(0, c.LessonCount); Assert.Equal(0, c.IncidentCount); Assert.Equal(0, c.ChallengeCount); });
        Assert.False(await vm.OpenLessonAsync(LearnTestKit.Library.Lessons[0].Id));
        Assert.Equal("The lessons did not load, so no lesson can be opened. The problems are listed on the Learn page.", vm.NoticeLine);
        vm.PlayIncidentRequested += _ => { };
        Assert.False(await vm.PlayIncidentAsync(1));
        Assert.Equal("The education incidents did not load, so none can be played. The problems are listed on the Learn page.", vm.NoticeLine);
        Assert.False(await vm.OpenChallengeAsync("rc-01"));
        Assert.Equal("The rule challenges did not load, so none can be opened. The problems are listed on the Learn page.", vm.NoticeLine);
    }

    [Fact]
    public async Task A_folder_that_is_fine_is_still_shown_when_another_is_broken_and_Reload_reads_everything_again()
    {
        var (vm, source) = await Loaded(arrange: s => s.Library = LearnTestKit.Library with { ChallengeProblems = new[] { "rc-01-x.json: id: missing" } });

        Assert.Single(vm.ProblemGroups);
        Assert.Equal("watch", vm.LoadLevel);
        Assert.Equal("Some lessons, incidents or rule challenges did not load, so those parts are not shown. The problems are listed below.", vm.LoadLine);
        Assert.NotEqual(0, vm.Home.Cards[0].LessonCount);
        Assert.Equal(0, vm.Home.Cards[3].ChallengeCount);

        source.Library = LearnTestKit.Library;                                            // repaired
        Assert.True(vm.ReloadCommand.CanExecute(null));
        vm.ReloadCommand.Execute(null);
        await Eventually(() => source.Loads == 2 && !vm.HasProblems && !vm.IsLoading);
        Assert.Equal(2, source.Loads);
        Assert.Equal(LearnTestKit.Library.Challenges.Count, vm.Home.Cards[3].ChallengeCount);
        Assert.Equal("safe", vm.LoadLevel);
    }

    // ================================================================== the UI thread

    [Fact]
    public async Task A_slow_read_never_keeps_the_ui_thread_waiting_and_every_call_to_the_source_runs_somewhere_else()
    {
        using var ui = new UiThread();
        using var gate = new ManualResetEventSlim();
        var (vm, source) = Page(arrange: s => s.LoadGate = gate);

        Task loading = Task.CompletedTask;
        await ui.Run(() => { loading = vm.EnsureLoadedAsync(); return Task.CompletedTask; });
        await Task.Delay(100);
        Assert.False(loading.IsCompleted);                                                // the read is still blocked in the source
        Assert.True(await ui.RespondsWithinAsync(TimeSpan.FromSeconds(5)));              // and the UI thread is free: it picks up work now
        Assert.True(vm.IsLoading);
        Assert.Equal("Reading the lessons and incidents...", vm.LoadLine);

        gate.Set();
        await loading;
        Assert.True(vm.IsLoaded);
        Assert.NotEmpty(source.Threads);
        Assert.DoesNotContain(ui.Id, source.Threads);
    }

    [Fact]
    public async Task Every_source_and_progress_call_of_a_whole_visit_runs_off_the_ui_thread_and_every_state_change_runs_on_it()
    {
        using var ui = new UiThread();
        var changedOn = new ConcurrentBag<int>();
        var (vm, source) = Page(confirmer: _ => Task.FromResult(true), picker: () => null);
        var lesson = LessonsOf(Beginner)[0];
        var challenge = LearnTestKit.Library.Challenges[0];
        System.ComponentModel.PropertyChangedEventHandler track = (_, _) => changedOn.Add(Environment.CurrentManagedThreadId);

        await ui.Run(async () =>
        {
            vm.PropertyChanged += track;
            vm.Home.PropertyChanged += track;
            await vm.EnsureLoadedAsync();
            foreach (var c in vm.Home.Cards) c.PropertyChanged += track;

            await vm.OpenLessonAsync(lesson.Id);
            vm.Lesson!.PropertyChanged += track;
            for (int i = 0; i < 3; i++) vm.Lesson.Questions[i].Choices[lesson.Check[i].Answer].IsSelected = true;
            await vm.Lesson.SubmitAsync();

            await vm.OpenModuleAsync("beginner");
            vm.Module!.PropertyChanged += track;
            await vm.OpenChallengeAsync(challenge.Id);
            vm.Challenge!.PropertyChanged += track;
            vm.Challenge.RuleText = "{ }";
            await vm.Challenge.CheckAsync();
            await vm.Challenge.ReadEventsAsync();
            await vm.Challenge.LoadRuleFileAsync(@"\\server\share\rule.json");
            await vm.Challenge.RevealSolutionAsync();
            await vm.RefreshProgressAsync();
            await vm.Home.ResetProgressAsync();
        });

        // The learner's progress file and the source were only ever touched somewhere else.
        Assert.True(_store.Threads.Count >= 6);
        Assert.DoesNotContain(ui.Id, _store.Threads);
        Assert.DoesNotContain(ui.Id, source.Threads);
        Assert.NotEmpty(source.Threads);
        // Everything the view binds changed on the UI thread, which is where a binding must be told.
        Assert.NotEmpty(changedOn);
        Assert.All(changedOn, id => Assert.Equal(ui.Id, id));
        Assert.True(await ui.RespondsWithinAsync(TimeSpan.FromSeconds(5)));
        Assert.Equal(1, _store.Resets);
    }

    // ================================================================== words

    [Fact]
    public async Task No_text_a_learner_reads_on_any_page_holds_an_em_or_en_dash_or_a_literal_AI_tag()
    {
        var (vm, _) = await Loaded(confirmer: _ => Task.FromResult(true));
        var texts = new List<string>();
        void Collect(object? root) => CollectStrings(root, texts, new HashSet<object>(ReferenceEqualityComparer.Instance));

        Collect(vm);
        foreach (var m in Modules.All)
        {
            await vm.OpenModuleAsync(m.Id);
            Collect(vm.Module);
        }
        foreach (var l in LearnTestKit.Library.Lessons)
        {
            await vm.OpenLessonAsync(l.Id);
            var reader = vm.Lesson!;
            Collect(reader);
            for (int i = 0; i < 3; i++) reader.Questions[i].Choices[l.Check[i].Answer].IsSelected = true;
            await reader.SubmitAsync();
            Collect(reader);
        }
        foreach (var c in LearnTestKit.Library.Challenges)
        {
            await vm.OpenChallengeAsync(c.Id);
            var page = vm.Challenge!;
            for (int i = 0; i < 3; i++) page.RevealHintCommand.Execute(null);
            page.RuleText = page.StarterRule;
            await page.CheckAsync();
            await page.ReadEventsAsync();
            await page.RevealSolutionAsync();
            Collect(page);
        }
        await vm.Home.ResetProgressAsync();
        Collect(vm.Home);

        Assert.True(texts.Count > 500, "the sweep reached the pages: " + texts.Count);
        foreach (string t in texts)
        {
            Assert.DoesNotContain(((char)0x2014).ToString(), t);
            Assert.DoesNotContain(((char)0x2013).ToString(), t);
        }
        // A tag is a word of its own on a screen: no tag or badge text is the two letters AI.
        Assert.DoesNotContain(texts, t => t is "AI" or "A.I.");
    }

    private static void CollectStrings(object? o, List<string> into, HashSet<object> seen)
    {
        if (o is null) return;
        if (o is string s) { into.Add(s); return; }
        if (o.GetType().IsValueType || o is ICommand || o is Delegate) return;
        if (o is IEnumerable items)
        {
            foreach (var item in items) CollectStrings(item, into, seen);
            return;
        }
        if (!seen.Add(o) || !(o.GetType().Namespace?.StartsWith("BruceEDR.Gui", StringComparison.Ordinal) ?? false)) return;
        foreach (var p in o.GetType().GetProperties(BindingFlags.Public | BindingFlags.Instance))
        {
            if (p.GetIndexParameters().Length > 0) continue;
            object? value;
            try { value = p.GetValue(o); }
            catch (TargetInvocationException) { continue; }
            CollectStrings(value, into, seen);
        }
    }

    [Fact]
    public void The_view_models_stay_free_of_the_machine_and_of_dashes_and_run_every_call_on_a_background_task()
    {
        string root = TeachingFixtures.RepoFile("gui", "BruceEDR.Gui");
        var files = new[] { "LearnContract.cs", "LearnHome.cs", "LearnLinks.cs", "LearnViewModel.cs", "LessonReader.cs", "ModulePage.cs", "RuleChallengePage.cs" };
        foreach (var name in files)
        {
            string code = File.ReadAllText(Path.Combine(root, "ViewModels", "Learn", name));
            foreach (var forbidden in new[] { "File.", "Directory.", "Process.Start", "HttpClient", "Registry.", "Microsoft.Win32", "Dispatcher", "System.Windows.Controls", "MessageBox", "OpenFileDialog" })
                Assert.False(code.Contains(forbidden, StringComparison.Ordinal), $"{name} contains '{forbidden}'");
            Assert.DoesNotContain(((char)0x2014).ToString(), code);
            Assert.DoesNotContain(((char)0x2013).ToString(), code);
        }
        string source = File.ReadAllText(Path.Combine(root, "Services", "LearnSource.cs"));
        Assert.DoesNotContain(((char)0x2014).ToString(), source);
        Assert.DoesNotContain(((char)0x2013).ToString(), source);

        string main = File.ReadAllText(Path.Combine(root, "ViewModels", "Learn", "LearnViewModel.cs"));
        Assert.Contains("await Task.Run(() => (_source.Load(), _source.Progress.Load()), _lifetime.Token)", main);
        Assert.Contains("await Task.Run(() => _source.Progress.Load(), _lifetime.Token)", main);
        Assert.Contains("return await Task.Run(() => work(token), token).WaitAsync(token);", main);
        Assert.Contains("return await Task.Run(() =>", main);                                    // the progress writes
        string challenge = File.ReadAllText(Path.Combine(root, "ViewModels", "Learn", "RuleChallengePage.cs"));
        Assert.Contains("LearnViewModel.RunLimitedAsync(ct => _owner.Source.Check(_challenge, text, ct), _owner.CheckLimit, cts.Token)", challenge);
        Assert.Contains("await Task.Run(() => _owner.Source.ReadRuleFile(path), _owner.Lifetime)", challenge);
        Assert.Contains("await Task.Run(() => _owner.Source.Events(_challenge), _owner.Lifetime)", challenge);
        string lesson = File.ReadAllText(Path.Combine(root, "ViewModels", "Learn", "LessonReader.cs"));
        Assert.Contains("LearnViewModel.RunLimitedAsync(_ => LessonCatalog.Grade(_lesson, answers), LearnViewModel.LessonGradeLimit, cancel)", lesson);
        Assert.Contains("RecordLesson(result)", lesson);
        Assert.Contains("RecordLessonRead(_lesson.Id)", lesson);
        Assert.Contains("RecordChallenge(grade.Result)", challenge);
    }

    [Fact]
    public void The_main_window_builds_the_Learn_page_with_its_real_source_and_hands_incidents_and_modules_to_the_Exercises_page()
    {
        string vm = File.ReadAllText(TeachingFixtures.RepoFile("gui", "BruceEDR.Gui", "ViewModels", "MainViewModel.cs"));
        Assert.Contains("Learn = new LearnViewModel(new LearnSource(AppPaths.DataRoot, AppLog.Info));", vm);
        Assert.Contains("Learn.PlayIncidentRequested += n => { IsSetupOpen = false; SelectedTabIndex = ExercisesTabIndex; Exercises.ChooseIncident(n); };", vm);
        Assert.Contains("Learn.PlayModuleRequested += id => { IsSetupOpen = false; SelectedTabIndex = ExercisesTabIndex; Exercises.ChooseModule(id); };", vm);
        Assert.Contains("Exercises.ProgressRecorded += (_, _) => _ = Learn.RefreshProgressAsync();", vm);
        Assert.Contains("Lab.Dispose(); Exercises.Dispose(); Learn.Dispose();", vm);
        Assert.Contains("public LearnViewModel Learn { get; }", vm);
    }

    private sealed class Cleanup : IDisposable
    {
        private readonly string _dir;
        public Cleanup(string dir) => _dir = dir;
        public void Dispose() { try { Directory.Delete(_dir, recursive: true); } catch { } }
    }
}

/// <summary>
/// The real rule checker behind the Learn page: the reference rule of a challenge passes and is remembered, a wrong rule fails
/// the right parts, nothing the checker does records anything by itself, and the starter rule the page offers loads. Runs alone:
/// a rule regex has a 25 ms wall-clock budget that a busy parallel run cannot promise.
/// </summary>
[Collection(ReplayAloneCollection.Name)]
public sealed class GuiLearnCheckerTests : IDisposable
{
    private readonly FakeProgress _store = new();
    public void Dispose() => _store.Dispose();

    private (LearnViewModel Vm, LearnSource Source) Real()
    {
        var source = new LearnSource(_store, GuiLearnSourceTests.Shipped());
        return (new LearnViewModel(source), source);
    }

    [Fact]
    public async Task The_reference_rule_passes_through_the_real_checker_and_the_attempt_is_remembered_once()
    {
        var (vm, _) = Real();
        await vm.EnsureLoadedAsync();
        var challenge = LearnTestKit.Library.Challenges[0];
        await vm.OpenChallengeAsync(challenge.Id);
        var page = vm.Challenge!;
        page.RuleText = RuleChallengeChecker.Reveal(challenge).RuleJson;

        await page.CheckAsync();

        Assert.True(page.HasResult);
        Assert.Equal(100, page.Total);
        Assert.True(page.Passed);
        Assert.Equal(7, page.Parts.Count);
        Assert.All(page.Parts, p => Assert.True(p.Passed, p.Key + ": " + p.Message));
        Assert.Equal("Your result is saved on this PC.", page.SaveLine);
        var record = Assert.Single(_store.Load().Challenges).Value;
        Assert.Equal(challenge.Id, record.ChallengeId);
        Assert.True(record.Passed);
        Assert.Equal(100, record.Percent);
        vm.Dispose();
    }

    [Fact]
    public async Task A_rule_that_names_only_the_program_fails_the_parts_the_command_line_fails_it_on()
    {
        var (vm, _) = Real();
        await vm.EnsureLoadedAsync();
        var challenge = LearnTestKit.Library.Challenges[0];
        await vm.OpenChallengeAsync(challenge.Id);
        var page = vm.Challenge!;
        page.RuleText = """
            { "id": "only-the-program", "title": "The program alone", "description": "Flags the program whatever it does, which is far too loose to be of any use to an analyst.",
              "score": 45, "techniques": ["T1490"], "kinds": ["ProcessStart"],
              "detection": [ { "all": [ { "field": "processName", "op": "in", "values": ["vssadmin.exe"] } ] } ] }
            """;

        await page.CheckAsync();

        Assert.False(page.Passed);
        Assert.True(page.Total < 100);
        Assert.Contains(page.Parts, p => !p.Passed);
        var direct = RuleChallengeChecker.Check(challenge, page.RuleText, new RuleChallengeEnvironment
        {
            ChallengesDirectory = GuiLearnSourceTests.Shipped().Challenges, ScenariosDirectory = GuiLearnSourceTests.Shipped().Scenarios,
            RulesDirectory = GuiLearnSourceTests.Shipped().Rules, SigmaDirectory = GuiLearnSourceTests.Shipped().Sigma,
        });
        Assert.Equal(direct.Total, page.Total);                                           // the page shows what the checker said
        Assert.Equal(direct.Parts.Select(p => (p.Key, p.Earned)), page.Parts.Select(p => (p.Key, p.Earned)));
        Assert.Equal(direct.Passed, page.Passed);
        vm.Dispose();
    }

    [Fact]
    public async Task The_checker_is_given_no_progress_store_so_one_attempt_is_one_record_and_a_failed_one_is_remembered_as_tried()
    {
        var (vm, source) = Real();
        await vm.EnsureLoadedAsync();
        var challenge = LearnTestKit.Library.Challenges[0];
        await vm.OpenChallengeAsync(challenge.Id);
        var page = vm.Challenge!;
        page.RuleText = "this is not json";

        // The source alone records nothing.
        source.Check(challenge, "this is not json", CancellationToken.None);
        Assert.True(_store.Load().IsEmpty);

        await page.CheckAsync();
        Assert.False(page.Passed);
        Assert.Equal(0, page.Total);
        Assert.Equal("Not passed yet. Best so far: 0 of 100.", page.StateLine);
        Assert.Single(_store.Load().Challenges);
        Assert.Equal(0, _store.Load().Challenges[challenge.Id].Percent);
        vm.Dispose();
    }

    [Fact]
    public async Task The_starter_rule_the_page_offers_loads_through_the_real_checker_and_fills_only_an_empty_box()
    {
        var (vm, _) = Real();
        await vm.EnsureLoadedAsync();
        foreach (var challenge in LearnTestKit.Library.Challenges)
        {
            await vm.OpenChallengeAsync(challenge.Id);
            var page = vm.Challenge!;
            Assert.True(page.CanInsertStarter);
            page.InsertStarterCommand.Execute(null);
            Assert.Equal(page.StarterRule, page.RuleText);
            Assert.False(page.CanInsertStarter);
            Assert.False(page.InsertStarterCommand.CanExecute(null));
            page.RuleText = "mine";
            page.InsertStarterCommand.Execute(null);                                       // a box with text in it is never overwritten
            Assert.Equal("mine", page.RuleText);
            page.RuleText = page.StarterRule;

            await page.CheckAsync();
            var loads = page.Parts.Single(p => p.Key == "loads");
            Assert.True(loads.Passed, $"{challenge.Id}: {loads.Message}");
            Assert.False(page.Passed);                                                      // a skeleton is not a solution
        }
        vm.Dispose();
    }
}
