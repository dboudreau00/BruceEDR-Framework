using System.Collections.ObjectModel;
using System.Globalization;
using System.Windows.Input;
using BruceEDR.Education;

namespace BruceEDR.Gui.ViewModels;

/// <summary>One part of a lesson: a heading and its paragraphs.</summary>
public sealed record LessonSectionView(string Heading, IReadOnlyList<string> Paragraphs);

/// <summary>A word the lesson introduces.</summary>
public sealed record LessonTermRow(string Term, string Meaning);

/// <summary>A "Try incident 3" button at the end of a lesson: it hands that incident to the Exercises page.</summary>
public sealed class TryIncidentRow
{
    internal TryIncidentRow(LearnViewModel owner, int number, string title)
    {
        Number = number;
        Title = title;
        Label = $"Try incident {number.ToString(CultureInfo.InvariantCulture)}";
        AutomationName = title.Length > 0 ? $"{Label}: {title}" : Label;
        Command = new ScoutCommand(() => _ = owner.PlayIncidentAsync(number));
    }

    public int Number { get; }
    /// <summary>The incident's title ("LOLBin proxy execution"); empty when the incident is not installed.</summary>
    public string Title { get; }
    /// <summary>"Try incident 3".</summary>
    public string Label { get; }
    public string AutomationName { get; }
    public ICommand Command { get; }
}

/// <summary>One answer choice of a check question. Bind <see cref="IsSelected"/> two ways to a radio button of the question's group.</summary>
public sealed class LessonChoiceRow : ScoutObservable
{
    private readonly LessonQuestionRow _question;

    internal LessonChoiceRow(LessonQuestionRow question, int index, string text)
    {
        _question = question;
        Index = index;
        Letter = ((char)('A' + index)).ToString();
        Text = text;
        AutomationName = $"Answer {Letter}: {text}";
        _mark = "";
        _level = "plain";
    }

    /// <summary>0-based, the number the command line takes after --answers.</summary>
    public int Index { get; }
    /// <summary>A, B, C or D.</summary>
    public string Letter { get; }
    public string Text { get; }
    public string AutomationName { get; }
    /// <summary>The radio button's group: the same for the choices of one question.</summary>
    public string GroupName => _question.GroupName;

    private bool _isSelected;
    /// <summary>Choosing one answer unchooses the others of the question. Ignored once the answers are graded, until Try again.</summary>
    public bool IsSelected
    {
        get => _isSelected;
        set
        {
            // A radio button is unchecked by checking another one, never by itself: a false write is the group at work.
            if (!value) return;
            if (_question.IsLocked) { OnPropertyChanged(); return; }
            _question.Choose(this);
        }
    }

    internal void SetSelected(bool value) => Set(ref _isSelected, value, nameof(IsSelected));

    private string _mark;
    /// <summary>After grading: "Right answer", "Your answer, right", "Your answer, not right"; empty before.</summary>
    public string Mark { get => _mark; private set => Set(ref _mark, value); }

    private string _level;
    /// <summary>After grading: safe on the right answer, threat on a wrong choice of the learner's, plain otherwise.</summary>
    public string Level { get => _level; private set => Set(ref _level, value); }

    internal void Show(bool correct, bool chosen)
    {
        Mark = correct ? (chosen ? "Your answer, right" : "Right answer") : chosen ? "Your answer, not right" : "";
        Level = correct ? "safe" : chosen ? "threat" : "plain";
    }

    internal void Clear()
    {
        Mark = "";
        Level = "plain";
    }
}

/// <summary>One check question with radio-style choices, and after grading whether it was right and why.</summary>
public sealed class LessonQuestionRow : ScoutObservable
{
    private readonly LessonReaderViewModel _owner;

    internal LessonQuestionRow(LessonReaderViewModel owner, int number, int count, LessonQuestion q)
    {
        _owner = owner;
        Number = number;
        Heading = $"Question {number.ToString(CultureInfo.InvariantCulture)} of {count.ToString(CultureInfo.InvariantCulture)}";
        Text = q.Question;
        GroupName = $"question-{number.ToString(CultureInfo.InvariantCulture)}";
        Choices = q.Options.Select((o, i) => new LessonChoiceRow(this, i, o)).ToList();
        _resultText = "";
        _resultLevel = "plain";
        _why = "";
    }

    /// <summary>1 to 3.</summary>
    public int Number { get; }
    /// <summary>"Question 2 of 3".</summary>
    public string Heading { get; }
    public string Text { get; }
    public string GroupName { get; }
    public IReadOnlyList<LessonChoiceRow> Choices { get; }

    private int _selectedIndex = -1;
    /// <summary>The chosen option, 0-based, or -1 when none is chosen.</summary>
    public int SelectedIndex => _selectedIndex;
    public bool IsAnswered => _selectedIndex >= 0;

    private bool _isLocked;
    /// <summary>The answers were graded: the choices do not change until Try again.</summary>
    public bool IsLocked { get => _isLocked; private set { if (Set(ref _isLocked, value)) OnPropertyChanged(nameof(CanChange)); } }
    public bool CanChange => !_isLocked;

    private bool _isGraded;
    public bool IsGraded { get => _isGraded; private set => Set(ref _isGraded, value); }

    private bool _isRight;
    public bool IsRight { get => _isRight; private set => Set(ref _isRight, value); }

    private string _resultText;
    /// <summary>"Right", "Not quite" or "Not answered"; empty before grading.</summary>
    public string ResultText { get => _resultText; private set => Set(ref _resultText, value); }

    private string _resultLevel;
    public string ResultLevel { get => _resultLevel; private set => Set(ref _resultLevel, value); }

    private string _why;
    /// <summary>The lesson's explanation of the right answer; empty before grading.</summary>
    public string Why { get => _why; private set => Set(ref _why, value); }

    /// <summary>Chooses one answer (or none), the way a radio group does.</summary>
    public void Select(int index)
    {
        if (_isLocked) return;
        Choose(index >= 0 && index < Choices.Count ? Choices[index] : null);
    }

    internal void Choose(LessonChoiceRow? choice)
    {
        if (_isLocked) return;
        int index = choice?.Index ?? -1;
        if (index == _selectedIndex) return;
        _selectedIndex = index;
        foreach (var c in Choices) c.SetSelected(c.Index == index);
        OnPropertyChanged(nameof(SelectedIndex));
        OnPropertyChanged(nameof(IsAnswered));
        _owner.AnswersChanged();
    }

    internal void Show(LessonAnswerResult r)
    {
        IsLocked = true;
        IsGraded = true;
        IsRight = r.IsRight;
        (ResultText, ResultLevel) = r.IsRight ? ("Right", "safe") : r.Chosen is null ? ("Not answered", "watch") : ("Not quite", "threat");
        Why = r.Why;
        foreach (var c in Choices) c.Show(correct: c.Index == r.Correct, chosen: c.Index == r.Chosen);
    }

    internal void Reset()
    {
        IsLocked = false;
        IsGraded = false;
        IsRight = false;
        ResultText = "";
        ResultLevel = "plain";
        Why = "";
        _selectedIndex = -1;
        foreach (var c in Choices) { c.SetSelected(false); c.Clear(); }
        OnPropertyChanged(nameof(SelectedIndex));
        OnPropertyChanged(nameof(IsAnswered));
    }
}

/// <summary>
/// One lesson: read its sections and key points, answer its three check questions, and see per question whether you were right
/// and why. A lesson is passed with 2 of 3 right. The result is remembered on this PC through the same progress file the
/// command line writes; a lesson can be tried again as often as you like and a pass is never taken back.
/// </summary>
public sealed class LessonReaderViewModel : ScoutObservable
{
    private readonly LearnViewModel _owner;
    private readonly Lesson _lesson;
    private bool _busy;

    internal LessonReaderViewModel(LearnViewModel owner, Lesson lesson)
    {
        _owner = owner;
        _lesson = lesson;
        Sections = lesson.Sections.Select(s => new LessonSectionView(s.Heading, s.Paragraphs)).ToList();
        KeyPoints = lesson.KeyPoints;
        Terms = lesson.Terms.Select(t => new LessonTermRow(t.Term, t.Meaning)).ToList();
        Questions = lesson.Check.Select((q, i) => new LessonQuestionRow(this, i + 1, lesson.Check.Count, q)).ToList();
        MinutesLine = lesson.Minutes == 1 ? "1 minute to read" : $"{lesson.Minutes.ToString(CultureInfo.InvariantCulture)} minutes to read";
        PassMarkLine = $"Pass mark: {LessonCatalog.PassMark} of {lesson.Check.Count} right.";
        SubmitCommand = new ScoutCommand(() => _ = SubmitAsync(), () => CanSubmit);
        RetryCommand = new ScoutCommand(Retry, () => _isGraded && !_busy);
        NextLessonCommand = new ScoutCommand(() => { if (_nextLessonId is { } id) _ = owner.OpenLessonAsync(id); }, () => _nextLessonId is not null);
        BackCommand = owner.BackCommand;
        _previousLine = "";
        _resultHeadline = "";
        _resultLevel = "plain";
        _saveLine = "";
        _saveLevel = "plain";
        _submitHint = HintFor(0);
        _nextLessonLabel = "";
        TryIncidents = new ObservableCollection<TryIncidentRow>();
    }

    internal EducationModule Module => _lesson.Module;
    public string Id => _lesson.Id;
    public string Title => _lesson.Title;
    public string ModuleName => _lesson.Module.Name;
    public int Minutes => _lesson.Minutes;
    /// <summary>"6 minutes to read".</summary>
    public string MinutesLine { get; }
    /// <summary>One sentence: what you can do after the lesson.</summary>
    public string Summary => _lesson.Summary;

    public IReadOnlyList<LessonSectionView> Sections { get; }
    public IReadOnlyList<string> KeyPoints { get; }
    public IReadOnlyList<LessonTermRow> Terms { get; }
    public bool HasTerms => Terms.Count > 0;

    /// <summary>The three check questions, each with its choices.</summary>
    public IReadOnlyList<LessonQuestionRow> Questions { get; }
    /// <summary>"Pass mark: 2 of 3 right."</summary>
    public string PassMarkLine { get; }

    /// <summary>"Try incident N" buttons for the incidents the lesson names.</summary>
    public ObservableCollection<TryIncidentRow> TryIncidents { get; }
    public bool HasTryIncidents => TryIncidents.Count > 0;

    public ICommand BackCommand { get; }

    // ---- the answers

    public ICommand SubmitCommand { get; }
    public ICommand RetryCommand { get; }

    public int AnsweredCount => Questions.Count(q => q.IsAnswered);
    public bool AllAnswered => AnsweredCount == Questions.Count;
    public bool CanSubmit => !_busy && !_isGraded && AllAnswered;

    private string _submitHint;
    /// <summary>Why Submit is not available yet, or empty when it is.</summary>
    public string SubmitHint { get => _submitHint; private set => Set(ref _submitHint, value); }

    private bool _isGraded;
    public bool IsGraded { get => _isGraded; private set { if (Set(ref _isGraded, value)) { OnPropertyChanged(nameof(CanSubmit)); RaiseCommands(); } } }

    private bool _passed;
    public bool Passed { get => _passed; private set => Set(ref _passed, value); }

    private int _right;
    public int Right { get => _right; private set => Set(ref _right, value); }

    private string _resultHeadline;
    /// <summary>"You passed: 3 of 3 right." or "Not passed yet: 1 of 3 right. You need 2 of 3."</summary>
    public string ResultHeadline { get => _resultHeadline; private set => Set(ref _resultHeadline, value); }

    private string _resultLevel;
    public string ResultLevel { get => _resultLevel; private set => Set(ref _resultLevel, value); }

    private string _saveLine;
    /// <summary>Whether the result was remembered on this PC, and why not when it was not.</summary>
    public string SaveLine { get => _saveLine; private set => Set(ref _saveLine, value); }

    private string _saveLevel;
    public string SaveLevel { get => _saveLevel; private set => Set(ref _saveLevel, value); }

    private string _previousLine;
    /// <summary>What an earlier try on this PC scored ("Last try 2 of 3 right. Passed."), or empty.</summary>
    public string PreviousLine { get => _previousLine; private set => Set(ref _previousLine, value); }

    // ---- the next lesson

    public ICommand NextLessonCommand { get; }
    private string? _nextLessonId;
    private string _nextLessonLabel;
    /// <summary>"Next lesson: Reading an alert and a score", or empty at the end of the module.</summary>
    public string NextLessonLabel { get => _nextLessonLabel; private set { if (Set(ref _nextLessonLabel, value)) OnPropertyChanged(nameof(HasNextLesson)); } }
    public bool HasNextLesson => _nextLessonId is not null;

    internal void AnswersChanged()
    {
        OnPropertyChanged(nameof(AnsweredCount));
        OnPropertyChanged(nameof(AllAnswered));
        OnPropertyChanged(nameof(CanSubmit));
        SubmitHint = AllAnswered || _isGraded ? "" : HintFor(AnsweredCount);
        RaiseCommands();
    }

    private string HintFor(int answered)
        => $"Answer all {_lesson.Check.Count.ToString(CultureInfo.InvariantCulture)} questions to check them ({answered.ToString(CultureInfo.InvariantCulture)} answered).";

    private void RaiseCommands()
    {
        ((ScoutCommand)SubmitCommand).Raise();
        ((ScoutCommand)RetryCommand).Raise();
    }

    internal void Apply(LearnSnapshot s)
    {
        if (TryIncidents.Count == 0 && _lesson.TryIncidents.Count > 0)
        {
            foreach (int n in _lesson.TryIncidents)
                TryIncidents.Add(new TryIncidentRow(_owner, n, s.Incidents.FirstOrDefault(i => i.Number == n)?.Info.Title ?? ""));
            OnPropertyChanged(nameof(HasTryIncidents));
        }

        var inModule = LessonCatalog.In(_lesson.Module, s.Lessons);
        int at = inModule.ToList().FindIndex(l => l.Id == _lesson.Id);
        var next = at >= 0 && at + 1 < inModule.Count ? inModule[at + 1] : null;
        _nextLessonId = next?.Id;
        NextLessonLabel = next is null ? "" : $"Next lesson: {next.Title}";
        ((ScoutCommand)NextLessonCommand).Raise();

        if (s.Progress.Lessons.TryGetValue(_lesson.Id, out var r) && r.Answers.Count > 0)
            PreviousLine = $"Last try {r.Right.ToString(CultureInfo.InvariantCulture)} of {_lesson.Check.Count.ToString(CultureInfo.InvariantCulture)} right." +
                           (r.Passed ? " You have passed this lesson." : " Not passed yet.");
        else if (r is not null && r.Passed) PreviousLine = "You have passed this lesson.";
        else PreviousLine = "";
    }

    /// <summary>Remembers that the lesson was opened (it counts as read). Once per time the lesson is opened, off the UI thread.</summary>
    internal async Task MarkReadAsync()
    {
        await _owner.RecordAndRefreshAsync(p => p.RecordLessonRead(_lesson.Id));
    }

    // ================================================================== grading

    /// <summary>Grades the three answers, shows per question right or wrong and why, and remembers the result once.</summary>
    public async Task SubmitAsync()
    {
        if (!CanSubmit) return;
        _busy = true;
        OnPropertyChanged(nameof(CanSubmit));
        RaiseCommands();
        using var gradeCts = CancellationTokenSource.CreateLinkedTokenSource(_owner.Lifetime);
        var cancel = gradeCts.Token;
        try
        {
            var answers = Questions.Select(q => q.SelectedIndex >= 0 ? (int?)q.SelectedIndex : null).ToList();
            LessonResult result;
            try
            {
                result = await LearnViewModel.RunLimitedAsync(_ => LessonCatalog.Grade(_lesson, answers), LearnViewModel.LessonGradeLimit, cancel);
            }
            catch (OperationCanceledException) { return; }
            catch (Exception ex)
            {
                (ResultHeadline, ResultLevel) = ("Your answers could not be checked: " + LearnViewModel.Plain(ex), "threat");
                return;
            }

            foreach (var a in result.Answers) Questions[a.Question].Show(a);
            Right = result.Right;
            Passed = result.Passed;
            (ResultHeadline, ResultLevel) = result.Passed
                ? ($"You passed: {result.Right.ToString(CultureInfo.InvariantCulture)} of {result.Total.ToString(CultureInfo.InvariantCulture)} right.", "safe")
                : ($"Not passed yet: {result.Right.ToString(CultureInfo.InvariantCulture)} of {result.Total.ToString(CultureInfo.InvariantCulture)} right. " +
                   $"You need {LessonCatalog.PassMark.ToString(CultureInfo.InvariantCulture)} of {result.Total.ToString(CultureInfo.InvariantCulture)}.", "watch");
            SubmitHint = "";
            IsGraded = true;
            (SaveLine, SaveLevel) = ("Saving your result on this PC...", "plain");

            // Remembered once per result, through the same progress file the command line writes.
            var (saved, error) = await _owner.RecordAndRefreshAsync(p => p.RecordLesson(result));
            (SaveLine, SaveLevel) = saved
                ? ("Your result is saved on this PC.", "safe")
                : ($"Your result could not be saved: {error}", "watch");
        }
        finally
        {
            _busy = false;
            OnPropertyChanged(nameof(CanSubmit));
            RaiseCommands();
        }
    }

    /// <summary>Clears the answers and the result so the questions can be answered again. A pass already earned stays.</summary>
    private void Retry()
    {
        if (!_isGraded || _busy) return;
        foreach (var q in Questions) q.Reset();
        Passed = false;
        Right = 0;
        (ResultHeadline, ResultLevel) = ("", "plain");
        (SaveLine, SaveLevel) = ("", "plain");
        IsGraded = false;
        AnswersChanged();
    }
}
