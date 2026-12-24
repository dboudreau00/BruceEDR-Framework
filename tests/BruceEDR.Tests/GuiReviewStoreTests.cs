using System.Text;
using System.Text.Json;
using BruceEDR.Core;
using BruceEDR.Gui.ViewModels;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// What keeps a verdict off the Dashboard (the verdicts marked reviewed, and the switch for detection notifications) comes from a file
/// only administrators can write (ViewModels/Exceptions/ReviewStore.cs, compiled into this project). It used to be in ui-state.json in
/// the user's own profile, where a program with no administrator rights could list its own verdict as reviewed before the app was
/// opened. Files are in a temp folder; the two checks a test account cannot pass are given as fakes where a test is not about them.
/// </summary>
public sealed class GuiReviewStoreTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "review-store-" + Guid.NewGuid().ToString("N"));
    public GuiReviewStoreTests() => Directory.CreateDirectory(_dir);
    public void Dispose() { try { Directory.Delete(_dir, true); } catch { /* a temp folder */ } }

    private const string Image = @"C:\Users\alex\AppData\Local\Temp\stealer.exe";
    private static readonly DateTime Now = DateTime.UtcNow;

    private string StorePath => Path.Combine(_dir, ReviewStore.FileName);

    /// <summary>A store whose folder and file pass for ones only administrators can change.</summary>
    private ReviewStore Store() => new(_dir, folderProblem: _ => null, writeRisk: _ => null);

    private static ReviewedIncident Entry(string key, string image, params string[] rules) => new()
    {
        Key = key, ImagePath = image, Techniques = new() { "T1555.003" }, RuleIds = rules.ToList(), SetAsideUtc = Now,
        Reason = ReviewedIncidents.FalsePositive,
    };

    private static ProfileSnapshot Verdict(string incident, string image) => new()
    {
        Pid = 6212, ProcessName = "stealer.exe", ImagePath = image, Score = 100, Trusted = false, Contained = true, ContainmentSkipped = true,
        SuspendedByAnalyst = false, Terminated = false, Reasons = Array.Empty<string>(), StagedArchives = Array.Empty<string>(),
        FirstSeenUtc = Now, LastUpdatedUtc = Now, IncidentId = incident, Generation = 3, Techniques = new[] { "T1555.003" },
        ReasonLog = new[] { new ReasonEntry { Points = 60, Text = "Read a browser credential store", RuleId = "cred-browser-store" } },
    };

    // ------------------------------------------------------------------ kept, and read back

    [Fact]
    public void What_was_marked_and_the_notification_switch_are_there_at_the_next_start()
    {
        var store = Store();
        Assert.Empty(store.Reviewed);
        Assert.True(store.ShowDetectionNotifications);          // on until somebody turns it off
        Assert.Null(store.Problem);

        Assert.Null(store.SaveReviewed(new[] { Entry("BR-20261223-00001-6212", Image, "cred-browser-store") }));
        Assert.Null(store.SaveShowDetectionNotifications(false));

        var next = Store();
        Assert.Equal("BR-20261223-00001-6212", Assert.Single(next.Reviewed).Key);
        Assert.False(next.ShowDetectionNotifications);
        Assert.Equal(ReviewState.Hidden, new ReviewedIncidents(next.Reviewed).Check(Verdict("BR-20261223-00001-6212", Image)));
        Assert.Empty(Directory.GetFiles(_dir, "*.tmp"));       // written beside, then renamed over
    }

    // ------------------------------------------------------------------ fail closed

    [Fact]
    public void A_list_a_standard_user_could_have_written_is_not_read_and_everything_is_listed_again()
    {
        File.WriteAllText(StorePath, JsonSerializer.Serialize(new
        {
            ShowDetectionNotifications = false,
            ReviewedIncidents = new[] { Entry("BR-20261223-00001-6212", Image, "cred-browser-store") },
        }));

        // The real check, on a file in this account's own temp folder: this account can change it, so nothing in it counts.
        var store = new ReviewStore(_dir);
        Assert.Empty(store.Reviewed);
        Assert.True(store.ShowDetectionNotifications);
        Assert.NotNull(store.Problem);
        Assert.Equal(ReviewState.Listed, new ReviewedIncidents(store.Reviewed).Check(Verdict("BR-20261223-00001-6212", Image)));

        // The same bytes in a file only administrators can change are the owner's own choice.
        Assert.Single(Store().Reviewed);
    }

    [Fact]
    public void A_folder_that_cannot_be_trusted_is_not_written_and_the_reason_is_returned()
    {
        var store = new ReviewStore(_dir, folderProblem: _ => "the folder is owned by alex", writeRisk: _ => null);
        Assert.Contains("owned by alex", store.SaveReviewed(new[] { Entry("BR-1", Image) }));
        Assert.Contains("owned by alex", store.SaveShowDetectionNotifications(false));
        Assert.False(File.Exists(StorePath));
        // What was chosen still holds until the app closes.
        Assert.False(store.ShowDetectionNotifications);
        Assert.Single(store.Reviewed);
    }

    [Theory]
    [InlineData("{ this is not json")]
    [InlineData("null")]
    [InlineData("{\"ReviewedIncidents\":null}")]
    [InlineData("{\"ReviewedIncidents\":[null,{\"Key\":null}]}")]
    public void A_damaged_file_hides_nothing_and_the_next_save_replaces_it(string content)
    {
        File.WriteAllText(StorePath, content, new UTF8Encoding(false));
        var store = Store();
        Assert.True(store.ShowDetectionNotifications);
        Assert.Equal(0, new ReviewedIncidents(store.Reviewed).Count);
        Assert.Null(store.SaveReviewed(new[] { Entry("BR-2", Image) }));
        Assert.Equal("BR-2", Assert.Single(Store().Reviewed).Key);
    }

    [Fact]
    public void An_entry_that_names_no_program_hides_no_program()
    {
        // The planted list of the audit: every id of the day, an empty path, every rule and technique.
        var planted = Enumerable.Range(1, ReviewedIncidents.Keep).Select(n => Entry($"BR-20261223-{n:D5}-6212", "", "cred-browser-store")).ToList();
        var list = new ReviewedIncidents(planted);
        Assert.Equal(ReviewState.Listed, list.Check(Verdict("BR-20261223-00001-6212", Image)));

        // A verdict that carried no path itself can still be set aside, and comes back once the path is known.
        Assert.Equal(ReviewState.Hidden, list.Check(Verdict("BR-20261223-00002-6212", "")));
    }

    // ------------------------------------------------------------------ the window

    private static string Gui(params string[] parts)
        => File.ReadAllText(TeachingFixtures.RepoFile(new[] { "gui", "BruceEDR.Gui" }.Concat(parts).ToArray()));

    [Fact]
    public void The_window_reads_both_from_the_administrators_folder_and_an_old_list_in_the_users_profile_is_ignored()
    {
        string vm = Gui("ViewModels", "MainViewModel.cs");
        Assert.Contains("_review = new ReviewStore(AppPaths.MachineRoot);", vm);
        Assert.Contains("_setAside = new ReviewedIncidents(_review.Reviewed);", vm);
        Assert.Contains("Settings.AttachReview(_review);", vm);

        // Neither is in the UI state any more, so what somebody writes there is an unknown name to the reader.
        string ui = Gui("Services", "UiState.cs");
        Assert.DoesNotContain("ReviewedIncidents", ui);
        Assert.DoesNotContain("ShowDetectionNotifications", ui);

        Assert.Contains("Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), \"BruceEDR\")", Gui("Services", "AppPaths.cs"));
        // By default the folder must be owned by SYSTEM or Administrators, and the file changed by nobody else.
        string store = Gui("ViewModels", "Exceptions", "ReviewStore.cs");
        Assert.Contains("SafePaths.EnsurePrivateDirectory(folder, requireAdministrativeOwner: true)", store);
        Assert.Contains("KernelPolicy.WriteRisk", store);
        Assert.Contains("SafePaths.ReplacePrivateFile(", store);
    }
}
