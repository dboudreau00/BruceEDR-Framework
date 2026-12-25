using BruceEDR.Configuration;
using BruceEDR.Gui.ViewModels;
using BruceEDR.Security.Samples;
using BruceEDR.Security.Scan;
using BruceEDR.Telemetry;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// "Look up hash" and "Submit sample..." on a dashboard row, and the sample section of the Integrations page. Their
/// behaviour is plain C# in ViewModels/Status (compiled into this project), run here against fakes: nothing reaches a
/// service, and the last tests pin the XAML wiring.
/// </summary>
public class GuiSampleActionsTests
{
    private const string Sha = "AB0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCD";

    private sealed class FakeSamples : ISampleSource
    {
        public SamplesConfig? Cfg = new() { VirusTotal = new VirusTotalConfig { Enabled = true } };
        public (string Sha256, long Bytes)? File = (Sha, 1234);
        public SampleReport Answer = new() { Service = SampleService.VirusTotal, Sha256 = Sha, Outcome = SampleOutcome.Unknown };
        public readonly List<SampleSubject> Lookups = new();
        public readonly List<SampleSubject> Uploads = new();

        public string WhyNoConfig { get; set; } = ISampleSource.NoEngine;
        public SamplesConfig? Config() => Cfg;
        public (string Sha256, long Bytes)? Inspect(string path, long maxBytes) => File is { } f && f.Bytes <= maxBytes ? f : null;
        public Task<SampleReport> LookupAsync(SampleSubject subject, Action<string> say) { Lookups.Add(subject); say("Asking..."); return Task.FromResult(Answer); }
        public Task<SampleReport> SubmitAsync(SampleService service, SampleSubject subject, Action<string> say) { Uploads.Add(subject); return Task.FromResult(Answer); }
    }

    private static readonly SampleTarget Row = new(700600, 3, "sample.exe", @"C:\Lab\sample.exe", "INC-1", 55);

    [Fact]
    public void Both_Items_Are_Off_Until_The_Running_Engine_Has_VirusTotal_On_And_Submit_Also_Needs_AllowUpload()
    {
        var src = new FakeSamples { Cfg = null };
        var vm = new SampleActionsViewModel(src);
        Assert.False(vm.CanLookUp(Row));
        Assert.Contains("while monitoring runs in this app", vm.Hint);
        src.WhyNoConfig = CompanionWords.BridgeMissing("Sample lookup");       // an engine runs, and the bridge is not installed
        Assert.StartsWith("Sample lookup needs the AvBridge companion, which is not installed", vm.Hint);

        src.Cfg = new SamplesConfig();
        Assert.False(vm.CanLookUp(Row));
        Assert.Contains("VirusTotal is off", vm.Hint);

        src.Cfg.VirusTotal.Enabled = true;
        vm.Select(Row);
        Assert.True(vm.CanLookUp(Row));
        Assert.False(vm.CanSubmit(Row));
        Assert.Contains("Uploads are off", vm.Hint);
        Assert.False(vm.CanLookUp(Row with { ImagePath = "sample.exe" }));   // no full path, nothing to hash

        src.Cfg.VirusTotal.AllowUpload = true;
        Assert.True(vm.CanSubmit(Row));
    }

    [Fact]
    public async Task A_Lookup_Sends_The_Rows_Hash_And_Process_And_Shows_The_Answer_On_That_Row_Only()
    {
        var src = new FakeSamples
        {
            Answer = new SampleReport
            {
                Service = SampleService.VirusTotal, Sha256 = Sha, Outcome = SampleOutcome.Detected, Malicious = 9, Answered = 70,
                Label = "trojan.example", PointsAdded = 40, Link = "https://www.virustotal.com/gui/file/" + Sha.ToLowerInvariant(),
            },
        };
        var vm = new SampleActionsViewModel(src);
        vm.Select(Row);

        await vm.LookUpAsync(Row);

        var sent = Assert.Single(src.Lookups);
        Assert.Equal((Sha, 700600, 3L, "INC-1"), (sent.Sha256, sent.Pid, sent.Generation, sent.IncidentId));
        Assert.Contains("DETECTED", vm.SelectedResult);
        Assert.Contains("40 points were added", vm.SelectedResult);
        Assert.Equal("threat", vm.SelectedResultLevel);
        Assert.Equal("", vm.Progress);
        Assert.False(vm.IsBusy);

        vm.Select(Row with { Pid = 700601 });
        Assert.False(vm.HasSelectedResult);
        vm.Select(Row);
        Assert.True(vm.HasSelectedResult);
    }

    [Fact]
    public async Task Submit_Shows_The_Confirmation_First_And_Sends_Only_After_Submit_A_Cancel_Sends_Nothing()
    {
        var src = new FakeSamples();
        src.Cfg!.VirusTotal.AllowUpload = true;
        var vm = new SampleActionsViewModel(src);
        vm.Select(Row);

        var prompt = await vm.PrepareSubmitAsync(Row);
        Assert.NotNull(prompt);
        Assert.Empty(src.Uploads);   // building the confirmation sends nothing
        Assert.Contains("sample.exe", prompt!.Text);
        Assert.Contains("1,234 bytes", prompt.Text);
        Assert.Contains(Sha, prompt.Text);
        Assert.Contains("VirusTotal (www.virustotal.com)", prompt.Text);
        Assert.Contains("can never be taken back", prompt.Text);
        Assert.Contains("Never upload documents", prompt.Text);

        vm.Cancelled(prompt);
        Assert.Empty(src.Uploads);
        Assert.Contains("Nothing was sent", vm.SelectedResult);

        await vm.SubmitAsync(prompt);
        var up = Assert.Single(src.Uploads);
        Assert.Equal((Sha, Row.ImagePath), (up.Sha256, up.FilePath));
    }

    [Fact]
    public async Task A_File_Over_The_Upload_Cap_Gets_No_Confirmation()
    {
        var src = new FakeSamples { File = (Sha, 40L * 1024 * 1024) };
        src.Cfg!.VirusTotal.AllowUpload = true;
        var vm = new SampleActionsViewModel(src);
        vm.Select(Row);
        Assert.Null(await vm.PrepareSubmitAsync(Row));
        Assert.Contains("larger than maxUploadBytes", vm.SelectedResult);
        Assert.Empty(src.Uploads);
    }

    // ------------------------------------------------------------------ Integrations page

    private sealed class FakeIntegrations : IIntegrationsSource
    {
        public IntegrationsFacts Facts = new();
        public IntegrationsFacts Read() => Facts;
        public FileScanReport Scan(string filePath, CancellationToken cancel) => new();
        public OutputTestRun SendTestEvent() => new("", Array.Empty<OutputTestResult>());
        public string? SaveScanSwitches(ScanSwitches switches) => null;
    }

    [Fact]
    public async Task The_Integrations_Page_Shows_Each_Service_State_Usage_And_Upload_Switch()
    {
        var integrations = new IntegrationsConfig();
        integrations.Samples.VirusTotal = new VirusTotalConfig { Enabled = true, AllowUpload = true, DailyLimit = 500, MinutelyLimit = 4 };
        var src = new FakeIntegrations
        {
            Facts = new IntegrationsFacts
            {
                Integrations = integrations,
                Samples = new[]
                {
                    new SampleServiceFacts(SampleService.VirusTotal, SampleServiceState.Ready, "", 12),
                    new SampleServiceFacts(SampleService.UnpacMe, SampleServiceState.Off, "", null),
                },
            },
        };
        var vm = new IntegrationsViewModel(src);
        await vm.RefreshAsync();

        Assert.Equal(2, vm.SampleServiceRows.Count);
        var vt = vm.SampleServiceRows[0];
        Assert.Equal(("VirusTotal", "Ready", "safe"), (vt.Name, vt.State, vt.Level));
        Assert.Contains("12 of 500 requests used today", vt.Usage);
        Assert.Contains("Uploads are ALLOWED", vt.Uploads);
        Assert.Equal("--set-virustotal-key", vt.KeyCommand);
        var um = vm.SampleServiceRows[1];
        Assert.Equal("Off", um.State);
        Assert.False(um.HasUsage);

        src.Facts = src.Facts with { Samples = new[] { new SampleServiceFacts(SampleService.VirusTotal, SampleServiceState.NoKey, "no VirusTotal key is set", null) } };
        await vm.RefreshAsync();
        Assert.Equal("On, no usable key", vm.SampleServiceRows[0].State);
        Assert.Contains("No VirusTotal key is set.", vm.SampleServiceRows[0].Detail);
        Assert.Contains("The AvBridge companion counts them", vm.SampleServiceRows[0].Usage);

        src.Facts = src.Facts with
        {
            Samples = new[] { new SampleServiceFacts(SampleService.VirusTotal, SampleServiceState.Ready, "", null, "the antivirus bridge is not running") },
        };
        await vm.RefreshAsync();
        Assert.Contains("Today's number of requests is not known: the antivirus bridge is not running.", vm.SampleServiceRows[0].Usage);
    }

    [Fact]
    public async Task Set_Key_Hands_The_Key_To_The_Writer_Only_And_Never_Shows_It()
    {
        const string key = "fake-test-key-not-real-0123456789-abcdefghij-0123456789";
        var written = new List<(SampleService, string)>();
        string? fail = null;
        var vm = new IntegrationsViewModel(new FakeIntegrations(), writeSampleKey: (s, k) => { written.Add((s, k)); return fail; });

        Assert.False(await vm.SetSampleKeyAsync(SampleService.VirusTotal, "  "));
        Assert.Empty(written);
        Assert.True(vm.SampleKeyFailed);

        Assert.True(await vm.SetSampleKeyAsync(SampleService.VirusTotal, key));
        Assert.Equal((SampleService.VirusTotal, key), Assert.Single(written));
        Assert.False(vm.SampleKeyFailed);
        Assert.Contains("virustotal.key", vm.SampleKeyMessage);
        Assert.DoesNotContain(key, vm.SampleKeyMessage);

        fail = "the folder is not private: " + key;
        Assert.False(await vm.SetSampleKeyAsync(SampleService.UnpacMe, key));
        Assert.DoesNotContain(key, vm.SampleKeyMessage);
        Assert.Contains("[key]", vm.SampleKeyMessage);
    }

    // ------------------------------------------------------------------ the XAML

    private static string Gui(params string[] parts)
        => File.ReadAllText(TeachingFixtures.RepoFile(new[] { "gui", "BruceEDR.Gui" }.Concat(parts).ToArray()));

    [Fact]
    public void The_Dashboard_Row_Menus_Carry_Both_Items_And_The_Window_Asks_Before_Uploading()
    {
        string xaml = Gui("Views", "DashboardView.xaml");
        Assert.Contains("Header=\"Look up hash\" Command=\"{Binding LookUpHashCommand}\"", xaml);
        Assert.Contains("Header=\"Submit sample...\" Command=\"{Binding SubmitSampleCommand}\"", xaml);
        Assert.Contains("PlacementTarget.Tag.LookUpHashCommand", xaml);
        Assert.Contains("PlacementTarget.Tag.SubmitSampleCommand", xaml);
        Assert.Contains("DataContext.Samples.SelectedResult", xaml);

        string main = Gui("ViewModels", "MainViewModel.cs");
        int submit = main.IndexOf("private async void SubmitSelectedSample()", StringComparison.Ordinal);
        Assert.True(submit > 0);
        string body = main[submit..main.IndexOf("// ----", submit, StringComparison.Ordinal)];
        // The upload is reached only past the dialog: Prepare, then Confirm, then Submit, in that order.
        int prepare = body.IndexOf("PrepareSubmitAsync", StringComparison.Ordinal);
        int confirm = body.IndexOf("SubmitSampleDialog.Confirm", StringComparison.Ordinal);
        int send = body.IndexOf("Samples.SubmitAsync", StringComparison.Ordinal);
        Assert.True(prepare > 0 && confirm > prepare && send > confirm, "the upload must come after the confirmation");

        string dialog = Gui("Views", "SubmitSampleDialog.cs");
        Assert.Contains("Content = \"Submit\"", dialog);
        Assert.Contains("Content = \"Cancel\", MinWidth = 96, IsDefault = true, IsCancel = true", dialog);
    }

    [Fact]
    public void The_Integrations_Page_Has_The_Sample_Section_With_Set_Key_And_The_Guide()
    {
        string xaml = Gui("Views", "IntegrationsView.xaml");
        Assert.Contains("ItemsSource=\"{Binding SampleServiceRows}\"", xaml);
        Assert.Contains("Click=\"SetSampleKey_Click\"", xaml);
        Assert.Contains("Click=\"OpenGuide_Click\" Tag=\"docs/SAMPLE_SUBMISSION.md\"", xaml);
        Assert.Contains("<PasswordBox", xaml);
        Assert.DoesNotContain("Password=\"{Binding", xaml);
        Assert.True(File.Exists(TeachingFixtures.RepoFile("docs", "SAMPLE_SUBMISSION.md")));
    }
}
