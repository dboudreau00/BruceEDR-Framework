using System.Text.RegularExpressions;
using BruceEDR.Configuration;
using BruceEDR.Gui.ViewModels;
using BruceEDR.Telemetry;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// The Settings page's "Alert forwarding" fields. They live in ViewModels/Status/OutputsEditor.cs (plain C#, compiled into this
/// project, see the csproj), so these tests load a config file, run the editor and save, the way the page's Save does.
/// </summary>
public class GuiOutputSettingsTests
{
    private sealed class TempConfig : IDisposable
    {
        public readonly string Dir = Path.Combine(Path.GetTempPath(), "gui-outputs-" + Guid.NewGuid().ToString("N"));
        public string Path_ => Path.Combine(Dir, "bruce.config.json");
        public TempConfig(Action<BruceConfig> shape)
        {
            Directory.CreateDirectory(Dir);
            var c = new BruceConfig();
            shape(c);
            ConfigLoader.Save(c, Path_);
        }
        public BruceConfig Load() => ConfigLoader.Load(Path_);
        public void Dispose() { try { Directory.Delete(Dir, true); } catch { /* a temp folder */ } }
    }

    private static string Gui(params string[] parts)
        => File.ReadAllText(TeachingFixtures.RepoFile(new[] { "gui", "BruceEDR.Gui" }.Concat(parts).ToArray()));

    /// <summary>What the page's Save does with the fields: read the file again, write the editor onto it, save.</summary>
    private static BruceConfig SaveThrough(TempConfig file, OutputsEditor editor)
    {
        var onDisk = file.Load();
        editor.ApplyTo(onDisk.Telemetry);
        ConfigLoader.Save(onDisk, file.Path_);
        return file.Load();
    }

    // -------------------------------------------------------------- the release blocker: tls became udp on every save
    [Fact]
    public void Saving_Settings_Keeps_Syslog_Over_Tls()
    {
        using var file = new TempConfig(c =>
        {
            c.Telemetry.Syslog.Enabled = true;
            c.Telemetry.Syslog.Host = "siem.example.test";
            c.Telemetry.Syslog.Port = 6514;
            c.Telemetry.Syslog.Protocol = "tls";
        });
        var editor = new OutputsEditor();
        editor.LoadFrom(file.Load().Telemetry);

        Assert.Equal("tls", editor.SyslogProtocol);
        Assert.True(editor.IsTls);

        var saved = SaveThrough(file, editor);                 // the user changed nothing and pressed Save
        Assert.Equal("tls", saved.Telemetry.Syslog.Protocol);
        Assert.Equal(6514, saved.Telemetry.Syslog.Port);
        Assert.True(saved.Telemetry.Syslog.Enabled);
    }

    [Theory]
    [InlineData("udp")]
    [InlineData("tcp")]
    [InlineData("tls")]
    public void Each_Syslog_Protocol_Survives_A_Load_And_A_Save(string protocol)
    {
        using var file = new TempConfig(c => c.Telemetry.Syslog.Protocol = protocol);
        var editor = new OutputsEditor();
        editor.LoadFrom(file.Load().Telemetry);
        Assert.Equal(protocol, SaveThrough(file, editor).Telemetry.Syslog.Protocol);
    }

    [Fact]
    public void The_Protocol_Picker_Offers_Udp_Tcp_And_Tls_And_Takes_No_Other_Word()
    {
        var editor = new OutputsEditor();
        Assert.Equal(new[] { "udp", "tcp", "tls" }, editor.SyslogProtocols);

        editor.SyslogProtocol = "TLS";
        Assert.Equal("tls", editor.SyslogProtocol);
        editor.SyslogProtocol = "carrier pigeon";
        Assert.Equal("tls", editor.SyslogProtocol);
        editor.SyslogProtocol = null!;                          // a picker with nothing selected hands over null
        Assert.Equal("tls", editor.SyslogProtocol);

        Assert.Contains("encrypted", editor.SyslogProtocolNote);
        editor.SyslogProtocol = "udp";
        Assert.Contains("not encrypted", editor.SyslogProtocolNote);
    }

    [Fact]
    public void The_Settings_Page_Saves_The_Protocol_Through_The_Editor_And_Has_No_Tcp_Or_Udp_Switch_Left()
    {
        string vm = Gui("ViewModels", "SettingsViewModel.cs");
        Assert.Contains("Outputs.ApplyTo(onDisk.Telemetry);", vm);
        Assert.Contains("Outputs.LoadFrom(c.Telemetry);", vm);
        Assert.DoesNotContain("SyslogTcp", vm);
        Assert.DoesNotContain("\"tcp\" : \"udp\"", vm);

        string xaml = Gui("Views", "SettingsView.xaml");
        Assert.DoesNotContain("SyslogTcp", xaml);
        Assert.Contains("ItemsSource=\"{Binding Outputs.SyslogProtocols}\" SelectedItem=\"{Binding Outputs.SyslogProtocol, Mode=TwoWay}\"", xaml);
    }

    // -------------------------------------------------------------- every field the new outputs need
    private static void FillEverything(BruceConfig c)
    {
        c.Telemetry.Format = "ecs";
        c.Telemetry.JsonlPath = "events/out.jsonl";
        c.Telemetry.Syslog = new SyslogConfig
        {
            Enabled = true, Host = "10.0.0.5", Port = 6514, Protocol = "tls", AppName = "Bruce-Lab",
            TlsValidateCertificate = false, TlsServerName = "siem.example.test", TlsCertificateSha256 = new string('A', 64),
        };
        c.Telemetry.Webhook = new WebhookConfig
        {
            Enabled = true, Url = "https://splunk.example.test:8088/services/collector/event",
            Headers = new[] { new WebhookHeaderConfig { Name = "X-Tenant", Value = "lab" } },
            SecretHeader = "Authorization", SecretPrefix = "Splunk ", SecretFile = @"C:\ProgramData\BruceEDR\webhook.secret",
            AllowSecretOverHttp = true, Envelope = WebhookEnvelopes.SplunkHec,
            HecSourcetype = "bruce:lab", HecSource = "lab-pc", HecIndex = "security",
        };
    }

    [Fact]
    public void Every_Output_Setting_Survives_A_Load_And_A_Save_And_What_The_Page_Does_Not_Show_Is_Left_Alone()
    {
        using var file = new TempConfig(FillEverything);
        var editor = new OutputsEditor(secretFileExists: _ => true);
        editor.LoadFrom(file.Load().Telemetry);

        var saved = SaveThrough(file, editor).Telemetry;
        Assert.Equal("ecs", saved.Format);                                   // not on the page
        Assert.Equal("events/out.jsonl", saved.JsonlPath);                   // not on the page
        var s = saved.Syslog;
        Assert.Equal(("10.0.0.5", 6514, "tls", "Bruce-Lab"), (s.Host, s.Port, s.Protocol, s.AppName));
        Assert.False(s.TlsValidateCertificate);
        Assert.Equal("siem.example.test", s.TlsServerName);
        Assert.Equal(new string('A', 64), s.TlsCertificateSha256);
        var w = saved.Webhook;
        Assert.Equal("https://splunk.example.test:8088/services/collector/event", w.Url);
        Assert.Equal(("X-Tenant", "lab"), (w.Headers.Single().Name, w.Headers.Single().Value));
        Assert.Equal(("Authorization", "Splunk "), (w.SecretHeader, w.SecretPrefix));   // the trailing space is the point
        Assert.Equal(@"C:\ProgramData\BruceEDR\webhook.secret", w.SecretFile);
        Assert.Equal("", w.SecretEnv);
        Assert.True(w.AllowSecretOverHttp);
        Assert.Equal(WebhookEnvelopes.SplunkHec, w.Envelope);
        Assert.Equal(("bruce:lab", "lab-pc", "security"), (w.HecSourcetype, w.HecSource, w.HecIndex));
    }

    [Fact]
    public void Editing_The_Fields_Writes_Them_To_The_File()
    {
        using var file = new TempConfig(_ => { });
        var editor = new OutputsEditor();
        editor.LoadFrom(file.Load().Telemetry);

        editor.SyslogProtocol = "tls";
        editor.SyslogPort = 6514;
        editor.SyslogAppName = "edr01";
        editor.TlsServerName = "logs.example.test";
        editor.TlsCertificateSha256 = "ab:cd " + new string('1', 60);       // as people paste a fingerprint
        editor.AddHeaderCommand.Execute(null);
        editor.Headers[0].Name = "X-Route";
        editor.Headers[0].Value = "edr";
        editor.AddHeaderCommand.Execute(null);                               // added and never filled in
        editor.Envelope = "splunk-hec";
        editor.HecIndex = "main";
        Assert.Null(editor.Problem());

        var saved = SaveThrough(file, editor).Telemetry;
        Assert.Equal(("tls", 6514, "edr01", "logs.example.test"), (saved.Syslog.Protocol, saved.Syslog.Port, saved.Syslog.AppName, saved.Syslog.TlsServerName));
        Assert.Equal("ABCD" + new string('1', 60), saved.Syslog.TlsCertificateSha256);
        Assert.Equal("X-Route", saved.Webhook.Headers.Single().Name);        // the blank row is not saved
        Assert.Equal(("splunk-hec", "main"), (saved.Webhook.Envelope, saved.Webhook.HecIndex));

        editor.RemoveHeaderCommand.Execute(editor.Headers[0]);
        editor.RemoveHeaderCommand.Execute(editor.Headers[0]);
        Assert.Empty(SaveThrough(file, editor).Telemetry.Webhook.Headers);
    }

    [Theory]
    [InlineData("two words")]
    [InlineData("")]                                                         // empty falls back to BruceEDR: no finding
    public void An_App_Name_With_A_Space_Stops_The_Save_And_Says_Why(string name)
    {
        var editor = new OutputsEditor();
        editor.LoadFrom(new TelemetryConfig());
        editor.SyslogAppName = name;
        if (name.Length == 0) { Assert.Null(editor.Problem()); return; }

        string? problem = editor.Problem();
        Assert.NotNull(problem);
        Assert.Contains("telemetry.syslog.appName", problem);
        Assert.Contains(editor.Issues, i => i.IsError && i.Word == "Fix" && i.Text.Contains("appName"));
        Assert.True(editor.HasIssues);
    }

    [Fact]
    public void A_Header_That_Looks_Like_A_Credential_Stops_The_Save_And_Points_At_The_Secret_Header()
    {
        var editor = new OutputsEditor();
        editor.LoadFrom(new TelemetryConfig());
        editor.AddHeaderCommand.Execute(null);
        editor.Headers[0].Name = "X-Api-Token";
        editor.Headers[0].Value = "not-a-real-token";

        string? problem = editor.Problem();
        Assert.NotNull(problem);
        Assert.Contains("looks like a credential", problem);
        Assert.Contains("secretHeader", problem);

        editor.Headers[0].Name = "X-Tenant";                                 // fixed: the finding goes without a reload
        Assert.Null(editor.Problem());
        Assert.False(editor.HasIssues);
    }

    [Fact]
    public void A_Warning_From_The_Config_Check_Is_Shown_But_Does_Not_Stop_The_Save()
    {
        var editor = new OutputsEditor();
        editor.LoadFrom(new TelemetryConfig());
        editor.SecretHeader = "Authorization";                               // and nothing says where the secret is

        var note = Assert.Single(editor.Issues);
        Assert.False(note.IsError);
        Assert.Equal("Note", note.Word);
        Assert.Contains("neither 'secretFile' nor 'secretEnv'", note.Text);
        Assert.Null(editor.Problem());
    }

    [Fact]
    public void The_Bad_Port_And_Bad_Url_Messages_Are_Still_The_Plain_Ones()
    {
        var editor = new OutputsEditor();
        editor.LoadFrom(new TelemetryConfig());
        editor.SyslogPort = 70000;
        Assert.Equal("Syslog port must be between 1 and 65535.", editor.Problem());
        editor.SyslogPort = 514;
        editor.WebhookEnabled = true;
        editor.WebhookUrl = "splunk.example.test";
        Assert.Equal("Webhook URL must be a full http:// or https:// address when webhook forwarding is on.", editor.Problem());
    }

    // -------------------------------------------------------------- the secret: where it is kept, never what it is
    [Fact]
    public void The_Secret_Source_Is_One_Of_File_Or_Environment_Variable_And_Only_That_One_Is_Saved()
    {
        var t = new TelemetryConfig();
        t.Webhook.SecretHeader = "Authorization";
        t.Webhook.SecretFile = @"C:\ProgramData\BruceEDR\webhook.secret";
        t.Webhook.SecretEnv = "BRUCE_WEBHOOK_SECRET";                        // both: the agent uses the file
        var editor = new OutputsEditor(secretFileExists: _ => false);
        editor.LoadFrom(t);

        Assert.Equal(OutputsEditor.SecretFromFile, editor.SecretSource);
        Assert.True(editor.IsSecretFile);
        Assert.Contains("does not exist yet", editor.SecretSourceNote);

        var file = new TelemetryConfig();
        editor.ApplyTo(file);
        Assert.Equal((@"C:\ProgramData\BruceEDR\webhook.secret", ""), (file.Webhook.SecretFile, file.Webhook.SecretEnv));

        editor.SecretSource = OutputsEditor.SecretFromEnv;
        Assert.True(editor.IsSecretEnv);
        Assert.Contains("never the secret", editor.SecretSourceNote);
        var env = new TelemetryConfig();
        editor.ApplyTo(env);
        Assert.Equal(("", "BRUCE_WEBHOOK_SECRET"), (env.Webhook.SecretFile, env.Webhook.SecretEnv));

        editor.SecretSource = OutputsEditor.SecretNone;
        var none = new TelemetryConfig();
        editor.ApplyTo(none);
        Assert.Equal(("", ""), (none.Webhook.SecretFile, none.Webhook.SecretEnv));
    }

    [Fact]
    public void Set_Secret_Hands_The_Secret_To_The_Protected_File_And_Keeps_It_Out_Of_The_Editor_And_The_Config()
    {
        const string secret = "test-value-that-is-not-a-real-token";
        var written = new List<string>();
        bool exists = false;
        var editor = new OutputsEditor(s => { written.Add(s); exists = true; return null; }, _ => exists);
        editor.LoadFrom(new TelemetryConfig());
        editor.SecretHeader = "Authorization";

        Assert.True(editor.SetSecret(secret));

        Assert.Equal(new[] { secret }, written);                             // the fake stands in for WebhookSecret.Write
        Assert.Equal(OutputsEditor.SecretFromFile, editor.SecretSource);
        Assert.Equal(WebhookSecret.DefaultFile, editor.SecretFile);
        Assert.False(editor.SecretMessageIsError);
        Assert.Contains("Save changes", editor.SecretMessage);
        Assert.Contains("The file is there", editor.SecretSourceNote);

        // Nothing the page can bind to, and nothing that is saved, holds the secret.
        foreach (var p in typeof(OutputsEditor).GetProperties())
            if (p.PropertyType == typeof(string)) Assert.DoesNotContain(secret, (string?)p.GetValue(editor) ?? "");
        var config = new BruceConfig();
        editor.ApplyTo(config.Telemetry);
        Assert.DoesNotContain(secret, System.Text.Json.JsonSerializer.Serialize(config));
    }

    [Fact]
    public void Set_Secret_Says_Why_When_The_File_Could_Not_Be_Written_And_Changes_Nothing()
    {
        int calls = 0;
        var editor = new OutputsEditor(_ => { calls++; return "the folder is not private"; }, _ => false);
        editor.LoadFrom(new TelemetryConfig());

        Assert.False(editor.SetSecret("   "));                               // nothing typed: the writer is not even asked
        Assert.Equal(0, calls);
        Assert.True(editor.SecretMessageIsError);

        Assert.False(editor.SetSecret("test-value"));
        Assert.Equal(1, calls);
        Assert.Equal("The secret was not saved: the folder is not private", editor.SecretMessage);
        Assert.Equal(OutputsEditor.SecretNone, editor.SecretSource);
        Assert.Equal("", editor.SecretFile);
    }

    [Fact]
    public void A_Prefix_Preset_Keeps_Its_Trailing_Space_And_Names_Authorization_When_No_Header_Is_Set()
    {
        var editor = new OutputsEditor();
        editor.LoadFrom(new TelemetryConfig());
        var splunk = editor.PrefixPresets.Single(p => p.Label == "Splunk");
        editor.UsePrefixCommand.Execute(splunk);
        Assert.Equal(("Authorization", "Splunk "), (editor.SecretHeader, editor.SecretPrefix));

        editor.SecretHeader = "X-Auth";
        editor.UsePrefixCommand.Execute(editor.PrefixPresets.Single(p => p.Label == "ApiKey"));
        Assert.Equal(("X-Auth", "ApiKey "), (editor.SecretHeader, editor.SecretPrefix));   // a header the user chose is kept
        editor.UsePrefixCommand.Execute(editor.PrefixPresets.Single(p => p.Label == "None"));
        Assert.Equal("", editor.SecretPrefix);
        Assert.Contains(editor.PrefixPresets, p => p.Prefix == "Bearer ");
    }

    [Fact]
    public void Sending_The_Secret_Over_Http_And_Switching_The_Certificate_Check_Off_Each_Carry_A_Warning()
    {
        var editor = new OutputsEditor();
        editor.LoadFrom(new TelemetryConfig());
        Assert.Equal("", editor.HttpWarning);
        Assert.Equal("", editor.TlsValidateWarning);

        editor.AllowSecretOverHttp = true;
        Assert.Contains("anyone on the network path can read it", editor.HttpWarning);

        editor.TlsValidateCertificate = false;
        Assert.Contains("any server can pose as yours", editor.TlsValidateWarning);
        editor.TlsCertificateSha256 = new string('b', 64);                   // pinned: the one safe way to have it off
        Assert.Equal("", editor.TlsValidateWarning);
    }

    // -------------------------------------------------------------- the page is wired to the editor
    [Fact]
    public void Every_Outputs_Binding_On_The_Settings_Page_Names_A_Property_Of_The_Editor()
    {
        string xaml = Gui("Views", "SettingsView.xaml");
        var names = Regex.Matches(xaml, @"\{Binding (?:DataContext\.)?Outputs\.(\w+)").Select(m => m.Groups[1].Value).Distinct().ToList();
        Assert.True(names.Count >= 25, "the page binds the syslog and webhook fields");
        foreach (var name in names)
            Assert.True(typeof(OutputsEditor).GetProperty(name) is not null, $"SettingsView.xaml binds Outputs.{name}, which OutputsEditor does not have");

        foreach (var needed in new[]
        {
            "SyslogAppName", "TlsValidateCertificate", "TlsServerName", "TlsCertificateSha256", "Headers", "AddHeaderCommand",
            "RemoveHeaderCommand", "SecretHeader", "SecretPrefix", "PrefixPresets", "UsePrefixCommand", "SecretSources", "SecretSource",
            "SecretFile", "SecretEnv", "SecretSourceNote", "SecretMessage", "AllowSecretOverHttp", "HttpWarning", "Envelopes", "Envelope",
            "HecSourcetype", "HecSource", "HecIndex", "Issues", "HasIssues",
        })
            Assert.Contains(needed, names);

        // The row templates bind the rows' own properties.
        foreach (var (type, props) in new[]
        {
            (typeof(OutputHeaderRow), new[] { "Name", "Value" }),
            (typeof(SecretPrefixPreset), new[] { "Label", "Hint" }),
            (typeof(OutputIssueRow), new[] { "Word", "Level", "Text" }),
        })
            foreach (var prop in props)
            {
                Assert.NotNull(type.GetProperty(prop));
                Assert.Contains("{Binding " + prop + "}", xaml.Replace(", Converter={StaticResource LevelBrush}", ""));
            }
    }

    [Fact]
    public void The_Secret_Box_Is_Not_Bound_To_Anything_And_Is_Cleared_After_Use()
    {
        string xaml = Gui("Views", "SettingsView.xaml");
        Assert.Contains("<PasswordBox x:Name=\"WebhookSecretBox\"", xaml);
        Assert.Contains("Command=\"{Binding SetWebhookSecretCommand}\" CommandParameter=\"{Binding ElementName=WebhookSecretBox}\"", xaml);
        Assert.DoesNotContain("Outputs.Secret}", xaml);                      // no field for the secret itself
        Assert.DoesNotContain("Outputs.SecretValue", xaml);

        string vm = Gui("ViewModels", "SettingsViewModel.cs");
        int at = vm.IndexOf("private void SetWebhookSecret(object? p)", StringComparison.Ordinal);
        Assert.True(at > 0);
        string body = vm.Substring(at, 420);
        Assert.Contains("box.Clear();", body);
        Assert.Contains("Outputs.SetSecret(secret)", body);
        Assert.DoesNotContain("AppLog.Info(secret", body);

        // The editor's default writer is the agent's own: the same protected file --set-webhook-secret writes.
        Assert.Contains("secret => WebhookSecret.Write(secret)", Gui("ViewModels", "Status", "OutputsEditor.cs"));
    }
}
