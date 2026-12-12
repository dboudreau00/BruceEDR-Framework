using BruceEDR.Configuration;
using BruceEDR.Gui.ViewModels;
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
}
