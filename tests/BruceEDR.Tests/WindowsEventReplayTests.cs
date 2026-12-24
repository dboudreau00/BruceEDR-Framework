using System.Diagnostics.Eventing.Reader;
using System.IO.Compression;
using System.Security;
using System.Text;
using BruceEDR.Activity;
using BruceEDR.Core;
using BruceEDR.Hosting;
using BruceEDR.Replay;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// Builds small synthetic Windows event recordings in the shapes BruceEDR reads: Sysmon and Security events as XML
/// (wevtutil, Get-WinEvent ToXml) and as Security-Datasets JSON lines. Every value is invented: documentation addresses,
/// made-up names, no malware and nothing that runs.
/// </summary>
internal static class SysmonFixture
{
    public const string Ns = "http://schemas.microsoft.com/win/2004/08/events/event";
    private static long _record = 1000;

    public static readonly DateTime T0 = new(2026, 3, 4, 14, 2, 11, DateTimeKind.Utc);

    /// <summary>One Sysmon event as Windows writes it, its UtcTime <paramref name="ms"/> after <see cref="T0"/>.</summary>
    public static string Sysmon(int id, int ms, params (string Name, string Value)[] data)
    {
        var t = T0.AddMilliseconds(ms);
        var all = new List<(string, string)> { ("RuleName", "-"), ("UtcTime", t.ToString("yyyy-MM-dd HH:mm:ss.fff")) };
        all.AddRange(data);
        return Event("Microsoft-Windows-Sysmon", "Microsoft-Windows-Sysmon/Operational", id, t.AddMilliseconds(3), all);
    }

    /// <summary>A Security event, timed by TimeCreated alone (it has no UtcTime).</summary>
    public static string Security(int id, int ms, params (string Name, string Value)[] data)
        => Event("Microsoft-Windows-Security-Auditing", "Security", id, T0.AddMilliseconds(ms), data);

    public static string Event(string provider, string channel, int id, DateTime created, IEnumerable<(string Name, string Value)> data)
    {
        var sb = new StringBuilder();
        sb.Append($"<Event xmlns=\"{Ns}\"><System><Provider Name=\"{provider}\" Guid=\"{{5770385f-c22a-43e0-bf4c-06f5698ffbd9}}\"/>");
        sb.Append($"<EventID>{id}</EventID><Version>5</Version><Level>4</Level>");
        // Nine fraction digits, as Windows writes SystemTime.
        sb.Append($"<TimeCreated SystemTime=\"{created:yyyy-MM-ddTHH:mm:ss.fffffff}00Z\"/>");
        sb.Append($"<EventRecordID>{Interlocked.Increment(ref _record)}</EventRecordID>");
        sb.Append("<Execution ProcessID=\"3200\" ThreadID=\"4100\"/>");
        sb.Append($"<Channel>{channel}</Channel><Computer>LAB-PC.example.test</Computer><Security UserID=\"S-1-5-18\"/></System><EventData>");
        foreach (var (n, v) in data) sb.Append($"<Data Name=\"{n}\">{SecurityElement.Escape(v)}</Data>");
        sb.Append("</EventData></Event>");
        return sb.ToString();
    }

    public static string Wrap(IEnumerable<string> events) => "<Events>" + string.Concat(events) + "</Events>";

    public static WindowsEventImport Read(IEnumerable<string> events, string name = "fixture")
        => WindowsEventReplay.ReadXml(new MemoryStream(Encoding.UTF8.GetBytes(Wrap(events))), name);

    public static (string, string) D(string name, string value) => (name, value);

    public static string Guid(int n) => $"{{6a3b2c1d-0000-4000-8000-{n:D12}}}";

    // ---- the event kinds, with the fields the Sysmon schema gives them

    /// <summary>
    /// A process start. Without <paramref name="parentImage"/> the event names no parent, the way Sysmon writes one it cannot tell
    /// ("-" and a GUID of zeros): most tests are about the process itself, or give the parent a start of its own.
    /// </summary>
    public static string Start(int ms, int pid, int ppid, string image, string cmd, int guid, string user = "LAB\\student",
        string parentImage = "-", int parentGuid = 0, string parentCmd = "-")
        => Sysmon(1, ms, D("ProcessGuid", Guid(guid)), D("ProcessId", pid.ToString()), D("Image", image), D("CommandLine", cmd),
                  D("User", user), D("ParentProcessGuid", parentGuid == 0 ? NoGuid : Guid(parentGuid)), D("ParentProcessId", ppid.ToString()),
                  D("ParentImage", parentImage), D("ParentCommandLine", parentCmd));

    /// <summary>The ProcessGuid Sysmon writes for a process it cannot tell.</summary>
    public const string NoGuid = "{00000000-0000-0000-0000-000000000000}";

    public static string Stop(int ms, int pid, string image, int guid)
        => Sysmon(5, ms, D("ProcessGuid", Guid(guid)), D("ProcessId", pid.ToString()), D("Image", image), D("User", "LAB\\student"));

    public static string Net(int ms, int pid, string image, int guid, string ip, int port, bool initiated = true)
        => Sysmon(3, ms, D("ProcessGuid", Guid(guid)), D("ProcessId", pid.ToString()), D("Image", image), D("User", "LAB\\student"),
                  D("Protocol", "tcp"), D("Initiated", initiated ? "true" : "false"), D("SourceIsIpv6", "false"),
                  D("SourceIp", "192.168.56.20"), D("SourcePort", "50112"), D("DestinationIsIpv6", "false"),
                  D("DestinationIp", ip), D("DestinationPort", port.ToString()));

    public static string FileCreate(int ms, int pid, string image, int guid, string path)
        => Sysmon(11, ms, D("ProcessGuid", Guid(guid)), D("ProcessId", pid.ToString()), D("Image", image),
                  D("TargetFilename", path), D("CreationUtcTime", T0.ToString("yyyy-MM-dd HH:mm:ss.fff")), D("User", "LAB\\student"));

    public static string Reg(int id, int ms, int pid, string image, int guid, string type, string target, string details = "")
        => Sysmon(id, ms, D("EventType", type), D("ProcessGuid", Guid(guid)), D("ProcessId", pid.ToString()), D("Image", image),
                  D("TargetObject", target), D("Details", details), D("User", "LAB\\student"));

    public static string Dns(int ms, int pid, string image, int guid, string name, string status = "0")
        => Sysmon(22, ms, D("ProcessGuid", Guid(guid)), D("ProcessId", pid.ToString()), D("QueryName", name),
                  D("QueryStatus", status), D("QueryResults", "type:  5 example.test;"), D("Image", image), D("User", "LAB\\student"));
}

public class WindowsEventReplayMappingTests
{
    private static Signal Only(WindowsEventImport import)
    {
        Assert.Empty(import.Warnings);
        return Assert.Single(import.Scenario.Events).Signal;
    }

    [Fact]
    public void Sysmon_Process_Create_Becomes_A_Process_Start_With_Its_Identity()
    {
        var s = Only(SysmonFixture.Read(new[]
        {
            SysmonFixture.Start(0, 4816, 3120, @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "powershell.exe -nop", 1)
        }));

        Assert.Equal(SignalKind.ProcessStart, s.Kind);
        Assert.Equal(4816, s.Pid);
        Assert.Equal(3120, s.ParentPid);
        Assert.Equal("powershell.exe", s.ProcessName);
        Assert.Equal(@"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", s.ImagePath);
        Assert.Equal("powershell.exe -nop", s.CommandLine);
        Assert.Equal(@"LAB\student", s.User);
        Assert.Equal(SysmonFixture.T0, s.TimestampUtc);
    }

    [Fact]
    public void Sysmon_Network_Connection_Opened_Here_Becomes_A_Network_Connect()
    {
        var s = Only(SysmonFixture.Read(new[] { SysmonFixture.Net(0, 500, @"C:\Tools\a.exe", 1, "203.0.113.77", 443) }));
        Assert.Equal(SignalKind.NetworkConnect, s.Kind);
        Assert.Equal(500, s.Pid);
        Assert.Equal("a.exe", s.ProcessName);
        Assert.Equal("203.0.113.77", s.RemoteAddress);
        Assert.Equal(443, s.RemotePort);
    }

    [Fact]
    public void Sysmon_Process_Terminated_Becomes_A_Process_Stop()
    {
        var s = Only(SysmonFixture.Read(new[] { SysmonFixture.Stop(0, 500, @"C:\Tools\a.exe", 1) }));
        Assert.Equal(SignalKind.ProcessStop, s.Kind);
        Assert.Equal(500, s.Pid);
        Assert.Equal("a.exe", s.ProcessName);
    }

    [Fact]
    public void Sysmon_Image_Loaded_Becomes_An_Image_Load_Of_The_Module()
    {
        var s = Only(SysmonFixture.Read(new[]
        {
            SysmonFixture.Sysmon(7, 0, SysmonFixture.D("ProcessGuid", SysmonFixture.Guid(1)), SysmonFixture.D("ProcessId", "500"),
                SysmonFixture.D("Image", @"C:\Tools\a.exe"), SysmonFixture.D("ImageLoaded", @"C:\Windows\System32\vaultcli.dll"),
                SysmonFixture.D("Signed", "true"), SysmonFixture.D("User", "LAB\\student"))
        }));
        Assert.Equal(SignalKind.ImageLoad, s.Kind);
        Assert.Equal(@"C:\Windows\System32\vaultcli.dll", s.FilePath);
        Assert.Equal(@"C:\Windows\System32\vaultcli.dll", s.Detail);
    }

    [Fact]
    public void Sysmon_Process_Access_Becomes_A_Process_Access_Naming_The_Target_As_The_Engine_Does()
    {
        var s = Only(SysmonFixture.Read(new[]
        {
            // Sysmon spells event 10's GUID fields "GUID", not "Guid".
            SysmonFixture.Sysmon(10, 0, SysmonFixture.D("SourceProcessGUID", SysmonFixture.Guid(1)), SysmonFixture.D("SourceProcessId", "500"),
                SysmonFixture.D("SourceThreadId", "512"), SysmonFixture.D("SourceImage", @"C:\Tools\a.exe"),
                SysmonFixture.D("TargetProcessGUID", SysmonFixture.Guid(2)), SysmonFixture.D("TargetProcessId", "712"),
                SysmonFixture.D("TargetImage", @"C:\Windows\System32\lsass.exe"), SysmonFixture.D("GrantedAccess", "0x1410"),
                SysmonFixture.D("CallTrace", "C:\\Windows\\SYSTEM32\\ntdll.dll+9d204"), SysmonFixture.D("SourceUser", "LAB\\student"),
                SysmonFixture.D("TargetUser", "NT AUTHORITY\\SYSTEM"))
        }));
        Assert.Equal(SignalKind.ProcessAccess, s.Kind);
        Assert.Equal(500, s.Pid);
        Assert.Equal(712, s.TargetPid);
        Assert.Equal(0x1410u, s.DesiredAccess);
        Assert.StartsWith("open-process:lsass.exe:", s.Detail);
        Assert.Contains("PROCESS_VM_READ", s.Detail);
    }

    [Fact]
    public void Sysmon_File_Create_And_Both_File_Delete_Events_Map_To_File_Signals()
    {
        var import = SysmonFixture.Read(new[]
        {
            SysmonFixture.FileCreate(0, 500, @"C:\Tools\a.exe", 1, @"C:\Users\student\AppData\Local\Temp\x.zip"),
            SysmonFixture.Sysmon(23, 10, SysmonFixture.D("ProcessGuid", SysmonFixture.Guid(1)), SysmonFixture.D("ProcessId", "500"),
                SysmonFixture.D("Image", @"C:\Tools\a.exe"), SysmonFixture.D("TargetFilename", @"C:\Users\student\AppData\Local\Temp\x.zip"),
                SysmonFixture.D("Hashes", "SHA256=00"), SysmonFixture.D("IsExecutable", "false"), SysmonFixture.D("Archived", "true")),
            SysmonFixture.Sysmon(26, 20, SysmonFixture.D("ProcessGuid", SysmonFixture.Guid(1)), SysmonFixture.D("ProcessId", "500"),
                SysmonFixture.D("Image", @"C:\Tools\a.exe"), SysmonFixture.D("TargetFilename", @"C:\Users\student\AppData\Local\Temp\y.txt"),
                SysmonFixture.D("Hashes", "SHA256=00"), SysmonFixture.D("IsExecutable", "false"))
        });
        Assert.Empty(import.Warnings);
        var s = import.Scenario.Events.Select(e => e.Signal).ToList();
        Assert.Equal(new[] { SignalKind.FileCreate, SignalKind.FileDelete, SignalKind.FileDelete }, s.Select(x => x.Kind));
        Assert.Equal("create", s[0].Detail);
        Assert.Equal(@"C:\Users\student\AppData\Local\Temp\x.zip", s[0].FilePath);
        Assert.All(s.Skip(1), x => Assert.Equal("delete", x.Detail));
        Assert.Equal(@"C:\Users\student\AppData\Local\Temp\y.txt", s[2].FilePath);
    }

    [Fact]
    public void Sysmon_Registry_Events_Map_To_Registry_Writes_The_Way_The_Live_Monitor_Writes_Them()
    {
        const string run = @"HKU\S-1-5-21-1-2-3-1001\Software\Microsoft\Windows\CurrentVersion\Run";
        var import = SysmonFixture.Read(new[]
        {
            SysmonFixture.Reg(12, 0, 500, @"C:\Tools\a.exe", 1, "CreateKey", run + @"\Sub"),
            SysmonFixture.Reg(13, 10, 500, @"C:\Tools\a.exe", 1, "SetValue", run + @"\Updater", @"C:\Tools\a.exe"),
            SysmonFixture.Reg(12, 20, 500, @"C:\Tools\a.exe", 1, "DeleteValue", run + @"\Updater"),
            SysmonFixture.Reg(14, 30, 500, @"C:\Tools\a.exe", 1, "RenameKey", run + @"\Sub", run + @"\Sub2")
        });
        Assert.Empty(import.Warnings);
        var s = import.Scenario.Events.Select(e => e.Signal).ToList();
        Assert.All(s, x => Assert.Equal(SignalKind.RegistryWrite, x.Kind));
        Assert.Equal(new[] { "create-key", "set-value", "delete-value", "rename-key" }, s.Select(x => x.Detail));
        // As RegistryMonitor does: the key path ends in the value's name, and the value is named on its own too.
        Assert.Equal(run + @"\Updater", s[1].RegistryKey);
        Assert.Equal("Updater", s[1].RegistryValue);
        Assert.Null(s[0].RegistryValue);
        Assert.Equal("Updater", s[2].RegistryValue);
    }

    [Fact]
    public void Sysmon_Dns_Query_Becomes_A_Dns_Query_And_A_Failed_One_Says_So()
    {
        var import = SysmonFixture.Read(new[]
        {
            SysmonFixture.Dns(0, 500, @"C:\Tools\a.exe", 1, "CDN-Update-7F2.ddns.net"),
            SysmonFixture.Dns(10, 500, @"C:\Tools\a.exe", 1, "missing.example.test", "9003")
        });
        Assert.Empty(import.Warnings);
        var s = import.Scenario.Events.Select(e => e.Signal).ToList();
        Assert.Equal("cdn-update-7f2.ddns.net", s[0].Domain);
        Assert.Equal("dns-query", s[0].Detail);
        Assert.Equal("dns-failed:9003", s[1].Detail);
    }

    [Fact]
    public void Security_4688_Becomes_A_Process_Start_With_Hex_Pids_And_The_Command_Line()
    {
        var import = SysmonFixture.Read(new[]
        {
            SysmonFixture.Security(4688, 0, SysmonFixture.D("SubjectUserSid", "S-1-5-18"), SysmonFixture.D("SubjectUserName", "LAB-PC$"),
                SysmonFixture.D("SubjectDomainName", "LAB"), SysmonFixture.D("SubjectLogonId", "0x3e7"),
                SysmonFixture.D("NewProcessId", "0x2bc"), SysmonFixture.D("NewProcessName", @"C:\Windows\System32\rundll32.exe"),
                SysmonFixture.D("TokenElevationType", "%%1938"), SysmonFixture.D("ProcessId", "0xe74"),
                SysmonFixture.D("CommandLine", "rundll32.exe shell32.dll,Control_RunDLL"), SysmonFixture.D("TargetUserSid", "S-1-5-21-1"),
                SysmonFixture.D("TargetUserName", "student"), SysmonFixture.D("TargetDomainName", "LAB"),
                SysmonFixture.D("TargetLogonId", "0x4a5af0"), SysmonFixture.D("ParentProcessName", @"C:\Windows\explorer.exe"),
                SysmonFixture.D("MandatoryLabel", "S-1-16-8192"))
        });
        Assert.Empty(import.Warnings);
        // The parent the event names, which the recording does not show starting, then the process itself.
        Assert.Equal(new[] { 0xe74, 0x2bc }, import.Scenario.Events.Select(e => e.Signal.Pid));
        Assert.Equal((@"C:\Windows\explorer.exe", ProcessRundown.Detail), (import.Scenario.Events[0].Signal.ImagePath, import.Scenario.Events[0].Signal.Detail));
        var s = import.Scenario.Events[1].Signal;
        Assert.Equal(SignalKind.ProcessStart, s.Kind);
        Assert.Null(s.Detail);
        Assert.Equal(0xe74, s.ParentPid);
        Assert.Equal("rundll32.exe", s.ProcessName);
        Assert.Equal("rundll32.exe shell32.dll,Control_RunDLL", s.CommandLine);
        Assert.Equal(@"LAB\student", s.User);
        // Nine fraction digits in SystemTime are read, and the time is kept to the millisecond.
        Assert.Equal(SysmonFixture.T0, s.TimestampUtc);
    }

    [Fact]
    public void Events_With_No_Signal_Are_Counted_By_Reason_And_Never_Dropped_Silently()
    {
        var import = SysmonFixture.Read(new[]
        {
            SysmonFixture.Start(0, 500, 400, @"C:\Tools\a.exe", "a.exe", 1),
            SysmonFixture.Sysmon(4, 1, SysmonFixture.D("State", "Started")),
            SysmonFixture.Sysmon(17, 2, SysmonFixture.D("EventType", "CreatePipe"), SysmonFixture.D("PipeName", "\\demo")),
            SysmonFixture.Sysmon(17, 3, SysmonFixture.D("EventType", "CreatePipe"), SysmonFixture.D("PipeName", "\\demo2")),
            SysmonFixture.Net(4, 500, @"C:\Tools\a.exe", 1, "198.51.100.9", 445, initiated: false),
            SysmonFixture.Dns(5, 500, @"C:\Tools\a.exe", 1, "wpad"),
            SysmonFixture.Sysmon(10, 6, SysmonFixture.D("SourceProcessId", "500"), SysmonFixture.D("TargetProcessId", "600"),
                SysmonFixture.D("SourceImage", @"C:\Tools\a.exe"), SysmonFixture.D("TargetImage", @"C:\Tools\b.exe"),
                SysmonFixture.D("GrantedAccess", "0x1000")),
            SysmonFixture.Security(4688, 7, SysmonFixture.D("NewProcessId", "0x1f4"), SysmonFixture.D("NewProcessName", @"C:\Tools\a.exe"),
                SysmonFixture.D("ProcessId", "0x190")),
            SysmonFixture.Security(4624, 8, SysmonFixture.D("TargetUserName", "student")),
            SysmonFixture.Event("Microsoft-Windows-PowerShell", "Microsoft-Windows-PowerShell/Operational", 4104,
                SysmonFixture.T0.AddMilliseconds(9), new[] { SysmonFixture.D("ScriptBlockText", "Get-Date") })
        });

        Assert.Empty(import.Warnings);
        Assert.Equal(10, import.EventsRead);
        Assert.Single(import.Scenario.Events);
        Assert.Equal(9, import.SkippedCount);
        Assert.Equal(2, import.Skipped["Sysmon event 17 (pipe created): BruceEDR has no signal for it"]);
        Assert.Contains(import.Skipped.Keys, k => k.StartsWith("Sysmon event 4 ", StringComparison.Ordinal));
        Assert.Contains(import.Skipped.Keys, k => k.Contains("inbound connection"));
        Assert.Contains(import.Skipped.Keys, k => k.StartsWith("Sysmon event 22: a local or background name"));
        Assert.Contains(import.Skipped.Keys, k => k.StartsWith("Sysmon event 10: access rights"));
        Assert.Contains(import.Skipped.Keys, k => k.StartsWith("Security event 4688: the recording also has Sysmon process creation"));
        Assert.Contains(import.Skipped.Keys, k => k.StartsWith("Security event 4624"));
        Assert.Contains(import.Skipped.Keys, k => k.StartsWith("Microsoft-Windows-PowerShell event 4104"));
        // The notes a person reads say the same.
        Assert.Contains(import.Notes(), n => n == "10 Windows event(s) read, 1 signal(s) to replay, 9 skipped");
        Assert.Contains(import.Notes(), n => n == "skipped 2: Sysmon event 17 (pipe created): BruceEDR has no signal for it");
    }

    [Fact]
    public void An_Event_Missing_A_Field_It_Needs_Is_A_Warning_Not_A_Guess()
    {
        var import = SysmonFixture.Read(new[]
        {
            SysmonFixture.Sysmon(11, 0, SysmonFixture.D("ProcessId", "500"), SysmonFixture.D("Image", @"C:\Tools\a.exe")),
            SysmonFixture.Reg(12, 1, 500, @"C:\Tools\a.exe", 1, "SomethingNew", @"HKLM\Software\X")
        });
        Assert.Empty(import.Scenario.Events);
        Assert.Contains(import.Warnings, w => w.Contains("Sysmon event 11") && w.Contains("TargetFilename"));
        Assert.Contains(import.Skipped.Keys, k => k.Contains("EventType 'SomethingNew'"));
        Assert.Contains(import.Warnings, w => w.Contains("no event in this file became a signal"));
    }

    [Fact]
    public void An_Undeclared_Windows_Xml_Export_Replays_Every_Event_Even_With_Late_Ansi_Text()
    {
        // Match the VM recording: the first non-UTF-8 text is well beyond the XML reader buffer.
        var events = Enumerable.Range(0, 818).Select(i =>
            SysmonFixture.Start(i, i + 500, 400, @"C:\Tools\a.exe",
                i == 110 ? "a.exe Microsoft® Windows® \u2013 test" : "a.exe", i + 1)).ToArray();
        var bytes = CodePagesEncodingProvider.Instance.GetEncoding(1252)!.GetBytes(SysmonFixture.Wrap(events));
        var actual = WindowsEventReplay.ReadXml(new MemoryStream(bytes), "fixture");
        var expected = SysmonFixture.Read(events);
        Assert.Empty(actual.Warnings);
        Assert.Equal(818, actual.EventsRead);
        Assert.Contains(actual.Notes(), n => n.Contains("1252"));
        Assert.Equal(TraceFormat.Write(expected.Scenario), TraceFormat.Write(actual.Scenario));
    }

    [Fact]
    public void Xml_With_A_Bom_Or_Encoding_Declaration_Must_Not_Fall_Back_To_Ansi()
    {
        string xml = SysmonFixture.Start(0, 500, 400, @"C:\Tools\a.exe", "a.exe ®", 1);
        foreach (string prefix in new[] { "\uFEFF", "<?xml version=\"1.0\" encoding=\"UTF-8\"?>" })
        {
            byte[] invalid = Encoding.UTF8.GetBytes(prefix).Concat(Encoding.Latin1.GetBytes(xml)).ToArray();
            var result = WindowsEventReplay.ReadXml(new MemoryStream(invalid), "bad");
            Assert.NotEmpty(result.Warnings);
            Assert.DoesNotContain(result.Notes(), n => n.Contains("1252"));
        }
        var unicode = Encoding.Unicode.GetPreamble().Concat(Encoding.Unicode.GetBytes(xml)).ToArray();
        Assert.Empty(WindowsEventReplay.ReadXml(new MemoryStream(unicode), "unicode").Warnings);
    }

    [Fact]
    public void A_Zip_Can_Mix_Ansi_And_Utf8_Windows_Xml_Without_Changing_The_Text()
    {
        string a = SysmonFixture.Start(0, 500, 400, @"C:\Tools\a.exe", "a.exe ®", 1);
        string b = SysmonFixture.Start(1, 501, 400, @"C:\Tools\b.exe", "b.exe 例", 2);
        string path = Path.Combine(Path.GetTempPath(), $"bruce-{System.Guid.NewGuid()}.zip");
        try
        {
            using (var zip = ZipFile.Open(path, ZipArchiveMode.Create))
            {
                using (var entry = zip.CreateEntry("a.xml").Open()) entry.Write(Encoding.Latin1.GetBytes(a));
                using (var entry = zip.CreateEntry("b.xml").Open()) entry.Write(Encoding.UTF8.GetBytes(b));
            }
            var result = ReplayLoader.Load(path);
            Assert.Empty(result.Warnings);
            Assert.Equal(SysmonFixture.Read(new[] { a, b }).Scenario.Events.Select(e => e.Signal.CommandLine),
                         result.Scenario.Events.Select(e => e.Signal.CommandLine));
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public void A_Hostile_Xml_File_Gives_A_Warning_And_Never_Resolves_An_Entity()
    {
        string xml = "<?xml version=\"1.0\"?><!DOCTYPE x [<!ENTITY e SYSTEM \"http://198.51.100.1/x\">]><Events>&e;</Events>";
        var import = WindowsEventReplay.ReadXml(new MemoryStream(Encoding.UTF8.GetBytes(xml)), "hostile");
        Assert.Empty(import.Scenario.Events);
        Assert.Contains(import.Warnings, w => w.Contains("could not be read"));
    }

    [Fact]
    public void A_Bare_Wevtutil_Export_And_A_Newest_First_Get_WinEvent_Export_Give_The_Same_Scenario()
    {
        var events = new[]
        {
            SysmonFixture.Start(0, 500, 400, @"C:\Tools\a.exe", "a.exe", 1),
            SysmonFixture.FileCreate(150, 500, @"C:\Tools\a.exe", 1, @"C:\Temp\a.txt"),
            SysmonFixture.Net(900, 500, @"C:\Tools\a.exe", 1, "203.0.113.5", 80),
            SysmonFixture.Stop(1500, 500, @"C:\Tools\a.exe", 1)
        };
        // wevtutil qe ... /f:xml without /e: one <Event> after another, no root element.
        var bare = WindowsEventReplay.ReadXml(new MemoryStream(Encoding.UTF8.GetBytes(string.Concat(events))), "x");
        // Get-WinEvent returns the newest event first.
        var newestFirst = SysmonFixture.Read(events.Reverse(), "x");
        var twice = SysmonFixture.Read(events, "x");

        Assert.Empty(bare.Warnings);
        Assert.Equal(TraceFormat.Write(bare.Scenario), TraceFormat.Write(newestFirst.Scenario));
        Assert.Equal(TraceFormat.Write(bare.Scenario), TraceFormat.Write(twice.Scenario));
        Assert.Equal(new[] { 0, 150, 900, 1500 }, bare.Scenario.Events.Select(e => (int)e.At.TotalMilliseconds));
        Assert.Equal(SysmonFixture.T0, bare.Scenario.StartUtc);
    }
}

public class WindowsEventReplayIdentityTests
{
    private const string A = @"C:\Tools\first.exe";
    private const string B = @"C:\Tools\second.exe";

    [Fact]
    public void A_Reused_Pid_With_No_Stop_Recorded_Stays_Two_Processes()
    {
        // first.exe holds pid 700 and its stop is not in the recording (a Sysmon config that leaves out event 5);
        // second.exe then holds pid 700 and its start is not recorded either. Only the ProcessGuid tells them apart.
        var import = SysmonFixture.Read(new[]
        {
            SysmonFixture.Start(0, 700, 400, A, "first.exe", 1),
            SysmonFixture.FileCreate(100, 700, A, 1, @"C:\Temp\first.txt"),
            SysmonFixture.Net(60_000, 700, B, 2, "203.0.113.9", 443),
            SysmonFixture.FileCreate(60_100, 700, B, 2, @"C:\Temp\second.txt")
        });

        Assert.Empty(import.Warnings);
        Assert.Equal(1, import.InferredStops);
        var kinds = import.Scenario.Events.Select(e => e.Signal.Kind).ToList();
        Assert.Equal(new[] { SignalKind.ProcessStart, SignalKind.FileCreate, SignalKind.ProcessStop, SignalKind.NetworkConnect, SignalKind.FileCreate }, kinds);
        var stop = import.Scenario.Events[2];
        Assert.Equal("first.exe", stop.Signal.ProcessName);
        Assert.Equal(WindowsEventReplay.InferredStopDetail, stop.Signal.Detail);
        Assert.True(stop.At < import.Scenario.Events[3].At, "the stop must land before the second process's first event");

        // The engine: pid 700 is second.exe now, and first.exe's evidence is not on it.
        var run = TeachingFixtures.Replay(import.Scenario, rules: null);
        var now = run.Engine.SnapshotOne(700)!;
        Assert.Equal("second.exe", now.ProcessName);
        Assert.Contains("203.0.113.9:443", now.RemoteEndpoints);

        // The process map: two processes held pid 700, one after the other.
        var model = new ActivityModel(new ActivityModelOptions { Name = "reuse" });
        foreach (var step in import.Scenario.Events) model.Observe(step.Signal);
        var nodes = model.Snapshot().Processes.Where(p => p.Pid == 700).OrderBy(p => p.StartUtc).ToList();
        Assert.Equal(2, nodes.Count);
        Assert.Equal("first.exe", nodes[0].Name);
        Assert.NotNull(nodes[0].ExitUtc);
        Assert.Equal("second.exe", nodes[1].Name);
    }

    [Fact]
    public void Without_The_Inferred_Stop_The_Engine_Would_Merge_The_Two_Processes()
    {
        // The same events, minus the stop the reader adds: this is what the identity bookkeeping prevents.
        var import = SysmonFixture.Read(new[]
        {
            SysmonFixture.Start(0, 700, 400, A, "first.exe", 1),
            SysmonFixture.Net(60_000, 700, B, 2, "203.0.113.9", 443)
        });
        var merged = import.Scenario with { Events = import.Scenario.Events.Where(e => e.Signal.Kind != SignalKind.ProcessStop).ToList() };

        var run = TeachingFixtures.Replay(merged, rules: null);
        Assert.Equal("first.exe", run.Engine.SnapshotOne(700)!.ProcessName);   // second.exe's connection landed on first.exe
    }

    [Fact]
    public void A_Recorded_Stop_And_Start_Need_Nothing_Inferred()
    {
        var import = SysmonFixture.Read(new[]
        {
            SysmonFixture.Start(0, 700, 400, A, "first.exe", 1),
            SysmonFixture.Stop(500, 700, A, 1),
            SysmonFixture.Start(1000, 700, 400, B, "second.exe", 2),
            SysmonFixture.Net(1200, 700, B, 2, "203.0.113.9", 443)
        });
        Assert.Equal(0, import.InferredStops);
        Assert.Equal(4, import.Scenario.Events.Count);
        var run = TeachingFixtures.Replay(import.Scenario, rules: null);
        Assert.Equal("second.exe", run.Engine.SnapshotOne(700)!.ProcessName);
    }

    [Fact]
    public void A_Security_4688_Start_Hands_The_Pid_On_Without_An_Inferred_Stop()
    {
        // Security events carry no ProcessGuid. A 4688 start replaces whatever held the pid, and the Sysmon events that
        // follow (from a config that logs network but not process creation) are the new process's own.
        var import = SysmonFixture.Read(new[]
        {
            SysmonFixture.Net(0, 700, A, 1, "203.0.113.1", 443),
            SysmonFixture.Security(4688, 1000, SysmonFixture.D("NewProcessId", "0x2bc"), SysmonFixture.D("NewProcessName", B),
                SysmonFixture.D("ProcessId", "0x190")),
            SysmonFixture.Net(1100, 700, B, 2, "203.0.113.2", 443)
        });
        Assert.Equal(0, import.InferredStops);
        Assert.Equal(new[] { SignalKind.NetworkConnect, SignalKind.ProcessStart, SignalKind.NetworkConnect },
            import.Scenario.Events.Select(e => e.Signal.Kind));
    }
}

public class WindowsEventReplayDatasetTests
{
    // Security-Datasets (Mordor) ship JSON lines exported through a log pipeline. These are invented events in the three
    // shapes BruceEDR reads; no dataset is downloaded.

    private static WindowsEventImport ReadJson(string text)
        => WindowsEventReplay.ReadJson(new MemoryStream(Encoding.UTF8.GetBytes(text)), "dataset");

    private const string Flat =
        "{\"@timestamp\":\"2026-03-04T14:02:11.500Z\",\"EventID\":1,\"Channel\":\"Microsoft-Windows-Sysmon/Operational\"," +
        "\"SourceName\":\"Microsoft-Windows-Sysmon\",\"Hostname\":\"LAB-PC.example.test\",\"RecordNumber\":4521,\"ProcessID\":3200,\"ThreadID\":4100," +
        "\"UtcTime\":\"2026-03-04 14:02:11.000\",\"ProcessGuid\":\"{6a3b2c1d-0000-4000-8000-000000000001}\",\"ProcessId\":\"4816\"," +
        "\"Image\":\"C:\\\\Windows\\\\System32\\\\cmd.exe\",\"CommandLine\":\"cmd.exe /c whoami\",\"ParentProcessId\":\"3120\",\"User\":\"LAB\\\\student\"}";

    private const string Beat6 =
        "{\"@timestamp\":\"2026-03-04T14:02:12.000Z\",\"event_id\":3,\"log_name\":\"Microsoft-Windows-Sysmon/Operational\"," +
        "\"source_name\":\"Microsoft-Windows-Sysmon\",\"computer_name\":\"LAB-PC\",\"record_number\":\"4522\",\"event_data\":{" +
        "\"UtcTime\":\"2026-03-04 14:02:12.000\",\"ProcessGuid\":\"{6a3b2c1d-0000-4000-8000-000000000001}\",\"ProcessId\":\"4816\"," +
        "\"Image\":\"C:\\\\Windows\\\\System32\\\\cmd.exe\",\"Initiated\":\"true\",\"DestinationIp\":\"203.0.113.77\",\"DestinationPort\":\"443\"}}";

    private const string Beat7 =
        "{\"@timestamp\":\"2026-03-04T14:02:13.000Z\",\"event\":{\"code\":\"4688\"},\"winlog\":{\"event_id\":4688,\"channel\":\"Security\"," +
        "\"provider_name\":\"Microsoft-Windows-Security-Auditing\",\"computer_name\":\"LAB-PC\",\"record_id\":991,\"event_data\":{" +
        "\"NewProcessId\":\"0x1388\",\"NewProcessName\":\"C:\\\\Windows\\\\System32\\\\whoami.exe\",\"ProcessId\":\"0x12d0\",\"CommandLine\":\"whoami\"}}}";

    [Fact]
    public void The_Three_Known_Json_Shapes_Read_Through_The_Same_Mapper()
    {
        // The flat shape and Winlogbeat 6 together; the Winlogbeat 7 line is a Security 4688, read alone below because
        // beside a Sysmon process creation it would be skipped as the same start told twice.
        var import = ReadJson(Flat + "\n" + Beat6 + "\n");
        Assert.Empty(import.Warnings);
        var s = import.Scenario.Events.Select(e => e.Signal).ToList();
        Assert.Equal(new[] { SignalKind.ProcessStart, SignalKind.NetworkConnect }, s.Select(x => x.Kind));
        // The flat shape's ProcessID is the Sysmon service's (the System element's Execution), not the event's ProcessId.
        Assert.Equal(4816, s[0].Pid);
        Assert.Equal(3120, s[0].ParentPid);
        Assert.Equal("cmd.exe /c whoami", s[0].CommandLine);
        Assert.Equal("203.0.113.77", s[1].RemoteAddress);
        Assert.Equal(1000, (int)import.Scenario.Events[1].At.TotalMilliseconds);

        var security = ReadJson(Beat7);
        var start = Assert.Single(security.Scenario.Events).Signal;
        Assert.Equal(0x1388, start.Pid);
        Assert.Equal(0x12d0, start.ParentPid);
        Assert.Equal("whoami.exe", start.ProcessName);
        Assert.Equal(new DateTime(2026, 3, 4, 14, 2, 13, DateTimeKind.Utc), start.TimestampUtc);
    }

    [Fact]
    public void An_Unknown_Json_Shape_Is_Skipped_And_Counted_And_A_Broken_Line_Is_A_Warning()
    {
        var import = ReadJson(Flat + "\n{\"message\":\"something else\",\"host\":\"x\"}\n{not json\n");
        Assert.Single(import.Scenario.Events);
        Assert.Equal(1, import.Skipped.Single(k => k.Key.Contains("shape BruceEDR does not know")).Value);
        Assert.Contains(import.Warnings, w => w.Contains("line 3 is not valid JSON"));
    }

    [Fact]
    public void A_Json_Array_Of_Events_Reads_Too()
    {
        var import = ReadJson("[" + Flat + "," + Beat6 + "]");
        Assert.Empty(import.Warnings);
        Assert.Equal(2, import.Scenario.Events.Count);
    }

    [Fact]
    public void A_Zip_Is_Read_In_Memory_And_An_Evtx_Inside_Is_Reported_Not_Extracted()
    {
        string dir = Directory.CreateTempSubdirectory("bruce-zip-").FullName;
        try
        {
            string zipPath = Path.Combine(dir, "dataset.zip");
            using (var zip = ZipFile.Open(zipPath, ZipArchiveMode.Create))
            {
                using (var w = new StreamWriter(zip.CreateEntry("dataset/events.json").Open())) w.Write(Flat + "\n" + Beat6 + "\n");
                using (var w = new StreamWriter(zip.CreateEntry("dataset/raw.evtx").Open())) w.Write("not really an evtx");
            }
            var before = Directory.GetFileSystemEntries(dir);

            var loaded = ReplayLoader.Load(zipPath);

            Assert.Equal(2, loaded.Scenario.Events.Count);
            Assert.Contains(loaded.Warnings, w => w.Contains("raw.evtx") && w.Contains("unzip it yourself"));
            Assert.Equal(before, Directory.GetFileSystemEntries(dir));   // nothing was extracted beside it
        }
        finally { Directory.Delete(dir, recursive: true); }
    }

    [Fact]
    public void A_Jsonl_File_Is_A_Scenario_Or_A_Dataset_By_What_Its_First_Line_Holds()
    {
        string dir = Directory.CreateTempSubdirectory("bruce-sniff-").FullName;
        try
        {
            string dataset = Path.Combine(dir, "dataset.jsonl");
            File.WriteAllText(dataset, Flat + "\n" + Beat6 + "\n");
            string scenario = Path.Combine(dir, "scenario.jsonl");
            File.WriteAllText(scenario, "{\"#\":\"a comment\"}\n{\"at\":0,\"kind\":\"ProcessStart\",\"pid\":5,\"processName\":\"a.exe\"}\n");

            Assert.True(ReplayLoader.IsWindowsEventRecording(dataset));
            Assert.False(ReplayLoader.IsWindowsEventRecording(scenario));
            Assert.NotNull(ReplayLoader.Load(dataset).Import);
            Assert.Null(ReplayLoader.Load(scenario).Import);
            Assert.Equal(2, ReplayLoader.Load(dataset).Scenario.Events.Count);
            Assert.Equal(5, ReplayLoader.Load(scenario).Scenario.Events.Single().Signal.Pid);
        }
        finally { Directory.Delete(dir, recursive: true); }
    }

    [Fact]
    public void Every_Shipped_Scenario_Still_Loads_As_A_Scenario()
    {
        foreach (var file in ReplayLoader.FindIn(TeachingFixtures.RepoFile("Replay", "scenarios")))
        {
            var loaded = ReplayLoader.Load(file);
            Assert.Null(loaded.Import);
            Assert.Empty(loaded.Warnings);
        }
    }
}

/// <summary>
/// What a real Security-Datasets recording showed that the first version got wrong, reproduced with invented events in
/// the same shape: a flat export carrying Level, Task, Keywords, Message and TimeCreated beside the event's own fields
/// (no RecordNumber), whose TimeCreated and @timestamp were eight hours off Sysmon's UtcTime, and Sysmon 10 handles that
/// Windows hands out while it creates a process.
/// </summary>
public class WindowsEventReplayRealShapeTests
{
    private static string Flat(int id, string source, string channel, string created, params (string Name, string Value)[] data)
    {
        var o = new Dictionary<string, object>
        {
            ["@timestamp"] = created, ["TimeCreated"] = created, ["EventID"] = id, ["SourceName"] = source, ["Channel"] = channel,
            ["Hostname"] = "LAB-PC", ["Level"] = 4, ["Task"] = 13, ["Keywords"] = "0x8000000000000000",
            ["ProviderGuid"] = "{5770385f-c22a-43e0-bf4c-06f5698ffbd9}", ["Message"] = "invented for a test"
        };
        foreach (var (n, v) in data) o[n] = v;
        return System.Text.Json.JsonSerializer.Serialize(o);
    }

    private static string Sysmon(int id, string utc, string created, params (string, string)[] data)
        => Flat(id, "Microsoft-Windows-Sysmon", "Microsoft-Windows-Sysmon/Operational", created,
                new[] { ("RuleName", "-"), ("UtcTime", utc) }.Concat(data).ToArray());

    private static WindowsEventImport Read(params string[] lines)
        => WindowsEventReplay.ReadJson(new MemoryStream(Encoding.UTF8.GetBytes(string.Join("\n", lines))), "real-shape");

    [Fact]
    public void A_Flat_Export_Keeps_Sysmons_Own_EventType()
    {
        var import = Read(
            Sysmon(12, "2026-03-04 04:16:09.900", "2026-03-04T12:16:09.904Z", ("EventType", "CreateKey"), ("ProcessGuid", "{a}"),
                ("ProcessId", "4100"), ("Image", @"C:\Windows\System32\netsh.exe"), ("TargetObject", @"HKLM\Software\Demo")),
            Sysmon(13, "2026-03-04 04:16:09.950", "2026-03-04T12:16:09.951Z", ("EventType", "SetValue"), ("ProcessGuid", "{a}"),
                ("ProcessId", "4100"), ("Image", @"C:\Windows\System32\netsh.exe"), ("TargetObject", @"HKLM\Software\Demo\Value"),
                ("Details", "DWORD (0x00000001)")));

        Assert.Empty(import.Warnings);
        Assert.Equal(0, import.SkippedCount);
        Assert.Equal(new[] { "create-key", "set-value" }, import.Scenario.Events.Select(e => e.Signal.Detail));
    }

    [Fact]
    public void Security_Events_Are_Moved_By_The_Offset_The_Sysmon_Events_Show_Between_The_Two_Clocks()
    {
        // Sysmon's UtcTime says 04:16; the export's own times say 12:16. The 4688 has only the export's time.
        var import = Read(
            Sysmon(5, "2026-03-04 04:16:09.000", "2026-03-04T12:16:09.004Z", ("ProcessGuid", "{a}"), ("ProcessId", "4100"),
                ("Image", @"C:\Windows\System32\netsh.exe")),
            Flat(4688, "Microsoft-Windows-Security-Auditing", "Security", "2026-03-04T12:16:10.500Z",
                ("NewProcessId", "0x1388"), ("NewProcessName", @"C:\Windows\System32\whoami.exe"), ("ProcessId", "0x2468")),
            Sysmon(5, "2026-03-04 04:16:12.000", "2026-03-04T12:16:12.002Z", ("ProcessGuid", "{b}"), ("ProcessId", "4200"),
                ("Image", @"C:\Windows\System32\whoami.exe")));

        Assert.Empty(import.Warnings);
        Assert.InRange(import.ClockCorrection, TimeSpan.FromHours(8), TimeSpan.FromHours(8).Add(TimeSpan.FromSeconds(1)));
        var steps = import.Scenario.Events;
        Assert.Equal(new[] { SignalKind.ProcessStop, SignalKind.ProcessStart, SignalKind.ProcessStop }, steps.Select(e => e.Signal.Kind));
        Assert.InRange(steps[1].At.TotalMilliseconds, 1400, 1600);   // between the two Sysmon events, not eight hours later
        Assert.Equal(TimeSpan.FromSeconds(3), import.Scenario.Duration);
        Assert.Contains(import.Notes(), n => n.StartsWith("the export's event times are +8:00:00 off Sysmon's UtcTime"));
    }

    [Fact]
    public void Clocks_A_Few_Milliseconds_Apart_Are_Not_Corrected()
    {
        // Windows writes TimeCreated a moment after Sysmon's UtcTime; that is delivery, not a second clock.
        var import = SysmonFixture.Read(new[] { SysmonFixture.Start(0, 500, 400, @"C:\Tools\a.exe", "a.exe", 1) });
        Assert.Equal(TimeSpan.Zero, import.ClockCorrection);
    }

    [Fact]
    public void Handles_Windows_Gives_Out_While_Creating_A_Process_Are_Skipped_And_Real_Opens_Are_Not()
    {
        const string Ps = @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
        string Access(int ms, int source, string image, int target, string mask)
            => SysmonFixture.Sysmon(10, ms, SysmonFixture.D("SourceProcessGUID", SysmonFixture.Guid(source)),
                SysmonFixture.D("SourceProcessId", source.ToString()), SysmonFixture.D("SourceImage", image),
                SysmonFixture.D("TargetProcessGUID", SysmonFixture.Guid(target)), SysmonFixture.D("TargetProcessId", target.ToString()),
                SysmonFixture.D("TargetImage", @"C:\Windows\System32\netsh.exe"), SysmonFixture.D("GrantedAccess", mask));

        var import = SysmonFixture.Read(new[]
        {
            SysmonFixture.Start(0, 9320, 1072, Ps, "powershell.exe", 9320),
            // Sysmon stamped these a few milliseconds before the process creation event they belong to, as the real recording did.
            Access(994, 9320, Ps, 4756, "0x1fffff"),
            Access(994, 5672, @"C:\windows\system32\csrss.exe", 4756, "0x1fffff"),
            Access(995, 4800, @"C:\windows\system32\conhost.exe", 4756, "0x1fffff"),
            SysmonFixture.Start(1000, 4756, 9320, @"C:\Windows\System32\netsh.exe", "netsh.exe", 4756),
            // Not creation handles: another program at the same moment, a csrss.exe outside System32, the parent much later,
            // and the parent at the same moment with less than full rights.
            Access(1001, 6000, @"C:\Users\student\AppData\Local\Temp\inject.exe", 4756, "0x1fffff"),
            Access(1001, 6100, @"C:\Users\student\csrss.exe", 4756, "0x1fffff"),
            Access(5000, 9320, Ps, 4756, "0x1fffff"),
            Access(1002, 9320, Ps, 4756, "0x1478")
        });

        Assert.Empty(import.Warnings);
        Assert.Equal(3, import.Skipped.Single(k => k.Key.Contains("as it creates a process")).Value);
        var kept = import.Scenario.Events.Where(e => e.Signal.Kind == SignalKind.ProcessAccess).Select(e => e.Signal.Pid).ToList();
        Assert.Equal(new[] { 6000, 6100, 9320, 9320 }, kept.OrderBy(p => p));
    }
}

public class WindowsEventReplayEvtxTests
{
    /// <summary>
    /// Windows offers no supported way for a standard user to write Sysmon events into a new .evtx, so the .evtx reader
    /// cannot be fed a Sysmon fixture here. What can be tested without administrator rights: a log exported with
    /// <see cref="EventLogSession.ExportLog"/> (the Application log, whose events are not Sysmon) is opened, every event in
    /// it is read and counted, and each one is reported as skipped. The mapping itself is the XML path's, tested above.
    /// </summary>
    [Fact]
    public void An_Exported_Event_Log_Is_Read_Event_By_Event_And_Every_Non_Sysmon_Event_Is_Counted_As_Skipped()
    {
        string dir = Directory.CreateTempSubdirectory("bruce-evtx-").FullName;
        try
        {
            string evtx = Path.Combine(dir, "application.evtx");
            // The last two days of the Application log: bounded, readable by a standard user.
            const string query = "*[System[TimeCreated[timediff(@SystemTime) <= 172800000]]]";
            EventLogSession.GlobalSession.ExportLog("Application", PathType.LogName, query, evtx);

            int expected = 0;
            using (var reader = new EventLogReader(new EventLogQuery(evtx, PathType.FilePath)))
                for (var r = reader.ReadEvent(); r is not null; r = reader.ReadEvent()) { expected++; r.Dispose(); }

            var import = WindowsEventReplay.LoadEvtx(evtx);

            Assert.Equal(expected, import.EventsRead);
            Assert.Equal(expected, import.SkippedCount);
            Assert.Empty(import.Scenario.Events);
            Assert.DoesNotContain(import.Warnings, w => !w.Contains("no event in this file became a signal") &&
                                                        !w.Contains("holds no Windows event"));
            Assert.All(import.Skipped.Keys, k => Assert.Contains("BruceEDR has no signal for it", k));
        }
        finally { Directory.Delete(dir, recursive: true); }
    }

    [Fact]
    public void A_Missing_Evtx_Throws_Rather_Than_Replaying_Nothing()
        => Assert.Throws<FileNotFoundException>(() => WindowsEventReplay.LoadEvtx(Path.Combine(Path.GetTempPath(), "no-such-bruce-" + System.Guid.NewGuid() + ".evtx")));
}
