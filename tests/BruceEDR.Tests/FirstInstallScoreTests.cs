using System.Text;
using BruceEDR.Analysis;
using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Monitoring;
using BruceEDR.Replay;
using BruceEDR.Response;
using BruceEDR.Security;
using Xunit;
using Xunit.Abstractions;

namespace BruceEDR.Tests;

/// <summary>
/// What ordinary software scores on a first install, under both monitoring profiles, with the shipped rule
/// packs. Two kinds of row:
///
///   EVIDENCE  the event sequences a Windows 11 VM recorded with Chrome, Firefox, 7-Zip, Notepad++, VS Code,
///             Git, Python, Steam and Discord installed (the incidents and sessions of the 2026-12-07 first
///             install review), replayed with the signatures and install locations those files had there.
///   MODELLED  sequences written from knowledge of the program (the rules-catalog review's probes): what the
///             engine does with them is real, whether the program emits exactly these events is not proven.
///
/// Every pid is invented and nothing on this machine is opened: who signed an image and where it sits are
/// given to the engine through its Standing seam, as the live agent's lookup would give them.
/// </summary>
public sealed class FirstInstallScoreTests
{
    private readonly ITestOutputHelper _out;
    public FirstInstallScoreTests(ITestOutputHelper o) => _out = o;

    private static readonly DateTime T0 = new(2026, 12, 7, 13, 0, 0, DateTimeKind.Utc);

    internal sealed record Prof(string Name, int Warn, int Quarantine, bool OwnStores);
    internal static readonly Prof Aggressive = new("aggressive", 40, 70, false);
    internal static readonly Prof Neutral = new("neutral", 50, 80, true);

    internal static ImageStanding SignedAdmin(string pub, string path) => new(true, pub, true, false, path);
    internal static ImageStanding SignedUser(string pub, string path) => new(true, pub, false, false, path);
    internal static ImageStanding Unsigned(bool admin, string path) => new(false, "", admin, false, path);

    private static RuleEngine? _rules;
    internal static RuleEngine ShippedRules()
    {
        if (_rules is not null) return _rules;
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        for (int i = 0; i < 10 && dir is not null; i++, dir = dir.Parent)
        {
            var probe = Path.Combine(dir.FullName, "rules", "detection");
            if (Directory.Exists(probe) && Directory.GetFiles(probe, "*.json").Length > 0)
            {
                var set = RuleEngine.LoadDirectory(probe);
                Assert.Empty(set.BlockingErrors.Select(e => e.ToString()));
                return _rules = new RuleEngine(set);
            }
        }
        throw new InvalidOperationException("shipped rule packs not found");
    }

    /// <summary>One simulated agent: the real engine, the shipped packs, invented pids, a manual clock.</summary>
    internal sealed class Sim
    {
        public readonly DetectionEngine Engine;
        public readonly Prof Profile;
        public readonly Dictionary<int, ImageStanding> Standings = new();
        public readonly HashSet<int> Trusted = new();
        public readonly Dictionary<int, string> Names = new();
        public readonly Dictionary<int, string> Images = new();
        public readonly HashSet<int> ServiceAccount = new();
        /// <summary>The parent each started process names, so the live "started by the real services.exe" check can be answered.</summary>
        public readonly Dictionary<int, int> Parents = new();
        /// <summary>Processes already gone when the engine asks Windows about them: the live trust check cannot read them.</summary>
        public readonly HashSet<int> Gone = new();
        /// <summary>The operator's exceptions (detection.exceptions), read live like a reloaded config.</summary>
        public DetectionExceptionList Exceptions = DetectionExceptionList.Empty;
        /// <summary>The trusted-publisher box: the shipped config's two, as on a first install.</summary>
        public readonly HashSet<string> TrustedPublishers = new(StringComparer.OrdinalIgnoreCase) { "Microsoft Windows", "Microsoft Corporation" };
        public readonly List<DetectionResult> Verdicts = new();
        private readonly ManualClock _clock = new(T0);
        private double _t;

        public Sim(Prof p)
        {
            Profile = p;
            Engine = new DetectionEngine(
                new EngineOptions
                {
                    WarnThreshold = p.Warn, QuarantineThreshold = p.Quarantine, TrustDiscount = 30,
                    CorrelationWindow = TimeSpan.FromSeconds(30), BeaconScore = 35, DgaScore = 25, IntelHitScore = 60,
                },
                pid => Trusted.Contains(pid),
                new EngineDependencies
                {
                    Clock = _clock,
                    Tree = new ProcessTree(_clock),
                    Beacons = new BeaconAnalyzer(_clock, 6),
                    Rules = ShippedRules(),
                    ResolveProcessName = pid => Names.TryGetValue(pid, out var n) ? n : null,
                    // Pid 0 is how the engine asks about a process that has exited: the live lookup judges the file at the
                    // path its own events named, so this does too.
                    Standing = (pid, known) => pid == 0 ? ByPath(known)
                        : Standings.TryGetValue(pid, out var s)
                        ? s with { ImagePath = s.ImagePath.Length > 0 ? s.ImagePath : known }
                        : ImageStanding.Unknown,
                    IdentifyPlatform = IdentifyPlatform,
                    IdentifyPlatformImage = PlatformImages.IdentifyUserSessionImage,
                    IdentifyInstallerService = IdentifyInstallerService,
                    OwnStoreExemption = () => p.OwnStores,
                    TrustedPublisher = pub => TrustedPublishers.Contains(pub),
                    ProcessTrust = pid => Gone.Contains(pid) ? null : Trusted.Contains(pid),
                    ExceptionsProvider = () => Exceptions,
                });
        }

        private ImageStanding ByPath(string path)
        {
            if (!Path.IsPathFullyQualified(path ?? "")) return ImageStanding.Unknown;
            foreach (var st in Standings.Values)
                if (string.Equals(st.ImagePath, path, StringComparison.OrdinalIgnoreCase)) return st;
            return ImageStanding.Unknown;
        }

        /// <summary>What PlatformImages.Identify answers live: the System process by pid, a component by its location and instance.</summary>
        private string? IdentifyPlatform(int pid)
        {
            if (pid == 4) return "system";
            if (!Images.TryGetValue(pid, out var image)) return null;
            var roots = new PlatformImages.Roots(@"C:\Windows", @"C:\Program Files", @"C:\Program Files (x86)", @"C:\ProgramData");
            string? name = PlatformImages.Identify(image, roots, _ => null);
            if (name is null) return null;
            var live = new LiveProcess(name, image, Protected: false, ServiceAccount: ServiceAccount.Contains(pid), StartedByServices: ParentIsServices(pid));
            return PlatformImages.IsWindowsInstance(name, live) ? name : null;
        }

        /// <summary>True when the process's parent is the genuine services.exe (its image is the one in System32).</summary>
        private bool ParentIsServices(int pid)
            => Parents.TryGetValue(pid, out var parent) && Images.TryGetValue(parent, out var parentImage) &&
               string.Equals(parentImage, @"C:\Windows\System32\services.exe", StringComparison.OrdinalIgnoreCase);

        /// <summary>
        /// What PlatformImages.IsInstallerService answers live: the genuine msiexec.exe, under a service account, started by the
        /// real services.exe (here: a parent whose own image is the genuine one in System32).
        /// </summary>
        private bool IdentifyInstallerService(int pid)
        {
            if (!Images.TryGetValue(pid, out var image)) return false;
            var roots = new PlatformImages.Roots(@"C:\Windows", @"C:\Program Files", @"C:\Program Files (x86)", @"C:\ProgramData");
            var live = new LiveProcess(Path.GetFileNameWithoutExtension(image), image, Protected: false,
                ServiceAccount: ServiceAccount.Contains(pid), StartedByServices: ParentIsServices(pid));
            return PlatformImages.IsInstallerService(live, roots, _ => null);
        }

        public void At(double seconds) => _t = seconds;
        public void Tick(double dt = 0.2) => _t += dt;

        public void Feed(Signal s)
        {
            var at = T0.AddSeconds(_t);
            _clock.Set(at);
            foreach (var r in Engine.Ingest(s with { TimestampUtc = at })) Verdicts.Add(r);
        }

        public void Start(int pid, int parent, string name, string image, ImageStanding st, string cmd = "",
                          bool trusted = false, bool serviceAccount = false)
        {
            Names[pid] = name;
            Images[pid] = image;
            Parents[pid] = parent;
            Standings[pid] = st;
            if (trusted) Trusted.Add(pid);
            if (serviceAccount) ServiceAccount.Add(pid);
            Feed(new Signal { Kind = SignalKind.ProcessStart, Pid = pid, ParentPid = parent, ProcessName = name, ImagePath = image, CommandLine = cmd });
            Tick();
        }

        /// <summary>
        /// A process start as the kernel reports it on a live machine: the file name only. Where the file is, who signed it and whether
        /// Windows runs it as a component are read from the process when a rule first asks, so the engine promotes the path lazily.
        /// </summary>
        public void StartLive(int pid, int parent, string name, string really, ImageStanding st, string cmd = "",
                              bool trusted = false, bool serviceAccount = false)
        {
            Names[pid] = name;
            Images[pid] = really;
            Parents[pid] = parent;
            Standings[pid] = st;
            if (trusted) Trusted.Add(pid);
            if (serviceAccount) ServiceAccount.Add(pid);
            Feed(new Signal { Kind = SignalKind.ProcessStart, Pid = pid, ParentPid = parent, ProcessName = name, ImagePath = name, CommandLine = cmd });
            Tick();
        }

        /// <summary>
        /// A registry value write as the live monitor reports it: the process by its name without the extension, the key as
        /// <c>HKLM\...</c> or <c>HKU\&lt;sid&gt;\...</c> with the value's own name on the end, and the value's name beside it.
        /// </summary>
        public void RegLive(int pid, string process, string key, string value, string detail = "set-value")
        {
            Feed(new Signal { Kind = SignalKind.RegistryWrite, Pid = pid, ProcessName = process, RegistryKey = key + "\\" + value, RegistryValue = value, Detail = detail });
            Tick();
        }

        public void Stop(int pid)
        { Feed(new Signal { Kind = SignalKind.ProcessStop, Pid = pid, ProcessName = Names.TryGetValue(pid, out var n) ? n : "" }); Tick(); }
        public void File(int pid, string path, string detail = "open")
        { Feed(new Signal { Kind = SignalKind.FileCreate, Pid = pid, FilePath = path, Detail = detail }); Tick(); }
        public void Reg(int pid, string key, string? value, string detail = "set-value")
        { Feed(new Signal { Kind = SignalKind.RegistryWrite, Pid = pid, RegistryKey = key, RegistryValue = value, Detail = detail }); Tick(); }
        public void Dns(int pid, string domain)
        { Feed(new Signal { Kind = SignalKind.DnsQuery, Pid = pid, Domain = domain, Detail = "dns-query" }); Tick(0.05); }
        public void Net(int pid, string ip, int port = 443)
        { Feed(new Signal { Kind = SignalKind.NetworkConnect, Pid = pid, RemoteAddress = ip, RemotePort = port }); Tick(0.1); }
        public void Open(int pid, int target, uint mask)
        {
            Feed(new Signal { Kind = SignalKind.ProcessAccess, Pid = pid, TargetPid = target, DesiredAccess = mask, Detail = "open-process:" + MonitorSupport.DescribeAccessMask(mask) });
            Tick(0.05);
        }
        public void Script(int pid, string text)
        { Feed(new Signal { Kind = SignalKind.ScriptContent, Pid = pid, ScriptText = text, Detail = "amsi" }); Tick(); }
        public void Load(int pid, string path)
        { Feed(new Signal { Kind = SignalKind.ImageLoad, Pid = pid, FilePath = path, Detail = path }); Tick(0.02); }
        public void Imports(int pid, params string[] apis)
        {
            foreach (var r in Engine.ApplyImageAnalysis(pid, new FileAnalysis { IsPeFile = true, SuspiciousImports = apis })) Verdicts.Add(r);
            Tick();
        }

        public int Score(int pid) => Engine.SnapshotOne(pid)?.Score ?? 0;

        /// <summary>The verdict the engine's thresholds give this process now (score less the trust discount when trusted).</summary>
        public string VerdictOf(int pid, out int raw, out int eff)
        {
            var snap = Engine.SnapshotOne(pid);
            raw = snap?.Score ?? 0;
            eff = snap is { Trusted: true } ? Math.Max(0, raw - 30) : raw;
            return eff >= Profile.Quarantine ? "Q" : eff >= Profile.Warn ? "W" : "A";
        }
    }

    internal sealed record Row(string Program, string Source, Action<Sim> Script, int[] Pids);

    // ===================================================================================================
    // the rows
    // ===================================================================================================

    private const string Lab = @"C:\Users\lab";
    private const string Alex = @"C:\Users\alex";
    private const uint FullAccess = 0x001F_0FFF;
    private const int Lsass = 700;

    private static readonly string[] PublicIps =
    {
        "142.250.80.46", "151.101.1.69", "104.18.32.7", "172.217.14.99", "13.107.42.14", "52.96.108.34",
        "35.186.224.25", "140.82.112.4",
    };

    internal static IReadOnlyList<Row> EvidenceRows() => new[]
    {
        new Row("System, pid 4 (kernel writes to Edge, WebExperience and Discord stores)", "evidence", s =>
        {
            s.Names[4] = "System";
            s.File(4, @"C:\USERS\LAB\APPDATA\LOCAL\MICROSOFT\EDGE\USER DATA\LOCAL STATE", "write");
            s.File(4, @"C:\USERS\LAB\APPDATA\LOCAL\MICROSOFT\EDGE\USER DATA\DEFAULT\LOGIN DATA", "write");
            s.File(4, @"C:\USERS\LAB\APPDATA\LOCAL\MICROSOFT\EDGE\USER DATA\DEFAULT\NETWORK\COOKIES", "write");
            s.File(4, @"C:\USERS\LAB\APPDATA\LOCAL\PACKAGES\MICROSOFTWINDOWS.CLIENT.WEBEXPERIENCE_CW5N1H2TXYEWY\LOCALSTATE\EBWEBVIEW\DEFAULT\NETWORK\COOKIES", "write");
            s.File(4, @"C:\USERS\LAB\APPDATA\ROAMING\DISCORD\LOCAL STORAGE\LEVELDB\LOG", "write");
        }, new[] { 4 }),

        new Row("Chrome updater os_update_handler.exe reading Chrome's Local State (systemprofile)", "evidence", s =>
        {
            const string upd = @"C:\Program Files (x86)\Google\GoogleUpdater\159.0.8140.0\updater.exe";
            const string img = @"C:\Program Files\Google\Chrome\Application\158.0.8127.108\os_update_handler.exe";
            s.Start(3564, 788, "updater.exe", upd, SignedAdmin("Google LLC", upd), "updater.exe --system --windows-service");
            s.Start(8420, 3564, "os_update_handler.exe", img, SignedAdmin("Google LLC", img), "os_update_handler.exe --force-install --system-level");
            s.File(8420, @"C:\Windows\system32\config\systemprofile\AppData\Local\Google\Chrome\User Data\Local State");
        }, new[] { 8420 }),

        new Row("Steam steamwebhelper.exe (Valve, Steam folder user-writable) on its own htmlcache", "evidence", s =>
        {
            const string steam = @"C:\Program Files (x86)\Steam\steam.exe";
            const string web = @"C:\Program Files (x86)\Steam\bin\cef\cef.win64\steamwebhelper.exe";
            s.Start(1904, 6388, "steam.exe", steam, SignedUser("Valve Corp.", steam), "steam.exe -silent");
            s.Start(8776, 1904, "steamwebhelper.exe", web, SignedUser("Valve Corp.", web), "steamwebhelper.exe -nocrashdialog");
            s.Imports(8776, "ReadProcessMemory", "CreateToolhelp32Snapshot", "WriteProcessMemory", "VirtualAllocEx");
            s.File(8776, Lab + @"\AppData\Local\Steam\htmlcache\Local State");
            s.File(8776, Lab + @"\AppData\Local\Steam\htmlcache\Default\Cookies-journal");
            s.File(8776, Lab + @"\AppData\Local\Steam\htmlcache\Default\Login Data");
            s.Start(8940, 8776, "steamwebhelper.exe", web, SignedUser("Valve Corp.", web), "steamwebhelper.exe --type=utility --utility-sub-type=network.mojom.NetworkService");
            s.Imports(8940, "ReadProcessMemory", "CreateToolhelp32Snapshot", "WriteProcessMemory", "VirtualAllocEx");
            s.File(8940, Lab + @"\AppData\Local\Steam\htmlcache\Default\Network\Cookies");
        }, new[] { 8776, 8940 }),

        new Row("Discord (per-user, Discord Inc.): 3 launches, crashpad opening siblings, own cookies, telemetry", "evidence", s =>
        {
            const string d = Lab + @"\AppData\Local\Discord\app-1.0.9271\Discord.exe";
            var st = SignedUser("Discord Inc.", d);
            string roaming = Lab + @"\AppData\Roaming\discord";
            void Launch(int main, int crashpad, int net, int gpu, int renderer, string domain, string ip1, string ip2)
            {
                s.Start(main, 4664, "Discord.exe", d, st, "Discord.exe");
                s.Start(crashpad, main, "Discord.exe", d, st, "Discord.exe --type=crashpad-handler");
                s.Start(net, main, "Discord.exe", d, st, "Discord.exe --type=utility --utility-sub-type=network.mojom.NetworkService");
                s.Start(gpu, main, "Discord.exe", d, st, "Discord.exe --type=gpu-process");
                s.Start(renderer, main, "Discord.exe", d, st, "Discord.exe --type=renderer");
                s.File(main, roaming + @"\Cookies-journal");
                s.Net(main, ip1);
                s.Net(main, ip2);
                s.Open(crashpad, net, FullAccess);
                s.Open(crashpad, renderer, FullAccess);
                s.Open(crashpad, gpu, FullAccess);
                s.File(net, roaming + @"\Network\Cookies");
                s.Dns(net, domain);
                s.Net(net, "162.159.133.234");
                s.Net(net, "162.159.134.234");
            }
            Launch(3788, 3248, 7760, 6288, 7628, "idt-1lxnfb-mxdb1p3q.loc-en-us.chk-webapp.res-ok.dur-0.v1.dc-telemetry.net", "162.159.137.232", "34.126.226.51");
            Launch(728, 2248, 8700, 6600, 8744, "idt-1lxnfb-mxdb1p3q.loc-en-us.chk-webapp.res-ok.dur-0.v1.dc-telemetry.net", "162.159.137.232", "34.126.226.51");
            Launch(9852, 10008, 10128, 10136, 10164, "idt-x58gv4-mxdb4b8u.loc-en-us.chk-webapp.res-ok.dur-0.v1.dc-telemetry.net", "162.159.138.232", "34.126.226.51");
        }, new[] { 3788, 3248, 7760, 728, 2248, 8700, 9852, 10008, 10128 }),

        new Row("VS Code (Program Files, Microsoft Corporation, trusted): own Local State and cookies", "evidence", s =>
        {
            const string code = @"C:\Program Files\Microsoft VS Code\Code.exe";
            var st = SignedAdmin("Microsoft Corporation", code);
            s.Start(2296, 5568, "Code.exe", code, st, "Code.exe", trusted: true);
            s.Start(4880, 2296, "Code.exe", code, st, "Code.exe --type=crashpad-handler", trusted: true);
            s.Start(1636, 2296, "Code.exe", code, st, "Code.exe --type=utility --utility-sub-type=network.mojom.NetworkService", trusted: true);
            s.File(2296, Lab + @"\AppData\Roaming\Code\Local State");
            s.File(2296, Lab + @"\AppData\Roaming\Code\Cookies-journal");
            s.File(1636, Lab + @"\AppData\Roaming\Code\Network\Cookies");
            s.Net(1636, "150.171.110.24"); s.Net(1636, "20.85.130.105"); s.Net(1636, "150.171.74.16");
        }, new[] { 2296, 1636 }),

        new Row("MRT.exe from Windows Update reading LSASS", "evidence", s =>
        {
            const string mrt = @"C:\Windows\System32\MRT.exe";
            s.Names[Lsass] = "lsass.exe";
            s.Start(8948, 6000, "MRT.exe", mrt, SignedAdmin("Microsoft Windows", mrt), "MRT.exe /EHB /Q", trusted: true, serviceAccount: true);
            s.Open(8948, Lsass, 0x1410);
            s.Open(8948, Lsass, 0x0418);
            s.Net(8948, "48.211.71.201");
        }, new[] { 8948 }),

        new Row("Task Manager reading LSASS", "evidence", s =>
        {
            const string tm = @"C:\Windows\System32\Taskmgr.exe";
            s.Names[Lsass] = "lsass.exe";
            s.Start(5100, 900, "Taskmgr.exe", tm, SignedAdmin("Microsoft Windows", tm), "Taskmgr.exe /4", trusted: true);
            s.Open(5100, Lsass, 0x1410);
        }, new[] { 5100 }),

        new Row("PowerShell from the VS Code installer (-WindowStyle Hidden -ExecutionPolicy Bypass)", "evidence", s =>
        {
            const string ps = @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
            s.Start(8040, 7228, "powershell.exe", ps, SignedAdmin("Microsoft Windows", ps),
                "\"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe\" -NoLogo -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -Command \"Get-AppxPackage -Name Microsoft.VSCode\"",
                trusted: true);
        }, new[] { 8040 }),

        new Row("7z.exe a and x on Documents (unsigned, Program Files)", "evidence", s =>
        {
            const string z = @"C:\Program Files\7-Zip\7z.exe";
            s.Start(8548, 900, "7z.exe", z, Unsigned(true, z), "\"C:\\Program Files\\7-Zip\\7z.exe\" a C:\\Users\\lab\\Documents\\work-B\\docs.7z C:\\Users\\lab\\Documents\\work-B\\docs");
            s.Start(1308, 900, "7z.exe", z, Unsigned(true, z), "\"C:\\Program Files\\7-Zip\\7z.exe\" x C:\\Users\\lab\\Documents\\work-B\\docs.7z -oC:\\Users\\lab\\Documents\\work-B\\out");
        }, new[] { 8548, 1308 }),

        new Row("SHOULD SCORE: encoded PowerShell reading Chrome's Local State, cookies and saved logins", "evidence", s =>
        {
            const string ps = @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
            s.Start(568, 900, "powershell.exe", ps, SignedAdmin("Microsoft Windows", ps),
                "\"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe\" -NoProfile -EncodedCommand JABwAD0AIgAkAGUAbgB2ADoATABPAEMAQQBMAEEAUABQAEQAQQBUAEEAIgA=",
                trusted: true);
            s.File(568, Lab + @"\AppData\Local\Google\Chrome\User Data\Local State");
            s.File(568, Lab + @"\AppData\Local\Google\Chrome\User Data\Default\Network\Cookies");
            s.File(568, Lab + @"\AppData\Local\Google\Chrome\User Data\Default\Login Data");
        }, new[] { 568 }),

        new Row("SHOULD SCORE: tools\\simulate-benign-stealer.ps1 (collect, zip in Temp, connect)", "evidence", s =>
        {
            const string ps = @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
            s.Start(6752, 900, "powershell.exe", ps, SignedAdmin("Microsoft Windows", ps),
                "\"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe\" -ExecutionPolicy Bypass -File .\\tools\\simulate-benign-stealer.ps1",
                trusted: true);
            string root = Lab + @"\AppData\Local\Temp\PS_StealerSim\Google\Chrome\User Data\Default";
            s.File(6752, root + @"\Login Data", "create");
            s.File(6752, root + @"\Local State", "create");
            s.File(6752, Lab + @"\AppData\Local\Temp\ps_loot.zip", "create");
            s.Net(6752, "1.1.1.1");
        }, new[] { 6752 }),
    };

    internal static IReadOnlyList<Row> ModelledRows()
    {
        var rows = new List<Row>();
        void Add(string program, Action<Sim> script, params int[] pids) => rows.Add(new Row(program, "modelled", script, pids));
        const string explorer = @"C:\Windows\explorer.exe";

        const string chromePf = @"C:\Program Files\Google\Chrome\Application\chrome.exe";
        string chromeData = Alex + @"\AppData\Local\Google\Chrome\User Data";
        void ChromeSession(Sim s, ImageStanding st, string image)
        {
            s.Start(900, 4, "explorer.exe", explorer, SignedAdmin("Microsoft Windows", explorer));
            s.Start(1000, 900, "chrome.exe", image, st);
            foreach (int c in new[] { 1001, 1002, 1003 }) s.Start(c, 1000, "chrome.exe", image, st, "chrome.exe --type=renderer");
            s.File(1000, chromeData + @"\Default\Login Data");
            s.File(1000, chromeData + @"\Default\Network\Cookies");
            s.File(1000, chromeData + @"\Local State");
            foreach (int c in new[] { 1001, 1002, 1003 }) s.Open(1000, c, 0x1FFFFF);
            foreach (var d in new[] { "www.google.com", "raw.githubusercontent.com", "avatars.githubusercontent.com", "camo.githubusercontent.com",
                                      "my-portfolio.vercel.app", "docs-site.netlify.app", "status-page.herokuapp.com", "api.workers.dev", "blog.pages.dev" })
                s.Dns(1000, d);
            foreach (var ip in PublicIps) s.Net(1000, ip);
        }
        Add("Chrome, system install (probe 1)", s => ChromeSession(s, SignedAdmin("Google LLC", chromePf), chromePf), 1000);
        string chromeUser = Alex + @"\AppData\Local\Google\Chrome\Application\chrome.exe";
        Add("Chrome, per-user install (probe 1)", s => ChromeSession(s, SignedUser("Google LLC", chromeUser), chromeUser), 1000);
        Add("Chrome per-user, pastebin.com resolved 4 times (probe RC-4)", s =>
        {
            s.Start(1000, 900, "chrome.exe", chromePf, SignedAdmin("Google LLC", chromePf));
            for (int i = 0; i < 4; i++) { s.At(i * 75); s.Dns(1000, "pastebin.com"); }
        }, 1000);
        Add("Chrome, gofile.io once (probe RC-4)", s =>
        {
            s.Start(1000, 900, "chrome.exe", chromePf, SignedAdmin("Google LLC", chromePf));
            s.Dns(1000, "gofile.io");
        }, 1000);

        string opera = Alex + @"\AppData\Local\Programs\Opera\opera.exe";
        Add("Opera, per-user (probe 1)", s =>
        {
            var st = SignedUser("Opera Norway AS", opera);
            s.Start(1000, 900, "opera.exe", opera, st);
            string ud = Alex + @"\AppData\Roaming\Opera Software\Opera Stable";
            s.File(1000, ud + @"\Default\Login Data"); s.File(1000, ud + @"\Default\Network\Cookies"); s.File(1000, ud + @"\Local State");
            foreach (var d in new[] { "raw.githubusercontent.com", "my-portfolio.vercel.app", "docs-site.netlify.app" }) s.Dns(1000, d);
            foreach (var ip in PublicIps) s.Net(1000, ip);
        }, 1000);

        string code = Alex + @"\AppData\Local\Programs\Microsoft VS Code\Code.exe";
        Add("VS Code, per-user (probe 2)", s =>
        {
            var st = SignedUser("Microsoft Corporation", code);
            s.Start(1000, 900, "Code.exe", code, st, trusted: true);
            s.File(1000, Alex + @"\AppData\Roaming\Code\Network\Cookies");
            s.File(1000, Alex + @"\AppData\Roaming\Code\Local State");
            foreach (var d in new[] { "update.code.visualstudio.com", "raw.githubusercontent.com", "objects.githubusercontent.com", "pkg-containers.githubusercontent.com" }) s.Dns(1000, d);
            for (int i = 0; i < 4; i++) s.Net(1000, PublicIps[i]);
        }, 1000);

        string discord = Alex + @"\AppData\Local\Discord\app-1.0.9271\Discord.exe";
        Add("Discord per-user with a Run value (probe 3)", s =>
        {
            var st = SignedUser("Discord Inc.", discord);
            s.Start(1000, 900, "Discord.exe", discord, st);
            s.Reg(1000, @"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", "Discord");
            s.File(1000, Alex + @"\AppData\Roaming\discord\Network\Cookies");
            s.File(1000, Alex + @"\AppData\Roaming\discord\Local State");
            for (int i = 0; i < 4; i++) s.Net(1000, PublicIps[i]);
        }, 1000);

        foreach (var (name, img, data, pub) in new[]
        {
            ("Slack per-user (probe 4)", Alex + @"\AppData\Local\slack\app-4.41.97\slack.exe", Alex + @"\AppData\Roaming\Slack", "Slack Technologies, LLC"),
            ("Signal per-user (probe 5)", Alex + @"\AppData\Local\Programs\signal-desktop\Signal.exe", Alex + @"\AppData\Roaming\Signal", "Signal Messenger, LLC"),
        })
            Add(name, s =>
            {
                s.Start(1000, 900, Path.GetFileName(img), img, SignedUser(pub, img));
                s.File(1000, data + @"\Network\Cookies");
                s.File(1000, data + @"\Local State");
                for (int i = 0; i < 4; i++) s.Net(1000, PublicIps[i]);
            }, 1000);

        const string steam = @"C:\Program Files (x86)\Steam\steam.exe";
        // EasyAntiCheat's service sits where its installer puts it, a folder only administrators write (it was modelled inside
        // the game library). Steam starts start_protected_game.exe for a game that uses it (the probe opened a pid that never
        // started, which a live trace cannot hold: starts reach the engine ahead of other events).
        const string eac = @"C:\Program Files (x86)\EasyAntiCheat_EOS\EasyAntiCheat_EOS.exe";
        const string bootstrap = @"D:\SteamLibrary\steamapps\common\SomeGame\start_protected_game.exe";
        Add("Steam (user-writable) + overlay + the EasyAntiCheat service (probe 6)", s =>
        {
            var st = SignedUser("Valve Corp.", steam);
            s.Start(1000, 900, "steam.exe", steam, st);
            s.Start(1001, 1000, "steamwebhelper.exe", @"C:\Program Files (x86)\Steam\bin\cef\cef.win64\steamwebhelper.exe", SignedUser("Valve Corp.", @"C:\Program Files (x86)\Steam\bin\cef\cef.win64\steamwebhelper.exe"));
            s.Reg(1000, @"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", "Steam");
            s.File(1001, Alex + @"\AppData\Local\Steam\htmlcache\Network\Cookies");
            s.File(1001, Alex + @"\AppData\Local\Steam\htmlcache\Local State");
            s.Start(1100, 1000, "SomeGame.exe", @"D:\SteamLibrary\steamapps\common\SomeGame\SomeGame.exe", Unsigned(false, @"D:\SteamLibrary\steamapps\common\SomeGame\SomeGame.exe"));
            s.Start(1101, 1000, "start_protected_game.exe", bootstrap, SignedUser("Epic Games, Inc.", bootstrap));
            s.Open(1000, 1100, 0x1FFFFF);
            s.Open(1000, 1001, 0x1FFFFF);
            s.Open(1000, 1101, FullAccess);
            for (int i = 0; i < 8; i++) s.Net(1000, PublicIps[i]);
            s.Start(1200, 700, "EasyAntiCheat_EOS.exe", eac, SignedAdmin("Epic Games, Inc.", eac), serviceAccount: true);
            for (int t = 2000; t < 2040; t++) s.Open(1200, t, 0x1FFFFF);
        }, 1000, 1001, 1200);

        const string scanner = @"C:\Program Files\VendorAV\scanner.exe";
        Add("Signed admin-installed non-PPL scanner reading every store (probe 7)", s =>
        {
            s.Start(1000, 900, "scanner.exe", scanner, SignedAdmin("Example Security s.r.o.", scanner));
            s.File(1000, Alex + @"\AppData\Local\Google\Chrome\User Data\Default\Login Data");
            s.File(1000, Alex + @"\AppData\Local\Google\Chrome\User Data\Default\Network\Cookies");
            s.File(1000, Alex + @"\AppData\Local\Google\Chrome\User Data\Local State");
            s.File(1000, Alex + @"\AppData\Roaming\Mozilla\Firefox\Profiles\x1y2z3.default-release\key4.db");
            s.File(1000, Alex + @"\AppData\Roaming\Microsoft\Protect\S-1-5-21-1111111111-2222222222-3333333333-1001\a1b2c3d4-0000-0000-0000-000000000000");
            s.File(1000, Alex + @"\AppData\Roaming\Electrum\wallets\default_wallet");
            for (int t = 2000; t < 2040; t++) s.Open(1000, t, 0x1FFFFF);
        }, 1000);

        Add("Git ssh.exe (unsigned) reading the SSH key (probe 8)", s =>
        {
            const string ssh = @"C:\Program Files\Git\usr\bin\ssh.exe";
            s.Start(1000, 900, "ssh.exe", ssh, Unsigned(true, ssh), "ssh git@github.com git-upload-pack 'org/repo'");
            s.File(1000, Alex + @"\.ssh\id_ed25519");
            s.Net(1000, "140.82.112.4", 22);
        }, 1000);

        const string vsi = @"C:\Program Files (x86)\Microsoft Visual Studio\Installer\vs_installer.exe";
        Add("VS-style installer: 6 cabs in ProgramData, a Run value (probe 9)", s =>
        {
            s.Start(1000, 900, "vs_installer.exe", vsi, SignedAdmin("Microsoft Corporation", vsi), trusted: true);
            for (int i = 0; i < 6; i++) s.File(1000, $@"C:\ProgramData\Package Cache\{{GUID{i}}}\payload{i}.cab", "create");
            s.Reg(1000, @"HKLM\Software\Microsoft\Windows\CurrentVersion\Run", "VSIXAutoUpdate");
        }, 1000);

        Add("Vendor installer: 3 archives in Temp, Run value, one connection (probe 9)", s =>
        {
            const string vs = Alex + @"\Downloads\VendorSetup.exe";
            s.Start(1000, 900, "VendorSetup.exe", vs, SignedUser("Vendor Ltd", vs));
            s.File(1000, Alex + @"\AppData\Local\Temp\is-ABCDE.tmp\data1.cab", "create");
            s.File(1000, Alex + @"\AppData\Local\Temp\is-ABCDE.tmp\data2.cab", "create");
            s.File(1000, Alex + @"\AppData\Local\Temp\is-ABCDE.tmp\runtime.zip", "create");
            s.Reg(1000, @"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", "VendorApp");
            s.Net(1000, "93.184.216.34");
        }, 1000);

        const string ps = @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
        foreach (var (name, cmd) in new[]
        {
            ("PowerShell -ExecutionPolicy Bypass -File (probe 10)", "powershell.exe -NoProfile -ExecutionPolicy Bypass -File \"C:\\ProgramData\\chocolatey\\lib\\tool\\tools\\chocolateyInstall.ps1\""),
            ("PowerShell RMM -EncodedCommand (probe 10)", "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -EncodedCommand JABFAHIAcgBvAHIAQQBjAHQAaQBvAG4AUAByAGUAZgBlAHIAZQBuAGMAZQAgAD0AIAAnAFMAdABvAHAAJwA="),
        })
            Add(name, s => s.Start(1000, 900, "powershell.exe", ps, SignedAdmin("Microsoft Windows", ps), cmd, trusted: true), 1000);
        Add("PowerShell, two AMSI bodies with FromBase64String (probe 10)", s =>
        {
            s.Start(1000, 900, "powershell.exe", ps, SignedAdmin("Microsoft Windows", ps), "powershell.exe -NoLogo", trusted: true);
            s.Script(1000, "$bytes = [Convert]::FromBase64String('SGVsbG8gd29ybGQ=')");
            s.Script(1000, "$more = [Convert]::FromBase64String('V29ybGQgaGVsbG8=')");
        }, 1000);

        const string vnc = @"C:\Program Files\RealVNC\VNC Viewer\vncviewer.exe";
        Add("RealVNC Viewer loading its exe and 5 DLLs (probe 11)", s =>
        {
            s.Start(1000, 900, "vncviewer.exe", vnc, SignedAdmin("RealVNC Limited", vnc));
            s.Load(1000, vnc);
            foreach (var m in new[] { "vnc-common.dll", "vnc-x509.dll", "vnc-ui.dll", "vncauth.dll", "vncsdk.dll" })
                s.Load(1000, @"C:\Program Files\RealVNC\VNC Viewer\" + m);
        }, 1000);

        Add("Game connecting twice to :7777 and once to :8081 (probe 11)", s =>
        {
            const string g = @"C:\Program Files (x86)\Steam\steamapps\common\Terraria\Terraria.exe";
            s.Start(1000, 900, "Terraria.exe", g, SignedUser("Re-Logic", g));
            s.Net(1000, "203.0.113.10", 7777); s.Net(1000, "203.0.113.10", 7777); s.Net(1000, "198.51.100.20", 8081);
        }, 1000);

        Add("7z.exe a -p on Documents (probe 12)", s =>
        {
            const string z7 = @"C:\Program Files\7-Zip\7z.exe";
            s.Start(1000, 900, "7z.exe", z7, Unsigned(true, z7), "7z.exe a -ptopsecret C:\\Backups\\docs.7z C:\\Users\\alex\\Documents");
        }, 1000);

        const string poll = @"C:\Program Files\Vendor\Sync\sync.exe";
        Add("Signed sync agent polling 3 servers every 60 s (probe 13)", s =>
        {
            s.Start(1000, 900, "sync.exe", poll, SignedAdmin("Vendor Inc", poll));
            var rnd = new Random(7);
            for (int round = 0; round < 10; round++)
                foreach (var ip in new[] { "52.96.108.34", "13.107.42.14", "20.190.159.64" })
                { s.At(round * 60 + rnd.Next(-3, 4) + 1); s.Net(1000, ip); }
        }, 1000);

        Add("Updater registering 3 per-user COM servers (probe RC-2)", s =>
        {
            const string up = Alex + @"\AppData\Local\Google\Update\GoogleUpdate.exe";
            s.Start(1000, 900, "GoogleUpdate.exe", up, SignedUser("Google LLC", up));
            for (int i = 0; i < 3; i++)
            {
                string key = $@"HKCU\Software\Classes\CLSID\{{0000000{i}-1111-2222-3333-444444444444}}\LocalServer32";
                s.Reg(1000, key, null, "create-key");
                s.Reg(1000, key, "", "set-value");
            }
        }, 1000);

        Add("Excel starting cmd.exe /c run.bat (probe RC-11)", s =>
        {
            const string xl = @"C:\Program Files\Microsoft Office\root\Office16\EXCEL.EXE";
            const string cmd = @"C:\Windows\System32\cmd.exe";
            s.Start(1000, 900, "excel.exe", xl, SignedAdmin("Microsoft Corporation", xl), trusted: true);
            s.Start(1001, 1000, "cmd.exe", cmd, SignedAdmin("Microsoft Windows", cmd), "cmd.exe /c run.bat", trusted: true);
        }, 1001);

        Add("SHOULD SCORE: unsigned %TEMP%\\chrome.exe reading Chrome's stores (probe RC-16)", s =>
        {
            string fake = Alex + @"\AppData\Local\Temp\chrome.exe";
            s.Start(1000, 900, "chrome.exe", fake, Unsigned(false, fake));
            s.File(1000, chromeData + @"\Default\Login Data");
            s.File(1000, chromeData + @"\Default\Network\Cookies");
            s.File(1000, chromeData + @"\Local State");
        }, 1000);

        return rows;
    }

    /// <summary>
    /// The out-of-the-box audit of 2026-12-18: fresh-machine activity under the default profile a new install gets. The
    /// Firefox and OpenConsole rows replay the 2026-12-07 VM log; the others are modelled as above. Rows named SHOULD COUNT
    /// are checks that used to score nothing for a script or proxy host (their verdict depends on the trust discount).
    /// </summary>
    internal static IReadOnlyList<Row> AuditRows()
    {
        var rows = new List<Row>();
        void Add(string program, string source, Action<Sim> script, params int[] pids) => rows.Add(new Row(program, source, script, pids));
        const string explorer = @"C:\Windows\explorer.exe";
        const string ps = @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
        const string cmd = @"C:\Windows\System32\cmd.exe";
        void Shell(Sim s) => s.Start(900, 4, "explorer.exe", explorer, SignedAdmin("Microsoft Windows", explorer), trusted: true);

        Add("Firefox (Mozilla, Program Files): DNS over HTTPS to two Quad9 resolvers every 64 s for 12 min, plus 8 sites (VM log)", "evidence", s =>
        {
            Shell(s);
            const string ff = @"C:\Program Files\Mozilla Firefox\firefox.exe";
            s.Start(1000, 900, "firefox.exe", ff, SignedAdmin("Mozilla Corporation", ff), "\"" + ff + "\" -os-autostart");
            foreach (var ip in PublicIps) s.Net(1000, ip);
            for (int i = 0; i < 12; i++)
            {
                s.At(20 + i * 64.07); s.Net(1000, "149.112.122.10");
                s.At(25 + i * 64.10); s.Net(1000, "149.112.121.10");
            }
        }, 1000);

        Add("Windows Terminal OpenConsole seen by name only, opening its two shells with MAXIMUM_ALLOWED (VM log, #111)", "evidence", s =>
        {
            Shell(s);
            s.Start(2000, 1990, "OpenConsole.exe", "OpenConsole.exe", ImageStanding.Unknown);
            s.Start(2001, 1990, "powershell.exe", ps, SignedAdmin("Microsoft Windows", ps), trusted: true);
            s.Start(2002, 1990, "cmd.exe", cmd, SignedAdmin("Microsoft Windows", cmd), trusted: true);
            s.Open(2000, 2001, 0x0200_0000); s.Open(2000, 2002, 0x0200_0000);
        }, 2000);

        Add("OneDrive per-user (Microsoft, trusted): Run value at sign-in, 2 endpoints every 120 s for 30 min", "modelled", s =>
        {
            Shell(s);
            string od = Alex + @"\AppData\Local\Microsoft\OneDrive\OneDrive.exe";
            s.Start(1000, 900, "OneDrive.exe", od, SignedUser("Microsoft Corporation", od), "\"" + od + "\" /background", trusted: true);
            s.Reg(1000, @"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", "OneDrive");
            for (int i = 0; i < 15; i++) { s.At(30 + i * 120.4); s.Net(1000, "13.107.42.12"); s.At(33 + i * 119.8); s.Net(1000, "52.109.8.20"); }
        }, 1000);

        Add("Spotify per-user (Spotify AB): Run value, one endpoint every 60 s for 15 min", "modelled", s =>
        {
            Shell(s);
            string sp = Alex + @"\AppData\Roaming\Spotify\Spotify.exe";
            s.Start(1000, 900, "Spotify.exe", sp, SignedUser("Spotify AB", sp), "\"" + sp + "\" --autostart --minimized");
            s.Reg(1000, @"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", "Spotify");
            for (int i = 0; i < 15; i++) { s.At(10 + i * 60.2); s.Net(1000, "35.186.224.25"); }
        }, 1000);

        Add("Windows service host (trusted) polling 3 endpoints every 5 min for 1 h", "modelled", s =>
        {
            const string sv = @"C:\Windows\System32\svchost.exe";
            const string services = @"C:\Windows\System32\services.exe";
            s.Start(700, 600, "services.exe", services, SignedAdmin("Microsoft Windows", services), trusted: true, serviceAccount: true);
            s.Start(1000, 700, "svchost.exe", sv, SignedAdmin("Microsoft Windows", sv), "svchost.exe -k netsvcs -p -s Schedule", trusted: true, serviceAccount: true);
            for (int i = 0; i < 12; i++)
                foreach (var (ip, off) in new[] { ("20.190.159.64", 0.0), ("13.107.4.50", 3.0), ("52.168.117.170", 7.0) })
                { s.At(60 + i * 300 + off); s.Net(1000, ip); }
        }, 1000);

        Add("InstallShield setup.exe from Downloads (Vendor Ltd): Data1.cab and ISSetup.dll in Temp, downloads a prerequisite", "modelled", s =>
        {
            Shell(s);
            string setup = Alex + @"\Downloads\VendorApp_Setup.exe";
            s.Start(1000, 900, "VendorApp_Setup.exe", setup, SignedUser("Vendor Ltd", setup));
            string tmp = Alex + @"\AppData\Local\Temp\{8A1B2C3D-0000-1111-2222-333344445555}";
            s.File(1000, tmp + @"\Data1.cab", "create");
            s.File(1000, tmp + @"\ISSetup.dll", "create");
            s.Net(1000, "93.184.216.34");
        }, 1000);

        Add(".NET runtime installer (Burn, Microsoft, trusted): 3 cabs cached in ProgramData, one download", "modelled", s =>
        {
            Shell(s);
            string b = Alex + @"\Downloads\windowsdesktop-runtime-8.0.11-win-x64.exe";
            s.Start(1000, 900, "windowsdesktop-runtime-8.0.11-win-x64.exe", b, SignedUser("Microsoft Corporation", b), trusted: true);
            for (int i = 0; i < 3; i++) s.File(1000, $@"C:\ProgramData\Package Cache\{{GUID{i}}}v8.0.11\cab{i}.cab", "create");
            s.Net(1000, "152.199.19.161");
        }, 1000);

        Add("pip install of two source packages (python.org per-user): tar.gz in Temp, PyPI connects", "modelled", s =>
        {
            Shell(s);
            string py = Alex + @"\AppData\Local\Programs\Python\Python312\python.exe";
            s.Start(1000, 900, "python.exe", py, SignedUser("Python Software Foundation", py), "python.exe -m pip install somepkg otherpkg");
            s.Dns(1000, "pypi.org"); s.Dns(1000, "files.pythonhosted.org");
            s.Net(1000, "151.101.0.223");
            s.File(1000, Alex + @"\AppData\Local\Temp\pip-unpack-k2j3h4\somepkg-1.4.2.tar.gz", "create");
            s.Net(1000, "151.101.64.223");
            s.File(1000, Alex + @"\AppData\Local\Temp\pip-unpack-p9q8r7\otherpkg-0.9.tar.gz", "create");
            s.Net(1000, "151.101.128.223");
        }, 1000);

        foreach (var (name, image, pub, trusted) in new[]
        {
            ("Chrome (Google, Program Files)", @"C:\Program Files\Google\Chrome\Application\chrome.exe", "Google LLC", false),
            ("Edge (Microsoft, trusted)", @"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe", "Microsoft Corporation", true),
            ("Chrome per-user (Google, AppData)", Alex + @"\AppData\Local\Google\Chrome\Application\chrome.exe", "Google LLC", false),
        })
            Add(name + ": a day of browsing that touches pastebin, gofile, an ngrok demo and a duckdns home server", "modelled", s =>
            {
                Shell(s);
                var st = image.StartsWith(Alex, StringComparison.OrdinalIgnoreCase) ? SignedUser(pub, image) : SignedAdmin(pub, image);
                s.Start(1000, 900, Path.GetFileName(image), image, st, trusted: trusted);
                foreach (var d in new[] { "pastebin.com", "gofile.io", "demo-app.ngrok-free.app", "myhome.duckdns.org" }) { s.Tick(300); s.Dns(1000, d); }
            }, 1000);

        Add("7z.exe x of a downloaded archive into Downloads (unsigned, Program Files)", "modelled", s =>
        {
            Shell(s);
            const string z = @"C:\Program Files\7-Zip\7z.exe";
            s.Start(1000, 900, "7z.exe", z, Unsigned(true, z), "\"C:\\Program Files\\7-Zip\\7z.exe\" x C:\\Users\\alex\\Downloads\\photos.zip -oC:\\Users\\alex\\Downloads\\photos");
        }, 1000);

        Add("UltraVNC server installed by IT (signed, Program Files) loading its own DLLs", "modelled", s =>
        {
            Shell(s);
            const string v = @"C:\Program Files\uvnc bvba\UltraVNC\winvnc.exe";
            s.Start(1000, 700, "winvnc.exe", v, SignedAdmin("uvnc bvba", v), "winvnc.exe -service");
            s.Load(1000, v);
            s.Load(1000, @"C:\Program Files\uvnc bvba\UltraVNC\vnchooks.dll");
        }, 1000);

        Add("VS Code user setup (Inno, Microsoft, trusted): Run value, 2 zips in Temp, a download", "modelled", s =>
        {
            Shell(s);
            string vs = Alex + @"\Downloads\VSCodeUserSetup-x64-1.96.0.exe";
            s.Start(1000, 900, "VSCodeUserSetup-x64-1.96.0.exe", vs, SignedUser("Microsoft Corporation", vs), trusted: true);
            s.File(1000, Alex + @"\AppData\Local\Temp\is-QW12E.tmp\payload1.zip", "create");
            s.File(1000, Alex + @"\AppData\Local\Temp\is-QW12E.tmp\payload2.zip", "create");
            s.Net(1000, "13.107.246.40");
            s.Reg(1000, @"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", "VSCodeUpdater");
        }, 1000);

        Add("Game launcher (Epic, admin-installed) starting a game and opening it for its overlay", "modelled", s =>
        {
            Shell(s);
            const string ep = @"C:\Program Files (x86)\Epic Games\Launcher\Portal\Binaries\Win64\EpicGamesLauncher.exe";
            const string g = @"C:\Program Files\Epic Games\SomeGame\SomeGame.exe";
            s.Start(1000, 900, "EpicGamesLauncher.exe", ep, SignedAdmin("Epic Games, Inc.", ep));
            s.Start(1100, 1000, "SomeGame.exe", g, Unsigned(true, g));
            s.Open(1000, 1100, 0x1FFFFF);
        }, 1000);

        Add("Game launcher (Steam, user-writable) starting two games and opening them for its overlay", "modelled", s =>
        {
            Shell(s);
            const string st = @"C:\Program Files (x86)\Steam\steam.exe";
            s.Start(1000, 900, "steam.exe", st, SignedUser("Valve Corp.", st), "steam.exe -silent");
            s.Reg(1000, @"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", "Steam");
            foreach (var (pid, g) in new[] { (1100, @"C:\Program Files (x86)\Steam\steamapps\common\GameA\GameA.exe"), (1200, @"C:\Program Files (x86)\Steam\steamapps\common\GameB\GameB.exe") })
            {
                s.Start(pid, 1000, Path.GetFileName(g), g, Unsigned(false, g));
                s.Open(1000, pid, 0x1FFFFF);
            }
        }, 1000);

        Add("Developer: curl -o a release zip into Temp (curl.exe, Microsoft, trusted)", "modelled", s =>
        {
            Shell(s);
            const string curl = @"C:\Windows\System32\curl.exe";
            s.Start(1000, 900, "curl.exe", curl, SignedAdmin("Microsoft Windows", curl), "curl.exe -L -o C:\\Users\\alex\\AppData\\Local\\Temp\\tool.zip https://github.com/org/tool/releases/download/v1/tool.zip", trusted: true);
            s.Net(1000, "140.82.112.4");
            s.File(1000, Alex + @"\AppData\Local\Temp\tool.zip", "create");
            s.Net(1000, "185.199.108.133");
        }, 1000);

        Add("Intune Management Extension running a PowerShell script (Bypass, NoProfile)", "modelled", s =>
        {
            const string ime = @"C:\Program Files (x86)\Microsoft Intune Management Extension\AgentExecutor.exe";
            s.Start(1000, 700, "AgentExecutor.exe", ime, SignedAdmin("Microsoft Corporation", ime), trusted: true, serviceAccount: true);
            s.Start(1001, 1000, "powershell.exe", ps, SignedAdmin("Microsoft Windows", ps),
                "powershell.exe -NoProfile -executionPolicy bypass -file \"C:\\Program Files (x86)\\Microsoft Intune Management Extension\\Policies\\Scripts\\00000000-0000_1.ps1\"", trusted: true, serviceAccount: true);
        }, 1001);

        Add("Chocolatey's official install line (download and IEX, Bypass), unpacking chocolatey.zip in Temp", "modelled", s =>
        {
            Shell(s);
            s.Start(1000, 900, "powershell.exe", ps, SignedAdmin("Microsoft Windows", ps),
                "powershell.exe -NoProfile -InputFormat None -ExecutionPolicy Bypass -Command \"[System.Net.ServicePointManager]::SecurityProtocol = 3072; iex ((New-Object System.Net.WebClient).DownloadString('https://community.chocolatey.org/install.ps1'))\"", trusted: true);
            s.Net(1000, "104.20.74.230");
            s.File(1000, Alex + @"\AppData\Local\Temp\chocolatey\chocoInstall\chocolatey.zip", "create");
            s.Net(1000, "104.20.75.230");
        }, 1000);

        Add("Word opening a hyperlink, which starts Edge with the address", "modelled", s =>
        {
            Shell(s);
            const string w = @"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE";
            const string e = @"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe";
            s.Start(1000, 900, "winword.exe", w, SignedAdmin("Microsoft Corporation", w), trusted: true);
            s.Start(1001, 1000, "msedge.exe", e, SignedAdmin("Microsoft Corporation", e), "msedge.exe --single-argument https://contoso.sharepoint.com/x", trusted: true);
        }, 1001);

        Add("Backup agent (signed, Program Files, not protected) copying the profile including the browser stores", "modelled", s =>
        {
            const string ba = @"C:\Program Files\Macrium\Reflect\ReflectBin.exe";
            s.Start(1000, 700, "ReflectBin.exe", ba, SignedAdmin("Paramount Software UK Ltd", ba), serviceAccount: true);
            s.File(1000, Alex + @"\AppData\Local\Google\Chrome\User Data\Default\Login Data");
            s.File(1000, Alex + @"\AppData\Local\Google\Chrome\User Data\Default\Network\Cookies");
            s.File(1000, Alex + @"\AppData\Local\Google\Chrome\User Data\Local State");
            s.File(1000, Alex + @"\AppData\Roaming\Mozilla\Firefox\Profiles\x1y2z3.default-release\logins.json");
        }, 1000);

        Add("reg.exe (Microsoft) adding a Run value for a setup script, already stopped when its write is scored", "modelled", s =>
        {
            Shell(s);
            const string reg = @"C:\Windows\System32\reg.exe";
            s.Start(1000, 900, "powershell.exe", ps, SignedAdmin("Microsoft Windows", ps), "powershell.exe -File C:\\ProgramData\\Vendor\\setup.ps1", trusted: true);
            s.Start(1001, 1000, "reg.exe", reg, SignedAdmin("Microsoft Windows", reg),
                "reg.exe add HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run /v VendorTray /d \"C:\\Program Files\\Vendor\\tray.exe\" /f", trusted: true);
            // Starts and stops reach the engine ahead of other telemetry, so the stop is applied before the write it made.
            s.At(2.0); s.Stop(1001);
            s.At(1.0); s.Reg(1001, @"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", "VendorTray");
        }, 1001);

        Add("SHOULD SCORE: rundll32 (Microsoft, trusted) with no arguments beaconing every 60 s to one address", "modelled", s =>
        {
            Shell(s);
            const string r = @"C:\Windows\System32\rundll32.exe";
            s.Start(1000, 900, "rundll32.exe", r, SignedAdmin("Microsoft Windows", r), "rundll32.exe", trusted: true);
            for (int i = 0; i < 12; i++) { s.At(10 + i * 60 + (i % 3)); s.Net(1000, "203.0.113.77"); }
        }, 1000);

        Add("KNOWN MISS (decision D4): unsigned implant in AppData beaconing every 60 s to one address stays at 35", "modelled", s =>
        {
            Shell(s);
            string imp = Alex + @"\AppData\Roaming\Updater\svc.exe";
            s.Start(1000, 900, "svc.exe", imp, Unsigned(false, imp));
            for (int i = 0; i < 12; i++) { s.At(10 + i * 60 + (i % 3)); s.Net(1000, "203.0.113.77"); }
        }, 1000);

        Add("SHOULD COUNT: PowerShell (Microsoft, System32) opening explorer.exe and notepad.exe with write and thread rights", "modelled", s =>
        {
            Shell(s);
            const string np = @"C:\Windows\System32\notepad.exe";
            s.Start(1000, 900, "powershell.exe", ps, SignedAdmin("Microsoft Windows", ps), "powershell.exe -nop", trusted: true);
            s.Start(1500, 900, "notepad.exe", np, SignedAdmin("Microsoft Windows", np), trusted: true);
            s.Open(1000, 900, 0x0000_0028 | 0x0000_0002);
            s.Open(1000, 1500, FullAccess);
        }, 1000);

        Add("SHOULD COUNT: rundll32 (Microsoft, System32) running a DLL from AppData and writing into explorer.exe", "modelled", s =>
        {
            Shell(s);
            const string r = @"C:\Windows\System32\rundll32.exe";
            s.Start(1000, 900, "rundll32.exe", r, SignedAdmin("Microsoft Windows", r), "rundll32.exe C:\\Users\\alex\\AppData\\Roaming\\x\\lib.dll,Start", trusted: true);
            s.Load(1000, Alex + @"\AppData\Roaming\x\lib.dll");
            s.Open(1000, 900, FullAccess);
        }, 1000);

        Add("SHOULD COUNT: PowerShell (Microsoft, System32) holding stealer strings in memory", "modelled", s =>
        {
            Shell(s);
            s.Start(1000, 900, "powershell.exe", ps, SignedAdmin("Microsoft Windows", ps), "powershell.exe -nop", trusted: true);
            foreach (var r in s.Engine.ApplyMemoryHits(1000, new[] { "select * from logins", "encrypted_key", @"chrome\user data" })) s.Verdicts.Add(r);
        }, 1000);

        return rows;
    }

    internal sealed record Outcome(string Program, string Source, string Profile, int Raw, int Eff, string Verdict, string Detail);

    internal static Outcome Run(Row row, Prof profile)
    {
        var sim = new Sim(profile);
        row.Script(sim);
        int worstRaw = 0, worstEff = 0;
        string worst = "A";
        var detail = new List<string>();
        foreach (int pid in row.Pids)
        {
            string v = sim.VerdictOf(pid, out int raw, out int eff);
            if (eff > worstEff || (eff == worstEff && raw > worstRaw)) { worstEff = eff; worstRaw = raw; }
            if (v == "Q" || (v == "W" && worst == "A")) worst = v;
            if (raw > 0) detail.Add($"{pid}={raw}{(raw != eff ? $"({eff})" : "")}{v}");
        }
        return new Outcome(row.Program, row.Source, profile.Name, worstRaw, worstEff, worst, string.Join(" ", detail));
    }

    [Fact]
    public void Score_table_for_ordinary_software_and_the_should_score_cases()
    {
        var sb = new StringBuilder();
        sb.AppendLine("| Program | Source | Aggressive 40/70 raw (eff) verdict | Neutral 50/80 raw (eff) verdict | per process (aggressive) |");
        sb.AppendLine("|---|---|---|---|---|");
        foreach (var row in EvidenceRows().Concat(ModelledRows()).Concat(AuditRows()))
        {
            var a = Run(row, Aggressive);
            var n = Run(row, Neutral);
            sb.AppendLine($"| {row.Program} | {row.Source} | {a.Raw}{(a.Raw != a.Eff ? $" ({a.Eff})" : "")} {a.Verdict} | " +
                          $"{n.Raw}{(n.Raw != n.Eff ? $" ({n.Eff})" : "")} {n.Verdict} | {a.Detail} |");
        }
        _out.WriteLine(sb.ToString());
        _out.WriteLine(ScenarioTotals());
    }

    /// <summary>
    /// What the VM's first day looks like now: no ordinary program is listed under the neutral profile a new install
    /// starts on, and none reaches contain under aggressive (7-Zip archiving the user's Documents still warns there, by
    /// design). Both should-score cases are contained under both profiles.
    /// </summary>
    [Fact]
    public void On_the_first_install_evidence_ordinary_software_stays_quiet_and_the_stealers_are_contained()
    {
        foreach (var row in EvidenceRows())
        {
            var aggressive = Run(row, Aggressive);
            var neutral = Run(row, Neutral);
            if (row.Program.StartsWith("SHOULD SCORE", StringComparison.Ordinal))
            {
                Assert.True(aggressive.Verdict == "Q" && neutral.Verdict == "Q", $"{row.Program}: {aggressive.Raw} / {neutral.Raw}");
                continue;
            }
            Assert.True(neutral.Verdict == "A", $"{row.Program} is listed under neutral at {neutral.Raw}: {neutral.Detail}");
            Assert.True(aggressive.Verdict != "Q", $"{row.Program} reaches contain under aggressive at {aggressive.Raw}: {aggressive.Detail}");
        }

        var miss = ModelledRows().Single(r => r.Program.StartsWith("SHOULD SCORE", StringComparison.Ordinal));
        Assert.Equal("Q", Run(miss, Aggressive).Verdict);
        Assert.Equal("Q", Run(miss, Neutral).Verdict);
    }

    /// <summary>
    /// Rows whose outcome is a decision, not a false positive left in: the verdict each keeps under neutral, and why.
    /// </summary>
    internal static readonly Dictionary<string, (string Verdict, string Why)> Documented = new(StringComparer.Ordinal)
    {
        ["7z.exe a -p on Documents (probe 12)"] =
            ("Q", "decision D3: archiving the user's documents under a password stays at contain"),
        ["Windows Terminal OpenConsole seen by name only, opening its two shells with MAXIMUM_ALLOWED (VM log, #111)"] =
            ("W", "decision D5: #111 stays open until it is reproduced in the lab"),
        ["Chocolatey's official install line (download and IEX, Bypass), unpacking chocolatey.zip in Temp"] =
            ("W", "a download-and-execute cradle that unpacks an archive is what a loader does: it warns, it does not contain"),
    };

    /// <summary>
    /// 3.11, quiet out of the box. Under the neutral profile a new install starts on, every ordinary row, evidence and
    /// modelled alike, is quiet, except the short <see cref="Documented"/> list; under aggressive none reaches contain. Every
    /// SHOULD SCORE row still warns or contains under both profiles, the lone unsigned implant stays at 35 (decision D4), and
    /// the checks that used to score nothing for a script or proxy host count (SHOULD COUNT).
    /// </summary>
    [Fact]
    public void Quiet_out_of_the_box_ordinary_software_is_quiet_and_what_should_score_still_does()
    {
        var problems = new List<string>();
        foreach (var row in EvidenceRows().Concat(ModelledRows()).Concat(AuditRows()))
        {
            var n = Run(row, Neutral);
            var a = Run(row, Aggressive);
            string name = row.Program;
            if (name.StartsWith("SHOULD SCORE", StringComparison.Ordinal))
            {
                if (n.Verdict == "A" || a.Verdict == "A") problems.Add($"{name}: no longer warns ({n.Raw} / {a.Raw})");
            }
            else if (name.StartsWith("KNOWN MISS", StringComparison.Ordinal))
            {
                if (n.Raw != 35 || n.Verdict != "A" || a.Verdict != "A") problems.Add($"{name}: {n.Raw} {n.Verdict} / {a.Verdict}, documented as 35");
            }
            else if (name.StartsWith("SHOULD COUNT", StringComparison.Ordinal))
            {
                var sim = new Sim(Neutral);
                row.Script(sim);
                int counted = row.Pids.Sum(pid => sim.Engine.SnapshotOne(pid)?.ReasonLog
                    .Where(r => r.RuleId is "builtin-cross-process-access" or "builtin-memory-ioc").Sum(r => r.Points) ?? 0);
                if (counted <= 0) problems.Add($"{name}: the check scored nothing");
            }
            else if (Documented.TryGetValue(name, out var doc))
            {
                if (n.Verdict != doc.Verdict) problems.Add($"{name}: {n.Verdict} at {n.Raw}, documented as {doc.Verdict}: {doc.Why}");
            }
            else
            {
                if (n.Verdict != "A") problems.Add($"{name}: listed under neutral at {n.Raw} ({n.Detail})");
                if (a.Verdict == "Q") problems.Add($"{name}: reaches contain under aggressive at {a.Raw} ({a.Detail})");
            }
        }
        Assert.True(problems.Count == 0, string.Join(Environment.NewLine, problems));
    }

    [Fact]
    public void The_four_replay_scenarios_still_end_as_the_detections_they_describe()
    {
        string dir = Path.Combine(AppContext.BaseDirectory, "Replay", "scenarios");
        var finals = new Dictionary<string, IReadOnlyDictionary<int, int>>();
        foreach (var file in Directory.GetFiles(dir, "*.jsonl"))
        {
            var result = new TraceReplay(clock => new ScenarioEngine(clock)).Run(TeachingFixtures.WithoutRuleExpectations(TraceFormat.Load(file)));
            Assert.True(result.Success, Path.GetFileName(file) + ": " + string.Join("; ", result.UnmetExpectations));
            finals[Path.GetFileNameWithoutExtension(file)] = result.FinalScores;
        }
        // Totals before one-observation scoring were 765, 360 and 265; each observation now counts once.
        Assert.Equal(405, finals["infostealer-chain"][4816]);
        Assert.Equal(225, finals["melted-dropper"][5300]);
        Assert.Equal(170, finals["rat-beacon"][6620]);
        Assert.All(finals["benign-developer-day"].Values, score => Assert.True(score < 40));
    }

    /// <summary>The four shipped replay scenarios as --selftest runs them: final score per pid and the verdicts raised.</summary>
    internal static string ScenarioTotals()
    {
        var sb = new StringBuilder();
        string dir = Path.Combine(AppContext.BaseDirectory, "Replay", "scenarios");
        foreach (var file in Directory.GetFiles(dir, "*.jsonl").OrderBy(f => f, StringComparer.Ordinal))
        {
            var scenario = TeachingFixtures.WithoutRuleExpectations(TraceFormat.Load(file));
            var replay = new TraceReplay(clock => new ScenarioEngine(clock));
            var result = replay.Run(scenario);
            sb.AppendLine($"{Path.GetFileName(file)}: {(result.Success ? "PASS" : "FAIL " + string.Join("; ", result.UnmetExpectations))}");
            foreach (var kv in result.FinalScores.Where(kv => kv.Value > 0).OrderByDescending(kv => kv.Value))
                sb.AppendLine($"    pid {kv.Key}: {kv.Value}");
            foreach (var v in result.Verdicts)
                sb.AppendLine($"    verdict pid {v.Pid} {v.Verdict} at {v.Score} ({v.Trigger})");
        }
        return sb.ToString();
    }

    internal sealed class ScenarioEngine : IReplayEngine
    {
        private readonly DetectionEngine _engine;
        public ScenarioEngine(ManualClock clock)
        {
            _engine = new DetectionEngine(
                new EngineOptions { WarnThreshold = 40, QuarantineThreshold = 70, CorrelationWindow = TimeSpan.FromSeconds(30), TrustDiscount = 30 },
                _ => false,
                new EngineDependencies { Clock = clock, Tree = new ProcessTree(clock), Beacons = new BeaconAnalyzer(clock), Rules = ShippedRules() });
        }

        public IReadOnlyList<ReplayVerdict> Feed(Signal signal)
            => _engine.Ingest(signal).Select(v => new ReplayVerdict
            {
                AtUtc = signal.TimestampUtc, Pid = v.Snapshot.Pid, Verdict = v.Verdict.ToString(), Trigger = v.Trigger,
                Score = v.Snapshot.Score, Techniques = v.Snapshot.Techniques, Reasons = v.Snapshot.Reasons
            }).ToList();

        public IReadOnlyDictionary<int, int> Scores() => _engine.AllScores();
    }
}
