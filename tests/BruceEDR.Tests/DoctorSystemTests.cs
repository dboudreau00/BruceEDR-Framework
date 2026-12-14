using BruceEDR.Hosting;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// The doctor's real view of a PC. Every member only reads, so these ask this machine: a service and a task that
/// cannot exist, a service every Windows has, the session limit, free space. Nothing of BruceEDR is started.
/// </summary>
public sealed class DoctorSystemTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "bruce-doctor-real-" + Guid.NewGuid().ToString("N"));
    private readonly WindowsDoctorSystem _pc = new();

    public DoctorSystemTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch { }
    }

    [Fact]
    public void A_service_that_does_not_exist_is_not_installed_and_one_Windows_always_runs_is_running()
    {
        Assert.Equal(DoctorServiceState.NotInstalled, _pc.Service("BruceEDR-no-such-service-" + Guid.NewGuid().ToString("N")));
        Assert.Equal(DoctorServiceState.Running, _pc.Service("EventLog"));
    }

    [Fact]
    public void A_task_that_does_not_exist_is_not_found_or_unknown_and_never_an_exception()
    {
        var state = _pc.ScheduledTask("BruceEDR-no-such-task-" + Guid.NewGuid().ToString("N"));
        Assert.Contains(state, new[] { DoctorTaskState.NotFound, DoctorTaskState.Unknown });
    }

    [Fact]
    public void The_plain_facts_are_read_without_changing_anything()
    {
        Assert.True(_pc.OsVersion.Major >= 10);
        Assert.True(_pc.Is64BitOs);
        Assert.InRange(_pc.EtwSessionLimit, 32, 256);
        Assert.True(_pc.FreeBytes(_dir) > 0);
        Assert.Null(_pc.HeartbeatAge(Path.Combine(_dir, "no-heartbeat")));
        Assert.True(_pc.DirectoryExists(_dir));
        Assert.False(_pc.FileExists(Path.Combine(_dir, "nothing.json")));

        // Asking who can write to a folder creates nothing in it, and asking about a missing file does not create it.
        _ = _pc.WriteRisk(_dir);
        _ = _pc.WriteRisk(Path.Combine(_dir, "nothing.json"));
        Assert.Empty(Directory.GetFileSystemEntries(_dir));
    }

    [Fact]
    public void Listing_event_tracing_sessions_starts_none_of_BruceEDRs()
    {
        var before = _pc.EtwSessions();
        var after = _pc.EtwSessions();
        if (before is null || after is null) return;   // not listable from this account: the check reports that
        Assert.Equal(before.Count(n => n.StartsWith("BruceEDR-", StringComparison.OrdinalIgnoreCase)),
                     after.Count(n => n.StartsWith("BruceEDR-", StringComparison.OrdinalIgnoreCase)));
    }

    /// <summary>
    /// The reads about other security products, against this PC. Each only asks: nothing is scanned, no scanner
    /// program is started, and nothing about any product is changed, so they are safe wherever the tests run.
    /// </summary>
    [Fact]
    public void The_security_product_reads_answer_on_this_PC_and_never_throw()
    {
        var products = _pc.SecurityProducts();
        Assert.NotNull(products.Products);
        Assert.All(products.Products, p => Assert.False(string.IsNullOrWhiteSpace(p.Name)));

        Assert.True(Enum.IsDefined(new BruceEDR.AvBridgeExe.WindowsAvBridgeSystem().DefenderEventLog().State));

        var scanners = new BruceEDR.AvBridgeExe.WindowsAvBridgeSystem().Scanners(new BruceEDR.Configuration.ScanConfig(), externalRefusal: null);
        Assert.Equal(new[] { "AMSI", "Microsoft Defender" }, scanners.Select(s => s.Name));
        Assert.All(scanners, s => Assert.False(string.IsNullOrWhiteSpace(s.Detail)));
    }

    [Fact]
    public void The_shipped_vendor_list_loads_through_the_doctors_reader_and_a_missing_one_is_a_problem_not_an_exception()
    {
        // A list in a temp folder is one a standard user can change, so it is refused: the reason comes back as text.
        string copy = Path.Combine(_dir, "security-vendors.json");
        File.Copy(TeachingFixtures.RepoFile("integrations", "security-vendors.json"), copy);
        var refusedOrLoaded = _pc.SecurityVendors(copy);
        Assert.True(refusedOrLoaded.Publishers > 0 || refusedOrLoaded.Problems.Count > 0);

        var missing = _pc.SecurityVendors(Path.Combine(_dir, "nowhere", "security-vendors.json"));
        Assert.Equal(0, missing.Publishers);
        Assert.Contains(missing.Problems, p => p.Contains("not found", StringComparison.Ordinal));
    }

    [Fact]
    public void The_webhook_secret_read_returns_only_whether_it_worked()
    {
        // No secret asked for: nothing to read, no problem.
        Assert.Null(_pc.WebhookSecretProblem(new BruceEDR.Configuration.WebhookConfig { Enabled = true, Url = "https://siem.example.net/hook" }));

        // A secret file that is not there: the reason, in words.
        string? problem = _pc.WebhookSecretProblem(new BruceEDR.Configuration.WebhookConfig
        {
            Enabled = true, Url = "https://siem.example.net/hook", SecretHeader = "Authorization", SecretFile = Path.Combine(_dir, "no-such.secret")
        });
        Assert.NotNull(problem);
        Assert.Contains("does not exist", problem);

        // A secret in an environment variable: read, and nothing of it comes back.
        string name = "BRUCE_DOCTOR_TEST_" + Guid.NewGuid().ToString("N");
        string value = "tok-" + Guid.NewGuid().ToString("N");
        Environment.SetEnvironmentVariable(name, value);
        try
        {
            Assert.Null(_pc.WebhookSecretProblem(new BruceEDR.Configuration.WebhookConfig
            {
                Enabled = true, Url = "https://siem.example.net/hook", SecretHeader = "Authorization", SecretEnv = name
            }));
        }
        finally { Environment.SetEnvironmentVariable(name, null); }
    }

    [Fact]
    public void The_whole_doctor_runs_against_this_PC_and_every_check_completes()
    {
        string config = Path.Combine(_dir, "bruce.config.json");
        File.WriteAllText(config, "{ \"response\": { \"mode\": \"monitor\" } }");
        var w = new StringWriter();

        int exit = Doctor.Run(config, _dir, _pc, Doctor.Checks, w);

        string output = w.ToString();
        Assert.InRange(exit, Doctor.ExitReady, Doctor.ExitProblems);
        Assert.DoesNotContain("This check could not be completed", output);
        Assert.Contains("Result: ", output);
        Assert.Equal(new[] { config }, Directory.GetFileSystemEntries(_dir));
    }
}
