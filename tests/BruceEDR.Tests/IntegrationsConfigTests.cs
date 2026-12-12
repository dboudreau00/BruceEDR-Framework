using BruceEDR.Configuration;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>The <c>integrations</c> section of bruce.config.json: its defaults, and that nothing in it is changed without a word.</summary>
public sealed class IntegrationsConfigTests
{
    [Fact]
    public void The_integrations_section_defaults_to_detecting_protecting_and_reading_Defender()
    {
        var cfg = new BruceConfig();
        var issues = new List<ConfigIssue>();
        cfg.ClampAndValidate(issues);

        Assert.True(cfg.Integrations.SecurityProducts.Detect);
        Assert.True(cfg.Integrations.SecurityProducts.ProtectFromContainment);
        Assert.Equal("integrations/security-vendors.json", cfg.Integrations.SecurityProducts.VendorsPath);
        Assert.True(cfg.Integrations.DefenderEvents.Enabled);
        Assert.Equal(40, cfg.Integrations.DefenderEvents.Score);
        Assert.DoesNotContain(issues, i => i.Message.Contains("integrations"));
    }

    [Fact]
    public void A_score_out_of_range_a_null_section_and_an_empty_vendor_path_are_each_said()
    {
        var cfg = new BruceConfig();
        cfg.Integrations.DefenderEvents.Score = 5000;
        cfg.Integrations.SecurityProducts = null!;
        var issues = new List<ConfigIssue>();
        cfg.ClampAndValidate(issues);

        Assert.Equal(100, cfg.Integrations.DefenderEvents.Score);
        Assert.Contains(issues, i => i.Severity == ConfigSeverity.Error && i.Message.Contains("'integrations.defenderEvents.score' is 5000"));
        Assert.NotNull(cfg.Integrations.SecurityProducts);
        Assert.Contains(issues, i => i.Message.Contains("'integrations.securityProducts' is null"));

        var blank = new BruceConfig();
        blank.Integrations.SecurityProducts.VendorsPath = "  ";
        var blankIssues = new List<ConfigIssue>();
        blank.ClampAndValidate(blankIssues);
        Assert.Contains(blankIssues, i => i.Message.Contains("vendorsPath' is empty"));

        var whole = new BruceConfig { Integrations = null! };
        whole.ClampAndValidate(new List<ConfigIssue>());
        Assert.NotNull(whole.Integrations.DefenderEvents);
    }

    [Fact]
    public void The_shipped_config_carries_the_integrations_section_and_every_key_in_it_is_known()
    {
        string json = File.ReadAllText(TeachingFixtures.RepoFile("bruce.config.json"));

        Assert.Contains("\"integrations\"", json);
        Assert.DoesNotContain(ConfigKeyCheck.Inspect(json), i => i.Message.Contains("integrations"));
        var cfg = ConfigLoader.Load(TeachingFixtures.RepoFile("bruce.config.json"));
        Assert.Empty(cfg.Issues);
        Assert.Equal(40, cfg.Integrations.DefenderEvents.Score);
    }
}
