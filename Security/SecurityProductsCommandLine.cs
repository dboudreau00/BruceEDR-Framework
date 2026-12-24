using BruceEDR.Configuration;
using BruceEDR.Driver;

namespace BruceEDR.Security;

/// <summary>
/// <c>BruceEDR.exe --security-products</c>: what antivirus this PC has, in what state, and which vendors containment
/// leaves alone. Read only, starts no engine, needs no administrator.
/// </summary>
public static class SecurityProductsCommandLine
{
    /// <summary>Exit code 0 when a product is protecting this PC, 1 when none is or none was found.</summary>
    public static int Run(string configPath, TextWriter output)
    {
        var cfg = ConfigLoader.Load(configPath, strict: false);
        // Else a config that does not parse printed the default vendor list and Defender settings as if they were the operator's.
        foreach (var issue in cfg.Issues.Where(i => i.IsError)) output.WriteLine("config: " + issue.Message);
        return Run(cfg.Integrations, output, SecurityProductProbe.ForMachine(),
                   path => SecurityVendors.Load(BruceEDR.Hosting.Composition.ResolvePath(path), KernelPolicy.WriteRisk, _ => { }),
                   path => LoadNotes(BruceEDR.Hosting.Composition.ResolvePath(path)));
    }

    private static IReadOnlyList<string> LoadNotes(string file)
    {
        var notes = new List<string>();
        SecurityVendors.Load(file, KernelPolicy.WriteRisk, notes.Add);
        return notes;
    }

    /// <summary>Test seam: the probe and the vendor list are handed in.</summary>
    internal static int Run(IntegrationsConfig cfg, TextWriter output, ISecurityProductProbe probe,
        Func<string, SecurityVendors> loadVendors, Func<string, IReadOnlyList<string>> vendorNotes)
    {
        output.WriteLine("Security products on this PC");
        output.WriteLine("============================");
        output.WriteLine("Read only: BruceEDR asks Windows and changes nothing about any product.");
        output.WriteLine();

        var report = probe.Detect();
        if (report.Products.Count == 0)
            output.WriteLine("  None found.");
        foreach (var p in report.Products)
        {
            output.WriteLine("  " + p.Name);
            output.WriteLine("      state                : " + p.State);
            output.WriteLine("      protecting this PC   : " + Word(p.Enabled));
            output.WriteLine("      definitions current  : " + Word(p.UpToDate));
            output.WriteLine("      real-time protection : " + Word(p.RealTimeProtection));
            if (p.Detail.Length > 0) output.WriteLine("      detail               : " + p.Detail);
            if (p.ProductPath.Length > 0) output.WriteLine("      program              : " + p.ProductPath);
            output.WriteLine("      reported by          : " + p.Source);
        }
        if (report.Note.Length > 0)
        {
            output.WriteLine();
            output.WriteLine("  Note: " + report.Note + ".");
        }
        if (report.Products.Count > 0 && !report.AnyEnabled)
        {
            output.WriteLine();
            output.WriteLine("  None of these says it is protecting this PC. BruceEDR watches behaviour; it is not an antivirus");
            output.WriteLine("  and does not scan files for known malware. Turn one on in Windows Security.");
        }

        output.WriteLine();
        output.WriteLine("Containment and other security products");
        output.WriteLine("---------------------------------------");
        if (!cfg.SecurityProducts.ProtectFromContainment)
        {
            output.WriteLine("  integrations.securityProducts.protectFromContainment is false: the vendor list is not used. Protected");
            output.WriteLine("  processes (which most antivirus engines are) are still never contained.");
        }
        else if (cfg.SecurityProducts.VendorsPath.Length == 0)
            output.WriteLine("  No vendor list is configured (integrations.securityProducts.vendorsPath is empty).");
        else
        {
            var vendors = loadVendors(cfg.SecurityProducts.VendorsPath);
            output.WriteLine($"  Vendor list: {vendors.Count} publisher(s) from {cfg.SecurityProducts.VendorsPath}.");
            output.WriteLine("  A program signed by one of them, installed where only administrators can write, is never suspended,");
            output.WriteLine("  killed, firewall-blocked or quarantined. Its verdicts are still recorded.");
            foreach (var note in vendorNotes(cfg.SecurityProducts.VendorsPath))
                output.WriteLine("  Problem: " + note);
        }
        output.WriteLine();
        output.WriteLine("Microsoft Defender detections: " + (cfg.DefenderEvents.Enabled
            ? $"read from its event log while BruceEDR monitors; +{cfg.DefenderEvents.Score} points for a process a detection names."
            : "not read (integrations.defenderEvents.enabled is false)."));
        output.WriteLine("How the two sit side by side, and the exclusions you may want: docs/AV_COEXISTENCE.md");
        return report.AnyEnabled ? 0 : 1;
    }

    private static string Word(bool? value) => value is null ? "not reported" : value.Value ? "yes" : "NO";
}
