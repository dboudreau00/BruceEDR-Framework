using BruceEDR.Monitoring;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// The names a registry event can carry, from the kernel's full NT form to the tail of a path, and what the monitor and the
/// engine make of each (issue 132). Every variant here is one the kernel or Sysmon produces; none widens what counts as
/// persistence.
/// </summary>
public sealed class MonitorSupportRegistryNameTests
{
    private const string Sid = "S-1-5-21-1111111111-2222222222-3333333333-1001";

    // ------------------------------------------------------------ the NT forms

    [Theory]
    [InlineData(@"\REGISTRY\USER\" + Sid + @"\Software\Microsoft\Windows\CurrentVersion\Run", "Updater",
        @"HKU\" + Sid + @"\Software\Microsoft\Windows\CurrentVersion\Run\Updater")]
    [InlineData(@"\REGISTRY\USER\.DEFAULT\Software\Microsoft\Windows\CurrentVersion\Run", "Updater",
        @"HKU\.DEFAULT\Software\Microsoft\Windows\CurrentVersion\Run\Updater")]
    [InlineData(@"\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "Updater",
        @"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\Updater")]
    [InlineData(@"\REGISTRY\MACHINE\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "Updater",
        @"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run\Updater")]
    [InlineData(@"\registry\machine\software\microsoft\windows\currentversion\run", "Updater",
        @"HKLM\software\microsoft\windows\currentversion\run\Updater")]
    [InlineData(@"\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\Evil", "ImagePath",
        @"HKLM\SYSTEM\ControlSet001\Services\Evil\ImagePath")]
    [InlineData(@"HKU\" + Sid + @"\Software\Microsoft\Windows\CurrentVersion\Run", "Updater",
        @"HKU\" + Sid + @"\Software\Microsoft\Windows\CurrentVersion\Run\Updater")]   // Sysmon's form is left alone
    public void A_full_name_is_shown_under_its_hive_and_the_value_is_appended(string key, string value, string expected)
        => Assert.Equal(expected, MonitorSupport.NormalizeRegistryKey(key, value));

    [Theory]
    [InlineData(@"\REGISTRY\USER\" + Sid + @"_Classes\CLSID\{11111111-2222-3333-4444-555555555555}\InprocServer32", null,
        @"HKU\" + Sid + @"\Software\Classes\CLSID\{11111111-2222-3333-4444-555555555555}\InprocServer32")]
    [InlineData(@"\REGISTRY\USER\" + Sid + @"_Classes\ms-settings\Shell\Open\Command", "DelegateExecute",
        @"HKU\" + Sid + @"\Software\Classes\ms-settings\Shell\Open\Command\DelegateExecute")]
    [InlineData(@"\REGISTRY\USER\" + Sid + @"_classes", null, @"HKU\" + Sid + @"\Software\Classes")]
    [InlineData(@"\REGISTRY\USER\.DEFAULT_Classes\CLSID", null, @"HKU\.DEFAULT\Software\Classes\CLSID")]
    [InlineData(@"HKU\" + Sid + @"_Classes\CLSID\{x}\LocalServer32", null,
        @"HKU\" + Sid + @"\Software\Classes\CLSID\{x}\LocalServer32")]   // Sysmon reports the same alias
    public void The_user_class_root_is_shown_as_the_Software_Classes_key_of_that_users_hive(string key, string? value, string expected)
        => Assert.Equal(expected, MonitorSupport.NormalizeRegistryKey(key, value));

    [Theory]
    [InlineData(@"\REGISTRY\USER\_Classes\CLSID", @"HKU\_Classes\CLSID")]                                   // nothing before the suffix: not an account
    [InlineData(@"\REGISTRY\USER\" + Sid + @"\Software\Classes\CLSID", @"HKU\" + Sid + @"\Software\Classes\CLSID")]   // already the long form
    [InlineData(@"\REGISTRY\MACHINE\SOFTWARE\Vendor_Classes\Settings", @"HKLM\SOFTWARE\Vendor_Classes\Settings")]      // another hive
    [InlineData(@"\REGISTRY\USER\" + Sid + @"\Software\Vendor_Classes\Settings", @"HKU\" + Sid + @"\Software\Vendor_Classes\Settings")]   // below the account
    public void Only_the_user_class_root_itself_is_renamed(string key, string expected)
        => Assert.Equal(expected, MonitorSupport.NormalizeRegistryKey(key, null));

    // ------------------------------------------------------------ tails

    [Theory]
    [InlineData(@"CurrentVersion\Run\Updater")]
    [InlineData(@"currentversion\runonce\x")]
    [InlineData(@"CurrentVersion\Policies\Explorer\Run\1")]
    [InlineData(@"CurrentVersion\Winlogon\Userinit")]
    [InlineData(@"Image File Execution Options\sethc.exe\Debugger")]
    [InlineData(@"SilentProcessExit\app.exe\MonitorProcess")]
    [InlineData(@"CurrentVersion\Explorer\User Shell Folders\Startup")]
    [InlineData(@"Schedule\TaskCache\Tree\Evil")]
    [InlineData(@"CLSID\{11111111-2222-3333-4444-555555555555}\InprocServer32")]
    [InlineData(@"Control\Lsa\Security Packages")]
    public void A_name_that_begins_at_a_watched_label_is_that_key_because_the_start_of_a_name_is_a_separator(string path)
        => Assert.True(MonitorSupport.IsPersistenceKey(path), path);

    [Theory]
    [InlineData("Run")]                              // a leaf: nothing says which Run, so nothing is guessed
    [InlineData(@"Run\Updater")]
    [InlineData(@"Explorer\Advanced")]
    [InlineData(@"Vendor\Product\Run")]
    [InlineData(@"Services\Evil\ImagePath")]         // service registration needs its control set
    [InlineData(@"CurrentVersion\Explorer\Advanced")]
    [InlineData(@"MyCurrentVersion\Run\x")]          // not a label of its own
    public void A_name_that_begins_anywhere_else_is_not_guessed_into_a_watched_key(string path)
        => Assert.False(MonitorSupport.IsPersistenceKey(path), path);

    [Theory]
    [InlineData(@"CurrentVersion\Run", true)]
    [InlineData(@"CurrentVersion\Run\Updater", true)]
    [InlineData(@"CurrentVersion\RunOnce\x", true)]
    [InlineData(@"\CurrentVersion\Run\x", true)]
    [InlineData(@"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\x", true)]
    [InlineData(@"CurrentVersion\RunNotification\x", false)]   // sihost opens it: not a Run key
    [InlineData(@"CurrentVersion\Runtime\x", false)]
    [InlineData(@"MyCurrentVersion\Run\x", false)]
    [InlineData("", false)]
    public void The_Run_key_pattern_meets_a_name_that_begins_at_CurrentVersion_and_still_refuses_RunNotification(string path, bool expected)
        => Assert.Equal(expected, MonitorSupport.IsRunKeyPath(path));

    [Theory]
    [InlineData(@"Windows Defender\Exclusions\Paths\C:\Temp")]
    [InlineData(@"Windows Defender\Real-Time Protection\DisableRealtimeMonitoring")]
    public void A_name_that_begins_at_a_defence_key_is_watched_too(string path)
    {
        var emitted = new List<BruceEDR.Core.Signal>();
        using var monitor = new RegistryMonitor(emitted.Add, new BruceEDR.Core.Logger());
        monitor.Record(100, "tool", DateTime.UtcNow, path, null, "set-value");
        Assert.Equal(@"\" + path, Assert.Single(emitted).RegistryKey);
    }

    // ------------------------------------------------------------ the leading separator of a tail

    [Theory]
    [InlineData(@"CurrentVersion\Run\x", @"\CurrentVersion\Run\x")]
    [InlineData(@"Software\Microsoft\Windows\CurrentVersion\Run", @"\Software\Microsoft\Windows\CurrentVersion\Run")]
    [InlineData(@"\Software\Run", @"\Software\Run")]                         // already begins with one
    [InlineData(@"\REGISTRY\A\{guid}\Software", @"\REGISTRY\A\{guid}\Software")]
    [InlineData(@"HKLM\SOFTWARE\Run", @"HKLM\SOFTWARE\Run")]                // a hive: not a tail
    [InlineData(@"hku\S-1-5-21-1\Software", @"hku\S-1-5-21-1\Software")]
    [InlineData(@"HKEY_CURRENT_USER\Software", @"HKEY_CURRENT_USER\Software")]
    [InlineData("AppInit_DLLs", "AppInit_DLLs")]                             // a bare value name has no path to anchor
    [InlineData("", "")]
    public void A_path_that_starts_below_a_hive_gets_the_separator_the_rule_patterns_look_for(string path, string expected)
        => Assert.Equal(expected, MonitorSupport.AnchorPartialRegistryPath(path));

    [Theory]
    [InlineData(@"\currentversion\run", @"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\x", true)]
    [InlineData(@"\currentversion\run", @"CurrentVersion\Run\x", true)]
    [InlineData(@"\currentversion\run", @"Windows\CurrentVersion\Run\x", true)]
    [InlineData(@"\currentversion\run", @"MyCurrentVersion\Run\x", false)]
    [InlineData("appinit_dlls", @"x\AppInit_DLLs", true)]                    // a fragment with no separator: as it was
    [InlineData(@"\services\", @"Services\x", true)]
    public void A_fragment_is_found_anywhere_and_a_leading_separator_in_it_also_stands_for_the_start_of_the_path(string fragment, string path, bool expected)
        => Assert.Equal(expected, MonitorSupport.HasFragment(path, fragment));
}
