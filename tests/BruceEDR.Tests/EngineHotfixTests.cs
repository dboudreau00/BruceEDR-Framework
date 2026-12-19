using BruceEDR.Detection;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>3.11.2 engine fixes that stand alone: IPv4-mapped addresses in CIDR rules and the publisher check on a pinned store.</summary>
public sealed class EngineHotfixTests
{
    [Theory]
    [InlineData("::ffff:192.168.1.20", true)]
    [InlineData("::ffff:10.1.1.1", false)]
    [InlineData("192.168.1.20", true)]
    public void An_IPv4_mapped_IPv6_address_is_matched_by_an_IPv4_range(string candidate, bool inside)
    {
        Assert.True(CidrRange.TryParse("192.168.0.0/16", out var range));
        Assert.Equal(inside, range!.Contains(candidate));
    }

    [Fact]
    public void A_mapped_address_does_not_match_an_IPv6_range_it_was_never_in()
    {
        Assert.True(CidrRange.TryParse("fc00::/7", out var range));
        Assert.False(range!.Contains("::ffff:192.168.1.20"));
    }

    [Fact]
    public void A_pinned_store_accepts_its_publisher_with_stray_white_space_and_still_refuses_another()
    {
        const string exe = @"C:\Users\alex\AppData\Local\Discord\app-1.0\Discord.exe";
        const string file = @"C:\Users\alex\AppData\Roaming\discord\Local Storage\leveldb\000003.log";
        Assert.True(OwnStores.IsImageOwn(exe, "Discord Inc. ", file));
        Assert.False(OwnStores.IsImageOwn(exe, "Someone Else Ltd", file));
        Assert.False(OwnStores.IsImageOwn(exe, null, file));
    }

    [Fact]
    public void A_deleted_document_starts_a_burst_track_so_a_delete_only_run_is_seen()
    {
        var a = new FileBurstAnalyzer(10, TimeSpan.FromSeconds(60), 3, TimeSpan.FromHours(1));
        var t0 = new DateTime(2026, 12, 19, 10, 0, 0, DateTimeKind.Utc);
        a.OnDelete(4242, 1, @"C:\Users\alex\Documents\a.docx", t0);
        Assert.Equal(1, a.Tracked);
    }
}
