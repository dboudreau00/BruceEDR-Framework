using BruceEDR.Monitoring;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// The table a live registry session needs: a value write carries only the handle of its key, and TraceEvent keeps no table
/// for a live session, so the monitor remembers what the kernel said each handle is.
/// </summary>
public sealed class RegistryKeyNamesTests
{
    private const string Run = @"\REGISTRY\USER\S-1-5-21-1-2-3-1001\Software\Microsoft\Windows\CurrentVersion\Run";
    private const string Other = @"\REGISTRY\MACHINE\SOFTWARE\Vendor\Product";

    [Fact]
    public void A_name_is_given_back_for_the_handle_it_was_learned_for_and_for_no_other()
    {
        var names = new RegistryKeyNames();
        names.Learn(0xFFFF_A001, Run);

        Assert.True(names.TryGet(0xFFFF_A001, out string name));
        Assert.Equal(Run, name);
        Assert.False(names.TryGet(0xFFFF_A002, out string none));
        Assert.Equal("", none);
        Assert.Equal(1, names.Count);
    }

    [Theory]
    [InlineData(0UL, "x")]
    [InlineData(5UL, null)]
    [InlineData(5UL, "")]
    [InlineData(5UL, "   ")]
    [InlineData(5UL, "\0\0")]
    [InlineData(5UL, " \0 ")]
    public void Nothing_is_kept_without_a_handle_or_a_name(ulong handle, string? name)
    {
        var names = new RegistryKeyNames();
        names.Learn(handle, name);

        Assert.Equal(0, names.Count);
        Assert.False(names.TryGet(handle, out _));
    }

    [Fact]
    public void A_later_name_for_the_same_handle_replaces_the_earlier_one()
    {
        // The kernel reuses the address of a freed key control block: the newest word on a handle is the true one.
        var names = new RegistryKeyNames();
        names.Learn(7, Run);
        names.Learn(7, Other);

        Assert.True(names.TryGet(7, out string name));
        Assert.Equal(Other, name);
        Assert.Equal(1, names.Count);
    }

    [Fact]
    public void A_forgotten_handle_is_unknown_again_so_a_reused_one_is_never_given_the_old_key()
    {
        var names = new RegistryKeyNames();
        names.Learn(7, Run);
        names.Forget(7);

        Assert.False(names.TryGet(7, out _));
        Assert.Equal(0, names.Count);
        names.Forget(7);   // forgetting what is not held is not an error
    }

    [Fact]
    public void The_table_is_bounded_and_a_name_that_is_still_used_outlives_one_that_is_not()
    {
        var names = new RegistryKeyNames(generationSize: 4);
        for (ulong h = 1; h <= 4; h++) names.Learn(h, Other + h);
        names.Learn(5, Other + 5);                       // the first generation is full: it becomes the previous one

        Assert.True(names.TryGet(2, out _));             // read, so it moves to the current generation
        names.Learn(6, Other + 6);
        names.Learn(7, Other + 7);
        names.Learn(8, Other + 8);                       // current is full again: the previous generation (1, 3, 4) is dropped

        Assert.False(names.TryGet(1, out _));
        Assert.False(names.TryGet(3, out _));
        Assert.False(names.TryGet(4, out _));
        Assert.True(names.TryGet(2, out string kept));
        Assert.Equal(Other + 2, kept);
        Assert.True(names.TryGet(8, out _));
        Assert.True(names.Count <= 8);
    }

    [Fact]
    public void However_many_keys_are_named_the_table_stays_within_two_generations()
    {
        var names = new RegistryKeyNames(generationSize: 100);
        for (ulong h = 1; h <= 10_000; h++) names.Learn(h, Other + h);

        Assert.True(names.Count <= 200, "held " + names.Count);
        Assert.True(names.TryGet(10_000, out _));        // the newest is always there
    }

    [Fact]
    public void A_name_too_long_to_be_a_watched_key_is_not_kept_and_the_handle_forgets_its_old_name()
    {
        var names = new RegistryKeyNames();
        names.Learn(7, Run);
        names.Learn(7, @"\REGISTRY\MACHINE\SOFTWARE\" + new string('x', RegistryKeyNames.MaxNameLength));

        Assert.False(names.TryGet(7, out _));              // not the Run key any more, and not the long one either
        Assert.Equal(0, names.Count);

        names.Learn(8, @"\REGISTRY\MACHINE\" + new string('y', RegistryKeyNames.MaxNameLength - 18));   // exactly the longest allowed
        Assert.True(names.TryGet(8, out _));
    }

    [Fact]
    public void A_listing_larger_than_a_busy_machine_holds_is_kept_whole()
    {
        var names = new RegistryKeyNames();
        for (ulong h = 1; h <= 100_000; h++) names.Learn(h, Other);

        Assert.True(names.TryGet(1, out _));               // the first name listed is still there
        Assert.True(names.TryGet(100_000, out _));
    }

    [Fact]
    public void Clear_forgets_everything()
    {
        var names = new RegistryKeyNames();
        names.Learn(1, Run);
        names.Learn(2, Other);
        names.Clear();

        Assert.Equal(0, names.Count);
        Assert.False(names.TryGet(1, out _));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    public void A_generation_must_hold_at_least_one_name(int size)
        => Assert.Throws<ArgumentOutOfRangeException>(() => new RegistryKeyNames(size));
}
