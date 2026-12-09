using System.Text;
using BruceEDR.Security;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// <see cref="SafePaths.ReplacePrivateFile(string, byte[])"/> is what keeps the Scout lockdown state and the unlock key
/// from being left empty by a crash: <see cref="SafePaths.WritePrivateFile"/> truncates in place.
/// </summary>
public class ReplacePrivateFileTests
{
    [Fact]
    public void Replace_writes_new_content_and_leaves_no_temp_file()
    {
        string dir = Links.NewDir();
        try
        {
            string path = Path.Combine(dir, "state.json");
            SafePaths.ReplacePrivateFile(path, Encoding.UTF8.GetBytes("first"));
            SafePaths.ReplacePrivateFile(path, Encoding.UTF8.GetBytes("second"));
            Assert.Equal("second", File.ReadAllText(path));
            Assert.Single(Directory.GetFiles(dir));
            if (OperatingSystem.IsWindows()) Assert.True(SecretFiles.IsProtected(path));
        }
        finally { Links.Clean(dir); }
    }

    [Fact]
    public void A_fault_between_the_flush_and_the_rename_keeps_the_old_content_whole()
    {
        string dir = Links.NewDir();
        try
        {
            string path = Path.Combine(dir, "state.json");
            SafePaths.ReplacePrivateFile(path, Encoding.UTF8.GetBytes("old content"));
            Assert.Throws<IOException>(() => SafePaths.ReplacePrivateFile(path, Encoding.UTF8.GetBytes("new content"),
                () => throw new IOException("injected crash")));
            Assert.Equal("old content", File.ReadAllText(path));
            Assert.Single(Directory.GetFiles(dir));
        }
        finally { Links.Clean(dir); }
    }

    [Fact]
    public void A_folder_behind_a_link_is_refused()
    {
        string dir = Links.NewDir();
        try
        {
            string real = Path.Combine(dir, "real");
            Directory.CreateDirectory(real);
            string? link = Links.Junction(Path.Combine(dir, "link"), real) ?? Links.DirectoryLink(Path.Combine(dir, "link"), real);
            if (link is null) return;
            Assert.Throws<IOException>(() => SafePaths.ReplacePrivateFile(Path.Combine(link, "state.json"), new byte[] { 1 }));
            Assert.Empty(Directory.GetFiles(real));
        }
        finally { Links.Clean(dir); }
    }
}
