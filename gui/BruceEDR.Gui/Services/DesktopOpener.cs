using System.Windows;
using BruceEDR.Gui.ViewModels;

namespace BruceEDR.Gui.Services;

/// <summary>
/// <see cref="DesktopOpen"/> for the window: every link, folder and "show in folder" of the app goes through here. When the desktop
/// did not take it over, the person sees the address and can have it copied.
/// </summary>
internal static class DesktopOpener
{
    private static readonly DesktopOpen Desktop = new(new DesktopStarter());

    public static OpenResult Address(string? address) => Offer(Desktop.Address(address));

    public static OpenResult Folder(string? path) => Offer(Desktop.Folder(path));

    public static OpenResult ShowFile(string? path) => Offer(Desktop.ShowFile(path));

    private static OpenResult Offer(OpenResult result)
    {
        if (result.Opened || result.CopyText.Length == 0) return result;
        var answer = MessageBox.Show(result.Message + "\n\n" + result.CopyText + "\n\nCopy this to the clipboard?", "BruceEDR did not open it",
            MessageBoxButton.YesNo, MessageBoxImage.Information, MessageBoxResult.Yes);
        if (answer != MessageBoxResult.Yes) return result;
        try { Clipboard.SetText(result.CopyText); return result with { Message = "Copied: " + result.CopyText }; }
        catch (Exception ex) { AppLog.Error("copy address", ex); return result with { Message = "The clipboard is busy. Try again." }; }
    }
}
