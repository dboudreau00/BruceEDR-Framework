using System.Windows;
using System.Windows.Controls;
using BruceEDR.Gui.ViewModels;

namespace BruceEDR.Gui.Views;

/// <summary>
/// "Stop one rule for this program": the card the Dashboard opens in the window's dialog layer (<see cref="DialogHost"/>). The
/// behaviour is <see cref="RuleExceptionEditor"/> (plain C#, tested); this only lays it out and answers its two buttons. With no
/// main window to show it in nothing is written: the answer is "no".
/// </summary>
public partial class RuleExceptionDialog : UserControl
{
    private readonly RuleExceptionEditor _editor;

    public RuleExceptionDialog(RuleExceptionEditor editor)
    {
        _editor = editor;
        DataContext = editor;
        InitializeComponent();
    }

    /// <summary>True only when the exception was written to the config.</summary>
    public static async Task<bool> ShowAsync(Window? owner, RuleExceptionEditor editor)
    {
        var host = (owner as MainWindow ?? Application.Current?.MainWindow as MainWindow)?.Dialogs;
        if (host is null) return false;   // fail closed: no place to ask is no answer
        var card = new RuleExceptionDialog(editor);
        return await host.ShowAsync(card, card.CancelButton);
    }

    /// <summary>Saves through the editor, which checks the entry with the engine's own rules; a refusal stays on the card in words.</summary>
    private void Save_Click(object sender, RoutedEventArgs e)
    {
        if (_editor.Save()) DialogHost.Close(this, true);
    }

    private void Cancel_Click(object sender, RoutedEventArgs e) => DialogHost.Close(this, false);
}
