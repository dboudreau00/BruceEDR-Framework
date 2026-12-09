using System.ComponentModel;
using System.Runtime.CompilerServices;
using System.Windows.Input;

namespace BruceEDR.Gui.ViewModels;

// Everything under ViewModels/ScoutEditor is free of WPF types on purpose. The test project does not reference the WPF app
// (see BruceEDR.Tests.csproj), so it compiles these files itself and runs the Scout screen's behaviour against a fake
// IScoutService. Anything that needs a Window, a Dispatcher or CommandManager belongs in Views/ or in MainViewModel.

/// <summary>INotifyPropertyChanged without the WPF-bound command classes that sit beside <see cref="ViewModelBase"/>.</summary>
public abstract class ScoutObservable : INotifyPropertyChanged
{
    public event PropertyChangedEventHandler? PropertyChanged;

    protected void OnPropertyChanged([CallerMemberName] string? name = null)
        => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));

    protected bool Set<T>(ref T field, T value, [CallerMemberName] string? name = null)
    {
        if (EqualityComparer<T>.Default.Equals(field, value)) return false;
        field = value;
        OnPropertyChanged(name);
        return true;
    }
}

/// <summary>
/// A command that is told when to re-ask <see cref="CanExecute"/>. The Scout view model calls <see cref="Raise"/> on all of
/// its commands after every change, because it cannot use WPF's CommandManager (see the note at the top of this file).
/// </summary>
public sealed class ScoutCommand : ICommand
{
    private readonly Action<object?> _execute;
    private readonly Func<object?, bool>? _canExecute;

    public ScoutCommand(Action execute, Func<bool>? canExecute = null)
        : this(_ => execute(), canExecute is null ? null : _ => canExecute()) { }

    public ScoutCommand(Action<object?> execute, Func<object?, bool>? canExecute = null)
    {
        _execute = execute;
        _canExecute = canExecute;
    }

    public event EventHandler? CanExecuteChanged;

    public bool CanExecute(object? parameter) => _canExecute?.Invoke(parameter) ?? true;

    public void Execute(object? parameter)
    {
        // WPF does not stop a click on a disabled-looking command that raced a state change: refuse here too.
        if (CanExecute(parameter)) _execute(parameter);
    }

    public void Raise() => CanExecuteChanged?.Invoke(this, EventArgs.Empty);
}
