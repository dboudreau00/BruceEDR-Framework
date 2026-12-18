using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using BruceEDR.Gui.ViewModels;

namespace BruceEDR.Gui.Services;

/// <summary>
/// Starts the installed agent for the window (the service install). Only <see cref="ServiceInstaller"/> calls it, with a program it
/// has checked: beside this app, a plain file only administrators can change. The agent gets no window of its own; what it prints is
/// read and shown, except when Windows is asked for administrator rights first, which hands the program to the shell.
/// </summary>
internal sealed class AgentRunner : IAgentRunner
{
    private const int ErrorCancelled = 1223;

    public AgentRun Run(string exe, IReadOnlyList<string> arguments, bool elevate, TimeSpan timeout)
    {
        var psi = new ProcessStartInfo(exe) { WorkingDirectory = Path.GetDirectoryName(exe) ?? "" };
        if (elevate)
        {
            // The normal Windows prompt. The shell starts the program, so its output cannot be read.
            psi.UseShellExecute = true;
            psi.Verb = "runas";
            psi.WindowStyle = ProcessWindowStyle.Hidden;
            psi.Arguments = string.Join(" ", arguments.Select(Quote));
        }
        else
        {
            psi.UseShellExecute = false;
            psi.CreateNoWindow = true;
            psi.RedirectStandardOutput = true;
            psi.RedirectStandardError = true;
            foreach (var a in arguments) psi.ArgumentList.Add(a);
        }

        try
        {
            using var process = Process.Start(psi) ?? throw new InvalidOperationException("Windows did not start " + Path.GetFileName(exe) + ".");
            var output = elevate ? null : process.StandardOutput.ReadToEndAsync();
            var errors = elevate ? null : process.StandardError.ReadToEndAsync();
            if (!process.WaitForExit((int)timeout.TotalMilliseconds))
                return new AgentRun(-1, $"{Path.GetFileName(exe)} did not finish within {(int)timeout.TotalSeconds} seconds and may still be working.");
            process.WaitForExit();
            string said = (output?.GetAwaiter().GetResult() ?? "") + (errors?.GetAwaiter().GetResult() ?? "");
            return new AgentRun(process.ExitCode, said);
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == ErrorCancelled)
        {
            return new AgentRun(ServiceInstaller.ElevationDeclined, "");
        }
    }

    /// <summary>One argument for the shell's command line: quoted when it holds a space. Paths hold no quote marks.</summary>
    private static string Quote(string argument)
        => argument.Length > 0 && !argument.Contains(' ') && !argument.Contains('\t') ? argument : "\"" + argument + "\"";
}
